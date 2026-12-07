use proofpack::format::FormatVersion;
use proofpack::read::RangePlan;
use proofpack::{
    Digest, Engine, ErrorKind, RangeReader, RangeRequest, ReadBlockRecord, ReadFault, ReadReceipt,
    ReadReceiptStatus, Repository,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "proofpack-read-receipt-{name}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn patterned_bytes(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 31 + index / 7) % 251) as u8)
        .collect()
}

fn publish_fixture(
    scratch: &Scratch,
    dir: &str,
    length: usize,
    chunk_size: u32,
    version: FormatVersion,
) -> (Repository, Engine, proofpack::ObjectId, Vec<u8>) {
    let repository = Repository::create(scratch.path(dir)).unwrap();
    let bytes = patterned_bytes(length);
    let object = Engine::new(repository.clone())
        .publish_bytes("publish-id", &bytes, chunk_size, version)
        .unwrap()
        .object;
    let engine = Engine::new(repository.clone());
    (repository, engine, object, bytes)
}

#[test]
fn named_read_writes_complete_receipt_only_after_verified_delivery() {
    let scratch = Scratch::new("complete");
    let (repository, engine, object, bytes) =
        publish_fixture(&scratch, "repo", 3000, 512, FormatVersion::V2);

    let response = engine
        .read_named_range("read-1", object, 100, 1200)
        .unwrap();
    assert_eq!(response.bytes, bytes[100..1300]);
    response.verify().unwrap();

    let receipt = repository
        .read_read_receipt("read-1")
        .unwrap()
        .expect("read receipt was persisted");
    assert_eq!(receipt.status, ReadReceiptStatus::Complete);
    assert_eq!(receipt.request_id, "read-1");
    assert_eq!(receipt.object, object);
    assert_eq!(receipt.offset, 100);
    assert_eq!(receipt.length, 1200);
    assert_eq!(receipt.frontier_end, 1300);
    assert_eq!(receipt.verified_bytes(), 1200);
    // Request [100,1300) over 512-byte chunks spans slices (0,100,512),
    // (1,0,512), (2,0,276).
    assert_eq!(receipt.blocks.len(), 3);
    assert_eq!(receipt.blocks[0].index, 0);
    assert_eq!((receipt.blocks[0].start, receipt.blocks[0].end), (100, 512));
    assert_eq!((receipt.blocks[1].start, receipt.blocks[1].end), (0, 512));
    assert_eq!(
        (
            receipt.blocks[2].index,
            receipt.blocks[2].start,
            receipt.blocks[2].end
        ),
        (2, 0, 276)
    );

    let manifest = repository.load_manifest(object).unwrap();
    for block in &receipt.blocks {
        assert_eq!(
            block.content_digest, manifest.chunks[block.index as usize].content_digest,
            "receipt block digest must name a verified manifest chunk"
        );
    }

    // The read receipt lives in its own namespace and envelope.
    let receipt_path = repository.layout().read_receipt_path("read-1");
    assert!(receipt_path.is_file());
    let text = fs::read_to_string(&receipt_path).unwrap();
    assert!(text.starts_with("PROOFPACK-READ-RECEIPT\n"));
    assert!(text.contains("status=complete\n"));
    // The publication idempotency receipt is a separate file/namespace.
    assert!(repository.layout().receipt_path("publish-id").is_file());
    assert!(!repository
        .layout()
        .read_receipt_path("publish-id")
        .to_string_lossy()
        .ends_with(".receipt"));
}

#[test]
fn interruption_records_last_complete_frontier_and_retry_completes() {
    let scratch = Scratch::new("interrupt");
    let (repository, engine, object, bytes) =
        publish_fixture(&scratch, "repo", 2100, 512, FormatVersion::V2);

    // [300,1800) spans (0,300,512)=212B, (1,0,512)=512B,
    // (2,0,512)=512B, (3,0,264)=264B.
    let error = engine
        .read_named_range_with_fault("read-a", object, 300, 1500, ReadFault::AfterBlock(2))
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::ReadInterrupted);

    let receipt = repository
        .read_read_receipt("read-a")
        .unwrap()
        .expect("interrupted receipt persisted");
    assert_eq!(receipt.status, ReadReceiptStatus::Interrupted);
    assert_eq!(receipt.blocks.len(), 2);
    assert_eq!(receipt.frontier_end, 1024); // 300 + 212 + 512
    assert_eq!(receipt.verified_bytes(), 724);
    assert_eq!(receipt.blocks[0].index, 0);
    assert_eq!(receipt.blocks[1].index, 1);
    // Waiting blocks (indices 2 and 3) must not appear as completed.
    assert!(receipt.blocks.iter().all(|block| block.index <= 1));

    // Same-name retry without a fault continues the exact binding and completes.
    let response = engine
        .read_named_range("read-a", object, 300, 1500)
        .unwrap();
    assert_eq!(response.bytes, bytes[300..1800]);
    response.verify().unwrap();

    let done = repository.read_read_receipt("read-a").unwrap().unwrap();
    assert_eq!(done.status, ReadReceiptStatus::Complete);
    assert_eq!(done.blocks.len(), 4);
    assert_eq!(done.frontier_end, 1800);
    assert_eq!(
        (
            done.blocks[3].index,
            done.blocks[3].start,
            done.blocks[3].end
        ),
        (3, 0, 264)
    );
}

#[test]
fn repeated_resumes_advance_from_the_historical_frontier() {
    let scratch = Scratch::new("resume-step");
    let (repository, engine, object, _bytes) =
        publish_fixture(&scratch, "repo", 2100, 512, FormatVersion::V2);

    let first = engine
        .read_named_range_with_fault("step", object, 300, 1500, ReadFault::AfterBlock(1))
        .unwrap_err();
    assert_eq!(first.kind, ErrorKind::ReadInterrupted);
    let receipt = repository.read_read_receipt("step").unwrap().unwrap();
    assert_eq!(receipt.status, ReadReceiptStatus::Interrupted);
    assert_eq!(receipt.blocks.len(), 1);
    assert_eq!(receipt.frontier_end, 512); // 300 + 212

    // The next run counts only its own new block and advances the same receipt.
    let second = engine
        .read_named_range_with_fault("step", object, 300, 1500, ReadFault::AfterBlock(1))
        .unwrap_err();
    assert_eq!(second.kind, ErrorKind::ReadInterrupted);
    let receipt = repository.read_read_receipt("step").unwrap().unwrap();
    assert_eq!(receipt.blocks.len(), 2);
    assert_eq!(receipt.frontier_end, 1024);

    let response = engine.read_named_range("step", object, 300, 1500).unwrap();
    assert_eq!(response.bytes, patterned_bytes(2100)[300..1800]);
    response.verify().unwrap();
    let done = repository.read_read_receipt("step").unwrap().unwrap();
    assert_eq!(done.status, ReadReceiptStatus::Complete);
    assert_eq!(done.blocks.len(), 4);
    assert_eq!(done.frontier_end, 1800);
}

#[test]
fn same_name_retry_is_bound_to_one_identity_and_interval() {
    let scratch = Scratch::new("binding");
    let (repository, engine, object, bytes) =
        publish_fixture(&scratch, "repo", 2100, 512, FormatVersion::V2);

    let _ = engine
        .read_named_range_with_fault("bind", object, 300, 1500, ReadFault::AfterBlock(1))
        .unwrap_err();
    let receipt_path = repository.layout().read_receipt_path("bind");
    let before = fs::read(&receipt_path).unwrap();

    // Different length under the same name.
    let error = engine
        .read_named_range("bind", object, 300, 100)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AlreadyExists);

    // Different offset (even with the same end) under the same name.
    let error = engine
        .read_named_range("bind", object, 301, 1499)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AlreadyExists);

    // A different object identity (different bytes/length) under the same name.
    let other = Engine::new(repository.clone())
        .publish_bytes(
            "publish-id-2",
            &patterned_bytes(2200),
            512,
            FormatVersion::V2,
        )
        .unwrap()
        .object;
    assert_ne!(other, object);
    let error = engine
        .read_named_range("bind", other, 300, 1500)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AlreadyExists);

    // A rejected conflicting call must not overwrite the historical receipt.
    let after = fs::read(&receipt_path).unwrap();
    assert_eq!(before, after);

    // The original binding still resumes and succeeds.
    let response = engine.read_named_range("bind", object, 300, 1500).unwrap();
    assert_eq!(response.bytes, bytes[300..1800]);
    response.verify().unwrap();
    assert_eq!(
        repository
            .read_read_receipt("bind")
            .unwrap()
            .unwrap()
            .status,
        ReadReceiptStatus::Complete
    );
}

#[test]
fn checksum_valid_forged_full_receipt_with_fake_digests_is_rejected() {
    let scratch = Scratch::new("forge");
    let (repository, engine, object, _bytes) =
        publish_fixture(&scratch, "repo", 2100, 512, FormatVersion::V2);
    let request = RangeRequest::new(300, 1500);
    let plan =
        RangePlan::for_manifest(&repository.load_manifest(object).unwrap(), request).unwrap();

    // Build a geometrically valid, checksummed "complete" receipt whose block
    // digests were never produced by a real read.
    let mut forged = ReadReceipt::new_started("forge", object, request).unwrap();
    forged.status = ReadReceiptStatus::Complete;
    for slice in &plan.chunks {
        forged.blocks.push(ReadBlockRecord {
            index: slice.index,
            start: slice.start,
            end: slice.end,
            content_digest: Digest::ZERO,
        });
    }
    forged.frontier_end = request.offset + request.length;
    repository.write_read_receipt(&forged).unwrap();

    let error = engine
        .read_named_range("forge", object, request.offset, request.length)
        .unwrap_err();
    assert!(
        matches!(
            error.kind,
            ErrorKind::InvalidFormat | ErrorKind::CorruptManifest
        ),
        "forged receipt must be rejected, got {error:?}"
    );

    // Raw tampering of a real receipt breaks its envelope checksum.
    let tamper_path = repository.layout().read_receipt_path("tamper");
    let receipt = ReadReceipt::new_started("tamper", object, request).unwrap();
    repository.write_read_receipt(&receipt).unwrap();
    let mut raw = fs::read(&tamper_path).unwrap();
    let flip_at = raw.len() - 3; // inside the final checksum hex line
    raw[flip_at] = raw[flip_at].wrapping_add(1);
    fs::write(&tamper_path, raw).unwrap();
    assert!(repository.read_read_receipt("tamper").is_err());
}

#[test]
fn session_cancel_persists_frontier_and_releases_via_consumption() {
    let scratch = Scratch::new("cancel");
    let (repository, _engine, object, bytes) =
        publish_fixture(&scratch, "repo", 1800, 512, FormatVersion::V2);
    let request = RangeRequest::new(500, 600); // slices (0,500,512),(1,0,512),(2,0,76)

    let reader = RangeReader::new(&repository);
    let mut session = reader
        .open_named_session("cancel-x", object, request)
        .unwrap();
    assert_eq!(session.remaining_blocks(), 3);
    let block = session
        .next_block()
        .unwrap()
        .expect("first block delivered");
    assert_eq!(block.index, 0);
    assert_eq!(block.bytes, bytes[500..512]);
    assert_eq!(block.frontier_end, 512);
    assert_eq!(session.frontier_end(), 512);

    let receipt = session.cancel().unwrap();
    assert_eq!(receipt.status, ReadReceiptStatus::Interrupted);
    assert_eq!(receipt.blocks.len(), 1);
    assert_eq!(receipt.frontier_end, 512);
    // The session is consumed by cancel(); a fresh named read continues the name.
    let engine = Engine::new(repository.clone());
    let response = engine
        .read_named_range("cancel-x", object, 500, 600)
        .unwrap();
    assert_eq!(response.bytes, bytes[500..1100]);
    response.verify().unwrap();
    assert_eq!(
        repository
            .read_read_receipt("cancel-x")
            .unwrap()
            .unwrap()
            .status,
        ReadReceiptStatus::Complete
    );
}

#[test]
fn a_set_of_named_reads_stays_independent_when_one_is_abandoned() {
    let scratch = Scratch::new("set");
    let (repository, engine, object, bytes) =
        publish_fixture(&scratch, "repo", 4096 + 137, 512, FormatVersion::V2);

    // Three concurrent-style named requests against one object.
    let (one_off, one_len) = (100u64, 400u64);
    let (two_off, two_len) = (2000u64, 900u64);
    let (three_off, three_len) = (3000u64, 800u64);

    let abandoned = engine
        .read_named_range_with_fault("set-2", object, two_off, two_len, ReadFault::AfterBlock(1))
        .unwrap_err();
    assert_eq!(abandoned.kind, ErrorKind::ReadInterrupted);
    let abandoned_receipt = repository.read_read_receipt("set-2").unwrap().unwrap();
    assert_eq!(abandoned_receipt.status, ReadReceiptStatus::Interrupted);
    assert_eq!(abandoned_receipt.frontier_end, 2048); // 2000 + slice (3,464,512)=48

    let first = engine
        .read_named_range("set-1", object, one_off, one_len)
        .unwrap();
    let third = engine
        .read_named_range("set-3", object, three_off, three_len)
        .unwrap();
    assert_eq!(first.bytes, bytes[100..500]);
    assert_eq!(third.bytes, bytes[3000..3800]);
    first.verify().unwrap();
    third.verify().unwrap();

    let rec_one = repository.read_read_receipt("set-1").unwrap().unwrap();
    let rec_three = repository.read_read_receipt("set-3").unwrap().unwrap();
    assert_eq!(rec_one.status, ReadReceiptStatus::Complete);
    assert_eq!(rec_one.offset, one_off);
    assert_eq!(rec_three.status, ReadReceiptStatus::Complete);
    assert_eq!(rec_three.offset, three_off);
    // The abandoned receipt was not touched by the successful sibling reads.
    assert_eq!(
        repository
            .read_read_receipt("set-2")
            .unwrap()
            .unwrap()
            .blocks
            .len(),
        1
    );

    let retried = engine
        .read_named_range("set-2", object, two_off, two_len)
        .unwrap();
    assert_eq!(retried.bytes, bytes[2000..2900]);
    retried.verify().unwrap();
    let rec_two = repository.read_read_receipt("set-2").unwrap().unwrap();
    assert_eq!(rec_two.status, ReadReceiptStatus::Complete);
    assert_eq!(rec_two.frontier_end, 2900);
}

#[test]
fn v1_named_read_receipt_binds_the_legacy_object_version() {
    let scratch = Scratch::new("v1");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let bytes = patterned_bytes(1200);
    let object = Engine::new(repository.clone())
        .publish_bytes("v1-pub", &bytes, 512, FormatVersion::V1)
        .unwrap()
        .object;

    let response = Engine::new(repository.clone())
        .read_named_range("v1-read", object, 10, 900)
        .unwrap();
    assert_eq!(response.bytes, bytes[10..910]);
    response.verify().unwrap();

    let receipt = repository.read_read_receipt("v1-read").unwrap().unwrap();
    assert_eq!(receipt.object.version, FormatVersion::V1);
    assert_eq!(receipt.object.root, object.root);
    assert_eq!(receipt.status, ReadReceiptStatus::Complete);
}

#[test]
fn complete_named_read_replays_idempotently_under_the_same_name() {
    let scratch = Scratch::new("replay");
    let (repository, engine, object, bytes) =
        publish_fixture(&scratch, "repo", 900, 512, FormatVersion::V2);

    let first = engine.read_named_range("once", object, 50, 700).unwrap();
    let second = engine.read_named_range("once", object, 50, 700).unwrap();
    assert_eq!(first.bytes, bytes[50..750]);
    assert_eq!(second.bytes, first.bytes);
    second.verify().unwrap();

    let receipt = repository.read_read_receipt("once").unwrap().unwrap();
    assert_eq!(receipt.status, ReadReceiptStatus::Complete);
    assert_eq!(receipt.frontier_end, 750);
    assert_eq!(receipt.blocks.len(), 2); // [50,750): slice (0,50,512) and (1,0,238)
}

#[test]
fn unknown_read_receipt_returns_none_and_invalid_requests_write_nothing() {
    let scratch = Scratch::new("missing");
    let (repository, engine, object, _bytes) =
        publish_fixture(&scratch, "repo", 1024, 512, FormatVersion::V2);

    assert!(repository
        .read_read_receipt("never-started")
        .unwrap()
        .is_none());
    assert!(engine.read_read_receipt("never-started").unwrap().is_none());

    // Out-of-range requests fail before any receipt is created.
    let error = engine
        .read_named_range("bad-range", object, 900, 200)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidInput);
    assert!(repository.read_read_receipt("bad-range").unwrap().is_none());

    // Empty request ids are rejected.
    let error = engine.read_named_range("", object, 0, 10).unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidInput);
}
