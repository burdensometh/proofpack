//! Behavioral contract for bounded-memory streaming publication.
//!
//! These tests pin the requirements from the streaming task:
//! - identity is identical to `Engine::publish_bytes` for empty objects, short
//!   tails and exact full-block lengths across v1/v2 and chunk sizes;
//! - the complete input is never buffered by the publisher (read buffers stay
//!   at one fixed block);
//! - mid-stream read errors and injected interruptions leave no visible object
//!   and no receipt, while durable verified blocks are reused on retry;
//! - reopening the repository (process restart simulation) preserves recovery;
//! - the idempotency key remains bound to the full object identity;
//! - the `publish-stream` CLI streams files and stdin and exposes the fault seam.

use proofpack::format::{FormatVersion, ObjectId};
use proofpack::store::PublishFault;
use proofpack::{Engine, ErrorKind, Repository};
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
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
            "proofpack-stream-{name}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self, name: impl AsRef<std::path::Path>) -> PathBuf {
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

fn distinct_blocks(block_count: usize, block_size: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(block_count * block_size);
    for block in 0..block_count {
        for offset in 0..block_size {
            bytes.push(((block * 17 + offset * 3 + offset / 13) % 256) as u8);
        }
    }
    bytes
}

fn parse_object(stdout: &[u8]) -> ObjectId {
    let text = String::from_utf8_lossy(stdout);
    let token = text
        .split_whitespace()
        .find_map(|token| token.strip_prefix("object="))
        .expect("publish output contains object=");
    token.parse::<ObjectId>().unwrap()
}

fn cargo_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_proofpack"))
}

#[test]
fn stream_identity_matches_byte_entry_for_every_tail_shape() {
    let scratch = Scratch::new("identity-matrix");
    let lengths = [
        0usize,
        1,
        7,
        511,
        512,
        513,
        1023,
        1024,
        1025,
        2048,
        2100,
        4096 + 137,
        6000,
    ];
    let chunk_sizes = [512u32, 2048, 65536];

    for version in [FormatVersion::V1, FormatVersion::V2] {
        for &length in &lengths {
            for &chunk_size in &chunk_sizes {
                let bytes = patterned_bytes(length);
                let label = format!("{version:?}-len{length}-cs{chunk_size}");

                let byte_repo = Repository::create(scratch.path(format!("byte-{label}"))).unwrap();
                let byte_receipt = Engine::new(byte_repo.clone())
                    .publish_bytes("byte-id", &bytes, chunk_size, version)
                    .unwrap();

                let stream_repo =
                    Repository::create(scratch.path(format!("stream-{label}"))).unwrap();
                let stream_receipt = Engine::new(stream_repo.clone())
                    .publish_stream("stream-id", Cursor::new(bytes.clone()), chunk_size, version)
                    .unwrap();

                assert_eq!(
                    stream_receipt.object, byte_receipt.object,
                    "stream/byte identity mismatch for {label}"
                );
                assert_eq!(stream_receipt.object_len, length as u64);
                let expected_chunks = if length == 0 {
                    1
                } else {
                    (length + chunk_size as usize - 1) / chunk_size as usize
                };
                assert_eq!(stream_receipt.chunks as usize, expected_chunks, "{label}");
                assert_eq!(byte_receipt.chunks as usize, expected_chunks, "{label}");

                // The installed canonical manifests must be byte-identical in
                // structure (same records, root and declared length).
                let byte_manifest = byte_repo.load_manifest(byte_receipt.object).unwrap();
                let stream_manifest = stream_repo.load_manifest(stream_receipt.object).unwrap();
                assert_eq!(
                    stream_manifest, byte_manifest,
                    "manifest mismatch for {label}"
                );

                if length > 0 {
                    let offset = (length / 3) as u64;
                    let wanted = std::cmp::min(512, length - offset as usize);
                    let response = Engine::new(stream_repo)
                        .read_range(stream_receipt.object, offset, wanted as u64)
                        .unwrap();
                    assert_eq!(
                        response.bytes,
                        bytes[offset as usize..offset as usize + wanted],
                        "range bytes mismatch for {label}"
                    );
                    response.verify().unwrap();
                }
            }
        }
    }
}

#[test]
fn empty_short_tail_and_exact_blocks_have_canonical_shape() {
    let scratch = Scratch::new("shape");

    // Empty stream: exactly one zero-length logical chunk whose identity equals
    // the byte entry for an empty slice.
    let empty_bytes = Vec::new();
    let empty_repo = Repository::create(scratch.path("empty-stream")).unwrap();
    let empty = Engine::new(empty_repo.clone())
        .publish_stream("empty", Cursor::new(empty_bytes), 512, FormatVersion::V2)
        .unwrap();
    let empty_anchor = Engine::new(Repository::create(scratch.path("empty-byte")).unwrap())
        .publish_bytes("empty-byte", &[], 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(empty.object, empty_anchor.object);
    let manifest = empty_repo.load_manifest(empty.object).unwrap();
    assert_eq!(manifest.chunks.len(), 1);
    assert_eq!(manifest.chunks[0].byte_len, 0);
    assert_eq!(empty_repo.scan_chunk_files().unwrap().len(), 1);
    assert!(empty_repo.object_exists(empty.object));

    // Exactly three full blocks: no trailing empty chunk and three chunk files.
    let exact_bytes = distinct_blocks(3, 512);
    let exact_repo = Repository::create(scratch.path("exact")).unwrap();
    let exact = Engine::new(exact_repo.clone())
        .publish_stream(
            "exact",
            Cursor::new(exact_bytes.clone()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let exact_anchor = Engine::new(Repository::create(scratch.path("exact-byte")).unwrap())
        .publish_bytes("exact-byte", &exact_bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(exact.object, exact_anchor.object);
    let exact_manifest = exact_repo.load_manifest(exact.object).unwrap();
    assert_eq!(exact_manifest.chunks.len(), 3);
    assert!(exact_manifest
        .chunks
        .iter()
        .all(|record| record.byte_len == 512));
    assert_eq!(exact_repo.scan_chunk_files().unwrap().len(), 3);
    assert_eq!(exact.chunks_written, 3);
    assert_eq!(exact.chunks_reused, 0);

    // Two full blocks plus a seven-byte short tail.
    let mut tail_bytes = distinct_blocks(2, 512);
    tail_bytes.extend_from_slice(&[0x5a; 7]);
    let tail_repo = Repository::create(scratch.path("tail")).unwrap();
    let tail = Engine::new(tail_repo.clone())
        .publish_stream(
            "tail",
            Cursor::new(tail_bytes.clone()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let tail_anchor = Engine::new(Repository::create(scratch.path("tail-byte")).unwrap())
        .publish_bytes("tail-byte", &tail_bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(tail.object, tail_anchor.object);
    let tail_manifest = tail_repo.load_manifest(tail.object).unwrap();
    assert_eq!(tail_manifest.chunks.len(), 3);
    assert_eq!(tail_manifest.chunks[0].byte_len, 512);
    assert_eq!(tail_manifest.chunks[1].byte_len, 512);
    assert_eq!(tail_manifest.chunks[2].byte_len, 7);
}

#[test]
fn empty_stream_fault_after_its_single_chunk_then_retry_matches_byte_entry() {
    let scratch = Scratch::new("empty-fault");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository.clone());

    // The empty object is one logical zero-length chunk, so AfterChunk(1) is
    // the boundary that fires for it and must leave no visible object.
    let error = engine
        .publish_stream_with_fault(
            "empty-crash",
            Cursor::new(Vec::<u8>::new()),
            512,
            FormatVersion::V2,
            PublishFault::AfterChunk(1),
        )
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::PublicationInterrupted);
    assert!(repository.list_objects().unwrap().is_empty());
    assert_eq!(repository.scan_chunk_files().unwrap().len(), 1);

    let retry = engine
        .publish_stream(
            "empty-crash",
            Cursor::new(Vec::<u8>::new()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let anchor = Engine::new(Repository::create(scratch.path("anchor")).unwrap())
        .publish_bytes("empty-byte", &[], 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(retry.object, anchor.object);
    assert_eq!(retry.chunks, 1);
    assert_eq!(retry.chunks_reused, 1);
    assert_eq!(retry.chunks_written, 0);
    assert!(repository.object_exists(retry.object));
}

/// Reader that fails after delivering `fail_at` bytes, possibly mid-block.
struct FailingPrefixReader<'a> {
    data: &'a [u8],
    pos: usize,
    fail_at: usize,
}

impl Read for FailingPrefixReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.fail_at {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "synthetic mid-stream read failure",
            ));
        }
        let end = self.fail_at.min(self.data.len());
        let available = &self.data[self.pos..end];
        let count = available.len().min(buf.len());
        buf[..count].copy_from_slice(&available[..count]);
        self.pos += count;
        Ok(count)
    }
}

#[test]
fn mid_stream_read_error_hides_object_and_retry_reuses_blocks() {
    let scratch = Scratch::new("read-error");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let bytes = patterned_bytes(2100);
    let chunk_size = 512u32;
    // Two complete blocks (1024 bytes) plus 37 bytes of the third block before
    // the reader fails.  The partial block must not be published.
    let fail_at = 2 * chunk_size as usize + 37;

    let error = Engine::new(repository.clone())
        .publish_stream(
            "stream-read-fail",
            FailingPrefixReader {
                data: &bytes,
                pos: 0,
                fail_at,
            },
            chunk_size,
            FormatVersion::V2,
        )
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::Io);

    assert!(repository.list_objects().unwrap().is_empty());
    assert_eq!(
        repository.read_receipt("stream-read-fail").unwrap(),
        None,
        "failed stream must not write a receipt"
    );
    assert_eq!(repository.scan_chunk_files().unwrap().len(), 2);

    // Retry with a fresh, complete stream under the same request id.
    let receipt = Engine::new(repository.clone())
        .publish_stream(
            "stream-read-fail",
            Cursor::new(bytes.clone()),
            chunk_size,
            FormatVersion::V2,
        )
        .unwrap();
    let anchor = Engine::new(Repository::create(scratch.path("anchor")).unwrap())
        .publish_bytes("anchor", &bytes, chunk_size, FormatVersion::V2)
        .unwrap();
    assert_eq!(receipt.object, anchor.object);
    assert_eq!(
        receipt.chunks_reused, 2,
        "the two complete blocks are verified and reused"
    );
    assert_eq!(
        receipt.chunks_written, 3,
        "remaining three blocks are written"
    );
    assert_eq!(
        repository.read_receipt("stream-read-fail").unwrap(),
        Some(receipt.object)
    );

    let response = Engine::new(repository)
        .read_range(receipt.object, 400, 1300)
        .unwrap();
    assert_eq!(response.bytes, bytes[400..1700]);
    response.verify().unwrap();
}

#[test]
fn injected_chunk_fault_survives_process_restart_and_reuses_blocks() {
    let scratch = Scratch::new("stream-restart");
    let repository_path = scratch.path("repo");
    let bytes = patterned_bytes(2100);

    {
        let repository = Repository::create(&repository_path).unwrap();
        let engine = Engine::new(repository.clone());
        let error = engine
            .publish_stream_with_fault(
                "stream-crash",
                Cursor::new(bytes.clone()),
                512,
                FormatVersion::V2,
                PublishFault::AfterChunk(2),
            )
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::PublicationInterrupted);
        assert!(repository.list_objects().unwrap().is_empty());
        assert_eq!(repository.scan_chunk_files().unwrap().len(), 2);
        // Engine and repository are dropped at the end of this block, simulating
        // process exit.  All durability came from fsynced chunk files.
    }

    // A new process opens the same repository and retries the non-rewindable
    // source from its beginning (a fresh reader over the same bytes).
    let reopened = Repository::open(&repository_path).unwrap();
    let retry = Engine::new(reopened.clone())
        .publish_stream(
            "stream-crash",
            Cursor::new(bytes.clone()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let anchor = Engine::new(Repository::create(scratch.path("anchor")).unwrap())
        .publish_bytes("anchor", &bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(retry.object, anchor.object);
    assert_eq!(retry.chunks_reused, 2);
    assert_eq!(retry.chunks_written, 3);
    assert!(reopened.object_exists(retry.object));

    let response = Engine::new(reopened)
        .read_range(retry.object, 0, 2100)
        .unwrap();
    assert_eq!(response.bytes, bytes);
    response.verify().unwrap();
}

#[test]
fn before_manifest_rename_stream_fault_retry_is_idempotent() {
    let scratch = Scratch::new("stream-manifest-fault");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository.clone());
    let bytes = patterned_bytes(1500);

    let error = engine
        .publish_stream_with_fault(
            "stream-rename",
            Cursor::new(bytes.clone()),
            512,
            FormatVersion::V2,
            PublishFault::BeforeManifestRename,
        )
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::PublicationInterrupted);
    assert!(repository.list_objects().unwrap().is_empty());
    assert_eq!(repository.scan_chunk_files().unwrap().len(), 3);
    assert_eq!(repository.read_receipt("stream-rename").unwrap(), None);

    let retry = engine
        .publish_stream(
            "stream-rename",
            Cursor::new(bytes.clone()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    assert_eq!(
        retry.object,
        Engine::new(Repository::create(scratch.path("anchor")).unwrap())
            .publish_bytes("anchor", &bytes, 512, FormatVersion::V2)
            .unwrap()
            .object
    );
    assert_eq!(retry.chunks_written, 0);
    assert_eq!(retry.chunks_reused, 3);
    assert!(!retry.already_published);

    let replay = engine
        .publish_stream("stream-rename", Cursor::new(bytes), 512, FormatVersion::V2)
        .unwrap();
    assert!(replay.already_published);
    assert_eq!(replay.object, retry.object);
    assert_eq!(replay.chunks_reused, 3);
}

#[test]
fn stream_request_id_is_bound_to_full_identity() {
    let scratch = Scratch::new("stream-idempotency");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository);

    let first = engine
        .publish_stream(
            "same-stream",
            Cursor::new(patterned_bytes(900)),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let retry = engine
        .publish_stream(
            "same-stream",
            Cursor::new(patterned_bytes(900)),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    assert_eq!(retry.object, first.object);
    assert!(retry.already_published);

    let conflict = engine
        .publish_stream(
            "same-stream",
            Cursor::new(patterned_bytes(901)),
            512,
            FormatVersion::V2,
        )
        .unwrap_err();
    assert_eq!(conflict.kind, ErrorKind::AlreadyExists);
}

#[test]
fn publisher_read_buffers_never_exceed_one_fixed_block() {
    struct RecordingReader<R> {
        inner: R,
        max_buffer_len: usize,
    }

    impl<R: Read> Read for RecordingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.max_buffer_len = self.max_buffer_len.max(buf.len());
            self.inner.read(buf)
        }
    }

    let scratch = Scratch::new("bounded-buffer");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let mut reader = RecordingReader {
        inner: Cursor::new(vec![0x6b_u8; 4096]),
        max_buffer_len: 0,
    };
    let receipt = Engine::new(repository)
        .publish_stream("bounded", &mut reader, 512, FormatVersion::V2)
        .unwrap();
    assert!(
        reader.max_buffer_len <= 512,
        "publisher issued a read for {} bytes, larger than one fixed block",
        reader.max_buffer_len
    );
    assert_eq!(receipt.chunks, 8);
}

#[test]
fn large_stream_accumulator_matches_canonical_identity() {
    let scratch = Scratch::new("large-stream");
    // 256 KiB over 512-byte blocks: 512 leaves, well past the small-shape
    // matrix and the accumulator unit tests, while keeping fsync volume modest.
    let bytes = patterned_bytes(256 * 1024);
    let repository = Repository::create(scratch.path("stream-repo")).unwrap();
    let receipt = Engine::new(repository.clone())
        .publish_stream("large", Cursor::new(bytes.clone()), 512, FormatVersion::V2)
        .unwrap();
    let anchor = Engine::new(Repository::create(scratch.path("byte-repo")).unwrap())
        .publish_bytes("large-byte", &bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(receipt.object, anchor.object);
    assert_eq!(receipt.chunks, 512);

    let response = Engine::new(repository)
        .read_range(receipt.object, 100_003, 4096)
        .unwrap();
    assert_eq!(response.bytes, bytes[100_003..104_099]);
    response.verify().unwrap();
}

#[test]
fn free_function_and_repository_delegate_share_identity() {
    let scratch = Scratch::new("entry-points");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let bytes = patterned_bytes(1234);

    let via_free = proofpack::publish_stream(
        &repository,
        "free",
        Cursor::new(bytes.clone()),
        512,
        FormatVersion::V2,
    )
    .unwrap();
    let via_repository = repository
        .publish_stream(
            "repo-delegate",
            Cursor::new(bytes.clone()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let via_engine = Engine::new(repository.clone())
        .publish_stream(
            "engine-entry",
            Cursor::new(bytes.clone()),
            512,
            FormatVersion::V2,
        )
        .unwrap();
    let anchor = Engine::new(Repository::create(scratch.path("anchor")).unwrap())
        .publish_bytes("anchor", &bytes, 512, FormatVersion::V2)
        .unwrap();

    assert_eq!(via_free.object, anchor.object);
    assert_eq!(via_repository.object, anchor.object);
    assert_eq!(via_engine.object, anchor.object);
}

#[test]
fn cli_publish_stream_file_range_and_verify() {
    let scratch = Scratch::new("cli-file");
    let repository = scratch.path("repo");
    Repository::create(&repository).unwrap();
    let input = scratch.path("object.bin");
    let bytes = patterned_bytes(3333);
    fs::write(&input, &bytes).unwrap();

    let output = Command::new(cargo_bin())
        .args([
            "publish-stream",
            repository.to_str().unwrap(),
            input.to_str().unwrap(),
            "512",
            "v2",
            "cli-file-id",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "publish-stream failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let object = parse_object(&output.stdout);

    let anchor_repo = Repository::create(scratch.path("anchor")).unwrap();
    let anchor = Engine::new(anchor_repo)
        .publish_bytes("anchor", &bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(object, anchor.object);

    let data_out = scratch.path("range.bin");
    let proof_out = scratch.path("range.proof");
    let range = Command::new(cargo_bin())
        .args([
            "range",
            repository.to_str().unwrap(),
            &object.to_string(),
            "100",
            "1000",
            data_out.to_str().unwrap(),
            proof_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        range.status.success(),
        "range failed: {}",
        String::from_utf8_lossy(&range.stderr)
    );

    let verified_out = scratch.path("verified.bin");
    let verify = Command::new(cargo_bin())
        .args([
            "verify",
            proof_out.to_str().unwrap(),
            verified_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    assert_eq!(fs::read(&verified_out).unwrap(), bytes[100..1100]);
    assert_eq!(fs::read(&data_out).unwrap(), bytes[100..1100]);
}

#[test]
fn cli_publish_stream_reads_stdin_and_honors_fault_flag_then_retry() {
    let scratch = Scratch::new("cli-stdin-fault");
    let bytes = patterned_bytes(2500);

    // stdin path (`-`) is the non-rewindable stream entry.
    let stdin_repo = scratch.path("stdin-repo");
    Repository::create(&stdin_repo).unwrap();
    let mut child = Command::new(cargo_bin())
        .args([
            "publish-stream",
            stdin_repo.to_str().unwrap(),
            "-",
            "512",
            "v2",
            "cli-stdin-id",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&bytes).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "stdin publish failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdin_object = parse_object(&output.stdout);
    let anchor = Engine::new(Repository::create(scratch.path("stdin-anchor")).unwrap())
        .publish_bytes("anchor", &bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(stdin_object, anchor.object);

    // Fault flag through the CLI leaves no visible object; a normal retry with
    // the same request id reuses the two durable blocks and converges.
    let fault_repo = scratch.path("fault-repo");
    Repository::create(&fault_repo).unwrap();
    let input = scratch.path("fault-object.bin");
    let fault_bytes = patterned_bytes(3333);
    fs::write(&input, &fault_bytes).unwrap();

    let failed = Command::new(cargo_bin())
        .args([
            "publish-stream",
            fault_repo.to_str().unwrap(),
            input.to_str().unwrap(),
            "512",
            "v2",
            "cli-fault-id",
            "--fault=after-chunk=2",
        ])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    let reopened = Repository::open(&fault_repo).unwrap();
    assert!(reopened.list_objects().unwrap().is_empty());
    assert_eq!(reopened.scan_chunk_files().unwrap().len(), 2);

    let retried = Command::new(cargo_bin())
        .args([
            "publish-stream",
            fault_repo.to_str().unwrap(),
            input.to_str().unwrap(),
            "512",
            "v2",
            "cli-fault-id",
        ])
        .output()
        .unwrap();
    assert!(
        retried.status.success(),
        "cli retry failed: {}",
        String::from_utf8_lossy(&retried.stderr)
    );
    let retried_object = parse_object(&retried.stdout);
    let fault_anchor = Engine::new(Repository::create(scratch.path("fault-anchor")).unwrap())
        .publish_bytes("anchor", &fault_bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(retried_object, fault_anchor.object);
}
