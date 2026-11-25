use proofpack::format::{decode_proof, encode_proof, FormatVersion, Manifest};
use proofpack::proof::{build_range_proof, merge_adjacent, verify_range_proof};
use proofpack::store::PublishFault;
use proofpack::{AuditIssueKind, Digest, Engine, ErrorKind, Repository};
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
        let root =
            std::env::temp_dir().join(format!("proofpack-{name}-{}-{nonce}", std::process::id()));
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

#[test]
fn publish_reopen_unaligned_range_and_independent_verify() {
    let scratch = Scratch::new("range");
    let bytes = patterned_bytes(4096 + 137);
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let receipt = Engine::new(repository.clone())
        .publish_bytes("request-1", &bytes, 512, FormatVersion::V2)
        .unwrap();
    drop(repository);

    let reopened = Repository::open(scratch.path("repo")).unwrap();
    let response = Engine::new(reopened)
        .read_range(receipt.object, 509, 1029)
        .unwrap();
    assert_eq!(response.bytes, bytes[509..1538]);

    let transport = encode_proof(&response.proof).unwrap();
    let decoded = decode_proof(&transport).unwrap();
    let verified = verify_range_proof(&decoded).unwrap();
    assert_eq!(verified.bytes, bytes[509..1538]);
    assert_eq!(verified.object, receipt.object);
}

#[test]
fn adjacent_proofs_share_a_chunk_without_duplicating_output() {
    let chunks = vec![vec![b'a'; 512], vec![b'b'; 512], vec![b'c'; 31]];
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let left = build_range_proof(&manifest, &chunks, 500, 20).unwrap();
    let right = build_range_proof(&manifest, &chunks, 520, 510).unwrap();
    let merged = merge_adjacent(&left, &right).unwrap();
    let verified = verify_range_proof(&merged).unwrap();
    let mut all = chunks.concat();
    all.truncate(manifest.object_len as usize);
    assert_eq!(verified.bytes, all[500..1030]);
    assert_eq!(merged.chunks.len(), 3);
    assert!(merged.witnesses.len() <= left.witnesses.len() + right.witnesses.len());
}

#[test]
fn interrupted_publication_never_exposes_a_manifest() {
    let scratch = Scratch::new("interrupted");
    let bytes = patterned_bytes(1500);
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository.clone());
    let error = engine
        .publish_bytes_with_fault(
            "crash",
            &bytes,
            512,
            FormatVersion::V2,
            PublishFault::BeforeManifestRename,
        )
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::PublicationInterrupted);
    assert!(repository.list_objects().unwrap().is_empty());
    assert!(!repository.scan_chunk_files().unwrap().is_empty());

    let receipt = engine
        .publish_bytes("retry", &bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(receipt.chunks_written, 0);
    assert_eq!(receipt.chunks_reused, 3);
    assert!(repository.object_exists(receipt.object));
}

#[test]
fn mirror_audit_distinguishes_missing_and_corrupt_chunks() {
    let scratch = Scratch::new("mirror");
    let bytes = patterned_bytes(1700);
    let primary = Repository::create(scratch.path("primary")).unwrap();
    let mirror = Repository::create(scratch.path("mirror")).unwrap();
    let primary_receipt = Engine::new(primary.clone())
        .publish_bytes("p", &bytes, 512, FormatVersion::V2)
        .unwrap();
    let mirror_receipt = Engine::new(mirror.clone())
        .publish_bytes("m", &bytes, 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(primary_receipt.object, mirror_receipt.object);
    assert!(Engine::new(primary.clone())
        .audit_mirror(primary_receipt.object, &mirror)
        .unwrap()
        .is_healthy());

    let manifest = primary.load_manifest(primary_receipt.object).unwrap();
    let missing_path = mirror
        .layout()
        .chunk_path(manifest.chunks[1].content_digest);
    fs::remove_file(&missing_path).unwrap();
    let corrupt_path = mirror
        .layout()
        .chunk_path(manifest.chunks[2].content_digest);
    let mut corrupt = fs::read(&corrupt_path).unwrap();
    corrupt[0] ^= 0x80;
    fs::write(&corrupt_path, corrupt).unwrap();

    let report = Engine::new(primary)
        .audit_mirror(primary_receipt.object, &mirror)
        .unwrap();
    assert!(!report.is_healthy());
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.kind == AuditIssueKind::MissingChunk && issue.chunk_index == Some(1)));
    assert!(report
        .issues
        .iter()
        .any(|issue| issue.kind == AuditIssueKind::CorruptChunk && issue.chunk_index == Some(2)));
}

#[test]
fn v1_material_keeps_legacy_tree_meaning() {
    let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 7]];
    let v1 = Manifest::from_chunks(FormatVersion::V1, 512, &chunks).unwrap();
    let v2 = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    assert_ne!(v1.root, v2.root);
    let proof = build_range_proof(&v1, &chunks, 513, 515).unwrap();
    let envelope = encode_proof(&proof).unwrap();
    let decoded = decode_proof(&envelope).unwrap();
    assert_eq!(decoded.version, FormatVersion::V1);
    assert_eq!(verify_range_proof(&decoded).unwrap().object.root, v1.root);
}

#[test]
fn request_id_is_bound_to_full_object_identity() {
    let scratch = Scratch::new("idempotency");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository);
    let first = engine
        .publish_bytes("same", &patterned_bytes(900), 512, FormatVersion::V2)
        .unwrap();
    let retry = engine
        .publish_bytes("same", &patterned_bytes(900), 512, FormatVersion::V2)
        .unwrap();
    assert_eq!(retry.object, first.object);
    assert!(retry.already_published);
    let error = engine
        .publish_bytes("same", &patterned_bytes(901), 512, FormatVersion::V2)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AlreadyExists);
}

#[test]
fn content_digest_is_standard_sha256_reference() {
    assert_eq!(
        Digest::hash(b"abc").to_string(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
