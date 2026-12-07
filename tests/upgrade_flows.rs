use proofpack::format::{decode_proof, encode_proof, FormatVersion};
use proofpack::proof::{build_range_proof, verify_range_proof};
use proofpack::store::PublishFault;
use proofpack::{Engine, ErrorKind, Repository};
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
fn upgrade_reuses_bytes_without_rewriting_v1_material() {
    let scratch = Scratch::new("upgrade-reuse");
    let bytes = patterned_bytes(1300 + 17);
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository.clone());
    let legacy = engine
        .publish_bytes("legacy", &bytes, 512, FormatVersion::V1)
        .unwrap();
    assert_eq!(legacy.object.version, FormatVersion::V1);

    let v1_manifest_path = repository.layout().manifest_path(legacy.object);
    let v1_manifest_before = fs::read(&v1_manifest_path).unwrap();
    let v1_receipt_path = repository.layout().receipt_path("legacy");
    let v1_receipt_before = fs::read(&v1_receipt_path).unwrap();

    let upgraded = engine
        .upgrade("upgrade", legacy.object, FormatVersion::V2)
        .unwrap();

    assert_eq!(upgraded.source, legacy.object);
    assert_eq!(upgraded.object.version, FormatVersion::V2);
    assert_ne!(upgraded.object, legacy.object);
    assert_eq!(upgraded.object.object_len, legacy.object.object_len);
    assert_eq!(upgraded.object.chunk_size, legacy.object.chunk_size);
    // Every byte already existed under its content digest: nothing is rewritten.
    assert_eq!(upgraded.chunks_written, 0);
    assert_eq!(upgraded.chunks_reused, 3);

    // v1 manifest and receipt are byte-for-byte untouched.
    assert_eq!(fs::read(&v1_manifest_path).unwrap(), v1_manifest_before);
    assert_eq!(fs::read(&v1_receipt_path).unwrap(), v1_receipt_before);
    assert_eq!(
        repository.read_receipt("legacy").unwrap(),
        Some(legacy.object)
    );
    assert_eq!(
        repository.read_receipt("upgrade").unwrap(),
        Some(upgraded.object)
    );
    assert!(repository.object_exists(legacy.object));
    assert!(repository.object_exists(upgraded.object));

    // Both identities independently read the same bytes.
    let legacy_response = engine.read_range(legacy.object, 501, 800).unwrap();
    let upgraded_response = engine.read_range(upgraded.object, 501, 800).unwrap();
    assert_eq!(legacy_response.bytes, bytes[501..1301]);
    assert_eq!(upgraded_response.bytes, bytes[501..1301]);
    assert_eq!(legacy_response.object, legacy.object);
    assert_eq!(upgraded_response.object, upgraded.object);
}

#[test]
fn upgraded_object_verifies_only_under_its_own_odd_tail_rule() {
    // Three chunks, the final one short: an odd tail exercises the unary node.
    let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 11]];
    let v1 = proofpack::Manifest::from_chunks(FormatVersion::V1, 512, &chunks).unwrap();
    let v2 = proofpack::Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    assert_ne!(v1.root, v2.root);

    let v1_proof = build_range_proof(&v1, &chunks, 513, 500).unwrap();
    let v2_proof = build_range_proof(&v2, &chunks, 513, 500).unwrap();
    let v1_bytes = verify_range_proof(&decode_proof(&encode_proof(&v1_proof).unwrap()).unwrap())
        .unwrap();
    let v2_bytes = verify_range_proof(&decode_proof(&encode_proof(&v2_proof).unwrap()).unwrap())
        .unwrap();
    assert_eq!(v1_bytes.bytes, chunks.concat()[513..1013]);
    assert_eq!(v2_bytes.bytes, chunks.concat()[513..1013]);

    // A v1 proof rebuilt against the v2 identity must fail: the identities differ
    // by version and by root, so neither can impersonate the other.
    let mut impersonating = v1_proof.clone();
    impersonating.version = FormatVersion::V2;
    impersonating.root = v2.root;
    assert!(verify_range_proof(&impersonating).is_err());
}

#[test]
fn interrupted_upgrade_leaves_no_visible_object_and_retry_is_identical() {
    let scratch = Scratch::new("upgrade-interrupted");
    let bytes = patterned_bytes(1500);
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository.clone());
    let legacy = engine
        .publish_bytes("legacy", &bytes, 512, FormatVersion::V1)
        .unwrap();
    let visible_before = repository.list_objects().unwrap();

    let error = engine
        .upgrade_with_fault(
            "upgrade",
            legacy.object,
            FormatVersion::V2,
            PublishFault::AfterChunk(2),
        )
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::PublicationInterrupted);
    assert_eq!(repository.list_objects().unwrap(), visible_before);
    assert_eq!(
        repository.read_receipt("upgrade").unwrap(),
        None,
        "an interrupted upgrade must not bind its request id"
    );

    let receipt = engine
        .upgrade("retry", legacy.object, FormatVersion::V2)
        .unwrap();
    assert_eq!(receipt.chunks_written, 0);
    assert_eq!(receipt.chunks_reused, 3);
    assert!(repository.object_exists(receipt.object));
    assert!(repository.object_exists(legacy.object));

    let response = engine.read_range(receipt.object, 400, 900).unwrap();
    assert_eq!(response.bytes, bytes[400..1300]);
}

#[test]
fn upgrade_is_idempotent_and_rejects_downgrade_to_same_identity() {
    let scratch = Scratch::new("upgrade-idempotent");
    let bytes = patterned_bytes(900);
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository);
    let legacy = engine
        .publish_bytes("legacy", &bytes, 512, FormatVersion::V1)
        .unwrap();
    let first = engine
        .upgrade("upgrade", legacy.object, FormatVersion::V2)
        .unwrap();
    let retry = engine
        .upgrade("upgrade", legacy.object, FormatVersion::V2)
        .unwrap();
    assert_eq!(retry.object, first.object);
    assert!(retry.already_published);

    // Re-identifying a v1 object as v1 would reproduce the source identity.
    assert!(engine
        .upgrade("same-version", legacy.object, FormatVersion::V1)
        .is_err());

    // A request id already bound to one destination cannot silently rebind to
    // a different upgrade target.
    let other = engine
        .publish_bytes("legacy-2", b"different bytes entirely", 512, FormatVersion::V1)
        .unwrap();
    let error = engine
        .upgrade("upgrade", other.object, FormatVersion::V2)
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::AlreadyExists);
}
