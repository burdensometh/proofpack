use proofpack::format::FormatVersion;
use proofpack::store::PublishFault;
use proofpack::{Engine, ErrorKind, Repository};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn scratch(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "proofpack-failure-{name}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn every_chunk_boundary_is_recoverable() {
    let bytes: Vec<u8> = (0..2100).map(|index| (index % 241) as u8).collect();
    for boundary in 1..=5 {
        let root = scratch(&boundary.to_string());
        let repository = Repository::create(&root).unwrap();
        let engine = Engine::new(repository.clone());
        let error = engine
            .publish_bytes_with_fault(
                "fault",
                &bytes,
                512,
                FormatVersion::V2,
                PublishFault::AfterChunk(boundary),
            )
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::PublicationInterrupted);
        assert!(repository.list_objects().unwrap().is_empty());
        let recovered = engine
            .publish_bytes("recovery", &bytes, 512, FormatVersion::V2)
            .unwrap();
        assert!(repository.object_exists(recovered.object));
        let response = engine.read_range(recovered.object, 400, 1300).unwrap();
        assert_eq!(response.bytes, bytes[400..1700]);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn missing_primary_chunk_can_use_verified_mirror() {
    let root = scratch("fallback");
    let primary = Repository::create(root.join("primary")).unwrap();
    let mirror = Repository::create(root.join("mirror")).unwrap();
    let bytes: Vec<u8> = (0..1800).map(|index| (index % 199) as u8).collect();
    let object = Engine::new(primary.clone())
        .publish_bytes("p", &bytes, 512, FormatVersion::V2)
        .unwrap()
        .object;
    Engine::new(mirror.clone())
        .publish_bytes("m", &bytes, 512, FormatVersion::V2)
        .unwrap();
    let manifest = primary.load_manifest(object).unwrap();
    fs::remove_file(
        primary
            .layout()
            .chunk_path(manifest.chunks[1].content_digest),
    )
    .unwrap();
    let response = Engine::new(primary)
        .read_with_mirror(&mirror, object, 500, 600)
        .unwrap();
    assert_eq!(response.source, proofpack::service::ReadSource::Mirror);
    assert_eq!(response.response.bytes, bytes[500..1100]);
    response.response.verify().unwrap();
    fs::remove_dir_all(root).unwrap();
}
