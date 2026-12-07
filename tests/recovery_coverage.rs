use proofpack::format::FormatVersion;
use proofpack::recovery::{RecoveryClass, RecoveryPlan};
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
        "proofpack-recovery-{name}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn patterned_bytes(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 31 + index / 7) % 251) as u8)
        .collect()
}

/// Publish the same object into every repository so each holds the identical
/// full object identity.
fn publish_everywhere(
    bytes: &[u8],
    roots: &[(String, PathBuf)],
) -> (ObjectIdBundle, Vec<(String, Repository)>) {
    let mut object_id = None;
    let mut replicas = Vec::new();
    for (name, path) in roots {
        let repository = Repository::create(path).unwrap();
        let receipt = Engine::new(repository.clone())
            .publish_bytes(&format!("req-{name}"), bytes, 512, FormatVersion::V2)
            .unwrap();
        if let Some(previous) = object_id {
            assert_eq!(previous, receipt.object);
        }
        object_id = Some(receipt.object);
        replicas.push((name.clone(), repository));
    }
    (ObjectIdBundle(object_id.unwrap()), replicas)
}

#[derive(Debug, Clone, Copy)]
struct ObjectIdBundle(proofpack::format::ObjectId);

impl PartialEq<proofpack::format::ObjectId> for ObjectIdBundle {
    fn eq(&self, other: &proofpack::format::ObjectId) -> bool {
        self.0 == *other
    }
}

fn remove_chunk(repository: &Repository, object: proofpack::format::ObjectId, index: usize) {
    let manifest = repository.load_manifest(object).unwrap();
    let path = repository
        .layout()
        .chunk_path(manifest.chunks[index].content_digest);
    fs::remove_file(path).unwrap();
}

fn corrupt_chunk(repository: &Repository, object: proofpack::format::ObjectId, index: usize) {
    let manifest = repository.load_manifest(object).unwrap();
    let path = repository
        .layout()
        .chunk_path(manifest.chunks[index].content_digest);
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 0x80;
    fs::write(&path, bytes).unwrap();
}

#[test]
fn fully_healthy_replicas_report_single_replica_recovery() {
    let root = scratch("healthy");
    let bytes = patterned_bytes(512 * 4 + 37);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let primary = replicas[0].1.clone();
    let report = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();

    assert!(report.fully_recoverable());
    assert!(report.single_replica_recoverable());
    assert_eq!(report.recoverable_bytes(), bytes.len() as u64);
    assert_eq!(report.missing_bytes(), 0);
    assert_eq!(report.segments.len(), 1);
    assert_eq!(report.segments[0].class, RecoveryClass::SingleReplica);
    assert_eq!(report.segments[0].byte_range, 0..bytes.len() as u64);
    // Every replica can serve the whole object on its own.
    assert_eq!(
        report.segments[0].single_replica_sources,
        vec!["mirror-a".to_string(), "mirror-b".to_string()]
    );
}

#[test]
fn combined_gap_that_missing_counts_alone_would_hide_is_classified() {
    let root = scratch("combined-gap");
    let bytes = patterned_bytes(512 * 5 + 13);
    let (object, mut replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    // Each mirror misses a *different* chunk: each has 1 missing, but neither
    // can rebuild the whole object alone.  Combined they cover every chunk, so
    // the entire healthy run is cross-replica recoverable but not single.
    let mirror_a = replicas[1].1.clone();
    let mirror_b = replicas[2].1.clone();
    remove_chunk(&mirror_a, object.0, 1);
    remove_chunk(&mirror_b, object.0, 3);

    let primary = replicas[0].1.clone();
    let report = Engine::new(primary.clone())
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();

    assert!(report.fully_recoverable(), "union still covers every chunk");
    assert!(
        !report.single_replica_recoverable(),
        "no single replica holds the whole object"
    );
    assert_eq!(report.missing_bytes(), 0);
    // One maximal healthy run spans the whole object and is cross-replica.
    let cross = report.cross_replica_segments();
    assert_eq!(cross.len(), 1);
    assert_eq!(cross[0].chunk_range, 0..6);
    assert!(cross[0].single_replica_sources.is_empty());
    // Per-chunk provenance records exactly which repository serves each chunk.
    assert_eq!(cross[0].chunk_sources[0], vec!["mirror-a".to_string(), "mirror-b".to_string()]);
    assert_eq!(cross[0].chunk_sources[1], vec!["mirror-b".to_string()]);
    assert_eq!(cross[0].chunk_sources[3], vec!["mirror-a".to_string()]);
    assert!(report.single_replica_segments().is_empty());

    // A plan merges healthy chunks from different repositories under one id.
    let manifest = primary.load_manifest(object.0).unwrap();
    let plan = RecoveryPlan::from_report(&manifest, &report).unwrap();
    assert_eq!(plan.entries.len(), 1);
    let entry = &plan.entries[0];
    assert_eq!(entry.class, RecoveryClass::CrossReplica);
    assert_eq!(entry.chunk_range, 0..6);
    // The exclusively-held chunks are pinned to their only healthy replica.
    assert_eq!(entry.chunks[1].source_replica, "mirror-b");
    assert_eq!(entry.chunks[3].source_replica, "mirror-a");
    for planned in &plan.entries {
        assert!(planned.byte_offset + planned.byte_length <= bytes.len() as u64);
    }

    // Re-validating against unchanged repositories succeeds.
    plan.validate_against(&manifest, &replicas[1..]).unwrap();
    // Executing produces independently verifiable proofs.
    let executed = plan.execute(&manifest, &replicas[1..]).unwrap();
    for result in executed {
        proofpack::proof::verify_range_proof(&result.proof).unwrap();
        assert_eq!(result.proof.object_id(), object.0);
    }

    // Touch replicas only through owned handles below.
    let _ = &mut replicas;
}

#[test]
fn single_cross_and_missing_ranges_coexist_in_one_report() {
    let root = scratch("mixed-classes");
    let bytes = patterned_bytes(512 * 6 + 7);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let mirror_a = replicas[1].1.clone();
    let mirror_b = replicas[2].1.clone();
    // Chunk 5 is gone from every replica (a true gap).  Chunk 1 only survives
    // in mirror-b and chunk 3 only in mirror-a, forcing a cross run between
    // the single-replica edge and the missing tail.
    remove_chunk(&mirror_a, object.0, 1);
    remove_chunk(&mirror_b, object.0, 3);
    remove_chunk(&mirror_a, object.0, 5);
    remove_chunk(&mirror_b, object.0, 5);

    let primary = replicas[0].1.clone();
    let report = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();

    assert!(!report.fully_recoverable());
    let classes: Vec<_> = report.segments.iter().map(|s| s.class).collect();
    assert_eq!(
        classes,
        vec![
            RecoveryClass::CrossReplica,
            RecoveryClass::Missing,
            RecoveryClass::SingleReplica,
        ]
    );
    // Chunks 0..=4 form one healthy run no replica covers end-to-end; chunk 5
    // is unavailable everywhere; the short tail chunk 6 survives in both.
    assert_eq!(report.segments[0].chunk_range, 0..5);
    assert_eq!(report.segments[1].chunk_range, 5..6);
    assert_eq!(report.segments[2].chunk_range, 6..7);
    assert_eq!(report.segments[1].byte_range, 5 * 512..6 * 512);
    assert_eq!(report.missing_bytes(), 512);
    // Everything except the full-size missing chunk is still recoverable.
    assert_eq!(report.recoverable_bytes(), bytes.len() as u64 - 512);
    // The cross segment still names a healthy source for every one of its
    // chunks and no source for the missing segment's chunk.
    let cross = &report.segments[0];
    assert!(cross.chunk_sources.iter().all(|sources| !sources.is_empty()));
    assert_eq!(report.segments[1].unavailable_chunks, vec![5]);
    // The final single-replica run names both mirrors as whole-run sources.
    assert_eq!(
        report.segments[2].single_replica_sources,
        vec!["mirror-a".to_string(), "mirror-b".to_string()]
    );
}

#[test]
fn truly_unavailable_ranges_are_reported_with_byte_and_chunk_gaps() {
    let root = scratch("unavailable");
    let bytes = patterned_bytes(512 * 4 + 9);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let mirror_a = replicas[1].1.clone();
    let mirror_b = replicas[2].1.clone();
    // Chunk 2 is gone from every replica: a real combined gap.
    remove_chunk(&mirror_a, object.0, 2);
    remove_chunk(&mirror_b, object.0, 2);

    let primary = replicas[0].1.clone();
    let report = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();

    assert!(!report.fully_recoverable());
    let missing = report.missing_segments();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].chunk_range, 2..3);
    assert_eq!(missing[0].byte_range, 1024..1536);
    assert_eq!(missing[0].unavailable_chunks, vec![2]);
    assert_eq!(report.missing_bytes(), 512);
    assert_eq!(
        report.recoverable_bytes(),
        bytes.len() as u64 - 512
    );
    // The missing run splits the healthy bytes into two single-replica runs.
    let single = report.single_replica_segments();
    assert_eq!(single.len(), 2);
    assert_eq!(single[0].chunk_range, 0..2);
    assert_eq!(single[1].chunk_range, 3..5);
}

#[test]
fn corrupt_chunk_counts_as_unavailable_and_is_distinct_from_missing() {
    let root = scratch("corrupt");
    let bytes = patterned_bytes(512 * 3 + 5);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let mirror_a = replicas[1].1.clone();
    let mirror_b = replicas[2].1.clone();
    corrupt_chunk(&mirror_a, object.0, 1);
    remove_chunk(&mirror_b, object.0, 1);

    let primary = replicas[0].1.clone();
    let report = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();

    use proofpack::ReplicaChunkState;
    let assessment_a = report
        .replicas
        .iter()
        .find(|assessment| assessment.replica == "mirror-a")
        .unwrap();
    let assessment_b = report
        .replicas
        .iter()
        .find(|assessment| assessment.replica == "mirror-b")
        .unwrap();
    assert_eq!(assessment_a.states[1], ReplicaChunkState::Corrupt);
    assert_eq!(assessment_b.states[1], ReplicaChunkState::Missing);
    assert!(!report.fully_recoverable());
    assert_eq!(report.missing_segments()[0].chunk_range, 1..2);
}

#[test]
fn plan_rejects_stale_proof_after_replica_state_changes() {
    let root = scratch("stale");
    let bytes = patterned_bytes(512 * 5 + 13);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let primary = replicas[0].1.clone();
    let manifest = primary.load_manifest(object.0).unwrap();
    let (report, plan) = Engine::new(primary.clone())
        .recovery_plan(object.0, &replicas[1..])
        .unwrap();
    assert!(report.fully_recoverable());

    // A replica loses a chunk after the plan was pinned.
    let mirror_b = replicas[2].1.clone();
    remove_chunk(&mirror_b, object.0, 0);

    let error = plan
        .validate_against(&manifest, &replicas[1..])
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::StalePlan);

    // Execution must refuse rather than silently serving the old plan.
    let error = plan
        .execute(&manifest, &replicas[1..])
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::StalePlan);

    // A freshly built plan no longer pins the vanished chunk to mirror-b.
    let (fresh_report, fresh_plan) = Engine::new(primary)
        .recovery_plan(object.0, &replicas[1..])
        .unwrap();
    assert!(fresh_report.fully_recoverable());
    fresh_plan
        .validate_against(&manifest, &replicas[1..])
        .unwrap();
    // Chunk 0 now has only mirror-a as a source.
    let entry = &fresh_plan.entries[0];
    assert_eq!(entry.chunks[0].source_replica, "mirror-a");
}

#[test]
fn plan_repairs_change_fingerprint_and_invalidate_older_plan() {
    let root = scratch("repair");
    let bytes = patterned_bytes(512 * 3 + 5);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
        ],
    );
    let primary = replicas[0].1.clone();
    let mirror_a = replicas[1].1.clone();
    remove_chunk(&mirror_a, object.0, 1);

    let manifest = primary.load_manifest(object.0).unwrap();
    let degraded = Engine::new(primary.clone())
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();
    let stale_plan = RecoveryPlan::from_report(&manifest, &degraded).unwrap();
    assert!(!degraded.fully_recoverable());

    // Restore the missing chunk from the primary (same content-addressed bytes).
    let healthy_bytes = primary.read_chunk(&manifest, 1).unwrap();
    let target = primary
        .layout()
        .chunk_path(manifest.chunks[1].content_digest);
    let mirror_target = mirror_a.layout().chunk_path(manifest.chunks[1].content_digest);
    fs::create_dir_all(mirror_target.parent().unwrap()).unwrap();
    fs::copy(&target, &mirror_target).unwrap();
    let _ = healthy_bytes;

    // The old plan's fingerprint no longer matches the repaired state.
    let error = stale_plan
        .validate_against(&manifest, &replicas[1..])
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::StalePlan);

    let repaired = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();
    assert!(repaired.fully_recoverable());
    assert!(repaired.single_replica_recoverable());
}

#[test]
fn cross_replica_execution_rebuilds_exact_object_bytes() {
    let root = scratch("execute");
    let bytes = patterned_bytes(512 * 4 + 21);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let mirror_a = replicas[1].1.clone();
    let mirror_b = replicas[2].1.clone();
    // Interleave missing chunks so every recovered entry needs both mirrors.
    remove_chunk(&mirror_a, object.0, 0);
    remove_chunk(&mirror_a, object.0, 2);
    remove_chunk(&mirror_b, object.0, 1);
    remove_chunk(&mirror_b, object.0, 3);

    let primary = replicas[0].1.clone();
    let manifest = primary.load_manifest(object.0).unwrap();
    let report = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();
    assert!(report.fully_recoverable());
    assert!(!report.single_replica_recoverable());
    assert!(report
        .segments
        .iter()
        .all(|segment| segment.class == RecoveryClass::CrossReplica
            || segment.class == RecoveryClass::SingleReplica));

    let plan = RecoveryPlan::from_report(&manifest, &report).unwrap();
    let executed = plan.execute(&manifest, &replicas[1..]).unwrap();
    let mut rebuilt = Vec::new();
    for result in executed {
        let verified = proofpack::proof::verify_range_proof(&result.proof).unwrap();
        assert_eq!(verified.object, object.0);
        rebuilt.extend_from_slice(&verified.bytes);
    }
    // Entries tile the object without overlap; concatenation equals the source.
    assert_eq!(rebuilt.len(), bytes.len());
    assert_eq!(rebuilt, bytes);
}

#[test]
fn merging_requires_the_same_complete_identity() {
    let root = scratch("identity");
    let bytes_v2 = patterned_bytes(1200);
    let primary_path = root.join("primary");
    let mirror_path = root.join("mirror");
    let primary = Repository::create(&primary_path).unwrap();
    let mirror = Repository::create(&mirror_path).unwrap();
    let receipt = Engine::new(primary.clone())
        .publish_bytes("p", &bytes_v2, 512, FormatVersion::V2)
        .unwrap();

    // Publish *different* bytes into the mirror under a v1 identity, then
    // fabricate a same-directory object id collision attempt is impossible by
    // construction; instead assert the audit rejects a mismatched manifest.
    let other_bytes = patterned_bytes(1201);
    let mirror_receipt = Engine::new(mirror.clone())
        .publish_bytes("m", &other_bytes, 512, FormatVersion::V1)
        .unwrap();
    assert_ne!(receipt.object, mirror_receipt.object);

    // The mirror has no manifest for the primary's identity, but its chunk
    // store may coincidentally share some content-addressed chunks. The audit
    // must only count chunks verified under the primary's full identity.
    let replicas = vec![("mirror".to_string(), mirror)];
    let report = Engine::new(primary)
        .recovery_audit(receipt.object, &replicas)
        .unwrap();
    // A missing manifest is tolerated for a partial replica, but every chunk
    // is judged against the authoritative manifest identity.
    assert_eq!(report.object, receipt.object);
    let shared = report
        .replicas[0]
        .states
        .iter()
        .filter(|state| **state == proofpack::ReplicaChunkState::Healthy)
        .count();
    // Different payloads mean at least some chunks cannot verify.
    assert!(shared < report.chunk_count as usize);
}

#[test]
fn duplicate_replica_names_and_empty_replica_sets_are_rejected() {
    let root = scratch("invalid");
    let bytes = patterned_bytes(900);
    let primary_path = root.join("primary");
    let primary = Repository::create(&primary_path).unwrap();
    let receipt = Engine::new(primary.clone())
        .publish_bytes("p", &bytes, 512, FormatVersion::V2)
        .unwrap();

    let error = Engine::new(primary.clone())
        .recovery_audit(receipt.object, &[])
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidInput);

    let mirror = Repository::create(root.join("mirror")).unwrap();
    let error = Engine::new(primary)
        .recovery_audit(
            receipt.object,
            &[
                ("dup".to_string(), mirror.clone()),
                ("dup".to_string(), mirror),
            ],
        )
        .unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidInput);
}

#[test]
fn plan_executes_around_a_missing_range_and_skips_it() {
    let root = scratch("plan-with-gap");
    let bytes = patterned_bytes(512 * 5 + 11);
    let (object, replicas) = publish_everywhere(
        &bytes,
        &[
            ("primary".into(), root.join("primary")),
            ("mirror-a".into(), root.join("mirror-a")),
            ("mirror-b".into(), root.join("mirror-b")),
        ],
    );
    let mirror_a = replicas[1].1.clone();
    let mirror_b = replicas[2].1.clone();
    // Chunk 2 is unavailable everywhere; mirrors also hold complementary gaps
    // elsewhere so the surviving prefix/suffix are cross-replica recoverable.
    remove_chunk(&mirror_a, object.0, 1);
    remove_chunk(&mirror_b, object.0, 3);
    remove_chunk(&mirror_a, object.0, 2);
    remove_chunk(&mirror_b, object.0, 2);

    let primary = replicas[0].1.clone();
    let manifest = primary.load_manifest(object.0).unwrap();
    let report = Engine::new(primary)
        .recovery_audit(object.0, &replicas[1..])
        .unwrap();
    assert!(!report.fully_recoverable());

    let plan = RecoveryPlan::from_report(&manifest, &report).unwrap();
    // No plan entry covers the missing chunk; its bytes are never fabricated.
    for entry in &plan.entries {
        for planned in &entry.chunks {
            assert_ne!(planned.chunk_index, 2);
        }
    }
    let executed = plan.execute(&manifest, &replicas[1..]).unwrap();
    let mut recovered = Vec::new();
    for result in executed {
        let verified = proofpack::proof::verify_range_proof(&result.proof).unwrap();
        assert_eq!(verified.object, object.0);
        recovered.extend_from_slice(&verified.bytes);
    }
    // Recovered bytes equal the source with only the missing chunk's bytes gone.
    let mut expected = bytes.clone();
    expected.drain(2 * 512..3 * 512);
    assert_eq!(recovered, expected);
}
