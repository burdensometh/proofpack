//! End-to-end, repository-level coverage of verifiable range diffs.
//!
//! These tests pin every guarantee the feature promises: fixed roots, unchanged
//! spans skipped through witnesses, separately reported tail additions and
//! deletions, `unknown` tiles when evidence is missing, rejection of digest
//! equality across different positions, and tamper detection by an independent
//! verifier that never opens a repository.

use proofpack::diff::{decode_diff, encode_diff, plan_diff, verify_diff, DiffStatus, Side};
use proofpack::format::{FormatVersion, Manifest};
use std::collections::BTreeMap;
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
            "proofpack-diff-{name}-{}-{nonce}",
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

fn full_chunk(pattern: u8) -> Vec<u8> {
    vec![pattern; 512]
}

fn map_of(chunks: &[Vec<u8>]) -> BTreeMap<u64, Vec<u8>> {
    chunks
        .iter()
        .enumerate()
        .map(|(index, bytes)| (index as u64, bytes.clone()))
        .collect()
}

#[test]
fn mid_object_change_is_localized_to_its_logical_range() {
    // Eight leaves; only leaf 3 changes.  Unchanged neighbours must collapse
    // into internal witness tiles instead of being returned byte by byte.
    let left_chunks: Vec<Vec<u8>> = (0..8).map(|i| full_chunk(b'a' + i)).collect();
    let mut right_chunks = left_chunks.clone();
    right_chunks[3] = full_chunk(b'Z');

    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();

    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();
    let verified = verify_diff(&envelope).unwrap();

    // Exactly one changed tile, and it covers precisely leaf 3.
    let changed: Vec<_> = verified
        .segments
        .iter()
        .filter(|segment| segment.status == DiffStatus::Changed)
        .collect();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].leaf_span(), 3..4);

    // Unchanged *subtree* tiles carry witnesses only (no raw bytes); an
    // unchanged leaf tile necessarily carries that leaf's bytes, which is the
    // finest Merkle granularity.  Assert subtree tiles are byte-free and that
    // most leaves are skipped without fetching their bytes.
    let mut leaf_level_tiles = 0u64;
    let mut subtree_tiles = 0u64;
    for segment in envelope.segments.iter() {
        if segment.status == DiffStatus::Unchanged {
            let span = segment.leaf_span();
            if span.end - span.start > 1 {
                subtree_tiles += 1;
                assert!(segment
                    .left
                    .as_ref()
                    .is_some_and(|evidence| evidence.leaf_bytes.is_none()));
                assert!(segment
                    .right
                    .as_ref()
                    .is_some_and(|evidence| evidence.leaf_bytes.is_none()));
            } else {
                leaf_level_tiles += 1;
            }
        }
    }
    // Eight leaves with a single mid change leave large unchanged subtrees;
    // the planner must collapse most of them rather than emit eight leaf tiles.
    assert!(subtree_tiles >= 1);
    assert!(leaf_level_tiles + subtree_tiles < 8);
    // The changed leaf is the only tile transporting raw bytes.
    let changed_envelope = envelope
        .segments
        .iter()
        .find(|segment| segment.status == DiffStatus::Changed)
        .unwrap();
    assert!(changed_envelope.left.as_ref().unwrap().leaf_bytes.is_some());
    assert!(changed_envelope
        .right
        .as_ref()
        .unwrap()
        .leaf_bytes
        .is_some());

    // Envelope round-trips and re-verifies independently.
    let encoded = encode_diff(&envelope).unwrap();
    let decoded = decode_diff(&encoded).unwrap();
    assert_eq!(decoded, envelope);
    assert!(verify_diff(&decoded).is_ok());
}

#[test]
fn tail_growth_is_reported_as_separate_added_segments() {
    let left_chunks: Vec<Vec<u8>> = (0..4).map(|i| full_chunk(b'a' + i)).collect();
    let mut right_chunks = left_chunks.clone();
    right_chunks.push(full_chunk(b'e'));
    right_chunks.push(full_chunk(b'f'));

    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();
    let verified = verify_diff(&envelope).unwrap();

    let added: Vec<_> = verified
        .segments
        .iter()
        .filter(|segment| segment.status == DiffStatus::Added)
        .collect();
    assert!(!added.is_empty());
    let added_start = added
        .iter()
        .map(|segment| segment.leaf_start)
        .min()
        .unwrap();
    let added_end = added.iter().map(|segment| segment.leaf_end).max().unwrap();
    assert_eq!(added_start, 4);
    assert_eq!(added_end, 6);
    // Added tiles anchor only to the right root.
    for segment in added {
        assert!(segment.left.is_none());
        assert!(segment.right.is_some());
    }
    assert!(verified
        .segments
        .iter()
        .all(|segment| segment.status != DiffStatus::Removed));
}

#[test]
fn tail_shrink_is_reported_as_separate_removed_segments() {
    let right_chunks: Vec<Vec<u8>> = (0..3).map(|i| full_chunk(b'a' + i)).collect();
    let mut left_chunks = right_chunks.clone();
    left_chunks.push(full_chunk(b'd'));
    left_chunks.push(full_chunk(b'e'));

    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();
    let verified = verify_diff(&envelope).unwrap();

    let removed: Vec<_> = verified
        .segments
        .iter()
        .filter(|segment| segment.status == DiffStatus::Removed)
        .collect();
    let removed_start = removed
        .iter()
        .map(|segment| segment.leaf_start)
        .min()
        .unwrap();
    let removed_end = removed
        .iter()
        .map(|segment| segment.leaf_end)
        .max()
        .unwrap();
    assert_eq!(removed_start, 3);
    assert_eq!(removed_end, 5);
    for segment in removed {
        assert!(segment.left.is_some());
        assert!(segment.right.is_none());
    }
}

#[test]
fn missing_chunk_bytes_degrade_to_unknown_without_guessing() {
    let left_chunks: Vec<Vec<u8>> = (0..6).map(|i| full_chunk(b'a' + i)).collect();
    let mut right_chunks = left_chunks.clone();
    right_chunks[2] = full_chunk(b'Z');

    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();

    // The right side cannot supply the changed chunk's bytes.
    let mut right_available = map_of(&right_chunks);
    right_available.remove(&2);

    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &right_available).unwrap();
    let verified = verify_diff(&envelope).unwrap();

    let unknown: Vec<_> = verified
        .segments
        .iter()
        .filter(|segment| segment.status == DiffStatus::Unknown)
        .collect();
    assert!(!unknown.is_empty());
    // The unknown tile covers leaf 2 and still carries the anchorable left side.
    let covering = unknown
        .iter()
        .find(|segment| segment.leaf_start <= 2 && segment.leaf_end > 2)
        .expect("leaf 2 is inside an unknown tile");
    assert!(covering.left.is_some());
    assert!(covering.right.is_none());

    // The verifier must not have labelled any unverifiable tile as changed.
    assert!(verified
        .segments
        .iter()
        .all(|segment| segment.status != DiffStatus::Changed || segment.leaf_start != 2));

    // Tiling still covers the full union of leaves.
    let total: u64 = verified
        .segments
        .iter()
        .map(|segment| segment.leaf_end - segment.leaf_start)
        .sum();
    assert_eq!(total, envelope.left_leaves.max(envelope.right_leaves));
}

#[test]
fn equal_digest_at_different_positions_is_not_treated_as_equal_range() {
    // Two leaves with identical raw bytes.  Under v2 the leaf digest binds the
    // position, so moving the content to another index changes the leaf digest
    // and the planner must not collapse the two positions as unchanged.
    let left_chunks = vec![full_chunk(b'x'), full_chunk(b'y'), full_chunk(b'z')];
    let right_chunks = vec![full_chunk(b'y'), full_chunk(b'x'), full_chunk(b'z')];

    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();
    verify_diff(&envelope).unwrap();

    // Leaves 0 and 1 swapped content: both must be changed, leaf 2 unchanged.
    let by_leaf = |index: u64| {
        envelope
            .segments
            .iter()
            .find(|segment| segment.leaf_start <= index && segment.leaf_end > index)
            .map(|segment| segment.status)
            .unwrap()
    };
    assert_eq!(by_leaf(0), DiffStatus::Changed);
    assert_eq!(by_leaf(1), DiffStatus::Changed);
    assert_eq!(by_leaf(2), DiffStatus::Unchanged);
}

#[test]
fn independent_verifier_rejects_tampered_digest_and_repinned_identity() {
    let left_chunks: Vec<Vec<u8>> = (0..4).map(|i| full_chunk(b'a' + i)).collect();
    let mut right_chunks = left_chunks.clone();
    right_chunks[1] = full_chunk(b'Q');
    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();
    let mut encoded = encode_diff(&envelope).unwrap();

    // Flip a hex character inside a digest field.  The envelope checksum or the
    // root reconstruction must reject it.
    let text = std::str::from_utf8_mut(&mut encoded).unwrap();
    let witness_at = text.find("witness=").expect("a witness line exists");
    let line_end = text[witness_at..].find('\n').unwrap() + witness_at;
    let line = &mut text[witness_at..line_end];
    let digest_start = line.rfind(',').unwrap() + 1;
    let original = line.as_bytes()[digest_start];
    let flipped = if original == b'a' { b'b' } else { b'a' };
    unsafe {
        line.as_bytes_mut()[digest_start] = flipped;
    }
    assert!(decode_diff(&encoded).is_err());

    // A correctly checksummed envelope that lies about a status is also rejected.
    let mut lying = envelope.clone();
    for segment in &mut lying.segments {
        if segment.status == DiffStatus::Changed {
            segment.status = DiffStatus::Unchanged;
        }
    }
    assert!(verify_diff(&lying).is_err());
}

#[test]
fn engine_diff_recovers_unknown_tiles_from_a_real_repository() {
    use proofpack::{Engine, Repository};
    let scratch = Scratch::new("engine");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let engine = Engine::new(repository.clone());

    let left_bytes: Vec<u8> = (0..(512 * 6)).map(|i| (i % 251) as u8).collect();
    let mut right_bytes = left_bytes.clone();
    for byte in right_bytes.iter_mut().take(512).skip(0) {
        *byte ^= 0x01;
    }
    let left_id = engine
        .publish_bytes("left", &left_bytes, 512, FormatVersion::V2)
        .unwrap()
        .object;
    let right_id = engine
        .publish_bytes("right", &right_bytes, 512, FormatVersion::V2)
        .unwrap()
        .object;

    let envelope = engine.diff_objects(left_id, right_id).unwrap();
    let verified = verify_diff(&envelope).unwrap();
    assert!(verified
        .segments
        .iter()
        .any(|segment| segment.status == DiffStatus::Changed));

    // Remove a chunk from the repository to force an unknown tile.
    let manifest = repository.load_manifest(right_id).unwrap();
    let path = repository
        .layout()
        .chunk_path(manifest.chunks[0].content_digest);
    fs::remove_file(&path).unwrap();
    let degraded = engine.diff_objects(left_id, right_id).unwrap();
    let verified_degraded = verify_diff(&degraded).unwrap();
    assert!(verified_degraded
        .segments
        .iter()
        .any(|segment| segment.status == DiffStatus::Unknown));
}

#[test]
fn v1_legacy_objects_are_compared_with_legacy_digest_meaning() {
    // v1 leaves do not bind position, but the planner still aligns by position
    // and the verifier anchors through the v1 unary rules without rejection.
    let left_chunks: Vec<Vec<u8>> = (0..5).map(|i| full_chunk(b'a' + i)).collect();
    let mut right_chunks = left_chunks.clone();
    right_chunks[3] = full_chunk(b'!');

    let left = Manifest::from_chunks(FormatVersion::V1, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V1, 512, &right_chunks).unwrap();
    let envelope = plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();
    let verified = verify_diff(&envelope).unwrap();
    assert!(verified
        .segments
        .iter()
        .any(|segment| segment.status == DiffStatus::Changed
            && segment.leaf_start <= 3
            && segment.leaf_end > 3));
    let _ = Side::Left;
}

#[test]
fn incompatible_chunk_sizes_or_versions_are_rejected() {
    let chunks_512 = vec![vec![b'a'; 512], vec![b'b'; 512]];
    let chunks_1024 = vec![vec![b'a'; 1024], vec![b'b'; 1024]];
    let v2_512 = Manifest::from_chunks(FormatVersion::V2, 512, &chunks_512).unwrap();
    let v2_1024 = Manifest::from_chunks(FormatVersion::V2, 1024, &chunks_1024).unwrap();
    let v1_512 = Manifest::from_chunks(FormatVersion::V1, 512, &chunks_512).unwrap();

    assert!(plan_diff(
        &v2_512,
        &v2_1024,
        &map_of(&chunks_512),
        &map_of(&chunks_1024)
    )
    .is_err());
    assert!(plan_diff(&v2_512, &v1_512, &map_of(&chunks_512), &map_of(&chunks_512)).is_err());

    // Status helper round-trips every variant.
    for status in [
        DiffStatus::Unchanged,
        DiffStatus::Changed,
        DiffStatus::Added,
        DiffStatus::Removed,
        DiffStatus::Unknown,
    ] {
        assert_eq!(DiffStatus::parse_code(status.code()), Some(status));
    }
}

#[test]
fn verifier_rejects_surplus_witness_inside_an_anchored_subtree() {
    use proofpack::diff::NodeEvidence;
    use proofpack::tree::NodePosition;

    let chunks: Vec<Vec<u8>> = (0..4).map(|i| full_chunk(b'a' + i)).collect();
    let left = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let mut envelope = plan_diff(&left, &right, &map_of(&chunks), &map_of(&chunks)).unwrap();

    // Corrupt one subtree tile by injecting an extra, irrelevant witness.  The
    // verifier's surplus-witness rule must refuse it even though the node
    // digest itself is correct.
    let segment = envelope.segments.iter_mut().next().unwrap();
    let evidence: &mut NodeEvidence = segment.left.as_mut().unwrap();
    let injected = NodePosition::new(0, evidence.leaf_start);
    evidence
        .witnesses
        .push((injected, proofpack::Digest::hash(b"forged")));
    assert!(verify_diff(&envelope).is_err());
}

#[test]
fn verifier_rejects_envelope_with_repinned_root() {
    let chunks: Vec<Vec<u8>> = (0..4).map(|i| full_chunk(b'a' + i)).collect();
    let left = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let envelope = plan_diff(&left, &right, &map_of(&chunks), &map_of(&chunks)).unwrap();

    // Re-pin the left identity to a different (but structurally identical
    // shaped) object id: every anchored left node now fails root reconstruction.
    let mut lying = envelope.clone();
    let forged_root = proofpack::Digest::hash(b"a-different-root");
    lying.left_object.root = forged_root;
    assert!(verify_diff(&lying).is_err());
}

#[test]
fn zero_anchor_unknown_tail_tile_is_valid_and_verifies() {
    // Build a real single-side tail tile, then strip its only evidence to model
    // a tail leaf whose owning side cannot supply any chunk bytes.
    let left_chunks: Vec<Vec<u8>> = (0..3).map(|i| full_chunk(b'a' + i)).collect();
    let right_chunks: Vec<Vec<u8>> = (0..5).map(|i| full_chunk(b'a' + i)).collect();
    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
    let mut envelope =
        plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();

    let added_index = envelope
        .segments
        .iter()
        .position(|segment| segment.status == DiffStatus::Added)
        .unwrap();
    let added = &mut envelope.segments[added_index];
    // Drop the right evidence entirely and mark the tile unknown.
    added.right = None;
    added.left = None;
    added.status = DiffStatus::Unknown;

    // Union tiling still covers all five leaves and the verifier accepts the
    // honest unknown rather than failing the whole comparison.
    let verified = verify_diff(&envelope).unwrap();
    assert_eq!(
        verified
            .segments
            .iter()
            .map(|segment| segment.leaf_end - segment.leaf_start)
            .sum::<u64>(),
        5
    );
}

#[test]
fn changed_claim_without_two_anchors_is_rejected() {
    // Hand-build an envelope whose tile claims "changed" while supplying only a
    // single anchor: the verifier must reject the overstated claim.
    let left_chunks = vec![full_chunk(b'a'), full_chunk(b'b')];
    let right_chunks = vec![full_chunk(b'a'), full_chunk(b'b')];
    let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
    let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
    let mut envelope =
        plan_diff(&left, &right, &map_of(&left_chunks), &map_of(&right_chunks)).unwrap();

    let segment = envelope.segments.iter_mut().next().unwrap();
    segment.right = None;
    segment.status = DiffStatus::Changed;
    assert!(verify_diff(&envelope).is_err());
}
