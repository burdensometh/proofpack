//! Acceptance tests for the multi-range proof pack feature: one request,
//! several ordered intervals, one merged witness set, deduplicated block
//! evidence, per-segment byte results, and strict rejection of undeclared
//! holes, reordered segments and surplus witnesses.

use proofpack::format::{
    decode_multi_range_proof, decode_proof, encode_multi_range_proof, encode_proof, FormatVersion,
    Manifest,
};
use proofpack::proof::{
    build_multi_range_proof, build_range_pack, build_range_proof, merge_range_proofs,
    verify_multi_range_proof, verify_range_pack, MultiRangeProof,
};
use proofpack::read::RangeRequest;
use proofpack::tree::NodePosition;
use proofpack::{Digest, Engine, ErrorKind, Repository};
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
            "proofpack-multi-{name}-{}-{nonce}",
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

fn fixed_chunks(bytes: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
    bytes
        .chunks(chunk_size)
        .map(|chunk| chunk.to_vec())
        .collect()
}

fn assert_segment_bytes(pack: &MultiRangeProof, source: &[u8], requests: &[RangeRequest]) {
    assert_eq!(pack.segments.len(), requests.len());
    for (segment, request) in pack.segments.iter().zip(requests.iter()) {
        assert_eq!(segment.offset, request.offset);
        assert_eq!(segment.length, request.length);
        let expected = &source[request.offset as usize..(request.offset + request.length) as usize];
        assert_eq!(segment.bytes, expected);
    }
}

#[test]
fn disjoint_unaligned_ranges_keep_order_boundaries_and_round_trip() {
    let bytes = patterned_bytes(4096 + 137);
    let chunks = fixed_chunks(&bytes, 512);
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let requests = vec![
        RangeRequest::new(509, 100),  // crosses chunk 0/1
        RangeRequest::new(1500, 200), // crosses chunk 2/3
        RangeRequest::new(3000, 137), // crosses chunk 5/6 and ends at object end
    ];

    let pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    let verified = verify_multi_range_proof(&pack).unwrap();

    assert_eq!(verified.object, manifest.id());
    assert_segment_bytes(&pack, &bytes, &requests);
    assert_eq!(verified.bytes.len(), 3);
    for (got, request) in verified.bytes.iter().zip(requests.iter()) {
        assert_eq!(got.len(), request.length as usize);
    }

    // The union of touched chunk spans is shipped exactly once, sorted.
    assert_eq!(
        pack.chunks
            .iter()
            .map(|chunk| chunk.index)
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3, 5, 6]
    );
    for chunk in &pack.chunks {
        assert_eq!(chunk.bytes, chunks[chunk.index as usize]);
    }

    // One merged witness set is strictly smaller than the sum of the per-range
    // frontiers: upper-layer witnesses are not repeated per segment.
    let individual_witnesses: usize = requests
        .iter()
        .map(|request| {
            build_range_proof(&manifest, &chunks, request.offset, request.length)
                .unwrap()
                .witnesses
                .len()
        })
        .sum();
    assert!(pack.witnesses.len() < individual_witnesses);
    assert_eq!(pack.witnesses.len(), 3);

    // Canonical envelope round trip preserves the whole pack and verifies.
    let encoded = encode_multi_range_proof(&pack).unwrap();
    let decoded = decode_multi_range_proof(&encoded).unwrap();
    assert_eq!(decoded, pack);
    assert!(verify_range_pack(&decoded).is_ok());

    // The alias builder/verifier names refer to the same feature.
    let alias_pack = build_range_pack(&manifest, &chunks, &requests).unwrap();
    assert_eq!(alias_pack, pack);
}

#[test]
fn overlapping_ranges_deliver_shared_chunk_once_and_each_byte_result() {
    // Three logical chunks: two full and a short tail.
    let chunks = vec![vec![b'a'; 512], vec![b'b'; 512], vec![b'c'; 31]];
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();

    // Two intervals fully inside chunk 0 but with distinct exact boundaries.
    let requests = vec![RangeRequest::new(100, 20), RangeRequest::new(110, 5)];
    let pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    assert_eq!(pack.chunks.len(), 1);
    assert_eq!(pack.chunks[0].index, 0);
    assert_eq!(pack.chunks[0].bytes, chunks[0]);
    assert_eq!(pack.segments[0].bytes, chunks[0][100..120]);
    assert_eq!(pack.segments[1].bytes, chunks[0][110..115]);
    let verified = verify_multi_range_proof(&pack).unwrap();
    assert_eq!(verified.segments[0].bytes, chunks[0][100..120]);
    assert_eq!(verified.segments[1].bytes, chunks[0][110..115]);

    // Overlapping intervals that share boundary chunks: the union {0,1} is
    // delivered once, while both segment results retain their own bytes.
    let requests = vec![
        RangeRequest::new(500, 30),  // [500,530) -> chunks 0,1
        RangeRequest::new(520, 100), // [520,620) -> chunk 1
    ];
    let pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    assert_eq!(
        pack.chunks.iter().map(|c| c.index).collect::<Vec<_>>(),
        vec![0, 1]
    );
    let mut all = chunks.concat();
    all.truncate(manifest.object_len as usize);
    assert_eq!(pack.segments[0].bytes, all[500..530]);
    assert_eq!(pack.segments[1].bytes, all[520..620]);
    verify_multi_range_proof(&pack).unwrap();
}

#[test]
fn engine_read_ranges_serves_repository_and_response_verifies() {
    let scratch = Scratch::new("engine");
    let repository = Repository::create(scratch.path("repo")).unwrap();
    let bytes = patterned_bytes(6000);
    let receipt = Engine::new(repository.clone())
        .publish_bytes("multi-request", &bytes, 512, FormatVersion::V2)
        .unwrap();

    let requests = vec![
        RangeRequest::new(0, 64),
        RangeRequest::new(1000, 300),
        RangeRequest::new(5900, 100),
    ];
    let engine = Engine::new(repository);
    let response = engine.read_ranges(receipt.object, &requests).unwrap();
    response.verify().unwrap();
    assert_eq!(
        response.segment_bytes(),
        vec![
            bytes[0..64].to_vec(),
            bytes[1000..1300].to_vec(),
            bytes[5900..6000].to_vec(),
        ]
    );

    // The (offset, length) convenience entry point agrees.
    let spans = vec![(0u64, 64u64), (1000u64, 300u64), (5900u64, 100u64)];
    let via_spans = engine.read_multi_range(receipt.object, &spans).unwrap();
    assert_eq!(via_spans.proof, response.proof);

    // The pack survives the canonical envelope and an independent decode.
    let proof_path = scratch.path("multi.proof");
    fs::write(
        &proof_path,
        encode_multi_range_proof(&response.proof).unwrap(),
    )
    .unwrap();
    let decoded = decode_multi_range_proof(&fs::read(&proof_path).unwrap()).unwrap();
    verify_multi_range_proof(&decoded).unwrap();

    // The legacy single-range path still works alongside the new pack.
    let single = engine.read_range(receipt.object, 1000, 300).unwrap();
    assert_eq!(single.bytes, bytes[1000..1300]);
    let single_envelope = encode_proof(&single.proof).unwrap();
    assert!(decode_proof(&single_envelope).is_ok());
}

#[test]
fn v1_objects_support_multi_range_packs_with_legacy_tree() {
    let chunks = vec![vec![1u8; 512], vec![2u8; 512], vec![3u8; 7]];
    let manifest = Manifest::from_chunks(FormatVersion::V1, 512, &chunks).unwrap();
    let requests = vec![RangeRequest::new(513, 5), RangeRequest::new(600, 3)];
    let pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    assert_eq!(pack.version, FormatVersion::V1);
    let verified = verify_multi_range_proof(&pack).unwrap();
    assert_eq!(verified.object.root, manifest.root);
    assert_eq!(verified.segments[0].bytes, vec![2, 2, 2, 2, 2]);
    assert_eq!(verified.segments[1].bytes, vec![2, 2, 2]);
    let decoded = decode_multi_range_proof(&encode_multi_range_proof(&pack).unwrap()).unwrap();
    assert_eq!(decoded.version, FormatVersion::V1);
    assert_eq!(decoded, pack);
}

#[test]
fn rejects_reordered_segments_at_struct_and_envelope_levels() {
    let bytes = patterned_bytes(3000);
    let chunks = fixed_chunks(&bytes, 512);
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let requests = vec![RangeRequest::new(100, 50), RangeRequest::new(2000, 80)];
    let mut pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();

    pack.segments.swap(0, 1);
    let error = verify_multi_range_proof(&pack).unwrap_err();
    assert_eq!(error.kind, ErrorKind::InvalidProof);

    // Re-encoding the reordered struct is itself rejected by the builder-side
    // verification inside encode.
    assert!(encode_multi_range_proof(&pack).is_err());

    // A valid checksum over swapped segment records is still rejected by the
    // canonical-order rule after decoding.
    let good = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    let encoded = encode_multi_range_proof(&good).unwrap();
    let text = std::str::from_utf8(&encoded).unwrap();
    let without_final = &text[..text.len() - 1];
    let split = without_final.rfind('\n').unwrap();
    let body = &without_final[..split + 1];
    let mut lines: Vec<&str> = body.lines().collect();
    let seg_lines: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with("segment="))
        .map(|(index, _)| index)
        .collect();
    lines.swap(seg_lines[0], seg_lines[1]);
    let new_body = lines.join("\n") + "\n";
    let checksum = Digest::hash(new_body.as_bytes()).to_hex();
    let mut tampered = new_body.into_bytes();
    tampered.extend_from_slice(format!("checksum={checksum}\n").as_bytes());
    assert_eq!(
        decode_multi_range_proof(&tampered).unwrap_err().kind,
        ErrorKind::InvalidProof
    );
}

#[test]
fn rejects_undeclared_holes_and_surplus_evidence() {
    let bytes = patterned_bytes(4096);
    let chunks = fixed_chunks(&bytes, 512);
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let requests = vec![RangeRequest::new(0, 4), RangeRequest::new(3500, 4)];
    let pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    assert_eq!(
        pack.chunks.iter().map(|c| c.index).collect::<Vec<_>>(),
        vec![0, 6]
    );

    // Drop a required chunk -> undeclared hole.
    let mut hole = pack.clone();
    hole.chunks.retain(|chunk| chunk.index != 6);
    assert_eq!(
        verify_multi_range_proof(&hole).unwrap_err().kind,
        ErrorKind::InvalidProof
    );

    // Add a genuine chunk that no segment touches -> surplus block evidence.
    let mut extra = pack.clone();
    extra.chunks.push(proofpack::proof::ChunkEvidence {
        index: 7,
        bytes: chunks[7].clone(),
    });
    assert_eq!(
        verify_multi_range_proof(&extra).unwrap_err().kind,
        ErrorKind::InvalidProof
    );

    // Add an unused witness at an in-shape non-root position -> surplus.
    let mut surplus_witness = pack.clone();
    surplus_witness.witnesses.push(proofpack::proof::Witness {
        position: NodePosition { level: 0, index: 2 },
        digest: Digest::hash(b"extra-witness"),
    });
    assert!(verify_multi_range_proof(&surplus_witness).is_err());

    // Duplicate witness positions are rejected.
    let mut duplicate = pack.clone();
    let first_witness = duplicate.witnesses[0].clone();
    duplicate.witnesses.push(first_witness);
    assert!(verify_multi_range_proof(&duplicate).is_err());
}

#[test]
fn tampered_segment_bytes_fail_consistency_and_tampered_chunk_fails_root() {
    let chunks = vec![vec![1u8; 512], vec![2u8; 512], vec![3u8; 19]];
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let requests = vec![RangeRequest::new(510, 8), RangeRequest::new(1000, 10)];
    let mut pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();

    // Alter a delivered segment result without touching chunk evidence: the
    // segment/chunk boundary cross-check rejects it.
    pack.segments[0].bytes[0] ^= 0x01;
    assert!(verify_multi_range_proof(&pack).is_err());

    // Alter actual block evidence: leaf digests change and root rebuild fails.
    let mut chunk_tampered = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
    chunk_tampered.chunks[0].bytes[0] ^= 0x80;
    assert_eq!(
        verify_multi_range_proof(&chunk_tampered).unwrap_err().kind,
        ErrorKind::RootMismatch
    );

    // A flipped envelope byte breaks the checksum.
    let encoded =
        encode_multi_range_proof(&build_multi_range_proof(&manifest, &chunks, &requests).unwrap())
            .unwrap();
    let mut flipped = encoded;
    flipped[200] ^= 0x01;
    assert!(decode_multi_range_proof(&flipped).is_err());
}

#[test]
fn merge_range_proofs_composes_disjoint_overlapping_and_rejects_identity_mix() {
    let chunks = vec![
        vec![1u8; 512],
        vec![2u8; 512],
        vec![3u8; 512],
        vec![4u8; 19],
    ];
    let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
    let left = build_range_proof(&manifest, &chunks, 0, 20).unwrap();
    let overlap = build_range_proof(&manifest, &chunks, 500, 40).unwrap();
    let right = build_range_proof(&manifest, &chunks, 1536, 19).unwrap();

    let pack = merge_range_proofs(&[left.clone(), overlap, right]).unwrap();
    let verified = verify_multi_range_proof(&pack).unwrap();
    assert_eq!(verified.segments.len(), 3);
    assert_eq!(verified.segments[0].bytes, chunks[0][0..20]);
    assert_eq!(verified.segments[2].bytes, chunks[3][0..19]);
    assert_eq!(
        pack.chunks.iter().map(|c| c.index).collect::<Vec<_>>(),
        vec![0, 1, 3]
    );

    // Proofs from a different object identity cannot be merged.
    let other_chunks = vec![vec![9u8; 512], vec![8u8; 7]];
    let other_manifest = Manifest::from_chunks(FormatVersion::V2, 512, &other_chunks).unwrap();
    let foreign = build_range_proof(&other_manifest, &other_chunks, 0, 5).unwrap();
    assert!(merge_range_proofs(&[left, foreign]).is_err());

    // The generic builder accepts (offset, length) pairs directly as well.
    let pair_pack =
        build_multi_range_proof(&manifest, &chunks, &[(0u64, 20u64), (1536u64, 19u64)]).unwrap();
    assert_eq!(pair_pack.segments.len(), 2);
    verify_multi_range_proof(&pair_pack).unwrap();
}

#[test]
fn multi_range_pack_works_across_many_shapes_and_overlap_patterns() {
    for chunk_count in 1..=12usize {
        let length = chunk_count * 512 - if chunk_count % 3 == 0 { 1 } else { 0 };
        let bytes = patterned_bytes(length);
        let chunks = fixed_chunks(&bytes, 512);
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let requests = vec![
            RangeRequest::new(0, 1),
            RangeRequest::new(
                (length / 3) as u64,
                std::cmp::min(100, length - length / 3) as u64,
            ),
            RangeRequest::new((length - 20) as u64, 20),
        ];
        let pack = build_multi_range_proof(&manifest, &chunks, &requests).unwrap();
        let verified = verify_multi_range_proof(&pack).unwrap();
        for (segment, request) in verified.segments.iter().zip(&requests) {
            assert_eq!(
                segment.bytes,
                bytes[request.offset as usize..(request.offset + request.length) as usize],
                "shape chunk_count={chunk_count}"
            );
        }
        let decoded = decode_multi_range_proof(&encode_multi_range_proof(&pack).unwrap()).unwrap();
        assert_eq!(decoded, pack, "shape chunk_count={chunk_count}");
    }
}
