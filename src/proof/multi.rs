//! Multi-range proof packs.
//!
//! A single read request may name several disjoint (or overlapping) byte
//! intervals of one immutable object.  A [`MultiRangeProof`] carries:
//!
//! * one ordered [`RangeSegment`] per requested interval, with its exact
//!   boundaries and the exact requested bytes;
//! * the deduplicated full-chunk block evidence for the *union* of every
//!   interval's chunk span — a chunk touched by several intervals is shipped
//!   once even though every interval keeps its own byte result;
//! * one merged, minimal frontier witness set for the union of active leaves,
//!   so upper-layer nodes are not repeated per segment.
//!
//! Verification is self-contained: object identity fields, the declared
//! segments, the shared chunk evidence and the merged witnesses are enough to
//! rebuild the recorded root.  The verifier rejects segments that are not in
//! canonical ascending positional order (range reordering), chunk evidence
//! that does not exactly equal the declared coverage (undeclared holes or
//! surplus blocks), duplicate/out-of-shape positions and any witness that is
//! not consumed while rebuilding the root (surplus witnesses).

use super::coverage::{sparse_frontier_positions, RangeCoverage};
use super::verify::expected_chunk_len;
use super::{verify_range_proof, ChunkEvidence, RangeProof, Witness};
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::format::{FormatVersion, Manifest, ObjectId};
use crate::read::RangeRequest;
use crate::tree::{hash_leaf, hash_node, hash_unary, NodePosition, Tree, TreeShape};
use std::collections::{BTreeMap, BTreeSet};

/// Accepts the several interval shapes callers naturally use when requesting
/// multiple ranges: [`RangeRequest`] values or `(offset, length)` pairs.
pub trait IntoRangeRequest {
    fn into_range_request(&self) -> RangeRequest;
}

impl IntoRangeRequest for RangeRequest {
    fn into_range_request(&self) -> RangeRequest {
        *self
    }
}

impl IntoRangeRequest for (u64, u64) {
    fn into_range_request(&self) -> RangeRequest {
        RangeRequest::new(self.0, self.1)
    }
}

/// One requested interval in a pack: its precise half-open byte boundaries
/// and the exact bytes returned for that interval.  Segments are stored in
/// canonical ascending offset order; the verifier enforces that order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeSegment {
    pub offset: u64,
    pub length: u64,
    pub bytes: Vec<u8>,
}

impl RangeSegment {
    pub fn new(offset: u64, length: u64, bytes: Vec<u8>) -> Result<Self> {
        if length == 0 {
            return Err(Error::invalid(
                "multi-range segment length must be greater than zero",
            ));
        }
        if bytes.len() as u64 != length {
            return Err(Error::invalid(format!(
                "segment [{},{}) carries {} bytes, expected {length}",
                offset,
                offset.checked_add(length).unwrap_or(u64::MAX),
                bytes.len()
            )));
        }
        Ok(Self {
            offset,
            length,
            bytes,
        })
    }

    pub fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }

    pub fn request(&self) -> RangeRequest {
        RangeRequest::new(self.offset, self.length)
    }

    /// The half-open range of chunk indices that contain bytes of this
    /// segment under `chunk_size`.
    pub fn chunk_span(&self, object_len: u64, chunk_size: u32) -> Result<std::ops::Range<u64>> {
        segment_chunk_span(object_len, chunk_size, self.offset, self.length)
    }
}

/// A verified multi-range pack: object identity plus ordered segment results,
/// deduplicated block evidence and one merged witness set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRangeProof {
    pub version: FormatVersion,
    pub root: Digest,
    pub object_len: u64,
    pub chunk_size: u32,
    pub leaf_count: u64,
    pub segments: Vec<RangeSegment>,
    pub chunks: Vec<ChunkEvidence>,
    pub witnesses: Vec<Witness>,
}

/// Canonical alias for callers that prefer the "pack" vocabulary.
pub type RangePack = MultiRangeProof;
/// Another descriptive alias for the same wire-provenance type.
pub type MultiRangePack = MultiRangeProof;
/// Short alias matching the feature name in the request ("a multi-range read").
pub type MultiRange = MultiRangeProof;
/// Bundle vocabulary alias.
pub type MultiRangeBundle = MultiRangeProof;

impl MultiRangeProof {
    pub fn object_id(&self) -> ObjectId {
        ObjectId {
            version: self.version,
            root: self.root,
            object_len: self.object_len,
            chunk_size: self.chunk_size,
        }
    }

    /// The declared intervals as [`RangeRequest`]s, in pack (canonical) order.
    pub fn ranges(&self) -> Vec<RangeRequest> {
        self.segments.iter().map(RangeSegment::request).collect()
    }

    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// The exact set of chunk indices touched by the declared segments.
    pub fn required_chunk_indices(&self) -> Result<BTreeSet<u64>> {
        let mut required = BTreeSet::new();
        for segment in &self.segments {
            let span = segment.chunk_span(self.object_len, self.chunk_size)?;
            required.extend(span);
        }
        Ok(required)
    }

    /// Total number of requested bytes across all segments (overlapping
    /// intervals count their bytes separately).
    pub fn requested_bytes(&self) -> u64 {
        self.segments.iter().map(|segment| segment.length).sum()
    }
}

/// The result of independently verifying a [`MultiRangeProof`].  `segments`
/// and the parallel `bytes` vector preserve the pack's segment order and exact
/// boundaries; every byte has been checked against the shared chunk evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMultiRange {
    pub object: ObjectId,
    pub segments: Vec<RangeSegment>,
    pub bytes: Vec<Vec<u8>>,
}

impl VerifiedMultiRange {
    pub fn into_bytes(self) -> Vec<Vec<u8>> {
        self.bytes
    }

    pub fn segment_bytes(&self) -> &[Vec<u8>] {
        &self.bytes
    }
}

/// Builds a verified multi-range pack from a manifest, the object's chunk
/// bytes and an ordered list of intervals.  The intervals must be given in
/// canonical ascending positional order (the order in which a positional
/// range request lists them); the returned pack preserves that order one to
/// one in its `segments` field.
pub fn build_multi_range_proof<R: IntoRangeRequest>(
    manifest: &Manifest,
    chunks: &[Vec<u8>],
    requests: &[R],
) -> Result<MultiRangeProof> {
    manifest.validate()?;
    let requests: Vec<RangeRequest> = requests
        .iter()
        .map(|request| request.into_range_request())
        .collect();
    if requests.is_empty() {
        return Err(Error::invalid(
            "multi-range request requires at least one interval",
        ));
    }
    if chunks.len() != manifest.chunks.len() {
        return Err(Error::invalid(format!(
            "builder received {} chunks for a {}-chunk manifest",
            chunks.len(),
            manifest.chunks.len()
        )));
    }
    for (record, bytes) in manifest.chunks.iter().zip(chunks) {
        record.verify_bytes(manifest.version, bytes)?;
    }

    let mut segments = Vec::with_capacity(requests.len());
    let mut active = BTreeSet::new();
    for request in &requests {
        // RangeCoverage validates the boundaries and yields the exact
        // per-chunk slices that concatenate to this interval's bytes.
        let coverage = RangeCoverage::new(
            manifest.object_len,
            manifest.chunk_size,
            request.offset,
            request.length,
        )?;
        let mut bytes = Vec::with_capacity(request.length as usize);
        for segment in coverage.segments() {
            active.insert(segment.chunk_index);
            let chunk = &chunks[segment.chunk_index as usize];
            if chunk.len() as u64 != segment.chunk_len() {
                return Err(Error::invalid(format!(
                    "chunk {} contains {} bytes, expected {}",
                    segment.chunk_index,
                    chunk.len(),
                    segment.chunk_len()
                )));
            }
            bytes.extend_from_slice(&chunk[segment.local_range()]);
        }
        if bytes.len() as u64 != request.length {
            return Err(Error::invalid(format!(
                "multi-range segment [{},{}) extracted {} bytes, expected {}",
                request.offset,
                request.offset + request.length,
                bytes.len(),
                request.length
            )));
        }
        segments.push(RangeSegment {
            offset: request.offset,
            length: request.length,
            bytes,
        });
    }

    let leaves = manifest
        .chunks
        .iter()
        .map(|record| record.leaf_digest)
        .collect();
    let tree = Tree::from_leaf_digests(manifest.version, leaves)?;
    if tree.root() != manifest.root {
        return Err(Error::invalid("manifest and tree root disagree"));
    }
    let shape = tree.shape();
    let active_mask: Vec<bool> = (0..shape.leaves())
        .map(|index| active.contains(&index))
        .collect();
    let positions = sparse_frontier_positions(&shape, &active_mask)?;
    let witnesses = positions
        .into_iter()
        .map(|position| {
            tree.digest(position)
                .map(|digest| Witness { position, digest })
        })
        .collect::<Result<Vec<_>>>()?;
    let evidence = active
        .iter()
        .map(|&index| ChunkEvidence {
            index,
            bytes: chunks[index as usize].clone(),
        })
        .collect();

    let pack = MultiRangeProof {
        version: manifest.version,
        root: manifest.root,
        object_len: manifest.object_len,
        chunk_size: manifest.chunk_size,
        leaf_count: manifest.chunk_count(),
        segments,
        chunks: evidence,
        witnesses,
    };
    verify_multi_range_proof(&pack)?;
    Ok(pack)
}

/// Verifies a multi-range pack using only its own identity fields, segment
/// bytes, deduplicated chunk evidence and merged witnesses.
pub fn verify_multi_range_proof(proof: &MultiRangeProof) -> Result<VerifiedMultiRange> {
    if proof.segments.is_empty() {
        return Err(Error::proof("multi-range proof contains no segments"));
    }
    if proof.chunk_size == 0 || !proof.chunk_size.is_power_of_two() {
        return Err(Error::proof(
            "proof chunk size must be a non-zero power of two",
        ));
    }
    let expected_leaves = if proof.object_len == 0 {
        1
    } else {
        (proof.object_len - 1) / proof.chunk_size as u64 + 1
    };
    if proof.leaf_count != expected_leaves {
        return Err(Error::proof(format!(
            "proof declares {} leaves, object shape requires {expected_leaves}",
            proof.leaf_count
        )));
    }
    let shape = TreeShape::new(proof.leaf_count)?;

    // Segment declarations must be well-formed and in canonical positional
    // order.  A permutation of the segment list is a range reordering and is
    // rejected even when every segment is individually self-consistent.
    validate_segment_order(&proof.segments)?;
    let mut required = BTreeSet::new();
    for segment in &proof.segments {
        let span = segment.chunk_span(proof.object_len, proof.chunk_size)?;
        required.extend(span);
        if segment.bytes.len() as u64 != segment.length {
            return Err(Error::proof(format!(
                "segment [{},{}) declares length {} but carries {} bytes",
                segment.offset,
                segment.offset + segment.length,
                segment.length,
                segment.bytes.len()
            )));
        }
    }

    // Chunk evidence must be unique, strictly index-sorted, in shape and of
    // the exact length the object shape requires.  Its index set must equal
    // exactly the union of the declared segments' chunk spans: a missing chunk
    // is an undeclared hole; an extra chunk is surplus block evidence.
    let mut leaf_digests = BTreeMap::new();
    let mut previous_index: Option<u64> = None;
    for chunk in &proof.chunks {
        if let Some(previous) = previous_index {
            if chunk.index <= previous {
                return Err(Error::proof(format!(
                    "chunk evidence indices must be strictly sorted and unique: index {} follows {previous}",
                    chunk.index
                )));
            }
        }
        previous_index = Some(chunk.index);
        if chunk.index >= proof.leaf_count {
            return Err(Error::proof(format!(
                "chunk evidence index {} is outside {} leaves",
                chunk.index, proof.leaf_count
            )));
        }
        let expected_len = expected_chunk_len(
            proof.object_len,
            proof.chunk_size,
            proof.leaf_count,
            chunk.index,
        )?;
        if chunk.bytes.len() as u64 != expected_len {
            return Err(Error::proof(format!(
                "chunk {} has {} bytes, expected {expected_len}",
                chunk.index,
                chunk.bytes.len()
            )));
        }
        let digest = hash_leaf(proof.version, chunk.index, &chunk.bytes);
        leaf_digests.insert(chunk.index, digest);
    }
    let supplied: BTreeSet<u64> = leaf_digests.keys().copied().collect();
    if supplied != required {
        let missing: Vec<u64> = required.difference(&supplied).copied().collect();
        let extra: Vec<u64> = supplied.difference(&required).copied().collect();
        if !missing.is_empty() {
            return Err(Error::proof(format!(
                "declared segments require chunk evidence for indices {missing:?} which the pack does not supply (undeclared coverage hole)"
            )));
        }
        return Err(Error::proof(format!(
            "pack supplies chunk evidence for indices {extra:?} not touched by any declared segment (surplus block evidence)"
        )));
    }

    // Witnesses are a position->digest map with no duplicates and no root or
    // out-of-shape positions.
    let mut witness_map = BTreeMap::new();
    for witness in &proof.witnesses {
        if !shape.contains(witness.position) || witness.position == shape.root() {
            return Err(Error::proof(format!(
                "witness ({},{}) is outside the non-root tree",
                witness.position.level, witness.position.index
            )));
        }
        if witness_map
            .insert(witness.position, witness.digest)
            .is_some()
        {
            return Err(Error::proof(format!(
                "duplicate witness ({},{})",
                witness.position.level, witness.position.index
            )));
        }
    }

    // Fold the sparse active set level by level.  Known nodes come from chunk
    // leaves or previously derived parents; every missing sibling must be
    // supplied by the merged witness map.
    let mut current = leaf_digests;
    let mut used = BTreeSet::new();
    for level in 0..shape.height() {
        let width = shape.width(level);
        let parent_indices: BTreeSet<u64> = current.keys().map(|index| index / 2).collect();
        let mut next = BTreeMap::new();
        for parent in parent_indices {
            let left_position = NodePosition::new(level, parent * 2);
            let left = current
                .get(&left_position.index)
                .copied()
                .or_else(|| take_witness(&witness_map, &mut used, left_position))
                .ok_or_else(|| {
                    Error::proof(format!(
                        "missing left node ({level},{})",
                        left_position.index
                    ))
                })?;
            let right_index = left_position.index + 1;
            let parent_digest = if right_index < width {
                let right_position = NodePosition::new(level, right_index);
                let right = current
                    .get(&right_index)
                    .copied()
                    .or_else(|| take_witness(&witness_map, &mut used, right_position))
                    .ok_or_else(|| {
                        Error::proof(format!("missing right node ({level},{right_index})"))
                    })?;
                hash_node(proof.version, level + 1, left, right)
            } else {
                hash_unary(proof.version, level + 1, left)
            };
            next.insert(parent, parent_digest);
        }
        current = next;
    }
    if current.len() != 1 || current.get(&0) != Some(&proof.root) {
        return Err(Error::new(
            ErrorKind::RootMismatch,
            "multi-range pack reconstructed a different object root",
        ));
    }
    if used.len() != witness_map.len() {
        let surplus: Vec<_> = witness_map
            .keys()
            .filter(|position| !used.contains(position))
            .collect();
        return Err(Error::proof(format!(
            "multi-range pack contains surplus witnesses: {surplus:?}"
        )));
    }

    // Bind every carried segment result to the deduplicated chunk evidence at
    // its exact declared boundaries.  This makes segment-byte tampering or a
    // segment/chunk boundary mismatch fail verification even though the root
    // fold itself only consumes chunk digests.
    let mut verified_segments = Vec::with_capacity(proof.segments.len());
    for segment in &proof.segments {
        let extracted = extract_segment_bytes(proof, segment)?;
        if extracted != segment.bytes {
            return Err(Error::proof(format!(
                "segment [{},{}) bytes do not match the shared chunk evidence at its declared boundaries",
                segment.offset,
                segment.offset + segment.length
            )));
        }
        verified_segments.push(RangeSegment {
            offset: segment.offset,
            length: segment.length,
            bytes: segment.bytes.clone(),
        });
    }
    let bytes = verified_segments
        .iter()
        .map(|segment| segment.bytes.clone())
        .collect();
    Ok(VerifiedMultiRange {
        object: proof.object_id(),
        segments: verified_segments,
        bytes,
    })
}

/// Composes several independently produced single-range proofs (which may be
/// disjoint, non-adjacent or overlapping) into one multi-range pack with
/// deduplicated chunk evidence and a single merged minimal witness set.
///
/// This is the generalized counterpart of [`crate::proof::merge_adjacent`]:
/// unlike that function it does not require byte adjacency and it keeps one
/// segment result per input proof instead of collapsing the ranges.
pub fn merge_range_proofs(proofs: &[RangeProof]) -> Result<MultiRangeProof> {
    if proofs.is_empty() {
        return Err(Error::proof("cannot merge zero range proofs"));
    }
    let identity = proofs[0].object_id();
    let leaf_count = proofs[0].leaf_count;
    let mut segments = Vec::with_capacity(proofs.len());
    let mut chunks: BTreeMap<u64, ChunkEvidence> = BTreeMap::new();
    for proof in proofs {
        let verified = verify_range_proof(proof)?;
        if proof.object_id() != identity || proof.leaf_count != leaf_count {
            return Err(Error::proof(
                "range proofs in a multi-range merge must share one object identity and tree shape",
            ));
        }
        if verified.bytes.len() as u64 != proof.request_len {
            return Err(Error::proof(
                "verified byte count does not match a merged proof request",
            ));
        }
        segments.push(RangeSegment {
            offset: proof.request_offset,
            length: proof.request_len,
            bytes: verified.bytes,
        });
        for chunk in &proof.chunks {
            match chunks.get(&chunk.index) {
                Some(existing) if existing.bytes != chunk.bytes => {
                    return Err(Error::proof(format!(
                        "range proofs disagree on overlapping chunk {}",
                        chunk.index
                    )));
                }
                Some(_) => {}
                None => {
                    chunks.insert(chunk.index, chunk.clone());
                }
            }
        }
    }
    validate_segment_order(&segments)?;

    let shape = TreeShape::new(leaf_count)?;
    let version = identity.version;
    let mut pool = NodePool::new(version, shape);
    for proof in proofs {
        for chunk in &proof.chunks {
            pool.insert(
                NodePosition::new(0, chunk.index),
                hash_leaf(version, chunk.index, &chunk.bytes),
            )?;
        }
        for witness in &proof.witnesses {
            pool.insert(witness.position, witness.digest)?;
        }
    }
    let active: Vec<bool> = (0..shape.leaves())
        .map(|index| chunks.contains_key(&index))
        .collect();
    let positions = sparse_frontier_positions(&shape, &active)?;
    let witnesses = positions
        .into_iter()
        .map(|position| {
            pool.resolve(position)
                .map(|digest| Witness { position, digest })
        })
        .collect::<Result<Vec<_>>>()?;

    let pack = MultiRangeProof {
        version,
        root: identity.root,
        object_len: identity.object_len,
        chunk_size: identity.chunk_size,
        leaf_count,
        segments,
        chunks: chunks.into_values().collect(),
        witnesses,
    };
    verify_multi_range_proof(&pack)?;
    Ok(pack)
}

fn segment_chunk_span(
    object_len: u64,
    chunk_size: u32,
    offset: u64,
    length: u64,
) -> Result<std::ops::Range<u64>> {
    if length == 0 {
        return Err(Error::proof("segment length must be greater than zero"));
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::proof("segment end overflow"))?;
    if offset >= object_len || end > object_len {
        return Err(Error::proof(format!(
            "segment [{offset},{end}) is outside object length {object_len}"
        )));
    }
    let size = chunk_size as u64;
    let first = offset / size;
    let last_exclusive = (end - 1) / size + 1;
    Ok(first..last_exclusive)
}

fn validate_segment_order(segments: &[RangeSegment]) -> Result<()> {
    for pair in segments.windows(2) {
        let previous = &pair[0];
        let current = &pair[1];
        if (previous.offset, previous.length) > (current.offset, current.length) {
            return Err(Error::proof(format!(
                "segments are not in canonical ascending order: [{},{}) is followed by [{},{}) (range reordering)",
                previous.offset,
                previous.offset + previous.length,
                current.offset,
                current.offset + current.length
            )));
        }
    }
    Ok(())
}

fn extract_segment_bytes(proof: &MultiRangeProof, segment: &RangeSegment) -> Result<Vec<u8>> {
    let size = proof.chunk_size as u64;
    let end = segment.offset + segment.length;
    let first = segment.offset / size;
    let last_exclusive = (end - 1) / size + 1;
    let mut output = Vec::with_capacity(segment.length as usize);
    for index in first..last_exclusive {
        let chunk = proof
            .chunks
            .iter()
            .find(|chunk| chunk.index == index)
            .ok_or_else(|| {
                Error::proof(format!("missing shared chunk evidence for index {index}"))
            })?;
        let chunk_start = index
            .checked_mul(size)
            .ok_or_else(|| Error::proof("chunk start overflow"))?;
        let chunk_end = chunk_start + chunk.bytes.len() as u64;
        let local_start = segment.offset.max(chunk_start) - chunk_start;
        let local_end = end.min(chunk_end) - chunk_start;
        if local_end > chunk.bytes.len() as u64 || local_start > local_end {
            return Err(Error::proof(format!(
                "segment boundaries exceed chunk {index} evidence"
            )));
        }
        output.extend_from_slice(&chunk.bytes[local_start as usize..local_end as usize]);
    }
    Ok(output)
}

fn take_witness(
    map: &BTreeMap<NodePosition, Digest>,
    used: &mut BTreeSet<NodePosition>,
    position: NodePosition,
) -> Option<Digest> {
    map.get(&position).copied().map(|digest| {
        used.insert(position);
        digest
    })
}

/// Resolves frontier digests from a pool of leaf digests and witnesses,
/// deriving any missing internal node with the same domain-separated folding
/// rules as the tree.  Used when composing proofs without repository access.
struct NodePool {
    version: FormatVersion,
    shape: TreeShape,
    nodes: BTreeMap<NodePosition, Digest>,
}

impl NodePool {
    fn new(version: FormatVersion, shape: TreeShape) -> Self {
        Self {
            version,
            shape,
            nodes: BTreeMap::new(),
        }
    }

    fn insert(&mut self, position: NodePosition, digest: Digest) -> Result<()> {
        if !self.shape.contains(position) {
            return Err(Error::proof(format!(
                "node pool position {position:?} is outside tree"
            )));
        }
        if let Some(existing) = self.nodes.insert(position, digest) {
            if existing != digest {
                return Err(Error::proof(format!(
                    "composed proofs disagree on node {position:?}"
                )));
            }
        }
        Ok(())
    }

    fn resolve(&mut self, position: NodePosition) -> Result<Digest> {
        if let Some(digest) = self.nodes.get(&position).copied() {
            return Ok(digest);
        }
        if position.level == 0 {
            return Err(Error::proof(format!(
                "cannot derive absent leaf {position:?}"
            )));
        }
        let child_level = position.level - 1;
        let left_position = NodePosition::new(child_level, position.index * 2);
        let left = self.resolve(left_position)?;
        let right_position = NodePosition::new(child_level, position.index * 2 + 1);
        let digest = if self.shape.contains(right_position) {
            let right = self.resolve(right_position)?;
            hash_node(self.version, position.level, left, right)
        } else {
            hash_unary(self.version, position.level, left)
        };
        self.nodes.insert(position, digest);
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::Manifest;

    fn patterned(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| ((index * 31 + index / 7) % 251) as u8)
            .collect()
    }

    fn split_fixed(bytes: &[u8], chunk_size: usize) -> Vec<Vec<u8>> {
        bytes
            .chunks(chunk_size)
            .map(|chunk| chunk.to_vec())
            .collect()
    }

    #[test]
    fn sparse_frontier_matches_full_tree_for_disjoint_runs() {
        let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 512], vec![4; 19]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let tree = Tree::from_leaf_digests(
            FormatVersion::V2,
            manifest.chunks.iter().map(|r| r.leaf_digest).collect(),
        )
        .unwrap();
        // Active leaves {0, 3}: two disconnected runs in a 4-leaf shape.
        let active = vec![true, false, false, true];
        let positions = sparse_frontier_positions(&tree.shape(), &active).unwrap();
        // The pack built through the public builder must carry exactly these
        // positions with the tree's digests and verify to the manifest root.
        let pack = build_multi_range_proof(
            &manifest,
            &chunks,
            &[RangeRequest::new(0, 10), RangeRequest::new(1536, 19)],
        )
        .unwrap();
        assert_eq!(
            pack.witnesses
                .iter()
                .map(|w| w.position)
                .collect::<Vec<_>>(),
            positions
        );
        for witness in &pack.witnesses {
            assert_eq!(witness.digest, tree.digest(witness.position).unwrap());
        }
        let verified = verify_multi_range_proof(&pack).unwrap();
        assert_eq!(verified.object.root, manifest.root);
        let mut all = chunks.concat();
        all.truncate(manifest.object_len as usize);
        assert_eq!(verified.segments[0].bytes, all[0..10]);
        assert_eq!(verified.segments[1].bytes, all[1536..1555]);
    }

    #[test]
    fn overlapping_segments_deduplicate_chunks_but_keep_bytes() {
        let chunks = vec![vec![b'a'; 512], vec![b'b'; 512], vec![b'c'; 31]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let pack = build_multi_range_proof(
            &manifest,
            &chunks,
            &[RangeRequest::new(500, 30), RangeRequest::new(520, 100)],
        )
        .unwrap();
        assert_eq!(
            pack.chunks.iter().map(|c| c.index).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert_eq!(pack.segments.len(), 2);
        let mut all = chunks.concat();
        all.truncate(manifest.object_len as usize);
        assert_eq!(pack.segments[0].bytes, all[500..530]);
        assert_eq!(pack.segments[1].bytes, all[520..620]);
        verify_multi_range_proof(&pack).unwrap();
    }

    #[test]
    fn swapped_segments_are_rejected() {
        let bytes = patterned(3000);
        let chunks = split_fixed(&bytes, 512);
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let mut pack = build_multi_range_proof(
            &manifest,
            &chunks,
            &[RangeRequest::new(100, 50), RangeRequest::new(2000, 80)],
        )
        .unwrap();
        pack.segments.swap(0, 1);
        assert_eq!(
            verify_multi_range_proof(&pack).unwrap_err().kind,
            ErrorKind::InvalidProof
        );
    }

    #[test]
    fn surplus_witness_and_extra_chunk_are_rejected() {
        let bytes = patterned(4096);
        let chunks = split_fixed(&bytes, 512);
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let pack = build_multi_range_proof(
            &manifest,
            &chunks,
            &[RangeRequest::new(0, 4), RangeRequest::new(3500, 4)],
        )
        .unwrap();
        let mut with_surplus = pack.clone();
        with_surplus.witnesses.push(Witness {
            position: NodePosition::new(0, 2),
            digest: Digest::hash(b"unused-extra"),
        });
        assert!(verify_multi_range_proof(&with_surplus).is_err());

        // A chunk index not touched by any declared segment is surplus block
        // evidence and must be rejected even though its bytes are genuine.
        let mut with_extra_chunk = pack.clone();
        let extra_index = pack.chunks.last().unwrap().index + 1;
        with_extra_chunk.chunks.push(ChunkEvidence {
            index: extra_index,
            bytes: chunks[extra_index as usize].clone(),
        });
        assert!(verify_multi_range_proof(&with_extra_chunk).is_err());

        // Removing a required chunk is an undeclared coverage hole.
        let mut with_hole = pack.clone();
        with_hole.chunks.retain(|chunk| chunk.index != 6);
        assert!(verify_multi_range_proof(&with_hole).is_err());
    }

    #[test]
    fn merge_range_proofs_handles_disjoint_and_overlapping_inputs() {
        let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 512], vec![4; 19]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let left = build_range_proof_for_test(&manifest, &chunks, 0, 20);
        let middle = build_range_proof_for_test(&manifest, &chunks, 500, 40);
        let right = build_range_proof_for_test(&manifest, &chunks, 1536, 19);
        let merged = merge_range_proofs(&[left, middle, right]).unwrap();
        let verified = verify_multi_range_proof(&merged).unwrap();
        assert_eq!(verified.segments.len(), 3);
        assert_eq!(
            merged.chunks.iter().map(|c| c.index).collect::<Vec<_>>(),
            vec![0, 1, 3]
        );
        // The disjoint generalization must not require adjacency, while the
        // legacy adjacent-only merge still rejects a gap.
        let far_left = build_range_proof_for_test(&manifest, &chunks, 0, 10);
        let far_right = build_range_proof_for_test(&manifest, &chunks, 1536, 10);
        assert!(crate::proof::merge_adjacent(&far_left, &far_right).is_err());
        let packed = merge_range_proofs(&[far_left, far_right]).unwrap();
        assert_eq!(packed.segments.len(), 2);
    }

    fn build_range_proof_for_test(
        manifest: &Manifest,
        chunks: &[Vec<u8>],
        offset: u64,
        length: u64,
    ) -> RangeProof {
        crate::proof::build_range_proof(manifest, chunks, offset, length).unwrap()
    }
}
