use super::{frontier_positions, verify_range_proof, ChunkEvidence, RangeProof, Witness};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::tree::{hash_leaf, hash_node, hash_unary, NodePosition, TreeShape};
use std::collections::BTreeMap;

pub fn merge_adjacent(left: &RangeProof, right: &RangeProof) -> Result<RangeProof> {
    let left_verified = verify_range_proof(left)?;
    let right_verified = verify_range_proof(right)?;
    if left.object_id() != right.object_id() || left.leaf_count != right.leaf_count {
        return Err(Error::proof(
            "adjacent proofs belong to different object identities",
        ));
    }
    let left_end = left
        .request_end()
        .ok_or_else(|| Error::proof("left range end overflow"))?;
    if left_end != right.request_offset {
        return Err(Error::proof(format!(
            "proof ranges are not byte-adjacent: left ends at {left_end}, right starts at {}",
            right.request_offset
        )));
    }
    if left_verified.bytes.len() as u64 != left.request_len
        || right_verified.bytes.len() as u64 != right.request_len
    {
        return Err(Error::proof(
            "verified byte count does not match proof request",
        ));
    }
    let mut chunks: BTreeMap<u64, ChunkEvidence> = BTreeMap::new();
    for chunk in left.chunks.iter().chain(&right.chunks) {
        match chunks.get(&chunk.index) {
            Some(existing) if existing.bytes != chunk.bytes => {
                return Err(Error::proof(format!(
                    "proofs disagree on overlapping chunk {}",
                    chunk.index
                )))
            }
            Some(_) => {}
            None => {
                chunks.insert(chunk.index, chunk.clone());
            }
        }
    }
    let chunks: Vec<_> = chunks.into_values().collect();
    let first = chunks
        .first()
        .ok_or_else(|| Error::proof("merged proof has no chunks"))?
        .index;
    let last_exclusive = chunks.last().unwrap().index + 1;
    for (offset, chunk) in chunks.iter().enumerate() {
        if chunk.index != first + offset as u64 {
            return Err(Error::proof("merged proof chunk coverage has a gap"));
        }
    }
    let shape = TreeShape::new(left.leaf_count)?;
    let mut pool = NodePool::new(left.version, shape);
    for proof in [left, right] {
        for chunk in &proof.chunks {
            pool.insert(
                NodePosition::new(0, chunk.index),
                hash_leaf(proof.version, chunk.index, &chunk.bytes),
            )?;
        }
        for witness in &proof.witnesses {
            pool.insert(witness.position, witness.digest)?;
        }
    }
    let mut witnesses = Vec::new();
    for position in frontier_positions(shape, first, last_exclusive)? {
        let digest = pool.resolve(position)?;
        witnesses.push(Witness { position, digest });
    }
    let merged = RangeProof {
        version: left.version,
        root: left.root,
        object_len: left.object_len,
        chunk_size: left.chunk_size,
        leaf_count: left.leaf_count,
        request_offset: left.request_offset,
        request_len: left
            .request_len
            .checked_add(right.request_len)
            .ok_or_else(|| Error::proof("merged request length overflow"))?,
        chunks,
        witnesses,
    };
    verify_range_proof(&merged)?;
    Ok(merged)
}

struct NodePool {
    version: crate::format::FormatVersion,
    shape: TreeShape,
    nodes: BTreeMap<NodePosition, Digest>,
}

impl NodePool {
    fn new(version: crate::format::FormatVersion, shape: TreeShape) -> Self {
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
                    "proofs disagree on node {position:?}"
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
    use crate::format::{FormatVersion, Manifest};
    use crate::proof::build_range_proof;

    #[test]
    fn adjacent_ranges_merge_across_chunk_boundary() {
        let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 9]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let left = build_range_proof(&manifest, &chunks, 500, 20).unwrap();
        let right = build_range_proof(&manifest, &chunks, 520, 510).unwrap();
        let merged = merge_adjacent(&left, &right).unwrap();
        assert_eq!(verify_range_proof(&merged).unwrap().bytes.len(), 530);
    }

    #[test]
    fn gap_is_rejected() {
        let chunks = vec![vec![1; 512], vec![2; 8]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let left = build_range_proof(&manifest, &chunks, 0, 10).unwrap();
        let right = build_range_proof(&manifest, &chunks, 11, 10).unwrap();
        assert!(merge_adjacent(&left, &right).is_err());
    }
}
