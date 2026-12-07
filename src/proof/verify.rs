use super::{build::validate_request, RangeProof, VerifiedRange};
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::tree::{hash_leaf, hash_node, hash_unary, NodePosition, TreeShape};
use std::collections::{BTreeMap, BTreeSet};

pub fn verify_range_proof(proof: &RangeProof) -> Result<VerifiedRange> {
    validate_request(proof.object_len, proof.request_offset, proof.request_len)?;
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
    let first = proof.request_offset / proof.chunk_size as u64;
    let end = proof
        .request_offset
        .checked_add(proof.request_len)
        .ok_or_else(|| Error::proof("request end overflow"))?;
    let last_exclusive = (end - 1) / proof.chunk_size as u64 + 1;
    if proof.chunks.len() != (last_exclusive - first) as usize {
        return Err(Error::proof(
            "proof does not contain exactly the chunks covering the requested bytes",
        ));
    }
    let mut current = BTreeMap::new();
    for (position, chunk) in proof.chunks.iter().enumerate() {
        let expected_index = first + position as u64;
        if chunk.index != expected_index {
            return Err(Error::proof(format!(
                "chunk evidence index {}, expected {expected_index}",
                chunk.index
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
        current.insert(chunk.index, digest);
    }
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
                .or_else(|| take_witness(&witness_map, &mut used, left_position));
            let left = left.ok_or_else(|| {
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
                    .or_else(|| take_witness(&witness_map, &mut used, right_position));
                let right = right.ok_or_else(|| {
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
            "proof reconstructed a different object root",
        ));
    }
    if used.len() != witness_map.len() {
        let surplus: Vec<_> = witness_map
            .keys()
            .filter(|position| !used.contains(position))
            .collect();
        return Err(Error::proof(format!(
            "proof contains surplus witnesses: {surplus:?}"
        )));
    }
    let mut covered = Vec::new();
    for chunk in &proof.chunks {
        covered.extend_from_slice(&chunk.bytes);
    }
    let covered_start = first * proof.chunk_size as u64;
    let trim_start = usize::try_from(proof.request_offset - covered_start)
        .map_err(|_| Error::proof("range offset exceeds platform size"))?;
    let trim_len = usize::try_from(proof.request_len)
        .map_err(|_| Error::proof("range length exceeds platform size"))?;
    let trim_end = trim_start
        .checked_add(trim_len)
        .ok_or_else(|| Error::proof("trim end overflow"))?;
    if trim_end > covered.len() {
        return Err(Error::proof("range bytes exceed supplied chunks"));
    }
    Ok(VerifiedRange {
        object: proof.object_id(),
        offset: proof.request_offset,
        bytes: covered[trim_start..trim_end].to_vec(),
        covered_chunks: first..last_exclusive,
    })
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

pub(super) fn expected_chunk_len(
    object_len: u64,
    chunk_size: u32,
    leaf_count: u64,
    index: u64,
) -> Result<u64> {
    if index >= leaf_count {
        return Err(Error::proof(format!(
            "chunk index {index} is outside {leaf_count} leaves"
        )));
    }
    if object_len == 0 {
        return Ok(0);
    }
    if index + 1 < leaf_count {
        return Ok(chunk_size as u64);
    }
    let prefix = (leaf_count - 1)
        .checked_mul(chunk_size as u64)
        .ok_or_else(|| Error::proof("chunk prefix overflow"))?;
    Ok(object_len - prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{FormatVersion, Manifest};
    use crate::proof::build_range_proof;

    #[test]
    fn verifies_unaligned_range_in_odd_tree() {
        let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 19]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let proof = build_range_proof(&manifest, &chunks, 510, 8).unwrap();
        let verified = verify_range_proof(&proof).unwrap();
        assert_eq!(verified.bytes, vec![1, 1, 2, 2, 2, 2, 2, 2]);
    }

    #[test]
    fn rejects_tampering_and_surplus() {
        let chunks = vec![vec![1; 512], vec![2; 8]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let mut proof = build_range_proof(&manifest, &chunks, 0, 1).unwrap();
        proof.chunks[0].bytes[0] = 9;
        assert_eq!(
            verify_range_proof(&proof).unwrap_err().kind,
            ErrorKind::RootMismatch
        );
    }
}
