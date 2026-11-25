use super::{ChunkEvidence, RangeProof, Witness};
use crate::error::{Error, Result};
use crate::format::Manifest;
use crate::tree::{NodePosition, Tree, TreeShape};

pub fn build_range_proof(
    manifest: &Manifest,
    chunks: &[Vec<u8>],
    offset: u64,
    length: u64,
) -> Result<RangeProof> {
    manifest.validate()?;
    validate_request(manifest.object_len, offset, length)?;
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
    let first = offset / manifest.chunk_size as u64;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::invalid("range end overflow"))?;
    let last_exclusive = ((end - 1) / manifest.chunk_size as u64) + 1;
    let leaves = manifest
        .chunks
        .iter()
        .map(|record| record.leaf_digest)
        .collect();
    let tree = Tree::from_leaf_digests(manifest.version, leaves)?;
    if tree.root() != manifest.root {
        return Err(Error::invalid("manifest and tree root disagree"));
    }
    let mut evidence = Vec::with_capacity((last_exclusive - first) as usize);
    for index in first..last_exclusive {
        evidence.push(ChunkEvidence {
            index,
            bytes: chunks[index as usize].clone(),
        });
    }
    let witnesses = tree
        .frontier(first, last_exclusive)?
        .into_iter()
        .map(|(position, digest)| Witness { position, digest })
        .collect();
    Ok(RangeProof {
        version: manifest.version,
        root: manifest.root,
        object_len: manifest.object_len,
        chunk_size: manifest.chunk_size,
        leaf_count: manifest.chunk_count(),
        request_offset: offset,
        request_len: length,
        chunks: evidence,
        witnesses,
    })
}

pub fn frontier_positions(
    shape: TreeShape,
    first: u64,
    last_exclusive: u64,
) -> Result<Vec<NodePosition>> {
    shape.validate_leaf_range(first, last_exclusive)?;
    let mut active: Vec<bool> = (0..shape.leaves())
        .map(|index| index >= first && index < last_exclusive)
        .collect();
    let mut out = Vec::new();
    for level in 0..shape.height() {
        let mut parents = Vec::with_capacity((active.len() + 1) / 2);
        let mut index = 0usize;
        while index < active.len() {
            let left = active[index];
            let right_exists = index + 1 < active.len();
            let right = right_exists && active[index + 1];
            if right_exists && (left ^ right) {
                out.push(NodePosition::new(
                    level,
                    if left {
                        (index + 1) as u64
                    } else {
                        index as u64
                    },
                ));
            }
            parents.push(left || right);
            index += 2;
        }
        active = parents;
    }
    out.sort();
    Ok(out)
}

pub(crate) fn validate_request(object_len: u64, offset: u64, length: u64) -> Result<()> {
    if length == 0 {
        return Err(Error::invalid("range length must be greater than zero"));
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::invalid("range end overflow"))?;
    if offset >= object_len || end > object_len {
        return Err(Error::invalid(format!(
            "range [{offset},{end}) is outside object length {object_len}"
        )));
    }
    Ok(())
}
