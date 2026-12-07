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

/// Build a range proof when only the chunks inside the requested range are
/// available.  Unlike [`build_range_proof`] this never needs the bytes of
/// chunks outside the range: the manifest already records every leaf digest,
/// so the Merkle frontier witnesses are derived from those trusted digests.
///
/// `available_chunks` must supply, in order, exactly the bytes of the chunks
/// covering `[offset, offset+length)`.  Each supplied chunk is verified against
/// the manifest before use, so a corrupt or wrong-index chunk is rejected.
pub fn build_partial_range_proof(
    manifest: &Manifest,
    available_chunks: &[(u64, Vec<u8>)],
    offset: u64,
    length: u64,
) -> Result<RangeProof> {
    manifest.validate()?;
    validate_request(manifest.object_len, offset, length)?;
    let chunk_size = manifest.chunk_size as u64;
    let first = offset / chunk_size;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::invalid("range end overflow"))?;
    let last_exclusive = ((end - 1) / chunk_size) + 1;
    let expected_count = (last_exclusive - first) as usize;
    if available_chunks.len() != expected_count {
        return Err(Error::invalid(format!(
            "partial builder received {} chunks for a {expected_count}-chunk range",
            available_chunks.len()
        )));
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

    let mut evidence = Vec::with_capacity(expected_count);
    for (position, (index, bytes)) in available_chunks.iter().enumerate() {
        let expected_index = first + position as u64;
        if *index != expected_index {
            return Err(Error::invalid(format!(
                "partial chunk index {index}, expected {expected_index}"
            )));
        }
        let record = manifest
            .chunks
            .get(*index as usize)
            .ok_or_else(|| Error::invalid(format!("chunk {index} is outside the manifest")))?;
        record.verify_bytes(manifest.version, bytes)?;
        evidence.push(ChunkEvidence {
            index: *index,
            bytes: bytes.clone(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::FormatVersion;

    #[test]
    fn partial_builder_matches_full_builder_and_verifies() {
        let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 512], vec![4; 17]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();

        // Request an interior range spanning chunks 1..=2.
        let (offset, length) = (600, 700);
        let full = build_range_proof(&manifest, &chunks, offset, length).unwrap();

        let partial_input: Vec<(u64, Vec<u8>)> = (1..=2).map(|i| (i, chunks[i as usize].clone())).collect();
        let partial = build_partial_range_proof(&manifest, &partial_input, offset, length).unwrap();

        assert_eq!(full, partial);
        crate::proof::verify_range_proof(&partial).unwrap();
    }

    #[test]
    fn partial_builder_rejects_wrong_index_and_corrupt_bytes() {
        let chunks = vec![vec![1; 512], vec![2; 9]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();

        let wrong_index = vec![(0u64, chunks[1].clone())];
        assert!(build_partial_range_proof(&manifest, &wrong_index, 512, 9).is_err());

        let mut corrupt = chunks[0].clone();
        corrupt[0] ^= 0xff;
        assert!(build_partial_range_proof(&manifest, &[(0, corrupt)], 0, 10).is_err());
    }
}
