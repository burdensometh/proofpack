//! Independent anchoring of a single [`NodeEvidence`] to a pinned object root.
//!
//! This module never touches a repository.  Given the full object identity that
//! the diff envelope pins for one side, it rebuilds the node digest from leaf
//! bytes when present, validates the node's declared leaf span against the tree
//! shape, folds the frontier witnesses upward, and demands that the result be
//! exactly the pinned root.

use super::model::NodeEvidence;
use crate::error::{Error, Result};
use crate::format::ObjectId;
use crate::tree::{hash_leaf, hash_node, hash_unary, NodePosition, TreeShape};
use std::collections::{BTreeMap, BTreeSet};

/// Outcome of successfully anchoring evidence: the digest it proves and the
/// exact leaf span that digest covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchoredNode {
    pub digest: crate::digest::Digest,
    pub leaf_start: u64,
    pub leaf_end: u64,
}

/// Number of leaves covered by a node at `level` whose index is `index`,
/// following the same unary-tail rule as [`crate::tree::Tree`].
pub fn node_leaf_span(shape: TreeShape, position: NodePosition) -> Option<std::ops::Range<u64>> {
    if !shape.contains(position) {
        return None;
    }
    let base = 1u64.checked_shl(position.level)?;
    let start = position.index.checked_mul(base)?;
    let mut end = start.checked_add(base)?;
    if end > shape.leaves() {
        end = shape.leaves();
    }
    if start >= end {
        return None;
    }
    Some(start..end)
}

pub fn anchor_evidence(identity: ObjectId, evidence: &NodeEvidence) -> Result<AnchoredNode> {
    if !identity.chunk_size.is_power_of_two() {
        return Err(Error::proof(
            "anchoring requires a non-zero power-of-two chunk size",
        ));
    }
    let leaf_count = if identity.object_len == 0 {
        1
    } else {
        (identity.object_len - 1) / identity.chunk_size as u64 + 1
    };
    let shape = TreeShape::new(leaf_count)?;
    if !shape.contains(evidence.position) || evidence.position == shape.root() {
        return Err(Error::proof(
            "diff node position is outside the non-root tree shape",
        ));
    }
    let span = node_leaf_span(shape, evidence.position)
        .ok_or_else(|| Error::proof("diff node declares a span outside its object shape"))?;
    if span.start != evidence.leaf_start || span.end != evidence.leaf_end {
        return Err(Error::proof(format!(
            "node {:?} span must be [{},{}), envelope claims [{},{})",
            evidence.position, span.start, span.end, evidence.leaf_start, evidence.leaf_end
        )));
    }

    let digest = if evidence.is_leaf() {
        let bytes = evidence
            .leaf_bytes
            .as_ref()
            .ok_or_else(|| Error::proof("leaf evidence is missing its chunk bytes"))?;
        let expected_len = expected_leaf_len(
            identity.object_len,
            identity.chunk_size,
            leaf_count,
            evidence.position.index,
        )?;
        if bytes.len() as u64 != expected_len {
            return Err(Error::proof(format!(
                "leaf {} has {} bytes, expected {expected_len}",
                evidence.position.index,
                bytes.len()
            )));
        }
        let recomputed = hash_leaf(identity.version, evidence.position.index, bytes);
        if recomputed != evidence.digest {
            return Err(Error::proof(
                "leaf evidence digest does not match its declared node digest",
            ));
        }
        recomputed
    } else {
        if evidence.leaf_bytes.is_some() {
            return Err(Error::proof(
                "internal node evidence must not carry leaf bytes",
            ));
        }
        evidence.digest
    };

    let mut witness_map = BTreeMap::new();
    for (position, witness_digest) in &evidence.witnesses {
        if !shape.contains(*position) || *position == shape.root() {
            return Err(Error::proof("diff witness is outside the non-root shape"));
        }
        if witness_map.insert(*position, *witness_digest).is_some() {
            return Err(Error::proof("duplicate diff witness position"));
        }
    }

    let mut current = BTreeMap::new();
    current.insert(evidence.position, digest);
    let mut used = BTreeSet::new();
    for level in evidence.position.level..shape.height() {
        let width = shape.width(level);
        let parent_indices: BTreeSet<u64> = current.keys().map(|node| node.index / 2).collect();
        let mut next = BTreeMap::new();
        for parent in parent_indices {
            let left_position = NodePosition::new(level, parent * 2);
            let left = current
                .get(&left_position)
                .copied()
                .or_else(|| take_witness(&witness_map, &mut used, left_position))
                .ok_or_else(|| Error::proof("diff evidence is missing a left witness"))?;
            let right_index = left_position.index + 1;
            let parent_digest = if right_index < width {
                let right_position = NodePosition::new(level, right_index);
                let right = current
                    .get(&right_position)
                    .copied()
                    .or_else(|| take_witness(&witness_map, &mut used, right_position))
                    .ok_or_else(|| Error::proof("diff evidence is missing a right witness"))?;
                hash_node(identity.version, level + 1, left, right)
            } else {
                hash_unary(identity.version, level + 1, left)
            };
            next.insert(NodePosition::new(level + 1, parent), parent_digest);
        }
        current = next;
    }

    if used.len() != witness_map.len() {
        return Err(Error::proof("diff evidence contains surplus witnesses"));
    }
    if current.len() != 1 {
        return Err(Error::proof(
            "diff evidence did not converge to a single root",
        ));
    }
    let (root_position, rebuilt_root) = current.into_iter().next().expect("single entry");
    if root_position != shape.root() || rebuilt_root != identity.root {
        return Err(Error::new(
            crate::error::ErrorKind::RootMismatch,
            "diff evidence reconstructed a different object root",
        ));
    }
    Ok(AnchoredNode {
        digest,
        leaf_start: span.start,
        leaf_end: span.end,
    })
}

fn take_witness(
    map: &BTreeMap<NodePosition, crate::digest::Digest>,
    used: &mut BTreeSet<NodePosition>,
    position: NodePosition,
) -> Option<crate::digest::Digest> {
    map.get(&position).copied().map(|digest| {
        used.insert(position);
        digest
    })
}

fn expected_leaf_len(object_len: u64, chunk_size: u32, leaf_count: u64, index: u64) -> Result<u64> {
    if index >= leaf_count {
        return Err(Error::proof("anchored leaf index is outside the tree"));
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
    use crate::diff::Side;
    use crate::format::{FormatVersion, Manifest};

    #[test]
    fn leaf_and_subtree_spans_follow_unary_shape() {
        let shape = TreeShape::new(5).unwrap();
        assert_eq!(node_leaf_span(shape, NodePosition::new(0, 4)), Some(4..5));
        assert_eq!(node_leaf_span(shape, NodePosition::new(1, 2)), Some(4..5));
        assert_eq!(node_leaf_span(shape, NodePosition::new(2, 1)), Some(4..5));
        assert_eq!(node_leaf_span(shape, NodePosition::new(1, 0)), Some(0..2));
        assert_eq!(node_leaf_span(shape, NodePosition::new(2, 0)), Some(0..4));
        assert!(node_leaf_span(shape, NodePosition::new(1, 9)).is_none());
    }

    #[test]
    fn internal_anchor_skips_underlying_bytes() {
        // Five leaves: node (2,0) covers leaves 0..4 and sits below the root.
        let chunks = vec![
            vec![1; 512],
            vec![2; 512],
            vec![3; 512],
            vec![4; 512],
            vec![5; 19],
        ];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let evidence = crate::diff::build::node_evidence_from_tree(
            &manifest,
            &crate::tree::Tree::from_leaf_digests(
                manifest.version,
                manifest.chunks.iter().map(|r| r.leaf_digest).collect(),
            )
            .unwrap(),
            Side::Left,
            NodePosition::new(2, 0),
            None,
        )
        .unwrap()
        .expect("subtree node evidence");
        assert!(evidence.leaf_bytes.is_none());
        let anchored = anchor_evidence(manifest.id(), &evidence).unwrap();
        assert_eq!(anchored.leaf_start, 0);
        assert_eq!(anchored.leaf_end, 4);
    }
}
