//! Construction of a verifiable diff from two manifests and the chunk bytes
//! that are locally available.
//!
//! The planner walks the two Merkle trees in lock-step by node *position*.  A
//! node digest is treated as equal only when the two nodes occupy the same
//! `(level, index)` position and cover the exact same leaf span: identical
//! digests appearing at different positions never collapse into one range.
//! Equal internal nodes become a single `unchanged` segment whose evidence
//! carries only the node digest plus frontier witnesses, so none of the bytes
//! underneath have to be fetched.  Whenever a required chunk byte is missing the
//! affected position is emitted as [`DiffStatus::Unknown`] with whatever
//! one-sided evidence can still be anchored.

use super::anchor::node_leaf_span;
use super::model::{DiffEnvelope, DiffSegment, DiffStatus, NodeEvidence, Side};
use crate::error::{Error, Result};
use crate::format::Manifest;
use crate::tree::{NodePosition, Tree, TreeShape};
use std::collections::{BTreeMap, BTreeSet};

/// Builds the diff envelope for two object versions.
///
/// `left_bytes` and `right_bytes` contain exactly the chunk bytes that the
/// caller was able to obtain for each side, keyed by chunk index.  Missing
/// indices degrade the affected segments to `unknown` instead of failing the
/// whole comparison.
pub fn plan_diff(
    left_manifest: &Manifest,
    right_manifest: &Manifest,
    left_bytes: &BTreeMap<u64, Vec<u8>>,
    right_bytes: &BTreeMap<u64, Vec<u8>>,
) -> Result<DiffEnvelope> {
    left_manifest.validate()?;
    right_manifest.validate()?;
    check_compatible(left_manifest, right_manifest)?;

    let left_tree = Tree::from_leaf_digests(
        left_manifest.version,
        left_manifest.chunks.iter().map(|r| r.leaf_digest).collect(),
    )?;
    let right_tree = Tree::from_leaf_digests(
        right_manifest.version,
        right_manifest
            .chunks
            .iter()
            .map(|r| r.leaf_digest)
            .collect(),
    )?;
    let left_shape = left_tree.shape();
    let right_shape = right_tree.shape();
    let left_leaves = left_shape.leaves();
    let right_leaves = right_shape.leaves();
    let common = left_leaves.min(right_leaves);

    let mut ctx = BuildContext {
        left_manifest,
        right_manifest,
        left_tree: &left_tree,
        right_tree: &right_tree,
        left_shape,
        right_shape,
        left_bytes,
        right_bytes,
        common,
        claimed: BTreeSet::new(),
        segments: Vec::new(),
    };

    // Shared prefix, bottom-up: sweep levels from the deepest upward so the
    // largest identical subtrees are claimed before their children.  A node is
    // collapsed into one witness-backed tile only when both trees contain the
    // same position, that position covers the exact same leaf span on both
    // sides, the span stays inside the shared prefix, and its leaves are still
    // unclaimed.  Roots are skipped: they are the pinned identities.
    ctx.sweep_identical_subtrees()?;

    // Any shared leaf not claimed by a subtree tile is decided leaf by leaf.
    for leaf in 0..common {
        if !ctx.claimed.contains(&leaf) {
            ctx.emit_shared_leaf(leaf)?;
        }
    }

    // One-sided tails are emitted separately as the largest anchorable subtrees.
    ctx.emit_tail(Side::Left, common, left_leaves)?;
    ctx.emit_tail(Side::Right, common, right_leaves)?;

    debug_assert_eq!(ctx.claimed.len() as u64, common);
    ctx.segments
        .sort_by_key(|segment| (segment.leaf_start, segment.leaf_end));
    let envelope = DiffEnvelope {
        left_object: left_manifest.id(),
        right_object: right_manifest.id(),
        left_leaves,
        right_leaves,
        segments: ctx.segments,
    };
    super::verify::verify_diff(&envelope)?;
    Ok(envelope)
}

fn check_compatible(left: &Manifest, right: &Manifest) -> Result<()> {
    if left.version != right.version {
        return Err(Error::invalid(
            "diff requires both objects to use the same Merkle format version",
        ));
    }
    if left.chunk_size != right.chunk_size {
        return Err(Error::invalid(
            "diff requires both objects to use the same chunk size so logical ranges align",
        ));
    }
    Ok(())
}

struct BuildContext<'a> {
    left_manifest: &'a Manifest,
    right_manifest: &'a Manifest,
    left_tree: &'a Tree,
    right_tree: &'a Tree,
    left_shape: TreeShape,
    right_shape: TreeShape,
    left_bytes: &'a BTreeMap<u64, Vec<u8>>,
    right_bytes: &'a BTreeMap<u64, Vec<u8>>,
    common: u64,
    /// Shared-prefix leaf indices already assigned to a segment.
    claimed: BTreeSet<u64>,
    segments: Vec<DiffSegment>,
}

impl<'a> BuildContext<'a> {
    /// Bottom-up sweep that collapses the largest identical subtrees first.
    ///
    /// At every level from the deepest up to just below each root, every node
    /// position present on both trees is considered.  A node becomes an
    /// `unchanged` tile only when both trees place a node at the same position,
    /// the two nodes cover the same leaf span, that span lies wholly inside the
    /// shared prefix, none of its leaves are claimed yet, and the two digests
    /// match.  Sweeping deep-to-shallow guarantees maximality: a parent is only
    /// considered after every child has had its chance to be claimed.
    fn sweep_identical_subtrees(&mut self) -> Result<()> {
        let deepest = self.left_shape.height().max(self.right_shape.height());
        // Deepest non-root level first, root level last (and skipped): for a
        // tree of height H this visits H-1, H-2, ..., 1.
        for level in (1..deepest).rev() {
            let width = self
                .left_shape
                .width(level)
                .max(self.right_shape.width(level));
            for index in 0..width {
                let position = NodePosition::new(level, index);
                if position == self.left_shape.root() || position == self.right_shape.root() {
                    continue;
                }
                let Some(left_span) = self.span_for(Side::Left, position) else {
                    continue;
                };
                let Some(right_span) = self.span_for(Side::Right, position) else {
                    continue;
                };
                if left_span != right_span || left_span.end > self.common {
                    continue;
                }
                if !self.span_unclaimed(&left_span) {
                    continue;
                }
                let left_digest = self.left_tree.digest(position)?;
                let right_digest = self.right_tree.digest(position)?;
                if left_digest == right_digest {
                    self.emit_shared_subtree(position, left_span)?;
                }
            }
        }
        Ok(())
    }

    fn span_unclaimed(&self, span: &std::ops::Range<u64>) -> bool {
        span.clone().all(|leaf| !self.claimed.contains(&leaf))
    }

    fn emit_shared_leaf(&mut self, index: u64) -> Result<()> {
        if !self.claimed.insert(index) {
            return Ok(());
        }
        let position = NodePosition::new(0, index);
        let left_digest = self.left_tree.digest(position)?;
        let right_digest = self.right_tree.digest(position)?;
        let left = self.leaf_evidence(Side::Left, index)?;
        let right = self.leaf_evidence(Side::Right, index)?;
        let status = match (&left, &right) {
            (Some(_), Some(_)) => {
                if left_digest == right_digest {
                    DiffStatus::Unchanged
                } else {
                    DiffStatus::Changed
                }
            }
            // A missing byte on either side makes the relationship unprovable.
            _ => DiffStatus::Unknown,
        };
        self.segments.push(DiffSegment {
            status,
            leaf_start: index,
            leaf_end: index + 1,
            left,
            right,
        });
        Ok(())
    }

    fn emit_shared_subtree(
        &mut self,
        position: NodePosition,
        span: std::ops::Range<u64>,
    ) -> Result<()> {
        for leaf in span.clone() {
            if !self.claimed.insert(leaf) {
                // Already covered by a finer-grained tile; nothing to do.
                return Ok(());
            }
        }
        let left = node_evidence_from_tree(
            self.left_manifest,
            self.left_tree,
            Side::Left,
            position,
            None,
        )?;
        let right = node_evidence_from_tree(
            self.right_manifest,
            self.right_tree,
            Side::Right,
            position,
            None,
        )?;
        self.segments.push(DiffSegment {
            status: DiffStatus::Unchanged,
            leaf_start: span.start,
            leaf_end: span.end,
            left,
            right,
        });
        Ok(())
    }

    /// Emit leaves `[start, end)` that exist on only one side, grouped into the
    /// largest anchorable subtrees.  Missing bytes degrade the tile to
    /// `unknown` while still covering the leaf position.
    fn emit_tail(&mut self, side: Side, start: u64, end: u64) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        let (manifest, tree, shape, bytes) = match side {
            Side::Left => (
                self.left_manifest,
                self.left_tree,
                self.left_shape,
                self.left_bytes,
            ),
            Side::Right => (
                self.right_manifest,
                self.right_tree,
                self.right_shape,
                self.right_bytes,
            ),
        };
        let mut cursor = start;
        while cursor < end {
            let position = largest_fitting_node(shape, cursor, end)?;
            let span = node_leaf_span(shape, position).expect("fitted node has a span");
            let evidence = node_evidence(manifest, tree, side, position, bytes)?;
            let status = match evidence {
                Some(_) => {
                    if side == Side::Right {
                        DiffStatus::Added
                    } else {
                        DiffStatus::Removed
                    }
                }
                None => DiffStatus::Unknown,
            };
            let mut segment = DiffSegment {
                status,
                leaf_start: span.start,
                leaf_end: span.end,
                left: None,
                right: None,
            };
            match side {
                Side::Left => segment.left = evidence,
                Side::Right => segment.right = evidence,
            }
            self.segments.push(segment);
            cursor = span.end;
        }
        Ok(())
    }

    fn leaf_evidence(&self, side: Side, index: u64) -> Result<Option<NodeEvidence>> {
        let position = NodePosition::new(0, index);
        match side {
            Side::Left => node_evidence(
                self.left_manifest,
                self.left_tree,
                side,
                position,
                self.left_bytes,
            ),
            Side::Right => node_evidence(
                self.right_manifest,
                self.right_tree,
                side,
                position,
                self.right_bytes,
            ),
        }
    }

    fn span_for(&self, side: Side, position: NodePosition) -> Option<std::ops::Range<u64>> {
        let shape = self.shape(side);
        node_leaf_span(shape, position)
    }

    fn shape(&self, side: Side) -> TreeShape {
        match side {
            Side::Left => self.left_shape,
            Side::Right => self.right_shape,
        }
    }
}

/// Largest node whose span starts exactly at `cursor` and ends at or before
/// `end`, following the unary-tail shape.
fn largest_fitting_node(shape: TreeShape, cursor: u64, end: u64) -> Result<NodePosition> {
    let mut level = shape.height();
    loop {
        let base = 1u64
            .checked_shl(level)
            .ok_or_else(|| Error::invalid("diff node level overflow"))?;
        let index = cursor / base;
        let position = NodePosition::new(level, index);
        if shape.contains(position) {
            if let Some(span) = node_leaf_span(shape, position) {
                if span.start == cursor && span.end <= end {
                    return Ok(position);
                }
            }
        }
        if level == 0 {
            return Err(Error::invalid(
                "tail decomposition could not fit a leaf node",
            ));
        }
        level -= 1;
    }
}

/// Builds evidence for any node.  Leaf nodes require the chunk bytes and return
/// `None` when they are unavailable; internal nodes never need chunk bytes.
pub fn node_evidence(
    manifest: &Manifest,
    tree: &Tree,
    side: Side,
    position: NodePosition,
    available_bytes: &BTreeMap<u64, Vec<u8>>,
) -> Result<Option<NodeEvidence>> {
    let shape = tree.shape();
    if !shape.contains(position) {
        return Err(Error::invalid("evidence position is outside the tree"));
    }
    if position == shape.root() {
        return Err(Error::invalid("root node needs no evidence"));
    }
    let leaf_bytes = if position.level == 0 {
        match available_bytes.get(&position.index) {
            Some(bytes) => Some(bytes.clone()),
            None => return Ok(None),
        }
    } else {
        None
    };
    node_evidence_from_tree(manifest, tree, side, position, leaf_bytes)
}

/// Evidence builder used when leaf bytes have already been resolved.  Pass
/// `None` for internal nodes; for a leaf node pass the resolved chunk bytes.
pub fn node_evidence_from_tree(
    manifest: &Manifest,
    tree: &Tree,
    side: Side,
    position: NodePosition,
    leaf_bytes: Option<Vec<u8>>,
) -> Result<Option<NodeEvidence>> {
    let shape = tree.shape();
    let span = node_leaf_span(shape, position)
        .ok_or_else(|| Error::invalid("evidence position is outside the tree"))?;
    if position == shape.root() {
        return Err(Error::invalid("root node needs no evidence"));
    }
    let (digest, leaf_bytes) = if position.level == 0 {
        let bytes = leaf_bytes
            .ok_or_else(|| Error::invalid("leaf evidence requires resolved chunk bytes"))?;
        let record = manifest
            .chunks
            .get(position.index as usize)
            .ok_or_else(|| Error::invalid("leaf index is outside the manifest"))?;
        record.verify_bytes(manifest.version, &bytes)?;
        (record.leaf_digest, Some(bytes))
    } else {
        if leaf_bytes.is_some() {
            return Err(Error::invalid(
                "internal node evidence must not carry leaf bytes",
            ));
        }
        (tree.digest(position)?, None)
    };
    let witnesses = tree.frontier(span.start, span.end)?.into_iter().collect();
    Ok(Some(NodeEvidence {
        side,
        position,
        leaf_start: span.start,
        leaf_end: span.end,
        leaf_bytes,
        digest,
        witnesses,
    }))
}
