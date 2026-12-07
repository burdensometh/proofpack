//! Data model for a verifiable comparison between two immutable object versions.
//!
//! A [`DiffEnvelope`] is a self-contained statement.  It pins the full identity
//! (format version, root, object length and chunk size) of both object versions
//! and partitions the union of their logical chunk positions into ordered
//! [`DiffSegment`]s.  Every segment carries enough Merkle material for an
//! independent verifier to anchor its claims to one or both pinned roots; a
//! segment whose bytes cannot be anchored because evidence is missing is
//! reported as [`DiffStatus::Unknown`] rather than guessed.

use crate::digest::Digest;
use crate::format::ObjectId;
use crate::tree::NodePosition;

/// Verdict about a shared logical chunk position, or about a tail that exists
/// on only one side.
///
/// The status stored on the envelope is only a hint: the independent verifier
/// re-derives the effective status from the anchored evidence and rejects any
/// claim that the evidence does not support.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiffStatus {
    /// Both sides cover the span and anchor the same node digest at the same
    /// position, so every byte in the span is identical.
    Unchanged,
    /// Both sides cover the span but anchor different digests.
    Changed,
    /// The span exists only in the newer (`right`) object: a tail insertion.
    Added,
    /// The span exists only in the older (`left`) object: a tail deletion.
    Removed,
    /// The evidence needed to anchor one or both sides is missing, so the
    /// verifier cannot determine the relationship without fetching more bytes.
    Unknown,
}

impl DiffStatus {
    pub fn code(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Changed => "changed",
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse_code(value: &str) -> Option<Self> {
        Some(match value {
            "unchanged" => Self::Unchanged,
            "changed" => Self::Changed,
            "added" => Self::Added,
            "removed" => Self::Removed,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }

    /// A claimed status must agree with how many sides anchored the segment.
    /// `unknown` is the only status permitted with zero anchored sides: the
    /// leaf position is still vouched for by the pinned leaf counts, but no
    /// side could supply anchorable material for it.
    pub fn compatible_with_sides(self, sides: u8) -> bool {
        match self {
            Self::Added | Self::Removed => sides == 1,
            Self::Unchanged | Self::Changed => sides == 2,
            Self::Unknown => true,
        }
    }
}

/// Which side of a comparison a piece of evidence belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    /// The older object version.
    Left,
    /// The newer object version.
    Right,
}

impl Side {
    pub fn code(self) -> &'static str {
        match self {
            Self::Left => "left",
            Self::Right => "right",
        }
    }

    pub fn parse_code(value: &str) -> Option<Self> {
        Some(match value {
            "left" => Self::Left,
            "right" => Self::Right,
            _ => return None,
        })
    }
}

/// A Merkle node of one object version together with the frontier witnesses
/// needed to reconstruct that object's pinned root from the node.
///
/// For a leaf node (`position.level == 0`) the full chunk bytes are carried in
/// `leaf_bytes`; for an internal node only the node digest is carried, which is
/// exactly what lets an unchanged subtree skip all of its underlying bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeEvidence {
    pub side: Side,
    pub position: NodePosition,
    /// Inclusive first leaf index covered by this node in its own tree.
    pub leaf_start: u64,
    /// Exclusive last leaf index covered by this node in its own tree.
    pub leaf_end: u64,
    /// Present only for leaf nodes.  Empty for the sole leaf of an empty object.
    pub leaf_bytes: Option<Vec<u8>>,
    /// Node digest.  For a leaf it is recomputable from `leaf_bytes`; for an
    /// internal node it is the claimed subtree digest that the witnesses anchor.
    pub digest: Digest,
    /// Non-root sibling digests on the path from the node up to the root,
    /// ordered by ascending position (the same ordering used by range proofs).
    pub witnesses: Vec<(NodePosition, Digest)>,
}

impl NodeEvidence {
    pub const fn is_leaf(&self) -> bool {
        self.position.level == 0
    }

    pub fn leaf_span(&self) -> std::ops::Range<u64> {
        self.leaf_start..self.leaf_end
    }
}

/// One contiguous tile of the comparison.
///
/// Segments are ordered by leaf position and, after verification, tile the
/// union of both trees' leaf ranges without gaps or overlaps.  `left` and
/// `right` are absent only for an `unknown` segment whose side could not supply
/// any anchorable material at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffSegment {
    pub status: DiffStatus,
    /// Inclusive first shared logical chunk (leaf) index of the segment.
    pub leaf_start: u64,
    /// Exclusive last logical chunk (leaf) index of the segment.
    pub leaf_end: u64,
    pub left: Option<NodeEvidence>,
    pub right: Option<NodeEvidence>,
}

impl DiffSegment {
    pub fn leaf_span(&self) -> std::ops::Range<u64> {
        self.leaf_start..self.leaf_end
    }

    pub fn anchored_sides(&self) -> u8 {
        u8::from(self.left.is_some()) + u8::from(self.right.is_some())
    }
}

/// The complete, independently verifiable comparison of two object versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEnvelope {
    pub left_object: ObjectId,
    pub right_object: ObjectId,
    pub left_leaves: u64,
    pub right_leaves: u64,
    pub segments: Vec<DiffSegment>,
}
