//! Independent verification of a [`DiffEnvelope`].
//!
//! The verifier has no repository access.  It anchors every piece of carried
//! evidence to the object identity pinned on the envelope, re-derives each
//! segment's effective status from the anchored digests, and checks that the
//! segments tile the union of both leaf ranges without gaps or overlaps.  A
//! claim that is not backed by anchored evidence is rejected outright rather
//! than downgraded; the only non-committal outcome is an explicitly `unknown`
//! tile whose missing side genuinely supplied nothing anchorable.

use super::anchor::{anchor_evidence, AnchoredNode};
use super::model::{DiffEnvelope, DiffSegment, DiffStatus, Side};
use crate::error::{Error, Result};
use crate::format::ObjectId;

/// Effective verdict computed purely from anchored evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSegment {
    pub status: DiffStatus,
    pub leaf_start: u64,
    pub leaf_end: u64,
    pub left: Option<AnchoredNode>,
    pub right: Option<AnchoredNode>,
}

impl VerifiedSegment {
    pub fn leaf_span(&self) -> std::ops::Range<u64> {
        self.leaf_start..self.leaf_end
    }

    pub fn byte_span(&self, chunk_size: u64, left_len: u64, right_len: u64) -> ByteSpan {
        let start = self.leaf_start.saturating_mul(chunk_size);
        let end_byte =
            |leaf_end: u64, object_len: u64| leaf_end.saturating_mul(chunk_size).min(object_len);
        ByteSpan {
            start,
            left_end: end_byte(self.leaf_end, left_len),
            right_end: end_byte(self.leaf_end, right_len),
        }
    }
}

/// Byte offsets covered by a segment on each side (`None` when the side does
/// not cover the segment, i.e. pure tail insertions/deletions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteSpan {
    pub start: u64,
    pub left_end: u64,
    pub right_end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDiff {
    pub envelope: DiffEnvelope,
    pub segments: Vec<VerifiedSegment>,
}

impl VerifiedDiff {
    pub fn counts(&self) -> std::collections::BTreeMap<DiffStatus, usize> {
        let mut counts = std::collections::BTreeMap::new();
        for segment in &self.segments {
            *counts.entry(segment.status).or_insert(0) += 1;
        }
        counts
    }
}

pub fn verify_diff(envelope: &DiffEnvelope) -> Result<VerifiedDiff> {
    verify_identity_consistency(envelope)?;
    if envelope.segments.is_empty() {
        return Err(Error::proof("diff envelope contains no segments"));
    }

    let mut verified_segments = Vec::with_capacity(envelope.segments.len());
    for segment in &envelope.segments {
        verified_segments.push(verify_segment(envelope, segment)?);
    }

    verify_tiling(envelope, &verified_segments)?;
    Ok(VerifiedDiff {
        envelope: envelope.clone(),
        segments: verified_segments,
    })
}

fn verify_identity_consistency(envelope: &DiffEnvelope) -> Result<()> {
    let left = envelope.left_object;
    let right = envelope.right_object;
    if left.version != right.version {
        return Err(Error::proof(
            "diff compares objects of different format versions",
        ));
    }
    if left.chunk_size != right.chunk_size || left.chunk_size == 0 {
        return Err(Error::proof(
            "diff objects must share the same non-zero chunk size",
        ));
    }
    let declared_left = leaf_count_for(left);
    let declared_right = leaf_count_for(right);
    if declared_left != envelope.left_leaves || declared_right != envelope.right_leaves {
        return Err(Error::proof(
            "diff leaf counts disagree with the pinned object identities",
        ));
    }
    Ok(())
}

fn leaf_count_for(identity: ObjectId) -> u64 {
    if identity.object_len == 0 {
        1
    } else {
        (identity.object_len - 1) / identity.chunk_size as u64 + 1
    }
}

fn verify_segment(envelope: &DiffEnvelope, segment: &DiffSegment) -> Result<VerifiedSegment> {
    if segment.leaf_start >= segment.leaf_end {
        return Err(Error::proof("diff segment has an empty leaf span"));
    }
    let left = match &segment.left {
        Some(evidence) => {
            if evidence.side != Side::Left {
                return Err(Error::proof("left segment evidence is tagged right"));
            }
            Some(anchor_evidence(envelope.left_object, evidence)?)
        }
        None => None,
    };
    let right = match &segment.right {
        Some(evidence) => {
            if evidence.side != Side::Right {
                return Err(Error::proof("right segment evidence is tagged left"));
            }
            Some(anchor_evidence(envelope.right_object, evidence)?)
        }
        None => None,
    };

    // Anchored evidence must agree with the segment's declared leaf span.
    for anchored in [&left, &right].into_iter().flatten() {
        if anchored.leaf_start != segment.leaf_start || anchored.leaf_end != segment.leaf_end {
            return Err(Error::proof(
                "segment leaf span does not match its anchored evidence",
            ));
        }
    }

    let sides = u8::from(left.is_some()) + u8::from(right.is_some());
    if !segment.status.compatible_with_sides(sides) {
        return Err(Error::proof(format!(
            "segment status {:?} is incompatible with {sides} anchored side(s)",
            segment.status
        )));
    }

    // Re-derive the effective status purely from anchored evidence.  The stored
    // status may only undersell (`unknown`), never overstate the evidence.
    let effective = match (&left, &right) {
        (Some(left_node), Some(right_node)) => {
            // Both sides anchored: the relationship is always decidable, so a
            // two-sided `unknown` cannot occur in a valid envelope.
            if segment.status == DiffStatus::Unknown {
                return Err(Error::proof(
                    "segment marked unknown while both sides are anchored",
                ));
            }
            if left_node.digest == right_node.digest {
                DiffStatus::Unchanged
            } else {
                DiffStatus::Changed
            }
        }
        (Some(_), None) => {
            // Only the left anchored.  It is a real deletion only when the whole
            // span lies past the right tree; inside the shared prefix the right
            // side simply failed to supply evidence, so it is unknown.
            if segment.leaf_start >= envelope.right_leaves {
                DiffStatus::Removed
            } else {
                DiffStatus::Unknown
            }
        }
        (None, Some(_)) => {
            if segment.leaf_start >= envelope.left_leaves {
                DiffStatus::Added
            } else {
                DiffStatus::Unknown
            }
        }
        // Neither side anchored: only valid as an explicit unknown, with the
        // position itself vouched for by the pinned leaf counts.
        (None, None) => DiffStatus::Unknown,
    };

    if effective != segment.status && segment.status != DiffStatus::Unknown {
        return Err(Error::proof(format!(
            "segment claims {:?} but anchored evidence proves {effective:?}",
            segment.status
        )));
    }
    // Tail insertions/deletions may only appear past the shared prefix.
    match segment.status {
        DiffStatus::Added => {
            if segment.leaf_start < envelope.left_leaves {
                return Err(Error::proof(
                    "added segment overlaps a leaf position present on the left",
                ));
            }
        }
        DiffStatus::Removed => {
            if segment.leaf_start < envelope.right_leaves {
                return Err(Error::proof(
                    "removed segment overlaps a leaf position present on the right",
                ));
            }
        }
        _ => {}
    }

    Ok(VerifiedSegment {
        status: if segment.status == DiffStatus::Unknown {
            DiffStatus::Unknown
        } else {
            effective
        },
        leaf_start: segment.leaf_start,
        leaf_end: segment.leaf_end,
        left,
        right,
    })
}

/// Tiling completeness check.
///
/// The segments must be ordered, adjacent and tile the union of both leaf
/// ranges `[0, max(left_leaves, right_leaves))` without gaps or overlaps, so
/// every logical position is accounted for by exactly one segment.  Carried
/// evidence may never cover a leaf its side does not possess.  A side is not
/// required to anchor every leaf: positions inside an `unknown` tile are
/// deliberately unprovable on that side by design, and a tail leaf whose bytes
/// are missing on its only owning side is a zero-anchor unknown.
fn verify_tiling(envelope: &DiffEnvelope, segments: &[VerifiedSegment]) -> Result<()> {
    let union_end = envelope.left_leaves.max(envelope.right_leaves);
    let mut cursor = 0u64;
    for segment in segments {
        if segment.leaf_start != cursor {
            return Err(Error::proof(format!(
                "diff tiling has a gap or overlap at leaf {cursor}"
            )));
        }
        if segment.leaf_end > union_end {
            return Err(Error::proof(
                "diff segment extends past the union leaf range",
            ));
        }
        if segment.left.is_some() && segment.leaf_end > envelope.left_leaves {
            return Err(Error::proof(
                "left evidence covers a leaf the left object lacks",
            ));
        }
        if segment.right.is_some() && segment.leaf_end > envelope.right_leaves {
            return Err(Error::proof(
                "right evidence covers a leaf the right object lacks",
            ));
        }
        cursor = segment.leaf_end;
    }
    if cursor != union_end {
        return Err(Error::proof(
            "diff tiling does not reach the end of the union leaf range",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{FormatVersion, Manifest};

    fn manifest(chunks: &[Vec<u8>]) -> Manifest {
        Manifest::from_chunks(FormatVersion::V2, 512, chunks).unwrap()
    }

    #[test]
    fn identical_tree_tiles_into_maximal_witness_only_subtrees() {
        // Four leaves, height 2.  The root (level 2) is the pinned identity and
        // is never carried; the largest anchorable subtrees are the two level-1
        // nodes, each covering two leaves.  Both must collapse without bytes.
        let chunks = vec![vec![1; 512], vec![2; 512], vec![3; 512], vec![4; 512]];
        let left = manifest(&chunks);
        let right = manifest(&chunks);
        let mut available = std::collections::BTreeMap::new();
        for (index, bytes) in chunks.iter().enumerate() {
            available.insert(index as u64, bytes.clone());
        }
        let envelope = crate::diff::plan_diff(&left, &right, &available, &available).unwrap();
        let verified = verify_diff(&envelope).unwrap();
        assert_eq!(verified.segments.len(), 2);
        assert!(verified
            .segments
            .iter()
            .all(|segment| segment.status == DiffStatus::Unchanged));
        assert_eq!(verified.segments[0].leaf_span(), 0..2);
        assert_eq!(verified.segments[1].leaf_span(), 2..4);
        for segment in &envelope.segments {
            assert!(segment.left.as_ref().unwrap().leaf_bytes.is_none());
            assert!(segment.right.as_ref().unwrap().leaf_bytes.is_none());
        }
    }

    #[test]
    fn identical_odd_tree_is_fully_unchanged_without_leaf_bytes() {
        // Five leaves require a unary-tail node, so the maximal tiling has more
        // than one internal tile; every tile must still be unchanged and carry
        // witnesses rather than chunk bytes.
        let chunks = vec![
            vec![1; 512],
            vec![2; 512],
            vec![3; 512],
            vec![4; 512],
            vec![5; 9],
        ];
        let left = manifest(&chunks);
        let right = manifest(&chunks);
        let mut available = std::collections::BTreeMap::new();
        for (index, bytes) in chunks.iter().enumerate() {
            available.insert(index as u64, bytes.clone());
        }
        let envelope = crate::diff::plan_diff(&left, &right, &available, &available).unwrap();
        let verified = verify_diff(&envelope).unwrap();
        assert!(!verified.segments.is_empty());
        assert!(verified
            .segments
            .iter()
            .all(|segment| segment.status == DiffStatus::Unchanged));
        // Even though every chunk was available, an unchanged comparison needs
        // none of the raw bytes: internal digests plus witnesses suffice.
        assert!(envelope.segments.iter().all(|segment| segment
            .left
            .as_ref()
            .is_some_and(|evidence| evidence.leaf_bytes.is_none())
            && segment
                .right
                .as_ref()
                .is_some_and(|evidence| evidence.leaf_bytes.is_none())));
    }
}
