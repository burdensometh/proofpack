use crate::error::{Error, Result};
use crate::tree::{NodePosition, TreeShape};
use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageSegment {
    pub chunk_index: u64,
    pub chunk_start: u64,
    pub chunk_end: u64,
    pub requested_start: u64,
    pub requested_end: u64,
}

impl CoverageSegment {
    pub fn chunk_len(self) -> u64 {
        self.chunk_end - self.chunk_start
    }

    pub fn requested_len(self) -> u64 {
        self.requested_end - self.requested_start
    }

    pub fn local_range(self) -> Range<usize> {
        (self.requested_start - self.chunk_start) as usize
            ..(self.requested_end - self.chunk_start) as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeCoverage {
    object_len: u64,
    chunk_size: u32,
    offset: u64,
    length: u64,
    segments: Vec<CoverageSegment>,
}

impl RangeCoverage {
    pub fn new(object_len: u64, chunk_size: u32, offset: u64, length: u64) -> Result<Self> {
        if chunk_size == 0 {
            return Err(Error::invalid("coverage chunk size cannot be zero"));
        }
        if length == 0 {
            return Err(Error::invalid("coverage length cannot be zero"));
        }
        let end = offset
            .checked_add(length)
            .ok_or_else(|| Error::invalid("coverage range end overflow"))?;
        if offset >= object_len || end > object_len {
            return Err(Error::invalid(format!(
                "coverage range [{offset},{end}) exceeds object length {object_len}"
            )));
        }
        let size = chunk_size as u64;
        let first = offset / size;
        let last = (end - 1) / size;
        let mut segments = Vec::with_capacity((last - first + 1) as usize);
        for index in first..=last {
            let chunk_start = index
                .checked_mul(size)
                .ok_or_else(|| Error::invalid("chunk start overflow"))?;
            let chunk_end = chunk_start
                .checked_add(size)
                .unwrap_or(u64::MAX)
                .min(object_len);
            let requested_start = offset.max(chunk_start);
            let requested_end = end.min(chunk_end);
            if requested_start >= requested_end {
                return Err(Error::invalid(format!(
                    "chunk {index} has no overlap with requested range"
                )));
            }
            segments.push(CoverageSegment {
                chunk_index: index,
                chunk_start,
                chunk_end,
                requested_start,
                requested_end,
            });
        }
        let covered: u64 = segments.iter().map(|segment| segment.requested_len()).sum();
        if covered != length {
            return Err(Error::invalid(format!(
                "coverage segments total {covered}, expected {length}"
            )));
        }
        Ok(Self {
            object_len,
            chunk_size,
            offset,
            length,
            segments,
        })
    }

    pub fn object_len(&self) -> u64 {
        self.object_len
    }

    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn length(&self) -> u64 {
        self.length
    }

    pub fn end(&self) -> u64 {
        self.offset + self.length
    }

    pub fn segments(&self) -> &[CoverageSegment] {
        &self.segments
    }

    pub fn chunk_range(&self) -> Range<u64> {
        let first = self
            .segments
            .first()
            .expect("valid coverage is non-empty")
            .chunk_index;
        let end = self
            .segments
            .last()
            .expect("valid coverage is non-empty")
            .chunk_index
            + 1;
        first..end
    }

    pub fn leaf_count(&self) -> u64 {
        if self.object_len == 0 {
            1
        } else {
            (self.object_len - 1) / self.chunk_size as u64 + 1
        }
    }

    pub fn frontier_positions(&self) -> Result<Vec<NodePosition>> {
        let shape = TreeShape::new(self.leaf_count())?;
        let chunks = self.chunk_range();
        shape.validate_leaf_range(chunks.start, chunks.end)?;
        let mut active: Vec<bool> = (0..shape.leaves())
            .map(|index| chunks.contains(&index))
            .collect();
        let mut frontier = Vec::new();
        for level in 0..shape.height() {
            let mut parents = Vec::with_capacity((active.len() + 1) / 2);
            for pair_start in (0..active.len()).step_by(2) {
                let left = active[pair_start];
                let right_exists = pair_start + 1 < active.len();
                let right = right_exists && active[pair_start + 1];
                if right_exists && left != right {
                    let missing = if left { pair_start + 1 } else { pair_start };
                    frontier.push(NodePosition::new(level, missing as u64));
                }
                parents.push(left || right);
            }
            active = parents;
        }
        frontier.sort();
        Ok(frontier)
    }

    /// Minimal frontier positions for the single contiguous chunk span this
    /// coverage describes.  New multi-range packs use
    /// [`sparse_frontier_positions`] over the union of every segment's span.
    pub fn sparse_frontier(&self) -> Result<Vec<NodePosition>> {
        let shape = TreeShape::new(self.leaf_count())?;
        let chunks = self.chunk_range();
        shape.validate_leaf_range(chunks.start, chunks.end)?;
        let active: Vec<bool> = (0..shape.leaves())
            .map(|index| chunks.contains(&index))
            .collect();
        sparse_frontier_positions(&shape, &active)
    }

    pub fn extract_from_chunks<'a>(
        &self,
        chunks: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Vec<u8>> {
        let chunks: Vec<_> = chunks.into_iter().collect();
        if chunks.len() != self.segments.len() {
            return Err(Error::invalid(format!(
                "coverage expected {} chunks, received {}",
                self.segments.len(),
                chunks.len()
            )));
        }
        let mut output = Vec::with_capacity(self.length as usize);
        for (segment, chunk) in self.segments.iter().zip(chunks) {
            if chunk.len() as u64 != segment.chunk_len() {
                return Err(Error::invalid(format!(
                    "chunk {} contains {} bytes, expected {}",
                    segment.chunk_index,
                    chunk.len(),
                    segment.chunk_len()
                )));
            }
            output.extend_from_slice(&chunk[segment.local_range()]);
        }
        if output.len() as u64 != self.length {
            return Err(Error::invalid(
                "coverage extraction returned an unexpected length",
            ));
        }
        Ok(output)
    }

    pub fn is_byte_adjacent_to(&self, next: &Self) -> bool {
        self.object_len == next.object_len
            && self.chunk_size == next.chunk_size
            && self.end() == next.offset
    }

    pub fn join(&self, next: &Self) -> Result<Self> {
        if !self.is_byte_adjacent_to(next) {
            return Err(Error::invalid(
                "coverage ranges are not adjacent under the same object shape",
            ));
        }
        Self::new(
            self.object_len,
            self.chunk_size,
            self.offset,
            self.length
                .checked_add(next.length)
                .ok_or_else(|| Error::invalid("joined coverage length overflow"))?,
        )
    }
}

/// Computes the minimal Merkle frontier for an arbitrary subset of leaves
/// given as a boolean mask indexed by leaf position.  Unlike
/// [`RangeCoverage::frontier_positions`], the active leaves may form several
/// disconnected runs (the union of the chunk spans touched by several requested
/// intervals).  For every tree pair whose two children differ in coverage the
/// digest of the uncovered sibling is emitted exactly once; the returned
/// positions are sorted and are precisely the witnesses a verifier needs to
/// fold the supplied leaves to the root.
pub fn sparse_frontier_positions(shape: &TreeShape, active: &[bool]) -> Result<Vec<NodePosition>> {
    if active.is_empty() || active.len() as u64 != shape.leaves() {
        return Err(Error::invalid(format!(
            "active leaf mask has {} entries but shape has {} leaves",
            active.len(),
            shape.leaves()
        )));
    }
    let mut covered = active.to_vec();
    let mut frontier = Vec::new();
    for level in 0..shape.height() {
        let mut parents = Vec::with_capacity((covered.len() + 1) / 2);
        let mut index = 0usize;
        while index < covered.len() {
            let left = covered[index];
            let right_exists = index + 1 < covered.len();
            let right = right_exists && covered[index + 1];
            if right_exists && left != right {
                let missing = if left { index + 1 } else { index };
                frontier.push(NodePosition::new(level, missing as u64));
            }
            parents.push(left || right);
            index += 2;
        }
        covered = parents;
    }
    frontier.sort();
    Ok(frontier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_unaligned_ranges_have_stable_segments() {
        let exact = RangeCoverage::new(1030, 512, 512, 512).unwrap();
        assert_eq!(exact.chunk_range(), 1..2);
        assert_eq!(exact.segments()[0].local_range(), 0..512);

        let unaligned = RangeCoverage::new(1030, 512, 500, 530).unwrap();
        assert_eq!(unaligned.chunk_range(), 0..3);
        assert_eq!(unaligned.segments()[0].local_range(), 500..512);
        assert_eq!(unaligned.segments()[2].local_range(), 0..6);
    }

    #[test]
    fn join_requires_true_byte_adjacency() {
        let left = RangeCoverage::new(2000, 512, 10, 100).unwrap();
        let right = RangeCoverage::new(2000, 512, 110, 90).unwrap();
        assert_eq!(left.join(&right).unwrap().length(), 190);
        let gap = RangeCoverage::new(2000, 512, 111, 90).unwrap();
        assert!(left.join(&gap).is_err());
    }
}
