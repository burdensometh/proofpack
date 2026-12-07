use crate::error::{Error, Result};
use crate::format::Manifest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeRequest {
    pub offset: u64,
    pub length: u64,
}

impl RangeRequest {
    pub const fn new(offset: u64, length: u64) -> Self {
        Self { offset, length }
    }

    pub fn end(self) -> Result<u64> {
        self.offset
            .checked_add(self.length)
            .ok_or_else(|| Error::invalid("range end overflow"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkSlice {
    pub index: u64,
    pub start: u32,
    pub end: u32,
}

impl ChunkSlice {
    pub fn len(self) -> u32 {
        self.end - self.start
    }

    pub fn is_empty(self) -> bool {
        self.start == self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangePlan {
    pub request: RangeRequest,
    pub chunks: Vec<ChunkSlice>,
}

impl RangePlan {
    pub fn for_manifest(manifest: &Manifest, request: RangeRequest) -> Result<Self> {
        let chunks = plan_slices(manifest.object_len, manifest.chunk_size, request)?;
        for slice in &chunks {
            manifest.chunks.get(slice.index as usize).ok_or_else(|| {
                Error::invalid(format!("manifest lacks planned chunk {}", slice.index))
            })?;
        }
        Ok(Self { request, chunks })
    }

    pub fn first_chunk(&self) -> u64 {
        self.chunks
            .first()
            .expect("valid range plan is non-empty")
            .index
    }

    pub fn last_chunk_exclusive(&self) -> u64 {
        self.chunks
            .last()
            .expect("valid range plan is non-empty")
            .index
            + 1
    }
}

/// Computes the canonical positional slices for a request using only the object
/// geometry (length and fixed chunk size).  The manifest-backed [`RangePlan`] uses
/// the same arithmetic so receipt progress can be validated without a manifest.
pub(crate) fn plan_slices(
    object_len: u64,
    chunk_size: u32,
    request: RangeRequest,
) -> Result<Vec<ChunkSlice>> {
    if request.length == 0 {
        return Err(Error::invalid("range length must be greater than zero"));
    }
    let end = request.end()?;
    if request.offset >= object_len || end > object_len {
        return Err(Error::invalid(format!(
            "range [{},{end}) is outside object length {object_len}",
            request.offset
        )));
    }
    let chunk_size = chunk_size as u64;
    let first = request.offset / chunk_size;
    let last = (end - 1) / chunk_size;
    let object_last = (object_len - 1) / chunk_size;
    let mut chunks = Vec::with_capacity((last - first + 1) as usize);
    for index in first..=last {
        let chunk_origin = index * chunk_size;
        // Every chunk except the object's final tail is exactly chunk_size bytes.
        let chunk_len = if index == object_last {
            object_len - chunk_origin
        } else {
            chunk_size
        };
        let start = request.offset.saturating_sub(chunk_origin).min(chunk_len) as u32;
        let local_end = end.saturating_sub(chunk_origin).min(chunk_len) as u32;
        if start >= local_end {
            return Err(Error::invalid(format!(
                "range plan produced empty slice for chunk {index}"
            )));
        }
        chunks.push(ChunkSlice {
            index,
            start,
            end: local_end,
        });
    }
    let planned: u64 = chunks.iter().map(|slice| slice.len() as u64).sum();
    if planned != request.length {
        return Err(Error::invalid(format!(
            "range plan covers {planned} bytes, expected {}",
            request.length
        )));
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{FormatVersion, Manifest};

    #[test]
    fn plans_both_unaligned_edges() {
        let manifest = Manifest::from_chunks(
            FormatVersion::V2,
            512,
            &[vec![0; 512], vec![0; 512], vec![0; 10]],
        )
        .unwrap();
        let plan = RangePlan::for_manifest(&manifest, RangeRequest::new(500, 520)).unwrap();
        assert_eq!(
            plan.chunks,
            vec![
                ChunkSlice {
                    index: 0,
                    start: 500,
                    end: 512
                },
                ChunkSlice {
                    index: 1,
                    start: 0,
                    end: 508
                }
            ]
        );
    }
}
