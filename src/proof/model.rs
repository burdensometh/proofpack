use crate::digest::Digest;
use crate::format::{FormatVersion, ObjectId};
use crate::tree::NodePosition;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkEvidence {
    pub index: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Witness {
    pub position: NodePosition,
    pub digest: Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeProof {
    pub version: FormatVersion,
    pub root: Digest,
    pub object_len: u64,
    pub chunk_size: u32,
    pub leaf_count: u64,
    pub request_offset: u64,
    pub request_len: u64,
    pub chunks: Vec<ChunkEvidence>,
    pub witnesses: Vec<Witness>,
}

impl RangeProof {
    pub fn object_id(&self) -> ObjectId {
        ObjectId {
            version: self.version,
            root: self.root,
            object_len: self.object_len,
            chunk_size: self.chunk_size,
        }
    }

    pub fn request_end(&self) -> Option<u64> {
        self.request_offset.checked_add(self.request_len)
    }

    pub fn first_chunk(&self) -> Option<u64> {
        self.chunks.first().map(|chunk| chunk.index)
    }

    pub fn last_chunk_exclusive(&self) -> Option<u64> {
        self.chunks
            .last()
            .and_then(|chunk| chunk.index.checked_add(1))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRange {
    pub object: ObjectId,
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub covered_chunks: std::ops::Range<u64>,
}
