use crate::format::ObjectId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishFault {
    None,
    AfterChunk(usize),
    BeforeManifestRename,
}

impl Default for PublishFault {
    fn default() -> Self {
        Self::None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishOutcome {
    pub object: ObjectId,
    pub chunks_written: usize,
    pub chunks_reused: usize,
    pub already_published: bool,
}
