use crate::diff::{plan_diff, DiffEnvelope};
use crate::error::{Error, ErrorKind, Result};
use crate::format::{FormatVersion, Manifest, ObjectId};
use crate::mirror::{AuditReport, Auditor};
use crate::read::{RangeReader, RangeRequest, RangeResponse};
use crate::store::{PublishFault, Repository};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishReceipt {
    pub request_id: String,
    pub object: ObjectId,
    pub object_len: u64,
    pub chunks: u64,
    pub chunks_written: usize,
    pub chunks_reused: usize,
    pub already_published: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSource {
    Primary,
    Mirror,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourcedRangeResponse {
    pub source: ReadSource,
    pub response: RangeResponse,
}

pub struct Engine {
    repository: Repository,
}

impl Engine {
    pub const fn new(repository: Repository) -> Self {
        Self { repository }
    }

    pub fn repository(&self) -> &Repository {
        &self.repository
    }

    pub fn publish_bytes(
        &self,
        request_id: &str,
        bytes: &[u8],
        chunk_size: u32,
        version: FormatVersion,
    ) -> Result<PublishReceipt> {
        self.publish_bytes_with_fault(request_id, bytes, chunk_size, version, PublishFault::None)
    }

    pub fn publish_bytes_with_fault(
        &self,
        request_id: &str,
        bytes: &[u8],
        chunk_size: u32,
        version: FormatVersion,
        fault: PublishFault,
    ) -> Result<PublishReceipt> {
        if request_id.is_empty() {
            return Err(Error::invalid("request id cannot be empty"));
        }
        let chunks = split_chunks(bytes, chunk_size)?;
        let manifest = Manifest::from_chunks(version, chunk_size, &chunks)?;
        if let Some(existing) = self.repository.read_receipt(request_id)? {
            if existing != manifest.id() {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "request id {request_id:?} is bound to {existing}, not {}",
                        manifest.id()
                    ),
                ));
            }
            let existing_manifest = self.repository.load_manifest(existing)?;
            return Ok(PublishReceipt {
                request_id: request_id.into(),
                object: existing,
                object_len: existing_manifest.object_len,
                chunks: existing_manifest.chunk_count(),
                chunks_written: 0,
                chunks_reused: existing_manifest.chunks.len(),
                already_published: true,
            });
        }
        let outcome = self
            .repository
            .publish_with_fault(&manifest, &chunks, fault)?;
        self.repository.write_receipt(request_id, manifest.id())?;
        Ok(PublishReceipt {
            request_id: request_id.into(),
            object: manifest.id(),
            object_len: manifest.object_len,
            chunks: manifest.chunk_count(),
            chunks_written: outcome.chunks_written,
            chunks_reused: outcome.chunks_reused,
            already_published: outcome.already_published,
        })
    }

    pub fn read_range(&self, object: ObjectId, offset: u64, length: u64) -> Result<RangeResponse> {
        RangeReader::new(&self.repository).read(object, RangeRequest::new(offset, length))
    }

    pub fn read_with_mirror(
        &self,
        mirror: &Repository,
        object: ObjectId,
        offset: u64,
        length: u64,
    ) -> Result<SourcedRangeResponse> {
        let request = RangeRequest::new(offset, length);
        match RangeReader::new(&self.repository).read(object, request) {
            Ok(response) => Ok(SourcedRangeResponse {
                source: ReadSource::Primary,
                response,
            }),
            Err(primary_error)
                if matches!(
                    primary_error.kind,
                    ErrorKind::MissingChunk | ErrorKind::CorruptChunk | ErrorKind::NotFound
                ) =>
            {
                let response = RangeReader::new(mirror).read(object, request).map_err(|mirror_error| {
                    Error::new(
                        mirror_error.kind,
                        format!("primary read failed ({primary_error}); mirror read failed ({mirror_error})"),
                    )
                })?;
                response.verify()?;
                Ok(SourcedRangeResponse {
                    source: ReadSource::Mirror,
                    response,
                })
            }
            Err(error) => Err(error),
        }
    }

    pub fn audit_mirror(&self, object: ObjectId, mirror: &Repository) -> Result<AuditReport> {
        Auditor::new(&self.repository).audit(object, mirror)
    }

    /// Compare two object versions held in this repository.
    pub fn diff_objects(&self, left: ObjectId, right: ObjectId) -> Result<DiffEnvelope> {
        self.diff_objects_against(left, &self.repository, right)
    }

    /// Compare two object versions that may live in different repositories
    /// (for example the previous primary copy and the new one).  Chunk bytes
    /// that are missing locally degrade the affected tiles to `unknown`
    /// instead of aborting the comparison; manifest digests and Merkle
    /// witnesses are always available through the manifests themselves.
    pub fn diff_objects_against(
        &self,
        left: ObjectId,
        right_repository: &Repository,
        right: ObjectId,
    ) -> Result<DiffEnvelope> {
        let left_manifest = self.repository.load_manifest(left)?;
        let right_manifest = right_repository.load_manifest(right)?;
        let left_bytes = available_chunks(&self.repository, &left_manifest);
        let right_bytes = available_chunks(right_repository, &right_manifest);
        plan_diff(&left_manifest, &right_manifest, &left_bytes, &right_bytes)
    }
}

/// Loads every locally available chunk for a manifest.  Missing or corrupt
/// chunk files are omitted rather than fatal: the diff planner turns positions
/// that depend on them into `unknown` tiles.
fn available_chunks(repository: &Repository, manifest: &Manifest) -> BTreeMap<u64, Vec<u8>> {
    let mut available = BTreeMap::new();
    for record in &manifest.chunks {
        if let Ok(bytes) = repository.read_chunk(manifest, record.index) {
            available.insert(record.index, bytes);
        }
    }
    available
}

pub fn split_chunks(bytes: &[u8], chunk_size: u32) -> Result<Vec<Vec<u8>>> {
    if chunk_size == 0 {
        return Err(Error::invalid("chunk size cannot be zero"));
    }
    if bytes.is_empty() {
        return Ok(vec![Vec::new()]);
    }
    Ok(bytes
        .chunks(chunk_size as usize)
        .map(|chunk| chunk.to_vec())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_object_has_one_logical_chunk() {
        assert_eq!(split_chunks(b"", 512).unwrap(), vec![Vec::<u8>::new()]);
    }
}
