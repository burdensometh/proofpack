use crate::error::{Error, ErrorKind, Result};
use crate::format::{FormatVersion, Manifest, ObjectId};
use crate::mirror::{AuditReport, Auditor};
use crate::read::{RangeReader, RangeRequest, RangeResponse, ReadFault, ReadReceipt};
use crate::store::{PublishFault, Repository};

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

    /// Reads a named range with an independent, resumable receipt.  A same-name
    /// retry must bind the same full object identity and request interval; the
    /// session continues from the receipt's last complete byte frontier and the
    /// returned response is the fully verified range.
    pub fn read_named_range(
        &self,
        request_id: &str,
        object: ObjectId,
        offset: u64,
        length: u64,
    ) -> Result<RangeResponse> {
        self.read_named_range_request(request_id, object, RangeRequest::new(offset, length))
    }

    /// Request-struct variant of [`Engine::read_named_range`].
    pub fn read_named_range_request(
        &self,
        request_id: &str,
        object: ObjectId,
        request: RangeRequest,
    ) -> Result<RangeResponse> {
        self.read_named_range_with_fault_request(request_id, object, request, ReadFault::None)
    }

    /// Fault-seam variant of [`Engine::read_named_range`].  An injected interruption
    /// returns [`crate::ErrorKind::ReadInterrupted`] after persisting the last
    /// complete frontier; the receipt remains resumable under the same name.
    pub fn read_named_range_with_fault(
        &self,
        request_id: &str,
        object: ObjectId,
        offset: u64,
        length: u64,
        fault: ReadFault,
    ) -> Result<RangeResponse> {
        self.read_named_range_with_fault_request(
            request_id,
            object,
            RangeRequest::new(offset, length),
            fault,
        )
    }

    /// Core named-read driver used by all convenience signatures.
    pub fn read_named_range_with_fault_request(
        &self,
        request_id: &str,
        object: ObjectId,
        request: RangeRequest,
        fault: ReadFault,
    ) -> Result<RangeResponse> {
        let reader = RangeReader::new(&self.repository);
        let mut session = reader
            .open_named_session(request_id, object, request)?
            .with_fault(fault);
        while let Some(block) = session.next_block()? {
            // Blocks are delivered through the session stream; the final response
            // below is the canonical, independently verified full-range result.
            let _ = block;
        }
        session.complete()
    }

    /// Alias emphasizing the retry/continuation flow.
    pub fn resume_named_range(
        &self,
        request_id: &str,
        object: ObjectId,
        offset: u64,
        length: u64,
    ) -> Result<RangeResponse> {
        self.read_named_range(request_id, object, offset, length)
    }

    /// Reads the current receipt for a named range read, if any.
    pub fn read_read_receipt(&self, request_id: &str) -> Result<Option<ReadReceipt>> {
        self.repository.read_read_receipt(request_id)
    }

    /// Alias spelling of [`Engine::read_named_range`] for callers that name the
    /// receipted read after the existing `read_range` flow.
    pub fn read_range_with_receipt(
        &self,
        request_id: &str,
        object: ObjectId,
        offset: u64,
        length: u64,
    ) -> Result<RangeResponse> {
        self.read_named_range(request_id, object, offset, length)
    }

    /// Fault-seam alias of [`Engine::read_named_range_with_fault`].
    pub fn read_range_with_receipt_and_fault(
        &self,
        request_id: &str,
        object: ObjectId,
        offset: u64,
        length: u64,
        fault: ReadFault,
    ) -> Result<RangeResponse> {
        self.read_named_range_with_fault(request_id, object, offset, length, fault)
    }

    /// Loads a named-read receipt through the engine's repository.
    pub fn load_read_receipt(&self, request_id: &str) -> Result<Option<ReadReceipt>> {
        self.repository.load_read_receipt(request_id)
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
