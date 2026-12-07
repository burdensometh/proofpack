use crate::error::{Error, ErrorKind, Result};
use crate::format::{FormatVersion, Manifest, ObjectId};
use crate::mirror::{AuditReport, Auditor};
use crate::read::{RangeReader, RangeRequest, RangeResponse};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeReceipt {
    pub request_id: String,
    pub source: ObjectId,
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

    /// Re-identifies existing published bytes under a new format version.
    ///
    /// The source manifest and its receipt are never rewritten.  Every source
    /// chunk is re-read and verified against the source manifest, then
    /// republished under the destination version using the same
    /// content-addressed bytes; only the positional leaf and tree digests are
    /// rebuilt.  The destination identity is bound to its own request id, so a
    /// v1 object and its v2 upgrade neither share a manifest path nor a
    /// receipt.
    pub fn upgrade(
        &self,
        request_id: &str,
        source: ObjectId,
        target_version: FormatVersion,
    ) -> Result<UpgradeReceipt> {
        self.upgrade_with_fault(request_id, source, target_version, PublishFault::None)
    }

    pub fn upgrade_with_fault(
        &self,
        request_id: &str,
        source: ObjectId,
        target_version: FormatVersion,
        fault: PublishFault,
    ) -> Result<UpgradeReceipt> {
        if request_id.is_empty() {
            return Err(Error::invalid("request id cannot be empty"));
        }
        let source_manifest = self.repository.load_manifest(source)?;
        if source_manifest.version != source.version {
            return Err(Error::new(
                ErrorKind::CorruptManifest,
                format!(
                    "source object {} declares version {}, directory says {}",
                    source, source_manifest.version, source.version
                ),
            ));
        }
        let chunks = self.repository.read_all_chunks(&source_manifest)?;
        let manifest =
            Manifest::from_chunks(target_version, source_manifest.chunk_size, &chunks)?;
        let target = manifest.id();
        if target == source {
            return Err(Error::invalid(
                "upgrade would produce the same object identity as the source",
            ));
        }
        if let Some(existing) = self.repository.read_receipt(request_id)? {
            if existing != target {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "request id {request_id:?} is bound to {existing}, not {}",
                        target
                    ),
                ));
            }
            let existing_manifest = self.repository.load_manifest(existing)?;
            return Ok(UpgradeReceipt {
                request_id: request_id.into(),
                source,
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
        self.repository.write_receipt(request_id, target)?;
        Ok(UpgradeReceipt {
            request_id: request_id.into(),
            source,
            object: target,
            object_len: manifest.object_len,
            chunks: manifest.chunk_count(),
            chunks_written: outcome.chunks_written,
            chunks_reused: outcome.chunks_reused,
            already_published: outcome.already_published,
        })
    }

    pub fn read_range(&self, object: ObjectId, offset: u64, length: u64) -> Result<RangeResponse> {        RangeReader::new(&self.repository).read(object, RangeRequest::new(offset, length))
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
