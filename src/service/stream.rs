//! Bounded-memory publication from a non-rewindable byte stream.
//!
//! The all-at-once [`Engine::publish_bytes`] entry keeps the complete object in
//! a `&[u8]`.  This module provides the streaming counterpart: the input is
//! consumed once through [`std::io::Read`] in fixed configured blocks, each
//! block is durably written to the content-addressed chunk store as soon as it
//! is read, and the Merkle root is accumulated with [`RootAccumulator`] so the
//! publisher never retains more than one block plus the compact tree frontier
//! and the manifest's per-chunk records.
//!
//! The manifest and the request receipt are installed only after the stream
//! reaches clean EOF and the total length has been counted.  An interrupted
//! read (or a process restart) leaves only unpublished, content-addressed
//! chunks behind: no manifest is visible and no receipt is written.  A retry
//! streams the source again and reuses every already-verified block.  The
//! resulting [`crate::format::ObjectId`] is identical to the byte entry for
//! empty objects, short tails and objects whose length is an exact multiple of
//! the chunk size.

use crate::error::{Error, ErrorKind, Result};
use crate::format::{validate_chunk_size, ChunkRecord, FormatVersion, Manifest};
use crate::service::{Engine, PublishReceipt};
use crate::store::{PublishFault, Repository};
use crate::tree::RootAccumulator;
use std::io::Read;
use std::path::Path;

impl Engine {
    /// Publish an object from any [`Read`] source without buffering the whole
    /// object.  See the module documentation for the durability and identity
    /// guarantees; this is the `PublishFault::None` wrapper around
    /// [`Engine::publish_stream_with_fault`].
    pub fn publish_stream<R: Read>(
        &self,
        request_id: &str,
        input: R,
        chunk_size: u32,
        version: FormatVersion,
    ) -> Result<PublishReceipt> {
        self.publish_stream_with_fault(request_id, input, chunk_size, version, PublishFault::None)
    }

    /// Streaming publication with a deterministic test seam.
    ///
    /// [`PublishFault::AfterChunk(n)`] fails immediately after the n-th fixed
    /// block has been synchronized; [`PublishFault::BeforeManifestRename`]
    /// fails after all blocks and the staged manifest are durable but before
    /// the manifest becomes visible.  Real stream read errors propagate as
    /// [`ErrorKind::Io`] and follow the same no-visible-object contract.
    pub fn publish_stream_with_fault<R: Read>(
        &self,
        request_id: &str,
        mut input: R,
        chunk_size: u32,
        version: FormatVersion,
        fault: PublishFault,
    ) -> Result<PublishReceipt> {
        if request_id.is_empty() {
            return Err(Error::invalid("request id cannot be empty"));
        }
        // Validate before allocating the fixed block: a zero chunk size would
        // otherwise make the read loop spin.
        validate_chunk_size(chunk_size)?;

        let mut block = vec![0u8; chunk_size as usize];
        let mut accumulator = RootAccumulator::new(version);
        let mut records: Vec<ChunkRecord> = Vec::new();
        let mut object_len = 0u64;
        let mut chunks_written = 0usize;
        let mut chunks_reused = 0usize;
        let mut index = 0u64;

        loop {
            let filled = read_fixed_block(&mut input, &mut block)?;
            if filled == 0 {
                break;
            }
            ingest_block(
                self.repository(),
                version,
                index,
                &block[..filled],
                fault,
                &mut accumulator,
                &mut records,
                &mut chunks_written,
                &mut chunks_reused,
            )?;
            object_len = object_len
                .checked_add(filled as u64)
                .ok_or_else(|| Error::invalid("object length overflow"))?;
            index += 1;
        }

        // A clean EOF with zero bytes means an empty object.  The byte entry
        // represents it as exactly one empty logical chunk
        // (`split_chunks(b"") == [Vec::new()]`), and the identity rules for
        // that sole empty chunk must match exactly.
        if records.is_empty() {
            ingest_block(
                self.repository(),
                version,
                0,
                &[],
                fault,
                &mut accumulator,
                &mut records,
                &mut chunks_written,
                &mut chunks_reused,
            )?;
        }

        let root = accumulator.root()?;
        let manifest = Manifest {
            version,
            object_len,
            chunk_size,
            root,
            chunks: records,
        };
        // `validate` rebuilds the full level tree from the records and checks
        // the recorded root, so the incremental accumulator is proven to agree
        // with the canonical tree before anything is published.
        manifest.validate()?;

        // The idempotency key binds to the FULL object identity.  The identity
        // is only known once the stream has ended, so this check happens after
        // ingestion but before the manifest and receipt become visible.
        if let Some(existing) = self.repository().read_receipt(request_id)? {
            if existing != manifest.id() {
                return Err(Error::new(
                    ErrorKind::AlreadyExists,
                    format!(
                        "request id {request_id:?} is bound to {existing}, not {}",
                        manifest.id()
                    ),
                ));
            }
            let existing_manifest = self.repository().load_manifest(existing)?;
            return Ok(PublishReceipt {
                request_id: request_id.to_owned(),
                object: existing,
                object_len: existing_manifest.object_len,
                chunks: existing_manifest.chunk_count(),
                chunks_written,
                chunks_reused,
                already_published: true,
            });
        }

        let already_published = self
            .repository()
            .install_manifest_with_fault(&manifest, fault)?;
        self.repository().write_receipt(request_id, manifest.id())?;
        Ok(PublishReceipt {
            request_id: request_id.to_owned(),
            object: manifest.id(),
            object_len: manifest.object_len,
            chunks: manifest.chunk_count(),
            chunks_written,
            chunks_reused,
            already_published,
        })
    }
}

/// Free-function form of [`Engine::publish_stream`] for callers that already
/// hold a [`Repository`].
pub fn publish_stream<R: Read>(
    repository: &Repository,
    request_id: &str,
    input: R,
    chunk_size: u32,
    version: FormatVersion,
) -> Result<PublishReceipt> {
    Engine::new(repository.clone()).publish_stream(request_id, input, chunk_size, version)
}

/// Read exactly one fixed block, stopping early only at clean EOF.  Short
/// reads are retried so pipe and socket sources still assemble full blocks.
fn read_fixed_block<R: Read>(input: &mut R, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(count) => filled = filled.saturating_add(count),
            Err(source) => return Err(Error::io(Path::new("<input-stream>"), source)),
        }
    }
    Ok(filled)
}

/// Hash, durably store and accumulate one positional block.  The block is
/// published to the content-addressed store before the next block is read, so
/// an interruption leaves reusable verified chunks on disk.
fn ingest_block(
    repository: &Repository,
    version: FormatVersion,
    index: u64,
    bytes: &[u8],
    fault: PublishFault,
    accumulator: &mut RootAccumulator,
    records: &mut Vec<ChunkRecord>,
    chunks_written: &mut usize,
    chunks_reused: &mut usize,
) -> Result<()> {
    let record = ChunkRecord::from_bytes(version, index, bytes)?;
    let reused = repository.ensure_chunk(record.content_digest, bytes)?;
    if reused {
        *chunks_reused += 1;
    } else {
        *chunks_written += 1;
    }
    accumulator.append(record.leaf_digest)?;
    records.push(record);
    if fault == PublishFault::AfterChunk((index + 1) as usize) {
        return Err(Error::new(
            ErrorKind::PublicationInterrupted,
            format!("injected interruption after chunk {}", index + 1),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn fixed_block_reader_assembles_short_reads() {
        struct OneByteAtATime<'a>(&'a [u8], usize);
        impl Read for OneByteAtATime<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.1 >= self.0.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[self.1];
                self.1 += 1;
                Ok(1)
            }
        }

        let source = vec![7u8; 1000];
        let mut reader = OneByteAtATime(&source, 0);
        let mut block = vec![0u8; 512];
        assert_eq!(read_fixed_block(&mut reader, &mut block).unwrap(), 512);
        assert_eq!(&block, &source[..512]);
        assert_eq!(read_fixed_block(&mut reader, &mut block).unwrap(), 488);
        assert_eq!(&block[..488], &source[512..]);
        assert_eq!(read_fixed_block(&mut reader, &mut block).unwrap(), 0);
    }

    #[test]
    fn empty_stream_uses_one_empty_block() {
        let repository = Repository::create(std::env::temp_dir().join(format!(
            "proofpack-stream-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
        .unwrap();
        let receipt = Engine::new(repository.clone())
            .publish_stream(
                "empty",
                Cursor::new(Vec::<u8>::new()),
                512,
                FormatVersion::V2,
            )
            .unwrap();
        assert_eq!(receipt.object_len, 0);
        assert_eq!(receipt.chunks, 1);
        let manifest = repository.load_manifest(receipt.object).unwrap();
        assert_eq!(manifest.chunks.len(), 1);
        assert_eq!(manifest.chunks[0].byte_len, 0);
        let _ = std::fs::remove_dir_all(repository.layout().root());
    }
}
