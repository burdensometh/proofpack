//! Resumable block-by-block read session with a durable [`ReadReceipt`].
//!
//! The session walks the [`RangePlan`] slices in order.  For every slice it reads
//! and verifies the backing content-addressed chunk, extracts the requested bytes,
//! and only then appends the block to the receipt and atomically persists the new
//! frontier.  A cancellation or interruption seam leaves the receipt at the last
//! complete frontier; dropping or consuming the session releases all read buffers
//! (each chunk buffer is already released when its block call returns).

use super::plan::RangePlan;
use super::receipt::{ReadBlockRecord, ReadFault, ReadReceipt, ReadReceiptStatus};
use super::{RangeReader, RangeRequest, RangeResponse};
use crate::error::{Error, ErrorKind, Result};
use crate::format::{Manifest, ObjectId};
use crate::store::Repository;

/// One delivered complete plan block plus the receipt snapshot committed after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeBlock {
    pub index: u64,
    pub start: u32,
    pub end: u32,
    pub bytes: Vec<u8>,
    /// Absolute byte frontier after this block was committed.
    pub frontier_end: u64,
    pub receipt: ReadReceipt,
}

impl RangeBlock {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

pub struct RangeReadSession<'a> {
    repository: &'a Repository,
    manifest: Manifest,
    plan: RangePlan,
    request_id: String,
    receipt: ReadReceipt,
    /// Next plan position to process; equals the number of committed blocks on open.
    next: usize,
    /// Blocks processed by this particular run (fault thresholds are per run).
    run_completed: usize,
    fault: ReadFault,
}

impl<'a> RangeReadSession<'a> {
    /// Opens (or resumes) the named read.  An existing receipt must bind the same
    /// full object identity and request interval; otherwise [`ErrorKind::AlreadyExists`].
    pub fn open(
        repository: &'a Repository,
        request_id: &str,
        object: ObjectId,
        request: RangeRequest,
    ) -> Result<Self> {
        if request_id.is_empty() {
            return Err(Error::invalid("read request id cannot be empty"));
        }
        let manifest = repository.load_manifest(object)?;
        let plan = RangePlan::for_manifest(&manifest, request)?;
        let existing = repository.read_read_receipt(request_id)?;
        let was_new = existing.is_none();
        let receipt = match existing {
            Some(receipt) => {
                if !receipt.binds(object, request) {
                    let bound_end = receipt.end().unwrap_or(u64::MAX);
                    let wanted_end = request.end().unwrap_or(u64::MAX);
                    return Err(Error::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "read request id {request_id:?} is already bound to {} range [{},{bound_end}), \
                             cannot continue {} range [{},{wanted_end}) under the same name",
                            receipt.object, receipt.offset, object, request.offset
                        ),
                    ));
                }
                receipt.validate()?;
                // Historical blocks may only speak for chunks the authoritative
                // manifest still recognizes with the same content digest.
                for (block, slice) in receipt.blocks.iter().zip(plan.chunks.iter()) {
                    let record = manifest.chunks.get(slice.index as usize).ok_or_else(|| {
                        Error::invalid(format!("manifest lacks planned chunk {}", slice.index))
                    })?;
                    if record.content_digest != block.content_digest {
                        return Err(Error::new(
                            ErrorKind::InvalidFormat,
                            format!(
                                "read receipt {request_id:?} block {} records digest {} but manifest chunk {} \
                                 has digest {}; historical frontier does not match verified material",
                                block.index, block.content_digest, slice.index, record.content_digest
                            ),
                        ));
                    }
                }
                receipt
            }
            None => ReadReceipt::new_started(request_id, object, request)?,
        };
        let next = receipt.completed_blocks();
        let mut session = Self {
            repository,
            manifest,
            plan,
            request_id: request_id.to_owned(),
            receipt,
            next,
            run_completed: 0,
            fault: ReadFault::None,
        };
        if was_new {
            // Persist the independent receipt handle before any block is read.
            session.commit()?;
        }
        Ok(session)
    }

    /// Attaches a deterministic interruption seam to this session run.
    pub fn with_fault(mut self, fault: ReadFault) -> Self {
        self.fault = fault;
        self
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn object(&self) -> ObjectId {
        self.manifest.id()
    }

    pub fn request(&self) -> RangeRequest {
        self.plan.request
    }

    pub fn plan(&self) -> &RangePlan {
        &self.plan
    }

    pub fn receipt(&self) -> &ReadReceipt {
        &self.receipt
    }

    pub fn frontier_end(&self) -> u64 {
        self.receipt.frontier_end
    }

    pub fn completed_blocks(&self) -> usize {
        self.receipt.blocks.len()
    }

    pub fn remaining_blocks(&self) -> usize {
        self.plan.chunks.len().saturating_sub(self.next)
    }

    /// Processes and delivers the next complete block.  Returns `Ok(None)` once
    /// every plan slice has been committed.  After each block the receipt is
    /// durably updated; an injected fault returns [`ErrorKind::ReadInterrupted`]
    /// after the threshold block's frontier is on disk.
    pub fn next_block(&mut self) -> Result<Option<RangeBlock>> {
        if self.next >= self.plan.chunks.len() {
            return Ok(None);
        }
        if self.fault.after_blocks() == Some(0) {
            return self.interrupt("read canceled before any block was delivered");
        }
        let position = self.next;
        let slice = self.plan.chunks[position].clone();
        let chunk = self.repository.read_chunk(&self.manifest, slice.index)?;
        let slice_range = slice.start as usize..slice.end as usize;
        if chunk.len() < slice_range.end {
            return Err(Error::new(
                ErrorKind::CorruptChunk,
                format!(
                    "chunk {} has {} bytes, cannot extract slice {}..{}",
                    slice.index,
                    chunk.len(),
                    slice.start,
                    slice.end
                ),
            ));
        }
        let bytes = chunk[slice_range].to_vec();
        let record = &self.manifest.chunks[slice.index as usize];
        let block_record = ReadBlockRecord {
            index: slice.index,
            start: slice.start,
            end: slice.end,
            content_digest: record.content_digest,
        };
        self.receipt.blocks.push(block_record.clone());
        self.receipt.frontier_end = self
            .receipt
            .frontier_end
            .checked_add(slice.len() as u64)
            .ok_or_else(|| Error::invalid("read receipt frontier overflow"))?;
        self.receipt.status = ReadReceiptStatus::InProgress;
        self.next += 1;
        self.run_completed += 1;
        self.commit()?;

        let delivered = RangeBlock {
            index: slice.index,
            start: slice.start,
            end: slice.end,
            bytes,
            frontier_end: self.receipt.frontier_end,
            receipt: self.receipt.clone(),
        };

        if self.fault.after_blocks() == Some(self.run_completed) {
            return self.interrupt(&format!(
                "read of request {:?} interrupted after {} complete block(s); \
                 last complete byte frontier is {}",
                self.plan.request, self.run_completed, self.receipt.frontier_end
            ));
        }
        Ok(Some(delivered))
    }

    /// Cancels the read explicitly: records the last complete frontier as
    /// `Interrupted` and consumes the session so all read state is released.
    /// Per-chunk buffers were already dropped inside each `next_block` call;
    /// consuming `self` drops the manifest, plan and assembled session state.
    pub fn cancel(mut self) -> Result<ReadReceipt> {
        self.receipt.status = ReadReceiptStatus::Interrupted;
        self.commit()?;
        Ok(self.receipt.clone())
    }

    /// Finalizes a fully traversed session: builds and independently verifies the
    /// full-range proof through the canonical reader, then marks the receipt
    /// `Complete`.  A failure before this point leaves the resumable prefix receipt.
    pub fn complete(self) -> Result<RangeResponse> {
        let planned_end = self.plan.request.end()?;
        if self.receipt.blocks.len() != self.plan.chunks.len()
            || self.receipt.frontier_end != planned_end
        {
            return Err(Error::invalid(format!(
                "named read cannot complete: committed {} blocks with frontier {}, \
                 plan has {} blocks ending at {planned_end}",
                self.receipt.blocks.len(),
                self.receipt.frontier_end,
                self.plan.chunks.len()
            )));
        }
        let response =
            RangeReader::new(self.repository).read_manifest(&self.manifest, self.plan.request)?;
        if response.object != self.manifest.id() || response.request != self.plan.request {
            return Err(Error::proof(
                "completed named-read response disagrees with the receipt binding",
            ));
        }
        let mut receipt = self.receipt;
        receipt.status = ReadReceiptStatus::Complete;
        receipt.validate()?;
        self.repository.write_read_receipt(&receipt)?;
        Ok(response)
    }

    fn commit(&mut self) -> Result<()> {
        self.repository.write_read_receipt(&self.receipt)
    }

    fn interrupt(&mut self, message: &str) -> Result<Option<RangeBlock>> {
        self.receipt.status = ReadReceiptStatus::Interrupted;
        self.commit()?;
        Err(Error::new(ErrorKind::ReadInterrupted, message.to_owned()))
    }
}
