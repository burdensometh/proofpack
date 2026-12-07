//! Independent receipts for resumable, interruptible range reads.
//!
//! A read receipt is a separate durable record from the publication idempotency
//! receipt in `receipts/`.  It is bound to the *full* [`ObjectId`] (format version,
//! root, object length and chunk size) and to one exact [`RangeRequest`].  Its
//! `frontier_end` is the absolute byte position reached by a contiguous prefix of
//! plan blocks whose chunk bytes were actually read and verified; blocks that are
//! still waiting are never recorded.  A receipt becomes [`ReadReceiptStatus::Complete`]
//! only after the whole requested range has been delivered and its proof verified.

use super::plan::plan_slices;
use super::RangeRequest;
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::format::ObjectId;
use std::collections::BTreeMap;

const HEADER: &str = "PROOFPACK-READ-RECEIPT";

/// Lifecycle state of a named range read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadReceiptStatus {
    /// The read is running and at least the committed prefix is durable.
    InProgress,
    /// The read was abandoned or hit an interruption seam; `frontier_end` is the
    /// last complete, verified byte frontier.
    Interrupted,
    /// The full requested interval was delivered and the assembled response verified.
    Complete,
}

impl ReadReceiptStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Interrupted => "interrupted",
            Self::Complete => "complete",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "in_progress" => Ok(Self::InProgress),
            "interrupted" => Ok(Self::Interrupted),
            "complete" => Ok(Self::Complete),
            other => Err(Error::new(
                ErrorKind::InvalidFormat,
                format!("unknown read receipt status {other:?}"),
            )),
        }
    }

    pub fn is_complete(self) -> bool {
        self == Self::Complete
    }

    pub fn is_interrupted(self) -> bool {
        self == Self::Interrupted
    }

    /// Any non-complete receipt describes a prefix that a same-name retry may continue.
    pub fn is_resumable(self) -> bool {
        !self.is_complete()
    }
}

/// One completed plan block recorded by a receipt.  The digest is the verified
/// content digest of the backing chunk, tying the recorded frontier to real bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadBlockRecord {
    pub index: u64,
    pub start: u32,
    pub end: u32,
    pub content_digest: Digest,
}

impl ReadBlockRecord {
    pub fn len(self) -> u32 {
        self.end - self.start
    }

    pub fn is_empty(self) -> bool {
        self.start == self.end
    }
}

/// Durable progress record for one named range read family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadReceipt {
    pub request_id: String,
    pub object: ObjectId,
    pub offset: u64,
    pub length: u64,
    pub status: ReadReceiptStatus,
    /// Absolute end of the contiguous verified prefix: bytes `[offset, frontier_end)`
    /// are complete and verified.  Never beyond `offset + length`.
    pub frontier_end: u64,
    /// Completed plan blocks as an exact prefix of the request's slice plan.
    pub blocks: Vec<ReadBlockRecord>,
}

impl ReadReceipt {
    /// Creates the initial receipt for a fresh named read (zero complete blocks).
    pub fn new_started(
        request_id: impl Into<String>,
        object: ObjectId,
        request: RangeRequest,
    ) -> Result<Self> {
        let receipt = Self {
            request_id: request_id.into(),
            object,
            offset: request.offset,
            length: request.length,
            status: ReadReceiptStatus::InProgress,
            frontier_end: request.offset,
            blocks: Vec::new(),
        };
        receipt.validate()?;
        Ok(receipt)
    }

    pub fn request(&self) -> RangeRequest {
        RangeRequest::new(self.offset, self.length)
    }

    pub fn end(&self) -> Result<u64> {
        self.offset
            .checked_add(self.length)
            .ok_or_else(|| Error::invalid("read receipt range end overflow"))
    }

    /// Whether this receipt is bound to exactly the given object identity and interval.
    pub fn binds(&self, object: ObjectId, request: RangeRequest) -> bool {
        self.object == object && self.offset == request.offset && self.length == request.length
    }

    /// Number of request bytes covered by the completed verified prefix.
    pub fn verified_bytes(&self) -> u64 {
        self.frontier_end.saturating_sub(self.offset)
    }

    pub fn completed_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// The absolute byte position at which a continuation must resume.
    pub fn resume_frontier(&self) -> u64 {
        self.frontier_end
    }

    /// Alias accessor for [`ReadReceipt::frontier_end`].
    pub fn frontier(&self) -> u64 {
        self.frontier_end
    }

    /// Alias accessor emphasizing the last fully delivered byte boundary.
    pub fn last_complete_frontier(&self) -> u64 {
        self.frontier_end
    }

    /// Structural and prefix-only consistency check.  This guarantees the receipt
    /// cannot claim more blocks or bytes than the request plan actually contains.
    pub fn validate(&self) -> Result<()> {
        if self.request_id.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                "read receipt request id is empty",
            ));
        }
        if self.request_id.contains(['\n', '\r']) {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                "read receipt request id contains a line break",
            ));
        }
        let request = self.request();
        let canonical = plan_slices(self.object.object_len, self.object.chunk_size, request)?;
        let end = self.end()?;
        if self.frontier_end < request.offset || self.frontier_end > end {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                format!(
                    "read receipt frontier {} is outside request interval [{}, {end})",
                    self.frontier_end, request.offset
                ),
            ));
        }
        if self.blocks.len() > canonical.len() {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                format!(
                    "read receipt records {} blocks but the request plan has {}",
                    self.blocks.len(),
                    canonical.len()
                ),
            ));
        }
        let mut covered = 0u64;
        for (position, block) in self.blocks.iter().enumerate() {
            let expected = &canonical[position];
            if block.index != expected.index
                || block.start != expected.start
                || block.end != expected.end
            {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    format!(
                        "read receipt block {position} ({},{},{}) does not match plan slice ({},{},{})",
                        block.index, block.start, block.end, expected.index, expected.start, expected.end
                    ),
                ));
            }
            if block.is_empty() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    format!("read receipt block {} has an empty slice", block.index),
                ));
            }
            covered = covered.checked_add(block.len() as u64).ok_or_else(|| {
                Error::new(ErrorKind::InvalidFormat, "read receipt byte count overflow")
            })?;
        }
        let expected_frontier = request.offset.checked_add(covered).ok_or_else(|| {
            Error::new(ErrorKind::InvalidFormat, "read receipt frontier overflow")
        })?;
        if self.frontier_end != expected_frontier {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                format!(
                    "read receipt frontier {} does not equal {} plus {} completed block bytes",
                    self.frontier_end, request.offset, covered
                ),
            ));
        }
        match self.status {
            ReadReceiptStatus::Complete => {
                if self.blocks.len() != canonical.len() || self.frontier_end != end {
                    return Err(Error::new(
                        ErrorKind::InvalidFormat,
                        "complete read receipt does not cover the full requested range",
                    ));
                }
            }
            ReadReceiptStatus::InProgress | ReadReceiptStatus::Interrupted => {}
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut body = String::new();
        body.push_str(HEADER);
        body.push('\n');
        push_field(&mut body, "request_id", &self.request_id);
        push_field(&mut body, "object", &self.object.to_string());
        push_field(&mut body, "offset", &self.offset.to_string());
        push_field(&mut body, "length", &self.length.to_string());
        push_field(&mut body, "status", self.status.as_str());
        push_field(&mut body, "frontier_end", &self.frontier_end.to_string());
        push_field(&mut body, "block_count", &self.blocks.len().to_string());
        for block in &self.blocks {
            body.push_str(&format!(
                "block={},{},{},{}\n",
                block.index, block.start, block.end, block.content_digest
            ));
        }
        let checksum = Digest::hash(body.as_bytes());
        body.push_str(&format!("checksum={checksum}\n"));
        Ok(body.into_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::new(ErrorKind::InvalidFormat, "read receipt is not UTF-8"))?;
        if !text.ends_with('\n') {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                "read receipt must end with a newline",
            ));
        }
        let without_final = &text[..text.len() - 1];
        let split = without_final
            .rfind('\n')
            .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "read receipt lacks checksum"))?;
        let body = &text[..split + 1];
        let checksum_line = &without_final[split + 1..];
        let expected_checksum = assignment(checksum_line, "checksum")?.parse::<Digest>()?;
        if Digest::hash(body.as_bytes()) != expected_checksum {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                "read receipt envelope checksum mismatch",
            ));
        }
        let mut lines = body.lines();
        if lines.next() != Some(HEADER) {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                "read receipt header mismatch",
            ));
        }
        let mut fields = BTreeMap::new();
        let mut blocks = Vec::new();
        for line in lines {
            if line.starts_with("block=") {
                blocks.push(parse_block(line)?);
            } else {
                let (name, value) = line.split_once('=').ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidFormat,
                        format!("invalid read receipt line {line:?}"),
                    )
                })?;
                if fields.insert(name, value).is_some() {
                    return Err(Error::new(
                        ErrorKind::InvalidFormat,
                        format!("duplicate read receipt field {name}"),
                    ));
                }
            }
        }
        let request_id = take(&mut fields, "request_id")?.to_owned();
        let object = take(&mut fields, "object")?.parse::<ObjectId>()?;
        let offset = parse_u64(take(&mut fields, "offset")?, "offset")?;
        let length = parse_u64(take(&mut fields, "length")?, "length")?;
        let status = ReadReceiptStatus::parse(take(&mut fields, "status")?)?;
        let frontier_end = parse_u64(take(&mut fields, "frontier_end")?, "frontier_end")?;
        let block_count =
            usize::try_from(parse_u64(take(&mut fields, "block_count")?, "block_count")?).map_err(
                |_| {
                    Error::new(
                        ErrorKind::InvalidFormat,
                        "block_count exceeds platform size",
                    )
                },
            )?;
        if !fields.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                format!(
                    "unknown read receipt fields: {:?}",
                    fields.keys().collect::<Vec<_>>()
                ),
            ));
        }
        if block_count != blocks.len() {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                format!(
                    "read receipt declares {block_count} blocks but encodes {}",
                    blocks.len()
                ),
            ));
        }
        let receipt = Self {
            request_id,
            object,
            offset,
            length,
            status,
            frontier_end,
            blocks,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

/// Deterministic interruption seam for named reads, mirroring the publication
/// fault hooks.  `AfterBlock(n)` abandons the current session run immediately
/// after its `n`-th complete block has been verified and its frontier committed
/// (counting only blocks processed by that run, so a resumed run continues from
/// the historical frontier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadFault {
    #[default]
    None,
    AfterBlock(usize),
    /// Spelling alias for callers that think in terms of covering chunks.
    AfterChunk(usize),
}

impl ReadFault {
    pub fn is_none(self) -> bool {
        self == Self::None
    }

    /// Threshold in completed blocks for the current run, if this fault fires.
    pub fn after_blocks(self) -> Option<usize> {
        match self {
            Self::None => None,
            Self::AfterBlock(count) | Self::AfterChunk(count) => Some(count),
        }
    }
}

fn push_field(body: &mut String, name: &str, value: &str) {
    body.push_str(name);
    body.push('=');
    body.push_str(value);
    body.push('\n');
}

fn assignment<'a>(line: &'a str, expected: &str) -> Result<&'a str> {
    let (name, value) = line
        .split_once('=')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "line lacks equals sign"))?;
    if name != expected || value.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            format!("expected non-empty {expected} field"),
        ));
    }
    Ok(value)
}

fn take<'a>(fields: &mut BTreeMap<&'a str, &'a str>, name: &str) -> Result<&'a str> {
    fields.remove(name).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidFormat,
            format!("read receipt lacks {name}"),
        )
    })
}

fn parse_u64(value: &str, label: &str) -> Result<u64> {
    value.parse().map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            format!("{label} is not an unsigned integer"),
        )
    })
}

fn parse_block(line: &str) -> Result<ReadBlockRecord> {
    let payload = assignment(line, "block")?;
    let mut parts = payload.split(',');
    let index = parse_u64(next(&mut parts, "block index")?, "block index")?;
    let start = u32::try_from(parse_u64(next(&mut parts, "block start")?, "block start")?)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "block start exceeds u32"))?;
    let end = u32::try_from(parse_u64(next(&mut parts, "block end")?, "block end")?)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "block end exceeds u32"))?;
    let content_digest = next(&mut parts, "block content digest")?.parse::<Digest>()?;
    if parts.next().is_some() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "read receipt block contains extra fields",
        ));
    }
    Ok(ReadBlockRecord {
        index,
        start,
        end,
        content_digest,
    })
}

fn next<'a>(parts: &mut impl Iterator<Item = &'a str>, label: &str) -> Result<&'a str> {
    parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, format!("missing {label}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::FormatVersion;

    fn object() -> ObjectId {
        ObjectId {
            version: FormatVersion::V2,
            root: Digest::hash(b"root"),
            object_len: 2100,
            chunk_size: 512,
        }
    }

    #[test]
    fn receipt_round_trip_preserves_prefix_frontier() {
        let request = RangeRequest::new(300, 1500);
        let mut receipt = ReadReceipt::new_started("read-1", object(), request).unwrap();
        assert_eq!(receipt.frontier_end, 300);
        receipt.blocks.push(ReadBlockRecord {
            index: 0,
            start: 300,
            end: 512,
            content_digest: Digest::hash(b"chunk0"),
        });
        receipt.frontier_end = 512;
        receipt.blocks.push(ReadBlockRecord {
            index: 1,
            start: 0,
            end: 512,
            content_digest: Digest::hash(b"chunk1"),
        });
        receipt.frontier_end = 1024;
        receipt.status = ReadReceiptStatus::Interrupted;
        let encoded = receipt.encode().unwrap();
        let decoded = ReadReceipt::decode(&encoded).unwrap();
        assert_eq!(decoded, receipt);
        assert_eq!(decoded.verified_bytes(), 724);
    }

    #[test]
    fn complete_receipt_must_cover_every_plan_slice() {
        let request = RangeRequest::new(0, 100);
        let mut receipt = ReadReceipt::new_started("r", object(), request).unwrap();
        receipt.status = ReadReceiptStatus::Complete;
        // No blocks recorded but marked complete: rejected.
        assert!(receipt.encode().is_err());
    }

    #[test]
    fn overclaimed_frontier_is_rejected() {
        let request = RangeRequest::new(300, 1500);
        let mut receipt = ReadReceipt::new_started("r", object(), request).unwrap();
        receipt.blocks.push(ReadBlockRecord {
            index: 0,
            start: 300,
            end: 512,
            content_digest: Digest::ZERO,
        });
        // Frontier claims more bytes than the single recorded block delivers.
        receipt.frontier_end = 1800;
        assert!(receipt.validate().is_err());
    }

    #[test]
    fn checksum_tampering_is_detected() {
        let receipt = ReadReceipt::new_started("r", object(), RangeRequest::new(0, 10)).unwrap();
        let mut encoded = receipt.encode().unwrap();
        let last = encoded.len() - 2;
        encoded[last] = if encoded[last] == b'0' { b'1' } else { b'0' };
        assert!(ReadReceipt::decode(&encoded).is_err());
    }

    #[test]
    fn fault_spellings_share_threshold_semantics() {
        assert!(ReadFault::None.is_none());
        assert_eq!(ReadFault::AfterBlock(2).after_blocks(), Some(2));
        assert_eq!(ReadFault::AfterChunk(3).after_blocks(), Some(3));
        assert_eq!(ReadFault::AfterBlock(0).after_blocks(), Some(0));
        assert_eq!(ReadReceiptStatus::Complete.as_str(), "complete");
        assert!(ReadReceiptStatus::Interrupted.is_resumable());
        assert!(!ReadReceiptStatus::Complete.is_resumable());
    }
}
