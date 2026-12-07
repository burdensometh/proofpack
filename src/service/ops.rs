use crate::format::ObjectId;
use crate::mirror::{AuditIssueKind, AuditReport};
use crate::read::RangeResponse;
use crate::service::{PublishReceipt, UpgradeReceipt};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSummary {
    pub object: ObjectId,
    pub object_len: u64,
    pub chunks: u64,
    pub written: usize,
    pub reused: usize,
    pub idempotent: bool,
}

impl From<&PublishReceipt> for ObjectSummary {
    fn from(receipt: &PublishReceipt) -> Self {
        Self {
            object: receipt.object,
            object_len: receipt.object_len,
            chunks: receipt.chunks,
            written: receipt.chunks_written,
            reused: receipt.chunks_reused,
            idempotent: receipt.already_published,
        }
    }
}

impl From<&UpgradeReceipt> for ObjectSummary {
    fn from(receipt: &UpgradeReceipt) -> Self {
        Self {
            object: receipt.object,
            object_len: receipt.object_len,
            chunks: receipt.chunks,
            written: receipt.chunks_written,
            reused: receipt.chunks_reused,
            idempotent: receipt.already_published,
        }
    }
}

impl ObjectSummary {
    pub fn render(&self) -> String {
        format!(
            "object={} bytes={} chunks={} written={} reused={} idempotent={}",
            self.object, self.object_len, self.chunks, self.written, self.reused, self.idempotent
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeSummary {
    pub object: ObjectId,
    pub offset: u64,
    pub length: u64,
    pub covered_chunks: usize,
    pub witnesses: usize,
}

impl From<&RangeResponse> for RangeSummary {
    fn from(response: &RangeResponse) -> Self {
        Self {
            object: response.object,
            offset: response.request.offset,
            length: response.request.length,
            covered_chunks: response.proof.chunks.len(),
            witnesses: response.proof.witnesses.len(),
        }
    }
}

impl RangeSummary {
    pub fn render(&self) -> String {
        format!(
            "object={} range=[{},{}) bytes={} covered_chunks={} witnesses={}",
            self.object,
            self.offset,
            self.offset + self.length,
            self.length,
            self.covered_chunks,
            self.witnesses
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSummary {
    pub object: ObjectId,
    pub healthy: bool,
    pub verified: u64,
    pub expected: u64,
    pub issues: BTreeMap<AuditIssueKind, usize>,
}

impl From<&AuditReport> for AuditSummary {
    fn from(report: &AuditReport) -> Self {
        Self {
            object: report.object,
            healthy: report.is_healthy(),
            verified: report.chunks_verified,
            expected: report.chunks_expected,
            issues: report.counts(),
        }
    }
}

impl AuditSummary {
    pub fn render(&self) -> String {
        let issues = if self.issues.is_empty() {
            "none".into()
        } else {
            self.issues
                .iter()
                .map(|(kind, count)| format!("{kind:?}:{count}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "object={} healthy={} chunks={}/{} issues={}",
            self.object, self.healthy, self.verified, self.expected, issues
        )
    }
}
