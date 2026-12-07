use crate::format::ObjectId;
use crate::mirror::{AuditIssueKind, AuditReport};
use crate::read::RangeResponse;
use crate::recovery::{
    RecoveryAuditReport, RecoveryClass, RecoveryPlan, ReplicaChunkState,
};
use crate::service::PublishReceipt;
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

#[derive(Debug, Clone, PartialEq)]
pub struct RecoverySummary {
    pub object: ObjectId,
    pub object_len: u64,
    pub chunk_count: u64,
    pub recoverable_bytes: u64,
    pub missing_bytes: u64,
    pub minimum_recovered_ratio: f64,
    pub single_replica_ranges: usize,
    pub cross_replica_ranges: usize,
    pub missing_ranges: usize,
    pub fully_recoverable: bool,
    pub single_replica_recoverable: bool,
}

impl From<&RecoveryAuditReport> for RecoverySummary {
    fn from(report: &RecoveryAuditReport) -> Self {
        Self {
            object: report.object,
            object_len: report.object_len,
            chunk_count: report.chunk_count,
            recoverable_bytes: report.recoverable_bytes(),
            missing_bytes: report.missing_bytes(),
            minimum_recovered_ratio: report.minimum_recovered_ratio(),
            single_replica_ranges: report.single_replica_segments().len(),
            cross_replica_ranges: report.cross_replica_segments().len(),
            missing_ranges: report.missing_segments().len(),
            fully_recoverable: report.fully_recoverable(),
            single_replica_recoverable: report.single_replica_recoverable(),
        }
    }
}

impl RecoverySummary {
    pub fn render(&self) -> String {
        format!(
            "object={} bytes={} chunks={} recoverable_bytes={} missing_bytes={} min_coverage={:.4} single_ranges={} cross_ranges={} missing_ranges={} fully_recoverable={} single_replica_recoverable={}",
            self.object,
            self.object_len,
            self.chunk_count,
            self.recoverable_bytes,
            self.missing_bytes,
            self.minimum_recovered_ratio,
            self.single_replica_ranges,
            self.cross_replica_ranges,
            self.missing_ranges,
            self.fully_recoverable,
            self.single_replica_recoverable
        )
    }
}

/// One rendered line of a recovery segment or replica chunk map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryDetail;

impl RecoveryDetail {
    pub fn render_segment_lines(report: &RecoveryAuditReport) -> Vec<String> {
        let mut lines = Vec::new();
        for replica in &report.replicas {
            let states: Vec<String> = replica
                .states
                .iter()
                .map(|state| match state {
                    ReplicaChunkState::Healthy => "H".into(),
                    ReplicaChunkState::Missing => "M".into(),
                    ReplicaChunkState::Corrupt => "C".into(),
                })
                .collect();
            lines.push(format!(
                "replica={} fingerprint={} healthy={} unavailable={} chunks={}",
                replica.replica,
                replica.fingerprint.state_digest,
                replica.fingerprint.healthy,
                replica.fingerprint.unavailable,
                states.join("")
            ));
        }
        for segment in &report.segments {
            let label = match segment.class {
                RecoveryClass::SingleReplica => "single-replica",
                RecoveryClass::CrossReplica => "cross-replica",
                RecoveryClass::Missing => "missing",
            };
            let mut line = format!(
                "segment={} bytes=[{},{}) chunks=[{},{})",
                label,
                segment.byte_range.start,
                segment.byte_range.end,
                segment.chunk_range.start,
                segment.chunk_range.end
            );
            if !segment.single_replica_sources.is_empty() {
                line.push_str(&format!(
                    " sources={}",
                    segment.single_replica_sources.join(",")
                ));
            }
            if !segment.chunk_sources.is_empty() {
                let per_chunk: Vec<String> = segment
                    .chunk_sources
                    .iter()
                    .map(|sources| sources.join("|"))
                    .collect();
                line.push_str(&format!(" chunk_sources={}", per_chunk.join(";")));
            }
            if !segment.unavailable_chunks.is_empty() {
                let chunks: Vec<String> = segment
                    .unavailable_chunks
                    .iter()
                    .map(u64::to_string)
                    .collect();
                line.push_str(&format!(" unavailable={}", chunks.join(",")));
            }
            lines.push(line);
        }
        lines
    }

    pub fn render_plan_lines(plan: &RecoveryPlan) -> Vec<String> {
        let mut lines = Vec::new();
        for fingerprint in &plan.fingerprints {
            lines.push(format!(
                "pinned_replica={} fingerprint={} healthy={} unavailable={}",
                fingerprint.replica,
                fingerprint.state_digest,
                fingerprint.healthy,
                fingerprint.unavailable
            ));
        }
        for entry in &plan.entries {
            let label = match entry.class {
                RecoveryClass::SingleReplica => "single-replica",
                RecoveryClass::CrossReplica => "cross-replica",
                RecoveryClass::Missing => "missing",
            };
            let assignments: Vec<String> = entry
                .chunks
                .iter()
                .map(|assignment| {
                    format!("{}:{}", assignment.chunk_index, assignment.source_replica)
                })
                .collect();
            lines.push(format!(
                "plan_entry={} bytes=[{},{}) chunks=[{},{}) assignments={}",
                label,
                entry.byte_offset,
                entry.byte_offset + entry.byte_length,
                entry.chunk_range.start,
                entry.chunk_range.end,
                assignments.join(",")
            ));
        }
        lines
    }
}
