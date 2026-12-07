//! Per-object, cross-replica recoverability auditing.
//!
//! A publisher that only counts missing chunks cannot see a *combined* gap:
//! two replicas may each miss a different chunk so that neither copy alone can
//! rebuild the object even though the aggregate missing count looks small.
//! The auditor in this module therefore evaluates every object version under
//! one full [`ObjectId`] (version, root, length and chunk size together — never
//! the root digest alone), records which positional chunks are independently
//! verifiable in each repository, and reports three disjoint byte ranges:
//!
//! * bytes recoverable from a single repository on its own,
//! * bytes recoverable only by combining healthy chunks across repositories,
//! * bytes for which no healthy copy exists anywhere.
//!
//! The companion [`RecoveryPlan`] pins the exact replica state it was built
//! from.  Executing or validating the plan re-probes every assigned chunk and
//! refuses to serve a proof once a replica has changed, so a stale plan can
//! never be presented as current evidence.

mod coverage;
mod plan;

pub use coverage::{
    ReplicaAssessment, ReplicaChunkState, RecoveryAuditReport, RecoveryAuditor, RecoveryClass,
    RecoverySegment,
};
pub use plan::{PlannedChunk, RecoveryPlan, RecoveryPlanEntry};

use crate::format::ObjectId;
use crate::Digest;

/// Fingerprint of one replica's chunk-level state for a single object version.
///
/// The fingerprint chains the full object identity with every chunk record's
/// index, declared byte length and content digest, together with the observed
/// health decision.  Any mutation that changes which chunks are usable — a
/// deleted file, repaired bytes, even a replacement that flips a chunk between
/// healthy and corrupt — changes the fingerprint, which invalidates plans that
/// pinned the earlier state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaFingerprint {
    pub replica: String,
    pub object: ObjectId,
    pub state_digest: Digest,
    pub healthy: u64,
    pub unavailable: u64,
}
