//! ProofPack stores immutable objects as fixed positional chunks and serves byte ranges
//! with compact Merkle witnesses.  The verifier deliberately has no dependency on the
//! repository implementation: a response carries enough version and shape information
//! to reconstruct the trusted root from the returned chunks.

pub mod digest;
pub mod error;
pub mod format;
pub mod mirror;
pub mod proof;
pub mod read;
pub mod recovery;
pub mod service;
pub mod store;
pub mod tree;

pub use digest::Digest;
pub use error::{Error, ErrorKind, Result};
pub use format::{ChunkRecord, FormatVersion, Manifest, ObjectId, ProofEnvelope};
pub use mirror::{AuditIssue, AuditIssueKind, AuditReport, Auditor};
pub use proof::{ChunkEvidence, RangeProof, VerifiedRange, Witness};
pub use read::{RangeReader, RangeRequest, RangeResponse};
pub use recovery::{
    PlannedChunk, RecoveryAuditReport, RecoveryAuditor, RecoveryClass, RecoveryPlan,
    RecoveryPlanEntry, RecoverySegment, ReplicaAssessment, ReplicaChunkState, ReplicaFingerprint,
};
pub use service::{Engine, PublishReceipt};
pub use store::Repository;
