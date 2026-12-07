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
pub mod service;
pub mod store;
pub mod tree;

pub use digest::Digest;
pub use error::{Error, ErrorKind, Result};
pub use format::{
    decode_multi_range_proof, encode_multi_range_proof, ChunkRecord, FormatVersion, Manifest,
    MultiRangeEnvelope, ObjectId, ProofEnvelope,
};
pub use mirror::{AuditIssue, AuditIssueKind, AuditReport, Auditor};
pub use proof::{
    build_multi_range, build_multi_range_proof, build_range_pack, merge_range_proofs,
    verify_multi_range, verify_multi_range_proof, verify_range_pack, ChunkEvidence, MultiRange,
    MultiRangeProof, RangePack, RangeProof, RangeSegment, VerifiedMultiRange, VerifiedRange,
    Witness,
};
pub use read::{MultiRangeResponse, RangeReader, RangeRequest, RangeResponse};
pub use service::{Engine, MultiRangeSummary, PublishReceipt};
pub use store::Repository;
