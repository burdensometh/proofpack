//! Verifiable, range-level comparison of two immutable object versions.
//!
//! The entry point [`plan_diff`] takes two validated manifests plus the chunk
//! bytes the caller actually possesses and produces a [`DiffEnvelope`]: an
//! ordered partition of both trees' logical chunk positions into unchanged,
//! changed, added, removed and (when evidence is missing) unknown tiles.
//! [`verify_diff`] and the envelope codec are independent of the repository, so
//! a third party can check the whole statement against the two pinned roots.

mod anchor;
mod build;
mod codec;
mod model;
mod verify;

pub use anchor::AnchoredNode;
pub use build::{node_evidence, node_evidence_from_tree, plan_diff};
pub use codec::{decode_diff, encode_diff};
pub use model::{DiffEnvelope, DiffSegment, DiffStatus, NodeEvidence, Side};
pub use verify::{verify_diff, ByteSpan, VerifiedDiff, VerifiedSegment};
