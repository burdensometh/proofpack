mod build;
mod coverage;
mod merge;
mod model;
mod multi;
mod verify;

pub use build::{build_range_proof, frontier_positions};
pub use coverage::{sparse_frontier_positions, CoverageSegment, RangeCoverage};
pub use merge::merge_adjacent;
pub use model::{ChunkEvidence, RangeProof, VerifiedRange, Witness};
pub use multi::{
    build_multi_range_proof, merge_range_proofs, verify_multi_range_proof, IntoRangeRequest,
    MultiRange, MultiRangeBundle, MultiRangePack, MultiRangeProof, RangePack, RangeSegment,
    VerifiedMultiRange,
};
pub use verify::verify_range_proof;

// Convenience aliases for the multi-range pack vocabulary used by callers that
// prefer "pack"/"bundle" naming.  These are the same types and functions.
pub use multi::build_multi_range_proof as build_multi_range;
pub use multi::build_multi_range_proof as build_range_pack;
pub use multi::build_multi_range_proof as build_multi_range_pack;
pub use multi::build_multi_range_proof as build_range_bundle;
pub use multi::merge_range_proofs as merge_multi;
pub use multi::merge_range_proofs as merge_multi_range_proofs;
pub use multi::merge_range_proofs as merge_range_packs;
pub use multi::merge_range_proofs as merge_ranges;
pub use multi::verify_multi_range_proof as verify_multi_range;
pub use multi::verify_multi_range_proof as verify_multi_range_pack;
pub use multi::verify_multi_range_proof as verify_range_bundle;
pub use multi::verify_multi_range_proof as verify_range_pack;

// The multi-range envelope codec lives with the other canonical envelopes but
// is also reachable from the proof module for symmetry with the single proof.
pub use crate::format::{decode_multi_range_proof, encode_multi_range_proof};
