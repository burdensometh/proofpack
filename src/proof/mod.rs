mod build;
mod coverage;
mod merge;
mod model;
mod verify;

pub use build::{build_partial_range_proof, build_range_proof, frontier_positions};
pub use coverage::{CoverageSegment, RangeCoverage};
pub use merge::merge_adjacent;
pub use model::{ChunkEvidence, RangeProof, VerifiedRange, Witness};
pub use verify::verify_range_proof;
