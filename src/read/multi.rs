use super::RangeRequest;
use crate::error::{Error, Result};
use crate::format::Manifest;
use crate::format::ObjectId;
use crate::proof::{
    build_multi_range_proof, verify_multi_range_proof, MultiRangeProof, RangeSegment,
};
use crate::read::RangeReader;

/// The complete result of one multi-range read against a repository: the
/// original ordered requests, the exact per-segment bytes and the shared
/// merged proof pack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRangeResponse {
    pub object: ObjectId,
    pub requests: Vec<RangeRequest>,
    pub segments: Vec<RangeSegment>,
    /// The exact byte result of each requested interval, parallel to
    /// `segments` and in request order (a convenience view of
    /// `segments[i].bytes`).
    pub bytes: Vec<Vec<u8>>,
    pub proof: MultiRangeProof,
}

impl MultiRangeResponse {
    /// Checks that the response identity matches the proof, that request and
    /// segment sequences pair one-to-one in order and boundaries (so a
    /// reordered response cannot be silently accepted), and that the pack
    /// verifies against the object root with every segment byte bound to the
    /// shared chunk evidence.
    pub fn verify(&self) -> Result<()> {
        if self.object != self.proof.object_id() {
            return Err(Error::proof(
                "multi-range response object identity and proof identity disagree",
            ));
        }
        if self.requests.len() != self.proof.segments.len()
            || self.segments.len() != self.proof.segments.len()
            || self.bytes.len() != self.proof.segments.len()
        {
            return Err(Error::proof(
                "multi-range response request/segment/byte count does not match its proof",
            ));
        }
        for (index, (request, segment)) in self
            .requests
            .iter()
            .zip(self.proof.segments.iter())
            .enumerate()
        {
            if request.offset != segment.offset || request.length != segment.length {
                return Err(Error::proof(format!(
                    "multi-range segment {index} boundary [{},{}) does not match request [{},{}) (range reordering or mispairing)",
                    segment.offset,
                    segment.offset + segment.length,
                    request.offset,
                    request.offset + request.length
                )));
            }
        }
        let verified = verify_multi_range_proof(&self.proof)?;
        if verified.segments != self.segments {
            return Err(Error::proof(
                "multi-range response segments differ from the independently verified segments",
            ));
        }
        if self.bytes != self.segment_bytes() {
            return Err(Error::proof(
                "multi-range response byte vector does not match its segment bytes",
            ));
        }
        Ok(())
    }

    /// The exact byte result of each requested interval, in request order.
    pub fn segment_bytes(&self) -> Vec<Vec<u8>> {
        self.segments
            .iter()
            .map(|segment| segment.bytes.clone())
            .collect()
    }
}

impl<'a> RangeReader<'a> {
    /// Reads several intervals of one object in a single request and returns
    /// one pack with deduplicated chunk evidence and a merged witness set.
    /// The intervals must be in canonical ascending positional order.
    pub fn read_ranges(
        &self,
        object: ObjectId,
        requests: &[RangeRequest],
    ) -> Result<MultiRangeResponse> {
        let manifest = self.repository.load_manifest(object)?;
        self.read_manifest_ranges(&manifest, requests)
    }

    /// Same as [`RangeReader::read_ranges`] but for an already loaded manifest,
    /// mirroring [`RangeReader::read_manifest`].
    pub fn read_manifest_ranges(
        &self,
        manifest: &Manifest,
        requests: &[RangeRequest],
    ) -> Result<MultiRangeResponse> {
        let chunks = self.repository.read_all_chunks(manifest)?;
        let proof = build_multi_range_proof(manifest, &chunks, requests)?;
        let segments = proof.segments.clone();
        let bytes = segments
            .iter()
            .map(|segment| segment.bytes.clone())
            .collect();
        let response = MultiRangeResponse {
            object: manifest.id(),
            requests: requests.to_vec(),
            segments,
            bytes,
            proof,
        };
        response.verify()?;
        Ok(response)
    }
}
