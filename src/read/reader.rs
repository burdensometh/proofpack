use super::session::RangeReadSession;
use super::{RangePlan, RangeRequest};
use crate::error::{Error, Result};
use crate::format::{Manifest, ObjectId};
use crate::proof::{build_range_proof, verify_range_proof, RangeProof};
use crate::store::Repository;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeResponse {
    pub object: ObjectId,
    pub request: RangeRequest,
    pub bytes: Vec<u8>,
    pub proof: RangeProof,
}

impl RangeResponse {
    pub fn verify(&self) -> Result<()> {
        if self.object != self.proof.object_id() {
            return Err(Error::proof(
                "response object identity and proof identity disagree",
            ));
        }
        if self.request.offset != self.proof.request_offset
            || self.request.length != self.proof.request_len
        {
            return Err(Error::proof("response request and proof request disagree"));
        }
        let verified = verify_range_proof(&self.proof)?;
        if verified.bytes != self.bytes {
            return Err(Error::proof(
                "response bytes differ from independently verified proof bytes",
            ));
        }
        Ok(())
    }
}

pub struct RangeReader<'a> {
    repository: &'a Repository,
}

impl<'a> RangeReader<'a> {
    pub const fn new(repository: &'a Repository) -> Self {
        Self { repository }
    }

    pub fn read(&self, object: ObjectId, request: RangeRequest) -> Result<RangeResponse> {
        let manifest = self.repository.load_manifest(object)?;
        self.read_manifest(&manifest, request)
    }

    /// Opens a resumable, receipt-backed read session for `request_id`.  A prior
    /// receipt under the same name is validated against this exact object identity
    /// and interval and the session continues from its recorded frontier.
    pub fn open_named_session(
        &self,
        request_id: &str,
        object: ObjectId,
        request: RangeRequest,
    ) -> Result<RangeReadSession<'a>> {
        RangeReadSession::open(self.repository, request_id, object, request)
    }

    pub fn read_manifest(
        &self,
        manifest: &Manifest,
        request: RangeRequest,
    ) -> Result<RangeResponse> {
        let plan = RangePlan::for_manifest(manifest, request)?;
        let chunks = self.repository.read_all_chunks(manifest)?;
        let mut bytes = Vec::with_capacity(request.length as usize);
        for slice in &plan.chunks {
            let chunk = &chunks[slice.index as usize];
            bytes.extend_from_slice(&chunk[slice.start as usize..slice.end as usize]);
        }
        if bytes.len() as u64 != request.length {
            return Err(Error::invalid(
                "range reader returned an unexpected byte count",
            ));
        }
        let proof = build_range_proof(manifest, &chunks, request.offset, request.length)?;
        let response = RangeResponse {
            object: manifest.id(),
            request,
            bytes,
            proof,
        };
        response.verify()?;
        Ok(response)
    }
}
