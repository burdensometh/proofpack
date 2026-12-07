use super::coverage::{
    assess_replica, ReplicaAssessment, RecoveryAuditReport, RecoveryClass,
};
use super::ReplicaFingerprint;
use crate::error::{Error, ErrorKind, Result};
use crate::format::{Manifest, ObjectId};
use crate::proof::{build_partial_range_proof, RangeProof};
use crate::store::Repository;

/// One chunk assignment inside a read-back plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedChunk {
    pub chunk_index: u64,
    /// Named repository the chunk must be read from.
    pub source_replica: String,
}

/// One maximal recoverable run and the ordered assignments that rebuild it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlanEntry {
    pub class: RecoveryClass,
    pub byte_offset: u64,
    pub byte_length: u64,
    pub chunk_range: std::ops::Range<u64>,
    pub chunks: Vec<PlannedChunk>,
}

/// A read-back plan pinned to the exact replica state observed at planning
/// time.  Every validation or execution step re-probes the assigned chunks and
/// compares fresh fingerprints, so any replica state change — deleted,
/// corrupted or repaired chunk — is rejected as a stale plan rather than
/// served as if the old evidence were still current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub object: ObjectId,
    pub entries: Vec<RecoveryPlanEntry>,
    pub fingerprints: Vec<ReplicaFingerprint>,
}

impl RecoveryPlan {
    /// Build assignments from an audit report.  Missing ranges produce no
    /// entry; recoverable ranges pin one healthy source per chunk, preferring a
    /// replica that can serve the whole entry on its own.
    pub fn from_report(
        manifest: &Manifest,
        report: &RecoveryAuditReport,
    ) -> Result<Self> {
        if manifest.id() != report.object {
            return Err(Error::invalid(
                "recovery plan manifest does not match the audited object identity",
            ));
        }
        let mut entries = Vec::new();
        for segment in &report.segments {
            if segment.class == RecoveryClass::Missing {
                continue;
            }
            let preferred = segment.single_replica_sources.first();
            let mut chunks = Vec::with_capacity(segment.chunk_sources.len());
            for (offset, sources) in segment.chunk_sources.iter().enumerate() {
                let chunk_index = segment.chunk_range.start + offset as u64;
                let source_replica = match preferred {
                    Some(name) if sources.iter().any(|source| source == name) => name.clone(),
                    _ => sources.first().cloned().ok_or_else(|| {
                        Error::invalid(format!(
                            "recovery plan has no healthy source for chunk {chunk_index}"
                        ))
                    })?,
                };
                chunks.push(PlannedChunk {
                    chunk_index,
                    source_replica,
                });
            }
            entries.push(RecoveryPlanEntry {
                class: segment.class,
                byte_offset: segment.byte_range.start,
                byte_length: segment.byte_range.end - segment.byte_range.start,
                chunk_range: segment.chunk_range.clone(),
                chunks,
            });
        }
        Ok(Self {
            object: report.object,
            entries,
            fingerprints: report
                .replicas
                .iter()
                .map(|assessment| assessment.fingerprint.clone())
                .collect(),
        })
    }

    pub fn planned_replicas(&self) -> impl Iterator<Item = &str> {
        let mut names: Vec<&str> = self
            .fingerprints
            .iter()
            .map(|fingerprint| fingerprint.replica.as_str())
            .collect();
        names.sort();
        names.dedup();
        names.into_iter()
    }

    /// Re-probe every named replica and fail if any state fingerprint changed.
    pub fn validate_against(
        &self,
        manifest: &Manifest,
        replicas: &[(String, Repository)],
    ) -> Result<Vec<ReplicaAssessment>> {
        if manifest.id() != self.object {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "repository manifest belongs to a different object identity than the plan",
            ));
        }
        self.validate_fingerprint_set(replicas)?;
        let assessments = self.reassess(manifest, replicas)?;
        for expected in &self.fingerprints {
            let current = assessments
                .iter()
                .find(|assessment| assessment.replica == expected.replica)
                .ok_or_else(|| stale(format!("replica {:?} vanished", expected.replica)))?;
            if current.fingerprint != *expected {
                return Err(stale(format!(
                    "replica {:?} state changed since the plan was built ({} healthy/{} unavailable now, {} healthy/{} unavailable when planned)",
                    expected.replica,
                    current.fingerprint.healthy,
                    current.fingerprint.unavailable,
                    expected.healthy,
                    expected.unavailable
                )));
            }
        }
        Ok(assessments)
    }

    fn validate_fingerprint_set(&self, replicas: &[(String, Repository)]) -> Result<()> {
        let planned: std::collections::BTreeSet<&str> =
            self.fingerprints.iter().map(|f| f.replica.as_str()).collect();
        let given: std::collections::BTreeSet<&str> =
            replicas.iter().map(|(name, _)| name.as_str()).collect();
        if planned != given {
            return Err(stale(format!(
                "plan replica set {planned:?} does not match current repositories {given:?}"
            )));
        }
        Ok(())
    }

    fn reassess(
        &self,
        manifest: &Manifest,
        replicas: &[(String, Repository)],
    ) -> Result<Vec<ReplicaAssessment>> {
        replicas
            .iter()
            .map(|(name, repository)| assess_replica(name, repository, manifest))
            .collect()
    }

    /// Execute the plan against live repositories.  State is re-validated and
    /// every assigned chunk is re-read and verified before a proof is built,
    /// so the returned proof can never rest on stale replica state.  Proofs
    /// are assembled only from the entry's healthy chunks; unavailable chunks
    /// elsewhere in the object are never needed because Merkle witnesses are
    /// derived from the authoritative manifest's leaf digests.
    pub fn execute(
        &self,
        manifest: &Manifest,
        replicas: &[(String, Repository)],
    ) -> Result<Vec<ExecutedRecovery>> {
        let assessments = self.validate_against(manifest, replicas)?;
        let by_name: std::collections::BTreeMap<&str, &Repository> = replicas
            .iter()
            .map(|(name, repository)| (name.as_str(), repository))
            .collect();
        let mut executed = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            // Re-check that each assigned source still holds this exact chunk.
            for assignment in &entry.chunks {
                let assessment = assessments
                    .iter()
                    .find(|candidate| candidate.replica == assignment.source_replica)
                    .ok_or_else(|| {
                        stale(format!(
                            "planned source {:?} no longer exists",
                            assignment.source_replica
                        ))
                    })?;
                if !assessment.states[assignment.chunk_index as usize].is_healthy() {
                    return Err(stale(format!(
                        "planned chunk {} is no longer healthy in replica {:?}",
                        assignment.chunk_index, assignment.source_replica
                    )));
                }
            }
            // Read each planned chunk from its pinned, still-healthy source.
            let mut available = Vec::with_capacity(entry.chunks.len());
            for assignment in &entry.chunks {
                let repository = by_name
                    .get(assignment.source_replica.as_str())
                    .ok_or_else(|| {
                        stale(format!(
                            "planned source {:?} no longer exists",
                            assignment.source_replica
                        ))
                    })?;
                let bytes = repository.read_chunk(manifest, assignment.chunk_index)?;
                available.push((assignment.chunk_index, bytes));
            }
            let proof = build_partial_range_proof(
                manifest,
                &available,
                entry.byte_offset,
                entry.byte_length,
            )?;
            executed.push(ExecutedRecovery { entry: entry.clone(), proof });
        }
        Ok(executed)
    }
}

fn stale(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::StalePlan, message)
}

/// A recovered byte range together with the independently verifiable proof
/// over the same complete object identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutedRecovery {
    pub entry: RecoveryPlanEntry,
    pub proof: RangeProof,
}
