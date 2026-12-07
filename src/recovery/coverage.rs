use super::ReplicaFingerprint;
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::format::{Manifest, ObjectId};
use crate::store::Repository;
use std::ops::Range;

/// Observed state of one positional chunk inside one repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicaChunkState {
    /// The chunk file exists and its bytes verify against the manifest's
    /// content and leaf digests.
    Healthy,
    /// No chunk file is present at the content-addressed location.
    Missing,
    /// A chunk file is present but its bytes fail manifest verification.
    Corrupt,
}

impl ReplicaChunkState {
    pub const fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
        }
    }
}

/// How a maximal run of object bytes can be recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryClass {
    /// At least one repository holds every chunk of the run on its own.
    SingleReplica,
    /// Every chunk is healthy somewhere, but no single repository covers the
    /// whole run; healthy chunks from different repositories must be combined.
    CrossReplica,
    /// At least one chunk of the run is unavailable in every repository.
    Missing,
}

impl RecoveryClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::SingleReplica => "single-replica",
            Self::CrossReplica => "cross-replica",
            Self::Missing => "missing",
        }
    }
}

/// Per-chunk verdict for one named repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaAssessment {
    pub replica: String,
    pub states: Vec<ReplicaChunkState>,
    pub fingerprint: ReplicaFingerprint,
}

impl ReplicaAssessment {
    pub fn healthy_chunks(&self) -> impl Iterator<Item = u64> + '_ {
        self.states
            .iter()
            .enumerate()
            .filter_map(|(index, state)| state.is_healthy().then_some(index as u64))
    }

    pub fn is_fully_healthy(&self) -> bool {
        self.states.iter().all(|state| state.is_healthy())
    }
}

/// A maximal contiguous run of object bytes sharing one recovery verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySegment {
    pub class: RecoveryClass,
    /// Half-open byte range inside the object.
    pub byte_range: Range<u64>,
    /// Half-open positional chunk range covering the bytes.
    pub chunk_range: Range<u64>,
    /// Names of repositories that can serve this whole run on their own.
    /// Empty for [`RecoveryClass::CrossReplica`] and [`RecoveryClass::Missing`].
    pub single_replica_sources: Vec<String>,
    /// For every chunk of the run, a repository holding a healthy copy.
    /// Empty for [`RecoveryClass::Missing`].
    pub chunk_sources: Vec<Vec<String>>,
    /// Positional chunks that no repository can serve.  Only populated for
    /// [`RecoveryClass::Missing`].
    pub unavailable_chunks: Vec<u64>,
}

impl RecoverySegment {
    pub fn byte_len(&self) -> u64 {
        self.byte_range.end - self.byte_range.start
    }
}

/// Full recoverability verdict for one object version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryAuditReport {
    pub object: ObjectId,
    pub object_len: u64,
    pub chunk_size: u32,
    pub chunk_count: u64,
    pub replicas: Vec<ReplicaAssessment>,
    pub segments: Vec<RecoverySegment>,
}

impl RecoveryAuditReport {
    pub fn fully_recoverable(&self) -> bool {
        !self
            .segments
            .iter()
            .any(|segment| segment.class == RecoveryClass::Missing)
    }

    pub fn single_replica_recoverable(&self) -> bool {
        self.replicas.iter().any(ReplicaAssessment::is_fully_healthy)
    }

    fn segments_of(&self, class: RecoveryClass) -> impl Iterator<Item = &RecoverySegment> {
        self.segments.iter().filter(move |segment| segment.class == class)
    }

    pub fn single_replica_segments(&self) -> Vec<&RecoverySegment> {
        self.segments_of(RecoveryClass::SingleReplica).collect()
    }

    pub fn cross_replica_segments(&self) -> Vec<&RecoverySegment> {
        self.segments_of(RecoveryClass::CrossReplica).collect()
    }

    pub fn missing_segments(&self) -> Vec<&RecoverySegment> {
        self.segments_of(RecoveryClass::Missing).collect()
    }

    pub fn recoverable_bytes(&self) -> u64 {
        self.segments
            .iter()
            .filter(|segment| segment.class != RecoveryClass::Missing)
            .map(RecoverySegment::byte_len)
            .sum()
    }

    pub fn missing_bytes(&self) -> u64 {
        self.segments
            .iter()
            .filter(|segment| segment.class == RecoveryClass::Missing)
            .map(RecoverySegment::byte_len)
            .sum()
    }

    /// Minimum fraction (in bytes) of the object that is still recoverable.
    pub fn minimum_recovered_ratio(&self) -> f64 {
        if self.object_len == 0 {
            return if self.fully_recoverable() { 1.0 } else { 0.0 };
        }
        self.recoverable_bytes() as f64 / self.object_len as f64
    }
}

pub struct RecoveryAuditor {
    primary: Repository,
}

impl RecoveryAuditor {
    /// The primary repository owns the authoritative manifest and therefore
    /// defines the complete object identity every replica is judged against.
    pub fn new(primary: Repository) -> Self {
        Self { primary }
    }

    pub fn audit(&self, object: ObjectId, replicas: &[(String, Repository)]) -> Result<RecoveryAuditReport> {
        let manifest = self.primary.load_manifest(object)?;
        self.audit_manifest(&manifest, replicas)
    }

    pub fn audit_manifest(
        &self,
        manifest: &Manifest,
        replicas: &[(String, Repository)],
    ) -> Result<RecoveryAuditReport> {
        if replicas.is_empty() {
            return Err(Error::invalid(
                "recovery audit needs at least one replica repository",
            ));
        }
        let mut names = std::collections::BTreeSet::new();
        for (name, _) in replicas {
            if !names.insert(name.as_str()) {
                return Err(Error::invalid(format!(
                    "replica name {name:?} is used more than once"
                )));
            }
        }
        let object = manifest.id();
        let mut assessments = Vec::with_capacity(replicas.len());
        for (name, repository) in replicas {
            assessments.push(assess_replica(name, repository, manifest)?);
        }
        let segments = classify(manifest, &assessments);
        Ok(RecoveryAuditReport {
            object,
            object_len: manifest.object_len,
            chunk_size: manifest.chunk_size,
            chunk_count: manifest.chunk_count(),
            replicas: assessments,
            segments,
        })
    }
}

pub(super) fn assess_replica(
    name: &str,
    repository: &Repository,
    manifest: &Manifest,
) -> Result<ReplicaAssessment> {
    let object = manifest.id();
    // Every merged chunk must belong to the same complete identity.  A replica
    // that carries a different manifest for the directory cannot be trusted as
    // a source for this object version.
    match repository.load_manifest(object) {
        Ok(replica_manifest) => {
            if replica_manifest.id() != object || replica_manifest != *manifest {
                return Err(Error::new(
                    ErrorKind::CorruptManifest,
                    format!(
                        "replica {name:?} manifest does not match the authoritative identity {object}"
                    ),
                ));
            }
        }
        Err(error) if error.kind == ErrorKind::NotFound => {
            // A replica may hold partial chunks without a published manifest;
            // the authoritative manifest still names every expected chunk.
        }
        Err(error) => {
            return Err(Error::new(
                error.kind,
                format!("replica {name:?} manifest is unreadable: {error}"),
            ));
        }
    }

    let mut states = Vec::with_capacity(manifest.chunks.len());
    let mut fingerprint = Digest::hasher();
    fingerprint.update(b"proofpack-replica-state-v1\n");
    fingerprint.update(object.directory_name().as_bytes());
    fingerprint.update(b"\n");
    for record in &manifest.chunks {
        let state = match repository.read_chunk(manifest, record.index) {
            Ok(_) => ReplicaChunkState::Healthy,
            Err(error)
                if matches!(
                    error.kind,
                    ErrorKind::MissingChunk | ErrorKind::NotFound
                ) =>
            {
                ReplicaChunkState::Missing
            }
            Err(_) => ReplicaChunkState::Corrupt,
        };
        fingerprint.update(
            format!(
                "chunk={},len={},digest={},state={}\n",
                record.index,
                record.byte_len,
                record.content_digest,
                state.label()
            )
            .as_bytes(),
        );
        states.push(state);
    }
    let healthy = states.iter().filter(|state| state.is_healthy()).count() as u64;
    let unavailable = manifest.chunk_count() - healthy;
    Ok(ReplicaAssessment {
        replica: name.to_string(),
        fingerprint: ReplicaFingerprint {
            replica: name.to_string(),
            object,
            state_digest: fingerprint.finalize(),
            healthy,
            unavailable,
        },
        states,
    })
}

pub(super) fn classify(
    manifest: &Manifest,
    assessments: &[ReplicaAssessment],
) -> Vec<RecoverySegment> {
    let count = manifest.chunk_count();
    let mut sources_per_chunk: Vec<Vec<String>> = Vec::with_capacity(count as usize);
    let mut missing = vec![false; count as usize];
    for index in 0..count {
        let sources: Vec<String> = assessments
            .iter()
            .filter(|assessment| assessment.states[index as usize].is_healthy())
            .map(|assessment| assessment.replica.clone())
            .collect();
        missing[index as usize] = sources.is_empty();
        sources_per_chunk.push(sources);
    }

    // Partition the chunk line into maximal contiguous runs.  A run whose
    // chunks no replica can serve is Missing.  Every other run is judged as a
    // whole against the complete object identity:
    //
    //   * SingleReplica — at least one named repository holds every chunk of
    //     the run and can rebuild it without consulting another repository;
    //   * CrossReplica  — every chunk is healthy somewhere, but no single
    //     repository covers the whole run, so healthy chunks from different
    //     repositories must be combined under the same identity.
    //
    // Per-chunk provenance in the segment still exposes exactly which
    // repository serves each chunk, including any sub-part a single replica
    // could have covered on its own.
    let mut segments = Vec::new();
    let mut cursor = 0u64;
    while cursor < count {
        let run_start = cursor;
        let run_is_missing = missing[cursor as usize];
        while cursor < count && missing[cursor as usize] == run_is_missing {
            cursor += 1;
        }
        let run_end = cursor;
        let class = if run_is_missing {
            RecoveryClass::Missing
        } else if !replicas_covering_run(assessments, run_start, run_end).is_empty() {
            RecoveryClass::SingleReplica
        } else {
            RecoveryClass::CrossReplica
        };
        segments.push(build_segment(
            manifest,
            class,
            run_start,
            run_end,
            &sources_per_chunk,
            assessments,
        ));
    }
    segments
}

fn run_fully_in(assessment: &ReplicaAssessment, start: u64, end: u64) -> bool {
    (start..end).all(|index| assessment.states[index as usize].is_healthy())
}

fn replicas_covering_run(
    assessments: &[ReplicaAssessment],
    start: u64,
    end: u64,
) -> Vec<String> {
    assessments
        .iter()
        .filter(|assessment| run_fully_in(assessment, start, end))
        .map(|assessment| assessment.replica.clone())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_segment(
    manifest: &Manifest,
    class: RecoveryClass,
    chunk_start: u64,
    chunk_end: u64,
    sources_per_chunk: &[Vec<String>],
    assessments: &[ReplicaAssessment],
) -> RecoverySegment {
    let size = manifest.chunk_size as u64;
    let byte_start = chunk_start.saturating_mul(size);
    let byte_end = chunk_end
        .saturating_mul(size)
        .min(manifest.object_len);
    let chunk_sources = sources_per_chunk[chunk_start as usize..chunk_end as usize].to_vec();
    let single_replica_sources = match class {
        RecoveryClass::SingleReplica => replicas_covering_run(assessments, chunk_start, chunk_end),
        RecoveryClass::CrossReplica | RecoveryClass::Missing => Vec::new(),
    };
    let unavailable_chunks = match class {
        RecoveryClass::Missing => (chunk_start..chunk_end)
            .filter(|index| sources_per_chunk[*index as usize].is_empty())
            .collect(),
        RecoveryClass::SingleReplica | RecoveryClass::CrossReplica => Vec::new(),
    };
    RecoverySegment {
        class,
        byte_range: byte_start..byte_end,
        chunk_range: chunk_start..chunk_end,
        single_replica_sources,
        chunk_sources,
        unavailable_chunks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::Digest;
    use crate::format::FormatVersion;

    fn manifest_of(chunks: u64) -> Manifest {
        let data: Vec<Vec<u8>> = (0..chunks)
            .map(|index| {
                let len = if index + 1 == chunks { 7 } else { 512 };
                vec![index as u8; len]
            })
            .collect();
        Manifest::from_chunks(FormatVersion::V2, 512, &data).unwrap()
    }

    fn assessment(
        name: &str,
        manifest: &Manifest,
        healthy: &[u64],
    ) -> ReplicaAssessment {
        let states = (0..manifest.chunk_count())
            .map(|index| {
                if healthy.contains(&index) {
                    ReplicaChunkState::Healthy
                } else {
                    ReplicaChunkState::Missing
                }
            })
            .collect();
        ReplicaAssessment {
            replica: name.into(),
            fingerprint: ReplicaFingerprint {
                replica: name.into(),
                object: manifest.id(),
                state_digest: Digest::hash(name.as_bytes()),
                healthy: healthy.len() as u64,
                unavailable: manifest.chunk_count() - healthy.len() as u64,
            },
            states,
        }
    }

    fn classes(report_segments: &[RecoverySegment]) -> Vec<RecoveryClass> {
        report_segments.iter().map(|segment| segment.class).collect()
    }

    #[test]
    fn fully_covered_object_is_one_single_replica_run() {
        let manifest = manifest_of(4);
        let assessments = vec![
            assessment("a", &manifest, &[0, 1, 2, 3]),
            assessment("b", &manifest, &[0, 1, 2, 3]),
        ];
        let segments = classify(&manifest, &assessments);
        assert_eq!(classes(&segments), vec![RecoveryClass::SingleReplica]);
        assert_eq!(segments[0].chunk_range, 0..4);
        assert_eq!(
            segments[0].single_replica_sources,
            vec!["a".to_string(), "b".to_string()]
        );
    }

    #[test]
    fn complementary_replicas_yield_one_cross_replica_run() {
        let manifest = manifest_of(4);
        let assessments = vec![
            assessment("a", &manifest, &[0, 2]),
            assessment("b", &manifest, &[1, 3]),
        ];
        let segments = classify(&manifest, &assessments);
        assert_eq!(classes(&segments), vec![RecoveryClass::CrossReplica]);
        assert_eq!(segments[0].chunk_range, 0..4);
        assert!(segments[0].single_replica_sources.is_empty());
        assert_eq!(segments[0].chunk_sources[0], vec!["a".to_string()]);
        assert_eq!(segments[0].chunk_sources[1], vec!["b".to_string()]);
    }

    #[test]
    fn missing_tail_splits_cross_from_missing_runs() {
        let manifest = manifest_of(5);
        let assessments = vec![
            assessment("a", &manifest, &[0, 2]),
            assessment("b", &manifest, &[1, 3]),
        ];
        let segments = classify(&manifest, &assessments);
        assert_eq!(
            classes(&segments),
            vec![RecoveryClass::CrossReplica, RecoveryClass::Missing]
        );
        assert_eq!(segments[0].chunk_range, 0..4);
        assert_eq!(segments[1].chunk_range, 4..5);
        assert_eq!(segments[1].unavailable_chunks, vec![4]);
        // Byte ranges honor the short final chunk.
        assert_eq!(segments[1].byte_range, 4 * 512..4 * 512 + 7);
    }

    #[test]
    fn interior_missing_chunk_splits_into_two_healthy_runs() {
        let manifest = manifest_of(5);
        let assessments = vec![
            assessment("a", &manifest, &[0, 1, 3, 4]),
            assessment("b", &manifest, &[0, 1, 3, 4]),
        ];
        let segments = classify(&manifest, &assessments);
        assert_eq!(
            classes(&segments),
            vec![
                RecoveryClass::SingleReplica,
                RecoveryClass::Missing,
                RecoveryClass::SingleReplica
            ]
        );
        assert_eq!(segments[0].chunk_range, 0..2);
        assert_eq!(segments[1].chunk_range, 2..3);
        assert_eq!(segments[2].chunk_range, 3..5);
    }
}
