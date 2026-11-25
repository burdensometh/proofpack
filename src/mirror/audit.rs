use crate::digest::Digest;
use crate::error::{ErrorKind, Result};
use crate::format::{Manifest, ObjectId};
use crate::store::Repository;
use crate::tree::Tree;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuditIssueKind {
    MissingManifest,
    CorruptManifest,
    ManifestIdentityMismatch,
    MissingChunk,
    CorruptChunk,
    RebuiltRootMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditIssue {
    pub kind: AuditIssueKind,
    pub chunk_index: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    pub object: ObjectId,
    pub replica_root: Option<Digest>,
    pub chunks_expected: u64,
    pub chunks_verified: u64,
    pub issues: Vec<AuditIssue>,
}

impl AuditReport {
    pub fn is_healthy(&self) -> bool {
        self.issues.is_empty()
            && self.chunks_verified == self.chunks_expected
            && self.replica_root == Some(self.object.root)
    }

    pub fn counts(&self) -> std::collections::BTreeMap<AuditIssueKind, usize> {
        let mut counts = std::collections::BTreeMap::new();
        for issue in &self.issues {
            *counts.entry(issue.kind).or_insert(0) += 1;
        }
        counts
    }
}

pub struct Auditor<'a> {
    primary: &'a Repository,
}

impl<'a> Auditor<'a> {
    pub const fn new(primary: &'a Repository) -> Self {
        Self { primary }
    }

    pub fn audit(&self, object: ObjectId, replica: &Repository) -> Result<AuditReport> {
        let authoritative = self.primary.load_manifest(object)?;
        Ok(self.audit_manifest(&authoritative, replica))
    }

    pub fn audit_manifest(&self, authoritative: &Manifest, replica: &Repository) -> AuditReport {
        let mut report = AuditReport {
            object: authoritative.id(),
            replica_root: None,
            chunks_expected: authoritative.chunk_count(),
            chunks_verified: 0,
            issues: Vec::new(),
        };
        match replica.load_manifest(authoritative.id()) {
            Ok(replica_manifest) => {
                if replica_manifest != *authoritative {
                    report.issues.push(AuditIssue {
                        kind: AuditIssueKind::ManifestIdentityMismatch,
                        chunk_index: None,
                        detail: "replica manifest fields differ from the authoritative manifest"
                            .into(),
                    });
                }
            }
            Err(error) if error.kind == ErrorKind::NotFound => report.issues.push(AuditIssue {
                kind: AuditIssueKind::MissingManifest,
                chunk_index: None,
                detail: "replica does not contain the authoritative manifest".into(),
            }),
            Err(error) => report.issues.push(AuditIssue {
                kind: AuditIssueKind::CorruptManifest,
                chunk_index: None,
                detail: error.to_string(),
            }),
        }
        let mut leaves = Vec::with_capacity(authoritative.chunks.len());
        for record in &authoritative.chunks {
            match replica.read_chunk(authoritative, record.index) {
                Ok(bytes) => {
                    report.chunks_verified += 1;
                    leaves.push(record.leaf_digest);
                    debug_assert_eq!(Digest::hash(&bytes), record.content_digest);
                }
                Err(error) => {
                    let kind = if error.kind == ErrorKind::MissingChunk
                        || error.kind == ErrorKind::NotFound
                    {
                        AuditIssueKind::MissingChunk
                    } else {
                        AuditIssueKind::CorruptChunk
                    };
                    report.issues.push(AuditIssue {
                        kind,
                        chunk_index: Some(record.index),
                        detail: error.to_string(),
                    });
                }
            }
        }
        if leaves.len() == authoritative.chunks.len() {
            match Tree::from_leaf_digests(authoritative.version, leaves) {
                Ok(tree) => {
                    let root = tree.root();
                    report.replica_root = Some(root);
                    if root != authoritative.root {
                        report.issues.push(AuditIssue {
                            kind: AuditIssueKind::RebuiltRootMismatch,
                            chunk_index: None,
                            detail: format!(
                                "replica rebuilt root {root}, expected {}",
                                authoritative.root
                            ),
                        });
                    }
                }
                Err(error) => report.issues.push(AuditIssue {
                    kind: AuditIssueKind::RebuiltRootMismatch,
                    chunk_index: None,
                    detail: error.to_string(),
                }),
            }
        }
        report
    }
}
