use super::Repository;
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, IoResultExt, Result};
use crate::format::ObjectId;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkInventoryEntry {
    pub digest: Digest,
    pub path: PathBuf,
    pub byte_len: u64,
    pub actual_digest: Option<Digest>,
    pub referenced_by: Vec<ObjectId>,
}

impl ChunkInventoryEntry {
    pub fn is_corrupt(&self) -> bool {
        self.actual_digest != Some(self.digest)
    }

    pub fn is_orphan(&self) -> bool {
        self.referenced_by.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryReport {
    pub objects: Vec<ObjectId>,
    pub chunks: Vec<ChunkInventoryEntry>,
    pub missing_references: BTreeMap<ObjectId, Vec<Digest>>,
    pub malformed_object_directories: Vec<PathBuf>,
    pub staged_files: Vec<PathBuf>,
}

impl InventoryReport {
    pub fn healthy(&self) -> bool {
        self.missing_references.is_empty()
            && self.malformed_object_directories.is_empty()
            && self.chunks.iter().all(|chunk| !chunk.is_corrupt())
    }

    pub fn referenced_bytes(&self) -> u64 {
        self.chunks
            .iter()
            .filter(|chunk| !chunk.is_orphan())
            .map(|chunk| chunk.byte_len)
            .sum()
    }

    pub fn orphan_bytes(&self) -> u64 {
        self.chunks
            .iter()
            .filter(|chunk| chunk.is_orphan())
            .map(|chunk| chunk.byte_len)
            .sum()
    }

    pub fn corrupt_chunks(&self) -> impl Iterator<Item = &ChunkInventoryEntry> {
        self.chunks.iter().filter(|chunk| chunk.is_corrupt())
    }

    pub fn orphan_chunks(&self) -> impl Iterator<Item = &ChunkInventoryEntry> {
        self.chunks.iter().filter(|chunk| chunk.is_orphan())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanAction {
    KeepReferenced,
    KeepCorrupt,
    RemoveOrphan,
    KeepOrphanYoungerThanGrace,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanPlan {
    pub digest: Digest,
    pub path: PathBuf,
    pub action: OrphanAction,
    pub byte_len: u64,
}

impl Repository {
    pub fn inventory(&self) -> Result<InventoryReport> {
        let objects = self.list_objects()?;
        let mut references: BTreeMap<Digest, BTreeSet<ObjectId>> = BTreeMap::new();
        let mut missing_references: BTreeMap<ObjectId, Vec<Digest>> = BTreeMap::new();
        for object in &objects {
            let manifest = self.load_manifest(*object)?;
            for record in manifest.chunks {
                references
                    .entry(record.content_digest)
                    .or_default()
                    .insert(*object);
                if !self.layout().chunk_path(record.content_digest).is_file() {
                    missing_references
                        .entry(*object)
                        .or_default()
                        .push(record.content_digest);
                }
            }
        }
        let files = self.scan_chunk_files()?;
        let mut chunks = Vec::with_capacity(files.len());
        for (digest, path) in files {
            let metadata = fs::metadata(&path).at(&path)?;
            let bytes = fs::read(&path).at(&path)?;
            let actual_digest = Some(Digest::hash(&bytes));
            let referenced_by = references
                .remove(&digest)
                .map(|objects| objects.into_iter().collect())
                .unwrap_or_default();
            chunks.push(ChunkInventoryEntry {
                digest,
                path,
                byte_len: metadata.len(),
                actual_digest,
                referenced_by,
            });
        }
        for (digest, owners) in references {
            for owner in owners {
                missing_references.entry(owner).or_default().push(digest);
            }
        }
        for digests in missing_references.values_mut() {
            digests.sort();
            digests.dedup();
        }
        chunks.sort_by_key(|entry| entry.digest);
        let malformed_object_directories = self.scan_malformed_object_directories()?;
        let staged_files = scan_files_recursively(self.layout().staging_dir())?;
        Ok(InventoryReport {
            objects,
            chunks,
            missing_references,
            malformed_object_directories,
            staged_files,
        })
    }

    pub fn plan_orphans(&self, grace_seconds: u64) -> Result<Vec<OrphanPlan>> {
        let inventory = self.inventory()?;
        let now = std::time::SystemTime::now();
        let grace = std::time::Duration::from_secs(grace_seconds);
        let mut plan = Vec::with_capacity(inventory.chunks.len());
        for chunk in inventory.chunks {
            let action = if !chunk.referenced_by.is_empty() {
                OrphanAction::KeepReferenced
            } else if chunk.is_corrupt() {
                OrphanAction::KeepCorrupt
            } else {
                let modified = fs::metadata(&chunk.path)
                    .at(&chunk.path)?
                    .modified()
                    .at(&chunk.path)?;
                let age = now.duration_since(modified).unwrap_or_default();
                if age >= grace {
                    OrphanAction::RemoveOrphan
                } else {
                    OrphanAction::KeepOrphanYoungerThanGrace
                }
            };
            plan.push(OrphanPlan {
                digest: chunk.digest,
                path: chunk.path,
                action,
                byte_len: chunk.byte_len,
            });
        }
        Ok(plan)
    }

    pub fn apply_orphan_plan(&self, plan: &[OrphanPlan]) -> Result<u64> {
        let referenced = self.referenced_chunks()?;
        let mut removed_bytes = 0u64;
        for entry in plan {
            if entry.action != OrphanAction::RemoveOrphan {
                continue;
            }
            if referenced.contains(&entry.digest) {
                return Err(Error::at(
                    ErrorKind::InvalidInput,
                    &entry.path,
                    "orphan plan became stale: chunk is now referenced",
                ));
            }
            let expected_path = self.layout().chunk_path(entry.digest);
            if expected_path != entry.path {
                return Err(Error::at(
                    ErrorKind::InvalidInput,
                    &entry.path,
                    "orphan plan path does not match digest layout",
                ));
            }
            let bytes = match fs::read(&entry.path) {
                Ok(bytes) => bytes,
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => return Err(Error::io(&entry.path, source)),
            };
            if Digest::hash(&bytes) != entry.digest {
                return Err(Error::at(
                    ErrorKind::CorruptChunk,
                    &entry.path,
                    "refusing to remove an orphan whose current bytes are corrupt",
                ));
            }
            fs::remove_file(&entry.path).at(&entry.path)?;
            removed_bytes = removed_bytes
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| Error::invalid("removed byte counter overflow"))?;
        }
        Ok(removed_bytes)
    }

    fn scan_malformed_object_directories(&self) -> Result<Vec<PathBuf>> {
        let root = self.layout().objects_dir();
        let mut malformed = Vec::new();
        for entry in fs::read_dir(&root).at(&root)? {
            let entry = entry.at(&root)?;
            if !entry.file_type().at(entry.path())?.is_dir() {
                malformed.push(entry.path());
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(object) = name.parse::<ObjectId>() else {
                malformed.push(entry.path());
                continue;
            };
            let manifest_path = self.layout().manifest_path(object);
            if !manifest_path.is_file() {
                let has_non_temporary_file = fs::read_dir(entry.path())
                    .at(entry.path())?
                    .filter_map(std::result::Result::ok)
                    .any(|child| !child.file_name().to_string_lossy().starts_with('.'));
                if has_non_temporary_file {
                    malformed.push(entry.path());
                }
            }
        }
        malformed.sort();
        Ok(malformed)
    }
}

fn scan_files_recursively(root: PathBuf) -> Result<Vec<PathBuf>> {
    let mut pending = vec![root];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        if !directory.exists() {
            continue;
        }
        for entry in fs::read_dir(&directory).at(&directory)? {
            let entry = entry.at(&directory)?;
            let kind = entry.file_type().at(entry.path())?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }
    files.sort();
    Ok(files)
}
