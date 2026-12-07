use super::{Layout, PublishFault, PublishOutcome};
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, IoResultExt, Result};
use crate::format::{decode_manifest, encode_manifest, FormatVersion, Manifest, ObjectId};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct Repository {
    layout: Layout,
}

impl Repository {
    pub fn create(root: impl Into<PathBuf>) -> Result<Self> {
        let layout = Layout::new(root);
        fs::create_dir_all(layout.chunks_dir()).at(layout.chunks_dir())?;
        fs::create_dir_all(layout.objects_dir()).at(layout.objects_dir())?;
        fs::create_dir_all(layout.staging_dir()).at(layout.staging_dir())?;
        fs::create_dir_all(layout.receipts_dir()).at(layout.receipts_dir())?;
        let marker = layout.root().join("PROOFPACK_REPOSITORY");
        if !marker.exists() {
            atomic_write(&marker, b"proofpack repository v1\n")?;
        } else {
            let bytes = fs::read(&marker).at(&marker)?;
            if bytes != b"proofpack repository v1\n" {
                return Err(Error::at(
                    ErrorKind::InvalidFormat,
                    marker,
                    "repository marker is not recognized",
                ));
            }
        }
        Ok(Self { layout })
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let layout = Layout::new(root);
        let marker = layout.root().join("PROOFPACK_REPOSITORY");
        let bytes = fs::read(&marker).at(&marker)?;
        if bytes != b"proofpack repository v1\n" {
            return Err(Error::at(
                ErrorKind::InvalidFormat,
                marker,
                "repository marker is missing or invalid",
            ));
        }
        for directory in [
            layout.chunks_dir(),
            layout.objects_dir(),
            layout.staging_dir(),
            layout.receipts_dir(),
        ] {
            if !directory.is_dir() {
                return Err(Error::at(
                    ErrorKind::InvalidFormat,
                    directory,
                    "repository directory is missing",
                ));
            }
        }
        Ok(Self { layout })
    }

    pub fn layout(&self) -> &Layout {
        &self.layout
    }

    pub fn publish(&self, manifest: &Manifest, chunks: &[Vec<u8>]) -> Result<PublishOutcome> {
        self.publish_with_fault(manifest, chunks, PublishFault::None)
    }

    pub fn publish_with_fault(
        &self,
        manifest: &Manifest,
        chunks: &[Vec<u8>],
        fault: PublishFault,
    ) -> Result<PublishOutcome> {
        manifest.validate()?;
        if chunks.len() != manifest.chunks.len() {
            return Err(Error::invalid(
                "publish chunk count does not match manifest",
            ));
        }
        for (record, bytes) in manifest.chunks.iter().zip(chunks) {
            record.verify_bytes(manifest.version, bytes)?;
        }
        let object = manifest.id();
        let manifest_path = self.layout.manifest_path(object);
        if manifest_path.exists() {
            let existing = self.load_manifest(object)?;
            if existing == *manifest {
                return Ok(PublishOutcome {
                    object,
                    chunks_written: 0,
                    chunks_reused: chunks.len(),
                    already_published: true,
                });
            }
            return Err(Error::at(
                ErrorKind::AlreadyExists,
                manifest_path,
                "object identity already has a different manifest",
            ));
        }
        let mut written = 0usize;
        let mut reused = 0usize;
        for (position, (record, bytes)) in manifest.chunks.iter().zip(chunks).enumerate() {
            match self.ensure_chunk(record.content_digest, bytes)? {
                true => reused += 1,
                false => written += 1,
            }
            if fault == PublishFault::AfterChunk(position + 1) {
                return Err(Error::new(
                    ErrorKind::PublicationInterrupted,
                    format!("injected interruption after chunk {}", position + 1),
                ));
            }
        }
        let already_published = self.install_manifest_with_fault(manifest, fault)?;
        Ok(PublishOutcome {
            object,
            chunks_written: written,
            chunks_reused: reused,
            already_published,
        })
    }

    /// Atomically install a fully built manifest after every referenced chunk
    /// has been durably synchronized.  This is the commit step shared by the
    /// all-at-once [`Repository::publish_with_fault`] path and the bounded
    /// streaming publisher, which writes blocks one at a time.
    ///
    /// Returns `true` when an identical manifest was already installed (a
    /// retry after the manifest rename but before the receipt write, or a
    /// concurrent publisher), and `false` when this call performed the rename.
    pub fn install_manifest_with_fault(
        &self,
        manifest: &Manifest,
        fault: PublishFault,
    ) -> Result<bool> {
        manifest.validate()?;
        let object = manifest.id();
        let manifest_path = self.layout.manifest_path(object);
        if manifest_path.exists() {
            let existing = self.load_manifest(object)?;
            if existing == *manifest {
                return Ok(true);
            }
            return Err(Error::at(
                ErrorKind::AlreadyExists,
                manifest_path,
                "object identity already has a different manifest",
            ));
        }
        let object_dir = self.layout.object_dir(object);
        fs::create_dir_all(&object_dir).at(&object_dir)?;
        let encoded = encode_manifest(manifest)?;
        let staged = unique_temp(&object_dir, "manifest");
        write_new_sync(&staged, &encoded)?;
        sync_directory(&object_dir)?;
        if fault == PublishFault::BeforeManifestRename {
            return Err(Error::at(
                ErrorKind::PublicationInterrupted,
                staged,
                "injected interruption before manifest rename",
            ));
        }
        match fs::rename(&staged, &manifest_path) {
            Ok(()) => {}
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&staged);
                let existing = self.load_manifest(object)?;
                if existing != *manifest {
                    return Err(Error::at(
                        ErrorKind::AlreadyExists,
                        manifest_path,
                        "concurrent publisher installed a different manifest",
                    ));
                }
                return Ok(true);
            }
            Err(source) => return Err(Error::io(&manifest_path, source)),
        }
        sync_directory(&object_dir)?;
        Ok(false)
    }

    /// Durably store one fixed block under its content digest.  An existing
    /// chunk is read back and verified before it is counted as reused.
    /// Returns `true` for a reused verified chunk and `false` for a newly
    /// published chunk file.
    pub(crate) fn ensure_chunk(&self, digest: Digest, bytes: &[u8]) -> Result<bool> {
        let path = self.layout.chunk_path(digest);
        if path.exists() {
            let existing = fs::read(&path).at(&path)?;
            if Digest::hash(&existing) != digest {
                return Err(Error::at(
                    ErrorKind::CorruptChunk,
                    path,
                    "existing content-addressed chunk does not match its path",
                ));
            }
            if existing != bytes {
                return Err(Error::at(
                    ErrorKind::CorruptChunk,
                    path,
                    "digest collision or mismatched chunk bytes",
                ));
            }
            return Ok(true);
        }
        let parent = path.parent().expect("chunk path has parent");
        fs::create_dir_all(parent).at(parent)?;
        let staged = unique_temp(parent, "chunk");
        write_new_sync(&staged, bytes)?;
        match fs::rename(&staged, &path) {
            Ok(()) => {
                sync_directory(parent)?;
                Ok(false)
            }
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&staged);
                let existing = fs::read(&path).at(&path)?;
                if Digest::hash(&existing) != digest || existing != bytes {
                    Err(Error::at(
                        ErrorKind::CorruptChunk,
                        path,
                        "concurrent chunk publication disagrees",
                    ))
                } else {
                    Ok(true)
                }
            }
            Err(source) => Err(Error::io(path, source)),
        }
    }

    pub fn load_manifest(&self, object: ObjectId) -> Result<Manifest> {
        let path = self.layout.manifest_path(object);
        let bytes = fs::read(&path).at(&path)?;
        let manifest = decode_manifest(&bytes)
            .map_err(|error| error.context(format!("manifest {}", path.display())))?;
        if manifest.id() != object {
            return Err(Error::at(
                ErrorKind::CorruptManifest,
                path,
                "manifest identity does not match object directory",
            ));
        }
        Ok(manifest)
    }

    pub fn read_chunk(&self, manifest: &Manifest, index: u64) -> Result<Vec<u8>> {
        let record = manifest
            .chunks
            .get(index as usize)
            .ok_or_else(|| Error::invalid(format!("chunk {index} is outside object")))?;
        let path = self.layout.chunk_path(record.content_digest);
        let bytes = fs::read(&path).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                Error::at(
                    ErrorKind::MissingChunk,
                    &path,
                    format!("object chunk {index} is missing"),
                )
            } else {
                Error::io(&path, source)
            }
        })?;
        record
            .verify_bytes(manifest.version, &bytes)
            .map_err(|error| Error::at(error.kind, &path, error.message))?;
        Ok(bytes)
    }

    pub fn read_all_chunks(&self, manifest: &Manifest) -> Result<Vec<Vec<u8>>> {
        (0..manifest.chunk_count())
            .map(|index| self.read_chunk(manifest, index))
            .collect()
    }

    pub fn object_exists(&self, object: ObjectId) -> bool {
        self.layout.manifest_path(object).is_file()
    }

    pub fn list_objects(&self) -> Result<Vec<ObjectId>> {
        let directory = self.layout.objects_dir();
        let mut objects = Vec::new();
        for entry in fs::read_dir(&directory).at(&directory)? {
            let entry = entry.at(&directory)?;
            if !entry.file_type().at(entry.path())?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Ok(object) = name.parse() {
                if self.layout.manifest_path(object).is_file() {
                    objects.push(object);
                }
            }
        }
        objects.sort_by_key(|object| object.directory_name());
        Ok(objects)
    }

    pub fn referenced_chunks(&self) -> Result<BTreeSet<Digest>> {
        let mut referenced = BTreeSet::new();
        for object in self.list_objects()? {
            for record in self.load_manifest(object)?.chunks {
                referenced.insert(record.content_digest);
            }
        }
        Ok(referenced)
    }

    pub fn scan_chunk_files(&self) -> Result<BTreeMap<Digest, PathBuf>> {
        let root = self.layout.chunks_dir();
        let mut found = BTreeMap::new();
        if !root.exists() {
            return Ok(found);
        }
        for prefix in fs::read_dir(&root).at(&root)? {
            let prefix = prefix.at(&root)?;
            if !prefix.file_type().at(prefix.path())?.is_dir() {
                continue;
            }
            let prefix_name = prefix.file_name().to_string_lossy().into_owned();
            for entry in fs::read_dir(prefix.path()).at(prefix.path())? {
                let entry = entry.at(prefix.path())?;
                if !entry.file_type().at(entry.path())?.is_file() {
                    continue;
                }
                let file_name = entry.file_name().to_string_lossy().into_owned();
                let Some(stem) = file_name.strip_suffix(".chunk") else {
                    continue;
                };
                if let Ok(digest) = format!("{prefix_name}{stem}").parse() {
                    found.insert(digest, entry.path());
                }
            }
        }
        Ok(found)
    }

    pub fn write_receipt(&self, request_id: &str, object: ObjectId) -> Result<()> {
        if request_id.is_empty() {
            return Err(Error::invalid("request id cannot be empty"));
        }
        let path = self.layout.receipt_path(request_id);
        let payload = format!(
            "object={object}\nchecksum={}\n",
            Digest::hash(format!("object={object}\n").as_bytes())
        );
        if path.exists() {
            let existing = fs::read(&path).at(&path)?;
            if existing != payload.as_bytes() {
                return Err(Error::at(
                    ErrorKind::AlreadyExists,
                    path,
                    "request id is already bound to another object",
                ));
            }
            return Ok(());
        }
        atomic_write(&path, payload.as_bytes())
    }

    pub fn read_receipt(&self, request_id: &str) -> Result<Option<ObjectId>> {
        let path = self.layout.receipt_path(request_id);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(Error::io(path, source)),
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::at(ErrorKind::InvalidFormat, &path, "receipt is not UTF-8"))?;
        let mut lines = text.lines();
        let object_line = lines
            .next()
            .ok_or_else(|| Error::at(ErrorKind::InvalidFormat, &path, "receipt lacks object"))?;
        let checksum_line = lines
            .next()
            .ok_or_else(|| Error::at(ErrorKind::InvalidFormat, &path, "receipt lacks checksum"))?;
        if lines.next().is_some() {
            return Err(Error::at(
                ErrorKind::InvalidFormat,
                path,
                "receipt has extra lines",
            ));
        }
        let object_text = object_line.strip_prefix("object=").ok_or_else(|| {
            Error::at(
                ErrorKind::InvalidFormat,
                &path,
                "receipt object field invalid",
            )
        })?;
        let expected = checksum_line
            .strip_prefix("checksum=")
            .ok_or_else(|| {
                Error::at(
                    ErrorKind::InvalidFormat,
                    &path,
                    "receipt checksum field invalid",
                )
            })?
            .parse::<Digest>()?;
        if Digest::hash(format!("{object_line}\n").as_bytes()) != expected {
            return Err(Error::at(
                ErrorKind::InvalidFormat,
                path,
                "receipt checksum mismatch",
            ));
        }
        Ok(Some(object_text.parse()?))
    }

    /// Bounded-memory streaming publication from any [`Read`] source.  This is
    /// a thin delegate to [`crate::service::Engine::publish_stream`]; the
    /// contract (fixed-block writes, incremental root, manifest and receipt
    /// only after clean EOF, reuse of verified chunks on retry) is documented
    /// there.
    pub fn publish_stream<R: Read>(
        &self,
        request_id: &str,
        input: R,
        chunk_size: u32,
        version: FormatVersion,
    ) -> Result<crate::service::PublishReceipt> {
        crate::service::Engine::new(self.clone())
            .publish_stream(request_id, input, chunk_size, version)
    }

    /// Fault-injecting variant of [`Repository::publish_stream`].
    pub fn publish_stream_with_fault<R: Read>(
        &self,
        request_id: &str,
        input: R,
        chunk_size: u32,
        version: FormatVersion,
        fault: PublishFault,
    ) -> Result<crate::service::PublishReceipt> {
        crate::service::Engine::new(self.clone())
            .publish_stream_with_fault(request_id, input, chunk_size, version, fault)
    }
}

fn write_new_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .at(path)?;
    file.write_all(bytes).at(path)?;
    file.sync_all().at(path)?;
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::invalid("atomic write path has no parent"))?;
    fs::create_dir_all(parent).at(parent)?;
    let staged = unique_temp(
        parent,
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file"),
    );
    write_new_sync(&staged, bytes)?;
    fs::rename(&staged, path).at(path)?;
    sync_directory(parent)
}

fn unique_temp(parent: &Path, stem: &str) -> PathBuf {
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".{stem}.{}.{}.tmp", std::process::id(), sequence))
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path).at(path)?.sync_all().at(path)
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[allow(dead_code)]
fn read_exact_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = File::open(path).at(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).at(path)?;
    Ok(bytes)
}
