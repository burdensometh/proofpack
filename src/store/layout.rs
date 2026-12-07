use crate::digest::Digest;
use crate::format::ObjectId;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Layout {
    root: PathBuf,
}

impl Layout {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn chunks_dir(&self) -> PathBuf {
        self.root.join("chunks")
    }

    pub fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    pub fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    pub fn receipts_dir(&self) -> PathBuf {
        self.root.join("receipts")
    }

    pub fn read_receipts_dir(&self) -> PathBuf {
        self.root.join("read-receipts")
    }

    pub fn chunk_path(&self, digest: Digest) -> PathBuf {
        let hex = digest.to_hex();
        self.chunks_dir()
            .join(&hex[..2])
            .join(format!("{}.chunk", &hex[2..]))
    }

    pub fn object_dir(&self, object: ObjectId) -> PathBuf {
        self.objects_dir().join(object.directory_name())
    }

    pub fn manifest_path(&self, object: ObjectId) -> PathBuf {
        self.object_dir(object).join("manifest.ppm")
    }

    pub fn receipt_path(&self, request_id: &str) -> PathBuf {
        self.receipts_dir()
            .join(format!("{}.receipt", sanitize_request_id(request_id)))
    }

    pub fn read_receipt_path(&self, request_id: &str) -> PathBuf {
        self.read_receipts_dir()
            .join(format!("{}.readreceipt", sanitize_request_id(request_id)))
    }
}

fn sanitize_request_id(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' => byte as char,
            _ => '_',
        })
        .take(160)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::FormatVersion;

    #[test]
    fn paths_are_namespaced_by_full_identity() {
        let layout = Layout::new("repo");
        let object = ObjectId {
            version: FormatVersion::V2,
            root: Digest::hash(b"x"),
            object_len: 1,
            chunk_size: 512,
        };
        let rendered = layout
            .manifest_path(object)
            .to_string_lossy()
            .replace('\\', "/");
        assert!(rendered.contains("v2-"));
        assert!(rendered.ends_with("manifest.ppm"));
    }
}
