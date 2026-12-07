use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::tree::{hash_leaf, Tree};
use std::fmt::{Display, Formatter};
use std::str::FromStr;

pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
pub const MIN_CHUNK_SIZE: u32 = 512;
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FormatVersion {
    V1,
    V2,
}

impl FormatVersion {
    pub fn number(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }

    pub fn parse_number(value: u64) -> Result<Self> {
        match value {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            other => Err(Error::new(
                ErrorKind::UnsupportedVersion,
                format!("unsupported ProofPack format version {other}"),
            )),
        }
    }
}

impl Display for FormatVersion {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.number())
    }
}

impl FromStr for FormatVersion {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let number = value
            .parse::<u64>()
            .map_err(|_| Error::new(ErrorKind::InvalidFormat, "version is not an integer"))?;
        Self::parse_number(number)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkRecord {
    pub index: u64,
    pub byte_len: u32,
    pub content_digest: Digest,
    pub leaf_digest: Digest,
}

impl ChunkRecord {
    pub fn from_bytes(version: FormatVersion, index: u64, bytes: &[u8]) -> Result<Self> {
        let byte_len = u32::try_from(bytes.len())
            .map_err(|_| Error::invalid("chunk is larger than u32::MAX"))?;
        Ok(Self {
            index,
            byte_len,
            content_digest: Digest::hash(bytes),
            leaf_digest: hash_leaf(version, index, bytes),
        })
    }

    pub fn verify_bytes(&self, version: FormatVersion, bytes: &[u8]) -> Result<()> {
        if bytes.len() != self.byte_len as usize {
            return Err(Error::new(
                ErrorKind::CorruptChunk,
                format!(
                    "chunk {} has {} bytes, expected {}",
                    self.index,
                    bytes.len(),
                    self.byte_len
                ),
            ));
        }
        let content = Digest::hash(bytes);
        if content != self.content_digest {
            return Err(Error::new(
                ErrorKind::CorruptChunk,
                format!("chunk {} content digest mismatch", self.index),
            ));
        }
        let leaf = hash_leaf(version, self.index, bytes);
        if leaf != self.leaf_digest {
            return Err(Error::new(
                ErrorKind::CorruptChunk,
                format!("chunk {} leaf digest mismatch", self.index),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub version: FormatVersion,
    pub object_len: u64,
    pub chunk_size: u32,
    pub root: Digest,
    pub chunks: Vec<ChunkRecord>,
}

impl Manifest {
    pub fn from_chunks(
        version: FormatVersion,
        chunk_size: u32,
        chunks: &[Vec<u8>],
    ) -> Result<Self> {
        validate_chunk_size(chunk_size)?;
        if chunks.is_empty() {
            return Err(Error::invalid("an object must contain at least one logical chunk, including the empty-object chunk"));
        }
        let mut records = Vec::with_capacity(chunks.len());
        let mut object_len = 0u64;
        for (index, chunk) in chunks.iter().enumerate() {
            let index = index as u64;
            if index + 1 < chunks.len() as u64 && chunk.len() != chunk_size as usize {
                return Err(Error::invalid(format!(
                    "non-final chunk {index} has {} bytes, expected {chunk_size}",
                    chunk.len()
                )));
            }
            if chunk.len() > chunk_size as usize {
                return Err(Error::invalid(format!(
                    "chunk {index} exceeds chunk size {chunk_size}"
                )));
            }
            if chunks.len() > 1 && chunk.is_empty() {
                return Err(Error::invalid(
                    "only the sole chunk of an empty object may be empty",
                ));
            }
            object_len = object_len
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| Error::invalid("object length overflow"))?;
            records.push(ChunkRecord::from_bytes(version, index, chunk)?);
        }
        let tree = Tree::from_leaf_digests(
            version,
            records.iter().map(|record| record.leaf_digest).collect(),
        )?;
        let manifest = Self {
            version,
            object_len,
            chunk_size,
            root: tree.root(),
            chunks: records,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<()> {
        validate_chunk_size(self.chunk_size)?;
        if self.chunks.is_empty() {
            return Err(Error::new(
                ErrorKind::CorruptManifest,
                "manifest has no chunks",
            ));
        }
        let mut total = 0u64;
        for (position, record) in self.chunks.iter().enumerate() {
            if record.index != position as u64 {
                return Err(Error::new(
                    ErrorKind::CorruptManifest,
                    format!("chunk position {position} contains index {}", record.index),
                ));
            }
            let is_last = position + 1 == self.chunks.len();
            if !is_last && record.byte_len != self.chunk_size {
                return Err(Error::new(
                    ErrorKind::CorruptManifest,
                    format!("non-final chunk {position} is not full"),
                ));
            }
            if record.byte_len > self.chunk_size {
                return Err(Error::new(
                    ErrorKind::CorruptManifest,
                    format!("chunk {position} exceeds configured chunk size"),
                ));
            }
            if self.chunks.len() > 1 && record.byte_len == 0 {
                return Err(Error::new(
                    ErrorKind::CorruptManifest,
                    "multi-chunk object contains an empty chunk",
                ));
            }
            total = total
                .checked_add(record.byte_len as u64)
                .ok_or_else(|| Error::new(ErrorKind::CorruptManifest, "object length overflow"))?;
        }
        if total != self.object_len {
            return Err(Error::new(
                ErrorKind::CorruptManifest,
                format!(
                    "chunk bytes total {total}, manifest declares {}",
                    self.object_len
                ),
            ));
        }
        let tree = Tree::from_leaf_digests(
            self.version,
            self.chunks
                .iter()
                .map(|record| record.leaf_digest)
                .collect(),
        )?;
        if tree.root() != self.root {
            return Err(Error::new(
                ErrorKind::CorruptManifest,
                "manifest leaf digests do not reconstruct the recorded root",
            ));
        }
        Ok(())
    }

    pub fn id(&self) -> ObjectId {
        ObjectId {
            version: self.version,
            root: self.root,
            object_len: self.object_len,
            chunk_size: self.chunk_size,
        }
    }

    pub fn chunk_count(&self) -> u64 {
        self.chunks.len() as u64
    }

    pub fn expected_chunk_len(&self, index: u64) -> Result<u32> {
        self.chunks
            .get(index as usize)
            .map(|record| record.byte_len)
            .ok_or_else(|| Error::invalid(format!("chunk index {index} is outside object")))
    }
}

pub fn validate_chunk_size(chunk_size: u32) -> Result<()> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::invalid(format!(
            "chunk size must be between {MIN_CHUNK_SIZE} and {MAX_CHUNK_SIZE}"
        )));
    }
    if !chunk_size.is_power_of_two() {
        return Err(Error::invalid("chunk size must be a power of two"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ObjectId {
    pub version: FormatVersion,
    pub root: Digest,
    pub object_len: u64,
    pub chunk_size: u32,
}

impl ObjectId {
    pub fn directory_name(self) -> String {
        format!(
            "v{}-{}-{}-{}",
            self.version.number(),
            self.root,
            self.object_len,
            self.chunk_size
        )
    }
}

impl Display for ObjectId {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.directory_name())
    }
}

impl FromStr for ObjectId {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let mut fields = value.split('-');
        let version_field = fields
            .next()
            .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "object id lacks version"))?;
        let version = version_field
            .strip_prefix('v')
            .ok_or_else(|| {
                Error::new(ErrorKind::InvalidFormat, "object id version lacks v prefix")
            })?
            .parse()?;
        let root = fields
            .next()
            .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "object id lacks root"))?
            .parse()?;
        let object_len = fields
            .next()
            .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "object id lacks length"))?
            .parse()
            .map_err(|_| Error::new(ErrorKind::InvalidFormat, "object id length is invalid"))?;
        let chunk_size = fields
            .next()
            .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "object id lacks chunk size"))?
            .parse()
            .map_err(|_| Error::new(ErrorKind::InvalidFormat, "object id chunk size is invalid"))?;
        if fields.next().is_some() {
            return Err(Error::new(
                ErrorKind::InvalidFormat,
                "object id contains extra fields",
            ));
        }
        validate_chunk_size(chunk_size)?;
        Ok(Self {
            version,
            root,
            object_len,
            chunk_size,
        })
    }
}
