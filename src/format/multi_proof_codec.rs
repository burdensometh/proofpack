use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::format::FormatVersion;
use crate::proof::{ChunkEvidence, MultiRangeProof, RangeSegment, Witness};
use crate::tree::NodePosition;
use std::collections::BTreeMap;

const HEADER: &str = "PROOFPACK-MULTI-RANGE-PROOF";

/// Checksummed UTF-8 envelope carrying a [`MultiRangeProof`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRangeEnvelope {
    pub proof: MultiRangeProof,
}

impl MultiRangeEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_multi_range_proof(&self.proof)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            proof: decode_multi_range_proof(bytes)?,
        })
    }
}

/// Encodes a multi-range pack as the canonical checksummed envelope.  The pack
/// is fully verified before encoding, so an encoded envelope always denotes a
/// root-consistent statement.
pub fn encode_multi_range_proof(proof: &MultiRangeProof) -> Result<Vec<u8>> {
    crate::proof::verify_multi_range_proof(proof)?;
    let mut body = String::new();
    body.push_str(HEADER);
    body.push('\n');
    field(&mut body, "version", &proof.version.to_string());
    field(&mut body, "root", &proof.root.to_string());
    field(&mut body, "object_len", &proof.object_len.to_string());
    field(&mut body, "chunk_size", &proof.chunk_size.to_string());
    field(&mut body, "leaf_count", &proof.leaf_count.to_string());
    field(
        &mut body,
        "segment_count",
        &proof.segments.len().to_string(),
    );
    field(&mut body, "evidence_count", &proof.chunks.len().to_string());
    field(
        &mut body,
        "witness_count",
        &proof.witnesses.len().to_string(),
    );
    for segment in &proof.segments {
        body.push_str(&format!(
            "segment={},{},{}\n",
            segment.offset,
            segment.length,
            encode_hex(&segment.bytes)
        ));
    }
    for chunk in &proof.chunks {
        body.push_str(&format!(
            "evidence={},{}\n",
            chunk.index,
            encode_hex(&chunk.bytes)
        ));
    }
    for witness in &proof.witnesses {
        body.push_str(&format!(
            "witness={},{},{}\n",
            witness.position.level, witness.position.index, witness.digest
        ));
    }
    let checksum = Digest::hash(body.as_bytes());
    body.push_str(&format!("checksum={checksum}\n"));
    Ok(body.into_bytes())
}

/// Decodes and verifies a multi-range envelope.  The SHA-256 checksum covers
/// every record line, and the structural verifier rejects reordered segments,
/// coverage holes, surplus block evidence and surplus witnesses.
pub fn decode_multi_range_proof(bytes: &[u8]) -> Result<MultiRangeProof> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            "multi-range proof envelope is not UTF-8",
        )
    })?;
    if !text.ends_with('\n') {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "multi-range proof envelope must end with newline",
        ));
    }
    let without_final = &text[..text.len() - 1];
    let split = without_final
        .rfind('\n')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "multi-range proof lacks checksum"))?;
    let body = &text[..split + 1];
    let checksum_line = &without_final[split + 1..];
    let expected = assignment(checksum_line, "checksum")?.parse::<Digest>()?;
    if Digest::hash(body.as_bytes()) != expected {
        return Err(Error::new(
            ErrorKind::InvalidProof,
            "multi-range proof envelope checksum mismatch",
        ));
    }
    let mut lines = body.lines();
    if lines.next() != Some(HEADER) {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "multi-range proof header mismatch",
        ));
    }
    let mut fields = BTreeMap::new();
    let mut segments = Vec::new();
    let mut chunks = Vec::new();
    let mut witnesses = Vec::new();
    for line in lines {
        if line.starts_with("segment=") {
            let payload = assignment(line, "segment")?;
            let mut parts = payload.splitn(3, ',');
            let offset = number(parts.next().unwrap_or(""), "segment offset")?;
            let length = number(parts.next().unwrap_or(""), "segment length")?;
            let bytes_hex = parts.next().unwrap_or("");
            if bytes_hex.is_empty() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "segment record lacks bytes",
                ));
            }
            segments.push(RangeSegment {
                offset,
                length,
                bytes: decode_hex(bytes_hex)?,
            });
        } else if line.starts_with("evidence=") {
            let payload = assignment(line, "evidence")?;
            let (index, bytes) = payload
                .split_once(',')
                .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "evidence lacks bytes"))?;
            chunks.push(ChunkEvidence {
                index: number(index, "evidence index")?,
                bytes: decode_hex(bytes)?,
            });
        } else if line.starts_with("witness=") {
            let payload = assignment(line, "witness")?;
            let parts: Vec<_> = payload.split(',').collect();
            if parts.len() != 3 {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "witness must contain level,index,digest",
                ));
            }
            let level = u32::try_from(number(parts[0], "witness level")?)
                .map_err(|_| Error::new(ErrorKind::InvalidFormat, "witness level exceeds u32"))?;
            let index = number(parts[1], "witness index")?;
            let digest = parts[2].parse()?;
            witnesses.push(Witness {
                position: NodePosition::new(level, index),
                digest,
            });
        } else {
            let (name, value) = line.split_once('=').ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidFormat,
                    format!("invalid multi-range proof line {line:?}"),
                )
            })?;
            if fields.insert(name, value).is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    format!("duplicate multi-range proof field {name}"),
                ));
            }
        }
    }
    let version = FormatVersion::parse_number(number(take(&mut fields, "version")?, "version")?)?;
    let root = take(&mut fields, "root")?.parse()?;
    let object_len = number(take(&mut fields, "object_len")?, "object_len")?;
    let chunk_size = u32::try_from(number(take(&mut fields, "chunk_size")?, "chunk_size")?)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "chunk_size exceeds u32"))?;
    let leaf_count = number(take(&mut fields, "leaf_count")?, "leaf_count")?;
    let segment_count = usize::try_from(number(
        take(&mut fields, "segment_count")?,
        "segment_count",
    )?)
    .map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            "segment_count exceeds platform size",
        )
    })?;
    let evidence_count = usize::try_from(number(
        take(&mut fields, "evidence_count")?,
        "evidence_count",
    )?)
    .map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            "evidence_count exceeds platform size",
        )
    })?;
    let witness_count = usize::try_from(number(
        take(&mut fields, "witness_count")?,
        "witness_count",
    )?)
    .map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            "witness_count exceeds platform size",
        )
    })?;
    if !fields.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            format!(
                "unknown multi-range proof fields: {:?}",
                fields.keys().collect::<Vec<_>>()
            ),
        ));
    }
    if segment_count != segments.len()
        || evidence_count != chunks.len()
        || witness_count != witnesses.len()
    {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "multi-range proof item count does not match encoded records",
        ));
    }
    let proof = MultiRangeProof {
        version,
        root,
        object_len,
        chunk_size,
        leaf_count,
        segments,
        chunks,
        witnesses,
    };
    crate::proof::verify_multi_range_proof(&proof)?;
    Ok(proof)
}

fn field(body: &mut String, name: &str, value: &str) {
    body.push_str(name);
    body.push('=');
    body.push_str(value);
    body.push('\n');
}

fn assignment<'a>(line: &'a str, expected: &str) -> Result<&'a str> {
    let (name, value) = line
        .split_once('=')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "line lacks equals sign"))?;
    if name != expected || value.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            format!("expected non-empty {expected} field"),
        ));
    }
    Ok(value)
}

fn take<'a>(fields: &mut BTreeMap<&'a str, &'a str>, name: &str) -> Result<&'a str> {
    fields.remove(name).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidFormat,
            format!("multi-range proof lacks {name}"),
        )
    })
}

fn number(value: &str, label: &str) -> Result<u64> {
    value.parse().map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            format!("{label} is not an unsigned integer"),
        )
    })
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "hex byte string has odd length",
        ));
    }
    let mut out = Vec::with_capacity(value.len() / 2);
    for pair in value.as_bytes().chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

fn nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::new(
            ErrorKind::InvalidFormat,
            "invalid hexadecimal byte",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::Manifest;
    use crate::proof::build_multi_range_proof;
    use crate::read::RangeRequest;

    #[test]
    fn multi_proof_round_trip() {
        let chunks = vec![vec![7; 512], vec![9; 512], vec![11; 23]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let proof = build_multi_range_proof(
            &manifest,
            &chunks,
            &[RangeRequest::new(500, 20), RangeRequest::new(900, 40)],
        )
        .unwrap();
        let encoded = encode_multi_range_proof(&proof).unwrap();
        assert_eq!(decode_multi_range_proof(&encoded).unwrap(), proof);
        assert!(MultiRangeEnvelope::decode(&encoded).is_ok());
    }

    #[test]
    fn reordered_segment_records_are_rejected_even_with_valid_checksum() {
        let chunks = vec![vec![7; 512], vec![9; 512], vec![11; 23]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let proof = build_multi_range_proof(
            &manifest,
            &chunks,
            &[RangeRequest::new(10, 20), RangeRequest::new(900, 40)],
        )
        .unwrap();
        let encoded = encode_multi_range_proof(&proof).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        let without_final = &text[..text.len() - 1];
        let split = without_final.rfind('\n').unwrap();
        let body = &without_final[..split + 1];
        let mut lines: Vec<&str> = body.lines().collect();
        let segment_lines: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.starts_with("segment="))
            .map(|(index, _)| index)
            .collect();
        assert_eq!(segment_lines.len(), 2);
        // Swap the two complete segment records and re-seal the checksum: the
        // envelope is authentically checksummed but the order invariant must
        // still reject the reordering.
        lines.swap(segment_lines[0], segment_lines[1]);
        let new_body = lines.join("\n") + "\n";
        let new_checksum = Digest::hash(new_body.as_bytes()).to_hex();
        let mut tampered = new_body.into_bytes();
        tampered.extend_from_slice(format!("checksum={new_checksum}\n").as_bytes());
        let error = decode_multi_range_proof(&tampered).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidProof);

        // A raw byte flip without re-sealing fails the checksum.
        let mut flipped = encoded;
        flipped[120] ^= 0xff;
        assert!(decode_multi_range_proof(&flipped).is_err());
    }
}
