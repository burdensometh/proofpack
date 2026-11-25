use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::format::FormatVersion;
use crate::proof::{ChunkEvidence, RangeProof, Witness};
use crate::tree::NodePosition;
use std::collections::BTreeMap;

const HEADER: &str = "PROOFPACK-RANGE-PROOF";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofEnvelope {
    pub proof: RangeProof,
}

impl ProofEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>> {
        encode_proof(&self.proof)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            proof: decode_proof(bytes)?,
        })
    }
}

pub fn encode_proof(proof: &RangeProof) -> Result<Vec<u8>> {
    crate::proof::verify_range_proof(proof)?;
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
        "request_offset",
        &proof.request_offset.to_string(),
    );
    field(&mut body, "request_len", &proof.request_len.to_string());
    field(&mut body, "evidence_count", &proof.chunks.len().to_string());
    field(
        &mut body,
        "witness_count",
        &proof.witnesses.len().to_string(),
    );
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

pub fn decode_proof(bytes: &[u8]) -> Result<RangeProof> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "proof envelope is not UTF-8"))?;
    if !text.ends_with('\n') {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "proof envelope must end with newline",
        ));
    }
    let without_final = &text[..text.len() - 1];
    let split = without_final
        .rfind('\n')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "proof lacks checksum"))?;
    let body = &text[..split + 1];
    let checksum_line = &without_final[split + 1..];
    let expected = assignment(checksum_line, "checksum")?.parse::<Digest>()?;
    if Digest::hash(body.as_bytes()) != expected {
        return Err(Error::new(
            ErrorKind::InvalidProof,
            "proof envelope checksum mismatch",
        ));
    }
    let mut lines = body.lines();
    if lines.next() != Some(HEADER) {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "proof header mismatch",
        ));
    }
    let mut fields = BTreeMap::new();
    let mut chunks = Vec::new();
    let mut witnesses = Vec::new();
    for line in lines {
        if line.starts_with("evidence=") {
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
                    format!("invalid proof line {line:?}"),
                )
            })?;
            if fields.insert(name, value).is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    format!("duplicate proof field {name}"),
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
    let request_offset = number(take(&mut fields, "request_offset")?, "request_offset")?;
    let request_len = number(take(&mut fields, "request_len")?, "request_len")?;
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
                "unknown proof fields: {:?}",
                fields.keys().collect::<Vec<_>>()
            ),
        ));
    }
    if evidence_count != chunks.len() || witness_count != witnesses.len() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "proof item count does not match encoded records",
        ));
    }
    let proof = RangeProof {
        version,
        root,
        object_len,
        chunk_size,
        leaf_count,
        request_offset,
        request_len,
        chunks,
        witnesses,
    };
    crate::proof::verify_range_proof(&proof)?;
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
    fields
        .remove(name)
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, format!("proof lacks {name}")))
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
        out.push(HEX[(byte & 15) as usize] as char);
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
    use crate::proof::build_range_proof;

    #[test]
    fn proof_round_trip() {
        let chunks = vec![vec![7; 512], vec![9; 12]];
        let manifest = Manifest::from_chunks(FormatVersion::V2, 512, &chunks).unwrap();
        let proof = build_range_proof(&manifest, &chunks, 500, 20).unwrap();
        let encoded = encode_proof(&proof).unwrap();
        assert_eq!(decode_proof(&encoded).unwrap(), proof);
    }
}
