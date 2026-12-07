//! Canonical UTF-8 envelope encoding for a diff, mirroring the manifest and
//! range-proof envelopes: deterministic key ordering within each block and a
//! trailing SHA-256 checksum over the full body.

use super::model::{DiffEnvelope, DiffSegment, DiffStatus, NodeEvidence, Side};
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use crate::tree::NodePosition;
use std::collections::BTreeMap;

const HEADER: &str = "PROOFPACK-DIFF";

pub fn encode_diff(envelope: &DiffEnvelope) -> Result<Vec<u8>> {
    super::verify::verify_diff(envelope)?;
    let mut body = String::new();
    body.push_str(HEADER);
    body.push('\n');
    field(&mut body, "left_object", &envelope.left_object.to_string());
    field(
        &mut body,
        "right_object",
        &envelope.right_object.to_string(),
    );
    field(&mut body, "left_leaves", &envelope.left_leaves.to_string());
    field(
        &mut body,
        "right_leaves",
        &envelope.right_leaves.to_string(),
    );
    field(
        &mut body,
        "segment_count",
        &envelope.segments.len().to_string(),
    );
    for segment in &envelope.segments {
        body.push_str(&format!(
            "segment={},{},{}\n",
            segment.status.code(),
            segment.leaf_start,
            segment.leaf_end
        ));
        if let Some(evidence) = &segment.left {
            push_evidence(&mut body, evidence);
        }
        if let Some(evidence) = &segment.right {
            push_evidence(&mut body, evidence);
        }
    }
    let checksum = Digest::hash(body.as_bytes());
    body.push_str(&format!("checksum={checksum}\n"));
    Ok(body.into_bytes())
}

fn push_evidence(body: &mut String, evidence: &NodeEvidence) {
    let kind = if evidence.is_leaf() { "leaf" } else { "node" };
    body.push_str(&format!(
        "evidence={},{},{},{},{},{}\n",
        evidence.side.code(),
        kind,
        evidence.position.level,
        evidence.position.index,
        evidence.leaf_start,
        evidence.leaf_end
    ));
    if let Some(bytes) = &evidence.leaf_bytes {
        body.push_str(&format!("leaf_bytes={}\n", encode_hex(bytes)));
    }
    body.push_str(&format!("node_digest={}\n", evidence.digest));
    for (position, digest) in &evidence.witnesses {
        body.push_str(&format!(
            "witness={},{},{}\n",
            position.level, position.index, digest
        ));
    }
}

pub fn decode_diff(bytes: &[u8]) -> Result<DiffEnvelope> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "diff envelope is not UTF-8"))?;
    if !text.ends_with('\n') {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "diff envelope must end with newline",
        ));
    }
    let without_final = &text[..text.len() - 1];
    let split = without_final
        .rfind('\n')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "diff envelope lacks checksum"))?;
    let body = &text[..split + 1];
    let checksum_line = &without_final[split + 1..];
    let expected = assignment(checksum_line, "checksum")?.parse::<Digest>()?;
    if Digest::hash(body.as_bytes()) != expected {
        return Err(Error::new(
            ErrorKind::InvalidProof,
            "diff envelope checksum mismatch",
        ));
    }

    let mut lines = body.lines();
    if lines.next() != Some(HEADER) {
        return Err(Error::new(ErrorKind::InvalidFormat, "diff header mismatch"));
    }
    let mut fields = BTreeMap::new();
    let mut segments: Vec<DiffSegment> = Vec::new();
    let mut current: Option<DiffSegment> = None;
    let mut pending_evidence_side: Option<Side> = None;

    for line in lines {
        if let Some(payload) = line.strip_prefix("segment=") {
            if let Some(finished) = current.take() {
                segments.push(finished);
            }
            let parts: Vec<_> = payload.split(',').collect();
            if parts.len() != 3 {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "segment must contain status,leaf_start,leaf_end",
                ));
            }
            let status = DiffStatus::parse_code(parts[0]).ok_or_else(|| {
                Error::new(ErrorKind::InvalidFormat, "unknown diff segment status")
            })?;
            let leaf_start = number(parts[1], "segment leaf_start")?;
            let leaf_end = number(parts[2], "segment leaf_end")?;
            current = Some(DiffSegment {
                status,
                leaf_start,
                leaf_end,
                left: None,
                right: None,
            });
            pending_evidence_side = None;
        } else if let Some(payload) = line.strip_prefix("evidence=") {
            let segment = current
                .as_mut()
                .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "evidence outside segment"))?;
            let parts: Vec<_> = payload.split(',').collect();
            if parts.len() != 6 {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "evidence must contain side,kind,level,index,leaf_start,leaf_end",
                ));
            }
            let side = Side::parse_code(parts[0])
                .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "unknown evidence side"))?;
            let is_leaf = match parts[1] {
                "leaf" => true,
                "node" => false,
                other => {
                    return Err(Error::new(
                        ErrorKind::InvalidFormat,
                        format!("unknown evidence kind {other:?}"),
                    ))
                }
            };
            let level = u32::try_from(number(parts[2], "evidence level")?)
                .map_err(|_| Error::new(ErrorKind::InvalidFormat, "evidence level exceeds u32"))?;
            let index = number(parts[3], "evidence index")?;
            let leaf_start = number(parts[4], "evidence leaf_start")?;
            let leaf_end = number(parts[5], "evidence leaf_end")?;
            if is_leaf != (level == 0) {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "evidence kind does not match its node level",
                ));
            }
            let evidence = NodeEvidence {
                side,
                position: NodePosition::new(level, index),
                leaf_start,
                leaf_end,
                leaf_bytes: None,
                digest: Digest::ZERO,
                witnesses: Vec::new(),
            };
            let slot = match side {
                Side::Left => &mut segment.left,
                Side::Right => &mut segment.right,
            };
            if slot.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "segment contains duplicate evidence for one side",
                ));
            }
            *slot = Some(evidence);
            pending_evidence_side = Some(side);
        } else if let Some(payload) = line.strip_prefix("leaf_bytes=") {
            let evidence = last_evidence_mut(&mut current, pending_evidence_side)?;
            if evidence.position.level != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    "leaf_bytes attached to an internal node",
                ));
            }
            evidence.leaf_bytes = Some(decode_hex(payload)?);
        } else if let Some(payload) = line.strip_prefix("node_digest=") {
            let evidence = last_evidence_mut(&mut current, pending_evidence_side)?;
            evidence.digest = payload.parse()?;
        } else if let Some(payload) = line.strip_prefix("witness=") {
            let evidence = last_evidence_mut(&mut current, pending_evidence_side)?;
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
            evidence
                .witnesses
                .push((NodePosition::new(level, index), digest));
        } else {
            let (name, value) = line.split_once('=').ok_or_else(|| {
                Error::new(ErrorKind::InvalidFormat, format!("invalid line {line:?}"))
            })?;
            if fields.insert(name, value).is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    format!("duplicate diff field {name}"),
                ));
            }
        }
    }
    if let Some(finished) = current {
        segments.push(finished);
    }

    let left_object = take(&mut fields, "left_object")?.parse()?;
    let right_object = take(&mut fields, "right_object")?.parse()?;
    let left_leaves = number(take(&mut fields, "left_leaves")?, "left_leaves")?;
    let right_leaves = number(take(&mut fields, "right_leaves")?, "right_leaves")?;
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
    if !fields.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            format!(
                "unknown diff fields: {:?}",
                fields.keys().collect::<Vec<_>>()
            ),
        ));
    }
    if segment_count != segments.len() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "diff segment count does not match encoded records",
        ));
    }
    let envelope = DiffEnvelope {
        left_object,
        right_object,
        left_leaves,
        right_leaves,
        segments,
    };
    super::verify::verify_diff(&envelope)?;
    Ok(envelope)
}

fn last_evidence_mut<'a>(
    current: &'a mut Option<DiffSegment>,
    side: Option<Side>,
) -> Result<&'a mut NodeEvidence> {
    let segment = current
        .as_mut()
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "evidence detail outside segment"))?;
    let slot = match side {
        Some(Side::Left) => segment.left.as_mut(),
        Some(Side::Right) => segment.right.as_mut(),
        None => None,
    };
    slot.ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidFormat,
            "evidence detail without an evidence block",
        )
    })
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
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, format!("diff lacks {name}")))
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
    use crate::diff::plan_diff;
    use crate::format::{FormatVersion, Manifest};

    #[test]
    fn diff_envelope_round_trip() {
        let left_chunks = vec![vec![1; 512], vec![2; 512], vec![3; 512]];
        let right_chunks = vec![vec![1; 512], vec![9; 512], vec![3; 512], vec![4; 5]];
        let left = Manifest::from_chunks(FormatVersion::V2, 512, &left_chunks).unwrap();
        let right = Manifest::from_chunks(FormatVersion::V2, 512, &right_chunks).unwrap();
        let to_map = |chunks: &[Vec<u8>]| {
            chunks
                .iter()
                .enumerate()
                .map(|(index, bytes)| (index as u64, bytes.clone()))
                .collect()
        };
        let envelope =
            plan_diff(&left, &right, &to_map(&left_chunks), &to_map(&right_chunks)).unwrap();
        let encoded = encode_diff(&envelope).unwrap();
        assert_eq!(decode_diff(&encoded).unwrap(), envelope);
    }
}
