use super::{ChunkRecord, FormatVersion, Manifest};
use crate::digest::Digest;
use crate::error::{Error, ErrorKind, Result};
use std::collections::BTreeMap;

const HEADER: &str = "PROOFPACK-MANIFEST";

pub fn encode_manifest(manifest: &Manifest) -> Result<Vec<u8>> {
    manifest.validate()?;
    let mut body = String::new();
    body.push_str(HEADER);
    body.push('\n');
    push_field(&mut body, "version", &manifest.version.to_string());
    push_field(&mut body, "object_len", &manifest.object_len.to_string());
    push_field(&mut body, "chunk_size", &manifest.chunk_size.to_string());
    push_field(&mut body, "root", &manifest.root.to_string());
    push_field(&mut body, "chunk_count", &manifest.chunks.len().to_string());
    for record in &manifest.chunks {
        body.push_str(&format!(
            "chunk={},{},{},{}\n",
            record.index, record.byte_len, record.content_digest, record.leaf_digest
        ));
    }
    let checksum = Digest::hash(body.as_bytes());
    body.push_str(&format!("checksum={checksum}\n"));
    Ok(body.into_bytes())
}

pub fn decode_manifest(bytes: &[u8]) -> Result<Manifest> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "manifest is not UTF-8"))?;
    let (body, checksum_line) = split_checksum(text)?;
    let expected = parse_assignment(checksum_line, "checksum")?.parse::<Digest>()?;
    let actual = Digest::hash(body.as_bytes());
    if actual != expected {
        return Err(Error::new(
            ErrorKind::CorruptManifest,
            "manifest envelope checksum mismatch",
        ));
    }
    let mut lines = body.lines();
    if lines.next() != Some(HEADER) {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "manifest header mismatch",
        ));
    }
    let mut fields = BTreeMap::new();
    let mut chunks = Vec::new();
    for line in lines {
        if line.starts_with("chunk=") {
            chunks.push(parse_chunk(line)?);
        } else {
            let (name, value) = line.split_once('=').ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidFormat,
                    format!("invalid manifest line {line:?}"),
                )
            })?;
            if fields.insert(name, value).is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidFormat,
                    format!("duplicate manifest field {name}"),
                ));
            }
        }
    }
    let version = parse_u64(take(&mut fields, "version")?, "version")
        .and_then(FormatVersion::parse_number)?;
    let object_len = parse_u64(take(&mut fields, "object_len")?, "object_len")?;
    let chunk_size = u32::try_from(parse_u64(take(&mut fields, "chunk_size")?, "chunk_size")?)
        .map_err(|_| Error::new(ErrorKind::InvalidFormat, "chunk_size exceeds u32"))?;
    let root = take(&mut fields, "root")?.parse()?;
    let chunk_count = usize::try_from(parse_u64(take(&mut fields, "chunk_count")?, "chunk_count")?)
        .map_err(|_| {
            Error::new(
                ErrorKind::InvalidFormat,
                "chunk_count exceeds platform size",
            )
        })?;
    if !fields.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            format!(
                "unknown manifest fields: {:?}",
                fields.keys().collect::<Vec<_>>()
            ),
        ));
    }
    if chunk_count != chunks.len() {
        return Err(Error::new(
            ErrorKind::CorruptManifest,
            format!(
                "manifest declares {chunk_count} chunks but encodes {}",
                chunks.len()
            ),
        ));
    }
    let manifest = Manifest {
        version,
        object_len,
        chunk_size,
        root,
        chunks,
    };
    manifest.validate()?;
    Ok(manifest)
}

fn push_field(body: &mut String, name: &str, value: &str) {
    body.push_str(name);
    body.push('=');
    body.push_str(value);
    body.push('\n');
}

fn split_checksum(text: &str) -> Result<(&str, &str)> {
    if !text.ends_with('\n') {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "manifest must end with a newline",
        ));
    }
    let without_final = &text[..text.len() - 1];
    let offset = without_final
        .rfind('\n')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "manifest lacks checksum line"))?;
    let body = &text[..offset + 1];
    let checksum_line = &without_final[offset + 1..];
    if !checksum_line.starts_with("checksum=") {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "manifest checksum must be the final field",
        ));
    }
    Ok((body, checksum_line))
}

fn parse_assignment<'a>(line: &'a str, expected: &str) -> Result<&'a str> {
    let (name, value) = line
        .split_once('=')
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, "field lacks equals sign"))?;
    if name != expected || value.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            format!("expected non-empty {expected} field"),
        ));
    }
    Ok(value)
}

fn parse_chunk(line: &str) -> Result<ChunkRecord> {
    let payload = parse_assignment(line, "chunk")?;
    let mut fields = payload.split(',');
    let index = parse_u64(next(&mut fields, "chunk index")?, "chunk index")?;
    let byte_len = u32::try_from(parse_u64(
        next(&mut fields, "chunk byte length")?,
        "chunk byte length",
    )?)
    .map_err(|_| Error::new(ErrorKind::InvalidFormat, "chunk byte length exceeds u32"))?;
    let content_digest = next(&mut fields, "chunk content digest")?.parse()?;
    let leaf_digest = next(&mut fields, "chunk leaf digest")?.parse()?;
    if fields.next().is_some() {
        return Err(Error::new(
            ErrorKind::InvalidFormat,
            "chunk record contains extra fields",
        ));
    }
    Ok(ChunkRecord {
        index,
        byte_len,
        content_digest,
        leaf_digest,
    })
}

fn next<'a>(fields: &mut impl Iterator<Item = &'a str>, label: &str) -> Result<&'a str> {
    fields
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, format!("missing {label}")))
}

fn take<'a>(fields: &mut BTreeMap<&'a str, &'a str>, name: &str) -> Result<&'a str> {
    fields
        .remove(name)
        .ok_or_else(|| Error::new(ErrorKind::InvalidFormat, format!("manifest lacks {name}")))
}

fn parse_u64(value: &str, label: &str) -> Result<u64> {
    value.parse().map_err(|_| {
        Error::new(
            ErrorKind::InvalidFormat,
            format!("{label} is not an unsigned integer"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trip_and_checksum() {
        let manifest =
            Manifest::from_chunks(FormatVersion::V2, 512, &[vec![1; 512], vec![2; 3]]).unwrap();
        let encoded = encode_manifest(&manifest).unwrap();
        assert_eq!(decode_manifest(&encoded).unwrap(), manifest);
        let mut damaged = encoded;
        let position = damaged.iter().position(|byte| *byte == b'2').unwrap();
        damaged[position] = b'1';
        assert!(decode_manifest(&damaged).is_err());
    }
}
