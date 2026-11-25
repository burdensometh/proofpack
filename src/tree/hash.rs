use crate::digest::Digest;
use crate::format::FormatVersion;

pub fn hash_leaf(version: FormatVersion, index: u64, bytes: &[u8]) -> Digest {
    match version {
        FormatVersion::V1 => Digest::hash(bytes),
        FormatVersion::V2 => {
            let index_bytes = index.to_be_bytes();
            let length_bytes = (bytes.len() as u64).to_be_bytes();
            Digest::hash_parts(&[b"ProofPack/v2/leaf\0", &index_bytes, &length_bytes, bytes])
        }
    }
}

pub fn hash_node(version: FormatVersion, level: u32, left: Digest, right: Digest) -> Digest {
    match version {
        FormatVersion::V1 => Digest::hash_parts(&[left.as_bytes(), right.as_bytes()]),
        FormatVersion::V2 => {
            let level_bytes = level.to_be_bytes();
            Digest::hash_parts(&[
                b"ProofPack/v2/node\0",
                &level_bytes,
                left.as_bytes(),
                right.as_bytes(),
            ])
        }
    }
}

pub fn hash_unary(version: FormatVersion, level: u32, child: Digest) -> Digest {
    match version {
        FormatVersion::V1 => child,
        FormatVersion::V2 => {
            let level_bytes = level.to_be_bytes();
            Digest::hash_parts(&[b"ProofPack/v2/unary\0", &level_bytes, child.as_bytes()])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_and_versions_are_bound_in_v2() {
        assert_ne!(
            hash_leaf(FormatVersion::V2, 0, b"same"),
            hash_leaf(FormatVersion::V2, 1, b"same")
        );
        assert_eq!(
            hash_leaf(FormatVersion::V1, 0, b"same"),
            hash_leaf(FormatVersion::V1, 1, b"same")
        );
        let leaf = hash_leaf(FormatVersion::V2, 0, b"x");
        assert_ne!(hash_unary(FormatVersion::V2, 1, leaf), leaf);
    }
}
