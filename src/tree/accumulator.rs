use super::{hash_node, hash_unary};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::format::FormatVersion;

/// Builds the same root as [`super::Tree`] while retaining only one complete
/// subtree per binary digit of the number of appended leaves.  It is useful for
/// publishing large streams where retaining every internal tree level is wasteful.
#[derive(Debug, Clone)]
pub struct RootAccumulator {
    version: FormatVersion,
    leaves: u64,
    frontier: Vec<Option<Digest>>,
}

impl RootAccumulator {
    pub fn new(version: FormatVersion) -> Self {
        Self {
            version,
            leaves: 0,
            frontier: Vec::new(),
        }
    }

    pub fn version(&self) -> FormatVersion {
        self.version
    }

    pub fn leaf_count(&self) -> u64 {
        self.leaves
    }

    pub fn is_empty(&self) -> bool {
        self.leaves == 0
    }

    pub fn append(&mut self, leaf: Digest) -> Result<()> {
        if self.leaves == u64::MAX {
            return Err(Error::invalid("Merkle accumulator leaf count overflow"));
        }
        let mut carry = leaf;
        let mut level = 0usize;
        loop {
            if level == self.frontier.len() {
                self.frontier.push(Some(carry));
                break;
            }
            match self.frontier[level].take() {
                None => {
                    self.frontier[level] = Some(carry);
                    break;
                }
                Some(left) => {
                    carry = hash_node(self.version, level as u32 + 1, left, carry);
                    level += 1;
                }
            }
        }
        self.leaves += 1;
        Ok(())
    }

    pub fn append_all(&mut self, leaves: impl IntoIterator<Item = Digest>) -> Result<()> {
        for leaf in leaves {
            self.append(leaf)?;
        }
        Ok(())
    }

    pub fn root(&self) -> Result<Digest> {
        if self.leaves == 0 {
            return Err(Error::invalid(
                "cannot finalize an empty Merkle accumulator",
            ));
        }
        let mut carry: Option<(u32, Digest)> = None;
        for (level, slot) in self.frontier.iter().enumerate() {
            let level = level as u32;
            if let Some((carry_level, mut digest)) = carry.take() {
                let mut promoted = carry_level;
                while promoted < level {
                    promoted += 1;
                    digest = hash_unary(self.version, promoted, digest);
                }
                carry = Some((promoted, digest));
            }
            if let Some(left) = slot {
                carry = match carry.take() {
                    None => Some((level, *left)),
                    Some((right_level, right)) => {
                        debug_assert_eq!(right_level, level);
                        Some((level + 1, hash_node(self.version, level + 1, *left, right)))
                    }
                };
            }
        }
        carry
            .map(|(_, digest)| digest)
            .ok_or_else(|| Error::invalid("Merkle accumulator lost all leaves"))
    }

    pub fn checkpoint(&self) -> AccumulatorCheckpoint {
        AccumulatorCheckpoint {
            version: self.version,
            leaves: self.leaves,
            frontier: self.frontier.clone(),
        }
    }

    pub fn restore(checkpoint: AccumulatorCheckpoint) -> Result<Self> {
        checkpoint.validate()?;
        Ok(Self {
            version: checkpoint.version,
            leaves: checkpoint.leaves,
            frontier: checkpoint.frontier,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccumulatorCheckpoint {
    pub version: FormatVersion,
    pub leaves: u64,
    pub frontier: Vec<Option<Digest>>,
}

impl AccumulatorCheckpoint {
    pub fn validate(&self) -> Result<()> {
        if self.leaves == 0 {
            if self.frontier.iter().any(Option::is_some) {
                return Err(Error::invalid(
                    "empty accumulator checkpoint contains a digest",
                ));
            }
            return Ok(());
        }
        let mut represented = 0u64;
        for (level, digest) in self.frontier.iter().enumerate() {
            if digest.is_some() {
                let weight = 1u64
                    .checked_shl(level as u32)
                    .ok_or_else(|| Error::invalid("accumulator checkpoint level exceeds u64"))?;
                represented = represented
                    .checked_add(weight)
                    .ok_or_else(|| Error::invalid("accumulator checkpoint leaf sum overflow"))?;
            }
        }
        if represented != self.leaves {
            return Err(Error::invalid(format!(
                "accumulator checkpoint represents {represented} leaves, declares {}",
                self.leaves
            )));
        }
        if self.frontier.last() == Some(&None) {
            return Err(Error::invalid(
                "accumulator checkpoint has a redundant trailing empty level",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Tree;

    #[test]
    fn roots_match_full_tree_for_many_shapes() {
        for version in [FormatVersion::V1, FormatVersion::V2] {
            for count in 1..80u64 {
                let leaves: Vec<_> = (0..count)
                    .map(|index| Digest::hash(&index.to_be_bytes()))
                    .collect();
                let expected = Tree::from_leaf_digests(version, leaves.clone())
                    .unwrap()
                    .root();
                let mut accumulator = RootAccumulator::new(version);
                accumulator.append_all(leaves).unwrap();
                assert_eq!(
                    accumulator.root().unwrap(),
                    expected,
                    "version={version:?} count={count}"
                );
                let restored = RootAccumulator::restore(accumulator.checkpoint()).unwrap();
                assert_eq!(restored.root().unwrap(), expected);
            }
        }
    }
}
