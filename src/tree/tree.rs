use super::{hash_node, hash_unary, NodePosition, TreeShape};
use crate::digest::Digest;
use crate::error::{Error, Result};
use crate::format::FormatVersion;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tree {
    version: FormatVersion,
    shape: TreeShape,
    levels: Vec<Vec<Digest>>,
}

impl Tree {
    pub fn from_leaf_digests(version: FormatVersion, leaves: Vec<Digest>) -> Result<Self> {
        let shape = TreeShape::new(leaves.len() as u64)?;
        let mut levels = vec![leaves];
        let mut level = 1u32;
        while levels.last().map_or(0, Vec::len) > 1 {
            let children = levels.last().expect("levels is never empty");
            let mut parents = Vec::with_capacity((children.len() + 1) / 2);
            for pair in children.chunks(2) {
                let parent = if pair.len() == 2 {
                    hash_node(version, level, pair[0], pair[1])
                } else {
                    hash_unary(version, level, pair[0])
                };
                parents.push(parent);
            }
            levels.push(parents);
            level += 1;
        }
        Ok(Self {
            version,
            shape,
            levels,
        })
    }

    pub const fn version(&self) -> FormatVersion {
        self.version
    }

    pub const fn shape(&self) -> TreeShape {
        self.shape
    }

    pub fn root(&self) -> Digest {
        self.levels.last().expect("tree has a root")[0]
    }

    pub fn digest(&self, position: NodePosition) -> Result<Digest> {
        self.levels
            .get(position.level as usize)
            .and_then(|level| level.get(position.index as usize))
            .copied()
            .ok_or_else(|| {
                Error::invalid(format!(
                    "tree position ({},{}) is outside shape",
                    position.level, position.index
                ))
            })
    }

    pub fn level(&self, level: u32) -> Result<&[Digest]> {
        self.levels
            .get(level as usize)
            .map(Vec::as_slice)
            .ok_or_else(|| Error::invalid(format!("tree has no level {level}")))
    }

    pub fn frontier(
        &self,
        first_leaf: u64,
        last_leaf_exclusive: u64,
    ) -> Result<Vec<(NodePosition, Digest)>> {
        self.shape
            .validate_leaf_range(first_leaf, last_leaf_exclusive)?;
        let mut covered: Vec<bool> = (0..self.shape.leaves())
            .map(|index| index >= first_leaf && index < last_leaf_exclusive)
            .collect();
        let mut witnesses = Vec::new();
        for level in 0..self.shape.height() {
            let width = covered.len();
            let mut parent_covered = Vec::with_capacity((width + 1) / 2);
            let mut index = 0usize;
            while index < width {
                let left = covered[index];
                let right_exists = index + 1 < width;
                let right = right_exists && covered[index + 1];
                if right_exists && (left ^ right) {
                    let missing = if left { index + 1 } else { index };
                    witnesses.push((
                        NodePosition::new(level, missing as u64),
                        self.levels[level as usize][missing],
                    ));
                }
                parent_covered.push(left || right);
                index += 2;
            }
            covered = parent_covered;
        }
        witnesses.sort_by_key(|(position, _)| *position);
        Ok(witnesses)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(count: u8) -> Vec<Digest> {
        (0..count).map(|value| Digest::hash(&[value])).collect()
    }

    #[test]
    fn versions_have_distinct_odd_roots() {
        let v1 = Tree::from_leaf_digests(FormatVersion::V1, leaves(3)).unwrap();
        let v2 = Tree::from_leaf_digests(FormatVersion::V2, leaves(3)).unwrap();
        assert_ne!(v1.root(), v2.root());
        assert_eq!(v1.level(1).unwrap().len(), 2);
        assert_eq!(v2.level(2).unwrap().len(), 1);
    }

    #[test]
    fn frontier_is_minimal_for_middle_leaf() {
        let tree = Tree::from_leaf_digests(FormatVersion::V2, leaves(5)).unwrap();
        let positions: Vec<_> = tree
            .frontier(2, 3)
            .unwrap()
            .into_iter()
            .map(|pair| pair.0)
            .collect();
        assert_eq!(
            positions,
            vec![
                NodePosition::new(0, 3),
                NodePosition::new(1, 0),
                NodePosition::new(2, 1)
            ]
        );
    }
}
