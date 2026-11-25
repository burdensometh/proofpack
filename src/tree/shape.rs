use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodePosition {
    pub level: u32,
    pub index: u64,
}

impl NodePosition {
    pub const fn new(level: u32, index: u64) -> Self {
        Self { level, index }
    }

    pub const fn parent(self) -> Self {
        Self {
            level: self.level + 1,
            index: self.index / 2,
        }
    }

    pub const fn sibling(self) -> Self {
        Self {
            level: self.level,
            index: self.index ^ 1,
        }
    }

    pub const fn is_left(self) -> bool {
        self.index % 2 == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeShape {
    leaves: u64,
}

impl TreeShape {
    pub fn new(leaves: u64) -> Result<Self> {
        if leaves == 0 {
            return Err(Error::invalid("Merkle tree requires at least one leaf"));
        }
        Ok(Self { leaves })
    }

    pub const fn leaves(self) -> u64 {
        self.leaves
    }

    pub fn height(self) -> u32 {
        tree_height(self.leaves)
    }

    pub fn width(self, level: u32) -> u64 {
        level_width(self.leaves, level)
    }

    pub fn contains(self, position: NodePosition) -> bool {
        position.level <= self.height() && position.index < self.width(position.level)
    }

    pub fn has_sibling(self, position: NodePosition) -> bool {
        self.contains(position) && position.sibling().index < self.width(position.level)
    }

    pub fn root(self) -> NodePosition {
        NodePosition::new(self.height(), 0)
    }

    pub fn validate_leaf_range(self, first: u64, last_exclusive: u64) -> Result<()> {
        if first >= last_exclusive {
            return Err(Error::invalid("leaf range must be non-empty"));
        }
        if last_exclusive > self.leaves {
            return Err(Error::invalid(format!(
                "leaf range ends at {last_exclusive}, tree has {} leaves",
                self.leaves
            )));
        }
        Ok(())
    }
}

pub const fn parent_width(width: u64) -> u64 {
    width / 2 + width % 2
}

pub fn level_width(mut leaves: u64, level: u32) -> u64 {
    for _ in 0..level {
        leaves = parent_width(leaves);
    }
    leaves
}

pub fn tree_height(mut leaves: u64) -> u32 {
    let mut height = 0;
    while leaves > 1 {
        leaves = parent_width(leaves);
        height += 1;
    }
    height
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_shape_widths() {
        let shape = TreeShape::new(5).unwrap();
        assert_eq!(shape.height(), 3);
        assert_eq!(
            (
                shape.width(0),
                shape.width(1),
                shape.width(2),
                shape.width(3)
            ),
            (5, 3, 2, 1)
        );
        assert!(!shape.has_sibling(NodePosition::new(0, 4)));
        assert!(shape.has_sibling(NodePosition::new(1, 2)) == false);
    }
}
