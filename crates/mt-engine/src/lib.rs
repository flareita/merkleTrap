//! Merkle engine: builds directory trees from entries, reads them back and
//! compares two trees, skipping every subtree whose hash is unchanged.
//!
//! Directories with more than [`chunk::SMALL_DIR`] entries are split into a
//! prolly tree (ARCHITECTURE.md §3.2, FORMAT.md §9).

pub mod chunk;
mod diff;
mod error;
mod reader;
mod update;
mod writer;

pub use diff::{Change, diff};
pub use error::{Error, Result};
pub use reader::{Node, TreeReader};
pub use update::{ChangeSet, Op, apply};
pub use writer::{Child, DirRef, TreeWriter};
