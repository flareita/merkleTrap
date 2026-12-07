//! Content-addressed store on the filesystem (ARCHITECTURE.md §4, FORMAT.md §10).
//!
//! Objects live in append-only pack files with a sorted, memory-mapped index.
//! Every object read is checked against its id.

mod error;
mod fsutil;
mod pack;
mod store;

pub use error::{Error, Result};
pub use pack::{Committed, PackWriter};
pub use store::{Mode, ObjectBytes, Store, StoreStats};
