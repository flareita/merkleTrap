// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Content-addressed store on the filesystem (FORMAT.md §10).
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
