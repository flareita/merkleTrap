// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Rough timing of incremental updates (run with --ignored --nocapture).

use mt_cas::{Mode, Store};
use mt_core::{Entry, EntryKind, Hash, HashAlgo, Meta, Name};
use mt_engine::{ChangeSet, Child, TreeWriter, apply};

fn file(name: &str, content: u8) -> Entry {
    Entry {
        name: Name::try_from(name).unwrap(),
        kind: EntryKind::File {
            content: Some(Hash([content; 32])),
        },
        meta: Meta {
            mode: Some(0o644),
            ..Meta::default()
        },
        size: Some(1),
        mtime: Some(1),
    }
}

#[test]
#[ignore]
fn bench_single_change() {
    for size in [10_000usize, 100_000, 1_000_000] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        Store::init(&path, HashAlgo::Blake3).unwrap();
        let store = Store::open(&path, Mode::Write).unwrap();
        let writer = TreeWriter::new(&store).unwrap();
        let base = writer
            .write_dir(
                (0..size)
                    .map(|i| Child::file(file(&format!("file-{i:07}"), 1)))
                    .collect(),
            )
            .unwrap();
        writer.commit().unwrap();

        let mut times = Vec::new();
        for round in 0..30 {
            let writer = TreeWriter::new(&store).unwrap();
            let name = format!("file-{:07}", (round * 7919) % size);
            let mut changes = ChangeSet::new();
            changes.put(name.as_bytes(), file(&name, 2)).unwrap();
            let started = std::time::Instant::now();
            apply(&writer, &base.hash, &changes).unwrap();
            times.push(started.elapsed());
        }
        times.sort();
        eprintln!(
            "{size:>9} entries: min {:?}  median {:?}",
            times[0],
            times[times.len() / 2]
        );
    }
}
