// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::fs;
use std::path::Path;

use mt_cas::{Mode, Store};
use mt_core::{EntryKind, HashAlgo};
use mt_engine::{Change, TreeReader, TreeWriter, diff};
use mt_scan::{Options, scan_path};

fn build(store: &Store, root: &Path, options: Options) -> mt_core::Hash {
    let writer = TreeWriter::new(store).unwrap();
    let output = scan_path(root, options, &writer, None).unwrap();
    writer.commit().unwrap();
    output.tree.hash
}

fn changes(store: &Store, a: &mt_core::Hash, b: &mt_core::Hash) -> Vec<(char, String)> {
    let mut out = Vec::new();
    diff(store, a, b, &mut |change| {
        let kind = match change {
            Change::Added { .. } => 'A',
            Change::Removed { .. } => 'D',
            Change::Modified { .. } => 'M',
        };
        out.push((kind, String::from_utf8(change.path().to_vec()).unwrap()));
    })
    .unwrap();
    out
}

#[test]
fn scan_detects_changes() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(data.join("sub")).unwrap();
    fs::write(data.join("a"), b"hello").unwrap();
    fs::write(data.join("sub/b"), b"x").unwrap();
    let store_path = dir.path().join("store");
    Store::init(&store_path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&store_path, Mode::Write).unwrap();

    let first = build(&store, &data, Options::default());
    assert_eq!(
        build(&store, &data, Options::default()),
        first,
        "deterministic"
    );

    let reader = TreeReader::new(&store);
    let a = reader.lookup(&first, b"a").unwrap().unwrap();
    assert_eq!(
        a.kind,
        EntryKind::File {
            content: Some(HashAlgo::Blake3.content(b"hello"))
        }
    );
    assert_eq!(a.size, Some(5));

    fs::write(data.join("sub/b"), b"y").unwrap();
    fs::write(data.join("c"), b"new").unwrap();
    fs::remove_file(data.join("a")).unwrap();
    let second = build(&store, &data, Options::default());
    let found = changes(&store, &first, &second);
    assert!(found.contains(&('D', "a".into())), "{found:?}");
    assert!(found.contains(&('A', "c".into())), "{found:?}");
    assert!(found.contains(&('M', "sub/b".into())), "{found:?}");
}

#[cfg(unix)]
#[test]
fn metadata_changes_and_special_files() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir(&data).unwrap();
    fs::write(data.join("f"), b"1").unwrap();
    symlink("f", data.join("l")).unwrap();
    let store_path = dir.path().join("store");
    Store::init(&store_path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&store_path, Mode::Write).unwrap();

    let first = build(&store, &data, Options::default());
    let link = TreeReader::new(&store)
        .lookup(&first, b"l")
        .unwrap()
        .unwrap();
    assert_eq!(
        link.kind,
        EntryKind::Symlink {
            target: b"f".to_vec()
        }
    );

    fs::set_permissions(data.join("f"), fs::Permissions::from_mode(0o600)).unwrap();
    let second = build(&store, &data, Options::default());
    assert_eq!(changes(&store, &first, &second), [('M', "f".to_string())]);

    // Unreadable files are recorded, not skipped (meaningless when run as root).
    fs::set_permissions(data.join("f"), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(data.join("f")).is_err() {
        let third = build(&store, &data, Options::default());
        let entry = TreeReader::new(&store)
            .lookup(&third, b"f")
            .unwrap()
            .unwrap();
        assert!(matches!(entry.kind, EntryKind::Error { .. }));
        assert_eq!(entry.meta.mode.map(|m| m & 0o777), Some(0));
    }
    fs::set_permissions(data.join("f"), fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn excluded_paths_are_left_out() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(data.join("skip/inner")).unwrap();
    fs::write(data.join("keep"), b"1").unwrap();
    let store_path = data.join("store-inside");
    Store::init(&store_path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&store_path, Mode::Write).unwrap();
    let options = Options {
        exclude: vec![data.join("skip"), store_path.clone()],
        ..Options::default()
    };
    let tree = build(&store, &data, options);
    let names: Vec<String> = TreeReader::new(&store)
        .entries(&tree)
        .unwrap()
        .into_iter()
        .map(|e| e.name.to_string())
        .collect();
    assert_eq!(names, ["keep"]);
}
