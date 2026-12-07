// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::fs;
use std::path::{Path, PathBuf};

use mt_cas::{Error, Mode, Store};
use mt_core::{Agg, DirLeaf, Entry, EntryKind, Hash, HashAlgo, Meta, Name, Object};

fn leaf(name: &str, content: u8) -> DirLeaf {
    DirLeaf::new(
        Agg {
            files: 1,
            dirs: 0,
            bytes: 3,
        },
        vec![Entry {
            name: Name::try_from(name).unwrap(),
            kind: EntryKind::File {
                content: Some(Hash([content; 32])),
            },
            meta: Meta::default(),
            size: Some(3),
            mtime: Some(1),
        }],
    )
    .unwrap()
}

fn new_store(algo: HashAlgo) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    Store::init(&path, algo).unwrap();
    (dir, path)
}

fn packs(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path.join("objects/packs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn write_read_reopen() {
    for algo in [HashAlgo::Blake3, HashAlgo::Sha3_256] {
        let (_dir, path) = new_store(algo);
        let (a, b) = (leaf("a", 1), leaf("b", 2));
        let store = Store::open(&path, Mode::Write).unwrap();
        let mut writer = store.writer().unwrap();
        let id_a = writer.put(&a).unwrap();
        let id_b = writer.put(&b).unwrap();
        assert_eq!(writer.put(&a).unwrap(), id_a);
        assert_eq!(writer.len(), 2);
        assert!(!store.contains(&id_a), "not visible before commit");
        let committed = writer.commit().unwrap();
        assert_eq!(committed.objects, 2);
        assert_eq!(store.get_object::<DirLeaf>(&id_a).unwrap(), a);
        assert_eq!(id_a, a.id(algo));
        drop(store);

        let store = Store::open(&path, Mode::Read).unwrap();
        assert_eq!(store.algo(), algo);
        assert_eq!(store.get_object::<DirLeaf>(&id_b).unwrap(), b);
        assert!(store.get(&Hash([9; 32])).unwrap().is_none());
        assert!(matches!(store.writer(), Err(Error::ReadOnly)));
        assert_eq!(store.stats().objects, 2);
    }
}

#[test]
fn existing_objects_are_not_rewritten() {
    let (_dir, path) = new_store(HashAlgo::Blake3);
    let store = Store::open(&path, Mode::Write).unwrap();
    let mut writer = store.writer().unwrap();
    writer.put(&leaf("a", 1)).unwrap();
    writer.commit().unwrap();

    let mut writer = store.writer().unwrap();
    writer.put(&leaf("a", 1)).unwrap();
    assert!(writer.is_empty());
    assert!(writer.commit().unwrap().pack.is_none());
    assert_eq!(store.stats().packs, 1);
    assert_eq!(
        packs(&path).len(),
        2,
        "one pack and one index, no temporary files"
    );
}

#[test]
fn single_writer() {
    let (_dir, path) = new_store(HashAlgo::Blake3);
    let store = Store::open(&path, Mode::Write).unwrap();
    assert!(matches!(
        Store::open(&path, Mode::Write),
        Err(Error::Locked(_))
    ));
    assert!(matches!(
        Store::open(&path, Mode::Read),
        Err(Error::Locked(_))
    ));
    drop(store);
    let _reader = Store::open(&path, Mode::Read).unwrap();
    let _reader2 = Store::open(&path, Mode::Read).unwrap();
    assert!(matches!(
        Store::open(&path, Mode::Write),
        Err(Error::Locked(_))
    ));
}

#[test]
fn init_refuses_non_empty_dir() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("x"), b"x").unwrap();
    assert!(matches!(
        Store::init(dir.path(), HashAlgo::Blake3),
        Err(Error::NotEmpty(_))
    ));
    assert!(matches!(
        Store::open(dir.path(), Mode::Read),
        Err(Error::NotAStore(_))
    ));
}

#[test]
fn corrupt_object_is_detected() {
    let (_dir, path) = new_store(HashAlgo::Blake3);
    let store = Store::open(&path, Mode::Write).unwrap();
    let mut writer = store.writer().unwrap();
    let id = writer.put(&leaf("a", 1)).unwrap();
    writer.commit().unwrap();
    drop(store);

    let pack = packs(&path)
        .into_iter()
        .find(|n| n.ends_with(".pack"))
        .unwrap();
    let pack = path.join("objects/packs").join(pack);
    let mut bytes = fs::read(&pack).unwrap();
    // Inside the hash column of the only object, before the trailer.
    let at = bytes.len() - 40 - 1;
    bytes[at] ^= 0xff;
    fs::write(&pack, bytes).unwrap();

    let store = Store::open(&path, Mode::Read).unwrap();
    assert!(matches!(store.get(&id), Err(Error::Corrupt(_))));
}

#[test]
fn recovery_after_crash() {
    let (_dir, path) = new_store(HashAlgo::Blake3);
    let store = Store::open(&path, Mode::Write).unwrap();
    let mut writer = store.writer().unwrap();
    let id = writer.put(&leaf("a", 1)).unwrap();
    writer.commit().unwrap();
    drop(store);
    let dir = path.join("objects/packs");

    // Crash between pack rename and index write: the index is rebuilt.
    let idx = packs(&path)
        .into_iter()
        .find(|n| n.ends_with(".idx"))
        .unwrap();
    fs::remove_file(dir.join(&idx)).unwrap();
    // Leftovers of an interrupted write.
    fs::write(dir.join("pack-1-2.tmp"), b"partial").unwrap();
    let mut truncated = fs::read(dir.join(idx.replace(".idx", ".pack"))).unwrap();
    truncated.truncate(truncated.len() - 5);
    let fake = format!("pack-{}.pack", Hash([7; 32]).to_hex());
    fs::write(dir.join(&fake), truncated).unwrap();

    let store = Store::open(&path, Mode::Write).unwrap();
    assert_eq!(store.get_object::<DirLeaf>(&id).unwrap(), leaf("a", 1));
    let names = packs(&path);
    assert!(names.contains(&idx), "index rebuilt");
    assert!(names.iter().all(|n| !n.ends_with(".tmp")));
    assert!(names.contains(&format!("{fake}.corrupt").replace(".pack.pack", ".pack")));
}
