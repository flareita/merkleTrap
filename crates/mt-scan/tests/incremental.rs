// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Incremental scans give the same tree and shadow as full scans, and read
//! only what changed.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use mt_cas::{Mode, Store};
use mt_core::HashAlgo;
use mt_engine::{Change, TreeWriter, diff};
use mt_scan::{Base, Options, Output, scan_path};

struct Fixture {
    _dir: tempfile::TempDir,
    data: PathBuf,
    store: Store,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir(&data).unwrap();
    let store_path = dir.path().join("store");
    Store::init(&store_path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&store_path, Mode::Write).unwrap();
    Fixture {
        _dir: dir,
        data,
        store,
    }
}

fn run(store: &Store, root: &Path, base: Option<&Base>) -> (Output, usize) {
    let writer = TreeWriter::new(store).unwrap();
    let output = scan_path(root, Options::default(), &writer, base).unwrap();
    let written = writer.new_objects();
    writer.commit().unwrap();
    (output, written)
}

/// A base that trusts every stamp, as if the scan had happened long ago.
fn settled(output: &Output) -> Base {
    Base {
        tree: output.tree.hash,
        shadow: output.shadow,
        started: i64::MAX,
    }
}

fn changed_paths(store: &Store, old: &Output, new: &Output) -> Vec<String> {
    let mut out = Vec::new();
    diff(
        store,
        &old.tree.hash,
        &new.tree.hash,
        &mut |change: Change| {
            out.push(String::from_utf8(change.path().to_vec()).unwrap());
        },
    )
    .unwrap();
    out
}

/// Deterministic pseudo-random numbers.
struct Rng(u64);

impl Rng {
    fn next(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

fn files_below(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut files, mut dirs) = (Vec::new(), Vec::new());
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                dirs.push(path.clone());
                stack.push(path);
            } else {
                files.push(path);
            }
        }
    }
    (files, dirs)
}

/// Rewrite a file with other bytes of the same length and put its mtime
/// back: only the ctime shows the change.
fn sneaky_write(path: &Path) {
    let mtime = fs::metadata(path).unwrap().modified().unwrap();
    let mut bytes = fs::read(path).unwrap();
    for byte in &mut bytes {
        *byte = byte.wrapping_add(1);
    }
    fs::write(path, bytes).unwrap();
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
}

#[test]
fn incremental_equals_full() {
    let f = fixture();
    // One large directory (chunked) and a few nested ones.
    fs::create_dir_all(f.data.join("big")).unwrap();
    for i in 0..600 {
        fs::write(f.data.join(format!("big/f{i:04}")), format!("content {i}")).unwrap();
    }
    for d in ["a", "a/b", "a/b/c", "d"] {
        fs::create_dir_all(f.data.join(d)).unwrap();
        for i in 0..5 {
            fs::write(f.data.join(format!("{d}/x{i}")), format!("{d} {i}")).unwrap();
        }
    }
    let (mut previous, _) = run(&f.store, &f.data, None);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..12 {
        // Let the clock move on, so that new ctimes differ from old ones.
        std::thread::sleep(Duration::from_millis(15));
        for _ in 0..1 + rng.next(8) {
            let (files, dirs) = files_below(&f.data);
            match rng.next(7) {
                0 if !files.is_empty() => sneaky_write(&files[rng.next(files.len())]),
                1 if !files.is_empty() => fs::remove_file(&files[rng.next(files.len())]).unwrap(),
                2 => {
                    let parent = if dirs.is_empty() {
                        &f.data
                    } else {
                        &dirs[rng.next(dirs.len())]
                    };
                    fs::write(parent.join(format!("n{round}-{}", rng.next(1000))), b"new").unwrap();
                }
                3 if !dirs.is_empty() => {
                    let dir = &dirs[rng.next(dirs.len())];
                    if dir.file_name().unwrap() != "big" {
                        fs::remove_dir_all(dir).unwrap();
                    }
                }
                4 => {
                    let dir = f.data.join(format!("m{round}/inner"));
                    fs::create_dir_all(&dir).unwrap();
                    fs::write(dir.join("z"), b"z").unwrap();
                }
                #[cfg(unix)]
                5 if !files.is_empty() => {
                    use std::os::unix::fs::PermissionsExt;
                    let path = &files[rng.next(files.len())];
                    let mode = [0o600, 0o644, 0o640][rng.next(3)];
                    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
                }
                _ if !files.is_empty() => {
                    let path = &files[rng.next(files.len())];
                    fs::write(path, format!("grown {}", rng.next(1_000_000))).unwrap();
                }
                _ => {}
            }
        }
        let (incremental, _) = run(&f.store, &f.data, Some(&settled(&previous)));
        let (full, _) = run(&f.store, &f.data, None);
        assert_eq!(incremental.tree, full.tree, "round {round}");
        assert_eq!(incremental.shadow, full.shadow, "round {round}");
        previous = incremental;
    }
}

#[test]
fn unchanged_rescan_reads_and_writes_nothing() {
    let f = fixture();
    for d in ["a", "a/b", "c"] {
        fs::create_dir_all(f.data.join(d)).unwrap();
        for i in 0..200 {
            fs::write(f.data.join(format!("{d}/f{i}")), format!("{i}")).unwrap();
        }
    }
    let (first, _) = run(&f.store, &f.data, None);
    let (second, written) = run(&f.store, &f.data, Some(&settled(&first)));
    assert_eq!(second.tree, first.tree);
    assert_eq!(second.shadow, first.shadow);
    assert_eq!(written, 0);
    assert_eq!(second.stats.hashed_files.load(Ordering::Relaxed), 0);
    assert_eq!(second.stats.reused_files.load(Ordering::Relaxed), 600);
    assert_eq!(second.stats.unchanged_dirs.load(Ordering::Relaxed), 4);
}

#[test]
fn content_change_hidden_from_mtime_is_found() {
    let f = fixture();
    fs::write(f.data.join("file"), b"original").unwrap();
    fs::write(f.data.join("other"), b"other").unwrap();
    let (first, _) = run(&f.store, &f.data, None);
    std::thread::sleep(Duration::from_millis(15));
    sneaky_write(&f.data.join("file"));
    let (second, _) = run(&f.store, &f.data, Some(&settled(&first)));
    assert_eq!(changed_paths(&f.store, &first, &second), ["file"]);
    assert_eq!(second.stats.hashed_files.load(Ordering::Relaxed), 1);
}

#[test]
fn recent_changes_are_hashed_again() {
    let f = fixture();
    fs::write(f.data.join("file"), b"x").unwrap();
    let (first, _) = run(&f.store, &f.data, None);
    // The real start time: the file changed less than 2 s before it.
    let base = Base {
        tree: first.tree.hash,
        shadow: first.shadow,
        started: first.started,
    };
    let (second, _) = run(&f.store, &f.data, Some(&base));
    assert_eq!(second.tree, first.tree);
    assert_eq!(second.stats.hashed_files.load(Ordering::Relaxed), 1);
    assert_eq!(second.stats.reused_files.load(Ordering::Relaxed), 0);
}

#[test]
fn shadow_of_another_tree_is_ignored() {
    let f = fixture();
    fs::write(f.data.join("file"), b"one").unwrap();
    let (first, _) = run(&f.store, &f.data, None);
    std::thread::sleep(Duration::from_millis(15));
    sneaky_write(&f.data.join("file"));
    let (second, _) = run(&f.store, &f.data, None);
    // Tree of the first scan with the shadow of the second: the stamps match
    // the file, size and mtime match the old entry, the content does not.
    let base = Base {
        tree: first.tree.hash,
        shadow: second.shadow,
        started: i64::MAX,
    };
    let (third, _) = run(&f.store, &f.data, Some(&base));
    assert_eq!(third.tree, second.tree);
    assert_eq!(third.stats.hashed_files.load(Ordering::Relaxed), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn xattrs_are_recorded() {
    let f = fixture();
    let path = f.data.join("file");
    fs::write(&path, b"x").unwrap();
    let (first, _) = run(&f.store, &f.data, None);
    std::thread::sleep(Duration::from_millis(15));
    if xattr::set(&path, "user.merkletrap-test", b"1").is_err() {
        eprintln!("user xattrs not supported here, skipped");
        return;
    }
    let (second, _) = run(&f.store, &f.data, Some(&settled(&first)));
    assert_eq!(changed_paths(&f.store, &first, &second), ["file"]);
    let (third, _) = run(&f.store, &f.data, None);
    assert_eq!(third.tree, second.tree);
}
