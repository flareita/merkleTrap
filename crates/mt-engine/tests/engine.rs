// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use std::collections::BTreeMap;

use mt_cas::{Mode, Store};
use mt_core::{Entry, EntryKind, Hash, HashAlgo, Meta, Name};
use mt_engine::chunk::{MAX_CHUNK, SMALL_DIR};
use mt_engine::{Change, Child, DirRef, Node, TreeReader, TreeWriter, diff};
use proptest::prelude::*;

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    Store::init(&path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&path, Mode::Write).unwrap();
    (dir, store)
}

fn file(name: &str, content: u8, mode: u32) -> Entry {
    Entry {
        name: Name::try_from(name).unwrap(),
        kind: EntryKind::File {
            content: Some(Hash([content; 32])),
        },
        meta: Meta {
            mode: Some(mode),
            ..Meta::default()
        },
        size: Some(u64::from(content)),
        mtime: Some(1_700_000_000_000_000_000),
    }
}

fn big_dir(count: usize, changed: Option<usize>) -> Vec<Child> {
    (0..count)
        .map(|i| {
            let content = if Some(i) == changed { 2 } else { 1 };
            Child::file(file(&format!("file-{i:06}"), content, 0o644))
        })
        .collect()
}

#[test]
fn large_directory_is_chunked() {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let dir = writer.write_dir(big_dir(20_000, None)).unwrap();
    writer.commit().unwrap();

    let reader = TreeReader::new(&store);
    assert!(matches!(reader.node(&dir.hash).unwrap(), Node::Inner(_)));
    assert_eq!(dir.agg.files, 20_000);
    assert_eq!(reader.agg(&dir.hash).unwrap(), dir.agg);
    let entries = reader.entries(&dir.hash).unwrap();
    assert_eq!(entries.len(), 20_000);
    assert!(entries.windows(2).all(|p| p[0].name < p[1].name));

    let leaves = reader.leaves(&dir.hash).unwrap();
    let average = 20_000 / leaves.len();
    assert!((32..=128).contains(&average), "average chunk {average}");
    for leaf in &leaves {
        let Node::Leaf(leaf) = reader.node(leaf).unwrap() else {
            panic!()
        };
        assert!(leaf.entries().len() <= MAX_CHUNK);
    }
    assert_eq!(
        reader
            .find(&dir.hash, b"file-012345")
            .unwrap()
            .unwrap()
            .name,
        Name::try_from("file-012345").unwrap()
    );
    assert!(reader.find(&dir.hash, b"file-999999").unwrap().is_none());
    assert!(reader.find(&dir.hash, b"a").unwrap().is_none());
}

#[test]
fn small_directory_is_one_leaf() {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let dir = writer.write_dir(big_dir(SMALL_DIR, None)).unwrap();
    writer.commit().unwrap();
    assert!(matches!(
        TreeReader::new(&store).node(&dir.hash).unwrap(),
        Node::Leaf(_)
    ));
}

#[test]
fn one_change_rewrites_only_its_path() {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let before = writer.write_dir(big_dir(100_000, None)).unwrap();
    writer.commit().unwrap();

    let writer = TreeWriter::new(&store).unwrap();
    let after = writer.write_dir(big_dir(100_000, Some(54_321))).unwrap();
    let new_objects = writer.new_objects();
    writer.commit().unwrap();
    assert_ne!(before.hash, after.hash);
    // One leaf plus one node per inner level.
    assert!(new_objects <= 4, "{new_objects} new objects");

    let mut changes = Vec::new();
    diff(&store, &before.hash, &after.hash, &mut |c| changes.push(c)).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path(), b"file-054321");

    // Inserting a name shifts boundaries only locally.
    let writer = TreeWriter::new(&store).unwrap();
    let mut children = big_dir(100_000, None);
    children.push(Child::file(file("file-054321a", 1, 0o644)));
    writer.write_dir(children).unwrap();
    assert!(
        writer.new_objects() <= 6,
        "{} new objects",
        writer.new_objects()
    );
}

// ---------------------------------------------------------------- model

#[derive(Clone, Debug)]
enum Model {
    File {
        content: u8,
        mode: u32,
    },
    Dir {
        mode: u32,
        children: BTreeMap<String, Model>,
    },
}

fn model_entry(name: &str, node: &Model, tree: Option<Hash>) -> Entry {
    match node {
        Model::File { content, mode } => file(name, *content, *mode),
        Model::Dir { mode, .. } => Entry {
            name: Name::try_from(name).unwrap(),
            kind: EntryKind::Dir {
                tree: tree.unwrap(),
            },
            meta: Meta {
                mode: Some(*mode),
                ..Meta::default()
            },
            size: None,
            mtime: None,
        },
    }
}

fn write_model(writer: &TreeWriter<'_>, children: &BTreeMap<String, Model>) -> DirRef {
    let children = children
        .iter()
        .map(|(name, node)| match node {
            Model::File { .. } => Child::file(model_entry(name, node, None)),
            Model::Dir { children, .. } => {
                let sub = write_model(writer, children);
                Child::dir(model_entry(name, node, Some(sub.hash)), sub.agg)
            }
        })
        .collect();
    writer.write_dir(children).unwrap()
}

/// path → (entry without tree hash, is dir)
fn flatten(prefix: &str, children: &BTreeMap<String, Model>, out: &mut BTreeMap<String, Model>) {
    for (name, node) in children {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if let Model::Dir { children, .. } = node {
            flatten(&path, children, out);
        }
        out.insert(path, node.clone());
    }
}

fn same_kind(a: &Model, b: &Model) -> bool {
    matches!(
        (a, b),
        (Model::File { .. }, Model::File { .. }) | (Model::Dir { .. }, Model::Dir { .. })
    )
}

fn own_fields_differ(a: &Model, b: &Model) -> bool {
    match (a, b) {
        (
            Model::File {
                content: c1,
                mode: m1,
            },
            Model::File {
                content: c2,
                mode: m2,
            },
        ) => c1 != c2 || m1 != m2,
        (Model::Dir { mode: m1, .. }, Model::Dir { mode: m2, .. }) => m1 != m2,
        _ => true,
    }
}

/// Expected changes as (path, kind) with kind A/R/M.
fn naive_diff(old: &BTreeMap<String, Model>, new: &BTreeMap<String, Model>) -> Vec<(String, char)> {
    let (mut a, mut b) = (BTreeMap::new(), BTreeMap::new());
    flatten("", old, &mut a);
    flatten("", new, &mut b);
    let mut out = Vec::new();
    for (path, old) in &a {
        match b.get(path) {
            None => out.push((path.clone(), 'R')),
            Some(new) if !same_kind(old, new) => {
                out.push((path.clone(), 'R'));
                out.push((path.clone(), 'A'));
            }
            Some(new) if own_fields_differ(old, new) => out.push((path.clone(), 'M')),
            Some(_) => {}
        }
    }
    for path in b.keys() {
        if !a.contains_key(path) {
            out.push((path.clone(), 'A'));
        }
    }
    out.sort();
    out
}

fn model_tree() -> impl Strategy<Value = BTreeMap<String, Model>> {
    let leaf = (0u8..3, prop::sample::select(vec![0o644u32, 0o600]))
        .prop_map(|(content, mode)| Model::File { content, mode });
    let node = leaf.prop_recursive(3, 64, 8, |inner| {
        (
            prop::sample::select(vec![0o755u32, 0o700]),
            prop::collection::btree_map("[a-d]{1,2}", inner, 0..8),
        )
            .prop_map(|(mode, children)| Model::Dir { mode, children })
    });
    prop::collection::btree_map("[a-d]{1,2}", node, 0..8)
}

/// Apply edits chosen by `ops` to a copy of the tree.
fn mutate(tree: &BTreeMap<String, Model>, ops: &[(usize, u8)]) -> BTreeMap<String, Model> {
    let mut tree = tree.clone();
    for &(pick, op) in ops {
        edit(&mut tree, pick, op);
    }
    tree
}

fn edit(children: &mut BTreeMap<String, Model>, pick: usize, op: u8) {
    if children.is_empty() || op == 0 {
        children.insert(
            format!("n{}", pick % 5),
            Model::File {
                content: 7,
                mode: 0o644,
            },
        );
        return;
    }
    let key = children.keys().nth(pick % children.len()).unwrap().clone();
    let node = children.get_mut(&key).unwrap();
    match (op % 6, node) {
        (1, _) => {
            children.remove(&key);
        }
        (2, Model::File { content, .. }) => *content = content.wrapping_add(1),
        (3, Model::File { mode, .. } | Model::Dir { mode, .. }) => *mode ^= 0o022,
        (4, node) => {
            *node = match node {
                Model::File { .. } => Model::Dir {
                    mode: 0o755,
                    children: BTreeMap::new(),
                },
                Model::Dir { .. } => Model::File {
                    content: 9,
                    mode: 0o644,
                },
            }
        }
        (_, Model::Dir { children, .. }) => edit(children, pick / 7, op / 6),
        (_, Model::File { content, .. }) => *content = content.wrapping_add(3),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn diff_matches_naive(
        old in model_tree(),
        ops in prop::collection::vec((any::<usize>(), any::<u8>()), 0..6),
    ) {
        let new = mutate(&old, &ops);
        let (_dir, store) = store();
        let writer = TreeWriter::new(&store).unwrap();
        let a = write_model(&writer, &old);
        let b = write_model(&writer, &new);
        let b_again = write_model(&writer, &new);
        writer.commit().unwrap();
        prop_assert_eq!(b, b_again);

        let mut changes = Vec::new();
        diff(&store, &a.hash, &b.hash, &mut |change| changes.push(change)).unwrap();
        let mut got: Vec<(String, char)> = changes
            .iter()
            .map(|change| {
                let kind = match change {
                    Change::Added { .. } => 'A',
                    Change::Removed { .. } => 'R',
                    Change::Modified { .. } => 'M',
                };
                (String::from_utf8(change.path().to_vec()).unwrap(), kind)
            })
            .collect();
        got.sort();
        prop_assert_eq!(got, naive_diff(&old, &new));
        prop_assert_eq!(a.hash == b.hash, naive_diff(&old, &new).is_empty());
    }

    #[test]
    fn large_directory_diff(
        removed in prop::collection::btree_set(0usize..3000, 0..20),
        changed in prop::collection::btree_set(0usize..3000, 0..20),
        added in prop::collection::btree_set(0usize..3000, 0..20),
    ) {
        let (_dir, store) = store();
        let writer = TreeWriter::new(&store).unwrap();
        let base: Vec<Child> = (0..3000).map(|i| Child::file(file(&format!("f{i}"), 1, 0o644))).collect();
        let old = writer.write_dir(base.clone()).unwrap();
        let mut next: Vec<Child> = (0..3000)
            .filter(|i| !removed.contains(i))
            .map(|i| Child::file(file(&format!("f{i}"), if changed.contains(&i) { 2 } else { 1 }, 0o644)))
            .collect();
        next.extend(added.iter().map(|i| Child::file(file(&format!("g{i}"), 1, 0o644))));
        let new = writer.write_dir(next).unwrap();
        writer.commit().unwrap();

        let mut got = Vec::new();
        diff(&store, &old.hash, &new.hash, &mut |c| got.push(c)).unwrap();
        let expected = removed.len() + added.len() + changed.difference(&removed).count();
        prop_assert_eq!(got.len(), expected);
        prop_assert!(got.windows(2).all(|p| p[0].path() < p[1].path()));
    }
}

// ---------------------------------------------------------------- incremental update

use mt_engine::chunk::is_boundary;
use mt_engine::{ChangeSet, Error, apply};

/// The change set that turns the model `old` into `new`. New directories with
/// an odd number of children are written whole and inserted with `put_tree`.
fn change_set(
    writer: &TreeWriter<'_>,
    prefix: &str,
    old: &BTreeMap<String, Model>,
    new: &BTreeMap<String, Model>,
    out: &mut ChangeSet,
) {
    let empty = BTreeMap::new();
    let names: std::collections::BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for name in names {
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        match (old.get(name), new.get(name)) {
            (Some(_), None) => out.delete(path.as_bytes()).unwrap(),
            (None, None) => unreachable!(),
            (before, Some(node @ Model::File { .. })) => {
                let changed = !matches!(before, Some(b) if !own_fields_differ(b, node));
                if changed {
                    out.put(path.as_bytes(), model_entry(name, node, None))
                        .unwrap();
                }
            }
            (before, Some(node @ Model::Dir { children, .. })) => {
                let old_children = match before {
                    Some(Model::Dir { children, .. }) => Some(children),
                    _ => None,
                };
                let placeholder = Some(Hash([0; 32]));
                match old_children {
                    Some(old_children) => {
                        if own_fields_differ(before.unwrap(), node) {
                            out.put(path.as_bytes(), model_entry(name, node, placeholder))
                                .unwrap();
                        }
                        change_set(writer, &path, old_children, children, out);
                    }
                    None if children.len() % 2 == 1 => {
                        let tree = write_model(writer, children);
                        out.put_tree(
                            path.as_bytes(),
                            model_entry(name, node, Some(tree.hash)),
                            tree,
                        )
                        .unwrap();
                    }
                    None => {
                        out.put(path.as_bytes(), model_entry(name, node, placeholder))
                            .unwrap();
                        change_set(writer, &path, &empty, children, out);
                    }
                }
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    /// The central invariant: an incremental update gives exactly the tree
    /// of a complete rebuild.
    #[test]
    fn update_equals_rebuild(
        old in model_tree(),
        ops in prop::collection::vec((any::<usize>(), any::<u8>()), 0..8),
    ) {
        let new = mutate(&old, &ops);
        let (_dir, store) = store();
        let writer = TreeWriter::new(&store).unwrap();
        let base = write_model(&writer, &old);
        writer.commit().unwrap();

        let writer = TreeWriter::new(&store).unwrap();
        let mut changes = ChangeSet::new();
        change_set(&writer, "", &old, &new, &mut changes);
        let updated = apply(&writer, &base.hash, &changes).unwrap();
        let rebuilt = write_model(&writer, &new);
        prop_assert_eq!(updated, rebuilt);
    }

    #[test]
    fn large_directory_update_equals_rebuild(
        size in 60usize..2500,
        removed in prop::collection::btree_set(0usize..2500, 0..80),
        changed in prop::collection::btree_set(0usize..2500, 0..40),
        added in prop::collection::btree_set(0usize..5000, 0..80),
    ) {
        check_large_update(&(0..size).map(|i| format!("f{i:05}")).collect::<Vec<_>>(), &removed, &changed, &added)?;
    }
}

/// Apply random removals, changes and additions to a directory with the given
/// names, and compare with a rebuild.
fn check_large_update(
    names: &[String],
    removed: &std::collections::BTreeSet<usize>,
    changed: &std::collections::BTreeSet<usize>,
    added: &std::collections::BTreeSet<usize>,
) -> Result<(), TestCaseError> {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let base = writer
        .write_dir(
            names
                .iter()
                .map(|n| Child::file(file(n, 1, 0o644)))
                .collect(),
        )
        .unwrap();
    writer.commit().unwrap();

    let writer = TreeWriter::new(&store).unwrap();
    let mut changes = ChangeSet::new();
    let mut expected: BTreeMap<String, Entry> = names
        .iter()
        .map(|n| (n.clone(), file(n, 1, 0o644)))
        .collect();
    for &i in removed.iter().filter(|&&i| i < names.len()) {
        changes.delete(names[i].as_bytes()).unwrap();
        expected.remove(&names[i]);
    }
    for &i in changed
        .iter()
        .filter(|&&i| i < names.len() && !removed.contains(&i))
    {
        let entry = file(&names[i], 2, 0o600);
        changes.put(names[i].as_bytes(), entry.clone()).unwrap();
        expected.insert(names[i].clone(), entry);
    }
    for &i in added {
        // Interleaved with the existing names.
        let name = format!("f{:05}+", i / 2);
        let entry = file(&name, 3, 0o644);
        changes.put(name.as_bytes(), entry.clone()).unwrap();
        expected.insert(name, entry);
    }
    let updated = apply(&writer, &base.hash, &changes).unwrap();
    let rebuilt = writer
        .write_dir(expected.into_values().map(Child::file).collect())
        .unwrap();
    prop_assert_eq!(updated, rebuilt);
    Ok(())
}

#[test]
fn update_with_forced_splits() {
    // Names that are never chunk boundaries: every leaf is cut at MAX_CHUNK.
    let names: Vec<String> = (0..)
        .map(|i| format!("n{i:06}"))
        .filter(|n| !is_boundary(HashAlgo::Blake3, 0, n.as_bytes()))
        .take(3 * MAX_CHUNK + 100)
        .collect();
    let set = |items: &[usize]| {
        items
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
    };
    for (removed, changed, added) in [
        (set(&[5]), set(&[]), set(&[])),
        (set(&[]), set(&[]), set(&[10])),
        (
            set(&[0, 1, 2, 3, 1500, 3000]),
            set(&[7, 2000]),
            set(&[4, 6000, 6001]),
        ),
        (set(&(0..1100).collect::<Vec<_>>()), set(&[]), set(&[])),
    ] {
        check_large_update(&names, &removed, &changed, &added).unwrap();
    }
}

#[test]
fn update_is_local() {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let base = writer.write_dir(big_dir(100_000, None)).unwrap();
    writer.commit().unwrap();

    let writer = TreeWriter::new(&store).unwrap();
    let mut changes = ChangeSet::new();
    changes
        .put(b"file-054321", file("file-054321", 2, 0o644))
        .unwrap();
    let started = std::time::Instant::now();
    let updated = apply(&writer, &base.hash, &changes).unwrap();
    let elapsed = started.elapsed();
    assert!(
        writer.new_objects() <= 4,
        "{} new objects",
        writer.new_objects()
    );
    assert_eq!(
        updated,
        writer.write_dir(big_dir(100_000, Some(54_321))).unwrap()
    );
    eprintln!("one change in a 100k-entry directory: {elapsed:?}");
}

#[test]
fn nested_new_directories_and_errors() {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let base = writer
        .write_dir(vec![Child::file(file("a", 1, 0o644))])
        .unwrap();
    writer.commit().unwrap();
    let writer = TreeWriter::new(&store).unwrap();

    let dir_entry = |name: &str| Entry {
        name: Name::try_from(name).unwrap(),
        kind: EntryKind::Dir {
            tree: Hash([0; 32]),
        },
        meta: Meta::default(),
        size: None,
        mtime: None,
    };
    let mut changes = ChangeSet::new();
    changes.put(b"x", dir_entry("x")).unwrap();
    changes.put(b"x/y", dir_entry("y")).unwrap();
    changes.put(b"x/y/z", file("z", 1, 0o644)).unwrap();
    let updated = apply(&writer, &base.hash, &changes).unwrap();
    assert_eq!(updated.agg.files, 2);
    assert_eq!(updated.agg.dirs, 2);
    writer.commit().unwrap();
    let reader = TreeReader::new(&store);
    assert!(reader.lookup(&updated.hash, b"x/y/z").unwrap().is_some());

    let writer = TreeWriter::new(&store).unwrap();
    let mut missing = ChangeSet::new();
    missing.put(b"nope/z", file("z", 1, 0o644)).unwrap();
    assert!(matches!(
        apply(&writer, &base.hash, &missing),
        Err(Error::MissingParent(_))
    ));

    let mut into_file = ChangeSet::new();
    into_file.put(b"a/z", file("z", 1, 0o644)).unwrap();
    assert!(matches!(
        apply(&writer, &base.hash, &into_file),
        Err(Error::MissingParent(_))
    ));

    let mut conflict = ChangeSet::new();
    conflict.delete(b"x").unwrap();
    conflict.put(b"x/z", file("z", 1, 0o644)).unwrap();
    assert!(matches!(
        apply(&writer, &updated.hash, &conflict),
        Err(Error::Conflict(_))
    ));

    let mut wrong_name = ChangeSet::new();
    assert!(wrong_name.put(b"b", file("c", 1, 0o644)).is_err());
    assert!(wrong_name.delete(b"").is_err());
    assert!(wrong_name.delete(b"a/../b").is_err());

    // Deleting everything leaves an empty directory.
    let mut all = ChangeSet::new();
    all.delete(b"a").unwrap();
    all.delete(b"x").unwrap();
    assert_eq!(
        apply(&writer, &updated.hash, &all).unwrap(),
        writer.write_dir(Vec::new()).unwrap()
    );
}

#[test]
fn update_shrinking_and_trailing_deletes() {
    let range = |from: usize, to: usize| (from..to).collect::<std::collections::BTreeSet<_>>();
    let none = std::collections::BTreeSet::new();
    let names = |count: usize| (0..count).map(|i| format!("f{i:05}")).collect::<Vec<_>>();
    // A chunked directory that shrinks to SMALL_DIR entries or less.
    check_large_update(&names(300), &range(0, 200), &none, &none).unwrap();
    check_large_update(&names(3000), &range(0, 2900), &range(2950, 2960), &none).unwrap();
    // Whole leaves deleted at the end.
    check_large_update(&names(3000), &range(2700, 3000), &none, &none).unwrap();
    check_large_update(&names(3000), &range(2999, 3000), &none, &none).unwrap();
    let forced: Vec<String> = (0..)
        .map(|i| format!("n{i:06}"))
        .filter(|n| !is_boundary(HashAlgo::Blake3, 0, n.as_bytes()))
        .take(3 * MAX_CHUNK + 100)
        .collect();
    check_large_update(&forced, &range(2000, forced.len()), &none, &none).unwrap();
}

/// Frozen root of a large directory: changes only if the chunking rules of
/// FORMAT.md §9 change (which needs a new format version).
#[test]
fn golden_chunked_directory() {
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    let dir = writer.write_dir(big_dir(50_000, None)).unwrap();
    writer.commit().unwrap();
    assert!(matches!(
        TreeReader::new(&store).node(&dir.hash).unwrap(),
        Node::Inner(_)
    ));
    assert_eq!(
        dir.hash.to_hex(),
        "e4dd0ed7b18101c8c017717416d012df616c3ac18e234e3391f0710a1447c102"
    );
}

// ---------------------------------------------------------------- reference chunking

use mt_core::{Agg, ChildRef, DirLeaf, DirNode, Object};

/// FORMAT.md §9 written out naively, level by level, without the store.
fn reference_root(entries: &[Entry]) -> Hash {
    let algo = HashAlgo::Blake3;
    let leaf_agg = |entries: &[Entry]| Agg {
        files: entries.len() as u64,
        dirs: 0,
        bytes: entries.iter().map(|e| e.size.unwrap()).sum(),
    };
    if entries.len() <= SMALL_DIR {
        return DirLeaf::new(leaf_agg(entries), entries.to_vec())
            .unwrap()
            .id(algo);
    }
    let mut chunks: Vec<Vec<Entry>> = vec![Vec::new()];
    for entry in entries {
        let chunk = chunks.last_mut().unwrap();
        chunk.push(entry.clone());
        if chunk.len() == MAX_CHUNK || is_boundary(algo, 0, entry.name.as_bytes()) {
            chunks.push(Vec::new());
        }
    }
    chunks.retain(|chunk| !chunk.is_empty());
    let mut items: Vec<ChildRef> = chunks
        .into_iter()
        .map(|chunk| {
            let agg = leaf_agg(&chunk);
            ChildRef {
                last: chunk.last().unwrap().name.clone(),
                entries: chunk.len() as u64,
                hash: DirLeaf::new(agg, chunk).unwrap().id(algo),
                agg,
            }
        })
        .collect();
    let mut level = 0;
    while items.len() > 1 {
        level += 1;
        let mut groups: Vec<Vec<ChildRef>> = vec![Vec::new()];
        for item in items {
            let group = groups.last_mut().unwrap();
            let key = item.last.clone();
            group.push(item);
            if group.len() == MAX_CHUNK
                || (group.len() >= 2 && is_boundary(algo, level, key.as_bytes()))
            {
                groups.push(Vec::new());
            }
        }
        groups.retain(|group| !group.is_empty());
        items = groups
            .into_iter()
            .map(|group| {
                let node = DirNode::new(level, group).unwrap();
                ChildRef {
                    last: node.children().last().unwrap().last.clone(),
                    entries: node.entries(),
                    agg: node.agg(),
                    hash: node.id(algo),
                }
            })
            .collect();
    }
    items[0].hash
}

/// Names where every leaf ends on a key that is also a level-1 boundary, so
/// that the level-1 grouping rules decide every group.
fn adversarial_names(leaves: usize) -> Vec<String> {
    let algo = HashAlgo::Blake3;
    let mut names = Vec::new();
    let mut ends = 0;
    let mut since_end = 0;
    for i in 0.. {
        let name = format!("k{i:08}");
        if !is_boundary(algo, 0, name.as_bytes()) {
            // About 64 entries per leaf; skipped names keep the order sorted.
            if since_end < 63 {
                names.push(name);
                since_end += 1;
            }
        } else if is_boundary(algo, 1, name.as_bytes()) {
            names.push(name);
            since_end = 0;
            ends += 1;
            if ends == leaves {
                break;
            }
        }
    }
    names
}

fn forced_names(count: usize) -> Vec<String> {
    (0..)
        .map(|i| format!("n{i:06}"))
        .filter(|n| !is_boundary(HashAlgo::Blake3, 0, n.as_bytes()))
        .take(count)
        .collect()
}

#[test]
fn chunking_matches_reference() {
    let mut cases: Vec<Vec<String>> = [129usize, 200, 1000, 5000, 20_000]
        .iter()
        .map(|&n| (0..n).map(|i| format!("file-{i:06}")).collect())
        .collect();
    let adversarial = adversarial_names(150);
    // Every leaf ends on a level-0 boundary that is also a level-1 boundary.
    let ends: Vec<&String> = adversarial
        .iter()
        .filter(|n| is_boundary(HashAlgo::Blake3, 0, n.as_bytes()))
        .collect();
    assert_eq!(ends.len(), 150);
    assert!(
        ends.iter()
            .all(|n| is_boundary(HashAlgo::Blake3, 1, n.as_bytes()))
    );
    cases.push(adversarial);
    cases.push(forced_names(3 * MAX_CHUNK + 7));
    let (_dir, store) = store();
    let writer = TreeWriter::new(&store).unwrap();
    for names in cases {
        let entries: Vec<Entry> = names.iter().map(|n| file(n, 1, 0o644)).collect();
        let built = writer
            .write_dir(entries.iter().cloned().map(Child::file).collect())
            .unwrap();
        assert_eq!(
            built.hash,
            reference_root(&entries),
            "{} entries",
            entries.len()
        );
    }
}

#[test]
fn update_at_inner_node_boundaries() {
    for names in [
        adversarial_names(150),
        (0..20_000).map(|i| format!("f{i:06}")).collect(),
    ] {
        let (_dir, store) = store();
        let writer = TreeWriter::new(&store).unwrap();
        let entries: BTreeMap<String, Entry> = names
            .iter()
            .map(|n| (n.clone(), file(n, 1, 0o644)))
            .collect();
        let base = writer
            .write_dir(entries.values().cloned().map(Child::file).collect())
            .unwrap();
        writer.commit().unwrap();

        // Last keys of the leaves and of the inner nodes.
        let reader = TreeReader::new(&store);
        let mut keys = Vec::new();
        let mut stack = vec![base.hash];
        while let Some(hash) = stack.pop() {
            if let Node::Inner(node) = reader.node(&hash).unwrap() {
                for child in node.children() {
                    keys.push(child.last.to_string());
                    if node.level() > 1 {
                        stack.push(child.hash);
                    }
                }
            }
        }
        assert!(keys.len() > 40);
        let writer = TreeWriter::new(&store).unwrap();
        for key in keys.iter().step_by(keys.len() / 20) {
            let after = format!("{key}~");
            let cases: [(&str, Option<Entry>); 3] = [
                (key, None),
                (key, Some(file(key, 2, 0o600))),
                (&after, Some(file(&after, 2, 0o644))),
            ];
            for (name, edit) in cases {
                let mut changes = ChangeSet::new();
                let mut expected = entries.clone();
                match edit {
                    None => {
                        changes.delete(name.as_bytes()).unwrap();
                        expected.remove(name);
                    }
                    Some(entry) => {
                        changes.put(name.as_bytes(), entry.clone()).unwrap();
                        expected.insert(name.to_string(), entry);
                    }
                }
                let updated = apply(&writer, &base.hash, &changes).unwrap();
                let rebuilt = writer
                    .write_dir(expected.into_values().map(Child::file).collect())
                    .unwrap();
                assert_eq!(updated, rebuilt, "{name}");
            }
        }
    }
}
