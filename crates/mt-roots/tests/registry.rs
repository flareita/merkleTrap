// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

use mt_cas::{Mode, Store};
use mt_core::{Agg, DirLeaf, Hash, HashAlgo, Object, RootRecord, ScanMode, ScanOptions};
use mt_roots::Registry;
use mt_sign::{SecretKey, Suite};

const TARGET: &str = "host:/etc";

fn store() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    Store::init(&path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&path, Mode::Write).unwrap();
    (dir, store)
}

fn tree(store: &Store) -> Hash {
    let mut writer = store.writer().unwrap();
    let leaf = DirLeaf::new(Agg::default(), Vec::new()).unwrap();
    writer.put(&leaf).unwrap();
    writer.commit().unwrap();
    leaf.id(store.algo())
}

/// Append one record to the target and return its hash.
fn append(registry: &Registry<'_>, time: i64) -> Hash {
    let store = registry.store();
    let head = registry.head(TARGET).unwrap();
    let record = RootRecord {
        target: TARGET.into(),
        seq: head.as_ref().map_or(0, |h| h.record.seq + 1),
        prev: head.map(|h| h.hash),
        time,
        algo: store.algo(),
        tree: tree(store),
        host: "host".into(),
        mode: ScanMode::Full,
        options: ScanOptions::default(),
        agent: None,
    };
    let mut writer = store.writer().unwrap();
    writer.put(&record).unwrap();
    writer.commit().unwrap();
    let hash = record.id(store.algo());
    registry.advance(&hash).unwrap();
    hash
}

fn sign(registry: &Registry<'_>, key: &SecretKey, seq: u64) {
    let chain = registry.chain(TARGET).unwrap();
    let signature = key
        .sign(None, &chain[seq as usize].record.encode())
        .unwrap();
    registry.add_signature(TARGET, seq, &signature).unwrap();
}

#[test]
fn chain_and_checkpoints() {
    let (_dir, store) = store();
    let registry = Registry::new(&store);
    assert!(registry.head(TARGET).unwrap().is_none());
    let hashes: Vec<Hash> = (0..4).map(|i| append(&registry, i)).collect();
    assert_eq!(registry.targets().unwrap(), [TARGET]);
    let chain = registry.chain(TARGET).unwrap();
    assert_eq!(chain.len(), 4);
    assert_eq!(chain.iter().map(|h| h.hash).collect::<Vec<_>>(), hashes);

    // A record that does not follow the head is refused.
    assert!(registry.advance(&hashes[1]).is_err());

    let key = SecretKey::generate("t", Suite::default(), None).unwrap();
    registry.set_key(&key.public(), Some(&key), false).unwrap();
    sign(&registry, &key, 2);
    let report = registry
        .verify(TARGET, Some(&key.public().fingerprint()))
        .unwrap();
    assert!(report.problems.is_empty(), "{:?}", report.problems);
    assert_eq!(report.signed, [2]);
    assert_eq!(report.unsigned(), 1);

    // Signatures of another key or of another record are refused.
    let other = SecretKey::generate("o", Suite::default(), None).unwrap();
    let foreign = other.sign(None, &chain[3].record.encode()).unwrap();
    assert!(registry.add_signature(TARGET, 3, &foreign).is_err());
    let wrong = key.sign(None, &chain[1].record.encode()).unwrap();
    assert!(registry.add_signature(TARGET, 3, &wrong).is_err());

    // A different key cannot replace the store key by accident.
    assert!(registry.set_key(&other.public(), None, false).is_err());
    // The user's expected fingerprint catches a replaced key.
    let report = registry
        .verify(TARGET, Some(&other.public().fingerprint()))
        .unwrap();
    assert!(!report.problems.is_empty());
}

#[test]
fn tampering_is_reported() {
    let (dir, store) = store();
    let registry = Registry::new(&store);
    let key = SecretKey::generate("t", Suite::default(), None).unwrap();
    registry.set_key(&key.public(), Some(&key), false).unwrap();
    let hashes: Vec<Hash> = (0..3).map(|i| append(&registry, i)).collect();
    sign(&registry, &key, 2);

    // Roll the head back to record 1: the signature of record 2 gives it away.
    let target_dir = store
        .list_files("targets")
        .unwrap()
        .pop()
        .map(|d| dir.path().join("store/targets").join(d))
        .unwrap();
    std::fs::write(
        target_dir.join("head"),
        format!("merkletrap-head 1\nrecord {}\nseq 1\n", hashes[1]),
    )
    .unwrap();
    let report = registry.verify(TARGET, None).unwrap();
    assert!(
        report.problems.iter().any(|p| p.contains("cut short")),
        "{:?}",
        report.problems
    );

    // A forged signature file.
    std::fs::write(target_dir.join("sigs/00000000000000000001.sig"), b"junk").unwrap();
    let report = registry.verify(TARGET, None).unwrap();
    assert!(report.problems.iter().any(|p| p.starts_with("record 1")));

    // A head pointing to a record whose chain is broken.
    let forged = RootRecord {
        target: TARGET.into(),
        seq: 5,
        prev: Some(hashes[1]),
        time: 9,
        algo: store.algo(),
        tree: tree(&store),
        host: String::new(),
        mode: ScanMode::Full,
        options: ScanOptions::default(),
        agent: None,
    };
    let mut writer = store.writer().unwrap();
    writer.put(&forged).unwrap();
    writer.commit().unwrap();
    std::fs::write(
        target_dir.join("head"),
        format!(
            "merkletrap-head 1\nrecord {}\nseq 5\n",
            forged.id(store.algo())
        ),
    )
    .unwrap();
    let report = registry.verify(TARGET, None).unwrap();
    assert!(report.problems.iter().any(|p| p.contains("broken chain")));
}
