// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Byte-exact checks against FORMAT.md, and frozen object ids.
//! If a test here fails, the on-disk format changed: that needs a new format version.

use mt_core::*;

fn hash_of(byte: u8) -> Hash {
    Hash([byte; 32])
}

fn unix_meta(mode: u32) -> Meta {
    Meta {
        mode: Some(mode),
        uid: Some(0),
        gid: Some(0),
        ..Meta::default()
    }
}

fn sample_leaf() -> DirLeaf {
    DirLeaf::new(
        Agg {
            files: 2,
            dirs: 1,
            bytes: 5,
        },
        vec![
            Entry {
                name: Name::try_from("a").unwrap(),
                kind: EntryKind::File {
                    content: Some(hash_of(0x11)),
                },
                meta: unix_meta(0o100644),
                size: Some(5),
                mtime: Some(1000),
            },
            Entry {
                name: Name::try_from("ab").unwrap(),
                kind: EntryKind::Symlink {
                    target: b"a".to_vec(),
                },
                meta: unix_meta(0o120777),
                size: None,
                mtime: Some(1500),
            },
            Entry {
                name: Name::try_from("b").unwrap(),
                kind: EntryKind::Dir {
                    tree: hash_of(0x22),
                },
                meta: unix_meta(0o40755),
                size: None,
                mtime: None,
            },
        ],
    )
    .unwrap()
}

/// The sample leaf, encoded by hand from FORMAT.md §6.
fn sample_leaf_bytes() -> Vec<u8> {
    let mut bytes = vec![
        0x01, 0x01, // DirLeaf, version 1
        0x02, 0x01, 0x05, // agg: files 2, dirs 1, bytes 5
        0x03, // n
        0x03, // palette size
        0x07, 0xa4, 0x83, 0x02, 0x00, 0x00, // mode 0o100644, uid 0, gid 0
        0x07, 0xff, 0xc3, 0x02, 0x00, 0x00, // mode 0o120777
        0x07, 0xed, 0x83, 0x01, 0x00, 0x00, // mode 0o40755
        0x01, 0xd0, 0x0f, // base mtime 1000 (zigzag 2000)
        0x80, 0x02, 0x01, // kinds: hashed file, symlink, dir
        0x00, 0x01, 0x02, // palette indexes
        0x00, 0x01, b'a', // "a"
        0x01, 0x01, b'b', // "ab" = "a" + "b"
        0x00, 0x01, b'b', // "b"
        0x06, 0x00, 0x00, // sizes: 5, none, none
        0x01, 0xf5, 0x03, 0x00, // mtime deltas: 0, 500, none
        0x01, b'a', // symlink target
    ];
    bytes.extend([0x11; 32]);
    bytes.extend([0x22; 32]);
    bytes
}

#[test]
fn dir_leaf_matches_spec() {
    let leaf = sample_leaf();
    assert_eq!(leaf.encode(), sample_leaf_bytes());
    assert_eq!(DirLeaf::decode(&sample_leaf_bytes()).unwrap(), leaf);
    assert_eq!(
        peek_type(&sample_leaf_bytes()).unwrap(),
        ObjectType::DirLeaf
    );
}

#[test]
fn dir_leaf_rejects_non_minimal_mtime_base() {
    // Base 999 instead of 1000, deltas shifted by one: same times, other bytes.
    let mut bytes = sample_leaf_bytes();
    let at = 25;
    assert_eq!(&bytes[at..at + 3], [0x01, 0xd0, 0x0f]);
    bytes.splice(at + 1..at + 3, [0xce, 0x0f]);
    let deltas = 46;
    assert_eq!(&bytes[deltas..deltas + 4], [0x01, 0xf5, 0x03, 0x00]);
    bytes.splice(deltas..deltas + 3, [0x02, 0xf6, 0x03]);
    assert_eq!(
        DirLeaf::decode(&bytes),
        Err(Error::NonCanonical("mtime base is not the minimum"))
    );
}

#[test]
fn dir_leaf_rejects_palette_out_of_order() {
    let mut bytes = sample_leaf_bytes();
    let indexes = 31;
    assert_eq!(&bytes[indexes..indexes + 3], [0x00, 0x01, 0x02]);
    bytes[indexes] = 0x01;
    bytes[indexes + 1] = 0x00;
    assert_eq!(
        DirLeaf::decode(&bytes),
        Err(Error::NonCanonical("palette is not in order of first use"))
    );
}

#[test]
fn dir_leaf_rejects_trailing_and_truncated() {
    let mut bytes = sample_leaf_bytes();
    bytes.push(0);
    assert_eq!(DirLeaf::decode(&bytes), Err(Error::TrailingBytes(1)));
    let bytes = sample_leaf_bytes();
    assert_eq!(
        DirLeaf::decode(&bytes[..bytes.len() - 1]),
        Err(Error::Truncated)
    );
}

#[test]
fn wrong_type_and_version() {
    let bytes = sample_leaf_bytes();
    assert_eq!(
        DirNode::decode(&bytes),
        Err(Error::WrongType {
            expected: ObjectType::DirNode,
            found: ObjectType::DirLeaf
        })
    );
    let mut bytes = bytes;
    bytes[1] = 2;
    assert_eq!(DirLeaf::decode(&bytes), Err(Error::UnsupportedVersion(2)));
}

#[test]
fn empty_leaf() {
    let leaf = DirLeaf::new(Agg::default(), Vec::new()).unwrap();
    assert_eq!(leaf.encode(), [0x01, 0x01, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(DirLeaf::decode(&leaf.encode()).unwrap(), leaf);
    assert!(DirLeaf::decode(&[0x01, 0x01, 0x01, 0x00, 0x00, 0x00]).is_err());
}

#[test]
fn leaf_construction_rules() {
    let mut entries = sample_leaf().into_entries();
    entries.swap(0, 1);
    assert!(DirLeaf::new(Agg::default(), entries).is_err());
    for bad in ["", ".", "..", "a/b", "a\0b"] {
        assert!(Name::new(bad.as_bytes()).is_err(), "{bad:?}");
    }
    assert!(Name::new(vec![b'x'; Name::MAX_LEN + 1]).is_err());
}

fn sample_node() -> DirNode {
    let child = |name: &str, byte: u8, files: u64| ChildRef {
        last: Name::try_from(name).unwrap(),
        hash: hash_of(byte),
        entries: files + 1,
        agg: Agg {
            files,
            dirs: 1,
            bytes: 2048,
        },
    };
    DirNode::new(
        1,
        vec![child("libfoo.so.1", 0x33, 4), child("libfoo.so.2", 0x44, 6)],
    )
    .unwrap()
}

#[test]
fn dir_node_matches_spec() {
    let mut expected = vec![0x02, 0x01, 0x01, 0x02];
    expected.extend([0x00, 0x0b]);
    expected.extend(b"libfoo.so.1");
    expected.extend([0x0a, 0x01, b'2']);
    expected.extend([0x05, 0x07]); // entries
    expected.extend([0x04, 0x01, 0x80, 0x10]); // files 4, dirs 1, bytes 2048
    expected.extend([0x06, 0x01, 0x80, 0x10]);
    expected.extend([0x33; 32]);
    expected.extend([0x44; 32]);
    let node = sample_node();
    assert_eq!(node.encode(), expected);
    assert_eq!(DirNode::decode(&expected).unwrap(), node);
    assert_eq!(
        node.agg(),
        Agg {
            files: 10,
            dirs: 2,
            bytes: 4096
        }
    );
}

fn sample_blob() -> Blob {
    Blob::Xattrs(
        XattrSet::new(vec![
            Xattr {
                name: b"user.tag".to_vec(),
                value: XattrValue::Inline(b"x".to_vec()),
            },
            Xattr {
                name: b"security.selinux".to_vec(),
                value: XattrValue::Hashed {
                    len: 5000,
                    hash: hash_of(0x55),
                },
            },
        ])
        .unwrap(),
    )
}

#[test]
fn blob_round_trip_and_sorting() {
    let blob = sample_blob();
    let Blob::Xattrs(set) = &blob else {
        unreachable!()
    };
    assert_eq!(set.items()[0].name, b"security.selinux");
    assert_eq!(Blob::decode(&blob.encode()).unwrap(), blob);
    assert!(
        XattrSet::new(vec![Xattr {
            name: b"a".to_vec(),
            value: XattrValue::Hashed {
                len: 10,
                hash: hash_of(0)
            },
        }])
        .is_err()
    );
}

#[test]
fn content_hash_is_plain() {
    assert_eq!(
        HashAlgo::Blake3.content(b"abc").to_hex(),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
    assert_eq!(
        HashAlgo::Sha3_256.content(b"abc").to_hex(),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    let mut hasher = HashAlgo::Blake3.content_hasher();
    hasher.update(b"a");
    hasher.update(b"bc");
    assert_eq!(hasher.finalize(), HashAlgo::Blake3.content(b"abc"));
}

#[test]
fn domains_separate() {
    for algo in [HashAlgo::Blake3, HashAlgo::Sha3_256] {
        let data = sample_leaf_bytes();
        let leaf = algo.digest(Domain::DirLeaf, &data);
        assert_ne!(leaf, algo.digest(Domain::DirNode, &data));
        assert_ne!(leaf, algo.content(&data));
    }
}

#[test]
fn hex_round_trip() {
    let hash = HashAlgo::Blake3.content(b"abc");
    assert_eq!(Hash::from_hex(&hash.to_hex()), Some(hash));
    assert_eq!(hash.to_hex().to_uppercase().parse::<Hash>().unwrap(), hash);
    assert!("xyz".parse::<Hash>().is_err());
}

fn sample_shadow() -> ShadowLeaf {
    let stamps = vec![
        Stamp {
            ino: 100,
            ctime: Some(1_000),
        },
        Stamp {
            ino: 98,
            ctime: None,
        },
        Stamp {
            ino: 0,
            ctime: Some(1_200),
        },
    ];
    ShadowLeaf::new(hash_of(9), stamps, vec![hash_of(7)]).unwrap()
}

#[test]
fn shadow_leaf_matches_spec() {
    let mut expected = vec![0x10, 0x01];
    expected.extend([9u8; 32]);
    expected.extend([
        0x03, // entries
        0x01, 0xd0, 0x0f, // ctime base 1000
        0xc8, 0x01, 0x03, 0xc3, 0x01, // ino deltas +100, -2, -98
        0x01, 0x00, 0xc9, 0x01, // ctime deltas 0, none, 200
        0x01, // subdirectories
    ]);
    expected.extend([7u8; 32]);
    let shadow = sample_shadow();
    assert_eq!(shadow.encode(), expected);
    assert_eq!(ShadowLeaf::decode(&expected).unwrap(), shadow);

    let empty = ShadowLeaf::new(hash_of(9), Vec::new(), Vec::new()).unwrap();
    let mut bytes = vec![0x10, 0x01];
    bytes.extend([9u8; 32]);
    bytes.extend([0x00, 0x00]);
    assert_eq!(empty.encode(), bytes);
    assert!(ShadowLeaf::new(hash_of(9), Vec::new(), vec![hash_of(1)]).is_err());
}

fn sample_record() -> RootRecord {
    RootRecord {
        target: "h:/e".into(),
        seq: 1,
        prev: Some(hash_of(5)),
        time: -1,
        algo: HashAlgo::Blake3,
        tree: hash_of(6),
        host: "h".into(),
        mode: ScanMode::Incremental,
        options: ScanOptions {
            content: true,
            xattrs: true,
            cross_fs: false,
            exclude: vec![b"/e/x".to_vec()],
        },
        agent: Some(AgentId {
            version: "1.0".into(),
            binary: hash_of(7),
        }),
    }
}

#[test]
fn root_record_matches_spec() {
    let mut expected = vec![0x20, 0x01, 0x04];
    expected.extend(b"h:/e");
    expected.push(0x01); // seq
    expected.extend([5u8; 32]);
    expected.extend([0x01, 0x01]); // time -1, blake3
    expected.extend([6u8; 32]);
    expected.extend([0x01, b'h', 0x01, 0x03, 0x01, 0x04]); // host, incremental, flags, 1 exclude
    expected.extend(b"/e/x");
    expected.extend([0x01, 0x03]); // agent present, version
    expected.extend(b"1.0");
    expected.extend([7u8; 32]);
    let record = sample_record();
    assert_eq!(record.encode(), expected);
    assert_eq!(RootRecord::decode(&expected).unwrap(), record);

    let first = RootRecord {
        seq: 0,
        prev: None,
        ..sample_record()
    };
    assert_eq!(RootRecord::decode(&first.encode()).unwrap(), first);
    let local = RootRecord {
        agent: None,
        ..sample_record()
    };
    let encoded = local.encode();
    assert_eq!(encoded.last(), Some(&0x00), "no agent");
    assert_eq!(RootRecord::decode(&encoded).unwrap(), local);
    let mut empty_version = sample_record();
    empty_version.agent.as_mut().unwrap().version.clear();
    assert!(empty_version.validate().is_err());
    let mut broken = sample_record();
    broken.prev = None;
    assert!(broken.validate().is_err());
}

/// Frozen ids: they change only if the format or the domains change.
#[test]
fn golden_ids() {
    let cases = [
        (
            sample_leaf().id(HashAlgo::Blake3),
            "b1f7c8517b4b06e216a444b6675c7db3ae97506563beb421266ddeb695f83c0b",
        ),
        (
            sample_leaf().id(HashAlgo::Sha3_256),
            "d22150d889b4dcb5036ae1f3ee408d5571ddbf22205b3d80c0bb4b91d5f88f82",
        ),
        (
            sample_node().id(HashAlgo::Blake3),
            "1304e897de3fe440fdf9369edf6427227219716bdc8595842224164a7062168a",
        ),
        (
            sample_blob().id(HashAlgo::Blake3),
            "6d0b82677e7dd7404659ecea201f0151c15776a40d94731a51463b28f3043c51",
        ),
        (
            sample_record().id(HashAlgo::Blake3),
            "0afaa3b9e31efdd8720d62ef4068f71bb206f0638293c14461cba04fc6470d75",
        ),
        (
            sample_shadow().id(HashAlgo::Blake3),
            "f743da92c440cb824260963c02506b2dad8903eb1271a4e8b61361589aa78d57",
        ),
    ];
    for (id, expected) in cases {
        assert_eq!(id.to_hex(), expected);
    }
}
