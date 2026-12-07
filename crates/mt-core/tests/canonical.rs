// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Property tests: every valid object round-trips, and the encoding is
//! canonical: whenever (possibly corrupted) bytes decode, they re-encode to
//! exactly the same bytes.

use std::collections::BTreeMap;

use mt_core::*;
use proptest::prelude::*;

fn hash() -> impl Strategy<Value = Hash> {
    any::<[u8; 32]>().prop_map(Hash)
}

/// Names from a small alphabet, so that prefixes are often shared.
fn name() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(prop::sample::select(b"ab.x_\xff".to_vec()), 1..8)
        .prop_filter("dot names", |name| name != b"." && name != b"..")
}

fn meta() -> impl Strategy<Value = Meta> {
    let number = || prop::option::of(any::<u32>());
    let reference = || prop::option::of(hash());
    let arbitrary = (
        (number(), number(), number(), number(), number()),
        (reference(), reference(), reference()),
    )
        .prop_map(
            |((mode, uid, gid, flags, win_attrs), (acl, xattrs, streams))| Meta {
                mode,
                uid,
                gid,
                flags,
                win_attrs,
                acl,
                xattrs,
                streams,
            },
        );
    let common = |mode| Meta {
        mode: Some(mode),
        uid: Some(1000),
        gid: Some(1000),
        ..Meta::default()
    };
    // Mostly repeated values, as in real directories, to exercise the palette.
    prop_oneof![
        3 => Just(common(0o100644)),
        2 => Just(common(0o40755)),
        2 => arbitrary,
    ]
}

fn kind() -> impl Strategy<Value = EntryKind> {
    prop_oneof![
        prop::option::of(hash()).prop_map(|content| EntryKind::File { content }),
        hash().prop_map(|tree| EntryKind::Dir { tree }),
        prop::collection::vec(any::<u8>(), 1..24).prop_map(|target| EntryKind::Symlink { target }),
        any::<u64>().prop_map(|rdev| EntryKind::BlockDev { rdev }),
        any::<u64>().prop_map(|rdev| EntryKind::CharDev { rdev }),
        Just(EntryKind::Fifo),
        Just(EntryKind::Socket),
        any::<u32>().prop_map(|code| EntryKind::Error { code }),
    ]
}

fn mtime() -> impl Strategy<Value = Option<i64>> {
    prop_oneof![
        prop::option::of(1_600_000_000_000_000_000i64..1_700_000_000_000_000_000),
        prop::option::of((i64::MIN + 1)..=i64::MAX),
    ]
}

fn leaf() -> impl Strategy<Value = DirLeaf> {
    let entry = (
        name(),
        kind(),
        meta(),
        prop::option::of(0..u64::MAX),
        mtime(),
    );
    (
        prop::collection::vec(entry, 0..40),
        any::<(u64, u64, u64)>(),
    )
        .prop_map(|(entries, (files, dirs, bytes))| {
            let entries: BTreeMap<_, _> = entries
                .into_iter()
                .map(|(name, kind, meta, size, mtime)| (name, (kind, meta, size, mtime)))
                .collect();
            let agg = if entries.is_empty() {
                Agg::default()
            } else {
                Agg { files, dirs, bytes }
            };
            let entries = entries
                .into_iter()
                .map(|(name, (kind, meta, size, mtime))| Entry {
                    name: Name::new(name).unwrap(),
                    kind,
                    meta,
                    size,
                    mtime,
                })
                .collect();
            DirLeaf::new(agg, entries).unwrap()
        })
}

fn node() -> impl Strategy<Value = DirNode> {
    (
        prop::collection::btree_map(
            name(),
            (hash(), 1..u64::MAX, any::<(u64, u64, u64)>()),
            1..20,
        ),
        1u32..5,
    )
        .prop_map(|(children, level)| {
            let children = children
                .into_iter()
                .map(|(name, (hash, entries, (files, dirs, bytes)))| ChildRef {
                    last: Name::new(name).unwrap(),
                    hash,
                    entries,
                    agg: Agg { files, dirs, bytes },
                })
                .collect();
            DirNode::new(level, children).unwrap()
        })
}

fn blob() -> impl Strategy<Value = Blob> {
    let value = prop_oneof![
        prop::collection::vec(any::<u8>(), 0..16).prop_map(XattrValue::Inline),
        (4097u64..1 << 40, hash()).prop_map(|(len, hash)| XattrValue::Hashed { len, hash }),
    ];
    let xattrs = prop::collection::btree_map(name(), value, 1..8).prop_map(|items| {
        Blob::Xattrs(
            XattrSet::new(
                items
                    .into_iter()
                    .map(|(name, value)| Xattr { name, value })
                    .collect(),
            )
            .unwrap(),
        )
    });
    let streams =
        prop::collection::btree_map(name(), (any::<u64>(), hash()), 1..6).prop_map(|items| {
            Blob::Streams(
                StreamSet::new(
                    items
                        .into_iter()
                        .map(|(name, (size, hash))| Stream { name, size, hash })
                        .collect(),
                )
                .unwrap(),
            )
        });
    let raw =
        prop::collection::vec(any::<u8>(), 1..64).prop_map(|bytes| RawBytes::new(bytes).unwrap());
    prop_oneof![
        xattrs,
        streams,
        raw.clone().prop_map(Blob::MacAcl),
        raw.prop_map(Blob::WinSecurityDescriptor),
    ]
}

#[derive(Clone, Debug)]
enum Mutation {
    Set(usize, u8),
    Xor(usize, u8),
    Insert(usize, u8),
    Remove(usize),
    Truncate(usize),
}

fn shadow() -> impl Strategy<Value = ShadowLeaf> {
    let stamp = (
        prop_oneof![Just(0u64), 1000u64..1100, any::<u64>()],
        prop::option::of(prop_oneof![
            1_000_000_000i64..1_000_000_100,
            (i64::MIN + 1)..=i64::MAX
        ]),
    )
        .prop_map(|(ino, ctime)| Stamp { ino, ctime });
    (
        hash(),
        prop::collection::vec(stamp, 0..20),
        prop::collection::vec(hash(), 0..4),
    )
        .prop_map(|(dir, stamps, mut children)| {
            children.truncate(stamps.len());
            ShadowLeaf::new(dir, stamps, children).unwrap()
        })
}

fn record() -> impl Strategy<Value = RootRecord> {
    let text = || prop::collection::vec(prop::sample::select(vec!['a', '/', ':', 'é']), 0..12);
    (
        (
            text(),
            prop_oneof![Just(0u64), any::<u64>()],
            hash(),
            any::<i64>(),
            hash(),
        ),
        (text(), any::<bool>(), any::<[bool; 3]>()),
        prop::collection::vec(prop::collection::vec(any::<u8>(), 1..6), 0..4),
        prop::option::of((text(), hash())),
    )
        .prop_map(
            |((target, seq, prev, time, tree), (host, full, flags), exclude, agent)| {
                let target: String = target.into_iter().collect();
                RootRecord {
                    target: if target.is_empty() {
                        "t".into()
                    } else {
                        target
                    },
                    seq,
                    prev: (seq > 0).then_some(prev),
                    time,
                    algo: if flags[0] {
                        HashAlgo::Blake3
                    } else {
                        HashAlgo::Sha3_256
                    },
                    tree,
                    host: host.into_iter().collect(),
                    mode: if full {
                        ScanMode::Full
                    } else {
                        ScanMode::Incremental
                    },
                    options: ScanOptions {
                        content: flags[0],
                        xattrs: flags[1],
                        cross_fs: flags[2],
                        exclude,
                    }
                    .normalized(),
                    agent: agent.map(|(version, binary)| {
                        let version: String = version.into_iter().collect();
                        AgentId {
                            version: if version.is_empty() {
                                "v".into()
                            } else {
                                version
                            },
                            binary,
                        }
                    }),
                }
            },
        )
}

fn mutations() -> impl Strategy<Value = Vec<Mutation>> {
    let one = prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(at, byte)| Mutation::Set(at, byte)),
        (any::<usize>(), 1..=255u8).prop_map(|(at, bits)| Mutation::Xor(at, bits)),
        (any::<usize>(), any::<u8>()).prop_map(|(at, byte)| Mutation::Insert(at, byte)),
        any::<usize>().prop_map(Mutation::Remove),
        any::<usize>().prop_map(Mutation::Truncate),
    ];
    prop::collection::vec(one, 1..4)
}

fn mutate(mut bytes: Vec<u8>, mutations: &[Mutation]) -> Vec<u8> {
    for mutation in mutations {
        let len = bytes.len();
        match *mutation {
            Mutation::Set(at, byte) if len > 0 => bytes[at % len] = byte,
            Mutation::Xor(at, bits) if len > 0 => bytes[at % len] ^= bits,
            Mutation::Insert(at, byte) => bytes.insert(at % (len + 1), byte),
            Mutation::Remove(at) if len > 0 => {
                bytes.remove(at % len);
            }
            Mutation::Truncate(at) => bytes.truncate(at % (len + 1)),
            _ => {}
        }
    }
    bytes
}

fn check_canonical<T: Object + PartialEq + std::fmt::Debug>(object: &T, mutations: &[Mutation]) {
    let encoded = object.encode();
    let decoded = T::decode(&encoded).expect("valid object decodes");
    assert_eq!(&decoded, object);
    assert_eq!(decoded.encode(), encoded);

    let corrupted = mutate(encoded, mutations);
    if let Ok(other) = T::decode(&corrupted) {
        assert_eq!(other.encode(), corrupted, "decoded bytes are not canonical");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn leaf_canonical(leaf in leaf(), mutations in mutations()) {
        check_canonical(&leaf, &mutations);
    }

    #[test]
    fn node_canonical(node in node(), mutations in mutations()) {
        check_canonical(&node, &mutations);
    }

    #[test]
    fn blob_canonical(blob in blob(), mutations in mutations()) {
        check_canonical(&blob, &mutations);
    }

    #[test]
    fn shadow_canonical(shadow in shadow(), mutations in mutations()) {
        check_canonical(&shadow, &mutations);
    }

    #[test]
    fn record_canonical(record in record(), mutations in mutations()) {
        check_canonical(&record, &mutations);
    }

    #[test]
    fn decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let decoded = [
            DirLeaf::decode(&bytes).map(|o| o.encode()),
            DirNode::decode(&bytes).map(|o| o.encode()),
            Blob::decode(&bytes).map(|o| o.encode()),
            ShadowLeaf::decode(&bytes).map(|o| o.encode()),
            RootRecord::decode(&bytes).map(|o| o.encode()),
        ];
        for encoded in decoded.into_iter().flatten() {
            prop_assert_eq!(encoded, bytes.clone());
        }
    }
}
