# merkleTrap object format (v1)

Byte-level specification of the objects in the content-addressed store.
Normative: the identity of an object is the hash of its bytes, so every
implementation must produce exactly these bytes.

## 0. Principles

* One valid encoding per value. Decoders reject every other form: non-minimal
  varints, palette out of order, non-maximal shared prefixes, trailing bytes,
  unknown bits. Tested property: if `decode(b)` succeeds, `encode(decode(b)) == b`.
* No generic serialization library (bincode, rkyv, protobuf). They guarantee
  neither canonical output nor long-term stability.
* Columnar nodes: metadata palette, front-coded names, delta-coded times,
  hashes packed at the end.

## 1. Primitives

| Name | Encoding |
|---|---|
| `u8` | 1 byte |
| `varint` | unsigned LEB128, at most 10 bytes, value ≤ `u64::MAX`, minimal (last byte is not `0x00` unless the value is 0) |
| `varint32` | `varint` with value ≤ `u32::MAX` |
| `zvarint` | `i64` zigzag-encoded (`(n << 1) ^ (n >> 63)`), then `varint` |
| `ovarint` | optional value: `0` = absent, else `varint(v + 1)`, `v ≤ u64::MAX - 1` |
| `hash` | 32 bytes |
| `bytes` | `varint` length, then the bytes |

All multi-byte integers are varints. There are no fixed-width fields.

## 2. Hashing

One algorithm per store: `blake3` (default) or `sha3-256`.

Objects (nodes, blobs, records) are hashed with domain separation:

* BLAKE3: `blake3::derive_key(context, bytes)`
* SHA3-256: `SHA3-256(u8 len(context) ‖ context ‖ bytes)`

| Domain | Context |
|---|---|
| DirLeaf | `merkletrap v1 dir-leaf` |
| DirNode | `merkletrap v1 dir-node` |
| Blob | `merkletrap v1 blob` |
| Chunk boundary | `merkletrap v1 chunk-boundary` |
| ShadowLeaf | `merkletrap v1 shadow-leaf` |
| ShadowNode | `merkletrap v1 shadow-node` |
| RootRecord | `merkletrap v1 root-record` |
| ChangeSet | `merkletrap v1 changeset` |
| Policy | `merkletrap v1 policy` |

The hash covers all bytes of the object, header included.

File content uses the plain hash, without domain, so it matches `b3sum` and
`sha3sum`. A content hash is never read as a node.

## 3. Header

```
u8 type      0x01 DirLeaf | 0x02 DirNode | 0x03 Blob | 0x10 ShadowLeaf | 0x20 RootRecord
             reserved: 0x11 ShadowNode
u8 version   0x01
```

## 4. Agg

Totals of the subtree below a node.

```
varint files   non-directory entries (files, symlinks, devices, fifos, sockets, errors)
varint dirs    directories
varint bytes   sum of regular file sizes
```

## 5. Meta (palette element)

```
varint fields   bitmap, unknown bits are an error
  bit 0 mode       varint32
  bit 1 uid        varint32
  bit 2 gid        varint32
  bit 3 flags      varint32   chflags (macOS), FS_IOC_GETFLAGS (Linux)
  bit 4 win_attrs  varint32   FILE_ATTRIBUTE_* (Windows)
  bit 5 acl        hash       Blob: macOS ACL or Windows security descriptor
  bit 6 xattrs     hash       Blob: XattrSet (on Linux also POSIX ACLs, SELinux, capabilities)
  bit 7 streams    hash       Blob: StreamSet (Windows alternate data streams)
present fields follow in bit order
```

## 6. DirLeaf (`0x01`)

```
header
agg
varint n                       entries, 0 = empty directory
-- if n > 0:
varint p                       palette size, 1 ≤ p ≤ n
Meta × p                       in order of first use, no duplicates
u8 has_base                    1 if any entry has an mtime, else 0
zvarint base_mtime             only if has_base = 1, the minimum mtime
-- columns, n values each:
u8      kind[n]
varint  meta_idx[n]            palette index
name[n]                        varint shared ‖ varint suffix_len (≥ 1) ‖ suffix
ovarint size[n]
ovarint mtime_delta[n]         mtime - base_mtime, nanoseconds
extra                          only for kinds that have one, in entry order
hash    hash[n']               only for kinds that have one, in entry order
-- end, no trailing bytes
```

`kind`: low nibble = type, bit `0x80` = content hashed (File only). Other bits are 0.

| Value | Type | extra | hash |
|---|---|---|---|
| 0 | File | | content hash if bit `0x80` |
| 1 | Dir | | subtree root (required) |
| 2 | Symlink | `bytes` target, 1..=65536 bytes | |
| 3 | BlockDev | `varint` rdev | |
| 4 | CharDev | `varint` rdev | |
| 5 | Fifo | | |
| 6 | Socket | | |
| 7 | Error | `varint32` OS error code | |

Names: raw OS bytes (WTF-8 on Windows), 1..=1024 bytes, no `0x00` or `/`, not
`.` or `..`, strictly increasing by bytes. `shared` is the exact length of the
common prefix with the previous name (0 for the first), the suffix is the rest.

Palette: scan entries in order, append every Meta not seen before. Every
palette element is used by at least one entry.

Decoder limit: `n ≤ 65536`.

## 7. DirNode (`0x02`)

Inner node of the prolly tree of a large directory.

```
header
varint32 level          ≥ 1, leaves are level 0
varint m                children, ≥ 1 (1 only for the last node of a level)
name[m]                 last key of each child, front-coded, strictly increasing
varint entries[m]       directory entries below each child (not recursive), ≥ 1
agg[m]                  totals of each child
hash[m]                 child hashes
```

Node totals and entry count are the saturating sums over the children and are
not stored. Per-child values let an update recompute totals and the directory
shape without reading unchanged children.

Chunk boundaries are checked at tree level, not per node.

## 8. Blob (`0x03`)

```
header
u8    kind      1 MacAcl | 2 WinSecurityDescriptor | 3 XattrSet | 4 StreamSet
bytes payload   not empty
```

`MacAcl` and `WinSecurityDescriptor` hold the bytes returned by the OS (native
external form, self-relative security descriptor). Linux POSIX ACLs are xattrs
(`system.posix_acl_*`) and live in the XattrSet.

XattrSet payload:

```
varint count, ≥ 1
per attribute, strictly increasing by name:
  bytes name, 1..=255 bytes
  u8    tag   0 = inline value | 1 = hash only
  tag 0: bytes value, 0..=4096 bytes
  tag 1: varint len (> 4096) ‖ hash (plain hash of the value)
```

StreamSet payload:

```
varint count, ≥ 1
per stream, strictly increasing by name:
  bytes  name, 1..=1024 bytes
  varint size
  hash   plain hash of the stream content
```

## 9. Directory chunking (prolly tree)

Fixed in v1. Changing them changes every root.

| Parameter | Value |
|---|---|
| `SMALL_DIR` | 128: a directory with at most 128 entries is one DirLeaf |
| `CHUNK_BITS` | 6: 64 entries per chunk on average |
| `MAX_CHUNK` | 1024: forced split |

`boundary(level, key)`: the low 6 bits of the first 8 bytes (little-endian) of
`H(ChunkBoundary, u32le(level) ‖ key)` are zero.

Leaves (level 0): entries in name order fill a chunk. The chunk closes after an
entry if `boundary(0, name)`, if it holds `MAX_CHUNK` entries, or if the entry
is the last one. Each chunk is a DirLeaf.

Inner levels (1, 2, …): items `(last key, hash, entries, agg)` of the level
below are grouped in order. A group closes after an item if it holds
`MAX_CHUNK` items, or if it holds at least 2 and `boundary(level, last key)`.
Items left at the end form the last group, even a single one. Each group is a
DirNode, children of a level-L node are always level L-1. Levels are added until
one item remains: its hash is the directory hash.

Only the last node of each level (the right edge) can be closed by the end of
the data. Every other node is closed by a boundary or by `MAX_CHUNK`, which lets
updates reuse whole unchanged subtrees.

Boundaries depend only on names. Changing an entry moves no boundary, and the
tree is a function of the set of entries.

## 10. Packs and indexes

Local storage format, not part of object hashes. Fixed-width little-endian
integers for direct mmap access. Checksum = plain hash with the store algorithm.

Pack `objects/packs/pack-<checksum>.pack`:

```
"MTPACK\0\x01"                8 bytes
record*                       varint length ‖ object bytes
u64 count                     records
checksum                      32 bytes, hash of all preceding bytes = pack id
```

Index `objects/packs/pack-<checksum>.idx`:

```
"MTIDX\0\0\x01"               8 bytes
pack checksum                 32 bytes
u64 count
u32 fanout[256]               fanout[b] = ids whose first byte is ≤ b
id[count]                     32 bytes each, sorted
u64 offset[count]             record position in the pack
checksum                      32 bytes, hash of all preceding bytes
```

Write order: pack to a temporary file, fsync, rename, fsync directory, then the
index the same way. On open for writing: `.tmp` files are removed, a pack
without index is reindexed if its checksum is valid, else renamed to
`.pack.corrupt`. Every object read is checked against its id.

Compression: none in v1. On `/usr` (55k entries) zlib-9 over whole packs saves
24% with content hashes (incompressible) and 53% with metadata only, on a few MB.

## 11. ShadowLeaf (`0x10`)

Stat cache of one scanned directory, not part of the tree hash. It lets the
next scan skip reading files that did not change. One ShadowLeaf covers a whole
directory, aligned by position with its entries in name order. Shadows form a
tree parallel to the directory tree.

```
header
hash dir                       tree hash of the directory described
varint n                       entries of that directory
-- if n > 0:
u8 has_base                    1 if any entry has a ctime, else 0
zvarint base_ctime             only if has_base = 1, the minimum ctime
zvarint ino_delta[n]           ino - previous ino (wrapping, first previous = 0), 0 = unknown
ovarint ctime_delta[n]         ctime - base_ctime, nanoseconds
-- always:
varint d                       subdirectories, d ≤ n
hash child[d]                  ShadowLeaf of each directory entry, in entry order
-- end, no trailing bytes
```

A shadow applies to a directory only if `dir` is its tree hash, `n` its entry
count and `d` its number of directory entries. Otherwise it is ignored.

A scan reuses the content hash of a regular file only if inode, ctime, size and
mtime are unchanged and the ctime is more than 2 s older than the start of the
previous scan (a change in the same clock tick would otherwise go unnoticed).
Extended attributes are reused under the same condition on inode and ctime.
Without a ctime (Windows) files are always hashed.

The shadow is a cache: deleting it costs a full read on the next scan. A
writer of the store can forge it to hide a content change from incremental
scans, `scan --full` does not use it.

## 12. RootRecord (`0x20`)

The state of a target after one scan. Records of a target form a hash chain.

```
header
bytes target         target name, UTF-8, 1..=4096 bytes, default "host:/path"
varint seq           0 for the first record of the target
hash prev            only if seq > 0, id of record seq - 1
zvarint time         start of the scan, nanoseconds since the Unix epoch
u8 algo              1 blake3 | 2 sha3-256, hash of the store
hash tree            tree of the target
bytes host           host that ran the scan, UTF-8, 0..=255 bytes
u8 mode              0 full | 1 incremental (shadow used)
u8 options           bit 0 content hashed, bit 1 xattrs, bit 2 cross filesystems
varint count         excluded paths, ≤ 4096
bytes exclude[count] raw canonical paths, 1..=4096 bytes, strictly increasing
u8 agent             0 local scan | 1 remote scan, followed by:
  bytes version      version of the agent, UTF-8, 1..=64 bytes
  hash binary        plain hash of the agent executable (algo), as it reported it
```

Options are fixed by the first record of a target. The agent fields show which
program read the host. They are reported by the agent itself: a replaced
agent can report the old ones.

A checkpoint is an OpenPGP v6 detached signature (RFC 9580) over the encoded
record, type binary, by a post-quantum key (RFC 9980: ML-DSA-65+Ed25519 by
default, ML-DSA-87+Ed448, SLH-DSA). Through `prev` it covers the whole chain
before it. Any OpenPGP v6 implementation with RFC 9980 can check it, for
example `pqp --verify record.sig record.bin`.

## 13. Store files

Besides `objects/`, all text files are line based, first line = format.

`keys/public.asc`: the store key, armored. Every signature must match it.
`verify --expect-key` checks its fingerprint against one known out of band.
`keys/secret.asc`: optional, the armored secret key, passphrase protected.

`targets/<id>/`, `<id>` = first 32 hex digits of the plain hash of
`"merkletrap target\0" ‖ name`:

```
target                 merkletrap-target 1
                       name <target name>
head                   merkletrap-head 1
                       record <hex id of the last record>
                       seq <n>
sigs/<seq>.sig         binary detached signature, seq as 20 decimal digits
```

`cache/` holds files that only speed things up and can be deleted at any time.
`cache/shadow-<hash>`, `<hash>` = plain hash of `"merkletrap shadow\0" ‖ name`:

```
merkletrap-shadow 1
target <target name, informative>
tree <hex>                tree the shadow describes
shadow <hex>              root ShadowLeaf
```

The shadow is used only if `tree` is the tree of the last record.

## 14. Agent protocol

`merkletrap scan [USER@]HOST:/PATH` runs `ssh [USER@]HOST sudo -n merkletrap agent`
(`--ssh`, `--remote-bin`, `--no-sudo` without `sudo -n`) and talks to it over stdin and stdout. The agent keeps
no state. Frames: u32 little-endian payload length (≤ 1 GiB), payload. Integers
as in §1, `opt` = u8 0 (absent) or 1 followed by the value.

The first frame in each direction is the raw text `merkletrap agent 2`. A
different text means an incompatible version.

Local to agent, all sent before reading:

```
1 Request     bytes root (absolute), u8 algo, u8 flags (bit 0 content, bit 1 xattrs,
              bit 2 cross filesystems), varint n, bytes exclude[n] (absolute)
2 Hints       bytes dir (relative, "" = root), varint n, then n times:
              bytes name, varint ino, zvarint ctime, opt varint size, opt zvarint mtime
3 EndHints
```

Hints are what the previous scan saw of entries whose ctime is more than 2 s
older than its start (§11). Size and mtime only for files with a content hash.

Agent to local:

```
10 Start      bytes canonical root, zvarint start time (agent clock), bytes host name,
              bytes agent version, hash of the agent executable (/proc/self/exe, algo)
11 Dir        bytes dir (relative), varint n, entry[n]
12 DirError   bytes dir, varint OS error code (the directory cannot be listed)
13 Done
14 Fatal      bytes message
```

Every listed directory gets one Dir or DirError, in any order, the walk is
parallel. Entry:

```
bytes name
u8 kind              0 file | 1 dir | 2 symlink + bytes target | 3 block + varint rdev
                     | 4 char + varint rdev | 5 fifo | 6 socket | 7 error + varint code
opt varint mode, uid, gid, flags, win_attrs
opt varint size, opt zvarint mtime
varint ino, opt zvarint ctime
u8 xattrs            0 none | 1 unchanged | 2 + bytes (encoded Blob XattrSet, §8)
u8 content           0 not hashed | 1 unchanged | 2 + hash | 3 + varint OS error code
```

The agent writes no file and reads only its stdin. Run as root through sudo,
it should be the only command allowed: `NOPASSWD: /usr/local/bin/merkletrap agent`
in sudoers, with the argument, never merkletrap with any arguments. Files are
opened without following links or blocking, and must still be the regular file
seen by lstat (ESTALE otherwise). Directories are opened below the root with
no link in any component (openat2 RESOLVE_NO_SYMLINKS). Kernel and automount
filesystems (proc, sysfs, debugfs, cgroup, autofs and the like) are never entered.

The agent runs on Linux only, elsewhere it answers its version and a Fatal.
It restricts itself before reading its request. Run as root it
becomes user nobody with only CAP_DAC_READ_SEARCH (read every file and
directory), in every capability set. Landlock then forbids writes, file
creation, execution and, where the kernel supports it, TCP and signals outside.
Without CAP_SYS_ADMIN the kernel does not list `trusted.*` extended attributes,
so they are not recorded by a remote scan.

"Unchanged" is allowed only where a hint matches: same inode and ctime for
xattrs, and same size and mtime too for content. The local side checks it and
stops the scan otherwise. An agent on a compromised host can still report a
false state, as any agent can.

## 15. Later objects

ShadowNode: chunked shadow of very large directories.
