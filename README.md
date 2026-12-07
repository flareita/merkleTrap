# merkleTrap

Filesystem integrity monitoring with Merkle trees and post-quantum signed roots.

Each scan of a directory or of a whole filesystem becomes a Merkle tree of
everything the filesystem knows about every entry: type, mode, owner, group,
size, mtime, extended attributes (ACLs, capabilities, SELinux labels), link
targets, device numbers and the hash of the content. Scans of a target form a
hash chain of records, and the records are signed with post-quantum keys. Any
change between two scans, content or metadata, can be shown at any time later,
and a forged or rewritten history fails verification.

* No database and no daemon. The store is a directory of content-addressed
  objects, meant for an external drive that is connected only to scan or check.
* Fast. A scan reuses everything that did not change: an unchanged `/usr`
  (50,000 files) takes 0.13 s, a full rehash 2 s.
* Remote Linux servers are scanned over ssh, like rsync, the store stays local.
* Signatures are OpenPGP v6 with RFC 9980 algorithms (ML-DSA-65+Ed25519 by
  default), compatible with [pqp](https://github.com/flareita/pqp).
* Linux and macOS. Windows is not supported.

The format of the store and of the agent protocol is in [FORMAT.md](FORMAT.md).

## Build

```sh
cargo build --release      # Rust 1.89 or newer
cp target/release/merkletrap /usr/local/bin/
```

## Quick start

```sh
export MERKLETRAP_STORE=/Volumes/mtstore/store    # or --store
merkletrap init
merkletrap key generate --uid 'merkleTrap <me@example.com>'
merkletrap scan /etc
# later
merkletrap scan /etc            # prints the number of changes
merkletrap changes HOST:/etc    # what changed in the last scan
merkletrap sign                 # sign the last record of every target
merkletrap verify --expect-key FINGERPRINT
```

* A target is named `HOST:PATH` by default (`--name` to choose). On the
  command line the path alone, such as `/etc`, is enough when one host has it.
* The options of a target (`--no-content`, `--no-xattrs`, `--cross-fs`,
  `--exclude`) are fixed by its first scan.
* `--full` ignores the previous scan and reads every file again.
* The store itself is never scanned. Kernel filesystems (`/proc`, `/sys`,
  cgroup and the like) are never entered, even with `--cross-fs`.

## Remote scans of Linux servers

```sh
merkletrap scan web1:/etc
merkletrap scan admin@web1:/ --remote-bin "sudo merkletrap"
merkletrap scan web1:/srv --ssh "ssh -p 2222 -i ~/.ssh/monitor"
```

`[USER@]HOST:/PATH` runs `ssh [USER@]HOST merkletrap agent` and reads the tree
through it, as rsync does with `rsync --server`. `--ssh` is rsync's `-e`,
`--remote-bin` is `--rsync-path`, both also as `MERKLETRAP_SSH` and
`MERKLETRAP_REMOTE_BIN`. The target is named `HOST:/PATH` and works as a local
one with every other command.

* The same `merkletrap` binary is installed on the server. Its agent keeps no
  state and writes nothing there: store, keys and signatures stay on the local
  side.
* The agent runs on Linux only, where it can confine itself. The local side
  can be Linux or macOS.
* File content never crosses the network. The agent hashes on the server and
  sends metadata and hashes only.
* The local side sends up front what the previous scan saw, the agent reads
  only what changed and streams its listings without waiting for answers.
  Latency barely matters.
* A remote scan gives the same tree as a local scan of the same directory.
* Each record keeps the version and the hash of the agent binary that made
  it. `scan` warns when they change, `log` shows where. A new binary with the
  same version gets its own warning. This catches accidental or careless
  changes, not an attacker with root on the server: a replaced agent can
  report the old hash.

### Running the agent as root

To scan the whole server, allow the monitoring user to run the agent, and only
the agent, with sudo:

```
# /etc/sudoers.d/merkletrap
monitor ALL=(root) NOPASSWD: /usr/local/bin/merkletrap agent
```

**Never allow `merkletrap` with any arguments.** Its other commands write files
where they are told (`init`, `key generate --secret-out`, `checkpoint export`)
and read the first line of any file (`--passphrase-file`). With the argument in
the rule, sudo runs nothing else. The agent takes its request from stdin, not
from the command line, so the rule never has to change.

Before reading its request the agent confines itself:

* as root it becomes user `nobody` with one capability, `CAP_DAC_READ_SEARCH`,
  the right to read every file and directory
* Landlock forbids writes, file creation, program execution and, where the
  kernel supports it, TCP and signals to other processes (Linux 5.13 or newer,
  older kernels print `Landlock not available`)
* files are opened without following links or blocking, and must still be the
  file seen a moment before, directories are opened with no link in their path

A bug in the agent can then only read the server, which the agent does anyway.
What a compromised server reports about itself cannot be trusted, by this or
any agent: the signatures protect the history, not the honesty of the host.

`trusted.*` extended attributes need `CAP_SYS_ADMIN` and are not recorded by a
remote scan.

## Signing with pqp

Records are signed with OpenPGP v6 keys and RFC 9980 algorithms, the format of
[pqp](https://github.com/flareita/pqp). The secret key can live in the store,
encrypted with a passphrase or never touch the store at all: the record of a
checkpoint is exported, signed with pqp on another machine and the signature
imported back.

```sh
# once, on the signing machine
pqp --quick-generate-key 'merkleTrap <me@example.com>'
pqp -a --export me@example.com -o monitor.asc
# once, on the monitoring side
merkletrap key import monitor.asc

# for each checkpoint
merkletrap checkpoint export web1:/etc out/          # out/record-N.bin, out/key.asc
pqp -b -u me@example.com -o out/record-N.sig out/record-N.bin
merkletrap checkpoint import web1:/etc N out/record-N.sig
```

* `merkletrap verify --expect-key FINGERPRINT` checks the hash chain of every
  target and every signature against a fingerprint known out of band (or
  `MERKLETRAP_KEY`). Without it, the key found in the store is trusted.
* Records after the last signed one are reported as unsigned. A signature
  covers its record and, through the chain, every earlier one.
* `pqp --verify out/record-N.sig out/record-N.bin` checks a checkpoint
  independently of merkletrap.
* With the key in the store: `merkletrap key generate`, then `merkletrap sign`.
  `--suite` selects ML-DSA-87+Ed448 or SLH-DSA, keys made with pqp can be
  imported with `key import --secret`.

## Encrypting the store

The store is plaintext: it holds the names, metadata and hashes of every file
scanned. Keep it on an encrypted external drive with a native filesystem.

* **macOS**: encrypted dmg or a volume made with [ykVera](https://github.com/flareita/ykVera),
  unlocked with a YubiKey. ykVera does not support Linux yet.
* **Linux**: LUKS.

```sh
cryptsetup luksFormat /dev/sdX1
cryptsetup open /dev/sdX1 mtstore
mkfs.ext4 /dev/mapper/mtstore
mount /dev/mapper/mtstore /mnt/mtstore
export MERKLETRAP_STORE=/mnt/mtstore/store
merkletrap init
```

## Reading the history

```sh
merkletrap targets                      # targets, records, last signature
merkletrap log web1:/etc                # records of a target
merkletrap changes web1:/etc 12         # what record 12 changed
merkletrap history web1:/etc ssh/sshd_config    # every change of one path
merkletrap ls web1:/etc@12 ssh          # a directory as it was in record 12
merkletrap diff web1:/etc@3 web1:/etc   # from record 3 to the last
```

The history keeps every change of metadata and the hash of every content, not
the content itself.

## Limits

* Changes between two scans are not seen as they happen, only their result.
* An attacker with root on the scanned host can hide from any scan of that
  host as from any tool running there.
* Windows is not supported.

## License

merkleTrap is written by [flare](https://github.com/flareita).

[Functional Source License 1.1](LICENSE) with Apache 2.0 as future license
(`FSL-1.1-ALv2`).

* Every use is allowed except a competing use: offering merkleTrap or software
  with substantially the same functions as a commercial product or service.
* Internal use, in companies too, is allowed. So are non-commercial education
  and research.
* Each version becomes Apache 2.0 two years after its release.

Until then merkleTrap is source-available, not open source.
