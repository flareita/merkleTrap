<p align="center">
  <img src="assets/logo.svg" width="112" height="112" alt="The logo of merkleTrap">
</p>

# merkleTrap

[![CI](https://github.com/flareita/merkleTrap/actions/workflows/ci.yml/badge.svg)](https://github.com/flareita/merkleTrap/actions/workflows/ci.yml)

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
  Disks of other machines are scanned offline, mounted read-only.
* Signatures are OpenPGP v6 with RFC 9980 algorithms (ML-DSA-65+Ed25519 by
  default), compatible with [pqp](https://github.com/flareita/pqp).
* Linux and macOS. Windows is not supported.

The format of the store and of the agent protocol is in [FORMAT.md](FORMAT.md).

## Install

On Linux and macOS one line installs or updates it:

```sh
curl -fsSL https://merkletrap.flare.it/install.sh | sh
```

It checks the SHA-256 of the archive and puts `merkletrap` in `~/.local/bin`.
With `| sudo sh` it goes to `/usr/local/bin`, where the agent of a server runs.
The script is readable at <https://merkletrap.flare.it/install.sh>.

By hand, take the archive for macOS (Apple Silicon, Intel) or Linux (x86-64,
arm64, static) from the
[releases page](https://github.com/flareita/merkleTrap/releases) with its
`SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing    # macOS: shasum -a 256 -c ...
7z x merkletrap-1.0.2-linux-intel.7z
cp merkletrap-1.0.2-linux-intel/merkletrap /usr/local/bin/
```

* macOS blocks a binary downloaded with a browser, as it is not notarized by
  Apple: `xattr -d com.apple.quarantine merkletrap`.

From source:

```sh
cargo build --release      # Rust 1.89 or newer
cp target/release/merkletrap /usr/local/bin/
```

## Everyday use

```sh
merkletrap init            # store in ~/.merkletrap and its signing key
merkletrap scan /etc       # first scan of a target
# later
merkletrap scan /etc       # prints the number of changes, --show lists them
merkletrap changes         # what the last scan of each target changed
merkletrap sign            # sign the last record of every target
merkletrap verify          # check every chain and signature
```

* `init` asks for the store directory, `~/.merkletrap` by default, and the
  passphrase of the new key. The fingerprint it prints goes somewhere safe:
  `verify --expect-key FINGERPRINT` checks the store key against it.
* Every command uses `~/.merkletrap` unless `MERKLETRAP_STORE` or `--store`
  names another store. For a store elsewhere, such as on an external drive,
  `init` prints the `export MERKLETRAP_STORE=...` line for the shell profile.
* To run `init` without questions: `--store DIR` (or `MERKLETRAP_STORE`) and
  `--passphrase-file FILE` (or `MERKLETRAP_PASSPHRASE`). Without a terminal it
  takes `~/.merkletrap` and does not ask.
* `scan web1:/etc` scans a Linux server over ssh, see below.
* `changes` exits with 1 when something changed, for scripts and cron.
* A directory whose mtime changed only because of the changes listed inside
  it is not listed (`--full` lists it). When nothing inside it changed, it is
  listed and marked: entries came and went between the two scans.
* A target is named `HOST:PATH`. On the command line the path alone, such as
  `/etc`, is enough when one host has it.

`merkletrap help` lists every command, `merkletrap help COMMAND` its options.

## Records and signatures

Each scan appends a record to the chain of its target: the root of the tree,
the time, the options and the hash of the previous record. Changing any record
breaks every record after it.

`sign` signs the last record of every target. Through the chain the signature
covers every earlier record too, so signing now and then protects the whole
history up to that point. Without signatures, anyone who can write to the
store could build a new chain with a false history. With them, they also need
the secret key.

```sh
merkletrap scan /etc
merkletrap changes         # read what changed
merkletrap sign            # all as expected: sign this state
merkletrap verify --expect-key FINGERPRINT
```

* A signature also says that someone looked at that state and accepted it.
* `verify` checks every chain and every signature. Records after the last
  signed one are reported as unsigned: the chain holds, nobody signed them yet.
* `sign` uses the secret key in the store, protected by its passphrase. To keep
  the key away from the store and the scanning machine, sign checkpoints on
  another machine instead, see [offline signing](#offline-signing-with-pqp).

## Scan options

```sh
merkletrap scan / --exclude /home --exclude /var/cache
merkletrap scan /srv --name www         # choose the target name
merkletrap scan /etc --full             # read every file again
```

* The options of a target (`--exclude`, `--cross-fs`, `--no-content`,
  `--no-xattrs`) are fixed by its first scan.
* `--full` ignores the previous scan and hashes every file again.
* Files the user cannot read are recorded as errors and `scan` warns about
  them: scan system directories as root.
* The store itself is never scanned. Kernel filesystems (`/proc`, `/sys`,
  cgroup and the like) are never entered, even with `--cross-fs`.

## Several machines

One store holds them all, each machine with its own `HOST:PATH` targets.

* Linux servers are scanned from one machine over ssh, see below.
* Other machines scan locally to the same store on an external drive,
  `MERKLETRAP_STORE` pointing to wherever each one mounts it.
* Sign only on the machine you trust most, or keep the key out of the store
  ([offline signing](#offline-signing-with-pqp)): a drive that travels should
  not carry the secret key to every machine.

## Remote scans of Linux servers

```sh
merkletrap scan web1:/etc
merkletrap scan monitor@web1:/ --exclude /home
merkletrap scan web1:/srv --ssh "ssh -p 2222 -i ~/.ssh/monitor"
```

A remote scan is the everyday check of a server: fast enough to run every
hour, but the server reports on itself (see [offline scans](#everyday-checks-and-offline-scans)).

`[USER@]HOST:/PATH` runs `ssh [USER@]HOST sudo -n merkletrap agent` and reads
the tree through it, as rsync does with `rsync --server`. The target is named
`HOST:/PATH` and works as a local one with every other command.

* The same `merkletrap` binary is installed on the server, in the PATH
  (`/usr/local/bin`). Its agent keeps no state and writes nothing there:
  store, keys and signatures stay on the local side.
* The agent runs as root through sudo, allowed as [below](#running-the-agent-as-root).
  `--no-sudo` runs it as the ssh user: files that user cannot read are
  recorded as errors, and `scan` warns about them.
* `--ssh` is rsync's `-e`, `--remote-bin` gives the path of merkletrap when
  it is not in the PATH on the server, both also as `MERKLETRAP_SSH` and
  `MERKLETRAP_REMOTE_BIN`.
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

Allow the monitoring user to run the agent, and only the agent, with sudo,
with the path of merkletrap on the server:

```
# /etc/sudoers.d/merkletrap
monitor ALL=(root) NOPASSWD: /usr/local/bin/merkletrap agent
```

Without the rule `scan` stops with `sudo refused` and the line to add.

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

## Everyday checks and offline scans

A scan of a running system, local or remote, asks that system about itself.
It catches mistakes, careless changes and most intrusions, quickly and as
often as needed: this is the everyday check. An attacker with root on the
host can lie to it, by changing the kernel, the agent or the files it reads.

For a check that does not trust the host, scan its disk while it is not
running, from another machine:

* **Snapshot**: take a snapshot of the disk (LVM, ZFS, Btrfs, a VM or cloud
  volume), attach it to a trusted machine and mount it read-only.
* **Removable boot**: boot the host from a trusted USB system and scan its
  disk from there, with the store on another USB drive.

```sh
mount -o ro,noload,nodev,nosuid,noexec /dev/mapper/web1-snap /mnt/web1
merkletrap scan /mnt/web1/etc --name web1-offline:/etc
merkletrap diff web1:/etc web1-offline:/etc     # what the live host hides
```

* `noload` (ext4) or `norecovery` (XFS) skips the journal replay, which would
  write to the disk.
* Keep the offline scans in a target of their own: they form their own chain,
  and `diff` against the everyday target shows what the running host reported
  differently. The trees do not depend on inode numbers or ctime, so a mounted
  copy gives the same tree as the live filesystem.
* Owners are recorded as numbers, so the user database of the scanning
  machine does not matter.
* With a live scan made when the snapshot was taken, any difference between
  the two points to a host that lies about itself.

## Offline signing with pqp

Records are signed with OpenPGP v6 keys and RFC 9980 algorithms, the format of
[pqp](https://github.com/flareita/pqp). Instead of `sign` with the key in the
store, a checkpoint keeps the secret key on another machine, even one that is
never online: the record is exported, signed there with pqp and the signature
imported back.

```sh
# once, on the signing machine
pqp --quick-generate-key 'flare'
pqp -a --export flare -o monitor.asc
# once, on the monitoring side
merkletrap init --no-key
merkletrap key import monitor.asc

# for each checkpoint
merkletrap checkpoint export web1:/etc out/          # out/record-N.bin, out/key.asc
pqp -b -u flare -o out/record-N.sig out/record-N.bin
merkletrap checkpoint import web1:/etc N out/record-N.sig
```

* `merkletrap verify --expect-key FINGERPRINT` checks the hash chain of every
  target and every signature against a fingerprint known out of band (or
  `MERKLETRAP_KEY`). Without it, the key found in the store is trusted.
* `checkpoint export` writes the last record (`--seq N` for another), its
  signature if any and the public key. `checkpoint import` checks the
  signature before adding it.
* `pqp --verify out/record-N.sig out/record-N.bin` checks a checkpoint
  independently of merkletrap.
* `init` puts an ML-DSA-65+Ed25519 key in the store. For another suite:
  `init --no-key`, then `key generate --suite` (ML-DSA-87+Ed448 or SLH-DSA).
  Keys made with pqp can be imported with `key import --secret`.

## Encrypting the store

The store is plaintext: it holds the names, metadata and hashes of every file
scanned. Keep it on an encrypted external drive with a native filesystem.

* **macOS**: encrypted dmg or a volume made with [ykVera](https://github.com/flareita/ykVera),
  unlocked with a YubiKey.
* **Linux**: LUKS. A beta of ykVera for Linux is now available.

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
merkletrap log                          # records of every target
merkletrap log web1:/etc                # records of one target
merkletrap changes web1:/etc 12         # what record 12 changed
merkletrap changes 894725066c5b5994     # the record that brought this tree
merkletrap history web1:/etc ssh/sshd_config    # every change of one path
merkletrap ls web1:/etc@12 ssh          # a directory as it was in record 12
merkletrap diff web1:/etc@3 web1:/etc   # from record 3 to the last
```

The history keeps every change of metadata and the hash of every content, not
the content itself.

## Limits

* Changes between two scans are not seen as they happen, only their result.
* An attacker with root on the scanned host can hide from any scan of that
  host as from any tool running there. Offline scans do not have this limit.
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
