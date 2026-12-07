//! merkletrap command line: build, list and compare trees.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use mt_cas::{Mode, Store};
use mt_core::{Entry, EntryKind, Hash, HashAlgo, Meta};
use mt_engine::{Change, TreeReader, TreeWriter, diff};

#[derive(Parser)]
#[command(version, about = "Filesystem integrity monitoring with Merkle trees")]
struct Cli {
    /// Store directory.
    #[arg(long, env = "MERKLETRAP_STORE", global = true)]
    store: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new store.
    Init {
        #[arg(long, default_value = "blake3", value_parser = ["blake3", "sha3-256"])]
        hash: String,
    },
    /// Scan a directory and store its tree, prints the tree hash.
    ///
    /// Starts from the last scan of the same directory: files whose inode,
    /// ctime, size and mtime did not change are not read again.
    Build {
        path: PathBuf,
        /// Record metadata only, do not hash file content.
        #[arg(long)]
        no_content: bool,
        /// Do not record extended attributes.
        #[arg(long)]
        no_xattrs: bool,
        /// Ignore the last scan: read and hash everything.
        #[arg(long)]
        full: bool,
        /// Descend into other filesystems.
        #[arg(long)]
        cross_fs: bool,
        /// Leave out a path and everything below it.
        #[arg(long)]
        exclude: Vec<PathBuf>,
    },
    /// List a directory of a stored tree.
    Ls {
        tree: Hash,
        /// Path inside the tree.
        path: Option<String>,
    },
    /// Show what changed from one tree to another.
    Diff { old: Hash, new: Hash },
    /// Store statistics.
    Stats,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("merkletrap: {error:#}");
            ExitCode::from(2)
        }
    }
}

fn store_path(cli: &Cli) -> Result<&Path> {
    cli.store
        .as_deref()
        .context("no store: use --store DIR or set MERKLETRAP_STORE")
}

fn run(cli: Cli) -> Result<ExitCode> {
    let path = store_path(&cli)?;
    match &cli.command {
        Command::Init { hash } => {
            let algo = HashAlgo::parse(hash).expect("checked by clap");
            Store::init(path, algo)?;
            println!("initialized store {} ({})", path.display(), algo.name());
        }
        Command::Build {
            path: target,
            no_content,
            no_xattrs,
            full,
            cross_fs,
            exclude,
        } => {
            let options = mt_scan::Options {
                hash_content: !no_content,
                xattrs: !no_xattrs,
                one_file_system: !cross_fs,
                exclude: exclude.clone(),
            };
            build(path, target, options, *full)?
        }
        Command::Ls { tree, path: inside } => {
            ls(&Store::open(path, Mode::Read)?, tree, inside.as_deref())?
        }
        Command::Diff { old, new } => {
            let store = Store::open(path, Mode::Read)?;
            let mut count = 0usize;
            diff(&store, old, new, &mut |change| {
                count += 1;
                print_change(&change);
            })?;
            return Ok(if count == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        Command::Stats => {
            let store = Store::open(path, Mode::Read)?;
            let stats = store.stats();
            println!("hash     {}", store.algo().name());
            println!("packs    {}", stats.packs);
            println!("objects  {}", stats.objects);
            println!("size     {}", human_bytes(stats.bytes));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// State of the last scan of one directory, kept in the store cache.
struct LastScan {
    tree: Hash,
    shadow: Hash,
    started: i64,
}

const LAST_SCAN_FORMAT: &str = "merkletrap-scan 1";

/// Cache file name for a scanned directory.
fn last_scan_name(store: &Store, target: &Path) -> String {
    let mut key = b"merkletrap last scan\0".to_vec();
    key.extend_from_slice(target.as_os_str().as_encoded_bytes());
    format!("scan-{}", store.algo().content(&key))
}

fn read_last_scan(store: &Store, target: &Path) -> Result<Option<LastScan>> {
    let Some(bytes) = store.cache_read(&last_scan_name(store, target))? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    if lines.next() != Some(LAST_SCAN_FORMAT) {
        return Ok(None);
    }
    let (mut tree, mut shadow, mut started) = (None, None, None);
    for line in lines {
        match line.split_once(' ') {
            Some(("tree", hex)) => tree = Hash::from_hex(hex),
            Some(("shadow", hex)) => shadow = Hash::from_hex(hex),
            Some(("started", value)) => started = value.parse().ok(),
            _ => {}
        }
    }
    let (Some(tree), Some(shadow), Some(started)) = (tree, shadow, started) else {
        return Ok(None);
    };
    // Objects may be gone (store replaced, future garbage collection).
    if !store.contains(&tree) || !store.contains(&shadow) {
        return Ok(None);
    }
    Ok(Some(LastScan {
        tree,
        shadow,
        started,
    }))
}

fn write_last_scan(store: &Store, target: &Path, scan: &LastScan) -> Result<()> {
    let text = format!(
        "{LAST_SCAN_FORMAT}\npath {}\ntree {}\nshadow {}\nstarted {}\n",
        target.display(),
        scan.tree,
        scan.shadow,
        scan.started
    );
    Ok(store.cache_write(&last_scan_name(store, target), text.as_bytes())?)
}

fn build(store_path: &Path, target: &Path, options: mt_scan::Options, full: bool) -> Result<()> {
    let store = Store::open(store_path, Mode::Write)?;
    let target = &std::fs::canonicalize(target)
        .with_context(|| format!("cannot open {}", target.display()))?;
    let mut options = options;
    options.exclude.push(store_path.to_path_buf());
    let last = if full {
        None
    } else {
        read_last_scan(&store, target)?
    };
    let base = last.as_ref().map(|last| mt_scan::Base {
        tree: last.tree,
        shadow: last.shadow,
        started: last.started,
    });

    let started = Instant::now();
    let writer = TreeWriter::new(&store)?;
    let output = mt_scan::scan(target, options, &writer, base.as_ref())?;
    let scanned = started.elapsed();
    let committed = writer.commit()?;
    write_last_scan(
        &store,
        target,
        &LastScan {
            tree: output.tree.hash,
            shadow: output.shadow,
            started: output.started,
        },
    )?;
    let total = started.elapsed();

    let (tree, stats) = (&output.tree, &output.stats);
    let count = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
    println!("tree     {}", tree.hash);
    println!(
        "content  {} files, {} dirs, {}",
        tree.agg.files,
        tree.agg.dirs,
        human_bytes(tree.agg.bytes)
    );
    match &last {
        Some(last) if last.tree == tree.hash => println!("changes  none since the last scan"),
        Some(_) => println!("changes  since the last scan, see diff"),
        None => println!("changes  first scan"),
    }
    println!(
        "hashed   {} files, {}",
        count(&stats.hashed_files),
        human_bytes(count(&stats.hashed_bytes))
    );
    if last.is_some() {
        println!(
            "reused   {} file hashes, {} unchanged dirs",
            count(&stats.reused_files),
            count(&stats.unchanged_dirs)
        );
    }
    let errors = count(&stats.errors);
    if errors > 0 {
        println!("errors   {errors} entries recorded as unreadable");
    }
    println!(
        "stored   {} new objects, {}",
        committed.objects,
        human_bytes(committed.bytes)
    );
    println!(
        "time     {:.2}s (scan {:.2}s, commit {:.2}s)",
        total.as_secs_f64(),
        scanned.as_secs_f64(),
        (total - scanned).as_secs_f64()
    );
    if let Some(last) = last.filter(|last| last.tree != tree.hash) {
        println!("previous {}", last.tree);
    }
    Ok(())
}

fn ls(store: &Store, tree: &Hash, inside: Option<&str>) -> Result<()> {
    let reader = TreeReader::new(store);
    let dir = match inside.filter(|p| !p.trim_matches('/').is_empty()) {
        None => *tree,
        Some(inside) => match reader.lookup(tree, inside.as_bytes())? {
            Some(Entry {
                kind: EntryKind::Dir { tree },
                ..
            }) => tree,
            Some(_) => bail!("{inside} is not a directory"),
            None => bail!("{inside} not found"),
        },
    };
    for entry in reader.entries(&dir)? {
        println!("{}", describe(&entry));
    }
    Ok(())
}

fn kind_char(kind: &EntryKind) -> char {
    match kind {
        EntryKind::File { .. } => '-',
        EntryKind::Dir { .. } => 'd',
        EntryKind::Symlink { .. } => 'l',
        EntryKind::BlockDev { .. } => 'b',
        EntryKind::CharDev { .. } => 'c',
        EntryKind::Fifo => 'p',
        EntryKind::Socket => 's',
        EntryKind::Error { .. } => '!',
    }
}

fn opt<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "-".into(), |v| v.to_string())
}

fn describe(entry: &Entry) -> String {
    let meta = &entry.meta;
    let mode = meta
        .mode
        .map_or_else(|| "-".into(), |m| format!("{:04o}", m & 0o7777));
    let owner = format!("{}:{}", opt(meta.uid), opt(meta.gid));
    let detail = match &entry.kind {
        EntryKind::File {
            content: Some(hash),
        } => hash.to_hex()[..16].to_string(),
        EntryKind::Dir { tree } => tree.to_hex()[..16].to_string(),
        EntryKind::Symlink { target } => format!("-> {}", String::from_utf8_lossy(target)),
        EntryKind::BlockDev { rdev } | EntryKind::CharDev { rdev } => format!("rdev {rdev}"),
        EntryKind::Error { code } => format!("error {code}"),
        _ => String::new(),
    };
    let mtime = entry
        .mtime
        .map_or_else(|| "-".into(), |t| format_time(t, false));
    format!(
        "{}{mode} {owner:>11} {:>12}  {mtime:<19}  {}  {detail}",
        kind_char(&entry.kind),
        opt(entry.size),
        entry.name
    )
}

/// The fields that differ between two entries, as `field: old -> new`.
fn field_changes(old: &Entry, new: &Entry) -> Vec<String> {
    let mut out = Vec::new();
    let mut field = |name: &str, a: String, b: String| {
        if a != b {
            out.push(format!("{name}: {a} -> {b}"));
        }
    };
    let content = |entry: &Entry| match &entry.kind {
        EntryKind::File { content } => opt(content.map(|h| h.to_hex()[..16].to_string())),
        EntryKind::Symlink { target } => String::from_utf8_lossy(target).into_owned(),
        EntryKind::BlockDev { rdev } | EntryKind::CharDev { rdev } => rdev.to_string(),
        EntryKind::Error { code } => code.to_string(),
        _ => String::new(),
    };
    field("content", content(old), content(new));
    field("size", opt(old.size), opt(new.size));
    let time = |t: Option<i64>| t.map_or_else(|| "-".into(), |t| format_time(t, true));
    field("mtime", time(old.mtime), time(new.mtime));
    let (a, b): (&Meta, &Meta) = (&old.meta, &new.meta);
    let octal = |m: Option<u32>| m.map_or_else(|| "-".into(), |m| format!("{m:o}"));
    field("mode", octal(a.mode), octal(b.mode));
    field("uid", opt(a.uid), opt(b.uid));
    field("gid", opt(a.gid), opt(b.gid));
    field("flags", opt(a.flags), opt(b.flags));
    field("attributes", opt(a.win_attrs), opt(b.win_attrs));
    field("acl", opt(a.acl), opt(b.acl));
    field("xattrs", opt(a.xattrs), opt(b.xattrs));
    field("streams", opt(a.streams), opt(b.streams));
    out
}

fn print_change(change: &Change) {
    let path = String::from_utf8_lossy(change.path());
    match change {
        Change::Added { entry, .. } => println!("A {}{path}", type_suffix(entry)),
        Change::Removed { entry, .. } => println!("D {}{path}", type_suffix(entry)),
        Change::Modified { old, new, .. } => {
            println!(
                "M {}{path}  {}",
                type_suffix(new),
                field_changes(old, new).join(", ")
            );
        }
    }
}

fn type_suffix(entry: &Entry) -> &'static str {
    match entry.kind {
        EntryKind::Dir { .. } => "[dir] ",
        EntryKind::Symlink { .. } => "[link] ",
        EntryKind::Error { .. } => "[error] ",
        _ => "",
    }
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// UTC date of a time in nanoseconds since the Unix epoch:
/// `2026-12-07 18:00:50`, with `.123456789` when `precise`.
fn format_time(nanos: i64, precise: bool) -> String {
    let seconds = nanos.div_euclid(1_000_000_000);
    let fraction = nanos.rem_euclid(1_000_000_000);
    let (days, secs) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let mut out = format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    );
    if precise && fraction != 0 {
        out.push_str(&format!(".{fraction:09}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::format_time;

    #[test]
    fn dates() {
        assert_eq!(format_time(0, true), "1970-01-01 00:00:00");
        assert_eq!(
            format_time(951_782_400_000_000_000, false),
            "2000-02-29 00:00:00"
        );
        assert_eq!(
            format_time(1_796_666_450_093_000_000, true),
            "2026-12-07 18:00:50.093000000"
        );
        assert_eq!(format_time(-1, true), "1969-12-31 23:59:59.999999999");
    }
}
