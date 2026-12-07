//! merkletrap command line (milestone M1: build, list and compare trees).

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
    /// Scan a directory and store its tree; prints the tree hash.
    Build {
        path: PathBuf,
        /// Record metadata only, do not hash file content.
        #[arg(long)]
        no_content: bool,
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
            cross_fs,
            exclude,
        } => build(path, target, !no_content, !cross_fs, exclude)?,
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

fn build(
    store_path: &Path,
    target: &Path,
    hash_content: bool,
    one_fs: bool,
    exclude: &[PathBuf],
) -> Result<()> {
    let store = Store::open(store_path, Mode::Write)?;
    let mut exclude = exclude.to_vec();
    exclude.push(store_path.to_path_buf());
    let options = mt_scan::Options {
        hash_content,
        one_file_system: one_fs,
        exclude,
    };
    let started = Instant::now();
    let writer = TreeWriter::new(&store)?;
    let (tree, stats) = mt_scan::scan(target, options, &writer)?;
    let scanned = started.elapsed();
    let committed = writer.commit()?;
    let total = started.elapsed();

    println!("tree     {}", tree.hash);
    println!(
        "content  {} files, {} dirs, {}",
        tree.agg.files,
        tree.agg.dirs,
        human_bytes(tree.agg.bytes)
    );
    println!(
        "hashed   {} files, {}",
        stats.hashed_files.load(Ordering::Relaxed),
        human_bytes(stats.hashed_bytes.load(Ordering::Relaxed))
    );
    let errors = stats.errors.load(Ordering::Relaxed);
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
    format!(
        "{}{mode} {owner:>11} {:>12}  {}  {detail}",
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
    field("mtime", opt(old.mtime), opt(new.mtime));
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
