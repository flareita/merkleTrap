// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! The commands.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use mt_cas::{Mode, Store};
use mt_core::{
    AgentId, Entry, EntryKind, Hash, HashAlgo, Object, RootRecord, ScanMode, ScanOptions,
};
use mt_engine::{Change, TreeReader, TreeWriter, diff};
use mt_roots::{Head, Registry};
use mt_scan::Stats;
use mt_sign::{PublicKey, SecretKey, Suite};

use crate::show::{
    describe, field_changes, format_time, human_bytes, is_dir_times_only, parents_of_changes,
    plural, print_changes,
};
use crate::{CheckpointCommand, Cli, Command, KeyCommand, OptionArgs, PassphraseArgs};

/// ~/.merkletrap, the store used when none is given.
fn default_store() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|home| !home.is_empty())?;
    Some(PathBuf::from(home).join(".merkletrap"))
}

pub fn run(cli: Cli) -> Result<ExitCode> {
    let command = match cli.command {
        Command::Init {
            no_key,
            hash,
            passphrase,
        } => return init(cli.store, no_key, &hash, passphrase),
        other => other,
    };
    let path = &match cli.store {
        Some(path) => path,
        None => default_store().context("no store: use --store DIR or set MERKLETRAP_STORE")?,
    };
    let open = |mode| {
        if !path.exists() {
            bail!(
                "no store at {} (merkletrap init creates it, --store or MERKLETRAP_STORE to use another)",
                path.display()
            );
        }
        Store::open(path, mode).with_context(|| format!("store {}", path.display()))
    };
    match command {
        Command::Init { .. } => unreachable!("handled above"),
        Command::Key(command) => key(&open(Mode::Write)?, command)?,
        Command::Scan {
            path: target,
            name,
            full,
            show,
            options,
            ssh,
            remote_bin,
            no_sudo,
        } => {
            let remote = Remote {
                ssh,
                remote_bin,
                sudo: !no_sudo,
            };
            scan(
                &open(Mode::Write)?,
                path,
                &target,
                name,
                full,
                show,
                &options,
                &remote,
            )?
        }
        Command::Agent => unreachable!("handled without a store"),
        Command::Targets => targets(&open(Mode::Read)?)?,
        Command::Log { target } => match target {
            Some(target) => log(&open(Mode::Read)?, &target)?,
            None => log_all(&open(Mode::Read)?)?,
        },
        Command::Changes { target, seq, full } => {
            let store = open(Mode::Read)?;
            return match target {
                Some(target) => {
                    let registry = Registry::new(&store);
                    if seq.is_none()
                        && is_hash_prefix(&target)
                        && target_name(&registry, &target).is_err()
                    {
                        changes_of_hash(&store, &target, full)
                    } else {
                        changes(&store, &target, seq, full)
                    }
                }
                None => all_changes(&store, full),
            };
        }
        Command::History { target, path } => history(&open(Mode::Read)?, &target, &path)?,
        Command::Sign {
            targets,
            key,
            passphrase,
        } => sign(&open(Mode::Write)?, &targets, key.as_deref(), &passphrase)?,
        Command::Verify {
            targets,
            expect_key,
        } => return verify(&open(Mode::Read)?, &targets, expect_key.as_deref()),
        Command::Checkpoint(command) => checkpoint(path, command)?,
        Command::Ls { tree, path: inside } => ls(&open(Mode::Read)?, &tree, inside.as_deref())?,
        Command::Diff { old, new, full } => {
            let store = open(Mode::Read)?;
            let registry = Registry::new(&store);
            let old = resolve_tree(&registry, &old)?;
            let new = resolve_tree(&registry, &new)?;
            let changes = list_changes(&store, &old, &new, full)?;
            print_changes(&changes);
            return Ok(if changes.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            });
        }
        Command::Stats => {
            let store = open(Mode::Read)?;
            let stats = store.stats();
            println!("hash     {}", store.algo().name());
            println!("packs    {}", stats.packs);
            println!("objects  {}", stats.objects);
            println!("size     {}", human_bytes(stats.bytes));
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- init

/// Create the store and its key. Without --store or MERKLETRAP_STORE, asks
/// for the directory on a terminal, else takes ~/.merkletrap.
fn init(
    given: Option<PathBuf>,
    no_key: bool,
    hash: &str,
    passphrase: PassphraseArgs,
) -> Result<ExitCode> {
    use std::io::IsTerminal;
    let default = default_store();
    let path = match given {
        Some(path) => path,
        None if std::io::stdin().is_terminal() => ask_store(default.as_deref())?,
        None => default
            .clone()
            .context("no store: use --store DIR or set MERKLETRAP_STORE")?,
    };
    let algo = HashAlgo::parse(hash).expect("checked by clap");
    Store::init(&path, algo)?;
    println!("initialized store {} ({})", path.display(), algo.name());
    if !no_key {
        let store = Store::open(&path, Mode::Write)?;
        let generate = KeyCommand::Generate {
            uid: None,
            suite: "ml-dsa-65+ed25519".to_owned(),
            secret_out: None,
            replace: false,
            passphrase,
        };
        key(&store, generate).context("the store exists without a key: merkletrap key generate")?;
    }
    let in_env = std::env::var_os("MERKLETRAP_STORE").is_some_and(|env| path == Path::new(&env));
    if default.as_ref() != Some(&path) && !in_env {
        println!(
            "the other commands look for the store in ~/.merkletrap, add to your shell profile:"
        );
        println!("  export MERKLETRAP_STORE={}", shell_quote(&path));
    }
    Ok(ExitCode::SUCCESS)
}

/// Ask for the store directory, the default if the answer is empty.
fn ask_store(default: Option<&Path>) -> Result<PathBuf> {
    use std::io::Write;
    match default {
        Some(default) => eprint!("Store directory [{}]: ", default.display()),
        None => eprint!("Store directory: "),
    }
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("reading the store directory")?;
    let answer = line.trim();
    if answer.is_empty() {
        return default
            .map(Path::to_path_buf)
            .context("no store directory given");
    }
    let home = || std::env::var_os("HOME").map(PathBuf::from);
    let path = match answer.strip_prefix('~') {
        Some("") => home().context("HOME is not set")?,
        Some(rest) if rest.starts_with('/') => home().context("HOME is not set")?.join(&rest[1..]),
        _ => PathBuf::from(answer),
    };
    Ok(std::path::absolute(path)?)
}

/// A path as one shell word.
fn shell_quote(path: &Path) -> String {
    let text = path.display().to_string();
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+:@%,".contains(c);
    if !text.is_empty() && text.chars().all(plain) {
        text
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

// ---------------------------------------------------------------- helpers

fn host_name() -> String {
    gethostname::gethostname()
        .to_string_lossy()
        .chars()
        .take(255)
        .collect()
}

#[cfg(unix)]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::OsStr::from_bytes(bytes).into()
}

#[cfg(not(unix))]
fn path_from_bytes(bytes: &[u8]) -> PathBuf {
    String::from_utf8_lossy(bytes).into_owned().into()
}

/// A target given on the command line: its exact name, a path scanned on
/// this host, or the path part of exactly one target.
fn target_name(registry: &Registry<'_>, given: &str) -> Result<String> {
    let names = registry.targets()?;
    if names.iter().any(|name| name == given) {
        return Ok(given.to_owned());
    }
    if let Ok(path) = std::fs::canonicalize(given) {
        let local = format!("{}:{}", host_name(), path.display());
        if names.contains(&local) {
            return Ok(local);
        }
    }
    let suffix = format!(":{given}");
    let matching: Vec<&String> = names.iter().filter(|n| n.ends_with(&suffix)).collect();
    match matching.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!("no target {given} (see: merkletrap targets)"),
        _ => bail!("{given} matches several targets, give the full name"),
    }
}

/// The chain of a target, which must exist.
fn chain(registry: &Registry<'_>, given: &str) -> Result<(String, Vec<Head>)> {
    let name = target_name(registry, given)?;
    let chain = registry.chain(&name)?;
    if chain.is_empty() {
        bail!("{name} has no records");
    }
    Ok((name, chain))
}

/// A tree given as a hash, TARGET (last record) or TARGET@SEQ.
fn resolve_tree(registry: &Registry<'_>, given: &str) -> Result<Hash> {
    if given.len() == 64
        && let Ok(hash) = given.parse::<Hash>()
    {
        return Ok(hash);
    }
    let (target, seq) = match given.rsplit_once('@') {
        Some((target, seq)) if seq.parse::<u64>().is_ok() => (target, seq.parse::<u64>().ok()),
        _ => (given, None),
    };
    let (name, chain) = chain(registry, target)?;
    let head = match seq {
        None => chain.last(),
        Some(seq) => chain.get(seq as usize),
    };
    Ok(head
        .with_context(|| format!("{name} has no record {}", seq.unwrap_or_default()))?
        .record
        .tree)
}

/// The changes from one tree to another. Unless full, without the mtime or
/// size of a directory when a change of one of its entries explains them.
fn list_changes(store: &Store, old: &Hash, new: &Hash, full: bool) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    if old != new {
        diff(store, old, new, &mut |change| changes.push(change))?;
    }
    if !full {
        let explained: HashSet<Vec<u8>> = parents_of_changes(&changes)
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        changes.retain(|change| !(is_dir_times_only(change) && explained.contains(change.path())));
    }
    Ok(changes)
}

fn count_changes(store: &Store, old: &Hash, new: &Hash) -> Result<u64> {
    Ok(list_changes(store, old, new, false)?.len() as u64)
}

fn read_passphrase(args: &PassphraseArgs, prompt: &str) -> Result<String> {
    if let Some(file) = &args.passphrase_file {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("passphrase file {}", file.display()))?;
        return Ok(text.lines().next().unwrap_or_default().to_owned());
    }
    if let Ok(passphrase) = std::env::var("MERKLETRAP_PASSPHRASE") {
        return Ok(passphrase);
    }
    rpassword::prompt_password(prompt).context("reading the passphrase")
}

// ---------------------------------------------------------------- keys

fn key(store: &Store, command: KeyCommand) -> Result<()> {
    let registry = Registry::new(store);
    match command {
        KeyCommand::Generate {
            uid,
            suite,
            secret_out,
            replace,
            passphrase,
        } => {
            if let Some(current) = registry.public_key()?
                && !replace
            {
                bail!(
                    "the store already has key {} (--replace to change it)",
                    current.fingerprint()
                );
            }
            let uid = uid.unwrap_or_else(|| format!("merkletrap {}", host_name()));
            let suite = Suite::parse(&suite).expect("checked by clap");
            let first = read_passphrase(&passphrase, "New passphrase: ")?;
            if passphrase.passphrase_file.is_none()
                && std::env::var_os("MERKLETRAP_PASSPHRASE").is_none()
                && rpassword::prompt_password("Repeat passphrase: ")? != first
            {
                bail!("passphrases do not match");
            }
            if first.is_empty() {
                eprintln!("merkletrap: warning: the secret key is not protected by a passphrase");
            }
            let secret =
                SecretKey::generate(&uid, suite, (!first.is_empty()).then_some(first.as_str()))?;
            let public = secret.public();
            match &secret_out {
                Some(file) => {
                    write_new(file, secret.to_armored()?.as_bytes())?;
                    registry.set_key(&public, None, replace)?;
                    println!("secret key  {}", file.display());
                }
                None => registry.set_key(&public, Some(&secret), replace)?,
            }
            show_key(&public, secret_out.is_none());
            println!("write the fingerprint down: verify --expect-key checks it");
        }
        KeyCommand::Import {
            public,
            secret,
            replace,
        } => {
            let public = PublicKey::parse(&std::fs::read(&public)?)?;
            let secret = match secret {
                Some(file) => Some(SecretKey::parse(&std::fs::read(file)?)?),
                None => None,
            };
            registry.set_key(&public, secret.as_ref(), replace)?;
            show_key(&public, registry.secret_key()?.is_some());
        }
        KeyCommand::Show => match registry.public_key()? {
            Some(public) => show_key(&public, registry.secret_key()?.is_some()),
            None => println!("no key: merkletrap key generate"),
        },
    }
    Ok(())
}

fn show_key(public: &PublicKey, secret_in_store: bool) {
    println!("fingerprint {}", public.fingerprint());
    println!("algorithm   {}", public.algorithm());
    for uid in public.user_ids() {
        println!("user id     {uid}");
    }
    println!(
        "secret key  {}",
        if secret_in_store {
            "in the store"
        } else {
            "not in the store"
        }
    );
}

/// Create a file that must not exist yet, private to the user.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------- scan

/// Cache of the last scan of a target: its shadow tree.
fn shadow_cache_name(store: &Store, target: &str) -> String {
    let mut key = b"merkletrap shadow\0".to_vec();
    key.extend_from_slice(target.as_bytes());
    format!("cache/shadow-{}", store.algo().content(&key))
}

/// The shadow of the last scan, if it describes `tree`.
fn cached_shadow(store: &Store, target: &str, tree: &Hash) -> Result<Option<Hash>> {
    let Some(bytes) = store.read_file(&shadow_cache_name(store, target))? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    if lines.next() != Some("merkletrap-shadow 1") {
        return Ok(None);
    }
    let (mut cached_tree, mut shadow) = (None, None);
    for line in lines {
        match line.split_once(' ') {
            Some(("tree", hex)) => cached_tree = hex.parse::<Hash>().ok(),
            Some(("shadow", hex)) => shadow = hex.parse::<Hash>().ok(),
            _ => {}
        }
    }
    Ok(shadow.filter(|shadow| cached_tree == Some(*tree) && store.contains(shadow)))
}

/// Where a scan reads from.
enum Location {
    Local(PathBuf),
    /// `login` as given to ssh (`user@host`), `host` without the user.
    Remote {
        login: String,
        host: String,
        path: String,
    },
}

/// `[USER@]HOST:/PATH` is remote, like rsync, unless it exists locally.
fn location(given: &str) -> Result<Location> {
    if let Some((login, path)) = given.split_once(':')
        && !login.is_empty()
        && !login.contains('/')
        && !Path::new(given).exists()
    {
        if !path.starts_with('/') {
            bail!("remote path must be absolute: {given}");
        }
        let host = login.rsplit_once('@').map_or(login, |(_, host)| host);
        // Normalized: no trailing or repeated slashes, so names stay stable.
        let parts: Vec<&str> = path
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if parts.contains(&"..") {
            bail!("remote path must not contain ..: {given}");
        }
        return Ok(Location::Remote {
            login: login.to_owned(),
            host: host.to_owned(),
            path: format!("/{}", parts.join("/")),
        });
    }
    Ok(Location::Local(
        std::fs::canonicalize(given).with_context(|| format!("cannot open {given}"))?,
    ))
}

/// How to reach a remote host.
pub struct Remote {
    pub ssh: String,
    pub remote_bin: String,
    /// Run the agent as root with `sudo -n`.
    pub sudo: bool,
}

impl Remote {
    /// The agent command on the remote host. A --remote-bin that already
    /// starts with sudo, as before --no-sudo existed, is taken as it is.
    fn remote_command(&self) -> String {
        if self.sudo && !self.remote_bin.starts_with("sudo ") {
            format!("sudo -n {} agent", self.remote_bin)
        } else {
            format!("{} agent", self.remote_bin)
        }
    }

    fn command(&self, login: &str) -> Result<std::process::Command> {
        let mut parts = self.ssh.split_whitespace();
        let program = parts.next().context("empty --ssh")?;
        let mut command = std::process::Command::new(program);
        command.args(parts).arg(login).arg(self.remote_command());
        Ok(command)
    }

    /// Why the agent ended before the scan began, from the exit code of
    /// ssh. Their own messages, on stderr, come above.
    fn start_failure(&self, host: &str, reason: &str, exit: Option<i32>) -> anyhow::Error {
        let sudo = self.remote_command().starts_with("sudo ");
        let bin = &self.remote_bin;
        match exit {
            Some(255) => anyhow::anyhow!("cannot reach {host} with ssh (see above)"),
            Some(127) => anyhow::anyhow!(
                "{bin} not found on {host}: install merkletrap in the PATH there, \
                 or give its path with --remote-bin"
            ),
            Some(1) if sudo => anyhow::anyhow!(
                "sudo refused on {host} (see above). Allow the agent there in sudoers, \
                 with the path of merkletrap on {host}:\n  \
                 USER ALL=(root) NOPASSWD: /usr/local/bin/merkletrap agent\n\
                 or scan as the ssh user with --no-sudo"
            ),
            Some(code) => anyhow::anyhow!("{reason}: the agent exited with {code} (see above)"),
            None => anyhow::anyhow!("{reason} (see above)"),
        }
    }
}

fn options_from_args(args: &OptionArgs, remote: bool) -> Result<ScanOptions> {
    let mut exclude = Vec::new();
    for path in &args.exclude {
        if remote {
            if !path.starts_with('/') {
                bail!("excluded path must be absolute on the remote host: {path}");
            }
            exclude.push(path.trim_end_matches('/').as_bytes().to_vec());
        } else {
            let path =
                std::fs::canonicalize(path).with_context(|| format!("excluded path {path}"))?;
            exclude.push(path.into_os_string().into_encoded_bytes());
        }
    }
    Ok(ScanOptions {
        content: !args.no_content,
        xattrs: !args.no_xattrs,
        cross_fs: args.cross_fs,
        exclude,
    }
    .normalized())
}

/// Agent side of a remote scan.
#[cfg(target_os = "linux")]
pub fn agent() -> Result<()> {
    let host = host_name();
    let me = mt_scan::AgentSelf {
        host: &host,
        version: env!("CARGO_PKG_VERSION"),
        binary: Path::new("/proc/self/exe"),
    };
    mt_scan::serve_agent(std::io::stdin(), std::io::stdout(), &me)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan(
    store: &Store,
    store_path: &Path,
    given: &str,
    name: Option<String>,
    full: bool,
    show: bool,
    args: &OptionArgs,
    remote: &Remote,
) -> Result<()> {
    #[cfg(windows)]
    eprintln!(
        "merkletrap: warning: Windows is not supported yet: every file is read on every scan, \
         ACLs and alternate data streams are not recorded"
    );
    let registry = Registry::new(store);
    let location = location(given)?;
    let name = name.unwrap_or_else(|| match &location {
        Location::Local(root) => format!("{}:{}", host_name(), root.display()),
        Location::Remote { host, path, .. } => format!("{host}:{path}"),
    });
    let head = registry.head(&name)?;

    let given_options = options_from_args(args, matches!(location, Location::Remote { .. }))?;
    let options = match &head {
        Some(head) if given_options != default_options() => {
            if given_options != head.record.options {
                bail!("the options of {name} are fixed by its first scan");
            }
            given_options
        }
        Some(head) => head.record.options.clone(),
        None => given_options,
    };

    let shadow = match &head {
        Some(head) if !full => cached_shadow(store, &name, &head.record.tree)?,
        _ => None,
    };
    let base = head
        .as_ref()
        .zip(shadow)
        .map(|(head, shadow)| mt_scan::Base {
            tree: head.record.tree,
            shadow,
            started: head.record.time,
        });

    let started = Instant::now();
    let writer = TreeWriter::new(store)?;
    let (output, host, agent) = match &location {
        Location::Local(root) => {
            let mut exclude: Vec<PathBuf> =
                options.exclude.iter().map(|p| path_from_bytes(p)).collect();
            exclude.push(store_path.to_path_buf());
            let scan_options = mt_scan::Options {
                hash_content: options.content,
                xattrs: options.xattrs,
                one_file_system: !options.cross_fs,
                exclude,
            };
            let source = mt_scan::LocalSource::new(root, scan_options, store.algo())?;
            let output = with_progress(|stats| {
                Ok(mt_scan::scan_counting(
                    &source,
                    &writer,
                    base.as_ref(),
                    stats,
                )?)
            })?;
            (output, host_name(), None)
        }
        Location::Remote { login, path, .. } => {
            let hints = match &base {
                Some(base) => mt_scan::hints(&writer, base)?,
                None => Vec::new(),
            };
            let request = mt_scan::Request {
                root: path.as_bytes().to_vec(),
                algo: store.algo(),
                hash_content: options.content,
                xattrs: options.xattrs,
                cross_fs: options.cross_fs,
                exclude: options.exclude.clone(),
            };
            let source =
                match mt_scan::RemoteSource::spawn(remote.command(login)?, &request, &hints) {
                    Ok(source) => source,
                    Err(mt_scan::Error::AgentStart { reason, exit }) => {
                        let host = login
                            .rsplit_once('@')
                            .map_or(login.as_str(), |(_, host)| host);
                        return Err(remote.start_failure(host, &reason, exit));
                    }
                    Err(error) => return Err(error.into()),
                };
            let output = with_progress(|stats| {
                Ok(mt_scan::scan_counting(
                    &source,
                    &writer,
                    base.as_ref(),
                    stats,
                )?)
            })?;
            let host: String = source.host().chars().take(255).collect();
            let agent = source.agent().clone();
            source.finish()?;
            (output, host, Some(agent))
        }
    };
    let agent_warning = head
        .as_ref()
        .and_then(|head| agent_change(head.record.agent.as_ref(), agent.as_ref()));
    let record = RootRecord {
        target: name.clone(),
        seq: head.as_ref().map_or(0, |head| head.record.seq + 1),
        prev: head.as_ref().map(|head| head.hash),
        time: output.started,
        algo: store.algo(),
        tree: output.tree.hash,
        host,
        mode: if base.is_some() {
            ScanMode::Incremental
        } else {
            ScanMode::Full
        },
        options,
        agent,
    };
    let record_hash = writer.put(&record)?;
    let committed = writer.commit()?;
    registry.advance(&record_hash)?;
    let text = format!(
        "merkletrap-shadow 1\ntarget {name}\ntree {}\nshadow {}\n",
        output.tree.hash, output.shadow
    );
    store.write_file(&shadow_cache_name(store, &name), text.as_bytes())?;
    let elapsed = started.elapsed();

    let (tree, stats) = (&output.tree, &output.stats);
    let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
    println!("target   {name}");
    if let Some(agent) = &record.agent {
        println!("agent    {}", describe_agent(agent));
    }
    println!("record   {} ({})", record.seq, record_hash);
    println!("tree     {}", tree.hash);
    println!(
        "content  {}, {}, {}",
        plural(tree.agg.files, "file", "files"),
        plural(tree.agg.dirs, "dir", "dirs"),
        human_bytes(tree.agg.bytes)
    );
    let mut changes = Vec::new();
    match &head {
        None => println!("changes  first scan"),
        Some(head) => {
            changes = list_changes(store, &head.record.tree, &tree.hash, false)?;
            if changes.is_empty() {
                println!("changes  none");
            } else if show {
                println!("changes  {}", changes.len());
            } else {
                println!("changes  {}, see: merkletrap changes {name}", changes.len());
            }
        }
    }
    println!(
        "hashed   {}, {}",
        plural(count(&stats.hashed_files), "file", "files"),
        human_bytes(count(&stats.hashed_bytes))
    );
    if base.is_some() {
        println!(
            "reused   {}, {}",
            plural(count(&stats.reused_files), "file hash", "file hashes"),
            plural(
                count(&stats.unchanged_dirs),
                "unchanged dir",
                "unchanged dirs"
            )
        );
    }
    let errors = count(&stats.errors);
    if errors > 0 {
        println!(
            "errors   {} recorded as unreadable",
            plural(errors, "entry", "entries")
        );
        let unreadable = plural(errors, "entry", "entries");
        match &location {
            Location::Remote { .. } if !remote.sudo => eprintln!(
                "merkletrap: warning: {unreadable} unreadable as the ssh user, \
                 scan without --no-sudo to read them as root"
            ),
            // SAFETY: geteuid has no preconditions and cannot fail.
            #[cfg(unix)]
            Location::Local(_) if unsafe { libc::geteuid() } != 0 => eprintln!(
                "merkletrap: warning: {unreadable} unreadable as a regular user, \
                 scan as root to read them"
            ),
            _ => {}
        }
    }
    println!(
        "stored   {}, {}",
        plural(committed.objects as u64, "new object", "new objects"),
        human_bytes(committed.bytes)
    );
    println!("time     {:.2}s", elapsed.as_secs_f64());
    if show && !changes.is_empty() {
        println!();
        print_changes(&changes);
    }
    if let Some(warning) = agent_warning {
        eprintln!("merkletrap: warning: {warning}");
    }
    Ok(())
}

/// Run a scan with a line on stderr that counts what it has seen, on a
/// terminal only. The line appears with the first entry: until then ssh may
/// be asking for a password on the same terminal.
fn with_progress<T>(scan: impl FnOnce(Arc<Stats>) -> Result<T>) -> Result<T> {
    use std::io::IsTerminal;
    use std::sync::mpsc::{RecvTimeoutError, channel};
    use std::time::Duration;
    let stats = Arc::new(Stats::default());
    if !std::io::stderr().is_terminal() {
        return scan(stats);
    }
    let (done, wait) = channel::<()>();
    std::thread::scope(|scope| {
        let counts = Arc::clone(&stats);
        scope.spawn(move || {
            let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
            let mut text = String::new();
            for spin in ['|', '/', '-', '\\'].into_iter().cycle() {
                if wait.recv_timeout(Duration::from_secs(1)) != Err(RecvTimeoutError::Timeout) {
                    break;
                }
                let entries = count(&counts.entries);
                if entries > 0 {
                    text = format!(
                        "{}, {} hashed, {}",
                        plural(entries, "entry", "entries"),
                        plural(count(&counts.hashed_files), "file", "files"),
                        human_bytes(count(&counts.hashed_bytes))
                    );
                }
                if !text.is_empty() {
                    eprint!("\r{spin} {text}\x1b[K");
                }
            }
            if !text.is_empty() {
                eprint!("\r\x1b[K");
            }
        });
        let result = scan(stats);
        drop(done);
        result
    })
}

/// Version and the start of the binary hash.
fn describe_agent(agent: &AgentId) -> String {
    format!("{} {}", agent.version, &agent.binary.to_hex()[..16])
}

/// What changed in the agent of a target since its previous record.
fn agent_change(before: Option<&AgentId>, now: Option<&AgentId>) -> Option<String> {
    let (before, now) = (before?, now?);
    if before.version != now.version {
        Some(format!(
            "the agent changed version: {} -> {}",
            describe_agent(before),
            describe_agent(now)
        ))
    } else if before.binary != now.binary {
        Some(format!(
            "the agent binary changed, same version: {} -> {}",
            describe_agent(before),
            describe_agent(now)
        ))
    } else {
        None
    }
}

/// The options when none are given on the command line.
fn default_options() -> ScanOptions {
    ScanOptions {
        content: true,
        xattrs: true,
        cross_fs: false,
        exclude: Vec::new(),
    }
}

// ---------------------------------------------------------------- history

fn targets(store: &Store) -> Result<()> {
    let registry = Registry::new(store);
    for name in registry.targets()? {
        let head = registry.head(&name)?;
        let signed = registry.signed_seqs(&name)?.last().copied();
        match head {
            Some(head) => println!(
                "{name}  records {}  last {}  signed {}",
                head.record.seq + 1,
                format_time(head.record.time, false),
                signed.map_or_else(|| "never".into(), |seq| format!("up to {seq}"))
            ),
            None => println!("{name}  no records"),
        }
    }
    Ok(())
}

/// The targets that have records, for commands run on all of them.
fn targets_with_records(registry: &Registry<'_>) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for name in registry.targets()? {
        if registry.head(&name)?.is_some() {
            names.push(name);
        }
    }
    if names.is_empty() {
        println!("no targets yet: merkletrap scan DIR");
    }
    Ok(names)
}

fn log_all(store: &Store) -> Result<()> {
    for (i, name) in targets_with_records(&Registry::new(store))?
        .iter()
        .enumerate()
    {
        if i > 0 {
            println!();
        }
        log(store, name)?;
    }
    Ok(())
}

fn log(store: &Store, target: &str) -> Result<()> {
    let registry = Registry::new(store);
    let (name, chain) = chain(&registry, target)?;
    println!("{name}");
    let signed = registry.signed_seqs(&chain[0].record.target)?;
    let mut previous: Option<&Head> = None;
    for head in &chain {
        let record = &head.record;
        let changes = match previous {
            None => "first scan".to_owned(),
            Some(prev) => match count_changes(store, &prev.record.tree, &record.tree)? {
                0 => "no changes".to_owned(),
                n => plural(n, "change", "changes"),
            },
        };
        // The agent where it appears or changes.
        let agent = match (
            &record.agent,
            previous.and_then(|p| p.record.agent.as_ref()),
        ) {
            (Some(now), before) if before != Some(now) => {
                format!("  [agent {}]", describe_agent(now))
            }
            _ => String::new(),
        };
        println!(
            "{:>5}  {}  {}  {:<11}  {}{}{agent}",
            record.seq,
            format_time(record.time, false),
            &record.tree.to_hex()[..16],
            match record.mode {
                ScanMode::Full => "full",
                ScanMode::Incremental => "incremental",
            },
            changes,
            if signed.contains(&record.seq) {
                "  [signed]"
            } else {
                ""
            }
        );
        previous = Some(head);
    }
    Ok(())
}

fn changes(store: &Store, target: &str, seq: Option<u64>, full: bool) -> Result<ExitCode> {
    let registry = Registry::new(store);
    let (name, chain) = chain(&registry, target)?;
    let seq = seq.unwrap_or(chain.len() as u64 - 1);
    let head = chain
        .get(seq as usize)
        .with_context(|| format!("{name} has no record {seq}"))?;
    println!(
        "{name} record {seq}, scan of {}",
        format_time(head.record.time, false)
    );
    let Some(prev) = seq.checked_sub(1).map(|s| &chain[s as usize]) else {
        println!("first scan: nothing to compare with");
        return Ok(ExitCode::SUCCESS);
    };
    let changes = list_changes(store, &prev.record.tree, &head.record.tree, full)?;
    print_changes(&changes);
    let count = changes.len();
    if count == 0 {
        println!("no changes since record {}", seq - 1);
    }
    Ok(if count == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// 8 to 64 hex digits: the start of a tree or record hash.
fn is_hash_prefix(given: &str) -> bool {
    (8..=64).contains(&given.len()) && given.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The changes of the records with this record hash, or that bring a tree
/// with this hash (a tree can come back, as after a revert).
fn changes_of_hash(store: &Store, prefix: &str, full: bool) -> Result<ExitCode> {
    let prefix = prefix.to_ascii_lowercase();
    let registry = Registry::new(store);
    let mut found = Vec::new();
    for name in registry.targets()? {
        let chain = registry.chain(&name)?;
        for (seq, head) in chain.iter().enumerate() {
            let brings_tree = head.record.tree.to_hex().starts_with(&prefix)
                && (seq == 0 || chain[seq - 1].record.tree != head.record.tree);
            if brings_tree || head.hash.to_hex().starts_with(&prefix) {
                found.push((name.clone(), seq as u64));
            }
        }
    }
    if found.is_empty() {
        bail!("no target, tree or record {prefix} (see: merkletrap log)");
    }
    let mut code = ExitCode::SUCCESS;
    for (i, (name, seq)) in found.iter().enumerate() {
        if i > 0 {
            println!();
        }
        if changes(store, name, Some(*seq), full)? != ExitCode::SUCCESS {
            code = ExitCode::from(1);
        }
    }
    Ok(code)
}

/// The changes of the last record of every target.
fn all_changes(store: &Store, full: bool) -> Result<ExitCode> {
    let names = targets_with_records(&Registry::new(store))?;
    let mut code = ExitCode::SUCCESS;
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            println!();
        }
        if changes(store, name, None, full)? != ExitCode::SUCCESS {
            code = ExitCode::from(1);
        }
    }
    Ok(code)
}

fn history(store: &Store, target: &str, path: &str) -> Result<()> {
    let registry = Registry::new(store);
    let (name, chain) = chain(&registry, target)?;
    // An absolute path below the scanned directory is made relative to it.
    let root = name.split_once(':').map_or("", |(_, root)| root);
    let inside = match path.strip_prefix(root) {
        Some(rest) if !root.is_empty() && (rest.is_empty() || rest.starts_with('/')) => rest,
        _ => path,
    };
    let inside = inside.trim_matches('/');
    let reader = TreeReader::new(store);
    let mut previous: Option<Option<Entry>> = None;
    let mut shown = 0;
    for head in &chain {
        let entry = if inside.is_empty() {
            None
        } else {
            reader.lookup(&head.record.tree, inside.as_bytes())?
        };
        let when = format!(
            "{:>5}  {}",
            head.record.seq,
            format_time(head.record.time, false)
        );
        match (&previous, &entry) {
            (None, Some(entry)) => println!("{when}  present  {}", describe(entry)),
            (None, None) => println!("{when}  absent"),
            (Some(None), Some(entry)) => println!("{when}  added    {}", describe(entry)),
            (Some(Some(_)), None) => println!("{when}  removed"),
            (Some(Some(old)), Some(new)) if old != new => {
                let fields = field_changes(old, new);
                let fields = if fields.is_empty() {
                    match (&old.kind, &new.kind) {
                        (EntryKind::Dir { .. }, EntryKind::Dir { .. }) => {
                            "content below changed".to_owned()
                        }
                        _ => "type changed".to_owned(),
                    }
                } else {
                    fields.join(", ")
                };
                println!("{when}  modified {fields}");
            }
            _ => {
                previous = Some(entry);
                continue;
            }
        }
        shown += 1;
        previous = Some(entry);
    }
    if shown == 1 {
        println!(
            "no changes in {}",
            plural(chain.len() as u64, "record", "records")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------- signatures

fn all_or_given(registry: &Registry<'_>, given: &[String]) -> Result<Vec<String>> {
    if given.is_empty() {
        return Ok(registry.targets()?);
    }
    given.iter().map(|t| target_name(registry, t)).collect()
}

fn sign(
    store: &Store,
    targets: &[String],
    key_file: Option<&Path>,
    passphrase: &PassphraseArgs,
) -> Result<()> {
    let registry = Registry::new(store);
    let public = registry
        .public_key()?
        .context("no key in the store: merkletrap key generate")?;
    let secret = match key_file {
        Some(file) => SecretKey::parse(&std::fs::read(file)?)?,
        None => registry
            .secret_key()?
            .context("no secret key in the store: use --key FILE")?,
    };
    if secret.public().fingerprint() != public.fingerprint() {
        bail!("the secret key is not the key of the store");
    }

    // What would be signed, before asking for the passphrase.
    let mut work = Vec::new();
    for name in all_or_given(&registry, targets)? {
        let chain = registry.chain(&name)?;
        let Some(head) = chain.last() else { continue };
        let signed = registry.signed_seqs(&name)?;
        if signed.contains(&head.record.seq) {
            println!("{name}: record {} already signed", head.record.seq);
            continue;
        }
        let last_signed = signed.last().and_then(|seq| chain.get(*seq as usize));
        let since = match last_signed {
            Some(prev) => format!(
                "{} since signed record {}",
                plural(
                    count_changes(store, &prev.record.tree, &head.record.tree)?,
                    "change",
                    "changes"
                ),
                prev.record.seq
            ),
            None => "first signature".to_owned(),
        };
        println!(
            "{name}: record {} of {}, {since}",
            head.record.seq,
            format_time(head.record.time, false)
        );
        work.push((name, head.clone()));
    }
    if work.is_empty() {
        return Ok(());
    }
    let passphrase = if secret.is_protected() {
        Some(read_passphrase(
            passphrase,
            "Passphrase of the signing key: ",
        )?)
    } else {
        None
    };
    secret
        .check_passphrase(passphrase.as_deref())
        .map_err(|e| anyhow::anyhow!("{e}, nothing signed"))?;
    for (name, head) in work {
        let signature = secret.sign(passphrase.as_deref(), &head.record.encode())?;
        registry.add_signature(&name, head.record.seq, &signature)?;
        println!("{name}: signed record {}", head.record.seq);
    }
    println!("key {}", public.fingerprint());
    Ok(())
}

fn verify(store: &Store, targets: &[String], expected: Option<&str>) -> Result<ExitCode> {
    let registry = Registry::new(store);
    let key = registry.public_key()?;
    match &key {
        Some(key) => println!("key {} ({})", key.fingerprint(), key.algorithm()),
        None => println!("no key in the store"),
    }
    if expected.is_none() {
        println!("warning: no --expect-key, the key above is trusted as found in the store");
    }
    let mut good = true;
    let names = if targets.is_empty() {
        let (names, problems) = registry.list_targets()?;
        for problem in problems {
            good = false;
            match problem.split_once(": ") {
                Some((dir, why)) => println!("{dir}: FAILED\n  {why}"),
                None => println!("{problem}: FAILED"),
            }
        }
        names
    } else {
        all_or_given(&registry, targets)?
    };
    for name in names {
        let report = registry.verify(&name, expected)?;
        let signed = match report.last_signed() {
            Some(seq) => match report.unsigned() {
                0 => format!("signed up to record {seq}"),
                n => format!(
                    "signed up to record {seq}, {} after it",
                    plural(n, "unsigned record", "unsigned records")
                ),
            },
            None => "never signed".to_owned(),
        };
        if report.problems.is_empty() {
            let records = plural(report.records, "record", "records");
            println!("{name}: ok, {records}, {signed}");
        } else {
            good = false;
            let records = plural(report.records, "record", "records");
            println!("{name}: FAILED, {records}, {signed}");
            for problem in &report.problems {
                println!("  {problem}");
            }
        }
    }
    Ok(if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn checkpoint(store_path: &Path, command: CheckpointCommand) -> Result<()> {
    match command {
        CheckpointCommand::Export { target, seq, dir } => {
            let store = Store::open(store_path, Mode::Read)?;
            let registry = Registry::new(&store);
            let (name, chain) = chain(&registry, &target)?;
            let seq = seq.unwrap_or(chain.len() as u64 - 1);
            let head = chain
                .get(seq as usize)
                .with_context(|| format!("{name} has no record {seq}"))?;
            std::fs::create_dir_all(&dir)?;
            let record_file = dir.join(format!("record-{seq}.bin"));
            std::fs::write(&record_file, head.record.encode())?;
            println!("{}", record_file.display());
            if let Some(signature) = registry.signature(&name, seq)? {
                let file = dir.join(format!("record-{seq}.sig"));
                std::fs::write(&file, signature)?;
                println!("{}", file.display());
            }
            if let Some(key) = registry.public_key()? {
                let file = dir.join("key.asc");
                std::fs::write(&file, key.to_armored()?)?;
                println!("{}", file.display());
            }
        }
        CheckpointCommand::Import {
            target,
            seq,
            signature,
        } => {
            let store = Store::open(store_path, Mode::Write)?;
            let registry = Registry::new(&store);
            let name = target_name(&registry, &target)?;
            registry.add_signature(&name, seq, &std::fs::read(&signature)?)?;
            println!("{name}: signature of record {seq} added");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- trees

fn ls(store: &Store, tree: &str, inside: Option<&str>) -> Result<()> {
    let registry = Registry::new(store);
    let tree = resolve_tree(&registry, tree)?;
    let reader = TreeReader::new(store);
    let dir = match inside.filter(|p| !p.trim_matches('/').is_empty()) {
        None => tree,
        Some(inside) => match reader.lookup(&tree, inside.as_bytes())? {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(version: &str, binary: u8) -> AgentId {
        AgentId {
            version: version.into(),
            binary: Hash([binary; 32]),
        }
    }

    #[test]
    fn agent_changes_are_told_apart() {
        let a = agent("0.1.0", 1);
        assert_eq!(agent_change(Some(&a), Some(&a)), None);
        assert_eq!(agent_change(None, Some(&a)), None);
        assert_eq!(agent_change(Some(&a), None), None);
        let upgraded = agent_change(Some(&a), Some(&agent("0.2.0", 2))).unwrap();
        assert!(upgraded.contains("changed version"), "{upgraded}");
        let replaced = agent_change(Some(&a), Some(&agent("0.1.0", 2))).unwrap();
        assert!(replaced.contains("same version"), "{replaced}");
    }
}
