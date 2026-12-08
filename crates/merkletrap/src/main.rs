// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! merkletrap command line.

mod commands;
#[cfg(target_os = "linux")]
mod sandbox;
mod show;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

/// The command list of `merkletrap --help`: everyday commands first.
const HELP: &str = "\
{about-with-newline}
{usage-heading} {usage}

Everyday commands:
  init       Create the store (default ~/.merkletrap) and its signing key
  scan       Scan a directory, here or on [USER@]HOST:/PATH over ssh
  changes    Show what the last scan of each target changed
  sign       Sign the last record of every target
  verify     Check the chains and signatures of every target

Reading the history:
  targets    List the targets
  log        List the records of a target
  history    Show every change of one path
  ls         List a directory as it was in a record
  diff       Show what changed from one tree to another

Advanced commands:
  key        Generate, import or show the signing key
  checkpoint Move checkpoints to and from an offline signer
  stats      Store statistics
  help       Print the help of a command

Options:
{options}

  merkletrap help COMMAND, or merkletrap COMMAND --help, for its options.
";

#[derive(Parser)]
#[command(
    version,
    about = "Filesystem integrity monitoring with Merkle trees and post-quantum signed roots",
    help_template = HELP
)]
pub struct Cli {
    /// Store directory. Default: ~/.merkletrap.
    #[arg(long, env = "MERKLETRAP_STORE", global = true)]
    store: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create the store (default ~/.merkletrap) and its signing key.
    ///
    /// Asks for the store directory, unless --store or MERKLETRAP_STORE gives
    /// it or stdin is not a terminal (then ~/.merkletrap). The passphrase
    /// comes from --passphrase-file or MERKLETRAP_PASSPHRASE without asking.
    Init {
        /// Do not generate a key: import one later, or sign offline
        /// with pqp (see key and checkpoint).
        #[arg(long)]
        no_key: bool,
        /// Hash of the store objects.
        #[arg(long, default_value = "blake3", value_parser = ["blake3", "sha3-256"],
              help_heading = "Advanced")]
        hash: String,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Manage the signing key of the store.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Scan a directory and append a record to its target.
    ///
    /// PATH is a local directory or [USER@]HOST:/PATH on another host, read
    /// over ssh by `merkletrap agent` installed there, like rsync.
    /// Starts from the last scan of the target: files whose inode, ctime,
    /// size and mtime did not change are not read again.
    ///
    /// A running system reports on itself, a remote one too: fine for
    /// everyday checks, not against root on that host. For that, scan its
    /// disk offline, mounted read-only on another machine.
    Scan {
        path: String,
        /// Also list the changes, as `changes` does.
        #[arg(long)]
        show: bool,
        /// Target name. Default: HOST:PATH.
        #[arg(long, help_heading = "Advanced")]
        name: Option<String>,
        /// Ignore the last scan: read and hash everything.
        #[arg(long, help_heading = "Advanced")]
        full: bool,
        #[command(flatten)]
        options: OptionArgs,
        /// Command that runs ssh, with its options (like rsync -e).
        #[arg(
            long,
            env = "MERKLETRAP_SSH",
            default_value = "ssh",
            help_heading = "Remote"
        )]
        ssh: String,
        /// merkletrap on the remote host, when it is not in the PATH there
        /// (like rsync --rsync-path).
        #[arg(
            long,
            env = "MERKLETRAP_REMOTE_BIN",
            default_value = "merkletrap",
            help_heading = "Remote"
        )]
        remote_bin: String,
        /// Run the remote agent as the ssh user, not as root with sudo.
        /// Files that user cannot read are recorded as errors.
        ///
        /// By default the agent runs with `sudo -n`. Allow only the agent,
        /// with its argument, in sudoers on the remote host:
        /// `monitor ALL=(root) NOPASSWD: /usr/local/bin/merkletrap agent`.
        /// Never allow merkletrap with any arguments: its other commands
        /// write files where they are told.
        #[arg(long, help_heading = "Remote")]
        no_sudo: bool,
    },
    /// Serve a remote scan on stdin and stdout (started by scan over ssh).
    #[command(hide = true)]
    Agent,
    /// List the targets.
    Targets,
    /// List the records of every target, or of TARGET.
    Log { target: Option<String> },
    /// Show what the last scan of each target changed.
    ///
    /// With TARGET, only that target, and with SEQ, its record SEQ.
    /// TARGET can also be the hash of a tree or of a record, or its first
    /// 8 or more digits, as `log` and `scan` show them.
    Changes {
        target: Option<String>,
        #[arg(requires = "target")]
        seq: Option<u64>,
        /// Also list directories whose mtime or size changed because of
        /// the changes listed inside them.
        #[arg(long)]
        full: bool,
    },
    /// Show every change of one path across the records of a target.
    History {
        target: String,
        /// Path inside the target.
        path: String,
    },
    /// Sign the last record of targets (default: all targets).
    Sign {
        targets: Vec<String>,
        /// Secret key file, instead of the one in the store.
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Check the chains and signatures of targets (default: all targets).
    Verify {
        targets: Vec<String>,
        /// Fingerprint the store key must have, known out of band.
        #[arg(long, env = "MERKLETRAP_KEY")]
        expect_key: Option<String>,
    },
    /// Move checkpoints to and from an offline signer.
    #[command(subcommand)]
    Checkpoint(CheckpointCommand),
    /// List a directory: TREE is a tree hash, TARGET or TARGET@SEQ.
    Ls {
        tree: String,
        /// Path inside the tree.
        path: Option<String>,
    },
    /// Show what changed from one tree to another (hash, TARGET or TARGET@SEQ).
    Diff {
        old: String,
        new: String,
        /// Also list directories whose mtime or size changed because of
        /// the changes listed inside them.
        #[arg(long)]
        full: bool,
    },
    /// Store statistics.
    Stats,
}

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Generate a post-quantum OpenPGP v6 signing key.
    Generate {
        /// User ID. Default: merkletrap HOST.
        #[arg(long)]
        uid: Option<String>,
        #[arg(long, default_value = "ml-dsa-65+ed25519", value_parser = [
            "ml-dsa-65+ed25519", "ml-dsa-87+ed448", "slh-dsa-shake-128s", "slh-dsa-shake-256s"
        ])]
        suite: String,
        /// Write the secret key to this file instead of the store
        /// (offline signing, or a key kept apart from the store).
        #[arg(long)]
        secret_out: Option<PathBuf>,
        /// Replace a different key already in the store.
        #[arg(long)]
        replace: bool,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Use an existing key, such as one made by pqp.
    Import {
        /// Public key file.
        public: PathBuf,
        /// Secret key file, to keep it in the store.
        #[arg(long)]
        secret: Option<PathBuf>,
        /// Replace a different key already in the store.
        #[arg(long)]
        replace: bool,
    },
    /// Show the key of the store.
    Show,
}

#[derive(Subcommand)]
pub enum CheckpointCommand {
    /// Write a record, its signature if any and the public key to a directory.
    /// Check with: pqp --verify record-N.sig record-N.bin
    Export {
        target: String,
        /// Default: the last record.
        #[arg(long)]
        seq: Option<u64>,
        dir: PathBuf,
    },
    /// Add a signature made elsewhere.
    Import {
        target: String,
        seq: u64,
        signature: PathBuf,
    },
}

/// Fixed by the first scan of a target.
#[derive(Args, Clone)]
#[command(next_help_heading = "Target options (fixed by its first scan)")]
pub struct OptionArgs {
    /// Leave out a path and everything below it (absolute for a remote scan).
    #[arg(long)]
    exclude: Vec<String>,
    /// Descend into other filesystems.
    #[arg(long)]
    cross_fs: bool,
    /// Record metadata only, do not hash file content.
    #[arg(long)]
    no_content: bool,
    /// Do not record extended attributes.
    #[arg(long)]
    no_xattrs: bool,
}

#[derive(Args, Clone)]
pub struct PassphraseArgs {
    /// Read the passphrase from the first line of a file
    /// (or set MERKLETRAP_PASSPHRASE). Default: ask.
    #[arg(long)]
    passphrase_file: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Agent = cli.command {
        // Its protections exist on Linux only: elsewhere the agent refuses,
        // and the local side shows why.
        #[cfg(not(target_os = "linux"))]
        return match mt_scan::refuse_agent(
            std::io::stdin(),
            std::io::stdout(),
            "the agent runs only on Linux",
        ) {
            Ok(()) => ExitCode::from(2),
            Err(error) => {
                eprintln!("merkletrap agent: {error}");
                ExitCode::from(2)
            }
        };
        // First, while the process has a single thread.
        #[cfg(target_os = "linux")]
        match sandbox::restrict() {
            Ok(applied) if applied.landlock.is_none() => {
                eprintln!("merkletrap agent: warning: Landlock not available")
            }
            Ok(_) => {}
            Err(error) => {
                eprintln!("merkletrap agent: cannot restrict itself: {error}");
                return ExitCode::from(2);
            }
        }
        // No store: the agent only reads the filesystem of its host.
        #[cfg(target_os = "linux")]
        return match commands::agent() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("merkletrap agent: {error:#}");
                ExitCode::from(2)
            }
        };
    }
    // Output cut short, as by `| head`, ends quietly. Not for scan: it
    // writes to ssh and must report its end.
    #[cfg(unix)]
    if !matches!(cli.command, Command::Scan { .. }) {
        // SAFETY: still a single thread, nothing else handles SIGPIPE.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match commands::run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("merkletrap: {error:#}");
            ExitCode::from(2)
        }
    }
}
