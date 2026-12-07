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

#[derive(Parser)]
#[command(
    version,
    about = "Filesystem integrity monitoring with Merkle trees and post-quantum signed roots"
)]
pub struct Cli {
    /// Store directory.
    #[arg(long, env = "MERKLETRAP_STORE", global = true)]
    store: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Create a new store.
    Init {
        #[arg(long, default_value = "blake3", value_parser = ["blake3", "sha3-256"])]
        hash: String,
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
    Scan {
        path: String,
        /// Target name. Default: HOST:PATH.
        #[arg(long)]
        name: Option<String>,
        /// Ignore the last scan: read and hash everything.
        #[arg(long)]
        full: bool,
        #[command(flatten)]
        options: OptionArgs,
        /// Command that runs ssh, with its options (like rsync -e).
        #[arg(long, env = "MERKLETRAP_SSH", default_value = "ssh")]
        ssh: String,
        /// merkletrap on the remote host, with a prefix if needed
        /// (like rsync --rsync-path), such as "sudo merkletrap". For sudo,
        /// allow only the agent, with its argument, in sudoers:
        /// `monitor ALL=(root) NOPASSWD: /usr/local/bin/merkletrap agent`.
        /// Never allow merkletrap with any arguments: its other commands
        /// write files where they are told.
        #[arg(long, env = "MERKLETRAP_REMOTE_BIN", default_value = "merkletrap")]
        remote_bin: String,
    },
    /// Serve a remote scan on stdin and stdout (started by scan over ssh).
    #[command(hide = true)]
    Agent,
    /// List the targets.
    Targets,
    /// List the records of a target.
    Log { target: String },
    /// Show what changed in one record of a target (default: the last).
    Changes { target: String, seq: Option<u64> },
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
    Diff { old: String, new: String },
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

#[derive(Args, Clone)]
pub struct OptionArgs {
    /// Record metadata only, do not hash file content.
    #[arg(long)]
    no_content: bool,
    /// Do not record extended attributes.
    #[arg(long)]
    no_xattrs: bool,
    /// Descend into other filesystems.
    #[arg(long)]
    cross_fs: bool,
    /// Leave out a path and everything below it (absolute for a remote scan).
    #[arg(long)]
    exclude: Vec<String>,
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
    match commands::run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("merkletrap: {error:#}");
            ExitCode::from(2)
        }
    }
}
