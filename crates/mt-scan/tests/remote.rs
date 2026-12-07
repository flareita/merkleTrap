// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Scans through the agent protocol give the same trees as local scans.
//! The agent runs in a thread, connected by pipes.

use std::fs;
use std::io::{Read, Write, pipe};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use mt_cas::{Mode, Store};
use mt_core::HashAlgo;
use mt_engine::TreeWriter;
use mt_scan::{
    AGENT_PROTOCOL, AgentSelf, Base, Error, Hints, Known, Options, Output, RemoteSource, Request,
    hints, refuse_agent, scan, scan_path, serve_agent,
};

struct Fixture {
    _dir: tempfile::TempDir,
    data: PathBuf,
    store: Store,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    fs::create_dir(&data).unwrap();
    let store_path = dir.path().join("store");
    Store::init(&store_path, HashAlgo::Blake3).unwrap();
    let store = Store::open(&store_path, Mode::Write).unwrap();
    Fixture {
        _dir: dir,
        data,
        store,
    }
}

fn request(root: &Path) -> Request {
    Request {
        root: root.as_os_str().as_encoded_bytes().to_vec(),
        algo: HashAlgo::Blake3,
        hash_content: true,
        xattrs: true,
        cross_fs: false,
        exclude: Vec::new(),
    }
}

fn remote(store: &Store, root: &Path, base: Option<&Base>) -> Output {
    let writer = TreeWriter::new(store).unwrap();
    let hints = match base {
        Some(base) => hints(&writer, base).unwrap(),
        None => Vec::new(),
    };
    let (agent_in, to_agent) = pipe().unwrap();
    let (from_agent, agent_out) = pipe().unwrap();
    let agent = std::thread::spawn(move || {
        let binary = std::env::current_exe().unwrap();
        let me = AgentSelf {
            host: "remote",
            version: "9.9.9",
            binary: &binary,
        };
        serve_agent(agent_in, agent_out, &me)
    });
    let source = RemoteSource::start(from_agent, to_agent, &request(root), &hints).unwrap();
    assert_eq!(source.host(), "remote");
    assert_eq!(source.agent().version, "9.9.9");
    let binary = fs::read(std::env::current_exe().unwrap()).unwrap();
    assert_eq!(source.agent().binary, HashAlgo::Blake3.content(&binary));
    let output = scan(&source, &writer, base).unwrap();
    source.finish().unwrap();
    agent.join().unwrap().unwrap();
    writer.commit().unwrap();
    output
}

fn local(store: &Store, root: &Path) -> Output {
    let writer = TreeWriter::new(store).unwrap();
    let output = scan_path(root, Options::default(), &writer, None).unwrap();
    writer.commit().unwrap();
    output
}

fn settled(output: &Output) -> Base {
    Base {
        tree: output.tree.hash,
        shadow: output.shadow,
        started: i64::MAX,
    }
}

#[test]
fn remote_scans_match_local_scans() {
    let f = fixture();
    fs::create_dir_all(f.data.join("big")).unwrap();
    for i in 0..400 {
        fs::write(f.data.join(format!("big/f{i:04}")), format!("{i}")).unwrap();
    }
    fs::create_dir_all(f.data.join("a/b")).unwrap();
    fs::write(f.data.join("a/b/c"), b"c").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a/b/c", f.data.join("link")).unwrap();

    let first = remote(&f.store, &f.data, None);
    let full = local(&f.store, &f.data);
    assert_eq!(first.tree, full.tree);
    assert_eq!(first.shadow, full.shadow);

    // Unchanged: nothing hashed, every hash reused through the hints.
    let again = remote(&f.store, &f.data, Some(&settled(&first)));
    assert_eq!(again.tree, first.tree);
    assert_eq!(again.stats.hashed_files.load(Ordering::Relaxed), 0);
    assert_eq!(again.stats.reused_files.load(Ordering::Relaxed), 401);

    std::thread::sleep(Duration::from_millis(15));
    fs::write(f.data.join("big/f0007"), b"changed").unwrap();
    fs::remove_dir_all(f.data.join("a/b")).unwrap();
    fs::write(f.data.join("new"), b"new").unwrap();
    let changed = remote(&f.store, &f.data, Some(&settled(&again)));
    let full = local(&f.store, &f.data);
    assert_eq!(changed.tree, full.tree);
    assert_eq!(changed.shadow, full.shadow);
    assert_eq!(changed.stats.hashed_files.load(Ordering::Relaxed), 2);
}

#[cfg(unix)]
#[test]
fn unreadable_remote_directory_is_recorded() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    fs::create_dir(f.data.join("closed")).unwrap();
    fs::write(f.data.join("closed/x"), b"x").unwrap();
    fs::set_permissions(f.data.join("closed"), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(f.data.join("closed")).is_ok() {
        return; // running as root
    }
    let output = remote(&f.store, &f.data, None);
    let full = local(&f.store, &f.data);
    fs::set_permissions(f.data.join("closed"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(output.tree, full.tree);
    assert_eq!(output.stats.errors.load(Ordering::Relaxed), 1);
}

/// Run `agent` as the other side and return the error of the scan.
fn scan_against(agent: impl FnOnce(&mut dyn Read, &mut dyn Write) + Send + 'static) -> Error {
    let f = fixture();
    let writer = TreeWriter::new(&f.store).unwrap();
    let (mut agent_in, to_agent) = pipe().unwrap();
    let (from_agent, mut agent_out) = pipe().unwrap();
    let thread = std::thread::spawn(move || agent(&mut agent_in, &mut agent_out));
    let result =
        RemoteSource::start(from_agent, to_agent, &request(&f.data), &[]).and_then(|source| {
            scan(&source, &writer, None)?;
            source.finish()
        });
    thread.join().unwrap();
    result.expect_err("the scan must fail")
}

fn frame(out: &mut dyn Write, payload: &[u8]) {
    out.write_all(&(payload.len() as u32).to_le_bytes())
        .unwrap();
    out.write_all(payload).unwrap();
}

#[test]
fn other_protocol_version_is_refused() {
    let error = scan_against(|_, out| frame(out, b"merkletrap agent 0"));
    assert!(error.to_string().contains("agent 0"), "{error}");
}

#[test]
fn agent_that_stops_fails_the_scan() {
    let error = scan_against(|input, out| {
        let mut sink = Vec::new();
        let _ = input.read_to_end(&mut sink);
        frame(out, AGENT_PROTOCOL);
        let mut start = vec![10, 1, b'/'];
        start.extend([0, 0]); // started 0, empty host
        start.extend([1, b'1']); // version "1"
        start.extend([0u8; 32]); // binary hash
        frame(out, &start);
    });
    assert!(matches!(error, Error::Agent(_)), "{error}");
}

#[test]
fn agent_claiming_unchanged_content_is_refused() {
    let error = scan_against(|input, out| {
        let mut sink = Vec::new();
        let _ = input.read_to_end(&mut sink);
        frame(out, AGENT_PROTOCOL);
        let mut start = vec![10, 1, b'/', 0, 0, 1, b'1'];
        start.extend([0u8; 32]);
        frame(out, &start);
        // One file "f", size 1, content "unchanged" with no hint given.
        let mut dir = vec![11, 0, 1, 1, b'f', 0];
        dir.extend([0, 0, 0, 0, 0]); // meta
        dir.extend([1, 1]); // size 1
        dir.push(0); // no mtime
        dir.extend([5, 0]); // ino 5, no ctime
        dir.push(0); // no xattrs
        dir.push(1); // content unchanged
        frame(out, &dir);
        frame(out, &[13]);
    });
    assert!(matches!(error, Error::Source(_)), "{error}");
}

#[test]
fn refusing_agent_reads_every_hint_and_explains() {
    let f = fixture();
    // More hints than a pipe holds: the local side writes them all first.
    let many: Hints = (0..50_000u64)
        .map(|i| {
            let known = Known {
                ino: i,
                ctime: 1,
                size: Some(i),
                mtime: Some(1),
            };
            (format!("file{i}").into_bytes(), known)
        })
        .collect();
    let hints = vec![(Vec::new(), many)];
    let (agent_in, to_agent) = pipe().unwrap();
    let (from_agent, agent_out) = pipe().unwrap();
    let agent = std::thread::spawn(move || refuse_agent(agent_in, agent_out, "not here"));
    let error = RemoteSource::start(from_agent, to_agent, &request(&f.data), &hints)
        .err()
        .expect("refused");
    agent.join().unwrap().unwrap();
    assert!(error.to_string().contains("not here"), "{error}");
}
