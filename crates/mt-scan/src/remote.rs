// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Scans of another host over ssh, like rsync: `merkletrap agent` runs on
//! the remote host, lists directories and hashes files, and keeps nothing.
//! Store, shadow, key and signatures stay on this side.
//!
//! The local side sends the request and what the previous scan knew of
//! each entry (the hints), then reads the listings while the agent walks
//! the tree in parallel. No round trip per directory or file.
//!
//! Frames: u32 little-endian length, then the payload, whose first byte is
//! the message type.

use std::collections::HashMap;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use mt_core::{AgentId, Hash, HashAlgo};
use rayon::prelude::*;

use crate::local::{LocalSource, Options, os_code, path_from_bytes};
use crate::source::{Hints, Listed, ListedKind, Source};
use crate::wire::{In, Out, invalid};
use crate::{Error, Result};

/// First frame in both directions. Changes with any incompatible change.
pub const AGENT_PROTOCOL: &[u8] = b"merkletrap agent 2";

const MAX_FRAME: usize = 1 << 30;

// Local to agent.
const REQUEST: u8 = 1;
const HINTS: u8 = 2;
const END_HINTS: u8 = 3;
// Agent to local.
const START: u8 = 10;
const DIR: u8 = 11;
const DIR_ERROR: u8 = 12;
const DONE: u8 = 13;
const FATAL: u8 = 14;

/// What to scan on the remote host.
#[derive(Clone, Debug)]
pub struct Request {
    /// Absolute path on the remote host.
    pub root: Vec<u8>,
    pub algo: HashAlgo,
    pub hash_content: bool,
    pub xattrs: bool,
    pub cross_fs: bool,
    /// Absolute paths on the remote host.
    pub exclude: Vec<Vec<u8>>,
}

fn write_frame(out: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len()).map_err(|_| invalid("frame too large"))?;
    out.write_all(&len.to_le_bytes())?;
    out.write_all(payload)
}

/// `None` at a clean end of the stream.
fn read_frame(input: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match input.read_exact(&mut len) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    let mut payload = vec![0u8; len];
    input.read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn message(kind: u8) -> Out {
    let mut out = Out::default();
    out.u8(kind);
    out
}

// ---------------------------------------------------------------- agent

/// Plain content hash of a file, read whole.
fn hash_binary(path: &Path, algo: HashAlgo) -> io::Result<Hash> {
    let bytes = std::fs::read(path)?;
    Ok(algo.content(&bytes))
}

/// Answer a scan request with an error, for a host where the agent does
/// not run. The request is read to its end, so that the local side is not
/// left blocked writing its hints.
pub fn refuse_agent(mut input: impl Read, output: impl Write, why: &str) -> io::Result<()> {
    let mut output = BufWriter::new(output);
    write_frame(&mut output, AGENT_PROTOCOL)?;
    let mut out = message(FATAL);
    out.bytes(why.as_bytes());
    write_frame(&mut output, &out.0)?;
    output.flush()?;
    while let Some(frame) = read_frame(&mut input)? {
        if frame.first() == Some(&END_HINTS) {
            break;
        }
    }
    Ok(())
}

/// This agent, as it describes itself in its answer.
pub struct AgentSelf<'a> {
    /// The name of this host.
    pub host: &'a str,
    /// The version of this agent.
    pub version: &'a str,
    /// Its executable, hashed with the algorithm of the request
    /// (`/proc/self/exe` on Linux).
    pub binary: &'a Path,
}

/// Serve one scan request: read it from `input`, write the listings to
/// `output`.
pub fn serve_agent(
    mut input: impl Read,
    output: impl Write + Send,
    me: &AgentSelf<'_>,
) -> io::Result<()> {
    let output = Mutex::new(BufWriter::with_capacity(1 << 20, output));
    let send = |payload: &[u8]| -> io::Result<()> {
        let mut output = output.lock().expect("output lock");
        write_frame(&mut *output, payload)
    };
    let fatal = |why: String| -> io::Result<()> {
        let mut out = message(FATAL);
        out.bytes(why.as_bytes());
        send(&out.0)?;
        output.lock().expect("output lock").flush()
    };

    if read_frame(&mut input)?.as_deref() != Some(AGENT_PROTOCOL) {
        send(AGENT_PROTOCOL)?;
        return fatal(format!(
            "this agent speaks {}, update merkletrap on both sides",
            String::from_utf8_lossy(AGENT_PROTOCOL)
        ));
    }
    let request = read_frame(&mut input)?.ok_or_else(|| invalid("no request"))?;
    let mut reader = In(&request);
    if reader.u8()? != REQUEST {
        return Err(invalid("expected a request"));
    }
    let root = path_from_bytes(reader.bytes()?);
    let algo = reader.algo()?;
    let flags = reader.u8()?;
    let mut exclude = Vec::new();
    for _ in 0..reader.varint()? {
        exclude.push(path_from_bytes(reader.bytes()?));
    }
    reader.finish()?;

    let mut hints: HashMap<Vec<u8>, Hints> = HashMap::new();
    loop {
        let frame = read_frame(&mut input)?.ok_or_else(|| invalid("hints cut short"))?;
        let mut reader = In(&frame);
        match reader.u8()? {
            END_HINTS => break,
            HINTS => {
                let dir = reader.bytes()?.to_vec();
                let count = reader.varint()?;
                let entry = hints.entry(dir).or_default();
                for _ in 0..count {
                    let (name, known) = reader.known()?;
                    entry.insert(name, known);
                }
                reader.finish()?;
            }
            _ => return Err(invalid("expected hints")),
        }
    }

    send(AGENT_PROTOCOL)?;
    let options = Options {
        hash_content: flags & 1 != 0,
        xattrs: flags & 2 != 0,
        one_file_system: flags & 4 == 0,
        exclude,
    };
    let source = match LocalSource::new(&root, options, algo) {
        Ok(source) => source,
        Err(error) => return fatal(error.to_string()),
    };
    let binary = match hash_binary(me.binary, algo) {
        Ok(hash) => hash,
        Err(error) => return fatal(format!("cannot hash its own binary: {error}")),
    };
    let mut start = message(START);
    start.bytes(source.root().as_os_str().as_encoded_bytes());
    start.zvarint(source.started());
    start.bytes(me.host.as_bytes());
    start.bytes(me.version.as_bytes());
    start.hash(&binary);
    send(&start.0)?;

    let empty = Hints::new();
    let failed = Mutex::new(None::<io::Error>);
    walk(&source, Vec::new(), &hints, &empty, &send, &failed);
    if let Some(error) = failed.into_inner().expect("error lock") {
        return Err(error);
    }
    send(&message(DONE).0)?;
    output.lock().expect("output lock").flush()
}

fn walk(
    source: &LocalSource,
    dir: Vec<u8>,
    hints: &HashMap<Vec<u8>, Hints>,
    empty: &Hints,
    send: &(dyn Fn(&[u8]) -> io::Result<()> + Sync),
    failed: &Mutex<Option<io::Error>>,
) {
    if failed.lock().expect("error lock").is_some() {
        return;
    }
    let listing = match source.list(&dir, hints.get(&dir).unwrap_or(empty)) {
        Ok(listing) => listing,
        Err(_) => unreachable!("the local source never fails as a whole"),
    };
    let result = match listing {
        Ok(listing) => {
            let mut out = message(DIR);
            out.bytes(&dir);
            out.varint(listing.len() as u64);
            for listed in &listing {
                out.listed(listed);
            }
            let result = send(&out.0);
            let subdirs: Vec<Vec<u8>> = listing
                .iter()
                .filter(|listed| listed.kind == ListedKind::Dir)
                .map(|listed| {
                    let mut path = dir.clone();
                    if !path.is_empty() {
                        path.push(b'/');
                    }
                    path.extend_from_slice(listed.name.as_bytes());
                    path
                })
                .collect();
            if result.is_ok() {
                subdirs
                    .into_par_iter()
                    .for_each(|subdir| walk(source, subdir, hints, empty, send, failed));
            }
            result
        }
        Err(error) => {
            let mut out = message(DIR_ERROR);
            out.bytes(&dir);
            out.varint(u64::from(os_code(&error)));
            send(&out.0)
        }
    };
    if let Err(error) = result {
        failed.lock().expect("error lock").get_or_insert(error);
    }
}

// ---------------------------------------------------------------- local side

type Listing = Result<Vec<Listed>, u32>;

/// One directory: its listing once it arrives, and the scan thread waiting
/// for it. Each slot has its own condition variable, so an arriving listing
/// wakes only the thread that waits for it.
#[derive(Default)]
struct Slot {
    listing: Mutex<Option<Listing>>,
    ready: Condvar,
}

#[derive(Default)]
struct State {
    slots: HashMap<Vec<u8>, Arc<Slot>>,
    /// Set when the agent is done or failed: no more listings will come.
    end: Option<Result<(), String>>,
}

impl State {
    fn slot(&mut self, dir: &[u8]) -> Arc<Slot> {
        self.slots.entry(dir.to_vec()).or_default().clone()
    }
}

/// The tree of another host, through a running agent.
pub struct RemoteSource {
    state: Arc<Mutex<State>>,
    root: Vec<u8>,
    host: String,
    agent: AgentId,
    started: i64,
    child: Option<Child>,
    reader: Option<JoinHandle<()>>,
}

impl RemoteSource {
    /// Start the agent with `command` (such as `ssh host merkletrap agent`)
    /// and send it the request and the hints of the previous scan.
    pub fn spawn(
        mut command: Command,
        request: &Request,
        hints: &[(Vec<u8>, Hints)],
    ) -> Result<Self> {
        let program = command.get_program().to_string_lossy().into_owned();
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|source| Error::Io {
                path: PathBuf::from(program),
                source,
            })?;
        let input = child.stdin.take().expect("piped");
        let output = child.stdout.take().expect("piped");
        match Self::start(output, input, request, hints) {
            Ok(mut source) => {
                source.child = Some(child);
                Ok(source)
            }
            Err(Error::Agent(reason)) => Err(Error::AgentStart {
                reason,
                exit: exit_code(&mut child),
            }),
            Err(error) => Err(error),
        }
    }

    /// Talk to an agent over the given streams.
    pub fn start(
        from_agent: impl Read + Send + 'static,
        to_agent: impl Write,
        request: &Request,
        hints: &[(Vec<u8>, Hints)],
    ) -> Result<Self> {
        let lost = |error: io::Error| Error::Agent(error.to_string());
        let mut from_agent = std::io::BufReader::with_capacity(1 << 20, from_agent);
        let mut to_agent = BufWriter::new(to_agent);
        let sent: io::Result<()> = (|| {
            write_frame(&mut to_agent, AGENT_PROTOCOL)?;
            let mut out = message(REQUEST);
            out.bytes(&request.root);
            out.algo(request.algo);
            out.u8(u8::from(request.hash_content)
                | (u8::from(request.xattrs) << 1)
                | (u8::from(request.cross_fs) << 2));
            out.varint(request.exclude.len() as u64);
            for path in &request.exclude {
                out.bytes(path);
            }
            write_frame(&mut to_agent, &out.0)?;
            for (dir, hints) in hints {
                let mut out = message(HINTS);
                out.bytes(dir);
                out.varint(hints.len() as u64);
                for (name, known) in hints {
                    out.known(name, known);
                }
                write_frame(&mut to_agent, &out.0)?;
            }
            write_frame(&mut to_agent, &message(END_HINTS).0)?;
            to_agent.flush()
        })();
        drop(to_agent);

        // An agent that refuses the request says why before closing: its
        // answer explains more than a failed write (broken pipe), so it is
        // looked at first.
        let hello = read_frame(&mut from_agent).map_err(lost)?;
        let sent = match (hello.is_none(), sent) {
            (true, Err(error)) => return Err(lost(error)),
            (_, sent) => sent,
        };
        if hello.as_deref() != Some(AGENT_PROTOCOL) {
            return Err(lost(io::Error::other(match hello {
                None => "the agent closed the connection".to_owned(),
                Some(other) => format!(
                    "the agent speaks {:?}, this side {:?}",
                    String::from_utf8_lossy(&other),
                    String::from_utf8_lossy(AGENT_PROTOCOL)
                ),
            })));
        }
        let start = read_frame(&mut from_agent)
            .map_err(lost)?
            .ok_or_else(|| lost(io::Error::other("the agent closed the connection")))?;
        let mut reader = In(&start);
        let (root, started, host, agent) = match reader.u8().map_err(lost)? {
            START => {
                let root = reader.bytes().map_err(lost)?.to_vec();
                let started = reader.zvarint().map_err(lost)?;
                let host = String::from_utf8_lossy(reader.bytes().map_err(lost)?).into_owned();
                let version = String::from_utf8_lossy(reader.bytes().map_err(lost)?).into_owned();
                let binary = reader.hash().map_err(lost)?;
                reader.finish().map_err(lost)?;
                if version.is_empty() || version.len() > mt_core::MAX_AGENT_VERSION {
                    return Err(lost(invalid("agent version")));
                }
                (root, started, host, AgentId { version, binary })
            }
            FATAL => {
                let why = reader.bytes().map_err(lost)?;
                return Err(Error::Agent(String::from_utf8_lossy(why).into_owned()));
            }
            _ => return Err(lost(invalid("expected start"))),
        };
        sent.map_err(lost)?;

        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let reader = std::thread::spawn(move || {
            let result = read_listings(&mut from_agent, &shared);
            // No more listings will come: wake every waiting thread. Locks
            // are taken one at a time (state, then each slot), never nested
            // in this order, so this cannot deadlock with `list`, which
            // holds its slot while it looks at the state.
            let slots: Vec<Arc<Slot>> = {
                let mut state = shared.lock().expect("state lock");
                state.end = Some(result);
                state.slots.values().cloned().collect()
            };
            for slot in slots {
                let _guard = slot.listing.lock().expect("slot lock");
                slot.ready.notify_all();
            }
        });
        Ok(Self {
            state,
            root,
            host,
            agent,
            started,
            child: None,
            reader: Some(reader),
        })
    }

    /// The canonical root on the remote host.
    pub fn root(&self) -> &[u8] {
        &self.root
    }

    /// The name the remote host gives itself.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The version and binary hash the agent reports.
    pub fn agent(&self) -> &AgentId {
        &self.agent
    }

    /// Wait for the agent to end, after the scan.
    pub fn finish(mut self) -> Result<()> {
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        let state = self.state.lock().expect("state lock");
        if let Some(Err(failure)) = &state.end {
            return Err(Error::Agent(failure.clone()));
        }
        drop(state);
        if let Some(mut child) = self.child.take() {
            let status = child.wait().map_err(|source| Error::Io {
                path: PathBuf::from("agent"),
                source,
            })?;
            if !status.success() {
                return Err(Error::Agent(format!("the agent exited with {status}")));
            }
        }
        Ok(())
    }
}

impl Drop for RemoteSource {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The exit code of a command that closed its output, if it ends soon.
fn exit_code(child: &mut Child) -> Option<i32> {
    for _ in 0..100 {
        match child.try_wait() {
            Ok(Some(status)) => return status.code(),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn read_listings(input: &mut impl Read, state: &Mutex<State>) -> Result<(), String> {
    loop {
        let frame = read_frame(input)
            .map_err(|error| error.to_string())?
            .ok_or("the agent closed the connection")?;
        let mut reader = In(&frame);
        let kind = reader.u8().map_err(|e| e.to_string())?;
        let decoded: io::Result<Option<(Vec<u8>, Listing)>> = (|| {
            Ok(match kind {
                DIR => {
                    let dir = reader.bytes()?.to_vec();
                    let count = reader.varint()?;
                    let mut listing = Vec::with_capacity(count.min(1 << 16) as usize);
                    for _ in 0..count {
                        listing.push(reader.listed()?);
                    }
                    reader.finish()?;
                    Some((dir, Ok(listing)))
                }
                DIR_ERROR => {
                    let dir = reader.bytes()?.to_vec();
                    let code = u32::try_from(reader.varint()?).map_err(|_| invalid("code"))?;
                    Some((dir, Err(code)))
                }
                DONE => None,
                FATAL => {
                    let why = String::from_utf8_lossy(reader.bytes()?).into_owned();
                    return Err(io::Error::other(why));
                }
                _ => return Err(invalid("unexpected message")),
            })
        })();
        let Some((dir, listing)) = decoded.map_err(|error| error.to_string())? else {
            return Ok(());
        };
        let slot = state.lock().expect("state lock").slot(&dir);
        let mut stored = slot.listing.lock().expect("slot lock");
        if stored.is_some() {
            return Err(format!("{} listed twice", String::from_utf8_lossy(&dir)));
        }
        *stored = Some(listing);
        slot.ready.notify_one();
    }
}

impl Source for RemoteSource {
    fn started(&self) -> i64 {
        self.started
    }

    fn list(&self, dir: &[u8], _hints: &Hints) -> Result<io::Result<Vec<Listed>>> {
        let slot = self.state.lock().expect("state lock").slot(dir);
        let mut listing = slot.listing.lock().expect("slot lock");
        loop {
            if let Some(listing) = listing.take() {
                self.state.lock().expect("state lock").slots.remove(dir);
                return Ok(listing.map_err(|code| io::Error::from_raw_os_error(code as i32)));
            }
            // The end is checked with the slot locked: the reader sets it,
            // then takes every slot lock to notify, so no wakeup is lost.
            match &self.state.lock().expect("state lock").end {
                Some(Err(failure)) => return Err(Error::Agent(failure.clone())),
                Some(Ok(())) => {
                    return Err(Error::Agent(format!(
                        "no listing of {}",
                        String::from_utf8_lossy(dir)
                    )));
                }
                None => {}
            }
            listing = slot.ready.wait(listing).expect("slot lock");
        }
    }
}
