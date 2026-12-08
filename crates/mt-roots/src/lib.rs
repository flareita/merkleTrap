// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Root registry.
//!
//! Every scan of a target ends with a [`RootRecord`] object in the store.
//! Records are chained by the hash of the previous one, and
//! `targets/<id>/head` names the last. A checkpoint is a detached OpenPGP
//! signature over the bytes of one record, kept in `targets/<id>/sigs/`:
//! through the chain it covers every earlier record too. Signing is manual.
//!
//! The public key that signatures must match is kept in `keys/public.asc`.
//! A store writer could replace it: `verify` takes the fingerprint the user
//! expects, known out of band.

use mt_cas::Store;
use mt_core::{Hash, HashAlgo, Object, RootRecord};
use mt_sign::{PublicKey, SecretKey};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Store(#[from] mt_cas::Error),
    #[error(transparent)]
    Format(#[from] mt_core::Error),
    #[error(transparent)]
    Sign(#[from] mt_sign::Error),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

const HEAD_FORMAT: &str = "merkletrap-head 1";
const TARGET_FORMAT: &str = "merkletrap-target 1";
const PUBLIC_KEY: &str = "keys/public.asc";
const SECRET_KEY: &str = "keys/secret.asc";

/// A record and its hash.
#[derive(Clone, Debug)]
pub struct Head {
    pub hash: Hash,
    pub record: RootRecord,
}

/// The result of [`Registry::verify`].
#[derive(Debug, Default)]
pub struct Report {
    /// Records in the chain.
    pub records: u64,
    /// Sequence numbers with a good signature.
    pub signed: Vec<u64>,
    /// Everything wrong that was found. Empty: the chain is intact and
    /// every signature present is good.
    pub problems: Vec<String>,
}

impl Report {
    pub fn last_signed(&self) -> Option<u64> {
        self.signed.last().copied()
    }

    /// Records after the last good signature.
    pub fn unsigned(&self) -> u64 {
        match self.last_signed() {
            Some(seq) => self.records.saturating_sub(seq + 1),
            None => self.records,
        }
    }
}

pub struct Registry<'s> {
    store: &'s Store,
}

/// Directory of a target: from the hash of its name.
fn target_dir(algo: HashAlgo, name: &str) -> String {
    let mut key = b"merkletrap target\0".to_vec();
    key.extend_from_slice(name.as_bytes());
    let hex = algo.content(&key).to_hex();
    format!("targets/{}", &hex[..32])
}

fn sig_name(seq: u64) -> String {
    format!("{seq:020}.sig")
}

impl<'s> Registry<'s> {
    pub fn new(store: &'s Store) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &'s Store {
        self.store
    }

    fn dir(&self, target: &str) -> String {
        target_dir(self.store.algo(), target)
    }

    /// Names of all targets, sorted. A target directory that cannot be read
    /// is an error: it must not drop out of `verify` unseen.
    pub fn targets(&self) -> Result<Vec<String>> {
        let (names, problems) = self.list_targets()?;
        match problems.into_iter().next() {
            Some(problem) => Err(Error::Invalid(problem)),
            None => Ok(names),
        }
    }

    /// Names of all targets, sorted, and the target directories that are
    /// not a valid target. An empty directory (a first scan stopped before
    /// it wrote anything) is not a target and not a problem.
    pub fn list_targets(&self) -> Result<(Vec<String>, Vec<String>)> {
        let mut names = Vec::new();
        let mut problems = Vec::new();
        for dir in self.store.list_files("targets")? {
            let path = format!("targets/{dir}");
            let Some(bytes) = self.store.read_file(&format!("{path}/target"))? else {
                if !self.store.list_files(&path)?.is_empty() {
                    problems.push(format!("{path}: target file missing"));
                }
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            let mut lines = text.lines();
            let name = (lines.next() == Some(TARGET_FORMAT))
                .then(|| lines.next()?.strip_prefix("name "))
                .flatten()
                .filter(|name| !name.is_empty());
            match name {
                None => problems.push(format!("{path}: target file unreadable")),
                Some(name) if self.dir(name) != path => problems.push(format!(
                    "{path}: target file names {name}, which belongs in {}",
                    self.dir(name)
                )),
                Some(name) => names.push(name.to_owned()),
            }
        }
        names.sort();
        Ok((names, problems))
    }

    pub fn record(&self, hash: &Hash) -> Result<RootRecord> {
        Ok(self.store.get_object(hash)?)
    }

    /// The last record of a target, `None` for a target never scanned.
    pub fn head(&self, target: &str) -> Result<Option<Head>> {
        let Some(bytes) = self
            .store
            .read_file(&format!("{}/head", self.dir(target)))?
        else {
            return Ok(None);
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut lines = text.lines();
        let hash = (lines.next() == Some(HEAD_FORMAT))
            .then(|| lines.next()?.strip_prefix("record ")?.parse::<Hash>().ok())
            .flatten()
            .ok_or_else(|| Error::Invalid(format!("{target}: unreadable head")))?;
        let record = self.record(&hash)?;
        if record.target != target {
            return Err(Error::Invalid(format!(
                "{target}: head names a record of {}",
                record.target
            )));
        }
        Ok(Some(Head { hash, record }))
    }

    /// Make `hash` (a record already committed to the store) the head of its
    /// target. It must follow the current head.
    pub fn advance(&self, hash: &Hash) -> Result<()> {
        let record = self.record(hash)?;
        let target = &record.target;
        let head = self.head(target)?;
        let follows = match &head {
            None => record.seq == 0,
            Some(head) => record.seq == head.record.seq + 1 && record.prev == Some(head.hash),
        };
        if !follows {
            return Err(Error::Invalid(format!(
                "{target}: record {} does not follow the head",
                record.seq
            )));
        }
        let dir = self.dir(target);
        if head.is_none() {
            let text = format!("{TARGET_FORMAT}\nname {target}\n");
            self.store
                .write_file(&format!("{dir}/target"), text.as_bytes())?;
        }
        let text = format!("{HEAD_FORMAT}\nrecord {hash}\nseq {}\n", record.seq);
        self.store
            .write_file(&format!("{dir}/head"), text.as_bytes())?;
        Ok(())
    }

    /// The chain of a target, oldest first, with its links checked.
    pub fn chain(&self, target: &str) -> Result<Vec<Head>> {
        let Some(head) = self.head(target)? else {
            return Ok(Vec::new());
        };
        let mut chain = vec![head];
        loop {
            let last = chain.last().expect("not empty");
            let Some(prev) = last.record.prev else {
                break;
            };
            let record = self.record(&prev)?;
            if record.target != *target
                || record.seq + 1 != last.record.seq
                || record.algo != last.record.algo
            {
                return Err(Error::Invalid(format!(
                    "{target}: broken chain before record {}",
                    last.record.seq
                )));
            }
            chain.push(Head { hash: prev, record });
        }
        chain.reverse();
        Ok(chain)
    }

    pub fn signature(&self, target: &str, seq: u64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .store
            .read_file(&format!("{}/sigs/{}", self.dir(target), sig_name(seq)))?)
    }

    /// Sequence numbers that have a signature file.
    pub fn signed_seqs(&self, target: &str) -> Result<Vec<u64>> {
        Ok(self
            .store
            .list_files(&format!("{}/sigs", self.dir(target)))?
            .iter()
            .filter_map(|name| name.strip_suffix(".sig")?.parse().ok())
            .collect())
    }

    /// Store a signature of record `seq` after checking it with the store key.
    pub fn add_signature(&self, target: &str, seq: u64, signature: &[u8]) -> Result<()> {
        let key = self
            .public_key()?
            .ok_or_else(|| Error::Invalid("no key in the store".into()))?;
        let record = self
            .chain(target)?
            .into_iter()
            .find(|head| head.record.seq == seq)
            .ok_or_else(|| Error::Invalid(format!("{target}: no record {seq}")))?;
        key.verify(signature, &record.record.encode())?;
        self.store.write_file(
            &format!("{}/sigs/{}", self.dir(target), sig_name(seq)),
            signature,
        )?;
        Ok(())
    }

    /// Check the chain of a target, every signature present and the tree
    /// roots. `expected`: fingerprint the key must have.
    pub fn verify(&self, target: &str, expected: Option<&str>) -> Result<Report> {
        let mut report = Report::default();
        let chain = match self.chain(target) {
            Ok(chain) => chain,
            Err(error) => {
                report.problems.push(error.to_string());
                return Ok(report);
            }
        };
        report.records = chain.len() as u64;
        for head in &chain {
            if !self.store.contains(&head.record.tree) {
                report.problems.push(format!(
                    "record {}: tree {} missing from the store",
                    head.record.seq, head.record.tree
                ));
            }
        }
        let key = match self.public_key() {
            Ok(key) => key,
            Err(error) => {
                report.problems.push(format!("store key: {error}"));
                None
            }
        };
        if let (Some(key), Some(expected)) = (&key, expected)
            && !key.fingerprint().eq_ignore_ascii_case(expected)
        {
            report.problems.push(format!(
                "store key {} is not the expected key {expected}",
                key.fingerprint()
            ));
            return Ok(report);
        }
        for seq in self.signed_seqs(target)? {
            let Some(head) = chain.get(seq as usize) else {
                report.problems.push(format!(
                    "signature for record {seq}, after the head: history cut short?"
                ));
                continue;
            };
            let Some(key) = &key else {
                report
                    .problems
                    .push("signatures present but no key in the store".into());
                break;
            };
            let signature = self.signature(target, seq)?.unwrap_or_default();
            match key.verify(&signature, &head.record.encode()) {
                Ok(_) => report.signed.push(seq),
                Err(error) => report.problems.push(format!("record {seq}: {error}")),
            }
        }
        Ok(report)
    }

    pub fn public_key(&self) -> Result<Option<PublicKey>> {
        match self.store.read_file(PUBLIC_KEY)? {
            Some(bytes) => Ok(Some(PublicKey::parse(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn secret_key(&self) -> Result<Option<SecretKey>> {
        match self.store.read_file(SECRET_KEY)? {
            Some(bytes) => Ok(Some(SecretKey::parse(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Set the signing key of the store. A different key already set is
    /// replaced only with `replace`: old signatures stop verifying.
    pub fn set_key(
        &self,
        public: &PublicKey,
        secret: Option<&SecretKey>,
        replace: bool,
    ) -> Result<()> {
        if let Some(current) = self.public_key()?
            && current.fingerprint() != public.fingerprint()
            && !replace
        {
            return Err(Error::Invalid(format!(
                "the store already has key {}",
                current.fingerprint()
            )));
        }
        if let Some(secret) = secret
            && secret.public().fingerprint() != public.fingerprint()
        {
            return Err(Error::Invalid("secret and public key differ".into()));
        }
        self.store
            .write_file(PUBLIC_KEY, public.to_armored()?.as_bytes())?;
        if let Some(secret) = secret {
            self.store
                .write_file(SECRET_KEY, secret.to_armored()?.as_bytes())?;
        }
        Ok(())
    }
}
