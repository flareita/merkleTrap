// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! The command line, end to end: scan, history, sign, verify, tampering.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn merkletrap(store: &Path, args: &[&str]) -> Output {
    merkletrap_with(store, args, "secret")
}

fn merkletrap_with(store: &Path, args: &[&str], passphrase: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_merkletrap"))
        .args(args)
        .env("MERKLETRAP_STORE", store)
        .env("MERKLETRAP_PASSPHRASE", passphrase)
        .env_remove("MERKLETRAP_KEY")
        .output()
        .unwrap()
}

fn ok(store: &Path, args: &[&str]) -> String {
    let output = merkletrap(store, args);
    assert!(
        output.status.success(),
        "{args:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn scan_sign_verify() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let data = dir.path().join("data");
    fs::create_dir_all(data.join("sub")).unwrap();
    fs::write(data.join("a"), b"one").unwrap();
    fs::write(data.join("sub/b"), b"two").unwrap();
    let data_arg = data.to_str().unwrap();

    let key = ok(&store, &["init"]);
    let fingerprint = key
        .lines()
        .find_map(|line| line.strip_prefix("fingerprint "))
        .unwrap()
        .trim()
        .to_owned();

    ok(&store, &["scan", data_arg, "--name", "t"]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(data.join("a"), b"ONE").unwrap();
    fs::remove_file(data.join("sub/b")).unwrap();
    let scan = ok(&store, &["scan", data_arg, "--name", "t", "--show"]);
    // a and sub/b. The mtime of sub, changed when b went, is explained by it.
    assert!(scan.contains("changes  2\n"), "{scan}");
    assert!(!scan.contains("[dir] sub"), "{scan}");
    assert!(scan.contains("content  1 file, 1 dir,"), "{scan}");
    assert!(scan.contains("M a  content:"), "{scan}");
    assert!(scan.contains("D sub/b"), "{scan}");

    // Options are fixed by the first scan.
    assert!(
        !merkletrap(&store, &["scan", data_arg, "--name", "t", "--no-content"])
            .status
            .success()
    );

    let changes = merkletrap(&store, &["changes", "t"]);
    let changes = String::from_utf8_lossy(&changes.stdout);
    assert!(changes.contains("M a  content:"), "{changes}");
    assert!(changes.contains("D sub/b"), "{changes}");
    // Without a target, the last scan of every target.
    let all = merkletrap(&store, &["changes"]);
    assert_eq!(all.status.code(), Some(1));
    assert_eq!(String::from_utf8_lossy(&all.stdout), changes);
    // Or by the hash of the tree, or its start, as log shows it.
    let tree = scan
        .lines()
        .find_map(|line| line.strip_prefix("tree     "))
        .unwrap();
    for given in [tree, &tree[..16]] {
        let by_tree = merkletrap(&store, &["changes", given]);
        assert_eq!(String::from_utf8_lossy(&by_tree.stdout), changes);
    }
    assert!(
        !merkletrap(&store, &["changes", "deadbeef00"])
            .status
            .success()
    );
    let history = ok(&store, &["history", "t", "sub/b"]);
    assert!(history.contains("removed"), "{history}");

    // Reading the history.
    let targets = ok(&store, &["targets"]);
    assert!(
        targets.contains("t  records 2") && targets.contains("signed never"),
        "{targets}"
    );
    let before = ok(&store, &["ls", "t@0", "sub"]);
    assert!(before.contains(" b"), "{before}");
    let now = ok(&store, &["ls", "t"]);
    assert!(now.contains(" a") && now.contains(" sub"), "{now}");
    assert!(!ok(&store, &["ls", "t", "sub"]).contains(" b"));
    let diff = merkletrap(&store, &["diff", "t@0", "t"]);
    assert_eq!(diff.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&diff.stdout),
        changes.split_once('\n').unwrap().1
    );
    let same = merkletrap(&store, &["diff", "t@1", "t"]);
    assert_eq!(same.status.code(), Some(0));
    assert!(ok(&store, &["stats"]).contains("hash     blake3"));

    // The wrong passphrase signs nothing.
    let wrong = merkletrap_with(&store, &["sign"], "not the passphrase");
    assert!(!wrong.status.success());
    assert!(ok(&store, &["targets"]).contains("signed never"));

    ok(&store, &["sign"]);
    let verified = ok(&store, &["verify", "--expect-key", &fingerprint]);
    assert!(
        verified.contains("t: ok, 2 records, signed up to record 1"),
        "{verified}"
    );

    // The wrong expected key fails.
    let wrong = "0".repeat(64);
    assert!(
        !merkletrap(&store, &["verify", "--expect-key", &wrong])
            .status
            .success()
    );

    // A changed signature fails.
    let sigs = fs::read_dir(store.join("targets"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("sigs");
    let sig = fs::read_dir(&sigs).unwrap().next().unwrap().unwrap().path();
    let mut bytes = fs::read(&sig).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&sig, bytes).unwrap();
    let output = merkletrap(&store, &["verify"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("FAILED"));
}

/// A remote scan through a stand-in for ssh that runs the remote command
/// here: the same child process, pipes and agent as with a real host.
#[cfg(target_os = "linux")]
#[test]
fn remote_scan_over_ssh() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let data = dir.path().join("data");
    fs::create_dir_all(data.join("sub")).unwrap();
    fs::write(data.join("a"), b"one").unwrap();
    let script = |name: &str, text: &str| {
        let path = dir.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let ssh = script("fake-ssh", "shift\nexec sh -c \"$*\"");
    let remote = |args: &[&str]| {
        let mut all = vec![
            "--ssh",
            ssh.to_str().unwrap(),
            "--remote-bin",
            env!("CARGO_BIN_EXE_merkletrap"),
            "--no-sudo",
        ];
        all.splice(0..0, args.iter().copied());
        merkletrap(&store, &all)
    };
    let spec = format!("admin@web1:{}/", data.display());
    let name = format!("web1:{}", data.display());

    ok(&store, &["init", "--no-key"]);
    let output = remote(&["scan", &spec]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let first = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(first.contains(&format!("target   {name}")), "{first}");

    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(data.join("sub/new"), b"new").unwrap();
    let output = remote(&["scan", &spec]);
    assert!(output.status.success());
    let changes = merkletrap(&store, &["changes", &name]);
    assert!(String::from_utf8_lossy(&changes.stdout).contains("A sub/new"));

    // The same directory scanned locally has the same tree.
    let local = ok(&store, &["scan", data.to_str().unwrap(), "--name", "local"]);
    let tree = |text: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix("tree     "))
            .unwrap()
            .to_owned()
    };
    let log = ok(&store, &["ls", &format!("{name}@1")]);
    assert!(log.contains("sub"));
    let remote_tree = tree(&String::from_utf8_lossy(&remote(&["scan", &spec]).stdout));
    assert_eq!(remote_tree, tree(&local));

    // Another agent binary with the same version is reported.
    let other = dir.path().join("other-merkletrap");
    let mut binary = fs::read(env!("CARGO_BIN_EXE_merkletrap")).unwrap();
    binary.push(0);
    fs::write(&other, binary).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o755)).unwrap();
    let output = merkletrap(
        &store,
        &[
            "scan",
            &spec,
            "--ssh",
            ssh.to_str().unwrap(),
            "--remote-bin",
            other.to_str().unwrap(),
            "--no-sudo",
        ],
    );
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("agent binary changed, same version"),
        "{stderr}"
    );
    let log = ok(&store, &["log", &name]);
    assert_eq!(log.matches("[agent ").count(), 2, "{log}");
    assert!(log.starts_with(&format!("{name}\n")), "{log}");
    assert!(ok(&store, &["log"]).contains(&format!("\n\n{log}")));

    // A missing remote binary is a clear error, not an empty tree.
    let output = merkletrap(
        &store,
        &[
            "scan",
            &spec,
            "--ssh",
            ssh.to_str().unwrap(),
            "--remote-bin",
            "/nonexistent",
            "--no-sudo",
        ],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("/nonexistent not found on web1"),
        "{stderr}"
    );

    // By default the agent runs with sudo -n: through a stand-in for sudo
    // that runs it, then one that refuses.
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    let sudo_ok = script("bin/sudo", "[ \"$1\" = -n ] && shift\nexec \"$@\"");
    let ssh_path = script(
        "fake-ssh-path",
        &format!("shift\nPATH={}:$PATH exec sh -c \"$*\"", bin.display()),
    );
    let with_sudo = |extra: &[&str]| {
        let mut args = vec![
            "scan",
            &spec,
            "--ssh",
            ssh_path.to_str().unwrap(),
            "--remote-bin",
            env!("CARGO_BIN_EXE_merkletrap"),
        ];
        args.extend_from_slice(extra);
        merkletrap(&store, &args)
    };
    let output = with_sudo(&[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::write(
        &sudo_ok,
        "#!/bin/sh\necho 'sudo: a password is required' >&2\nexit 1\n",
    )
    .unwrap();
    let output = with_sudo(&[]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("sudo refused on web1"), "{stderr}");
    assert!(stderr.contains("NOPASSWD"), "{stderr}");
    assert!(with_sudo(&["--no-sudo"]).status.success());

    // Entries the ssh user cannot read: a warning names --no-sudo.
    let secret = data.join("secret");
    fs::write(&secret, b"x").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(&secret).is_err() {
        let output = with_sudo(&["--no-sudo"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("unreadable as the ssh user"), "{stderr}");
    }
}

/// A key kept out of the store: checkpoints are exported, signed elsewhere
/// (here with the same library pqp uses) and the signatures imported.
#[test]
fn offline_checkpoint_and_key_import() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("a"), b"one").unwrap();
    let data_arg = data.to_str().unwrap();
    let secret = dir.path().join("secret.asc");
    let out = dir.path().join("out");

    ok(&store, &["init", "--no-key"]);
    let key = ok(
        &store,
        &["key", "generate", "--secret-out", secret.to_str().unwrap()],
    );
    assert!(key.contains("secret key  not in the store"), "{key}");
    ok(&store, &["scan", data_arg, "--name", "t"]);
    // Nothing to sign with in the store.
    assert!(!merkletrap(&store, &["sign"]).status.success());

    ok(
        &store,
        &["checkpoint", "export", "t", out.to_str().unwrap()],
    );
    let record = fs::read(out.join("record-0.bin")).unwrap();
    let secret_key = mt_sign::SecretKey::parse(&fs::read(&secret).unwrap()).unwrap();
    let signature = secret_key.sign(Some("secret"), &record).unwrap();
    let public = mt_sign::PublicKey::parse(&fs::read(out.join("key.asc")).unwrap()).unwrap();
    assert!(public.verify(&signature, &record).is_ok());
    let sig_file = out.join("record-0.sig");
    fs::write(&sig_file, &signature).unwrap();
    ok(
        &store,
        &["checkpoint", "import", "t", "0", sig_file.to_str().unwrap()],
    );
    let fingerprint = public.fingerprint();
    let verified = ok(&store, &["verify", "--expect-key", &fingerprint]);
    assert!(
        verified.contains("t: ok, 1 record, signed up to record 0"),
        "{verified}"
    );

    // A signature of another record is refused.
    fs::write(data.join("a"), b"two").unwrap();
    ok(&store, &["scan", data_arg, "--name", "t"]);
    assert!(
        !merkletrap(
            &store,
            &["checkpoint", "import", "t", "1", sig_file.to_str().unwrap()]
        )
        .status
        .success()
    );

    // Another store takes the public key, as one made by pqp.
    let other = dir.path().join("other");
    ok(&other, &["init", "--no-key"]);
    ok(
        &other,
        &["key", "import", out.join("key.asc").to_str().unwrap()],
    );
    let shown = ok(&other, &["key", "show"]);
    assert!(
        shown.contains(&format!("fingerprint {fingerprint}")),
        "{shown}"
    );
    assert!(shown.contains("secret key  not in the store"), "{shown}");
}

#[test]
fn default_store_in_home() {
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_merkletrap"))
            .args(args)
            .env("HOME", home.path())
            .env_remove("MERKLETRAP_STORE")
            .output()
            .unwrap()
    };
    let missing = run(&["targets"]);
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("merkletrap init"));
    assert!(run(&["init", "--no-key"]).status.success());
    assert!(home.path().join(".merkletrap/config").exists());
    assert!(run(&["targets"]).status.success());

    // Another directory: init says how to find it again.
    let other = home.path().join("usb store");
    let init = run(&["init", "--no-key", "--store", other.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&init.stdout);
    assert!(
        stdout.contains(&format!("export MERKLETRAP_STORE='{}'", other.display())),
        "{stdout}"
    );
}

#[test]
fn directory_with_nothing_changed_inside() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    let data = dir.path().join("data");
    fs::create_dir_all(data.join("sub")).unwrap();
    let data_arg = data.to_str().unwrap();
    ok(&store, &["init", "--no-key"]);
    ok(&store, &["scan", data_arg, "--name", "t"]);
    std::thread::sleep(std::time::Duration::from_millis(20));
    // Something comes and goes: only the mtime of sub is left.
    fs::write(data.join("sub/tmp"), b"x").unwrap();
    fs::remove_file(data.join("sub/tmp")).unwrap();
    let scan = ok(&store, &["scan", data_arg, "--name", "t", "--show"]);
    assert!(scan.contains("changes  1\n"), "{scan}");
    assert!(scan.contains("M [dir] sub  "), "{scan}");
    assert!(scan.contains("nothing inside changed"), "{scan}");
}
