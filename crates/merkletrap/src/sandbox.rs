// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Restrictions the agent puts on itself before it reads its request
//! (Linux). Run as root it becomes user nobody and keeps one capability,
//! CAP_DAC_READ_SEARCH, the right to read every file and directory.
//! Landlock then forbids, root or not, every write, file creation, program
//! execution and TCP connection. A bug in the agent cannot be used to
//! change the host: at most to read it, which the agent does anyway.

use std::io;

/// What was put in place.
pub struct Applied {
    /// The Landlock ABI version, None where the kernel has no Landlock.
    pub landlock: Option<i64>,
}

pub fn restrict() -> io::Result<Applied> {
    // SAFETY: no arguments, no memory.
    if unsafe { libc::geteuid() } == 0 {
        let (uid, gid) = nobody();
        drop_root(uid, gid, true)?;
    }
    // Required by Landlock without CAP_SYS_ADMIN, and no setuid program
    // can give privileges back.
    check(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
    Ok(Applied {
        landlock: landlock()?,
    })
}

fn check(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// The ids of user nobody, 65534 where it is not found.
fn nobody() -> (libc::uid_t, libc::gid_t) {
    // SAFETY: a NUL-terminated name, the result is read at once (the
    // process has a single thread here).
    let entry = unsafe { libc::getpwnam(c"nobody".as_ptr()) };
    if entry.is_null() {
        (65534, 65534)
    } else {
        // SAFETY: getpwnam returned a valid entry.
        unsafe { ((*entry).pw_uid, (*entry).pw_gid) }
    }
}

const CAP_DAC_READ_SEARCH: u32 = 2;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Become `uid`, `gid` with CAP_DAC_READ_SEARCH only, in every capability
/// set, the bounding set included. Must run before other threads exist.
fn drop_root(uid: libc::uid_t, gid: libc::gid_t, clear_groups: bool) -> io::Result<()> {
    let last = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .unwrap_or(63);
    // SAFETY: prctl, setgroups, setresgid, setresuid and capset with plain
    // integers or pointers to live values of the right types.
    unsafe {
        for cap in (0..=last).filter(|&cap| cap != CAP_DAC_READ_SEARCH) {
            check(libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0))?;
        }
        check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0))?;
        if clear_groups {
            check(libc::setgroups(0, std::ptr::null()))?;
        }
        check(libc::setresgid(gid, gid, gid))?;
        check(libc::setresuid(uid, uid, uid))?;
        let header = CapHeader {
            version: 0x2008_0522, // _LINUX_CAPABILITY_VERSION_3
            pid: 0,
        };
        let mut data = [CapData::default(); 2];
        data[0].effective = 1 << CAP_DAC_READ_SEARCH;
        data[0].permitted = 1 << CAP_DAC_READ_SEARCH;
        let result = libc::syscall(libc::SYS_capset, &header, data.as_ptr());
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        // Ambient capabilities exist since Linux 4.3.
        let cleared = libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        );
        if cleared < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
            return Err(io::Error::last_os_error());
        }
        check(libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0))?;
        if uid != 0 && libc::setuid(0) == 0 {
            return Err(io::Error::other("root could be taken back"));
        }
    }
    Ok(())
}

const LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// Forbid every filesystem access but reading files and directories, and,
/// where the kernel knows them, TCP, signals and abstract sockets to
/// processes outside. No rule is added: what is handled is denied
/// everywhere.
fn landlock() -> io::Result<Option<i64>> {
    // SAFETY: the version query takes no attributes.
    let abi = unsafe {
        libc::syscall(
            LANDLOCK_CREATE_RULESET,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(libc::ENOSYS | libc::EOPNOTSUPP) => Ok(None),
            _ => Err(error),
        };
    }
    // Rights by ABI version: 13 in v1, REFER in v2, TRUNCATE in v3,
    // IOCTL_DEV in v5.
    let mut fs: u64 = (1 << 13) - 1;
    if abi >= 2 {
        fs |= 1 << 13;
    }
    if abi >= 3 {
        fs |= 1 << 14;
    }
    if abi >= 5 {
        fs |= 1 << 15;
    }
    let attr = RulesetAttr {
        handled_access_fs: fs & !(ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR),
        handled_access_net: if abi >= 4 { 0b11 } else { 0 }, // bind, connect
        scoped: if abi >= 6 { 0b11 } else { 0 },             // sockets, signals
    };
    let size: usize = match abi {
        ..=3 => 8,
        4..=5 => 16,
        _ => 24,
    };
    // SAFETY: an attribute struct at least `size` bytes long.
    let fd = unsafe { libc::syscall(LANDLOCK_CREATE_RULESET, &attr, size, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a ruleset descriptor just created, closed once.
    let result = unsafe {
        let result = libc::syscall(LANDLOCK_RESTRICT_SELF, fd, 0u32);
        libc::close(fd as libc::c_int);
        result
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(abi))
}

#[cfg(test)]
mod tests {
    //! Restrictions cannot be lifted, so each check runs in a child
    //! process: this test binary, running one ignored test.

    use std::process::Command;

    fn child(test: &str, wrapper: &[&str]) -> Option<std::process::Output> {
        let exe = std::env::current_exe().unwrap();
        let mut command = match wrapper.split_first() {
            Some((program, args)) => {
                let mut command = Command::new(program);
                command.args(args).arg(exe);
                command
            }
            None => Command::new(exe),
        };
        command
            .args([
                "--exact",
                test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("MT_SANDBOX_CHILD", std::env::temp_dir());
        command.output().ok()
    }

    fn passed(output: &std::process::Output) -> bool {
        String::from_utf8_lossy(&output.stdout).contains("1 passed")
    }

    #[test]
    fn writes_and_execution_are_refused() {
        let output = child("sandbox::tests::restricted", &[]).unwrap();
        assert!(
            passed(&output),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    #[ignore = "run by writes_and_execution_are_refused"]
    fn restricted() {
        let Ok(dir) = std::env::var("MT_SANDBOX_CHILD") else {
            return;
        };
        let dir = tempfile::tempdir_in(dir).unwrap();
        let existing = dir.path().join("existing");
        std::fs::write(&existing, b"before").unwrap();
        let applied = super::restrict().unwrap();
        let Some(_) = applied.landlock else {
            println!("no Landlock in this kernel");
            return;
        };
        assert_eq!(std::fs::read(&existing).unwrap(), b"before");
        assert!(std::fs::read_dir(dir.path()).is_ok());
        assert!(std::fs::write(dir.path().join("new"), b"x").is_err());
        assert!(std::fs::write(&existing, b"after").is_err());
        assert!(std::fs::remove_file(&existing).is_err());
        assert!(std::fs::create_dir(dir.path().join("d")).is_err());
        assert!(std::os::unix::fs::symlink("x", dir.path().join("l")).is_err());
        assert!(Command::new("/bin/true").status().is_err());
        assert_eq!(std::fs::read(&existing).unwrap(), b"before");
    }

    /// As root of a user namespace: the capability part, with uid 0 kept
    /// (the namespace maps no other user).
    #[test]
    fn root_keeps_only_read_search() {
        let Some(output) = child("sandbox::tests::as_root", &["unshare", "-r"]) else {
            return;
        };
        if !output.status.success() && !passed(&output) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("unshare") {
                return; // user namespaces not allowed here
            }
        }
        assert!(
            passed(&output),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    #[ignore = "run by root_keeps_only_read_search"]
    fn as_root() {
        if std::env::var("MT_SANDBOX_CHILD").is_err() {
            return;
        }
        // SAFETY: plain calls.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert_eq!(uid, 0);
        super::drop_root(uid, gid, false).unwrap();
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|value| u64::from_str_radix(value.trim(), 16).unwrap())
                .unwrap()
        };
        assert_eq!(field("CapEff:"), 1 << 2);
        assert_eq!(field("CapPrm:"), 1 << 2);
        assert_eq!(field("CapInh:"), 0);
        assert_eq!(field("CapBnd:"), 1 << 2);
        assert_eq!(field("CapAmb:"), 0);
        // Without CAP_CHOWN, chown to another owner fails.
        let file = tempfile::NamedTempFile::new().unwrap();
        assert!(std::os::unix::fs::chown(file.path(), Some(1), None).is_err());
    }
}
