// Copyright 2026 flare
// SPDX-License-Identifier: FSL-1.1-ALv2

//! Text output.

use std::collections::HashSet;

use mt_core::{Entry, EntryKind, Meta};
use mt_engine::Change;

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

pub fn opt<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "-".into(), |v| v.to_string())
}

pub fn describe(entry: &Entry) -> String {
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
pub fn field_changes(old: &Entry, new: &Entry) -> Vec<String> {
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

/// A directory whose mtime or size changed and nothing else: the mark of
/// entries added, removed or renamed in it.
pub fn is_dir_times_only(change: &Change) -> bool {
    matches!(change, Change::Modified { old, new, .. }
        if matches!(new.kind, EntryKind::Dir { .. }) && old.meta == new.meta)
}

/// The directories with a change of one of their own entries.
pub fn parents_of_changes(changes: &[Change]) -> HashSet<&[u8]> {
    changes
        .iter()
        .map(|change| {
            let path = change.path();
            path.iter()
                .rposition(|&b| b == b'/')
                .map_or(&path[..0], |slash| &path[..slash])
        })
        .collect()
}

/// Print changes. A directory whose mtime or size changed with no change
/// inside it is marked: something came and went between the two scans.
pub fn print_changes(changes: &[Change]) {
    let parents = parents_of_changes(changes);
    for change in changes {
        print_change(change);
        if is_dir_times_only(change) && !parents.contains(change.path()) {
            println!("    nothing inside changed: entries came and went, or were renamed");
        }
    }
}

pub fn print_change(change: &Change) {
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

pub fn type_suffix(entry: &Entry) -> &'static str {
    match entry.kind {
        EntryKind::Dir { .. } => "[dir] ",
        EntryKind::Symlink { .. } => "[link] ",
        EntryKind::Error { .. } => "[error] ",
        _ => "",
    }
}

/// A count with its noun: 1 file, 2 files.
pub fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn human_bytes(bytes: u64) -> String {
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
pub fn format_time(nanos: i64, precise: bool) -> String {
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
