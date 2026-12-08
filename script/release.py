#!/usr/bin/env python3
"""Pull, build merkletrap for macOS and Linux, pack every build in a 7z.

Run on macOS from anywhere:  python3 script/release.py
Needs: rustup, cargo-zigbuild with zig (Linux targets), 7zz or 7z.

Archives go to dist/, named merkletrap-VERSION-TARGET.7z, with SHA256SUMS.
Older archives and builds of other targets are deleted.
"""

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET_DIR = ROOT / "target"
DIST = ROOT / "dist"
NAME = "merkletrap"
EXTRA_FILES = ["LICENSE", "NOTICE", "README.md"]

# target triple -> (label, builder)
TARGETS = {
    "aarch64-apple-darwin": ("mac-silicon", "build"),
    "x86_64-apple-darwin": ("mac-intel", "build"),
    "x86_64-unknown-linux-musl": ("linux-intel", "zigbuild"),
    "aarch64-unknown-linux-musl": ("linux-arm", "zigbuild"),
}
# kept in target/ besides the targets above
KEEP_IN_TARGET = {"debug", "release", "CACHEDIR.TAG", ".rustc_info.json", ".rustdoc_fingerprint.json"}


def run(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=ROOT, check=True, **kw)


def output(cmd):
    return subprocess.run(cmd, cwd=ROOT, check=True, capture_output=True, text=True).stdout


def find_7z():
    for exe in ("7zz", "7z", "7za"):
        path = shutil.which(exe)
        if path:
            return path
    sys.exit("7z not found: brew install sevenzip")


def version():
    meta = json.loads(output(["cargo", "metadata", "--no-deps", "--format-version", "1"]))
    for pkg in meta["packages"]:
        if pkg["name"] == NAME:
            return pkg["version"]
    sys.exit(f"package {NAME} not found")


def main():
    if sys.platform != "darwin":
        sys.exit("this script runs on macOS")
    sevenzip = find_7z()
    if not shutil.which("cargo-zigbuild"):
        sys.exit("cargo-zigbuild not found: cargo install cargo-zigbuild")

    run(["git", "pull", "--ff-only"])

    installed = set(output(["rustup", "target", "list", "--installed"]).split())
    missing = [t for t in TARGETS if t not in installed]
    if missing:
        run(["rustup", "target", "add", *missing])

    ver = version()
    for triple, (_, builder) in TARGETS.items():
        run(["cargo", builder, "--release", "--locked", "--target", triple, "-p", NAME])

    # other versions: builds of other targets, old archives
    for entry in TARGET_DIR.iterdir():
        if entry.name not in TARGETS and entry.name not in KEEP_IN_TARGET:
            print("- delete", entry.relative_to(ROOT))
            shutil.rmtree(entry) if entry.is_dir() else entry.unlink()
    if DIST.exists():
        shutil.rmtree(DIST)
    DIST.mkdir()

    for triple, (label, _) in TARGETS.items():
        binary = TARGET_DIR / triple / "release" / NAME
        stage = DIST / f"{NAME}-{ver}-{label}"
        stage.mkdir()
        shutil.copy2(binary, stage / NAME)
        for name in EXTRA_FILES:
            shutil.copy2(ROOT / name, stage / name)
        archive = DIST / f"{stage.name}.7z"
        subprocess.run([sevenzip, "a", "-t7z", "-mx=9", "-bso0", "-bsp0", str(archive), stage.name],
                       cwd=DIST, check=True)
        shutil.rmtree(stage)

    archives = sorted(DIST.glob("*.7z"))
    sums = DIST / "SHA256SUMS"
    sums.write_text("".join(f"{hashlib.sha256(a.read_bytes()).hexdigest()}  {a.name}\n" for a in archives))

    print(f"\n{NAME} {ver}")
    for archive in archives:
        print(f"  {archive.relative_to(ROOT)}  {archive.stat().st_size / 1e6:.1f} MB")
    print(f"  {sums.relative_to(ROOT)}")
    print(f"\npublish:  gh release create v{ver} dist/*.7z dist/SHA256SUMS")


if __name__ == "__main__":
    main()
