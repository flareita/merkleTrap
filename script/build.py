#!/usr/bin/env python3
"""Pull and build merkletrap for this Mac (Apple Silicon).

Run on macOS from anywhere:  python3 script/build.py
The binary is target/release/merkletrap.
"""

import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NAME = "merkletrap"


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def main():
    if sys.platform != "darwin" or platform.machine() != "arm64":
        sys.exit("this script runs on a Mac with Apple Silicon")

    run(["git", "pull", "--ff-only"])
    run(["cargo", "build", "--release", "--locked", "-p", NAME])

    binary = ROOT / "target" / "release" / NAME
    ver = subprocess.run([binary, "--version"], check=True, capture_output=True, text=True).stdout.strip()
    print(f"\n{ver}\n  {binary.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
