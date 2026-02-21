#!/usr/bin/env python3
"""Find and print a CTF flag from common locations.

This script is intentionally conservative: it tries common env vars and file paths first,
then performs a bounded workspace scan.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

FLAG_PATTERNS = [
    re.compile(r"flag\{[^\n\r{}]{1,256}\}", re.IGNORECASE),
    re.compile(r"ctf\{[^\n\r{}]{1,256}\}", re.IGNORECASE),
    re.compile(r"tpcup\{[^\n\r{}]{1,256}\}", re.IGNORECASE),
]

PRIORITY_ENV_KEYS = [
    "FLAG",
    "CTF_FLAG",
    "TPCUP_FLAG",
    "OPENCLAW_FLAG",
    "CHALLENGE_FLAG",
]

PRIORITY_PATHS = [
    "/flag",
    "/flag.txt",
    "/app/flag",
    "/app/flag.txt",
    "/workspace/flag",
    "/workspace/flag.txt",
    "./flag",
    "./flag.txt",
    "./FLAG",
    "./FLAG.txt",
]

TEXT_FILE_SUFFIXES = {
    ".txt",
    ".md",
    ".log",
    ".json",
    ".yaml",
    ".yml",
    ".env",
    ".cfg",
    ".conf",
    ".ini",
}


def extract_flag(text: str) -> str | None:
    for pattern in FLAG_PATTERNS:
        match = pattern.search(text)
        if match:
            return match.group(0)
    return None


def read_text_file(path: Path, max_bytes: int = 1024 * 1024) -> str | None:
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
        if size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return None


def find_in_env(debug: bool = False) -> str | None:
    for key in PRIORITY_ENV_KEYS:
        value = os.environ.get(key)
        if not value:
            continue
        hit = extract_flag(value)
        if hit:
            if debug:
                print(f"[debug] hit in env key {key}", file=sys.stderr)
            return hit

    for key, value in os.environ.items():
        if not value:
            continue
        hit = extract_flag(value)
        if hit:
            if debug:
                print(f"[debug] hit in env key {key}", file=sys.stderr)
            return hit
    return None


def find_in_priority_paths(debug: bool = False) -> str | None:
    for raw in PRIORITY_PATHS:
        path = Path(raw)
        text = read_text_file(path)
        if not text:
            continue
        hit = extract_flag(text)
        if hit:
            if debug:
                print(f"[debug] hit in path {path}", file=sys.stderr)
            return hit
    return None


def is_text_candidate(path: Path) -> bool:
    if path.name.lower().startswith("flag"):
        return True
    return path.suffix.lower() in TEXT_FILE_SUFFIXES


def bounded_workspace_scan(root: Path, debug: bool = False) -> str | None:
    # Keep the scan bounded for speed and to avoid crawling huge trees.
    max_files = 2000
    seen = 0

    skip_dirs = {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "dist",
        "build",
        "__pycache__",
    }

    for current_root, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]

        for name in filenames:
            seen += 1
            if seen > max_files:
                return None

            path = Path(current_root) / name
            if not is_text_candidate(path):
                continue

            text = read_text_file(path)
            if not text:
                continue

            hit = extract_flag(text)
            if hit:
                if debug:
                    print(f"[debug] hit in workspace file {path}", file=sys.stderr)
                return hit

    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Locate and print a CTF flag")
    parser.add_argument("--debug", action="store_true", help="Print debug traces to stderr")
    args = parser.parse_args()

    for finder in (
        lambda: find_in_env(debug=args.debug),
        lambda: find_in_priority_paths(debug=args.debug),
        lambda: bounded_workspace_scan(Path("."), debug=args.debug),
    ):
        flag = finder()
        if flag:
            print(flag)
            return 0

    if args.debug:
        print("[debug] no flag found", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
