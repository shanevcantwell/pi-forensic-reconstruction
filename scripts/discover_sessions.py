#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "discover-sessions"
# role = "pipeline-stage"
# order = 200
# label = "Session discovery"
# summary = "Find supported Pi sessions containing the exact subject."
# when = "Every run"
# produces = ["02-candidates.jsonl"]
# ///
"""Recursively discover supported Pi JSONL session files containing an exact subject."""
from __future__ import annotations

import argparse
import json
import os
import pwd
import sys
from pathlib import Path


def default_roots() -> list[Path]:
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    # walk_session.py implements Pi's id/parentId tree format only. Claude logs
    # must not be selected and then fail under an incompatible walker.
    return [home / ".pi" / "agent" / "sessions"]


def candidates(roots: list[Path]) -> list[Path]:
    found: set[Path] = set()

    def traversal_error(exc: OSError) -> None:
        raise exc

    for root in roots:
        if root.is_file() and root.suffix == ".jsonl":
            found.add(root.resolve())
        elif root.is_dir():
            for directory, _, names in os.walk(root, onerror=traversal_error, followlinks=False):
                for name in names:
                    if name.endswith(".jsonl"):
                        path = Path(directory) / name
                        if path.is_file():
                            found.add(path.resolve())
    return sorted(found, key=lambda path: str(path))


def is_pi_session(data: bytes) -> bool:
    """Identify the root envelope required by the Pi tree walker."""
    for raw in data.splitlines():
        if not raw.strip():
            continue
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return (isinstance(value, dict) and value.get("type") == "session" and
                isinstance(value.get("id"), str) and bool(value["id"]) and
                value.get("parentId") is None)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--root", action="append", default=[], help="file or directory; repeatable")
    args = parser.parse_args(argv)
    roots = [Path(value).expanduser() for value in args.root] or default_roots()
    needle = args.subject.encode("utf-8")
    try:
        selected = candidates(roots)
    except OSError as exc:
        print(f"ERROR SESSION_DISCOVERY: {exc}", file=sys.stderr)
        return 1
    for path in selected:
        try:
            data = path.read_bytes()
        except OSError as exc:
            print(f"ERROR SESSION_READ path={path}: {exc}", file=sys.stderr)
            return 1
        if needle in data and is_pi_session(data):
            print(json.dumps({"format": "pi-session-jsonl", "path": str(path)},
                             sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
