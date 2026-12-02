#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "collect-git"
# role = "pipeline-stage"
# order = 100
# label = "Git chronology"
# summary = "Collect structured windowed and origin Git evidence atomically."
# when = "Every run"
# produces = ["01-git-window.jsonl", "01-git-origin*.jsonl"]
# ///
"""Atomically collect git chronology as JSON Lines."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", action="append", required=True, help="repository path; repeatable")
    parser.add_argument("--kind", choices=("GIT-WIN", "GIT-ORIGIN"), required=True)
    parser.add_argument("--since")
    parser.add_argument("--until", default="now")
    parser.add_argument("--subject", help="unbounded pickaxe subject for GIT-ORIGIN")
    parser.add_argument("--output", required=True, help="destination JSONL, published atomically on success")
    args = parser.parse_args(argv)
    if args.kind == "GIT-WIN" and not args.since:
        parser.error("--since is required for GIT-WIN")
    if args.kind == "GIT-ORIGIN" and args.subject is None:
        parser.error("--subject is required for GIT-ORIGIN")

    destination = Path(args.output).expanduser().resolve()
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=destination.parent,
            prefix=f".{destination.name}.", suffix=".tmp", delete=False,
        )
    except OSError as exc:
        print(f"ERROR GIT_PUBLISH output={destination}: {exc}", file=sys.stderr)
        return 1

    temporary = Path(handle.name)
    try:
        with handle:
            for raw_repo in args.repo:
                repo = Path(raw_repo).expanduser().resolve()
                command = ["git", "-C", str(repo), "log", "--all", "--date=iso-strict",
                           "--format=%H%x00%aI%x00%an%x00%s%x1e"]
                if args.kind == "GIT-WIN":
                    command += [f"--since={args.since}", f"--until={args.until}"]
                else:
                    command += ["-S", args.subject]
                completed = subprocess.run(command, capture_output=True)
                if completed.returncode:
                    detail = completed.stderr.decode("utf-8", "replace").strip() or "unknown git error"
                    raise RuntimeError(f"ERROR GIT_READ repo={repo}: {detail}")
                for record in completed.stdout.split(b"\x1e"):
                    record = record.strip(b"\n")
                    if not record:
                        continue
                    fields = record.split(b"\x00")
                    if len(fields) != 4:
                        raise RuntimeError(f"ERROR GIT_FORMAT repo={repo}: malformed git record")
                    commit, timestamp, author, summary = (field.decode("utf-8", "replace") for field in fields)
                    if args.kind == "GIT-ORIGIN":
                        summary = "ORIGIN: " + summary
                    value = {"kind": args.kind, "timestamp": timestamp, "id": commit,
                             "repository": str(repo), "author": author, "summary": summary}
                    handle.write(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, destination)
    except (OSError, RuntimeError) as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        print(str(exc) if str(exc).startswith("ERROR ") else f"ERROR GIT_PUBLISH output={destination}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
