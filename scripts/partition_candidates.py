#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "partition-candidates"
# role = "pipeline-stage"
# order = 250
# label = "Candidate partition"
# summary = "Select every discovered session except structured evidence-backed exclusions."
# when = "After session discovery"
# produces = ["03-selected-sessions.txt", "03-excluded-candidates.txt"]
# ///
"""Validate candidate exclusions and atomically publish the selected session list."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


EXCLUSION_SCHEMA_VERSION = 1


class PartitionError(ValueError):
    pass


@dataclass(frozen=True)
class Exclusion:
    path: str
    reason: str
    evidence: tuple[str, ...]


def read_jsonl(path: Path, label: str) -> list[dict[str, Any]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise PartitionError(f"{label} read failed: {exc}") from exc
    rows: list[dict[str, Any]] = []
    for line_number, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            value = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise PartitionError(f"{label}:{line_number}: {exc.msg}") from exc
        if not isinstance(value, dict):
            raise PartitionError(f"{label}:{line_number}: object required")
        rows.append(value)
    return rows


def candidate_paths(rows: list[dict[str, Any]]) -> list[str]:
    paths: list[str] = []
    for index, row in enumerate(rows, 1):
        if set(row) != {"format", "path"}:
            raise PartitionError(f"candidate:{index}: expected exactly format,path")
        if row["format"] != "pi-session-jsonl":
            raise PartitionError(f"candidate:{index}: unsupported format {row['format']!r}")
        path = row["path"]
        if not isinstance(path, str) or not path.strip():
            raise PartitionError(f"candidate:{index}: path must be a non-empty string")
        paths.append(path)
    if len(paths) != len(set(paths)):
        raise PartitionError("candidate paths must be unique")
    return paths


def exclusions(rows: list[dict[str, Any]]) -> list[Exclusion]:
    parsed: list[Exclusion] = []
    for index, row in enumerate(rows, 1):
        if set(row) != {"schema_version", "path", "reason", "evidence"}:
            raise PartitionError(
                f"exclusion:{index}: expected exactly schema_version,path,reason,evidence"
            )
        if row["schema_version"] != EXCLUSION_SCHEMA_VERSION:
            raise PartitionError(
                f"exclusion:{index}: schema_version must equal {EXCLUSION_SCHEMA_VERSION}"
            )
        path = row["path"]
        reason = row["reason"]
        evidence = row["evidence"]
        if not isinstance(path, str) or not path.strip():
            raise PartitionError(f"exclusion:{index}: path must be a non-empty string")
        if not isinstance(reason, str) or not reason.strip():
            raise PartitionError(f"exclusion:{index}: reason must be a non-empty string")
        if (
            not isinstance(evidence, list)
            or not evidence
            or any(not isinstance(item, str) or not item.strip() for item in evidence)
        ):
            raise PartitionError(f"exclusion:{index}: evidence must be a non-empty string array")
        cleaned = tuple(item.strip() for item in evidence)
        if len(cleaned) != len(set(cleaned)):
            raise PartitionError(f"exclusion:{index}: evidence entries must be unique")
        parsed.append(Exclusion(path.strip(), reason.strip(), cleaned))
    paths = [item.path for item in parsed]
    if len(paths) != len(set(paths)):
        raise PartitionError("excluded candidate paths must be unique")
    return parsed


def selected_paths(candidates: list[str], excluded: list[Exclusion]) -> list[str]:
    candidate_set = set(candidates)
    excluded_set = {item.path for item in excluded}
    unknown = sorted(excluded_set - candidate_set)
    if unknown:
        raise PartitionError(f"excluded paths are not candidates: {', '.join(unknown)}")
    return [path for path in candidates if path not in excluded_set]


def publish_lines(path: Path, lines: list[str]) -> None:
    path = path.expanduser().resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    )
    temporary = Path(handle.name)
    try:
        with handle:
            for line in lines:
                handle.write(line)
                handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidates", required=True, type=Path)
    parser.add_argument("--excluded", required=True, type=Path)
    parser.add_argument("--selected-output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        candidate_rows = read_jsonl(args.candidates.expanduser().resolve(), "candidates")
        exclusion_rows = read_jsonl(args.excluded.expanduser().resolve(), "exclusions")
        selected = selected_paths(candidate_paths(candidate_rows), exclusions(exclusion_rows))
        publish_lines(args.selected_output, selected)
    except (PartitionError, OSError) as exc:
        print(f"ERROR CANDIDATE_PARTITION: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
