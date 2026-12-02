#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "merge-timeline"
# role = "pipeline-stage"
# order = 500
# label = "Timeline merge"
# summary = "Validate, normalize, and chronologically merge staged evidence."
# when = "Every run"
# produces = ["05-timeline.jsonl"]
# ///
"""Validate, normalize, and chronologically merge evidence JSONL files."""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo


RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def parsed_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or value == "unknown" or RFC3339_RE.fullmatch(value) is None:
        return None
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        return None
    return parsed.astimezone(timezone.utc) if parsed.tzinfo is not None else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+")
    args = parser.parse_args(argv)
    rows: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    sequence = 0
    for raw_path in args.inputs:
        path = Path(raw_path)
        try:
            handle = path.open("r", encoding="utf-8")
        except OSError as exc:
            print(f"ERROR TIMELINE_READ path={path}: {exc}", file=sys.stderr); return 1
        with handle:
            for line_number, raw in enumerate(handle, 1):
                # Skip blank lines and `#` comment lines. Comment lines let empty JSONL
                # inputs (e.g. a GIT-ORIGIN pickaxe that matched nothing) document themselves
                # without breaking the merger; no valid JSON object starts with `#`, so this is
                # strictly backward compatible.
                stripped = raw.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                try:
                    value = json.loads(raw)
                except json.JSONDecodeError as exc:
                    print(f"ERROR TIMELINE_JSON path={path} line={line_number}: {exc.msg}", file=sys.stderr); return 1
                if not isinstance(value, dict):
                    print(f"ERROR TIMELINE_ENTRY path={path} line={line_number}: object required", file=sys.stderr); return 1
                timestamp = value.get("timestamp", "unknown")
                parsed = parsed_timestamp(timestamp)
                if timestamp != "unknown" and parsed is None:
                    print(f"ERROR TIMELINE_TIMESTAMP path={path} line={line_number}: RFC3339 timestamp or literal unknown required", file=sys.stderr); return 1
                known = parsed is not None
                value["kind"] = value.get("kind", "SESSION")
                value["timestamp"] = timestamp if isinstance(timestamp, str) else "unknown"
                value["timestamp_known"] = known
                value["mountain_time"] = parsed.astimezone(ZoneInfo("America/Denver")).strftime("%Y-%m-%d %H:%M:%S %Z") if parsed else "unknown"
                value["sort_key"] = ("0:" + parsed.isoformat()) if parsed else f"1:unknown:{sequence:012d}"
                # Unknown timestamps sort after known events while preserving input order
                # and their literal uncertainty instead of passing "unknown" to date(1).
                key = (0, parsed, sequence) if parsed else (1, datetime.max.replace(tzinfo=timezone.utc), sequence)
                rows.append((key, value)); sequence += 1
    if not rows:
        print("ERROR TIMELINE_EMPTY: at least one chronology row is required", file=sys.stderr)
        return 1
    for _, value in sorted(rows, key=lambda item: item[0]):
        print(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
