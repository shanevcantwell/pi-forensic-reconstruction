#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "recovery-analysis"
# role = "pipeline-stage"
# order = 400
# label = "Recovery decision"
# summary = "Derive conservative per-session recovery triggers and decisions."
# when = "Every run"
# produces = ["03-recovery-decisions.tsv"]
# ///
"""Derive conservative per-session recovery signals from canonical Pi session parsing."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from walk_session import (
    SessionError,
    build_index,
    classify_session_layout,
    load_jsonl,
)

DECISION_HEADER = [
    "session_id",
    "session_path",
    "decision",
    "machine_triggers",
    "analyst_triggers",
]
ERROR_TERMS = {
    "context_overflow": ("context overflow", "context size has been exceeded"),
    "provider_error": ("provider error",),
}


def normalized_text(value: str) -> str:
    """Normalize only line endings and mechanically insignificant trailing spacing."""
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.rstrip(" \t") for line in value.split("\n"))


def normalized_value(value: Any, *, tool_call: bool = False) -> Any:
    if isinstance(value, str):
        return normalized_text(value)
    if isinstance(value, list):
        return [normalized_value(item) for item in value]
    if isinstance(value, dict):
        return {
            key: normalized_value(child)
            for key, child in sorted(value.items())
            if not (tool_call and key == "id")
        }
    return value


def continuation_fingerprint(message: Any) -> str | None:
    """Fingerprint exact normalized assistant payload, excluding only volatile call IDs."""
    if not isinstance(message, dict) or message.get("role") != "assistant":
        return None
    content = message.get("content")
    if not isinstance(content, (str, list)) or not content:
        return None
    if isinstance(content, str):
        normalized: Any = normalized_text(content)
    else:
        normalized = []
        for block in content:
            if isinstance(block, dict):
                normalized.append(
                    normalized_value(block, tool_call=block.get("type") == "toolCall")
                )
            else:
                normalized.append(normalized_value(block))
    payload = {"role": "assistant", "content": normalized}
    encoded = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def scalar_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from scalar_strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from scalar_strings(child)


def result_error_strings(result: Any):
    """Yield error text from one recorded subagent result envelope."""
    if not isinstance(result, dict):
        return
    for key in ("error", "errorMessage", "stderr"):
        if key in result:
            yield from scalar_strings(result[key])
    if result.get("isError") is True and "content" in result:
        yield from scalar_strings(result["content"])
    messages = result.get("messages")
    if isinstance(messages, list):
        for message in messages:
            yield from message_error_strings(message)


def message_error_strings(message: Any):
    """Yield errors only from schema-defined message and result locations."""
    if not isinstance(message, dict):
        return
    if "errorMessage" in message:
        yield from scalar_strings(message["errorMessage"])
    if message.get("role") == "toolResult" and message.get("isError") is True:
        yield from scalar_strings(message.get("content"))
    details = message.get("details")
    results = details.get("results") if isinstance(details, dict) else None
    if isinstance(results, list):
        for result in results:
            yield from result_error_strings(result)


def recorded_error_strings(entry: dict[str, Any]):
    """Yield errors from Pi event fields, never arbitrary nested payload keys."""
    for key in ("error", "errorMessage", "stderr"):
        if key in entry:
            yield from scalar_strings(entry[key])
    message = entry.get("message")
    yield from message_error_strings(message)
    if entry.get("type") == "custom" and entry.get("customType") == "subagents:record":
        data = entry.get("data")
        if isinstance(data, dict) and "error" in data:
            yield from scalar_strings(data["error"])


def message_tool_links(message: Any, calls: set[str], results: set[str]) -> None:
    """Collect links only from message fields defined by the session schema."""
    if not isinstance(message, dict):
        return
    role = message.get("role")
    content = message.get("content")
    if role == "assistant" and isinstance(content, list):
        for block in content:
            if (
                isinstance(block, dict)
                and block.get("type") == "toolCall"
                and isinstance(block.get("id"), str)
            ):
                calls.add(block["id"])
    if role == "toolResult" and isinstance(message.get("toolCallId"), str):
        results.add(message["toolCallId"])

    details = message.get("details")
    embedded_results = details.get("results") if isinstance(details, dict) else None
    if isinstance(embedded_results, list):
        for result in embedded_results:
            result_tool_links(result, calls, results)


def result_tool_links(result: Any, calls: set[str], results: set[str]) -> None:
    """Visit only the declared embedded-message children of a result envelope."""
    if not isinstance(result, dict):
        return
    messages = result.get("messages")
    if isinstance(messages, list):
        for message in messages:
            message_tool_links(message, calls, results)


def entry_tool_links(entry: dict[str, Any], calls: set[str], results: set[str]) -> None:
    """Enter tool-link traversal through an event's schema-defined message field."""
    message_tool_links(entry.get("message"), calls, results)


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def machine_triggers(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return deterministic signals without semantic similarity or causal inference."""
    triggers: list[dict[str, Any]] = []
    calls: set[str] = set()
    results: set[str] = set()
    call_entries: dict[str, set[str]] = {}
    fingerprints: dict[str, list[str]] = {}

    for entry in entries:
        entry_id = entry["id"]
        raw_type = entry.get("type")
        if raw_type in {"context_edit", "recovery_rewrite"}:
            triggers.append({"entry_id": entry_id, "kind": raw_type})

        searchable = "\n".join(recorded_error_strings(entry)).casefold()
        for kind, terms in ERROR_TERMS.items():
            if any(term in searchable for term in terms):
                triggers.append({"entry_id": entry_id, "kind": kind})

        entry_calls: set[str] = set()
        entry_tool_links(entry, entry_calls, results)
        calls.update(entry_calls)
        for call_id in entry_calls:
            call_entries.setdefault(call_id, set()).add(entry_id)

        fingerprint = continuation_fingerprint(entry.get("message"))
        if fingerprint is not None:
            fingerprints.setdefault(fingerprint, []).append(entry_id)

    for call_id in sorted(calls - results):
        triggers.append(
            {
                "entry_ids": sorted(call_entries[call_id]),
                "kind": "missing_tool_result",
                "tool_call_id": call_id,
            }
        )
    for fingerprint, entry_ids in sorted(fingerprints.items()):
        unique_ids = list(dict.fromkeys(entry_ids))
        if len(unique_ids) > 1:
            triggers.append(
                {
                    "entry_ids": unique_ids,
                    "fingerprint": fingerprint,
                    "kind": "near_identical_replay",
                }
            )
    return sorted(triggers, key=canonical_json)


def inspect_session(path: str) -> tuple[str, list[dict[str, Any]]]:
    entries, _source_lines = load_jsonl(path)
    by_id, _children = build_index(entries)
    layout = classify_session_layout(by_id)
    return layout.session_id, machine_triggers(entries)


def selected_paths(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit initial 03-recovery-decisions.tsv rows for selected sessions."
    )
    parser.add_argument("selected_sessions", type=Path)
    args = parser.parse_args(argv)
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(DECISION_HEADER)
    try:
        for session_path in selected_paths(args.selected_sessions):
            session_id, triggers = inspect_session(session_path)
            writer.writerow(
                [
                    session_id,
                    session_path,
                    "required" if triggers else "not_required",
                    canonical_json(triggers),
                    "[]",
                ]
            )
    except (OSError, UnicodeError, SessionError) as exc:
        print(f"ERROR RECOVERY_DECISIONS: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
