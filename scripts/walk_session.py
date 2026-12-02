#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "walk-session"
# role = "pipeline-stage"
# order = 300
# label = "Session chronology"
# summary = "Validate the session tree and emit authoritative all-leaves chronology."
# when = "Each selected session"
# produces = ["04-session-*.chrono.jsonl", "04-session-*.err"]
# ///
"""Walk a Pi session tree and emit authoritative chronology as JSON Lines.

Each stdout line is one JSON object with this durable schema:
  timestamp, id, parent_id, session_git_branch, model, type, leaf_id, summary

`session_git_branch` is read only from session metadata. It is "unknown" when the
session did not record a branch; this program never consults the analysis-time
checkout. Any malformed JSON, invalid/duplicate id, invalid timestamp, missing
parent, or cycle invalidates the entire session and produces no chronology.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping


class SessionError(ValueError):
    pass


RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def compact(value: Any, limit: int) -> str:
    text = str(value).replace("\x00", "\\u0000").replace("\r", "\\r").replace("\n", "\\n")
    return text[:limit]


def summarize(entry: dict[str, Any]) -> str:
    etype = entry.get("type", "unknown")
    if etype == "session":
        return compact(f"session(version={entry.get('version', '?')}, cwd={entry.get('cwd', 'unknown')})", 500)
    if etype == "session_info":
        return compact(f"session_info(name={entry.get('name', '')})", 500)
    if etype in {"model_change", "thinking_level_change"}:
        ignored = {"id", "parentId", "timestamp", "type"}
        return compact(", ".join(f"{key}={entry[key]}" for key in sorted(entry) if key not in ignored), 500)

    message = entry.get("message")
    if not isinstance(message, dict):
        return ""
    role = message.get("role", "unknown")
    content = message.get("content", [])
    if isinstance(content, str):
        content = [{"type": "text", "text": content}]
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for block in content:
        if not isinstance(block, dict):
            continue
        kind = block.get("type")
        if kind == "text":
            parts.append(compact(block.get("text", ""), 200))
        elif kind == "thinking":
            parts.append(f"[think:{compact(block.get('thinking', ''), 80)}]")
        elif kind == "toolCall":
            name, arguments = block.get("name", "?"), block.get("arguments", {})
            keys = ",".join(sorted(arguments)) if isinstance(arguments, dict) else ""
            parts.append(f"toolCall({name}{{{keys}}})")
    if role == "toolResult":
        texts = [str(item.get("text", "")) for item in content
                 if isinstance(item, dict) and item.get("type") == "text"]
        status = "ERROR" if message.get("isError") else "OK"
        parts.insert(0, f"[{status}:{message.get('toolName', '?')}:{compact(chr(10).join(texts), 150)}]")
    return compact(" ".join(parts), 500)


def valid_timestamp(value: Any) -> bool:
    if value is None or value == "unknown":
        return True
    if not isinstance(value, str) or RFC3339_RE.fullmatch(value) is None:
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def load_jsonl(path: str) -> tuple[list[dict[str, Any]], dict[str, int]]:
    entries: list[dict[str, Any]] = []
    source_lines: dict[str, int] = {}
    with open(path, "r", encoding="utf-8") as handle:
        for line_number, raw in enumerate(handle, 1):
            if not raw.strip():
                continue
            try:
                value = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise SessionError(f"MALFORMED_JSON line={line_number}: {exc.msg}") from exc
            except RecursionError as exc:
                raise SessionError(
                    f"MALFORMED_JSON line={line_number}: nesting exceeds parser limit"
                ) from exc
            if not isinstance(value, dict):
                raise SessionError(f"INVALID_ENTRY line={line_number}: expected JSON object")
            entry_id = value.get("id")
            if not isinstance(entry_id, str) or not entry_id:
                raise SessionError(f"INVALID_ID line={line_number}: non-empty string id required")
            parent = value.get("parentId")
            if parent is not None and (not isinstance(parent, str) or not parent):
                raise SessionError(f"INVALID_PARENT_ID line={line_number}: parentId must be null or a non-empty string")
            if not valid_timestamp(value.get("timestamp")):
                raise SessionError(f"INVALID_TIMESTAMP line={line_number}: RFC3339 timestamp, null, or literal unknown required")
            entries.append(value)
            source_lines[entry_id] = line_number
    if not entries:
        raise SessionError("EMPTY_SESSION: no JSONL entries")
    return entries, source_lines


def build_index(entries: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], dict[str, list[str]]]:
    by_id: dict[str, dict[str, Any]] = {}
    children: dict[str, list[str]] = {}
    for entry in entries:
        entry_id = entry["id"]
        if entry_id in by_id:
            raise SessionError(f"DUPLICATE_ID id={entry_id}")
        by_id[entry_id] = entry
    for entry in entries:
        parent = entry.get("parentId")
        if parent is not None:
            if parent not in by_id:
                raise SessionError(f"MISSING_PARENT child={entry['id']} parent={parent}")
            children.setdefault(parent, []).append(entry["id"])
    validate_acyclic(by_id)
    return by_id, children


def validate_acyclic(by_id: Mapping[str, Mapping[str, Any]]) -> None:
    done: set[str] = set()
    for start in by_id:
        if start in done:
            continue
        position: dict[str, int] = {}
        trail: list[str] = []
        current: str | None = start
        while current is not None and current not in done:
            if current in position:
                cycle = trail[position[current]:] + [current]
                raise SessionError("CYCLE ids=" + "->".join(cycle))
            position[current] = len(trail)
            trail.append(current)
            current = by_id[current].get("parentId")
        done.update(trail)


@dataclass(frozen=True)
class SessionLayout:
    """Identities for an accepted legacy tree or modern detached envelope."""

    session_id: str
    conversation_root_id: str
    envelope_id: str | None
    roots: tuple[str, ...]

    @property
    def is_modern(self) -> bool:
        return self.envelope_id is not None


def classify_session_layout(
    by_id: Mapping[str, Mapping[str, Any]],
) -> SessionLayout:
    """Accept exactly one conversation tree, optionally plus its modern envelope.

    Legacy files have one null-parent conversation root. Their historical compatibility
    identity is that root ID, whether or not the root entry is ``type=session``.

    Modern files add one isolated null-parent ``type=session`` envelope. Its ID is the
    session identity, while the other null-parent entry is the conversation root.
    """
    parents = {entry_id: entry.get("parentId") for entry_id, entry in by_id.items()}
    for entry_id, parent_id in parents.items():
        if parent_id is not None and parent_id not in by_id:
            raise SessionError(f"MISSING_PARENT child={entry_id} parent={parent_id}")
    validate_acyclic(by_id)

    children: dict[str, list[str]] = {}
    for entry_id, parent_id in parents.items():
        if parent_id is not None:
            children.setdefault(parent_id, []).append(entry_id)

    roots = tuple(sorted(
        entry_id for entry_id, parent_id in parents.items() if parent_id is None
    ))
    session_entries = tuple(sorted(
        entry_id for entry_id, entry in by_id.items() if entry.get("type") == "session"
    ))

    def reachable(root_id: str) -> set[str]:
        seen: set[str] = set()
        pending = [root_id]
        while pending:
            entry_id = pending.pop()
            if entry_id in seen:
                continue
            seen.add(entry_id)
            pending.extend(children.get(entry_id, ()))
        return seen

    if len(roots) == 1:
        conversation_root_id = roots[0]
        unexpected_sessions = set(session_entries) - {conversation_root_id}
        if unexpected_sessions:
            raise SessionError(
                "SESSION_LAYOUT unexpected-session-entries="
                + ",".join(sorted(unexpected_sessions))
            )
        covered = reachable(conversation_root_id)
        if covered != set(by_id):
            raise SessionError(
                "SESSION_LAYOUT detached-components="
                + ",".join(sorted(set(by_id) - covered))
            )
        return SessionLayout(
            session_id=conversation_root_id,
            conversation_root_id=conversation_root_id,
            envelope_id=None,
            roots=roots,
        )

    if len(roots) == 2:
        if len(session_entries) != 1:
            raise SessionError(
                "SESSION_LAYOUT modern-envelope-count "
                f"expected=1 actual={len(session_entries)}"
            )
        envelope_id = session_entries[0]
        if envelope_id not in roots:
            raise SessionError(
                f"SESSION_LAYOUT session-envelope-must-be-parentless id={envelope_id}"
            )
        if children.get(envelope_id):
            raise SessionError(
                f"SESSION_LAYOUT session-envelope-has-children id={envelope_id}"
            )
        conversation_root_id = next(root for root in roots if root != envelope_id)
        covered = reachable(conversation_root_id)
        expected = set(by_id) - {envelope_id}
        if covered != expected:
            raise SessionError(
                "SESSION_LAYOUT detached-non-envelope-components="
                + ",".join(sorted(expected - covered))
            )
        return SessionLayout(
            session_id=envelope_id,
            conversation_root_id=conversation_root_id,
            envelope_id=envelope_id,
            roots=roots,
        )

    raise SessionError(
        "SESSION_LAYOUT expected=one-conversation-root-or-modern-detached-envelope "
        f"actual_roots={len(roots)}"
    )


def recorded_branch(entries: list[dict[str, Any]]) -> str:
    """Return branch only when session bytes explicitly recorded it."""
    values: set[str] = set()
    for entry in entries:
        candidates = [entry.get("gitBranch"), entry.get("git_branch")]
        metadata = entry.get("metadata")
        if isinstance(metadata, dict):
            candidates.extend([metadata.get("gitBranch"), metadata.get("git_branch"), metadata.get("branch")])
        for value in candidates:
            if isinstance(value, str) and value.strip():
                values.add(value.strip())
    if len(values) > 1:
        raise SessionError("CONTRADICTORY_BRANCH_METADATA values=" + ",".join(sorted(values)))
    return next(iter(values), "unknown")


def chain_for(by_id: dict[str, dict[str, Any]], leaf_id: str) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    current: str | None = leaf_id
    while current is not None:
        chain.append(by_id[current])
        current = by_id[current].get("parentId")
    chain.reverse()
    return chain


def entry_model(entry: dict[str, Any], inherited: str) -> str:
    message = entry.get("message")
    if isinstance(message, dict) and isinstance(message.get("model"), str) and message["model"]:
        return message["model"]
    if entry.get("type") == "model_change":
        value = entry.get("modelId")
        if isinstance(value, str) and value:
            return value
    return inherited


DIAGNOSTIC_TEXT_LIMIT = 500
REPLACEMENT_PREVIEW_LIMIT = 200
MAX_EMBEDDED_DEPTH = 32
MAX_DIAGNOSTIC_NODES = 5000
USAGE_FIELDS = ("input", "output", "cacheRead", "cacheWrite", "totalTokens")


def bounded_scalar(value: Any, limit: int = DIAGNOSTIC_TEXT_LIMIT) -> Any:
    """Retain JSON primitives while bounding recorded text; reject containers."""
    if isinstance(value, str):
        return compact(value, limit)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return None


def copied_scalar_fields(source: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    """Copy recorded scalar fields, including explicit null values, without payload containers."""
    output: dict[str, Any] = {}
    for name in names:
        if name not in source:
            continue
        value = source[name]
        bounded = bounded_scalar(value)
        if bounded is not None or value is None:
            output[name] = bounded
    return output


def bounded_json_preview(value: Any, limit: int = REPLACEMENT_PREVIEW_LIMIT) -> str:
    """Render a deterministic bounded preview without serializing the complete value."""
    chunks: list[str] = []
    remaining = limit

    def emit(text: str) -> None:
        nonlocal remaining
        if remaining <= 0:
            return
        piece = text[:remaining]
        chunks.append(piece)
        remaining -= len(piece)

    def visit(item: Any, depth: int) -> None:
        if remaining <= 0:
            return
        if depth >= 4 and isinstance(item, (dict, list)):
            emit("…")
        elif isinstance(item, dict):
            emit("{")
            for index, (key, child) in enumerate(item.items()):
                if remaining <= 1:
                    break
                if index:
                    emit(",")
                visit(str(key), depth + 1)
                emit(":")
                visit(child, depth + 1)
            emit("}")
        elif isinstance(item, list):
            emit("[")
            for index, child in enumerate(item):
                if remaining <= 1:
                    break
                if index:
                    emit(",")
                visit(child, depth + 1)
            emit("]")
        elif isinstance(item, str):
            # At most `limit` source characters are copied before JSON escaping.
            emit(json.dumps(item[:limit], ensure_ascii=False))
        else:
            emit(json.dumps(item, ensure_ascii=False, separators=(",", ":")))

    visit(value, 0)
    return "".join(chunks)


def replacement_summary(value: dict[str, Any]) -> str:
    content = value.get("content")
    if isinstance(content, str):
        return compact(content, DIAGNOSTIC_TEXT_LIMIT)
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    length = 0
    for block in content:
        if length >= DIAGNOSTIC_TEXT_LIMIT:
            break
        if not isinstance(block, dict):
            continue
        kind = block.get("type")
        if kind == "text" and isinstance(block.get("text", ""), str):
            part = compact(block.get("text", ""), 200)
        elif kind == "thinking" and isinstance(block.get("thinking", ""), str):
            part = f"[think:{compact(block.get('thinking', ''), 80)}]"
        elif kind == "toolCall" and isinstance(block.get("name", "?"), str):
            arguments = block.get("arguments")
            keys = ""
            if isinstance(arguments, dict):
                for key in arguments:
                    addition = ("," if keys else "") + compact(key, 40)
                    if len(keys) + len(addition) > 80:
                        break
                    keys += addition
            part = f"toolCall({compact(block.get('name', '?'), 80)}{{{keys}}})"
        else:
            continue
        parts.append(part)
        length += len(part) + 1
    return compact(" ".join(parts), DIAGNOSTIC_TEXT_LIMIT)


def diagnostic_message_summary(message: dict[str, Any]) -> str:
    summary = replacement_summary(message)
    if message.get("role") != "toolResult":
        return summary
    text = ""
    content = message.get("content")
    if isinstance(content, list):
        for block in content:
            if len(text) >= 150:
                break
            if not isinstance(block, dict) or block.get("type") != "text":
                continue
            value = block.get("text", "")
            if not isinstance(value, str):
                continue
            separator = "\\n" if text else ""
            text = compact(text + separator + compact(value, 150), 150)
    status = "ERROR" if message.get("isError") else "OK"
    tool_name = bounded_scalar(message.get("toolName", "?"), 80)
    prefix = f"[{status}:{tool_name if tool_name is not None else '?'}:{text}]"
    return compact(f"{prefix} {summary}".rstrip(), DIAGNOSTIC_TEXT_LIMIT)


def compact_replacement(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str) and len(value) <= REPLACEMENT_PREVIEW_LIMIT:
        return value
    if isinstance(value, str):
        return {
            "type": "string",
            "length": len(value),
            "preview": compact(value, REPLACEMENT_PREVIEW_LIMIT),
        }
    if isinstance(value, dict):
        output: dict[str, Any] = {
            "type": "object",
            "size": len(value),
            "preview": bounded_json_preview(value),
        }
        if "role" in value:
            role = bounded_scalar(value["role"], 80)
            if role is not None or value["role"] is None:
                output["role"] = role
        summary = diagnostic_message_summary(value)
        if summary:
            output["summary"] = summary
        return output
    if isinstance(value, list):
        return {
            "type": "array",
            "size": len(value),
            "preview": bounded_json_preview(value),
        }
    return {"type": type(value).__name__}


class DiagnosticBudget:
    def __init__(self) -> None:
        self.node_count = 0

    def consume(self, kind: str, source_path: str) -> None:
        self.node_count += 1
        if self.node_count > MAX_DIAGNOSTIC_NODES:
            raise SessionError(
                f"DIAGNOSTIC_NODE_LIMIT max={MAX_DIAGNOSTIC_NODES} "
                f"kind={kind} path={source_path}"
            )

    def check_depth(self, depth: int, source_path: str) -> None:
        if depth > MAX_EMBEDDED_DEPTH:
            raise SessionError(
                f"DIAGNOSTIC_DEPTH_LIMIT max={MAX_EMBEDDED_DEPTH} path={source_path}"
            )


def usage_diagnostic(source: dict[str, Any]) -> Any:
    usage = source["usage"]
    if isinstance(usage, dict):
        return copied_scalar_fields(usage, USAGE_FIELDS)
    return bounded_scalar(usage)


def result_diagnostic(
    result: Any,
    result_index: int,
    source_line: int,
    source_path: str,
    depth: int,
    budget: DiagnosticBudget,
) -> dict[str, Any]:
    budget.consume("result", source_path)
    diagnostic: dict[str, Any] = {"resultIndex": result_index}
    if not isinstance(result, dict):
        return diagnostic

    diagnostic.update(copied_scalar_fields(
        result,
        ("agent", "model", "status", "stopReason", "exitCode", "isError"),
    ))
    diagnostic.update(copied_scalar_fields(result, ("error", "errorMessage", "stderr")))
    if "usage" in result:
        usage = usage_diagnostic(result)
        if result["usage"] is None or usage or not isinstance(result["usage"], dict):
            if usage is not None or result["usage"] is None:
                diagnostic["usage"] = usage

    if "messages" not in result:
        return diagnostic
    nested = result["messages"]
    if nested is None:
        diagnostic["messages"] = None
        return diagnostic
    if not isinstance(nested, list):
        return diagnostic

    messages: list[dict[str, Any]] = []
    for message_index, child in enumerate(nested):
        if not isinstance(child, dict):
            continue
        child_path = f"{source_path}.messages[{message_index}]"
        child_depth = depth + 1
        budget.check_depth(child_depth, child_path)
        budget.consume("embeddedMessage", child_path)
        messages.append({
            "sourceLine": source_line,
            "sourcePath": child_path,
            "summary": diagnostic_message_summary(child),
            "message": message_diagnostic(
                child, source_line, child_path, child_depth, budget
            ),
        })
    diagnostic["messages"] = messages
    return diagnostic


def message_diagnostic(
    message: dict[str, Any],
    source_line: int,
    source_path: str,
    depth: int,
    budget: DiagnosticBudget,
) -> dict[str, Any]:
    diagnostic = copied_scalar_fields(message, ("role",))

    if "usage" in message:
        usage = usage_diagnostic(message)
        if message["usage"] is None or usage or not isinstance(message["usage"], dict):
            if usage is not None or message["usage"] is None:
                diagnostic["usage"] = usage
    diagnostic.update(copied_scalar_fields(
        message, ("stopReason", "rawStopReason", "errorMessage")
    ))

    content = message.get("content")
    if isinstance(content, list):
        tool_calls: list[dict[str, Any]] = []
        for block_index, block in enumerate(content):
            if isinstance(block, dict) and block.get("type") == "toolCall":
                identity = copied_scalar_fields(block, ("id", "name"))
                if identity:
                    budget.consume("toolCall", f"{source_path}.content[{block_index}]")
                    tool_calls.append(identity)
        if tool_calls:
            diagnostic["toolCalls"] = tool_calls

    tool_result = copied_scalar_fields(message, ("toolCallId", "toolName", "isError"))
    if tool_result:
        diagnostic["toolResult"] = tool_result

    details = message.get("details")
    results = details.get("results") if isinstance(details, dict) else None
    if isinstance(results, list):
        diagnostic["results"] = [
            result_diagnostic(
                result,
                result_index,
                source_line,
                f"{source_path}.details.results[{result_index}]",
                depth,
                budget,
            )
            for result_index, result in enumerate(results)
        ]
    return diagnostic


def custom_diagnostic(entry: dict[str, Any]) -> dict[str, Any]:
    diagnostic = copied_scalar_fields(entry, ("customType",))
    if "data" not in entry:
        return diagnostic
    data = entry["data"]
    if data is None:
        diagnostic["data"] = None
    elif isinstance(data, dict):
        diagnostic["data"] = copied_scalar_fields(
            data, ("id", "type", "status", "error")
        )
    return diagnostic


def entry_diagnostic(
    entry: dict[str, Any], source_line: int, budget: DiagnosticBudget
) -> dict[str, Any]:
    diagnostic: dict[str, Any] = {"sourceLine": source_line}
    if entry.get("type") == "context_edit":
        context_edit = copied_scalar_fields(entry, ("targetId",))
        if "replacement" in entry:
            context_edit["replacement"] = compact_replacement(entry["replacement"])
        if context_edit:
            diagnostic["contextEdit"] = context_edit
    if entry.get("type") == "custom":
        diagnostic["custom"] = custom_diagnostic(entry)
    message = entry.get("message")
    if isinstance(message, dict):
        diagnostic["message"] = message_diagnostic(
            message, source_line, "$.message", 0, budget
        )
    return diagnostic


def process_session(
    path: str,
    mode: str = "default",
    leaf_id: str | None = None,
    diagnostic: bool = False,
) -> list[dict[str, Any]]:
    entries, source_lines = load_jsonl(path)
    by_id, children = build_index(entries)
    classify_session_layout(by_id)
    leaves = [entry["id"] for entry in entries if entry["id"] not in children]
    if mode == "leaf":
        if leaf_id not in by_id:
            raise SessionError(f"LEAF_NOT_FOUND id={leaf_id}")
        targets = [leaf_id]
    elif mode == "all-leaves":
        targets = leaves
    else:
        # Append order records Pi's current position. The final entry must be a leaf.
        current = entries[-1]["id"]
        if current not in leaves:
            raise SessionError(f"INVALID_CURRENT_LEAF id={current}: final appended entry has children")
        targets = [current]

    branch = recorded_branch(entries)
    output: list[dict[str, Any]] = []
    diagnostic_budget = DiagnosticBudget()
    for target in targets:
        model = "unknown"
        for entry in chain_for(by_id, target):
            model = entry_model(entry, model)
            row = {
                "timestamp": entry.get("timestamp") if isinstance(entry.get("timestamp"), str) else "unknown",
                "id": entry["id"],
                "parent_id": entry.get("parentId"),
                "session_git_branch": branch,
                "model": model,
                "type": entry.get("type", "unknown"),
                "leaf_id": target,
                "summary": summarize(entry),
            }
            if diagnostic:
                row["diagnostic"] = entry_diagnostic(
                    entry, source_lines[entry["id"]], diagnostic_budget
                )
            output.append(row)
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Walk a Pi session tree; emit authoritative JSONL chronology.")
    parser.add_argument("session_file")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--all-leaves", action="store_true")
    group.add_argument("--leaf", metavar="ID")
    parser.add_argument(
        "--diagnostic",
        action="store_true",
        help="add recovery metadata and embedded subagent histories to each selected row",
    )
    args = parser.parse_args(argv)
    if not os.path.isfile(args.session_file):
        print(f"ERROR FILE_NOT_FOUND path={args.session_file}", file=sys.stderr)
        return 1
    mode = "all-leaves" if args.all_leaves else "leaf" if args.leaf else "default"
    try:
        rows = process_session(args.session_file, mode, args.leaf, args.diagnostic)
    except (OSError, UnicodeError, SessionError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    for row in rows:
        print(json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
