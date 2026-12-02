"""The sole Pi-schema adapter for the T0 inventory.

Forensic parsing, topology, identity and selected paths remain owned by the
unchanged walk_session.py. This adapter reads only frozen bytes and normalizes
recorded metadata; it does not implement runtime conversation transformations.
"""

from __future__ import annotations

import importlib.util
import math
from pathlib import Path
import re
import sys

from .model import (
    NONTERMINAL_STATUSES, TERMINAL_STATUSES,
    Entry, Event, InventoryError, Source, digest,
)

SKILL = Path(__file__).resolve().parents[1]
WALKER_PATH = SKILL / "scripts" / "walk_session.py"
_spec = importlib.util.spec_from_file_location(__package__ + "._walker", WALKER_PATH)
assert _spec is not None and _spec.loader is not None
walker = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = walker
_spec.loader.exec_module(walker)

_OPERATIONS = {"Agent": "dispatch", "get_subagent_result": "retrieve",
               "steer_subagent": "steer"}
_TRANSFORMS = {"context_edit", "recovery_rewrite", "compaction", "branch_summary"}
_ACK = re.compile(r"\AAgent (?:started|resumed) in background\.\r?\n"
                  r"Agent ID: ([^\s]+)(?:\r?\n|\Z)")
_RESULT_HEADER = re.compile(
    r"\AAgent: ([^\s]+)\r?\nType: [^\r\n|]+ \| Status: ([A-Za-z_]+)"
    r"(?: \([^\r\n|]*\))?(?: \||\r?\n|\Z)")
_STEER_ACK = re.compile(
    r"\ASteering message sent to agent ([^\s]+)\. The agent will process it "
    r"after its current tool execution\.(?:\r?\n|\Z)")
_NOTIFICATION_HEADER = re.compile(
    r"\A<task-notification>\r?\n<task-id>([^\r\n<>]+)</task-id>\r?\n"
    r"(?:<tool-use-id>([^\r\n<>]+)</tool-use-id>\r?\n)?"
    r"(?:<output-file>([^\r\n<>]+)</output-file>\r?\n)?"
    r"<status>([^<>]+)</status>(?:\r?\n|\Z)")

# Exact display labels emitted by the recorded notification protocol. The error
# form has a variable, possibly multiline suffix inside its XML field; no other
# prose or case-folded label is inferred.
_NOTIFICATION_STATUS_LABELS = {
    "Done": "completed",
    "Stopped": "stopped",
    "Wrapped up (turn limit)": "steered",
    "Aborted (max turns exceeded)": "aborted",
}
_NOTIFICATION_ERROR_LABEL = re.compile(r"\AError: [^<>]*\Z")


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _boolean(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _number(value: object) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if not isinstance(value, float) or math.isfinite(value) else None


def _content_text(value: object) -> str:
    """Extract schema-defined text only, preserving block order with LF separators."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "\n".join(block["text"] for block in value
                         if isinstance(block, dict) and block.get("type") == "text"
                         and isinstance(block.get("text"), str))
    return ""


def _agree(structured: str | None, content: str | None, field: str,
           flags: list[str]) -> str | None:
    """Expose disagreement instead of giving either recorded surface priority."""
    if structured is not None and content is not None and structured != content:
        flags.append("CONFLICTING_" + field)
        return None
    return structured if structured is not None else content


def _status(value: str | None, flags: list[str], gap: str) -> str | None:
    """Admit a known state; unknown is neither terminal nor nonterminal.

    Callers retain the raw value beside this canonical field. A typed gap keeps
    unsupported states visible instead of silently extending a censored window.
    """
    if value in TERMINAL_STATUSES or value in NONTERMINAL_STATUSES:
        return value
    flags.append(gap)
    return None


def _tool_reply(message: dict) -> dict:
    """Recognize observed tool protocols at their headers, never in result bodies.

    These protocol labels describe recorded shapes. They do not identify the
    historical implementation or certify child execution or delivery.
    """
    tool = message["toolName"]
    content = _content_text(message.get("content"))
    details = message.get("details")
    details = details if isinstance(details, dict) else {}
    flags: list[str] = []
    agent_id = status = None
    reply_kind, protocol = "unclassified", "unrecognized"
    if tool == "Agent":
        structured_id = _text(details.get("agentId"))
        structured_status = _text(details.get("status"))
        match = _ACK.match(content)
        agent_id = _agree(structured_id, match[1] if match else None, "AGENT_ID", flags)
        status = _agree(structured_status, "background" if match else None, "STATUS", flags)
        structured = structured_id is not None or structured_status is not None
        if structured:
            protocol = "agent.details+ack-text" if match else "agent.details"
        elif match:
            protocol = "agent.ack-text"
        # Observed model-scope rejections can carry isError=false. Recognize the
        # rejection protocol itself; the transport flag does not prove acceptance.
        rejection = (content.startswith('Model not in scope: ')
                     or content.startswith("Top-level subagents must run in the background; "))
        if rejection:
            if structured_id is not None or structured_status not in (None, "rejected"):
                flags.append("CONFLICTING_STATUS")
            else:
                reply_kind = "rejected"
            protocol = "agent.rejection-text"
        elif agent_id is not None and status is not None:
            reply_kind = "background_ack" if status == "background" else "status"
        if reply_kind == "background_ack" and message.get("isError") is True:
            flags.append("CONFLICTING_ERROR_STATUS")
        if flags:
            reply_kind = "unclassified"
    elif tool == "get_subagent_result":
        # Some terminal headers append a parenthetical outcome note. Only the
        # anchored status token carries state; neither that note nor the body does.
        match = _RESULT_HEADER.match(content)
        if match:
            agent_id, status = match.groups()
            reply_kind, protocol = "status", "get_subagent_result.header"
    elif tool == "steer_subagent":
        match = _STEER_ACK.match(content)
        if match:
            agent_id = match[1]
            reply_kind, protocol = "steer_ack", "steer_subagent.ack-text"
    if reply_kind == "unclassified" and not flags:
        flags.append("UNRECOGNIZED_REPLY")
    if not isinstance(message.get("toolCallId"), str):
        flags.append("MISSING_CALL_ID")
    raw_status = status
    if reply_kind == "status":
        status = _status(raw_status, flags, "UNRECOGNIZED_REPLY_STATUS")
    return {"operation": _OPERATIONS[tool], "call_id": _text(message.get("toolCallId")),
            "agent_id": agent_id, "reported_status": status,
            "raw_reported_status": raw_status, "reply_kind": reply_kind,
            "is_error": _boolean(message.get("isError")), "protocol": protocol,
            "flags": sorted(set(flags))}


def _notification(entry: dict) -> dict:
    """Normalize the recorded protocol; episode linkage belongs to interleaving."""
    details = entry.get("details")
    details = details if isinstance(details, dict) else {}
    match = _NOTIFICATION_HEADER.match(_content_text(entry.get("content")))
    flags: list[str] = []
    content_id, call_id, output_file, content_status = match.groups() if match else (None,) * 4
    agent_id = _agree(_text(details.get("id")), content_id, "AGENT_ID", flags)
    output_file = _agree(_text(details.get("outputFile")), output_file, "OUTPUT_FILE", flags)
    details_status = _text(details.get("status"))
    canonical_details = None
    if "status" in details:
        canonical_details = _status(details_status, flags, "UNRECOGNIZED_NOTIFICATION_STATUS")
    header_status = _NOTIFICATION_STATUS_LABELS.get(content_status)
    if content_status is not None and _NOTIFICATION_ERROR_LABEL.fullmatch(content_status):
        header_status = "error"
    if match and header_status is None:
        flags.append("UNRECOGNIZED_NOTIFICATION_STATUS")
    if not match:
        flags.append("UNRECOGNIZED_NOTIFICATION_HEADER")
    status = _agree(canonical_details, header_status, "STATUS", flags)
    # Done is the upstream formatter's default. It cannot override an unknown
    # structured state; preserve both raw axes and leave canonical state unset.
    if "UNRECOGNIZED_NOTIFICATION_STATUS" in flags:
        status = None
    return {"agent_id": agent_id, "dispatch_call_id": call_id,
            "reported_status": status, "details_reported_status": details_status,
            "content_reported_status": content_status,
            "output_file": output_file, "display": _boolean(entry.get("display")),
            "duration_ms": _number(details.get("durationMs")),
            "protocol": "task-notification.header" if match else "unrecognized",
            "flags": sorted(set(flags))}


def _events(entry: dict, source_line: int) -> list[Event]:
    """Normalize source facts without joining actors, episodes, or branch paths."""
    events: list[Event] = []

    def emit(kind: str, payload: dict, block_index: int | None = None) -> None:
        payload["recorded_timestamp"] = _text(entry.get("timestamp"))
        events.append(Event(kind, entry["id"], source_line, block_index, payload))

    kind = _text(entry.get("type"))
    message = entry.get("message")
    message = message if isinstance(message, dict) else {}
    if kind == "message" and message.get("role") == "assistant":
        blocks = message.get("content")
        for index, block in enumerate(blocks if isinstance(blocks, list) else []):
            if not isinstance(block, dict) or block.get("type") != "toolCall":
                continue
            tool = block.get("name")
            if not isinstance(tool, str) or tool not in _OPERATIONS:
                continue
            args = block.get("arguments")
            args = args if isinstance(args, dict) else {}
            emit("tool_request", {
                "operation": _OPERATIONS[tool], "call_id": _text(block.get("id")),
                "background_requested": _boolean(args.get("run_in_background")),
                "resume_target": _text(args.get("resume")),
                "agent_reference": _text(args.get("agent_id")),
                "requested_name": _text(args.get("name")),
            }, index)
    if (kind == "message" and message.get("role") == "toolResult"
            and isinstance(message.get("toolName"), str)
            and message["toolName"] in _OPERATIONS):
        emit("tool_reply", _tool_reply(message))
    if kind == "custom" and entry.get("customType") == "subagents:record":
        data = entry.get("data")
        data = data if isinstance(data, dict) else {}
        raw_status = _text(data.get("status"))
        flags: list[str] = []
        status = _status(raw_status, flags, "UNRECOGNIZED_LIFECYCLE_STATUS")
        # These times can corroborate a generation after an agent ID is reused.
        # Preserve them here; only the branch-scoped consumer performs that join.
        emit("lifecycle_record", {
            "agent_id": _text(data.get("id")), "reported_status": status,
            "raw_reported_status": raw_status, "flags": flags,
            "started_at": _number(data.get("startedAt")),
            "completed_at": _number(data.get("completedAt")),
            "session_file": _text(data.get("sessionFile")),
            "alias": _text(data.get("alias")), "handle": _text(data.get("handle")),
        })
    if kind == "custom_message" and entry.get("customType") == "subagent-notification":
        emit("notification", _notification(entry))
    if kind == "message" and message.get("role") == "user":
        content = _content_text(message.get("content"))
        # Keep every user-role row. A literal skill marker is an observation,
        # not a classifier for human authorship or a reason to discard the row.
        emit("user_role", {"text_sha256": digest(content.encode("utf-8")),
                           "text_length": len(content),
                           "has_skill_marker": bool(re.search(r"<skill\b|SKILL\.md", content))})
    if kind in _TRANSFORMS:
        # T0 records the control event without applying runtime context semantics.
        emit("context_transform", {"transform_type": kind,
                                   "target_entry_id": _text(entry.get("targetId")),
                                   "replacement_present": "replacement" in entry})
    return events


def read_bytes(path: Path) -> bytes:
    before = path.stat()
    if not path.is_file():
        raise InventoryError(f"SOURCE_NOT_FILE path={path}")
    data = path.read_bytes()
    after = path.stat()
    signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if signature(before) != signature(after) or len(data) != after.st_size:
        raise InventoryError(f"SOURCE_DRIFT path={path}")
    return data


def raw_record(frozen_path: Path, entry_id: str) -> dict:
    """Return one exact parsed record as analyst evidence, after canonical validation."""
    try:
        entries, lines = walker.load_jsonl(str(frozen_path))
        by_id, _ = walker.build_index(entries)
        walker.classify_session_layout(by_id)
    except walker.SessionError as exc:
        raise InventoryError(f"SOURCE_INVALID: {exc}") from exc
    if entry_id not in by_id:
        raise InventoryError(f"ENTRY_NOT_FOUND id={entry_id}")
    return {"entry_id": entry_id, "source_line": lines[entry_id], "raw_entry": by_id[entry_id]}


def load_source(frozen_path: Path, locator: str, leaf: str | None = None) -> Source:
    """Parse an immutable capture with the canonical walker, preserving physical lines."""
    data = read_bytes(frozen_path)
    try:
        entries, lines = walker.load_jsonl(str(frozen_path))
        by_id, children = walker.build_index(entries)
        layout = walker.classify_session_layout(by_id)
        branch = walker.recorded_branch(entries)
        if leaf is not None and leaf not in by_id:
            raise InventoryError(f"LEAF_NOT_FOUND id={leaf}")
        selected = (frozenset(e["id"] for e in walker.chain_for(by_id, leaf))
                    if leaf is not None else frozenset(by_id))
    except walker.SessionError as exc:
        raise InventoryError(f"SOURCE_INVALID path={locator}: {exc}") from exc
    if read_bytes(frozen_path) != data:
        raise InventoryError(f"SOURCE_DRIFT path={locator}")
    # TextIO's universal-newline rules are CRLF, LF and CR, not generic Unicode
    # splitlines rules. Hash the record bytes without their line terminator.
    physical = re.split(rb"\r\n|\r|\n", data)
    normalized: list[Entry] = []
    events: list[Event] = []
    labels = []
    transformations: set[str] = set()
    nested = False
    for entry in entries:
        events.extend(_events(entry, lines[entry["id"]]))
        message = entry.get("message")
        message = message if isinstance(message, dict) else {}
        text = lambda value: value if isinstance(value, str) else None
        kind = text(entry.get("type"))
        role = text(message.get("role"))
        normalized.append(Entry(
            entry_id=entry["id"], parent_id=entry.get("parentId"),
            source_line=lines[entry["id"]], record_type=kind, message_role=role,
            response_candidate=kind == "message" and role == "assistant",
            recorded_model=text(message.get("model")),
            recorded_provider=text(message.get("provider")),
            record_sha256=digest(physical[lines[entry["id"]] - 1]),
        ))
        if kind == "session_info" and isinstance(entry.get("name"), str):
            labels.append({"name": entry["name"], "entry_id": entry["id"],
                           "source_line": lines[entry["id"]]})
        if kind in _TRANSFORMS:
            transformations.add(kind)
        details = message.get("details")
        if isinstance(details, dict) and isinstance(details.get("results"), list):
            nested = nested or any(isinstance(item, dict) and "messages" in item
                                   for item in details["results"])
    envelope = by_id[layout.envelope_id or layout.conversation_root_id]
    # This is the raw session-format version, not the consumed runtime version.
    version = envelope.get("version") if envelope.get("type") == "session" else None
    if isinstance(version, bool) or not isinstance(version, (str, int)):
        version = None
    return Source(
        locator=locator, sha256=digest(data), size_bytes=len(data),
        session_id=layout.session_id, conversation_root_id=layout.conversation_root_id,
        envelope_id=layout.envelope_id, roots=layout.roots,
        leaves=tuple(e["id"] for e in entries if e["id"] not in children),
        labels=tuple(labels), recorded_session_version=version,
        recorded_git_branch=branch, entries=tuple(normalized), selected_ids=selected,
        selected_leaf=leaf, raw_transform_types=tuple(sorted(transformations)),
        nested_child_history_field_present=nested, events=tuple(events),
    )
