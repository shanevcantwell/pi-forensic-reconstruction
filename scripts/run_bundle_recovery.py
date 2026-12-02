# /// forensic-script
# schema = 1
# id = "run-bundle-recovery"
# role = "internal-module"
# label = "Recovery validation"
# summary = "Validate recovery decisions and diagnostic-to-session mapping."
# when = "Imported by bundle validator"
# produces = ["recovery validation problems"]
# ///
"""Validate per-session recovery decisions and exact diagnostic mapping."""

from __future__ import annotations

import csv
import json
from typing import Any

from recovery_analysis import (
    DECISION_HEADER,
    canonical_json,
    inspect_session,
)
from run_bundle_support import SelectedSession, ValidationContext
from run_bundle_topology import SessionTopology, topology_from_rows
from walk_session import SessionError, process_session

INDEX_HEADER = ["recovery_id", "session_id", "session_path", "diagnostic_path"]


def parse_json_array(
    context: ValidationContext, raw: str, source: str, *, strings: bool
) -> list[Any] | None:
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        context.add("RECOVERY_DECISION_JSON", f"{source}: {exc.msg}")
        return None
    if not isinstance(value, list):
        context.add("RECOVERY_DECISION_JSON", f"{source}: array required")
        return None
    if strings and any(not isinstance(item, str) or not item.strip() for item in value):
        context.add("RECOVERY_ANALYST_TRIGGER", source)
        return None
    if strings and value != sorted(set(value)):
        context.add("RECOVERY_ANALYST_TRIGGER", f"{source}: sorted unique required")
    if raw != canonical_json(value):
        context.add("RECOVERY_DECISION_JSON", f"{source}: canonical JSON required")
    return value


def parse_tsv(
    context: ValidationContext, name: str, header: list[str], code: str
) -> list[list[str]]:
    text = context.read_text(name)
    if text is None:
        return []
    rows = list(csv.reader(text.splitlines(), delimiter="\t"))
    if not rows or rows[0] != header:
        context.add(code, f"{name}: header")
        return []
    output: list[list[str]] = []
    for line_number, row in enumerate(rows[1:], 2):
        if len(row) != len(header) or any(field == "" for field in row):
            context.add(
                code, f"{name}:{line_number}: {len(header)} nonempty fields required"
            )
            continue
        output.append(row)
    return output


def validate_recovery(
    context: ValidationContext,
    selected: list[SelectedSession],
    topologies: dict[str, SessionTopology],
) -> None:
    config = context.schema["recovery"]
    rows = parse_tsv(
        context, config["decisions"], DECISION_HEADER, "RECOVERY_DECISIONS"
    )
    selected_by_path = {session.path: session for session in selected}
    seen_paths: set[str] = set()
    required: list[SelectedSession] = []

    for line_number, row in enumerate(rows, 2):
        session_id, session_path, decision, raw_machine, raw_analyst = row
        source = f"{config['decisions']}:{line_number}"
        if session_path in seen_paths:
            context.add("RECOVERY_DECISION_DUPLICATE", session_path)
        seen_paths.add(session_path)
        selected_session = selected_by_path.get(session_path)
        if selected_session is None:
            context.add("RECOVERY_DECISION_UNSELECTED", session_path)
            continue
        if selected_session.session_id != session_id:
            context.add(
                "RECOVERY_SESSION_ID",
                f"{session_path}: decision={session_id} chronology={selected_session.session_id}",
            )
        machine = parse_json_array(
            context, raw_machine, f"{source}:machine_triggers", strings=False
        )
        analyst = parse_json_array(
            context, raw_analyst, f"{source}:analyst_triggers", strings=True
        )
        expected_machine: list[dict[str, Any]] | None = None
        try:
            raw_session_id, expected_machine = inspect_session(session_path)
        except (OSError, UnicodeError, SessionError) as exc:
            context.add("RECOVERY_SOURCE", f"{session_path}: {exc}")
            raw_session_id = None
        if raw_session_id is not None and raw_session_id != session_id:
            context.add(
                "RECOVERY_SESSION_ID",
                f"{session_path}: decision={session_id} raw={raw_session_id}",
            )
        if (
            machine is not None
            and expected_machine is not None
            and machine != expected_machine
        ):
            context.add("RECOVERY_MACHINE_MISMATCH", session_path)
        should_require = bool(machine or analyst)
        expected_decision = "required" if should_require else "not_required"
        if decision not in {"required", "not_required"}:
            context.add("RECOVERY_DECISION", f"{source}: {decision!r}")
        elif decision != expected_decision:
            context.add(
                "RECOVERY_DECISION",
                f"{source}: {decision} but triggers imply {expected_decision}",
            )
        if decision == "required":
            required.append(selected_session)

    if seen_paths != set(selected_by_path):
        missing = set(selected_by_path) - seen_paths
        context.add(
            "RECOVERY_DECISION_SET",
            f"missing={','.join(sorted(missing)) or '-'} extra={','.join(sorted(seen_paths - set(selected_by_path))) or '-'}",
        )

    index_rows = parse_tsv(context, config["index"], INDEX_HEADER, "RECOVERY_INDEX")
    expected_index: list[list[str]] = []
    for index, session in enumerate(required, 1):
        diagnostic = config["diagnostic_template"].format(index=index)
        expected_index.append(
            [str(index), session.session_id or "", session.path, diagnostic]
        )
    if index_rows != expected_index:
        context.add("RECOVERY_INDEX_MISMATCH", config["index"])

    expected_diagnostics: set[str] = set()
    for index, session in enumerate(required, 1):
        diagnostic = config["diagnostic_template"].format(index=index)
        expected_diagnostics.add(diagnostic)
        if not context.require_file(diagnostic, allow_empty=False):
            continue
        diagnostic_rows = context.validate_jsonl(diagnostic, require_row=True) or []
        for row_number, diagnostic_row in enumerate(diagnostic_rows, 1):
            if not isinstance(diagnostic_row.get("diagnostic"), dict):
                context.add(
                    "RECOVERY_DIAGNOSTIC",
                    f"{diagnostic}:row-{row_number}: diagnostic object required",
                )
        try:
            canonical_rows = process_session(
                session.path, mode="all-leaves", diagnostic=True
            )
        except (OSError, UnicodeError, SessionError) as exc:
            context.add("RECOVERY_SOURCE", f"{session.path}: {exc}")
        else:
            # Canonical JSON ignores presentation only while preserving JSON scalar
            # types (unlike Python equality, where True == 1 and False == 0).
            if canonical_json(diagnostic_rows) != canonical_json(canonical_rows):
                context.add("RECOVERY_DIAGNOSTIC_MISMATCH", session.path)
        diagnostic_topology = topology_from_rows(context, diagnostic_rows, diagnostic)
        expected_topology = topologies.get(session.chronology)
        if (
            diagnostic_topology is not None
            and expected_topology is not None
            and (
                diagnostic_topology.layout != expected_topology.layout
                or diagnostic_topology.entry_ids != expected_topology.entry_ids
                or diagnostic_topology.parents != expected_topology.parents
                or diagnostic_topology.leaf_paths != expected_topology.leaf_paths
            )
        ):
            context.add("RECOVERY_TOPOLOGY_MISMATCH", session.path)

    actual_diagnostics = {
        path.name for path in context.run_dir.glob("04-recovery-*.jsonl")
    }
    for name in sorted(actual_diagnostics - expected_diagnostics):
        context.add("ORPHAN_RECOVERY", name)
