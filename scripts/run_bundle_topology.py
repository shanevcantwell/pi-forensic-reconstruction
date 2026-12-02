# /// forensic-script
# schema = 1
# id = "run-bundle-topology"
# role = "internal-module"
# label = "Topology validation"
# summary = "Validate chronology topology and semantic-region coverage."
# when = "Imported by bundle validator"
# produces = ["topology validation problems"]
# ///
"""Tree-aware chronology and semantic-region validation over stable entry IDs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from itertools import pairwise
from typing import Any

from run_bundle_support import ValidationContext
from walk_session import (
    SessionError,
    SessionLayout,
    classify_session_layout,
    process_session,
)


@dataclass(frozen=True)
class SessionTopology:
    session_id: str
    conversation_root_id: str
    envelope_id: str | None
    entry_ids: frozenset[str]
    parents: dict[str, str | None]
    leaf_paths: dict[str, tuple[str, ...]]
    layout: SessionLayout


def topology_from_rows(
    context: ValidationContext, rows: list[dict[str, Any]], source: str
) -> SessionTopology | None:
    parents: dict[str, str | None] = {}
    entry_types: dict[str, Any] = {}
    stable_rows: dict[str, tuple[Any, ...]] = {}
    leaf_paths: dict[str, list[str]] = {}
    for row_number, row in enumerate(rows, 1):
        entry_id = row.get("id")
        parent_id = row.get("parent_id")
        leaf_id = row.get("leaf_id")
        if not isinstance(entry_id, str) or not entry_id:
            context.add("TOPOLOGY_ENTRY", f"{source}:row-{row_number}: id required")
            continue
        if parent_id is not None and (not isinstance(parent_id, str) or not parent_id):
            context.add(
                "TOPOLOGY_PARENT", f"{source}:row-{row_number}: parent_id invalid"
            )
            continue
        if not isinstance(leaf_id, str) or not leaf_id:
            context.add("TOPOLOGY_LEAF", f"{source}:row-{row_number}: leaf_id required")
            continue
        stable = tuple(
            row.get(field)
            for field in (
                "timestamp",
                "parent_id",
                "session_git_branch",
                "model",
                "type",
                "summary",
            )
        )
        if entry_id in stable_rows and stable_rows[entry_id] != stable:
            context.add("TOPOLOGY_CONFLICT", f"{source}: {entry_id}")
        stable_rows.setdefault(entry_id, stable)
        if entry_id in parents and parents[entry_id] != parent_id:
            context.add("TOPOLOGY_CONFLICT", f"{source}: {entry_id} parent")
        parents.setdefault(entry_id, parent_id)
        entry_types.setdefault(entry_id, row.get("type"))
        leaf_paths.setdefault(leaf_id, []).append(entry_id)

    if not parents:
        return None
    unknown_parent = False
    for entry_id, parent_id in sorted(parents.items()):
        if parent_id is not None and parent_id not in parents:
            unknown_parent = True
            context.add("TOPOLOGY_UNKNOWN_PARENT", f"{source}: {entry_id}->{parent_id}")
    if unknown_parent:
        return None
    layout_entries = {
        entry_id: {
            "id": entry_id,
            "parentId": parent_id,
            "type": entry_types.get(entry_id),
        }
        for entry_id, parent_id in parents.items()
    }
    try:
        layout = classify_session_layout(layout_entries)
    except SessionError as exc:
        context.add("TOPOLOGY_LAYOUT", f"{source}: {exc}")
        return None

    normalized_paths: dict[str, tuple[str, ...]] = {}
    for leaf_id, path in leaf_paths.items():
        if len(path) != len(set(path)):
            context.add("TOPOLOGY_PATH_DUPLICATE", f"{source}: leaf={leaf_id}")
        expected_root = (
            layout.envelope_id
            if leaf_id == layout.envelope_id
            else layout.conversation_root_id
        )
        if not path or path[0] != expected_root or path[-1] != leaf_id:
            context.add("TOPOLOGY_PATH", f"{source}: leaf={leaf_id}")
        for parent, child in pairwise(path):
            if parents.get(child) != parent:
                context.add("TOPOLOGY_PATH", f"{source}: {parent}!>{child}")
        normalized_paths[leaf_id] = tuple(path)

    children = {parent for parent in parents.values() if parent is not None}
    expected_leaves = set(parents) - children
    if set(leaf_paths) != expected_leaves:
        context.add(
            "TOPOLOGY_LEAVES",
            f"{source}: rows={','.join(sorted(leaf_paths))} topology={','.join(sorted(expected_leaves))}",
        )
    covered = {entry_id for path in leaf_paths.values() for entry_id in path}
    if covered != set(parents):
        context.add("TOPOLOGY_COVERAGE", source)
    return SessionTopology(
        session_id=layout.session_id,
        conversation_root_id=layout.conversation_root_id,
        envelope_id=layout.envelope_id,
        entry_ids=frozenset(parents),
        parents=parents,
        leaf_paths=normalized_paths,
        layout=layout,
    )


def validate_against_raw_session(
    context: ValidationContext,
    topology: SessionTopology,
    session_path: str,
    source: str,
) -> None:
    try:
        raw_rows = process_session(session_path, mode="all-leaves")
    except (OSError, UnicodeError, SessionError) as exc:
        context.add("TOPOLOGY_SOURCE", f"{session_path}: {exc}")
        return
    raw_context = ValidationContext(context.run_dir, context.schema)
    expected = topology_from_rows(raw_context, raw_rows, session_path)
    if raw_context.problems:
        for problem in raw_context.problems:
            context.add(problem.code, problem.detail)
        return
    if expected is None or (
        topology.layout != expected.layout
        or topology.entry_ids != expected.entry_ids
        or topology.parents != expected.parents
        or topology.leaf_paths != expected.leaf_paths
    ):
        context.add("TOPOLOGY_SOURCE_MISMATCH", source)


def validate_segmentation(
    context: ValidationContext, topologies: list[SessionTopology]
) -> None:
    config = context.schema["segmentation"]
    text = context.read_text(config["json"])
    markdown = context.read_text(config["markdown"])
    if text is None or markdown is None:
        return
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        context.add("SEGMENTS_JSON", f"{config['json']}: {exc.msg}")
        return
    if not isinstance(document, dict) or set(document) != {"sessions"}:
        context.add("SEGMENTS_JSON", f"{config['json']}: sessions object required")
        return
    sessions = document["sessions"]
    if not isinstance(sessions, list):
        context.add("SEGMENTS_JSON", f"{config['json']}: sessions array required")
        return

    topology_by_id = {topology.session_id: topology for topology in topologies}
    seen_sessions: set[str] = set()
    region_ids: list[str] = []
    pattern = re.compile(rf"^(?:{config['id_pattern']})$")
    for index, session in enumerate(sessions):
        source = f"{config['json']}.sessions[{index}]"
        if not isinstance(session, dict):
            context.add("SEGMENT_SESSION", f"{source}: object required")
            continue
        if set(session) != {"session_id", "disposition", "regions"}:
            context.add("SEGMENT_SESSION", f"{source}: exact fields required")
            continue
        session_id = session["session_id"]
        disposition = session["disposition"]
        regions = session["regions"]
        if not isinstance(session_id, str) or not session_id:
            context.add("SEGMENT_SESSION", f"{source}: session_id required")
            continue
        if session_id in seen_sessions:
            context.add("SEGMENT_SESSION_DUPLICATE", session_id)
        seen_sessions.add(session_id)
        topology = topology_by_id.get(session_id)
        if topology is None:
            context.add("SEGMENT_UNKNOWN_SESSION", session_id)
            continue
        if disposition not in {"single_region", "segmented"}:
            context.add("SEGMENT_DISPOSITION", f"{source}: {disposition!r}")
        if not isinstance(regions, list):
            context.add("SEGMENT_REGIONS", f"{source}: array required")
            continue
        wrong_count = (disposition == "single_region" and len(regions) != 1) or (
            disposition == "segmented" and len(regions) < 2
        )
        if wrong_count:
            context.add(
                "SEGMENT_REGION_COUNT",
                f"{session_id}: disposition={disposition} count={len(regions)}",
            )

        membership: dict[str, str] = {}
        for region_index, region in enumerate(regions):
            region_source = f"{source}.regions[{region_index}]"
            if not isinstance(region, dict) or set(region) != {"id", "entry_ids"}:
                context.add("SEGMENT_REGION", f"{region_source}: exact fields required")
                continue
            region_id = region["id"]
            entry_ids = region["entry_ids"]
            if not isinstance(region_id, str) or pattern.fullmatch(region_id) is None:
                context.add("SEGMENT_ID", f"{region_source}: invalid id {region_id!r}")
            else:
                region_ids.append(region_id)
            if not isinstance(entry_ids, list) or not entry_ids:
                context.add("SEGMENT_REGION_EMPTY", region_source)
                continue
            if any(
                not isinstance(entry_id, str) or not entry_id for entry_id in entry_ids
            ):
                context.add("SEGMENT_ENTRY", region_source)
                continue
            if len(entry_ids) != len(set(entry_ids)):
                context.add("SEGMENT_ENTRY_DUPLICATE", region_source)
            for entry_id in entry_ids:
                if entry_id not in topology.entry_ids:
                    context.add("SEGMENT_UNKNOWN_ENTRY", f"{session_id}: {entry_id}")
                if entry_id in membership:
                    context.add(
                        "SEGMENT_OVERLAP",
                        f"{session_id}: {entry_id} in {membership[entry_id]} and {region_id}",
                    )
                else:
                    membership[entry_id] = str(region_id)
        missing = topology.entry_ids - set(membership)
        if missing:
            context.add(
                "SEGMENT_COVERAGE", f"{session_id}: missing={','.join(sorted(missing))}"
            )

    expected_sessions = set(topology_by_id)
    if seen_sessions != expected_sessions:
        context.add(
            "SEGMENT_SESSION_SET",
            f"declared={','.join(sorted(seen_sessions)) or '-'} expected={','.join(sorted(expected_sessions)) or '-'}",
        )
    if len(region_ids) != len(set(region_ids)):
        context.add("SEGMENT_DUPLICATE", config["json"])
    markdown_ids = set(re.findall(rf"\b(?:{config['id_pattern']})\b", markdown))
    if set(region_ids) != markdown_ids:
        context.add(
            "SEGMENT_MISMATCH",
            f"json={','.join(sorted(set(region_ids))) or '-'} markdown={','.join(sorted(markdown_ids)) or '-'}",
        )
    if not topologies and markdown.strip() != config["no_sessions_marker"]:
        context.add("SEGMENT_EMPTY_MARKER", config["markdown"])
