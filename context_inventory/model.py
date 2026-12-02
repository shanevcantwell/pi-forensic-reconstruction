"""Canonical T0 records and deterministic operations over normalized entries.

This module has no filesystem, Pi-schema, or script imports. A response candidate
is a persisted assistant record, not proof of a distinct model invocation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from typing import Any

VERSION = 1
FIDELITY = "T0_RAW_GRAPH"

# Shared normalized status vocabulary. Terminal means a recorded disposition,
# not successful work or proof that every child-side tool has stopped executing.
TERMINAL_STATUSES = frozenset({
    "completed", "failed", "error", "cancelled", "canceled", "aborted",
    "terminated", "stopped", "steered",
})
NONTERMINAL_STATUSES = frozenset({"queued", "running", "background"})


class InventoryError(ValueError):
    """An inventory cannot satisfy the requested evidence contract."""


def canonical(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def identity(kind: str, *values: str) -> str:
    return kind + "-" + digest(canonical(list(values)))


@dataclass(frozen=True)
class Entry:
    entry_id: str
    parent_id: str | None
    source_line: int
    record_type: str | None
    message_role: str | None
    response_candidate: bool
    recorded_model: str | None
    recorded_provider: str | None
    record_sha256: str


@dataclass(frozen=True)
class Event:
    """A source-recorded interaction fact, with no inferred runtime visibility.

    The source adapter owns payload normalization. Lifecycle interpretation and
    branch/cut selection belong to consumers of these neutral records.
    """

    kind: str
    entry_id: str
    source_line: int
    block_index: int | None
    payload: dict[str, Any]


@dataclass(frozen=True)
class Source:
    locator: str
    sha256: str
    size_bytes: int
    session_id: str
    conversation_root_id: str
    envelope_id: str | None
    roots: tuple[str, ...]
    leaves: tuple[str, ...]
    labels: tuple[dict[str, Any], ...]
    recorded_session_version: str | int | None
    recorded_git_branch: str
    entries: tuple[Entry, ...]
    selected_ids: frozenset[str]
    selected_leaf: str | None
    raw_transform_types: tuple[str, ...]
    nested_child_history_field_present: bool
    events: tuple[Event, ...] = ()

    @property
    def source_id(self) -> str:
        return identity("src", self.locator)

    @property
    def actor_id(self) -> str:
        return identity("actor", self.locator, self.session_id)

    @property
    def raw_path(self) -> str:
        return f"sources/sha256-{self.sha256}.jsonl"


def source_row(source: Source) -> dict[str, Any]:
    return {
        "source_id": source.source_id,
        "actor_id": source.actor_id,
        "actor_kind": "session_owner_unresolved",
        "locator": source.locator,
        "sha256": source.sha256,
        "size_bytes": source.size_bytes,
        "raw_path": source.raw_path,
        "session_id": source.session_id,
        "conversation_root_id": source.conversation_root_id,
        "envelope_id": source.envelope_id,
        "roots": list(source.roots),
        "terminal_entry_ids": list(source.leaves),
        "selected_leaf": source.selected_leaf,
        "labels": list(source.labels),
        "recorded_session_version": source.recorded_session_version,
        "recorded_git_branch": source.recorded_git_branch,
        "entry_count": len(source.entries),
        "raw_transform_types": list(source.raw_transform_types),
        "nested_child_history_field_present": source.nested_child_history_field_present,
        "fidelity_tier": FIDELITY,
        "gaps": ["RUNTIME_IDENTITY_UNESTABLISHED", "MODEL_VISIBILITY_NOT_RECONSTRUCTED",
                 "INVOCATION_IDENTITY_UNESTABLISHED", "CHILD_ACTORS_NOT_RECONSTRUCTED"],
    }


def build_inventory(sources: list[Source]) -> dict[str, list[dict[str, Any]]]:
    """Build indexes, retaining branch predecessors rather than append-order deltas."""
    source_rows: list[dict[str, Any]] = []
    entry_rows: list[dict[str, Any]] = []
    response_rows: list[dict[str, Any]] = []
    identities: set[str] = set()
    for source in sources:
        if source.session_id in identities:
            raise InventoryError(f"SESSION_ID_AMBIGUOUS id={source.session_id}")
        identities.add(source.session_id)
        source_rows.append(source_row(source))
        by_id = {entry.entry_id: entry for entry in source.entries}
        candidate_ids = {
            entry.entry_id: identity("response", source.actor_id, entry.entry_id)
            for entry in source.entries
            if entry.response_candidate and entry.entry_id in source.selected_ids
        }
        nearest: dict[str, str | None] = {}

        def predecessor(parent: str | None) -> str | None:
            trail: list[str] = []
            while parent is not None and parent not in nearest and parent not in candidate_ids:
                trail.append(parent)
                parent = by_id[parent].parent_id
            result = candidate_ids.get(parent) if parent is not None else None
            if parent in nearest:
                result = nearest[parent]
            for item in trail:
                nearest[item] = result
            return result

        for entry in source.entries:
            entry_rows.append({
                "source_id": source.source_id,
                "entry_id": entry.entry_id,
                "parent_id": entry.parent_id,
                "source_line": entry.source_line,
                "record_sha256": entry.record_sha256,
                "record_type": entry.record_type,
                "message_role": entry.message_role,
                "in_selected_path": entry.entry_id in source.selected_ids,
            })
            if entry.entry_id not in candidate_ids:
                continue
            response_rows.append({
                "response_candidate_id": candidate_ids[entry.entry_id],
                "actor_id": source.actor_id,
                "source_id": source.source_id,
                "session_id": source.session_id,
                "response_entry_id": entry.entry_id,
                "source_line": entry.source_line,
                "input_leaf_id": entry.parent_id,
                "previous_response_candidate_id": predecessor(entry.parent_id),
                "recorded_model": entry.recorded_model,
                "recorded_provider": entry.recorded_provider,
                "invocation_status": "unverified_recorded_response",
                "visibility_status": "not_reconstructed",
                "fidelity_tier": FIDELITY,
            })
    return {"01-source-register.jsonl": source_rows,
            "02-entry-index.jsonl": entry_rows,
            "03-response-candidates.jsonl": response_rows}


def raw_ancestor_rows(inventory: dict[str, list[dict[str, Any]]],
                      candidate: dict[str, Any]) -> list[dict[str, Any]]:
    """Follow a validated index to the response parent; never include the response."""
    by_id = {row["entry_id"]: row for row in inventory["02-entry-index.jsonl"]
             if row["source_id"] == candidate["source_id"]}
    rows: list[dict[str, Any]] = []
    current = candidate["input_leaf_id"]
    while current is not None:
        rows.append(by_id[current])
        current = by_id[current]["parent_id"]
    return list(reversed(rows))
