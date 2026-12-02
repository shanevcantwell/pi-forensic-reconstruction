"""Receipt schema and artifact ownership for managed forensic runs.

The receipt binds collection inputs, consumed tools, and mechanical outputs.
The independent v3 gate still checks bundle completeness; neither check proves
analyst findings true. Pipeline code owns phases; publication.py owns replacement.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any

from .legacy import ToolError, candidate_paths

RECEIPT = "forensic-tool.json"
VERSION = 1
HEX = re.compile(r"[a-f0-9]{64}")
DECISIONS = "03-recovery-decisions.tsv"
# Collection owns these files, not the analyst notes it initially scaffolds.
COLLECTED = {
    "00-repos.txt", "00-search-terms.txt", "00-subject-files.txt",
    "01-git-window.jsonl", "01-git-origin.jsonl", "02-candidates.jsonl",
    "03-analysis-checkouts.txt",
}
# Materialization regenerates these; DECISIONS retains its analyst-trigger column.
DYNAMIC = {"03-selected-sessions.txt", DECISIONS, "04-recovery-index.tsv",
           "05-timeline.jsonl", "06-stat.tsv"}
GENERATED_PATTERN = re.compile(r"04-(?:session-[1-9][0-9]*\.(?:chrono\.jsonl|err)|recovery-[1-9][0-9]*\.jsonl)")


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def json_text(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"


def clean_path(value: str) -> str:
    if not value or value != value.strip() or any(c in value for c in "\r\n\t\0"):
        raise ToolError(f"PATH_ENCODING: path cannot round-trip through bundle lists: {value!r}")
    return value


def artifact(run: Path, name: str) -> Path:
    """Restrict managed artifacts to flat, non-symlink paths within the run."""
    if not name or Path(name).name != name or name in {".", ".."}:
        raise ToolError(f"ARTIFACT_BOUNDARY: {name!r}")
    path = run / name
    if path.is_symlink():
        raise ToolError(f"ARTIFACT_BOUNDARY: symlink {name}")
    return path


@dataclass(frozen=True)
class Receipt:
    schema_version: int
    phase: str
    inputs: dict[str, Any]
    tool: dict[str, Any]
    artifacts: dict[str, str]
    sources: dict[str, str]
    materialization_inputs: dict[str, str]

    def write(self, run: Path) -> None:
        """Write receipt bytes; the caller owns validation and staged publication."""
        artifact(run, RECEIPT).write_text(json_text(asdict(self)), encoding="utf-8")


def load(run: Path) -> Receipt:
    """Validate shape, ownership, and source coverage; byte checks are separate."""
    try:
        data = json.loads(artifact(run, RECEIPT).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ToolError(f"RECEIPT_INVALID: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {field.name for field in fields(Receipt)}:
        raise ToolError("RECEIPT_INVALID: unexpected fields")
    if type(data["schema_version"]) is not int or data["schema_version"] != VERSION:
        raise ToolError("RECEIPT_INVALID: schema_version 1 required")
    if not isinstance(data["phase"], str) or data["phase"] not in {"collected", "materialized"}:
        raise ToolError("RECEIPT_INVALID: phase")
    for field in ["inputs", "tool", "artifacts", "sources", "materialization_inputs"]:
        if not isinstance(data[field], dict):
            raise ToolError(f"RECEIPT_INVALID: {field} must be an object")
    for field in ["artifacts", "sources", "materialization_inputs"]:
        for name, value in data[field].items():
            if not isinstance(value, str) or HEX.fullmatch(value) is None:
                raise ToolError(f"RECEIPT_INVALID: {field}.{name} hash")
            if field == "sources":
                if not Path(clean_path(name)).is_absolute():
                    raise ToolError("RECEIPT_INVALID: absolute source required")
            else:
                artifact(run, name)
    inputs = data["inputs"]
    if set(inputs) != {"subject", "since", "until", "repos", "search_roots", "session_roots", "caller_target"}:
        raise ToolError("RECEIPT_INVALID: input fields")
    for field in ["subject", "since", "until"]:
        if not isinstance(inputs[field], str) or not inputs[field].strip():
            raise ToolError(f"RECEIPT_INVALID: inputs.{field}")
    if inputs["caller_target"] is not None and not isinstance(inputs["caller_target"], str):
        raise ToolError("RECEIPT_INVALID: caller_target")
    for field in ["repos", "search_roots", "session_roots"]:
        values = inputs[field]
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ToolError(f"RECEIPT_INVALID: inputs.{field}")
        if field != "session_roots" and not values:
            raise ToolError(f"RECEIPT_INVALID: inputs.{field} cannot be empty")
        for value in values:
            if not Path(clean_path(value)).is_absolute():
                raise ToolError(f"RECEIPT_INVALID: absolute inputs.{field} required")
    tool = data["tool"]
    if set(tool) != {"bundle_schema_version", "script_metadata_schema_version", "sha256", "git_commit", "release_tags"}:
        raise ToolError("RECEIPT_INVALID: tool fields")
    for field, version in [("bundle_schema_version", 3), ("script_metadata_schema_version", 1)]:
        if type(tool[field]) is not int or tool[field] != version:
            raise ToolError(f"RECEIPT_INVALID: tool.{field}")
    if tool["git_commit"] is not None and (
            not isinstance(tool["git_commit"], str)
            or re.fullmatch(r"[a-f0-9]{40}", tool["git_commit"]) is None):
        raise ToolError("RECEIPT_INVALID: tool.git_commit")
    if not isinstance(tool["release_tags"], list) or any(not isinstance(tag, str) for tag in tool["release_tags"]):
        raise ToolError("RECEIPT_INVALID: release_tags")
    hashes = tool["sha256"]
    if not isinstance(hashes, dict) or not {
            "scripts/walk_session.py", "scripts/validate_run_bundle.py",
            "run_bundle_schema.json", "forensic_reconstruction.py"} <= set(hashes):
        raise ToolError("RECEIPT_INVALID: consumed tool hashes")
    for name, value in hashes.items():
        if (Path(name).is_absolute() or ".." in Path(name).parts
                or not isinstance(value, str) or HEX.fullmatch(value) is None):
            raise ToolError("RECEIPT_INVALID: tool hash entry")
    # A receipt cannot claim ownership of reports, findings, or analyst notes.
    names = set(data["artifacts"])
    allowed = COLLECTED | DYNAMIC
    if any(name not in allowed and GENERATED_PATTERN.fullmatch(name) is None for name in names):
        raise ToolError("RECEIPT_INVALID: non-mechanical artifact ownership")
    required = set(COLLECTED)
    if data["phase"] == "materialized":
        required |= DYNAMIC
        # Every generated file already present must belong to this receipt.
        required |= {p.name for p in run.iterdir() if GENERATED_PATTERN.fullmatch(p.name)}
    if not required <= names:
        raise ToolError("RECEIPT_INVALID: missing artifact hashes: " + ",".join(sorted(required - names)))
    # Exclusions are analyst-owned inputs. Hashing them requires rematerialization
    # after an edit; it does not authorize the tool to overwrite them.
    expected_inputs = {"03-excluded-candidates.txt"} if data["phase"] == "materialized" else set()
    if set(data["materialization_inputs"]) != expected_inputs:
        raise ToolError("RECEIPT_INVALID: materialization input hashes")
    # Cover all discovered candidates, including those later excluded.
    if set(data["sources"]) != set(candidate_paths(run / "02-candidates.jsonl")):
        raise ToolError("RECEIPT_INVALID: source hashes must cover the exact candidate set")
    return Receipt(**data)


def check_artifacts(run: Path, receipt: Receipt) -> None:
    """Verify managed bytes, with the recovery TSV's mixed ownership kept explicit."""
    # Extra origin files would change merge input without editing a managed file.
    unmanaged_origins = {p.name for p in run.glob("01-git-origin*.jsonl")} - set(receipt.artifacts)
    if unmanaged_origins:
        raise ToolError("ARTIFACT_CHANGED: untracked origin inputs: " + ",".join(sorted(unmanaged_origins)))
    for name, expected in receipt.artifacts.items():
        if name == "03-recovery-decisions.tsv":
            # A whole-file hash would reject legitimate analyst-trigger edits.
            # The pipeline/gate checks machine fields against canonical source rows.
            continue
        path = artifact(run, name)
        if not path.is_file() or digest(path) != expected:
            raise ToolError(f"ARTIFACT_CHANGED: {name}; use a new run for new collection inputs")


def check_sources(receipt: Receipt, paths: list[str]) -> None:
    """Require the requested live source paths to match their collection hashes."""
    for name in paths:
        if name not in receipt.sources:
            raise ToolError(f"SOURCE_UNRECORDED: {name}")
        path = Path(name)
        if not path.is_file() or digest(path) != receipt.sources[name]:
            raise ToolError(f"SOURCE_CHANGED: {name}; collect a new run from stable evidence")
