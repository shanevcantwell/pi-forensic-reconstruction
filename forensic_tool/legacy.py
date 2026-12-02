"""The one compatibility boundary to the unchanged script implementations.

Execution uses the existing CLIs. In-process reads reuse their schema, parsers,
and validation functions; no session or recovery semantics are implemented here.
"""
from __future__ import annotations

import csv
import hashlib
import importlib
import os
import subprocess
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL_DIR / "scripts"
ALIASES = {
    "git": "collect_git.py",
    "discover": "discover_sessions.py",
    "partition": "partition_candidates.py",
    "walk": "walk_session.py",
    "recovery": "recovery_analysis.py",
    "merge": "merge_timeline.py",
}


class ToolError(ValueError):
    """A contained failed operation; published evidence is not a success result."""


def command(script: str, *arguments: str) -> list[str]:
    if script not in {*ALIASES.values(), "validate_run_bundle.py"}:
        raise ToolError(f"UNKNOWN_STAGE: {script}")
    return [sys.executable, str(SCRIPTS / script), *map(str, arguments)]


def execute(script: str, arguments: list[str], *, output: Path | None = None,
            error_output: Path | None = None, require_output: bool = False) -> None:
    """Capture stdout into a staging file, never a published destination."""
    with (output.open("wb") if output else open(os.devnull, "wb")) as stdout:
        result = subprocess.run(command(script, *arguments), stdout=stdout,
                                stderr=subprocess.PIPE, check=False)
    if error_output is not None:
        error_output.write_bytes(result.stderr)
    if result.returncode:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ToolError(f"STAGE_FAILED {script} exit={result.returncode}: {detail}")
    if result.stderr:
        sys.stderr.write(result.stderr.decode("utf-8", "replace"))
    if require_output and (output is None or output.stat().st_size == 0):
        raise ToolError(f"STAGE_EMPTY: {script}")


def _module(name: str):
    """Confine original bare imports to their consumed toolkit directory."""
    existing = sys.modules.get(name)
    if existing is not None and Path(existing.__file__).resolve() != (SCRIPTS / f"{name}.py"):
        raise ToolError(f"IMPORT_COLLISION: {name}")
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    return importlib.import_module(name)


def schema() -> dict:
    return _module("validate_run_bundle").load_schema()


def candidate_paths(path: Path) -> list[str]:
    module = _module("partition_candidates")
    return module.candidate_paths(module.read_jsonl(path, "candidates"))


def capture_candidate_hash(path: Path, subject: str) -> str:
    """Bind the receipt to bytes that still meet the canonical discovery rule."""
    before = path.stat()
    data = path.read_bytes()
    after = path.stat()
    signature = lambda value: (value.st_dev, value.st_ino, value.st_size,
                               value.st_mtime_ns, value.st_ctime_ns)
    if (signature(before) != signature(after) or len(data) != after.st_size
            or subject.encode("utf-8") not in data or not _module("discover_sessions").is_pi_session(data)):
        raise ToolError(f"SOURCE_CHANGED: candidate changed during collection: {path}")
    return hashlib.sha256(data).hexdigest()


def read_decisions(run: Path) -> list[list[str]]:
    recovery = _module("run_bundle_recovery")
    context = _module("run_bundle_support").ValidationContext(run, schema())
    rows = recovery.parse_tsv(context, "03-recovery-decisions.tsv",
                              _module("recovery_analysis").DECISION_HEADER,
                              "RECOVERY_DECISIONS")
    seen = set()
    for number, row in enumerate(rows, 2):
        if row[1] in seen:
            context.add("RECOVERY_DECISION_DUPLICATE", row[1])
        seen.add(row[1])
        if row[2] not in {"required", "not_required"}:
            context.add("RECOVERY_DECISION", row[2])
        for index, strings in [(3, False), (4, True)]:
            recovery.parse_json_array(context, row[index], f"decisions:{number}", strings=strings)
    if context.problems:
        raise ToolError("RECOVERY_DECISIONS: " + "; ".join(
            f"{p.code}: {p.detail}" for p in sorted(context.problems)))
    return rows


def write_decisions(run: Path, rows: list[list[str]]) -> None:
    with (run / "03-recovery-decisions.tsv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(_module("recovery_analysis").DECISION_HEADER)
        writer.writerows(rows)


def write_recovery_index(run: Path, rows: list[list[str]]) -> None:
    with (run / "04-recovery-index.tsv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(_module("run_bundle_recovery").INDEX_HEADER)
        writer.writerows(rows)


def materialized_problems(run: Path) -> list[dict[str, str]]:
    """Check the existing mechanical axes without inventing analyst completion."""
    validator = _module("validate_run_bundle").BundleValidator(run, schema())
    validator.validate_base_jsonl()
    selected, _, topology = validator.validate_selected_sessions()
    _module("run_bundle_recovery").validate_recovery(validator.context, selected, topology)
    return [{"code": p.code, "detail": p.detail} for p in sorted(validator.context.problems)]


def bundle_problems(run: Path) -> list[dict[str, str]]:
    validator = _module("validate_run_bundle").BundleValidator(run, schema())
    return [{"code": p.code, "detail": p.detail} for p in validator.validate()]
