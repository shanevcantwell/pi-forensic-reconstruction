# /// forensic-script
# schema = 1
# id = "run-bundle-support"
# role = "internal-module"
# label = "Bundle validation support"
# summary = "Provide bounded I/O, problem, JSONL, and citation support."
# when = "Imported by validators"
# produces = ["validation context"]
# ///
"""Shared bounded I/O, problem, JSONL, and citation support for bundle validation."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ARTIFACT_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])"
    r"((?:0[0-7]-[A-Za-z0-9_.*?\[\]-]+|segments\.(?:json|md)))"
    r"(?::([0-9]+))?"
    r"(?![A-Za-z0-9_./:-])"
)


@dataclass(frozen=True, order=True)
class Problem:
    code: str
    detail: str


@dataclass(frozen=True)
class Citation:
    path: str
    line: int | None = None


def citation_sort_key(citation: Citation) -> tuple[str, bool, int]:
    """Order citations deterministically without comparing None to line numbers."""
    return (
        citation.path,
        citation.line is not None,
        citation.line if citation.line is not None else -1,
    )


@dataclass(frozen=True)
class SelectedSession:
    path: str
    chronology: str
    session_id: str | None


class ValidationContext:
    def __init__(self, run_dir: Path, schema: dict[str, Any]):
        self.run_dir = run_dir
        self.schema = schema
        self.problems: set[Problem] = set()
        self.session_rows: dict[str, list[dict[str, Any]]] = {}

    def add(self, code: str, detail: str) -> None:
        self.problems.add(Problem(code, detail))

    def path(self, name: str) -> Path:
        return self.run_dir / name

    def is_inside_bundle(self, path: Path) -> bool:
        try:
            path.resolve(strict=False).relative_to(self.run_dir)
        except (OSError, ValueError):
            return False
        return True

    def require_file(self, name: str, *, allow_empty: bool) -> bool:
        path = self.path(name)
        if not self.is_inside_bundle(path):
            self.add("ARTIFACT_BOUNDARY", name)
            return False
        if not path.is_file():
            self.add("MISSING", name)
            return False
        try:
            empty = path.stat().st_size == 0
        except OSError as exc:
            self.add("READ", f"{name}: {exc}")
            return False
        if empty and not allow_empty:
            self.add("EMPTY", name)
            return False
        return True

    def read_text(self, name: str) -> str | None:
        path = self.path(name)
        if not self.is_inside_bundle(path):
            self.add("ARTIFACT_BOUNDARY", name)
            return None
        if not path.is_file():
            return None
        try:
            return path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            self.add("READ", f"{name}: {exc}")
            return None

    def logical_lines(self, name: str) -> list[str] | None:
        text = self.read_text(name)
        if text is None:
            return None
        return [line.strip() for line in text.splitlines() if line.strip()]

    def validate_jsonl(
        self, name: str, *, require_row: bool
    ) -> list[dict[str, Any]] | None:
        text = self.read_text(name)
        if text is None:
            return None
        rows: list[dict[str, Any]] = []
        for line_number, raw in enumerate(text.splitlines(), 1):
            stripped = raw.strip()
            if not stripped:
                continue
            try:
                value = json.loads(stripped)
            except json.JSONDecodeError as exc:
                self.add("JSONL", f"{name}:{line_number}: {exc.msg}")
                continue
            if not isinstance(value, dict):
                self.add("JSONL", f"{name}:{line_number}: object required")
                continue
            rows.append(value)
        if require_row and not rows:
            self.add("JSONL_EMPTY", name)
        return rows

    def references(self, text: str) -> set[Citation]:
        return {
            Citation(match.group(1), int(match.group(2)) if match.group(2) else None)
            for match in ARTIFACT_REF_RE.finditer(text)
        }

    def validate_citation(self, citation: Citation, source: str) -> None:
        if any(character in citation.path for character in "*?["):
            matches = sorted(self.run_dir.glob(citation.path))
        else:
            matches = [self.path(citation.path)]
        files = [path for path in matches if path.is_file()]
        if not files:
            self.add("BAD_CITATION", f"{source}: {citation.path}")
            return
        for path in files:
            if not self.is_inside_bundle(path):
                self.add("CITATION_BOUNDARY", f"{source}: {citation.path}")
                continue
            if citation.line is None:
                continue
            try:
                line_count = len(path.read_text(encoding="utf-8").splitlines())
            except (OSError, UnicodeError) as exc:
                self.add("READ", f"{path.name}: {exc}")
                continue
            if citation.line < 1 or citation.line > line_count:
                self.add(
                    "CITATION_LINE",
                    f"{source}: {citation.path}:{citation.line} (lines={line_count})",
                )
