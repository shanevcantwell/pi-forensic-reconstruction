#!/usr/bin/env python3
"""Generate and verify the operational script catalog embedded in SKILL.md."""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SKILL_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = SKILL_DIR / "scripts"
SKILL_PATH = SKILL_DIR / "SKILL.md"

BEGIN = "<!-- BEGIN GENERATED FORENSIC SCRIPT PIPELINE -->"
END = "<!-- END GENERATED FORENSIC SCRIPT PIPELINE -->"
INSERT_BEFORE = "## Core Principle"
METADATA_RE = re.compile(
    r"(?ms)^# /// forensic-script\n(?P<body>(?:#(?: |$).*\n)+?)# ///\n"
)

ALLOWED_KEYS = {
    "schema",
    "id",
    "role",
    "order",
    "label",
    "summary",
    "when",
    "produces",
}
OPERATIONAL_ROLES = {"pipeline-stage", "completion-gate"}
ALL_ROLES = OPERATIONAL_ROLES | {"internal-module"}


class CatalogError(ValueError):
    """Raised when script metadata cannot define one unambiguous catalog."""


@dataclass(frozen=True)
class ScriptMetadata:
    path: Path
    script_id: str
    role: str
    order: int | None
    label: str
    summary: str
    when: str
    produces: tuple[str, ...]

    @property
    def command(self) -> str:
        return f"scripts/{self.path.name}"


def _non_empty_string(value: Any, field: str, path: Path) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CatalogError(f"{path}: {field} must be a non-empty string")
    return value.strip()


def _string_list(value: Any, field: str, path: Path) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise CatalogError(f"{path}: {field} must be a non-empty string array")
    cleaned = tuple(item.strip() for item in value)
    if len(set(cleaned)) != len(cleaned):
        raise CatalogError(f"{path}: {field} entries must be unique")
    return cleaned


def parse_metadata(path: Path) -> ScriptMetadata:
    text = path.read_text(encoding="utf-8")
    match = METADATA_RE.search(text)
    if match is None:
        raise CatalogError(f"{path}: missing forensic-script metadata block")
    body_lines = []
    for raw in match.group("body").splitlines():
        if raw == "#":
            body_lines.append("")
        elif raw.startswith("# "):
            body_lines.append(raw[2:])
        else:
            raise CatalogError(f"{path}: malformed metadata comment line: {raw!r}")
    try:
        raw_metadata = tomllib.loads("\n".join(body_lines))
    except tomllib.TOMLDecodeError as exc:
        raise CatalogError(f"{path}: invalid metadata TOML: {exc}") from exc

    extras = sorted(set(raw_metadata) - ALLOWED_KEYS)
    if extras:
        raise CatalogError(f"{path}: unsupported metadata keys: {', '.join(extras)}")
    if raw_metadata.get("schema") != 1:
        raise CatalogError(f"{path}: schema must equal 1")

    role = _non_empty_string(raw_metadata.get("role"), "role", path)
    if role not in ALL_ROLES:
        raise CatalogError(f"{path}: role must be one of {', '.join(sorted(ALL_ROLES))}")

    order = raw_metadata.get("order")
    if role in OPERATIONAL_ROLES:
        if not isinstance(order, int) or isinstance(order, bool) or order < 0:
            raise CatalogError(f"{path}: operational script order must be a non-negative integer")
    elif order is not None:
        raise CatalogError(f"{path}: internal-module must not declare order")

    label = _non_empty_string(raw_metadata.get("label"), "label", path)
    summary = _non_empty_string(raw_metadata.get("summary"), "summary", path)
    when = _non_empty_string(raw_metadata.get("when"), "when", path)
    produces = _string_list(raw_metadata.get("produces"), "produces", path)

    return ScriptMetadata(
        path=path,
        script_id=_non_empty_string(raw_metadata.get("id"), "id", path),
        role=role,
        order=order,
        label=label,
        summary=summary,
        when=when,
        produces=produces,
    )


def load_catalog() -> list[ScriptMetadata]:
    paths = sorted(SCRIPTS_DIR.glob("*.py"), key=lambda path: path.name)
    if not paths:
        raise CatalogError(f"{SCRIPTS_DIR}: no Python scripts found")
    catalog = [parse_metadata(path) for path in paths]

    ids: dict[str, Path] = {}
    orders: dict[int, Path] = {}
    completion_gates: list[ScriptMetadata] = []
    for item in catalog:
        if item.script_id in ids:
            raise CatalogError(
                f"duplicate id {item.script_id!r}: {ids[item.script_id]} and {item.path}"
            )
        ids[item.script_id] = item.path
        if item.order is not None:
            if item.order in orders:
                raise CatalogError(
                    f"duplicate order {item.order}: {orders[item.order]} and {item.path}"
                )
            orders[item.order] = item.path
        if item.role == "completion-gate":
            completion_gates.append(item)

    if len(completion_gates) != 1:
        raise CatalogError("catalog must declare one completion-gate")
    operational = [item for item in catalog if item.role in OPERATIONAL_ROLES]
    if not operational:
        raise CatalogError("catalog has no operational scripts")
    if max(item.order for item in operational if item.order is not None) != completion_gates[0].order:
        raise CatalogError("completion-gate must be the final operational stage")
    return catalog


def _escape_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def render_pipeline(catalog: list[ScriptMetadata]) -> str:
    operational = sorted(
        (item for item in catalog if item.role in OPERATIONAL_ROLES),
        key=lambda item: (item.order if item.order is not None else -1, item.script_id),
    )
    lines = [
        BEGIN,
        "| Stage | Command | When | Purpose | Produces |",
        "|---|---|---|---|---|",
    ]
    for item in operational:
        outputs = "<br>".join(f"`{_escape_cell(output)}`" for output in item.produces)
        lines.append(
            "| "
            + " | ".join(
                [
                    _escape_cell(item.label),
                    f"`{item.command}`",
                    _escape_cell(item.when),
                    _escape_cell(item.summary),
                    outputs,
                ]
            )
            + " |"
        )
    lines.append(END)
    return "\n".join(lines)


def expected_skill_text(catalog: list[ScriptMetadata], current: str) -> str:
    block = render_pipeline(catalog)
    if BEGIN in current or END in current:
        if current.count(BEGIN) != 1 or current.count(END) != 1:
            raise CatalogError("SKILL.md must contain one complete generated catalog block")
        start = current.index(BEGIN)
        finish = current.index(END, start) + len(END)
        return current[:start] + block + current[finish:]

    anchor = current.find(INSERT_BEFORE)
    if anchor == -1:
        raise CatalogError(f"SKILL.md insertion anchor not found: {INSERT_BEFORE}")
    introduction = (
        "## Canonical Script Pipeline\n\n"
        "Run each cataloged command at its methodology stage and carry its declared artifacts "
        "forward. Complete the reconstruction by passing the cataloged completion gate.\n\n"
        f"{block}\n\n"
    )
    return current[:anchor] + introduction + current[anchor:]


def write_skill(catalog: list[ScriptMetadata]) -> bool:
    current = SKILL_PATH.read_text(encoding="utf-8")
    expected = expected_skill_text(catalog, current)
    if expected == current:
        return False
    SKILL_PATH.write_text(expected, encoding="utf-8")
    return True


def check_skill(catalog: list[ScriptMetadata]) -> None:
    current = SKILL_PATH.read_text(encoding="utf-8")
    expected = expected_skill_text(catalog, current)
    if expected != current:
        raise CatalogError(
            f"{SKILL_PATH}: generated pipeline is stale; run {Path(__file__).name} --write"
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true", help="update the generated SKILL.md block")
    action.add_argument("--check", action="store_true", help="fail when metadata or SKILL.md is stale")
    action.add_argument("--print", dest="print_catalog", action="store_true", help="print the generated block")
    args = parser.parse_args(argv)

    try:
        catalog = load_catalog()
        if args.write:
            changed = write_skill(catalog)
            print(f"{'updated' if changed else 'unchanged'}: {SKILL_PATH}")
        elif args.check:
            check_skill(catalog)
            print(f"catalog ok: {SKILL_PATH}")
        else:
            print(render_pipeline(catalog))
    except (CatalogError, OSError) as exc:
        print(f"ERROR SCRIPT_CATALOG {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
