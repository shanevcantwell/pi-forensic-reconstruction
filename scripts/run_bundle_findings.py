# /// forensic-script
# schema = 1
# id = "run-bundle-findings"
# role = "internal-module"
# label = "Findings validation"
# summary = "Validate report-to-ledger integrity and support edges."
# when = "Imported by bundle validator"
# produces = ["findings validation problems"]
# ///
"""Validate asymmetric report-to-ledger integrity and explicit support edges."""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from typing import Any

from run_bundle_support import ValidationContext, citation_sort_key

FINDING_ID_RE = re.compile(r"[A-Z][A-Z0-9]*-[a-z][a-z0-9-]*")
TERMINAL_EVIDENCE_RE = re.compile(
    r"(?:01-git-(?:window|origin[^/]*)\.jsonl|01-git-evidence\.md|"
    r"02-candidates\.jsonl|02-session-evidence\.md|"
    r"04-session-[^.]+\.chrono\.jsonl|04-session-[^.]+\.err|"
    r"04-recovery-[^.]+\.jsonl|05-timeline\.jsonl|06-stat\.tsv)"
)


@dataclass(frozen=True)
class Finding:
    finding_id: str
    kind: str
    severity: str
    report_surface: str
    supports: tuple[str, ...]
    has_terminal_evidence: bool


def report_section(
    context: ValidationContext,
    report: str,
    heading: str,
    empty_marker: str,
    heading_match: re.Match[str],
) -> list[str]:
    following = report[heading_match.end() :]
    next_heading = re.search(r"(?m)^###\s+", following)
    content = (following[: next_heading.start()] if next_heading else following).strip()
    if content == empty_marker:
        return []
    ids: list[str] = []
    if not content:
        context.add("REPORT_FINDINGS_FORMAT", f"{heading}: exact empty marker required")
        return ids
    for line in content.splitlines():
        match = re.fullmatch(r"- `([^`]+)`:?(?:\s+.*)?", line)
        if match is None or FINDING_ID_RE.fullmatch(match.group(1)) is None:
            context.add("REPORT_FINDINGS_FORMAT", f"{heading}: {line}")
            continue
        finding_id = match.group(1)
        if finding_id in ids:
            context.add("REPORT_FINDINGS_FORMAT", f"duplicate report ID {finding_id}")
        ids.append(finding_id)
    return ids


def support_cycles(graph: dict[str, tuple[str, ...]]) -> list[tuple[str, ...]]:
    cycles: set[tuple[str, ...]] = set()
    visiting: list[str] = []
    active: set[str] = set()
    done: set[str] = set()

    def visit(node: str) -> None:
        if node in done:
            return
        if node in active:
            start = visiting.index(node)
            cycle = visiting[start:] + [node]
            cycles.add(tuple(cycle))
            return
        active.add(node)
        visiting.append(node)
        for target in graph.get(node, ()):
            visit(target)
        visiting.pop()
        active.remove(node)
        done.add(node)

    for node in graph:
        visit(node)
    return sorted(cycles)


def is_terminal_evidence(context: ValidationContext, path_pattern: str) -> bool:
    """Return whether a citation resolves to an in-bundle evidence artifact."""
    if any(character in path_pattern for character in "*?["):
        candidates = context.run_dir.glob(path_pattern)
    else:
        candidates = [context.path(path_pattern)]
    return any(
        path.is_file()
        and context.is_inside_bundle(path)
        and TERMINAL_EVIDENCE_RE.fullmatch(path.name)
        for path in candidates
    )


def validate_terminal_evidence(
    context: ValidationContext,
    findings: dict[str, Finding],
) -> None:
    """Require every ledger provenance path to end in staged evidence."""
    supporters: dict[str, list[str]] = {finding_id: [] for finding_id in findings}
    for finding in findings.values():
        for target in finding.supports:
            if target in supporters:
                supporters[target].append(finding.finding_id)

    def visit(node: str, trail: tuple[str, ...]) -> None:
        if node in trail or node not in findings:
            return
        children = sorted(supporters[node])
        if not children:
            if not findings[node].has_terminal_evidence:
                chain = "->".join((*trail, node))
                context.add("FINDINGS_EVIDENCE_TERMINAL", chain)
            return
        for child in children:
            visit(child, (*trail, node))

    # Every row is a provenance root for validation purposes. This covers
    # disconnected optional/internal components even when the report has no IDs.
    for finding_id in sorted(findings):
        visit(finding_id, ())


def validate_findings_and_report(context: ValidationContext) -> None:
    config = context.schema["findings"]
    text = context.read_text(config["path"])
    report = context.read_text(config["report"])
    if text is None or report is None:
        return
    rows = list(csv.reader(text.splitlines(), delimiter="\t"))
    if not rows or rows[0] != config["header"]:
        context.add("FINDINGS_HEADER", config["path"])
        ledger_rows: list[list[str]] = []
    else:
        ledger_rows = rows[1:]

    findings: dict[str, Finding] = {}
    graph: dict[str, tuple[str, ...]] = {}
    for line_number, row in enumerate(ledger_rows, 2):
        source = f"{config['path']}:{line_number}"
        if len(row) != len(config["header"]):
            context.add(
                "FINDINGS_ROW",
                f"{source}: {len(config['header'])} fields required",
            )
            continue
        fields = dict(zip(config["header"], row))
        finding_id = fields["finding_id"]
        if any(value == "" for value in fields.values()):
            context.add("FINDINGS_ROW", f"{source}: exact empty markers required")
        if FINDING_ID_RE.fullmatch(finding_id) is None:
            context.add("FINDINGS_ID", source)
            continue
        if finding_id in findings:
            context.add("FINDINGS_DUPLICATE", finding_id)
            continue
        if re.fullmatch(config["kind_pattern"], fields["kind"]) is None:
            context.add("FINDINGS_KIND", source)
        if re.fullmatch(config["severity_pattern"], fields["severity"]) is None:
            context.add("FINDINGS_SEVERITY", source)
        surface = fields["report_surface"]
        if surface not in config["report_surfaces"]:
            context.add("FINDINGS_REPORT_SURFACE", source)

        raw_supports = fields["supports"]
        try:
            supports_value: Any = json.loads(raw_supports)
        except json.JSONDecodeError as exc:
            context.add("FINDINGS_SUPPORT", f"{source}: {exc.msg}")
            supports_value = []
        if not isinstance(supports_value, list) or any(
            not isinstance(item, str) or FINDING_ID_RE.fullmatch(item) is None
            for item in supports_value
        ):
            context.add("FINDINGS_SUPPORT", f"{source}: finding ID array required")
            supports: tuple[str, ...] = ()
        else:
            supports = tuple(supports_value)
            if list(supports) != sorted(set(supports)):
                context.add("FINDINGS_SUPPORT", f"{source}: sorted unique required")
            canonical = json.dumps(
                list(supports), ensure_ascii=False, separators=(",", ":")
            )
            if raw_supports != canonical:
                context.add("FINDINGS_SUPPORT", f"{source}: canonical JSON required")
        if fields["notes"] == "":
            context.add(
                "FINDINGS_NOTES", f"{source}: use {config['empty_notes_marker']}"
            )

        evidence_refs = context.references(fields["evidence_pointer"])
        if not evidence_refs:
            context.add("FINDINGS_EVIDENCE", f"{source}: staged artifact required")
        for reference in sorted(evidence_refs, key=citation_sort_key):
            context.validate_citation(reference, source)
        findings[finding_id] = Finding(
            finding_id,
            fields["kind"],
            fields["severity"],
            surface,
            supports,
            any(is_terminal_evidence(context, ref.path) for ref in evidence_refs),
        )
        graph[finding_id] = supports

    for finding_id, targets in graph.items():
        for target in targets:
            if target not in findings:
                context.add("FINDINGS_SUPPORT_MISSING", f"{finding_id}->{target}")
    for cycle in support_cycles(graph):
        context.add("FINDINGS_SUPPORT_CYCLE", "->".join(cycle))

    report_refs = set()
    for inline_code in re.findall(r"`([^`\n]+)`", report):
        report_refs.update(context.references(inline_code))
    if not report_refs:
        context.add(
            "REPORT_CITATION",
            f"{config['report']}: inline staged artifact citation required",
        )
    for reference in sorted(report_refs, key=citation_sort_key):
        context.validate_citation(reference, config["report"])

    headings = (config["finding_heading"], config["gap_heading"])
    heading_matches = {
        heading: list(re.finditer(rf"(?m)^### {re.escape(heading)}$", report))
        for heading in headings
    }
    headings_are_unique = True
    for heading in headings:
        count = len(heading_matches[heading])
        if count != 1:
            headings_are_unique = False
            context.add(
                "REPORT_FINDINGS_FORMAT",
                f"heading '### {heading}': expected exactly once, found {count}",
            )
    if not headings_are_unique:
        validate_terminal_evidence(context, findings)
        return

    finding_ids = report_section(
        context,
        report,
        config["finding_heading"],
        config["no_findings_marker"],
        heading_matches[config["finding_heading"]][0],
    )
    gap_ids = report_section(
        context,
        report,
        config["gap_heading"],
        config["no_gaps_marker"],
        heading_matches[config["gap_heading"]][0],
    )
    report_ids = finding_ids + gap_ids
    for finding_id in report_ids:
        finding = findings.get(finding_id)
        if finding is None:
            context.add("REPORT_FINDING", f"{finding_id}: absent from {config['path']}")
            continue
        in_gap_section = finding_id in gap_ids
        if (finding.kind == "gap") != in_gap_section:
            context.add("REPORT_FINDING_SECTION", finding_id)
    if len(report_ids) != len(set(report_ids)):
        context.add("REPORT_FINDINGS_FORMAT", "report ID appears more than once")
    for finding in findings.values():
        if (
            finding.report_surface == "required"
            and finding.finding_id not in report_ids
        ):
            context.add(
                "REPORT_FINDING",
                f"{finding.finding_id}: required but absent from {config['report']}",
            )
    validate_terminal_evidence(context, findings)
