#!/usr/bin/env python3
# /// forensic-script
# schema = 1
# id = "validate-run-bundle"
# role = "completion-gate"
# order = 900
# label = "Bundle validation"
# summary = "Fail closed unless the complete reconstruction bundle satisfies the schema."
# when = "Final gate"
# produces = ["validated run bundle"]
# ///
"""Fail closed unless a forensic-reconstruction run bundle satisfies schema v3."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from partition_candidates import (
    EXCLUSION_SCHEMA_VERSION,
    PartitionError,
    candidate_paths,
    exclusions,
    selected_paths as partition_selected_paths,
)
from run_bundle_findings import validate_findings_and_report
from run_bundle_recovery import validate_recovery
from run_bundle_support import SelectedSession, ValidationContext
from run_bundle_topology import (
    SessionTopology,
    topology_from_rows,
    validate_against_raw_session,
    validate_segmentation,
)

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "run_bundle_schema.json"


class BundleValidator:
    def __init__(self, run_dir: Path, schema: dict[str, Any]):
        self.context = ValidationContext(run_dir, schema)

    def validate_required(self) -> None:
        context = self.context
        for entry in context.schema["required"]:
            context.require_file(entry["path"], allow_empty=entry["allow_empty"])
        for entry in context.schema["required_globs"]:
            matches = sorted(
                path
                for path in context.run_dir.glob(entry["pattern"])
                if path.is_file()
            )
            if len(matches) < entry["minimum"]:
                context.add("MISSING_GLOB", entry["pattern"])
            for path in matches:
                if not context.is_inside_bundle(path):
                    context.add("ARTIFACT_BOUNDARY", path.name)
                elif not entry["allow_empty"] and path.stat().st_size == 0:
                    context.add("EMPTY", path.name)

    def validate_base_jsonl(self) -> None:
        context = self.context
        names = ["01-git-window.jsonl", "02-candidates.jsonl", "05-timeline.jsonl"]
        names.extend(
            path.name for path in sorted(context.run_dir.glob("01-git-origin*.jsonl"))
        )
        for name in names:
            if context.path(name).is_file():
                context.validate_jsonl(name, require_row=name == "05-timeline.jsonl")

    def validate_selected_sessions(
        self,
    ) -> tuple[
        list[SelectedSession], list[SessionTopology], dict[str, SessionTopology]
    ]:
        context = self.context
        config = context.schema["selected_sessions"]
        if config.get("exclusion_schema_version") != EXCLUSION_SCHEMA_VERSION:
            context.add(
                "BUNDLE_SCHEMA",
                "selected_sessions.exclusion_schema_version does not match parser",
            )
        selected_paths = context.logical_lines(config["list"]) or []
        if len(selected_paths) != len(set(selected_paths)):
            context.add("SELECTED_DUPLICATE", config["list"])

        candidate_rows = (
            context.validate_jsonl(config["candidates"], require_row=False) or []
        )
        exclusion_rows = (
            context.validate_jsonl(config["excluded"], require_row=False) or []
        )
        candidate_list: list[str] = []
        exclusion_records = []
        try:
            candidate_list = candidate_paths(candidate_rows)
        except PartitionError as exc:
            context.add("CANDIDATE_PARTITION", str(exc))
        try:
            exclusion_records = exclusions(exclusion_rows)
        except PartitionError as exc:
            context.add("CANDIDATE_PARTITION", str(exc))

        candidates = set(candidate_list)
        excluded_paths = {record.path for record in exclusion_records}
        for record in exclusion_records:
            has_session_evidence = False
            for evidence in record.evidence:
                references = context.references(evidence)
                if not references:
                    context.add(
                        "EXCLUSION_EVIDENCE",
                        f"{record.path}: no staged evidence citation in {evidence!r}",
                    )
                for citation in references:
                    if citation.path == "02-session-evidence.md":
                        has_session_evidence = True
                    context.validate_citation(
                        citation, f"{config['excluded']}:{record.path}"
                    )
            if not has_session_evidence:
                context.add(
                    "EXCLUSION_EVIDENCE",
                    f"{record.path}: requires independent 02-session-evidence.md citation",
                )
        if candidates or exclusion_records or selected_paths:
            try:
                expected_selected = partition_selected_paths(
                    candidate_list, exclusion_records
                )
            except PartitionError as exc:
                context.add("CANDIDATE_PARTITION", str(exc))
                expected_selected = []
            if selected_paths != expected_selected:
                context.add(
                    "CANDIDATE_PARTITION",
                    "selected paths must equal candidate order minus structured exclusions",
                )
        if set(selected_paths) & excluded_paths:
            context.add("CANDIDATE_PARTITION", "selected and excluded paths overlap")
        expected_chronologies: set[str] = set()
        expected_errors: set[str] = set()
        selected: list[SelectedSession] = []
        topologies: list[SessionTopology] = []
        topology_by_chronology: dict[str, SessionTopology] = {}
        seen_session_ids: set[str] = set()

        for index, session_path in enumerate(selected_paths, 1):
            if session_path not in candidates:
                context.add("SELECTED_NOT_CANDIDATE", session_path)
            chronology = config["chronology_template"].format(index=index)
            error = config["error_template"].format(index=index)
            expected_chronologies.add(chronology)
            expected_errors.add(error)
            topology = None
            if context.require_file(chronology, allow_empty=False):
                rows = context.validate_jsonl(chronology, require_row=True) or []
                context.session_rows[chronology] = rows
                topology = topology_from_rows(context, rows, chronology)
            context.require_file(error, allow_empty=True)
            session_id = topology.session_id if topology is not None else None
            selected.append(SelectedSession(session_path, chronology, session_id))
            if topology is not None:
                if topology.session_id in seen_session_ids:
                    context.add("SELECTED_SESSION_ID_DUPLICATE", topology.session_id)
                seen_session_ids.add(topology.session_id)
                validate_against_raw_session(
                    context, topology, session_path, chronology
                )
                topologies.append(topology)
                topology_by_chronology[chronology] = topology

        actual_chronologies = {
            path.name for path in context.run_dir.glob("04-session-*.chrono.jsonl")
        }
        actual_errors = {path.name for path in context.run_dir.glob("04-session-*.err")}
        for name in sorted(actual_chronologies - expected_chronologies):
            context.add("ORPHAN_CHRONOLOGY", name)
        for name in sorted(actual_errors - expected_errors):
            context.add("ORPHAN_SESSION_ERROR", name)
        return selected, topologies, topology_by_chronology

    def validate(self):
        self.validate_required()
        self.validate_base_jsonl()
        selected, topologies, topology_by_chronology = self.validate_selected_sessions()
        validate_recovery(self.context, selected, topology_by_chronology)
        validate_segmentation(self.context, topologies)
        validate_findings_and_report(self.context)
        return sorted(self.context.problems)


def load_schema() -> dict[str, Any]:
    with SCHEMA_PATH.open(encoding="utf-8") as handle:
        schema = json.load(handle)
    if schema.get("schema_version") != 3:
        raise ValueError("schema_version 3 required")
    return schema


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dir", type=Path)
    args = parser.parse_args(argv)
    run_dir = args.run_dir.expanduser().resolve()
    if not run_dir.is_dir():
        print(f"ERROR BUNDLE_DIRECTORY: {run_dir}", file=sys.stderr)
        return 2
    try:
        schema = load_schema()
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR BUNDLE_SCHEMA: {exc}", file=sys.stderr)
        return 2
    problems = BundleValidator(run_dir, schema).validate()
    if problems:
        print(
            f"ERROR BUNDLE_INVALID schema_version={schema['schema_version']}",
            file=sys.stderr,
        )
        for problem in problems:
            print(f"- {problem.code}: {problem.detail}", file=sys.stderr)
        return 1
    print(f"OK BUNDLE_VALID schema_version={schema['schema_version']} path={run_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
