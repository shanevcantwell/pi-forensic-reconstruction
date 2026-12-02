#!/usr/bin/env python3
"""Compatibility and publication checks for the unified forensic command.

The existing programs are the byte-level oracle. Fixtures use isolated temporary
Git repositories so these checks do not depend on the developer's history.
"""

from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SKILL = Path(__file__).resolve().parents[1]
TOOL = SKILL / "forensic_reconstruction.py"
SCRIPTS = SKILL / "scripts"
SUBJECT = "needle | λ $(literal)"


class ForensicToolTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.repo = self.root / "repository with spaces"
        self.repo.mkdir()
        self.sessions = self.root / "sessions"
        self.sessions.mkdir()
        self.run = self.root / "run with spaces"
        self.reference = self.root / "reference"
        self.reference.mkdir()
        self.git("init", "-b", "main")
        self.git("config", "user.name", "Forensic fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "evidence.txt").write_text(SUBJECT + "\n", encoding="utf-8")
        self.git("add", "evidence.txt")
        self.git("commit", "-m", "Record fixture evidence | λ")

    def git(self, *args):
        env = {
            **os.environ,
            "GIT_AUTHOR_DATE": "2026-01-01T00:00:00+00:00",
            "GIT_COMMITTER_DATE": "2026-01-01T00:00:00+00:00",
        }
        result = subprocess.run(
            ["git", "-C", str(self.repo), *args], capture_output=True, env=env
        )
        self.assertEqual(0, result.returncode, result.stderr.decode())
        return result

    def tool(self, *args):
        return subprocess.run(
            [sys.executable, str(getattr(self, "entrypoint", TOOL)), *map(str, args)], capture_output=True
        )

    def primitive(self, name, *args):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / name), *map(str, args)], capture_output=True
        )

    def assert_ok(self, result):
        self.assertEqual(0, result.returncode, result.stderr.decode())
        return result

    def assert_state(self, result, expected):
        self.assert_ok(result)
        document = json.loads(result.stdout)
        self.assertEqual(expected, document["state"], document)
        return document

    def collect(self, *, subject=SUBJECT, since="2025-01-01T00:00:00Z", until="2027-01-01T00:00:00Z", session_root=None):
        return self.tool(
            "collect", "--run", self.run, "--subject", subject,
            "--since", since, "--until", until, "--repo", self.repo,
            "--session-root", session_root or self.sessions,
            "--search-root", self.repo,
        )

    def materialize(self):
        return self.tool("materialize", "--run", self.run)

    def session(self, number=1, *, recovery=False, heavy=False, modern=False):
        path = self.sessions / f"session-{number:02}.jsonl"
        sid = f"session-{number}"
        rows = [{"type": "session", "id": sid, "parentId": None}]
        parent = sid
        if modern:
            parent = f"conversation-{number}"
            rows.append({"type": "model_change", "id": parent, "parentId": None, "modelId": "fixture-model"})
        user = f"user-{number}"
        rows.append({
            "type": "message", "id": user, "parentId": parent,
            "timestamp": "2026-01-01T00:01:00Z",
            "message": {"role": "user", "content": SUBJECT},
        })
        parent = user
        if recovery:
            parent = f"edit-{number}"
            rows.append({"type": "context_edit", "id": parent, "parentId": user, "targetId": user, "replacement": None})
        if heavy:
            rows.append({
                "type": "message", "id": f"heavy-{number}", "parentId": parent,
                "message": {
                    "role": "toolResult", "content": [],
                    "details": {"results": [{"messages": [{"role": "user", "content": []} for _ in range(5001)]}]},
                },
            })
        else:
            for branch in ("a", "b"):
                rows.append({
                    "type": "message", "id": f"answer-{number}-{branch}",
                    "parentId": parent, "timestamp": None,
                    "message": {"role": "assistant", "content": f"{number} {branch}", "model": "fixture-model"},
                })
        path.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
        return path

    def snapshot(self):
        return {str(p.relative_to(self.run)): p.read_bytes() for p in self.run.rglob("*") if p.is_file()}

    def decisions(self):
        path = self.run / "03-recovery-decisions.tsv"
        return list(csv.reader(io.StringIO(path.read_text(encoding="utf-8")), delimiter="\t"))

    def write_decisions(self, rows):
        with (self.run / "03-recovery-decisions.tsv").open("w", encoding="utf-8", newline="") as handle:
            csv.writer(handle, delimiter="\t", lineterminator="\n").writerows(rows)

    def analyst_trigger(self, session_path, text="analyst:inspect continuation"):
        rows = self.decisions()
        row = next(row for row in rows[1:] if row[1] == str(session_path))
        row[2] = "required"
        row[4] = json.dumps([text], ensure_ascii=False, separators=(",", ":"))
        self.write_decisions(rows)

    def exclude(self, path):
        value = {
            "schema_version": 1, "path": str(path),
            "reason": "Fixture exclusion grounded in staged session evidence",
            "evidence": ["02-session-evidence.md:1"],
        }
        (self.run / "03-excluded-candidates.txt").write_text(json.dumps(value) + "\n", encoding="utf-8")

    def direct_materialization(self):
        """Return authoritative script outputs for the run's current disposition."""
        selected = self.reference / "03-selected-sessions.txt"
        self.assert_ok(self.primitive(
            "partition_candidates.py", "--candidates", self.run / "02-candidates.jsonl",
            "--excluded", self.run / "03-excluded-candidates.txt", "--selected-output", selected,
        ))
        outputs = {selected.name: selected.read_bytes()}
        for index, source in enumerate(selected.read_text().splitlines(), 1):
            walked = self.assert_ok(self.primitive("walk_session.py", "--all-leaves", source))
            name = f"04-session-{index}.chrono.jsonl"
            outputs[name] = walked.stdout
            outputs[f"04-session-{index}.err"] = walked.stderr
            (self.reference / name).write_bytes(walked.stdout)
        decisions = self.assert_ok(self.primitive("recovery_analysis.py", selected)).stdout
        outputs["03-recovery-decisions.tsv"] = decisions
        index_buffer = io.StringIO()
        index_writer = csv.writer(index_buffer, delimiter="\t", lineterminator="\n")
        index_writer.writerow(["recovery_id", "session_id", "session_path", "diagnostic_path"])
        recovery_number = 0
        for row in list(csv.reader(io.StringIO(decisions.decode()), delimiter="\t"))[1:]:
            if row[2] != "required":
                continue
            recovery_number += 1
            name = f"04-recovery-{recovery_number}.jsonl"
            outputs[name] = self.assert_ok(self.primitive("walk_session.py", "--diagnostic", "--all-leaves", row[1])).stdout
            index_writer.writerow([str(recovery_number), row[0], row[1], name])
        outputs["04-recovery-index.tsv"] = index_buffer.getvalue().encode()
        inputs = [self.run / "01-git-window.jsonl", self.run / "01-git-origin.jsonl"]
        inputs.extend(sorted(self.reference.glob("04-session-*.chrono.jsonl")))
        outputs["05-timeline.jsonl"] = self.assert_ok(self.primitive("merge_timeline.py", *inputs)).stdout
        return outputs

    def complete_analyst_files(self):
        schema = json.loads((SKILL / "run_bundle_schema.json").read_text())
        (self.run / "07-findings.tsv").write_text("\t".join(schema["findings"]["header"]) + "\n")
        segments = []
        for index, row in enumerate(self.decisions()[1:], 1):
            chronology = self.run / f"04-session-{index}.chrono.jsonl"
            ids = list(dict.fromkeys(json.loads(line)["id"] for line in chronology.read_text().splitlines()))
            segments.append({
                "session_id": row[0], "disposition": "single_region",
                "regions": [{"id": f"seg-fixture-{index}", "entry_ids": ids}],
            })
        (self.run / "segments.json").write_text(json.dumps({"sessions": segments}) + "\n")
        (self.run / "segments.md").write_text(
            "# Segmentation\n" + ("".join(f"- seg-fixture-{i}\n" for i in range(1, len(segments) + 1)) if segments else "- No selected sessions.\n")
        )
        (self.run / "REPORT.md").write_text(
            "# Fixture report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n"
        )
        (self.run / "README.md").write_text("# Fixture forensic bundle\nSee REPORT.md.\n")

    def test_collection_matches_primitives_and_leaves_analysis_unclaimed(self):
        self.session(modern=True)
        self.assert_state(self.collect(), "READY_FOR_CANDIDATE_DISPOSITION")
        candidates = self.assert_ok(self.primitive("discover_sessions.py", "--subject", SUBJECT, "--root", self.sessions))
        self.assertEqual(candidates.stdout, (self.run / "02-candidates.jsonl").read_bytes())
        for kind, name, extra in (
            ("GIT-WIN", "01-git-window.jsonl", ["--since", "2025-01-01T00:00:00Z", "--until", "2027-01-01T00:00:00Z"]),
            ("GIT-ORIGIN", "01-git-origin.jsonl", ["--subject", SUBJECT]),
        ):
            expected = self.reference / name
            self.assert_ok(self.primitive("collect_git.py", "--repo", self.repo, "--kind", kind, *extra, "--output", expected))
            self.assertEqual(expected.read_bytes(), (self.run / name).read_bytes())
        self.assertEqual(b"", (self.run / "03-excluded-candidates.txt").read_bytes())
        self.assertEqual(1, json.loads((self.run / "forensic-tool.json").read_text())["schema_version"])
        for name in ("REPORT.md", "07-findings.tsv", "segments.json", "segments.md"):
            self.assertFalse((self.run / name).exists(), name)

    def test_materialization_matches_direct_scripts_including_lexical_timeline_order(self):
        for number in range(1, 13):
            self.session(number, recovery=number in (2, 11), modern=number == 5)
        self.assert_ok(self.collect())
        self.assert_state(self.materialize(), "READY_FOR_ANALYSIS")
        for name, expected in self.direct_materialization().items():
            self.assertEqual(expected, (self.run / name).read_bytes(), name)
        timeline = [json.loads(line) for line in (self.run / "05-timeline.jsonl").read_text().splitlines()]
        unknown = [row for row in timeline if not row["timestamp_known"]]
        first_seen_sessions = list(dict.fromkeys(row["id"] for row in unknown if row["type"] == "session"))
        self.assertEqual(["session-1", "session-10", "session-11", "session-12", *[f"session-{n}" for n in range(2, 10)]], first_seen_sessions)

    def test_materialization_preserves_analyst_files_and_reruns_identically(self):
        self.session()
        self.assert_ok(self.collect())
        owned = ["01-git-evidence.md", "02-session-evidence.md", "07-findings.tsv", "REPORT.md", "README.md", "segments.json", "segments.md"]
        for name in owned:
            (self.run / name).write_bytes(("analyst-owned " + name + "\n").encode())
        self.assert_ok(self.materialize())
        before = self.snapshot()
        self.assert_ok(self.materialize())
        after = self.snapshot()
        for name in owned:
            self.assertEqual(("analyst-owned " + name + "\n").encode(), after[name], name)
        before.pop("forensic-tool.json")
        after.pop("forensic-tool.json")
        self.assertEqual(before, after)

    def test_analyst_trigger_is_preserved_and_diagnostic_is_materialized(self):
        source = self.session()
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        self.analyst_trigger(source)
        self.assert_ok(self.materialize())
        row = self.decisions()[1]
        self.assertEqual("required", row[2])
        self.assertEqual(["analyst:inspect continuation"], json.loads(row[4]))
        expected = self.assert_ok(self.primitive("walk_session.py", "--diagnostic", "--all-leaves", source))
        self.assertEqual(expected.stdout, (self.run / "04-recovery-1.jsonl").read_bytes())
        self.assert_ok(self.materialize())
        self.assertEqual(row, self.decisions()[1])

    def test_late_diagnostic_failure_preserves_entire_prior_run(self):
        self.session(1, recovery=True)
        heavy = self.session(2, heavy=True)
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        self.analyst_trigger(heavy)
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"DIAGNOSTIC_NODE_LIMIT", result.stderr)
        self.assertEqual(before, self.snapshot())

    def test_changed_selection_prunes_only_obsolete_generated_outputs(self):
        first = self.session(1, recovery=True)
        second = self.session(2, recovery=True, modern=True)
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        (self.run / "analyst-notes.md").write_text("preserve me\n")
        self.exclude(first)
        exclusion_bytes = (self.run / "03-excluded-candidates.txt").read_bytes()
        self.assert_ok(self.materialize())
        self.assertEqual(str(second) + "\n", (self.run / "03-selected-sessions.txt").read_text())
        for name in ("04-session-2.chrono.jsonl", "04-session-2.err", "04-recovery-2.jsonl"):
            self.assertFalse((self.run / name).exists(), name)
        self.assertEqual("preserve me\n", (self.run / "analyst-notes.md").read_text())
        self.assertEqual(exclusion_bytes, (self.run / "03-excluded-candidates.txt").read_bytes())
        for name, expected in self.direct_materialization().items():
            self.assertEqual(expected, (self.run / name).read_bytes(), name)

    def test_removing_a_session_with_analyst_triggers_is_not_silent(self):
        first = self.session(1)
        self.session(2)
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        self.analyst_trigger(first)
        self.assert_ok(self.materialize())
        self.exclude(first)
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertEqual(before, self.snapshot())

    def test_source_drift_is_rejected_without_replacing_artifacts(self):
        source = self.session()
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        source.write_text(source.read_text() + "\n")
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"SOURCE_CHANGED", result.stderr)
        self.assertEqual(before, self.snapshot())

    def test_excluded_source_drift_invalidates_receipt_without_changing_bundle_gate_axis(self):
        excluded = self.session(1)
        self.session(2)
        self.assert_ok(self.collect())
        self.exclude(excluded)
        self.assert_ok(self.materialize())
        self.complete_analyst_files()
        self.assert_ok(self.tool("validate", "--run", self.run))
        excluded.write_bytes(excluded.read_bytes() + b"\n")
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"SOURCE_CHANGED", result.stderr)
        result = self.tool("validate", "--run", self.run)
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"SOURCE_CHANGED", result.stderr)
        status = self.assert_state(self.tool("status", "--run", self.run, "--json"), "INCOMPLETE")
        self.assertEqual("passed", status["bundle_schema"])
        self.assertTrue(any("SOURCE_CHANGED" in problem for problem in status["integrity_problems"]))
        self.assertEqual(before, self.snapshot())

    def test_edited_generated_artifact_is_not_silently_overwritten(self):
        self.session()
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        path = self.run / "04-session-1.chrono.jsonl"
        path.write_bytes(path.read_bytes().replace(b'"summary":"', b'"summary":"edited '))
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"ARTIFACT_CHANGED", result.stderr)
        self.assertEqual(before, self.snapshot())

    def test_machine_decision_edit_is_rejected_without_erasing_it(self):
        self.session(recovery=True)
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        rows = self.decisions()
        rows[1][3] = "[]"
        rows[1][2] = "not_required"
        self.write_decisions(rows)
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertEqual(before, self.snapshot())

    def test_missing_prior_decision_row_is_rejected_without_erasing_analyst_state(self):
        source = self.session()
        self.assert_ok(self.collect())
        self.assert_ok(self.materialize())
        self.analyst_trigger(source)
        self.assert_ok(self.materialize())
        self.write_decisions(self.decisions()[:1])
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertEqual(before, self.snapshot())

    def test_git_only_run_keeps_valid_empty_session_collections(self):
        self.assert_ok(self.collect())
        self.assert_state(self.materialize(), "READY_FOR_ANALYSIS")
        for name in ("02-candidates.jsonl", "03-selected-sessions.txt", "03-excluded-candidates.txt"):
            self.assertEqual(b"", (self.run / name).read_bytes(), name)
        self.assertEqual(1, len(self.decisions()))
        self.assertEqual(1, len((self.run / "04-recovery-index.tsv").read_text().splitlines()))
        self.assertTrue((self.run / "05-timeline.jsonl").stat().st_size)
        self.assertEqual([], list(self.run.glob("04-session-*.chrono.jsonl")))

    def test_all_empty_evidence_still_fails_the_canonical_timeline_rule(self):
        self.assert_ok(self.collect(subject="absent subject", since="2099-01-01T00:00:00Z", until="2100-01-01T00:00:00Z"))
        before = self.snapshot()
        result = self.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"TIMELINE_EMPTY", result.stderr)
        self.assertEqual(before, self.snapshot())

    def test_collect_refuses_existing_run_and_preserves_contents(self):
        self.run.mkdir()
        (self.run / "existing.txt").write_text("already here\n")
        before = self.snapshot()
        self.assertNotEqual(0, self.collect().returncode)
        self.assertEqual(before, self.snapshot())

    def test_control_characters_in_paths_are_rejected_before_publication(self):
        for character in ("\n", "\r", "\t"):
            with self.subTest(character=repr(character)):
                self.run = self.root / f"run-control-{ord(character)}"
                source_dir = self.root / ("bad" + character + "path")
                source_dir.mkdir()
                result = self.collect(session_root=source_dir)
                self.assertNotEqual(0, result.returncode)
                self.assertFalse((self.run / "forensic-tool.json").exists())

    def test_walk_alias_keeps_exact_stdout_stderr_and_exit(self):
        source = self.session(recovery=True, modern=True)
        for args in (("--all-leaves", source), ("--diagnostic", "--all-leaves", source), ("--leaf", "missing", source)):
            with self.subTest(args=args):
                direct = self.primitive("walk_session.py", *args)
                wrapped = self.tool("walk", *args)
                self.assertEqual((direct.returncode, direct.stdout, direct.stderr), (wrapped.returncode, wrapped.stdout, wrapped.stderr))

    def test_validate_delegates_and_status_cannot_claim_analyst_completion(self):
        self.session(modern=True)
        self.assert_ok(self.collect())
        self.assert_state(self.tool("status", "--run", self.run, "--json"), "READY_FOR_CANDIDATE_DISPOSITION")
        self.assert_ok(self.materialize())
        self.assert_state(self.tool("status", "--run", self.run, "--json"), "READY_FOR_ANALYSIS")
        direct = self.primitive("validate_run_bundle.py", self.run)
        wrapped = self.tool("validate", "--run", self.run)
        self.assertEqual((direct.returncode, direct.stdout, direct.stderr), (wrapped.returncode, wrapped.stdout, wrapped.stderr))
        self.assertNotEqual(0, wrapped.returncode)
        self.complete_analyst_files()
        self.assert_ok(self.primitive("validate_run_bundle.py", self.run))
        self.assert_state(self.tool("status", "--run", self.run, "--json"), "BUNDLE_VALID")
        self.assert_ok(self.tool("validate", "--run", self.run))

    def test_installed_operator_flow_reaches_gate_with_explicit_evidence_and_gap(self):
        installed = self.root / "installed skill"
        installed.symlink_to(SKILL, target_is_directory=True)
        self.entrypoint = installed / "forensic_reconstruction.py"
        source = self.session(modern=True)
        self.assert_state(self.collect(), "READY_FOR_CANDIDATE_DISPOSITION")
        self.assert_state(self.materialize(), "READY_FOR_ANALYSIS")
        self.complete_analyst_files()
        (self.run / "02-session-evidence.md").write_text(
            "# Session evidence\n\n"
            f"The declared session source is `{source}`. Both assistant branch entries are retained.\n"
            "The supplied fixture has no captured provider request envelope; model-visible history is unestablished.\n"
        )
        schema = json.loads((SKILL / "run_bundle_schema.json").read_text())
        with (self.run / "07-findings.tsv").open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
            writer.writerow(schema["findings"]["header"])
            writer.writerow([
                "F-branches", "observation", "info", "required",
                "The persisted session records two assistant answers on separate branches.",
                "04-session-1.chrono.jsonl", "[]", "-",
            ])
            writer.writerow([
                "G-provider-capture", "gap", "info", "required",
                "Provider-visible history cannot be established from the supplied session fixture.",
                "02-session-evidence.md:4", "[]", "No provider request capture is supplied.",
            ])
        (self.run / "REPORT.md").write_text(
            "# Fixture report\nEvidence: `04-session-1.chrono.jsonl` and `02-session-evidence.md:4`.\n\n"
            "### Key Findings & Contradictions\n"
            "- `F-branches`: Both persisted assistant branches are represented.\n\n"
            "### Gaps in the Record\n"
            "- `G-provider-capture`: No provider request was captured; visibility remains unestablished.\n"
        )
        self.assert_ok(self.tool("validate", "--run", self.run))
        status = self.assert_state(self.tool("status", "--run", self.run, "--json"), "BUNDLE_VALID")
        self.assertEqual("not_certified", status["semantic_analysis"])
        self.assertEqual("not_certified", status["model_visibility"])
        before = self.snapshot()
        self.assert_ok(self.materialize())
        for name in ("02-session-evidence.md", "07-findings.tsv", "segments.json", "segments.md", "REPORT.md"):
            self.assertEqual(before[name], (self.run / name).read_bytes(), name)
        self.assert_state(self.tool("status", "--run", self.run, "--json"), "BUNDLE_VALID")


if __name__ == "__main__":
    unittest.main()
