#!/usr/bin/env python3
"""Execute the consumed SKILL examples as an operator in separate shell calls.

The original scripts and v3 schema remain the authority. These tests exercise
the documented entry point instead of requiring one particular shell wrapper.
"""
from __future__ import annotations

import csv
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parents[1]
SKILL_DOC = SKILL_DIR / "SKILL.md"
SCHEMA = SKILL_DIR / "run_bundle_schema.json"
TOOL = SKILL_DIR / "forensic_reconstruction.py"


def bash_blocks(text: str) -> list[str]:
    return re.findall(r"```bash\n(.*?)```", text, re.DOTALL)


def unique_block(text: str, needle: str) -> str:
    matches = [block for block in bash_blocks(text) if needle in block]
    if len(matches) != 1:
        raise AssertionError(f"expected one Bash block containing {needle!r}, got {len(matches)}")
    return matches[0]


class SkillInvocationTests(unittest.TestCase):
    def setUp(self):
        self.text = SKILL_DOC.read_text()
        self.schema = json.loads(SCHEMA.read_text())

    def shell(self, block, env):
        # Each invocation starts a fresh shell, as real tool calls do.
        return subprocess.run(
            ["bash"], input=block, text=True, capture_output=True, check=False,
            env={**os.environ, **env},
        )

    def assert_ok(self, result):
        self.assertEqual(0, result.returncode, result.stderr)
        return result

    def test_load_bearing_concepts_and_catalog_remain_explicit(self):
        # Stable vocabulary identifies obligations; execution tests below enforce
        # the mechanics without pinning prose or requiring removed shell loops.
        for concept in (
            "REACH-FOR-GROUND", "GATE-AXES", "containment is not identity",
            "session_info.name", "session_id", "conversation_root_id",
            "--all-leaves", "read-only", "staging", "lock", "rollback",
            "forensic-tool.json", "analyst triggers", "child histories",
            "usage.cacheRead", "T0_RAW_GRAPH", "America/Denver",
            "01-git-evidence.md", "02-session-evidence.md",
            "READY_FOR_CANDIDATE_DISPOSITION", "READY_FOR_ANALYSIS",
        ):
            self.assertIn(concept, self.text)
        self.assertIn("zero exit does not prove a finding true", self.text)
        self.assertIn("does not claim that those records reached a model", self.text)
        self.assertIn("## Tool list", self.text)
        catalog_end = "<!-- END GENERATED FORENSIC SCRIPT PIPELINE -->"
        self.assertTrue(self.text.rstrip().endswith(catalog_end))
        catalog = self.text.split("## Tool list", 1)[1]
        for name in ("collect_git", "discover_sessions", "partition_candidates",
                     "walk_session", "recovery_analysis", "merge_timeline", "validate_run_bundle"):
            self.assertIn(f"scripts/{name}.py", catalog)

    def test_shell_examples_redeclare_the_paths_they_consume(self):
        blocks = bash_blocks(self.text)
        self.assertTrue(blocks)
        for block in blocks:
            with self.subTest(block=block.splitlines()[-1]):
                self.assert_ok(subprocess.run(
                    ["bash", "-n"], input=block, text=True, capture_output=True, check=False,
                ))
                self.assertIn(
                    'SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"',
                    block,
                )
                if "$RUN" in block:
                    self.assertRegex(block, r'(?m)^RUN="[^\n]+"$')
                self.assertIn('python3 "$SKILL_DIR/forensic_reconstruction.py"', block)

    def test_documented_analyst_contract_matches_the_unchanged_schema(self):
        self.assertEqual(3, self.schema["schema_version"])
        selected = self.schema["selected_sessions"]
        self.assertEqual("02-candidates.jsonl", selected["candidates"])
        self.assertEqual("03-selected-sessions.txt", selected["list"])
        self.assertEqual("03-excluded-candidates.txt", selected["excluded"])
        findings = self.schema["findings"]
        self.assertIn("\t".join(findings["header"]), self.text)
        for name in ("finding_heading", "gap_heading", "no_findings_marker", "no_gaps_marker"):
            self.assertIn(findings[name], self.text)
        example = json.loads(re.search(r"```json\n(.*?)```", self.text, re.DOTALL).group(1))
        self.assertEqual(selected["exclusion_schema_version"], example["schema_version"])
        self.assertTrue(example["reason"])
        self.assertTrue(any(pointer.startswith("02-session-evidence.md:") for pointer in example["evidence"]))

    def test_multicommand_examples_preserve_failure_and_skip_dependent_calls(self):
        completion = unique_block(self.text, ' status --run "$RUN"')
        inventory = unique_block(self.text, " context reconstruct ")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "forensic_reconstruction.py").write_text(
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['CALL_LOG'], 'a') as handle:\n"
                "    handle.write(json.dumps(args) + '\\n')\n"
                "action = ' '.join(args[:2]) if args[0] == 'context' else args[0]\n"
                "raise SystemExit(7 if action == os.environ['FAIL_ACTION'] else 0)\n"
            )
            log = root / "calls.jsonl"
            env = {"HOME": str(root), "FORENSIC_RECONSTRUCTION_SKILL_DIR": str(root),
                   "CALL_LOG": str(log)}
            for block, fail_action, expected in (
                (completion, "status", ["status"]),
                (completion, "validate", ["status", "validate"]),
                (inventory, "context reconstruct", ["context reconstruct"]),
                (inventory, "context validate", ["context reconstruct", "context validate"]),
            ):
                with self.subTest(fail_action=fail_action):
                    log.write_text("")
                    result = self.shell(block, {**env, "FAIL_ACTION": fail_action})
                    self.assertEqual(7, result.returncode, result.stderr)
                    calls = [json.loads(line) for line in log.read_text().splitlines()]
                    actions = [" ".join(args[:2]) if args[0] == "context" else args[0] for args in calls]
                    self.assertEqual(expected, actions)

    def test_installed_examples_reach_the_gate_with_authored_evidence_and_raw_inventory(self):
        collect = unique_block(self.text, '" collect ')
        inspect = unique_block(self.text, " context inspect-source ")
        materialize = unique_block(self.text, '" materialize ')
        completion = unique_block(self.text, ' status --run "$RUN"')
        inventory = unique_block(self.text, " context reconstruct ")
        interleaving = unique_block(self.text, " context interleaving ")
        subject = re.search(r"--subject '([^']+)'", collect).group(1)
        target = re.search(r"--target '([^']+)'", collect).group(1)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            sessions = home / ".pi/agent/sessions"
            sessions.mkdir(parents=True)
            repo = home / "work/example-repository"
            repo.mkdir(parents=True)
            installed = root / "installed skill"
            installed.symlink_to(SKILL_DIR, target_is_directory=True)
            env = {"HOME": str(home),
                   "FORENSIC_RECONSTRUCTION_SKILL_DIR": str(installed),
                   "GIT_AUTHOR_DATE": "2026-04-18T09:30:00Z",
                   "GIT_COMMITTER_DATE": "2026-04-18T09:30:00Z"}
            for args in (("init", "-b", "main"), ("config", "user.name", "Skill fixture"),
                         ("config", "user.email", "fixture@example.invalid")):
                self.assert_ok(subprocess.run(
                    ["git", "-C", str(repo), *args], env={**os.environ, **env},
                    text=True, capture_output=True, check=False,
                ))
            (repo / "evidence.txt").write_text(subject + "\n")
            for args in (("add", "evidence.txt"), ("commit", "-m", "Record fixture evidence")):
                self.assert_ok(subprocess.run(
                    ["git", "-C", str(repo), *args], env={**os.environ, **env},
                    text=True, capture_output=True, check=False,
                ))

            sources = []
            for index, label in enumerate((subject, "Different session quoting the subject"), 1):
                source = sessions / f"session-{index}.jsonl"
                rows = [
                    {"type": "session", "id": f"envelope-{index}", "parentId": None, "version": 3},
                    {"type": "model_change", "id": f"conversation-{index}", "parentId": None, "modelId": "fixture"},
                    {"type": "session_info", "id": f"label-{index}", "parentId": f"conversation-{index}", "name": label},
                    {"type": "message", "id": f"request-{index}", "parentId": f"label-{index}",
                     "timestamp": "2026-04-18T09:31:00Z", "message": {"role": "user", "content": subject}},
                    {"type": "message", "id": f"answer-{index}", "parentId": f"request-{index}",
                     "timestamp": "2026-04-18T09:32:00Z",
                     "message": {"role": "assistant", "content": "Reviewed the fixture.", "model": "fixture"}},
                ]
                source.write_text("".join(json.dumps(row) + "\n" for row in rows))
                sources.append(source)

            collected = json.loads(self.assert_ok(self.shell(collect, env)).stdout)
            self.assertEqual("READY_FOR_CANDIDATE_DISPOSITION", collected["state"])
            run = Path(collected["run"])
            receipt = json.loads((run / "forensic-tool.json").read_text())
            self.assertEqual(target, receipt["inputs"]["caller_target"])
            self.assertEqual(2, len((run / "02-candidates.jsonl").read_text().splitlines()))
            for name in ("07-findings.tsv", "segments.json", "REPORT.md"):
                self.assertFalse((run / name).exists(), name)

            # Substitute only the illustrative source placeholder. Read the
            # physical label record rather than a lossy chronology summary.
            inspect_call = inspect.replace("/absolute/candidate-session.jsonl", shlex.quote(str(sources[0])))
            metadata = json.loads(self.assert_ok(self.shell(inspect_call, env)).stdout)
            self.assertEqual("T0_RAW_GRAPH", metadata["fidelity_tier"])
            self.assertEqual("raw_analyst_evidence", metadata["evidence_kind"])
            self.assertEqual([{"name": subject, "entry_id": "label-1", "source_line": 3}], metadata["source"]["labels"])
            exact = json.loads(self.assert_ok(self.shell(inspect_call.replace("--limit 20", "--entry label-1"), env)).stdout)
            self.assertEqual(subject, exact["record"]["raw_entry"]["name"])
            self.assertEqual(3, exact["record"]["source_line"])

            evidence = (
                "# Session evidence\n"
                f"The exact requested label is recorded at {sources[0]}:3, entry label-1.\n"
                f"Candidate {sources[1]} is a separate fixture investigation: its distinct label is recorded at physical line 3.\n"
                "Neither supplied source contains a provider request capture; model-visible history is unestablished.\n"
            )
            (run / "02-session-evidence.md").write_text(evidence)
            excluded = json.dumps({"schema_version": 1, "path": str(sources[1]),
                                   "reason": "The separate fixture investigation only quotes this subject.",
                                   "evidence": ["02-session-evidence.md:3"]}) + "\n"
            (run / "03-excluded-candidates.txt").write_text(excluded)
            materialized = json.loads(self.assert_ok(self.shell(materialize, env)).stdout)
            self.assertEqual("READY_FOR_ANALYSIS", materialized["state"])
            self.assertEqual(str(sources[0]) + "\n", (run / "03-selected-sessions.txt").read_text())
            self.assertEqual(excluded, (run / "03-excluded-candidates.txt").read_text())
            self.assertEqual(evidence, (run / "02-session-evidence.md").read_text())
            direct = self.assert_ok(subprocess.run(
                [sys.executable, str(SKILL_DIR / "scripts/walk_session.py"), "--all-leaves", str(sources[0])],
                text=True, capture_output=True, check=False,
            ))
            self.assertEqual(direct.stdout, (run / "04-session-1.chrono.jsonl").read_text())
            self.assertEqual(direct.stderr, (run / "04-session-1.err").read_text())
            unfinished = self.shell(completion, env)
            self.assertNotEqual(0, unfinished.returncode)
            self.assertEqual("READY_FOR_ANALYSIS", json.loads(unfinished.stdout.splitlines()[0])["state"])
            self.assertNotEqual(0, self.shell(inventory, env).returncode)
            self.assertFalse((run / "context").exists())

            self.author_analysis(run)
            completed = self.assert_ok(self.shell(completion, env))
            status = json.loads(completed.stdout.splitlines()[0])
            self.assertEqual("BUNDLE_VALID", status["state"])
            self.assertEqual("not_certified", status["semantic_analysis"])
            self.assertEqual("not_certified", status["model_visibility"])
            self.assertIn("OK BUNDLE_VALID schema_version=3", completed.stdout)
            context = self.assert_ok(self.shell(inventory, env))
            validation = json.loads(context.stdout.splitlines()[-1])
            self.assertEqual("valid", validation["status"])
            self.assertEqual("T0_RAW_GRAPH", validation["fidelity_tier"])
            self.assertEqual(1, validation["source_count"])
            self.assertEqual("not_run", validation["model_visibility"])
            recorded = json.loads(self.assert_ok(self.shell(interleaving, env)).stdout)
            self.assertEqual("recorded_subagent_interleaving", recorded["evidence_kind"])
            self.assertEqual(0, recorded["summary"]["dispatch_requests"])
            self.assertEqual(1, recorded["summary"]["user_role_records"])
            self.assertEqual("not_reconstructed", recorded["model_visibility"])
            # Existing-output refusal must not be masked by validating old contents.
            self.assertNotEqual(0, self.shell(inventory, env).returncode)
            before = {name: (run / name).read_bytes() for name in
                      ("02-session-evidence.md", "03-excluded-candidates.txt", "07-findings.tsv",
                       "segments.json", "segments.md", "REPORT.md")}
            self.assert_ok(self.shell(materialize, env))
            for name, data in before.items():
                self.assertEqual(data, (run / name).read_bytes(), name)
            self.assert_ok(self.shell(completion, env))

    def author_analysis(self, run):
        """Supply actual fixture observations and a gap; never default analyst approval."""
        chronology = [json.loads(line) for line in (run / "04-session-1.chrono.jsonl").read_text().splitlines()]
        entry_ids = list(dict.fromkeys(row["id"] for row in chronology))
        (run / "segments.json").write_text(json.dumps({"sessions": [{
            "session_id": "envelope-1", "disposition": "single_region",
            "regions": [{"id": "seg-fixture", "entry_ids": entry_ids}],
        }]}) + "\n")
        (run / "segments.md").write_text(
            "# Segmentation\n- seg-fixture: One fixture request and answer; no semantic change of task.\n"
        )
        with (run / "07-findings.tsv").open("w", newline="") as handle:
            writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
            writer.writerow(self.schema["findings"]["header"])
            writer.writerow(["F-answer", "observation", "info", "required",
                             "The persisted session records a fixture answer.",
                             "04-session-1.chrono.jsonl", "[]", "-"])
            writer.writerow(["G-capture", "gap", "info", "required",
                             "No captured provider request establishes model-visible context.",
                             "02-session-evidence.md:4", "[]", "-"])
        (run / "REPORT.md").write_text(
            "# Fixture reconstruction\n"
            "Scope: the supplied fixture session, with exact-label readback in `02-session-evidence.md:2`.\n"
            "The persisted answer is at 09:32 UTC (03:32 America/Denver).\n\n"
            "### Key Findings & Contradictions\n"
            "- `F-answer`: The session records a fixture answer; see `04-session-1.chrono.jsonl`.\n\n"
            "### Gaps in the Record\n"
            "- `G-capture`: Provider-visible context remains unestablished; see `02-session-evidence.md:4`.\n"
            "\n### Conclusion\nThe persisted response is accounted for; runtime visibility remains outside this evidence.\n"
        )
        (run / "README.md").write_text(
            "# Fixture reconstruction\nSee REPORT.md for scope and uncertainty; "
            "00-scope-and-method.md records the collection window and repository.\n"
        )

    def test_version_from_direct_and_symlinked_roots_with_arbitrary_cwd(self):
        expected = (
            "pi-forensic-reconstruction 1.0.0\n"
            "bundle 3\n"
            "receipt 1\n"
            "context inventory 1\n"
            "interleaving 2\n"
            "script metadata 1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            unrelated = root / "unrelated working directory"
            unrelated.mkdir()
            linked = root / "linked skill"
            linked.symlink_to(SKILL_DIR, target_is_directory=True)
            for entrypoint in (TOOL, linked / "forensic_reconstruction.py"):
                with self.subTest(entrypoint=entrypoint):
                    result = subprocess.run(
                        [sys.executable, str(entrypoint), "--version"],
                        cwd=unrelated, text=True, capture_output=True, check=False,
                    )
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertEqual(expected, result.stdout)

    def test_entrypoint_and_legacy_tools_have_installable_layout(self):
        tools = [TOOL] + sorted((SKILL_DIR / "scripts").glob("*.py"))
        for tool in tools:
            self.assertTrue(tool.is_file())
        for name in ("walk_session.py", "partition_candidates.py", "validate_run_bundle.py"):
            self.assertTrue(os.access(SKILL_DIR / "scripts" / name, os.X_OK))


if __name__ == "__main__":
    unittest.main()
