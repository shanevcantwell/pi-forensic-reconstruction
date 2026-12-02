#!/usr/bin/env python3
from __future__ import annotations

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
SCRIPT = SCRIPTS / "validate_run_bundle.py"
WALKER = SCRIPTS / "walk_session.py"
RECOVERY = SCRIPTS / "recovery_analysis.py"
SCHEMA = SKILL / "run_bundle_schema.json"
DECISION_HEADER = (
    "session_id\tsession_path\tdecision\tmachine_triggers\tanalyst_triggers\n"
)
INDEX_HEADER = "recovery_id\tsession_id\tsession_path\tdiagnostic_path\n"
FINDINGS_HEADER = (
    "finding_id\tkind\tseverity\treport_surface\tstatement\t"
    "evidence_pointer\tsupports\tnotes\n"
)


class RunBundleValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.run_dir = self.root / "run"
        self.sources = self.root / "sources"
        self.run_dir.mkdir()
        self.sources.mkdir()
        self.make_minimal_bundle()

    def tearDown(self):
        self.temporary.cleanup()

    def write(self, name: str, content: str = "") -> None:
        (self.run_dir / name).write_text(content, encoding="utf-8")

    def write_source(self, name: str, rows: list[dict]) -> str:
        path = self.sources / name
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return str(path)

    def run_tool(self, *args: str):
        return subprocess.run(
            [sys.executable, *args], text=True, capture_output=True, check=False
        )

    def configure_sessions(self, sessions: list[tuple[str, list[dict]]]) -> None:
        paths = [self.write_source(name, rows) for name, rows in sessions]
        self.write(
            "02-candidates.jsonl",
            "".join(
                json.dumps({"format": "pi-session-jsonl", "path": path}) + "\n"
                for path in paths
            ),
        )
        self.write("03-selected-sessions.txt", "".join(path + "\n" for path in paths))
        all_entries: list[tuple[str, list[str]]] = []
        for index, path in enumerate(paths, 1):
            result = self.run_tool(str(WALKER), "--all-leaves", path)
            self.assertEqual(0, result.returncode, result.stderr)
            self.write(f"04-session-{index}.chrono.jsonl", result.stdout)
            self.write(f"04-session-{index}.err", "")
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            unique_rows = {row["id"]: row for row in rows}
            roots = [row for row in unique_rows.values() if row["parent_id"] is None]
            if len(roots) == 2:
                session_id = next(row["id"] for row in roots if row["type"] == "session")
            else:
                session_id = roots[0]["id"]
            entry_ids = list(unique_rows)
            all_entries.append((session_id, entry_ids))
        for old in self.run_dir.glob("04-session-*.chrono.jsonl"):
            index = int(old.name.split("-")[2].split(".")[0])
            if index > len(paths):
                old.unlink()
                (self.run_dir / f"04-session-{index}.err").unlink(missing_ok=True)

        decisions = self.run_tool(
            str(RECOVERY), str(self.run_dir / "03-selected-sessions.txt")
        )
        self.assertEqual(0, decisions.returncode, decisions.stderr)
        self.write("03-recovery-decisions.tsv", decisions.stdout)
        self.write("04-recovery-index.tsv", INDEX_HEADER)
        segment_sessions = [
            {
                "session_id": session_id,
                "disposition": "single_region",
                "regions": [
                    {
                        "id": f"seg-session-{index}",
                        "entry_ids": entry_ids,
                    }
                ],
            }
            for index, (session_id, entry_ids) in enumerate(all_entries, 1)
        ]
        self.write("segments.json", json.dumps({"sessions": segment_sessions}) + "\n")
        self.write(
            "segments.md",
            "# Segmentation\n"
            + "".join(f"- seg-session-{index}\n" for index in range(1, len(paths) + 1)),
        )
        self.paths = paths

    def materialize_required_recovery(self) -> None:
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        index_lines = [INDEX_HEADER.rstrip("\n")]
        recovery_number = 0
        for row in rows[1:]:
            if row[2] != "required":
                continue
            recovery_number += 1
            diagnostic = f"04-recovery-{recovery_number}.jsonl"
            result = self.run_tool(str(WALKER), "--diagnostic", "--all-leaves", row[1])
            self.assertEqual(0, result.returncode, result.stderr)
            self.write(diagnostic, result.stdout)
            index_lines.append(
                "\t".join([str(recovery_number), row[0], row[1], diagnostic])
            )
        self.write("04-recovery-index.tsv", "\n".join(index_lines) + "\n")

    def scalar_diagnostic_rows(self) -> list[dict]:
        self.configure_sessions(
            [
                (
                    "scalar-diagnostic.jsonl",
                    [
                        {"type": "session", "id": "session-scalars", "parentId": None},
                        {
                            "type": "context_edit",
                            "id": "edit",
                            "parentId": "session-scalars",
                        },
                        {
                            "type": "message",
                            "id": "result",
                            "parentId": "edit",
                            "message": {
                                "role": "toolResult",
                                "toolCallId": "unmatched-result",
                                "isError": True,
                                "content": [],
                                "details": {
                                    "results": [
                                        {
                                            "isError": False,
                                            "usage": {"output": 3},
                                            "messages": [
                                                {
                                                    "role": "assistant",
                                                    "content": "child",
                                                }
                                            ],
                                        }
                                    ]
                                },
                            },
                        },
                    ],
                )
            ]
        )
        self.materialize_required_recovery()
        return [
            json.loads(line)
            for line in (self.run_dir / "04-recovery-1.jsonl").read_text().splitlines()
        ]

    def make_minimal_bundle(self) -> None:
        files = {
            "00-scope-and-method.md": "# Scope and method\n",
            "00-repos.txt": "/repo\n",
            "00-search-terms.txt": "needle\n",
            "00-subject-files.txt": "",
            "01-git-window.jsonl": "",
            "01-git-origin.jsonl": "",
            "01-git-evidence.md": "# Git evidence\nNo matching commits.\n",
            "02-session-evidence.md": "# Session evidence\n",
            "03-excluded-candidates.txt": "",
            "05-timeline.jsonl": '{"kind":"SESSION"}\n',
            "06-stat.tsv": "",
            "07-findings.tsv": FINDINGS_HEADER,
            "REPORT.md": (
                "# Report\nEvidence: `05-timeline.jsonl`.\n\n"
                "### Key Findings & Contradictions\n- No findings.\n\n"
                "### Gaps in the Record\n- No gaps.\n"
            ),
            "README.md": "# Run bundle\n",
        }
        for name, content in files.items():
            self.write(name, content)
        self.configure_sessions(
            [
                (
                    "one.jsonl",
                    [
                        {"type": "session", "id": "session-one", "parentId": None},
                        {
                            "type": "message",
                            "id": "one-leaf",
                            "parentId": "session-one",
                            "message": {
                                "role": "user",
                                "content": [{"type": "text", "text": "needle"}],
                            },
                        },
                    ],
                )
            ]
        )

    def run_validator(self):
        return self.run_tool(str(SCRIPT), str(self.run_dir))

    def assert_valid(self):
        result = self.run_validator()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("OK BUNDLE_VALID schema_version=3", result.stdout)
        return result

    def test_minimal_valid_bundle(self):
        self.assert_valid()

    def test_valid_empty_and_blank_session_selection_use_exact_markers(self):
        self.write("02-candidates.jsonl", "")
        self.write("03-selected-sessions.txt", "")
        (self.run_dir / "04-session-1.chrono.jsonl").unlink()
        (self.run_dir / "04-session-1.err").unlink()
        self.write("03-recovery-decisions.tsv", DECISION_HEADER)
        self.write("04-recovery-index.tsv", INDEX_HEADER)
        self.write("segments.json", '{"sessions":[]}\n')
        self.write("segments.md", "# Segmentation\n- No selected sessions.\n")
        self.assert_valid()
        self.write("02-candidates.jsonl", " \n\t\n")
        self.assert_valid()

    def test_comment_only_candidates_are_not_valid_empty_jsonl(self):
        self.write("02-candidates.jsonl", "# no candidates\n")
        self.write("03-selected-sessions.txt", "")
        (self.run_dir / "04-session-1.chrono.jsonl").unlink()
        (self.run_dir / "04-session-1.err").unlink()
        self.write("03-recovery-decisions.tsv", DECISION_HEADER)
        self.write("04-recovery-index.tsv", INDEX_HEADER)
        self.write("segments.json", '{"sessions":[]}\n')
        self.write("segments.md", "# Segmentation\n- No selected sessions.\n")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- JSONL: 02-candidates.jsonl:1: Expecting value", result.stderr)

    def test_candidate_partition_requires_complete_selected_or_excluded_coverage(self):
        self.write("03-selected-sessions.txt", "")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(
            "- CANDIDATE_PARTITION: selected paths must equal candidate order minus structured exclusions",
            result.stderr,
        )

    def test_candidate_exclusion_is_structured_evidence_backed_and_disjoint(self):
        excluded = self.paths[0]
        self.write(
            "03-excluded-candidates.txt",
            json.dumps(
                {
                    "schema_version": 1,
                    "path": excluded,
                    "reason": "exact subject occurs only in quoted unrelated material",
                    "evidence": ["02-session-evidence.md:1"],
                }
            )
            + "\n",
        )
        self.write("03-selected-sessions.txt", "")
        (self.run_dir / "04-session-1.chrono.jsonl").unlink()
        (self.run_dir / "04-session-1.err").unlink()
        self.write("03-recovery-decisions.tsv", DECISION_HEADER)
        self.write("04-recovery-index.tsv", INDEX_HEADER)
        self.write("segments.json", '{"sessions":[]}\n')
        self.write("segments.md", "# Segmentation\n- No selected sessions.\n")
        self.assert_valid()

        self.write("03-selected-sessions.txt", excluded + "\n")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- CANDIDATE_PARTITION: selected and excluded paths overlap", result.stderr)

    def test_candidate_exclusion_requires_version_reason_and_resolvable_evidence(self):
        excluded = self.paths[0]
        self.write(
            "03-excluded-candidates.txt",
            json.dumps(
                {
                    "schema_version": 2,
                    "path": excluded,
                    "reason": "wrong exclusion schema",
                    "evidence": ["02-session-evidence.md:1"],
                }
            )
            + "\n",
        )
        self.write("03-selected-sessions.txt", "")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- CANDIDATE_PARTITION: exclusion:1: schema_version must equal 1", result.stderr)

        self.write(
            "03-excluded-candidates.txt",
            json.dumps(
                {
                    "schema_version": 1,
                    "path": excluded,
                    "reason": "",
                    "evidence": ["missing.md:1"],
                }
            )
            + "\n",
        )
        self.write("03-selected-sessions.txt", "")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- CANDIDATE_PARTITION: exclusion:1: reason must be a non-empty string", result.stderr)

        self.write(
            "03-excluded-candidates.txt",
            json.dumps(
                {
                    "schema_version": 1,
                    "path": excluded,
                    "reason": "evidence pointer is intentionally invalid",
                    "evidence": ["missing.md:1"],
                }
            )
            + "\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- EXCLUSION_EVIDENCE:", result.stderr)

        self.write(
            "03-excluded-candidates.txt",
            json.dumps(
                {
                    "schema_version": 1,
                    "path": excluded,
                    "reason": "self-citation cannot establish exclusion",
                    "evidence": ["03-excluded-candidates.txt:1"],
                }
            )
            + "\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("requires independent 02-session-evidence.md citation", result.stderr)

    def test_missing_base_artifact_and_valid_empty_are_distinct(self):
        self.assert_valid()
        (self.run_dir / "README.md").unlink()
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- MISSING: README.md", result.stderr)
        (self.run_dir / "README.md").write_text("# restored\n")
        (self.run_dir / "00-subject-files.txt").unlink()
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- MISSING: 00-subject-files.txt", result.stderr)

    def test_per_session_machine_trigger_cannot_be_assigned_to_another_session(self):
        self.configure_sessions(
            [
                (
                    "triggered.jsonl",
                    [
                        {
                            "type": "session",
                            "id": "session-triggered",
                            "parentId": None,
                        },
                        {
                            "type": "context_edit",
                            "id": "edit-one",
                            "parentId": "session-triggered",
                            "targetId": "failed",
                            "replacement": None,
                        },
                    ],
                ),
                (
                    "quiet.jsonl",
                    [
                        {"type": "session", "id": "session-quiet", "parentId": None},
                        {"type": "message", "id": "quiet", "parentId": "session-quiet"},
                    ],
                ),
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        rows[1][2], rows[2][2] = rows[2][2], rows[1][2]
        rows[1][3], rows[2][3] = rows[2][3], rows[1][3]
        self.write(
            "03-recovery-decisions.tsv",
            "\n".join("\t".join(row) for row in rows) + "\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(f"RECOVERY_MACHINE_MISMATCH: {self.paths[0]}", result.stderr)
        self.assertIn(f"RECOVERY_MACHINE_MISMATCH: {self.paths[1]}", result.stderr)

    def test_near_identical_replay_normalizes_only_volatile_structure(self):
        self.configure_sessions(
            [
                (
                    "replay.jsonl",
                    [
                        {"type": "session", "id": "session-replay", "parentId": None},
                        {
                            "type": "message",
                            "id": "attempt-one",
                            "parentId": "session-replay",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "volatile-a",
                                        "name": "bash",
                                        "arguments": {
                                            "command": "echo ok",
                                            "timeout": 30,
                                        },
                                    },
                                    {"type": "text", "text": "retry  \r\nnow\t"},
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "attempt-two",
                            "parentId": "attempt-one",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "name": "bash",
                                        "arguments": {
                                            "timeout": 30,
                                            "command": "echo ok",
                                        },
                                        "id": "volatile-b",
                                        "type": "toolCall",
                                    },
                                    {"text": "retry\nnow", "type": "text"},
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "different-command",
                            "parentId": "attempt-two",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "volatile-c",
                                        "name": "bash",
                                        "arguments": {
                                            "command": "echo changed",
                                            "timeout": 30,
                                        },
                                    },
                                    {"type": "text", "text": "retry\nnow"},
                                ],
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        triggers = json.loads(rows[1][3])
        replays = [
            item for item in triggers if item["kind"] == "near_identical_replay"
        ]
        self.assertEqual(
            [["attempt-one", "attempt-two"]],
            [replay["entry_ids"] for replay in replays],
        )
        self.assertTrue(replays[0]["fingerprint"].startswith("sha256:"))
        self.materialize_required_recovery()
        self.assert_valid()

    def test_context_edit_is_named_accurately_and_is_not_semantic_boundary(self):
        self.configure_sessions(
            [
                (
                    "edit.jsonl",
                    [
                        {"type": "session", "id": "session-edit", "parentId": None},
                        {
                            "type": "context_edit",
                            "id": "edit",
                            "parentId": "session-edit",
                        },
                        {
                            "type": "recovery_rewrite",
                            "id": "rewrite",
                            "parentId": "edit",
                        },
                        {
                            "type": "compaction",
                            "id": "compact",
                            "parentId": "rewrite",
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        trigger_kinds = {item["kind"] for item in json.loads(rows[1][3])}
        self.assertIn("context_edit", trigger_kinds)
        self.assertIn("recovery_rewrite", trigger_kinds)
        self.assertNotIn("compaction", trigger_kinds)
        self.materialize_required_recovery()
        # Segmentation is analyst-authored. Accept a single region spanning the
        # context edit; the validator must not impose a semantic split.
        self.assert_valid()

    def test_error_words_in_user_prose_are_not_machine_error_events(self):
        self.configure_sessions(
            [
                (
                    "prose.jsonl",
                    [
                        {"type": "session", "id": "session-prose", "parentId": None},
                        {
                            "type": "message",
                            "id": "prose",
                            "parentId": "session-prose",
                            "message": {
                                "role": "user",
                                "content": [
                                    {
                                        "type": "text",
                                        "text": "Discuss context overflow and provider error",
                                    }
                                ],
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        self.assertEqual("not_required", rows[1][2])
        self.assertEqual([], json.loads(rows[1][3]))
        self.assert_valid()

    def test_error_key_in_successful_tool_arguments_is_not_machine_error(self):
        self.configure_sessions(
            [
                (
                    "arguments.jsonl",
                    [
                        {"type": "session", "id": "session-args", "parentId": None},
                        {
                            "type": "message",
                            "id": "call",
                            "parentId": "session-args",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "call-1",
                                        "name": "docs",
                                        "arguments": {
                                            "error": "provider error discussed in documentation"
                                        },
                                    }
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "result",
                            "parentId": "call",
                            "message": {
                                "role": "toolResult",
                                "toolCallId": "call-1",
                                "toolName": "docs",
                                "isError": False,
                                "content": [{"type": "text", "text": "success"}],
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        self.assertEqual([], json.loads(rows[1][3]))
        self.assert_valid()

    def test_nested_fake_tool_result_cannot_hide_real_missing_result(self):
        self.configure_sessions(
            [
                (
                    "fake-result.jsonl",
                    [
                        {"type": "session", "id": "session-fake", "parentId": None},
                        {
                            "type": "message",
                            "id": "call",
                            "parentId": "session-fake",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "real-call",
                                        "name": "docs",
                                        "arguments": {
                                            "payload": {
                                                "role": "toolResult",
                                                "toolCallId": "real-call",
                                            }
                                        },
                                    }
                                ],
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        triggers = json.loads(rows[1][3])
        self.assertEqual(
            [
                {
                    "entry_ids": ["call"],
                    "kind": "missing_tool_result",
                    "tool_call_id": "real-call",
                }
            ],
            triggers,
        )
        self.materialize_required_recovery()
        self.assert_valid()

    def test_nested_fake_tool_call_cannot_create_false_missing_result(self):
        self.configure_sessions(
            [
                (
                    "fake-call.jsonl",
                    [
                        {"type": "session", "id": "session-fake", "parentId": None},
                        {
                            "type": "message",
                            "id": "call",
                            "parentId": "session-fake",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "real-call",
                                        "name": "docs",
                                        "arguments": {
                                            "payload": {
                                                "type": "toolCall",
                                                "id": "fake-call",
                                            }
                                        },
                                    }
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "result",
                            "parentId": "call",
                            "message": {
                                "role": "toolResult",
                                "toolCallId": "real-call",
                                "isError": False,
                                "content": [{"type": "text", "text": "success"}],
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        self.assertEqual([], json.loads(rows[1][3]))
        self.assert_valid()

    def test_schema_defined_embedded_child_tool_links_are_matched(self):
        self.configure_sessions(
            [
                (
                    "embedded-links.jsonl",
                    [
                        {
                            "type": "session",
                            "id": "session-embedded",
                            "parentId": None,
                        },
                        {
                            "type": "message",
                            "id": "outer-call",
                            "parentId": "session-embedded",
                            "message": {
                                "role": "assistant",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "outer",
                                        "name": "subagent",
                                        "arguments": {},
                                    }
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "outer-result",
                            "parentId": "outer-call",
                            "message": {
                                "role": "toolResult",
                                "toolCallId": "outer",
                                "isError": False,
                                "content": [],
                                "details": {
                                    "results": [
                                        {
                                            "messages": [
                                                {
                                                    "role": "assistant",
                                                    "content": [
                                                        {
                                                            "type": "toolCall",
                                                            "id": "child",
                                                            "name": "bash",
                                                            "arguments": {},
                                                        }
                                                    ],
                                                },
                                                {
                                                    "role": "toolResult",
                                                    "toolCallId": "child",
                                                    "isError": False,
                                                    "content": [],
                                                },
                                            ]
                                        }
                                    ]
                                },
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        self.assertEqual([], json.loads(rows[1][3]))
        self.assert_valid()

    def test_provider_and_tool_failure_schema_locations_are_machine_errors(self):
        self.configure_sessions(
            [
                (
                    "failures.jsonl",
                    [
                        {"type": "session", "id": "session-fail", "parentId": None},
                        {
                            "type": "message",
                            "id": "call",
                            "parentId": "session-fail",
                            "message": {
                                "role": "assistant",
                                "errorMessage": "context overflow",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "call-1",
                                        "name": "provider",
                                        "arguments": {},
                                    }
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "result",
                            "parentId": "call",
                            "message": {
                                "role": "toolResult",
                                "toolCallId": "call-1",
                                "isError": True,
                                "content": [{"type": "text", "text": "provider error"}],
                            },
                        },
                    ],
                )
            ]
        )
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        kinds = {trigger["kind"] for trigger in json.loads(rows[1][3])}
        self.assertEqual({"context_overflow", "provider_error"}, kinds)
        self.materialize_required_recovery()
        self.assert_valid()

    def test_diagnostic_payload_must_equal_canonical_replay(self):
        self.configure_sessions(
            [
                (
                    "diagnostic.jsonl",
                    [
                        {"type": "session", "id": "session-diag", "parentId": None},
                        {
                            "type": "context_edit",
                            "id": "edit",
                            "parentId": "session-diag",
                            "targetId": "old",
                            "replacement": {"role": "assistant", "content": "retry"},
                        },
                        {
                            "type": "message",
                            "id": "call",
                            "parentId": "edit",
                            "message": {
                                "role": "assistant",
                                "usage": {"input": 10, "cacheRead": 4},
                                "errorMessage": "provider error",
                                "content": [
                                    {
                                        "type": "toolCall",
                                        "id": "call-1",
                                        "name": "subagent",
                                        "arguments": {},
                                    }
                                ],
                            },
                        },
                        {
                            "type": "message",
                            "id": "result",
                            "parentId": "call",
                            "message": {
                                "role": "toolResult",
                                "toolCallId": "call-1",
                                "toolName": "subagent",
                                "isError": True,
                                "content": [{"type": "text", "text": "failed"}],
                                "details": {
                                    "results": [
                                        {
                                            "status": "failed",
                                            "error": "provider error",
                                            "usage": {"output": 3},
                                            "messages": [
                                                {
                                                    "role": "assistant",
                                                    "errorMessage": "child failed",
                                                    "content": "child",
                                                }
                                            ],
                                        }
                                    ]
                                },
                            },
                        },
                    ],
                )
            ]
        )
        self.materialize_required_recovery()
        rows = [
            json.loads(line)
            for line in (self.run_dir / "04-recovery-1.jsonl").read_text().splitlines()
        ]
        self.assertIn("sourceLine", rows[0]["diagnostic"])
        self.assertIn("contextEdit", rows[1]["diagnostic"])
        self.assertIn("toolCalls", rows[2]["diagnostic"]["message"])
        result_diagnostic = rows[3]["diagnostic"]["message"]
        self.assertIn("toolResult", result_diagnostic)
        self.assertIn("messages", result_diagnostic["results"][0])
        for row in rows:
            row["diagnostic"] = {}
        self.write(
            "04-recovery-1.jsonl",
            "".join(json.dumps(row) + "\n" for row in rows),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(f"RECOVERY_DIAGNOSTIC_MISMATCH: {self.paths[0]}", result.stderr)

    def test_diagnostic_payload_cannot_be_substituted_across_sessions(self):
        self.configure_sessions(
            [
                (
                    "first.jsonl",
                    [
                        {"type": "session", "id": "session-first", "parentId": None},
                        {
                            "type": "context_edit",
                            "id": "first-edit",
                            "parentId": "session-first",
                            "targetId": "first-target",
                        },
                    ],
                ),
                (
                    "second.jsonl",
                    [
                        {"type": "session", "id": "session-second", "parentId": None},
                        {
                            "type": "context_edit",
                            "id": "second-edit",
                            "parentId": "session-second",
                            "targetId": "second-target",
                        },
                    ],
                ),
            ]
        )
        self.materialize_required_recovery()
        first = [
            json.loads(line)
            for line in (self.run_dir / "04-recovery-1.jsonl").read_text().splitlines()
        ]
        second = [
            json.loads(line)
            for line in (self.run_dir / "04-recovery-2.jsonl").read_text().splitlines()
        ]
        for staged, wrong in zip(second, first):
            staged["diagnostic"] = wrong["diagnostic"]
        self.write(
            "04-recovery-2.jsonl",
            "".join(json.dumps(row) + "\n" for row in second),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(f"RECOVERY_DIAGNOSTIC_MISMATCH: {self.paths[1]}", result.stderr)

    def test_diagnostic_boolean_number_substitutions_are_rejected(self):
        canonical_rows = self.scalar_diagnostic_rows()
        mutations = [
            ("true-to-one", ("toolResult", "isError"), 1),
            ("false-to-zero", ("results", 0, "isError"), 0),
        ]
        for label, path, replacement in mutations:
            with self.subTest(label=label):
                rows = json.loads(json.dumps(canonical_rows))
                message = rows[-1]["diagnostic"]["message"]
                target = message
                for component in path[:-1]:
                    target = target[component]
                target[path[-1]] = replacement
                self.write(
                    "04-recovery-1.jsonl",
                    "".join(json.dumps(row) + "\n" for row in rows),
                )
                result = self.run_validator()
                self.assertEqual(1, result.returncode, result.stderr)
                self.assertIn(
                    f"RECOVERY_DIAGNOSTIC_MISMATCH: {self.paths[0]}",
                    result.stderr,
                )

    def test_diagnostic_nested_number_string_substitution_is_rejected(self):
        rows = self.scalar_diagnostic_rows()
        rows[-1]["diagnostic"]["message"]["results"][0]["usage"]["output"] = "3"
        self.write(
            "04-recovery-1.jsonl",
            "".join(json.dumps(row) + "\n" for row in rows),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(f"RECOVERY_DIAGNOSTIC_MISMATCH: {self.paths[0]}", result.stderr)

    def test_recovery_diagnostic_comment_is_malformed_at_physical_line(self):
        self.scalar_diagnostic_rows()
        path = self.run_dir / "04-recovery-1.jsonl"
        lines = path.read_text().splitlines()
        path.write_text("\n".join([lines[0], "# injected", *lines[1:]]) + "\n")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("- JSONL: 04-recovery-1.jsonl:2: Expecting value", result.stderr)
        self.assertNotIn("RECOVERY_DIAGNOSTIC_MISMATCH", result.stderr)

    def test_diagnostic_comparison_ignores_object_order_and_json_whitespace(self):
        rows = self.scalar_diagnostic_rows()

        def reversed_objects(value):
            if isinstance(value, dict):
                return {
                    key: reversed_objects(child)
                    for key, child in reversed(list(value.items()))
                }
            if isinstance(value, list):
                return [reversed_objects(child) for child in value]
            return value

        self.write(
            "04-recovery-1.jsonl",
            "".join(
                json.dumps(reversed_objects(row), separators=(", ", ": ")) + "\n"
                for row in rows
            ),
        )
        self.assert_valid()

    def test_analyst_declared_trigger_is_preserved_and_requires_diagnostic(self):
        rows = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        rows[1][2] = "required"
        rows[1][4] = '["analyst:semantic replay"]'
        self.write(
            "03-recovery-decisions.tsv",
            "\n".join("\t".join(row) for row in rows) + "\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("RECOVERY_INDEX_MISMATCH", result.stderr)
        self.assertIn("MISSING: 04-recovery-1.jsonl", result.stderr)
        self.materialize_required_recovery()
        self.assert_valid()

    def finding_row(
        self,
        finding_id: str,
        kind: str,
        surface: str,
        supports: str = "[]",
        evidence: str = "05-timeline.jsonl:1",
    ) -> str:
        return (
            "\t".join(
                [
                    finding_id,
                    kind,
                    "medium",
                    surface,
                    f"Statement for {finding_id}",
                    evidence,
                    supports,
                    "-",
                ]
            )
            + "\n"
        )

    def test_required_optional_internal_rows_and_richer_kinds_are_asymmetric(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row("F-main", "observation", "required")
            + self.finding_row("F-detail", "corroborator", "optional")
            + self.finding_row("F-internal", "observation", "internal"),
        )
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- `F-main`: synthesis\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        self.assert_valid()
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("F-main: required but absent from REPORT.md", result.stderr)
        self.assertNotIn("F-detail: required", result.stderr)
        self.assertNotIn("F-internal: required", result.stderr)

    def test_multiple_rows_explicitly_support_one_synthesized_statement(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row("F-main", "finding", "required")
            + self.finding_row("F-observed", "observation", "internal", '["F-main"]')
            + self.finding_row(
                "F-corroborated", "corroborator", "optional", '["F-main"]'
            ),
        )
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- `F-main`: synthesized\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        self.assert_valid()

    def test_ledger_row_cannot_be_its_own_only_terminal_evidence(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row(
                "F-self", "finding", "required", evidence="07-findings.tsv:2"
            ),
        )
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- `F-self`: circular\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("FINDINGS_EVIDENCE_TERMINAL: F-self", result.stderr)

    def test_unsurfaced_internal_row_cannot_use_ledger_self_evidence(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row(
                "F-internal", "observation", "internal", evidence="07-findings.tsv:2"
            ),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("FINDINGS_EVIDENCE_TERMINAL: F-internal", result.stderr)

    def test_disconnected_metadata_only_support_component_is_rejected(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row(
                "F-island", "observation", "internal", evidence="segments.json:1"
            )
            + self.finding_row(
                "F-island-detail",
                "corroborator",
                "optional",
                '["F-island"]',
                evidence="07-findings.tsv:3",
            ),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(
            "FINDINGS_EVIDENCE_TERMINAL: F-island->F-island-detail",
            result.stderr,
        )

    def test_unsurfaced_internal_corroborator_chain_terminates_in_evidence(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row(
                "F-internal", "observation", "internal", evidence="07-findings.tsv:2"
            )
            + self.finding_row(
                "F-corroborator", "corroborator", "optional", '["F-internal"]'
            ),
        )
        self.assert_valid()

    def test_supported_chain_terminates_in_staged_evidence(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row(
                "F-main", "finding", "required", evidence="07-findings.tsv:2"
            )
            + self.finding_row("F-source", "observation", "internal", '["F-main"]'),
        )
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- `F-main`: supported\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        self.assert_valid()

    def test_support_rejects_missing_targets_and_cycles(self):
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row("F-one", "observation", "internal", '["F-two"]')
            + self.finding_row("F-two", "corroborator", "internal", '["F-one"]')
            + self.finding_row("F-three", "observation", "internal", '["F-missing"]'),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("FINDINGS_SUPPORT_CYCLE", result.stderr)
        self.assertIn("FINDINGS_SUPPORT_MISSING: F-three->F-missing", result.stderr)

    def test_duplicate_findings_heading_is_rejected_before_shadow_content(self):
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n\n"
            "### Key Findings & Contradictions\n- `F-shadow`: unsupported\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(
            "REPORT_FINDINGS_FORMAT: heading '### Key Findings & Contradictions': "
            "expected exactly once, found 2",
            result.stderr,
        )
        self.assertNotIn("F-shadow: absent from 07-findings.tsv", result.stderr)

    def test_duplicate_gaps_heading_is_rejected_before_shadow_content(self):
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n\n"
            "### Gaps in the Record\n- `G-shadow`: unsupported\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(
            "REPORT_FINDINGS_FORMAT: heading '### Gaps in the Record': "
            "expected exactly once, found 2",
            result.stderr,
        )
        self.assertNotIn("G-shadow: absent from 07-findings.tsv", result.stderr)

    def test_report_gap_id_must_resolve_and_use_gap_section(self):
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- `G-unknown`: missing\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("G-unknown: absent from 07-findings.tsv", result.stderr)

        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER + self.finding_row("G-known", "gap", "required"),
        )
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- `G-known`: missing source\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("REPORT_FINDING_SECTION: G-known", result.stderr)

        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- `G-known`: missing source\n",
        )
        self.assert_valid()

    def test_modern_detached_envelope_recovery_and_segmentation_use_envelope_identity(self):
        self.configure_sessions(
            [
                (
                    "modern.jsonl",
                    [
                        {"type": "session", "id": "envelope", "parentId": None},
                        {"type": "model_change", "id": "conversation", "parentId": None},
                        {
                            "type": "context_edit",
                            "id": "edit",
                            "parentId": "conversation",
                        },
                    ],
                )
            ]
        )
        decisions = list(
            csv.reader(
                (self.run_dir / "03-recovery-decisions.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        self.assertEqual("envelope", decisions[1][0])
        self.assertEqual("required", decisions[1][2])

        segment = json.loads((self.run_dir / "segments.json").read_text())["sessions"][0]
        self.assertEqual("envelope", segment["session_id"])
        self.assertEqual(
            {"envelope", "conversation", "edit"},
            set(segment["regions"][0]["entry_ids"]),
        )

        self.materialize_required_recovery()
        index = list(
            csv.reader(
                (self.run_dir / "04-recovery-index.tsv").read_text().splitlines(),
                delimiter="\t",
            )
        )
        self.assertEqual("envelope", index[1][1])
        self.assert_valid()

    def test_chronology_unknown_parent_cycle_and_contradictory_parentage_are_rejected(self):
        base = json.loads(
            (self.run_dir / "04-session-1.chrono.jsonl").read_text().splitlines()[-1]
        )

        unknown = dict(base, parent_id="missing")
        self.write("04-session-1.chrono.jsonl", json.dumps(unknown) + "\n")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("TOPOLOGY_UNKNOWN_PARENT", result.stderr)

        cycle_a = dict(base, id="cycle-a", parent_id="cycle-b", leaf_id="cycle-a")
        cycle_b = dict(base, id="cycle-b", parent_id="cycle-a", leaf_id="cycle-a")
        self.write(
            "04-session-1.chrono.jsonl",
            json.dumps(cycle_b) + "\n" + json.dumps(cycle_a) + "\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("TOPOLOGY_LAYOUT", result.stderr)
        self.assertIn("CYCLE", result.stderr)

        root = dict(base, id="root", parent_id=None, leaf_id="leaf")
        first = dict(base, id="leaf", parent_id="root", leaf_id="leaf")
        conflicting = dict(first, parent_id=None)
        self.write(
            "04-session-1.chrono.jsonl",
            "".join(json.dumps(row) + "\n" for row in (root, first, conflicting)),
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("TOPOLOGY_CONFLICT: 04-session-1.chrono.jsonl: leaf parent", result.stderr)

    def test_shared_ancestry_all_leaves_has_one_unique_coverage_obligation(self):
        self.configure_sessions(
            [
                (
                    "tree.jsonl",
                    [
                        {"type": "session", "id": "tree-root", "parentId": None},
                        {"type": "message", "id": "shared", "parentId": "tree-root"},
                        {"type": "message", "id": "leaf-a", "parentId": "shared"},
                        {"type": "message", "id": "leaf-b", "parentId": "shared"},
                    ],
                )
            ]
        )
        chronology = (self.run_dir / "04-session-1.chrono.jsonl").read_text()
        self.assertEqual(2, chronology.count('"id":"tree-root"'))
        self.assertEqual(2, chronology.count('"id":"shared"'))
        segments = {
            "sessions": [
                {
                    "session_id": "tree-root",
                    "disposition": "segmented",
                    "regions": [
                        {"id": "seg-shared", "entry_ids": ["tree-root", "shared"]},
                        {"id": "seg-leaves", "entry_ids": ["leaf-a", "leaf-b"]},
                    ],
                }
            ]
        }
        self.write("segments.json", json.dumps(segments) + "\n")
        self.write("segments.md", "# Segmentation\n- seg-shared\n- seg-leaves\n")
        self.assert_valid()

        main_line = self.run_tool(str(WALKER), self.paths[0])
        self.assertEqual(0, main_line.returncode, main_line.stderr)
        self.write("04-session-1.chrono.jsonl", main_line.stdout)
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(
            "TOPOLOGY_SOURCE_MISMATCH: 04-session-1.chrono.jsonl", result.stderr
        )

    def test_segmentation_rejects_missing_disposition_overlap_and_unknown_id(self):
        self.write(
            "segments.json",
            json.dumps(
                {
                    "sessions": [
                        {
                            "session_id": "session-one",
                            "regions": [
                                {
                                    "id": "seg-bad",
                                    "entry_ids": ["session-one", "unknown"],
                                },
                                {
                                    "id": "seg-other",
                                    "entry_ids": ["session-one"],
                                },
                            ],
                        }
                    ]
                }
            ),
        )
        self.write("segments.md", "# Segmentation\n- seg-bad\n- seg-other\n")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("SEGMENT_SESSION", result.stderr)

        document = json.loads((self.run_dir / "segments.json").read_text())
        document["sessions"][0]["disposition"] = "segmented"
        self.write("segments.json", json.dumps(document))
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("SEGMENT_UNKNOWN_ENTRY: session-one: unknown", result.stderr)
        self.assertIn("SEGMENT_OVERLAP: session-one: session-one", result.stderr)
        self.assertIn("SEGMENT_COVERAGE: session-one: missing=one-leaf", result.stderr)

    def test_single_region_requires_exactly_one_region(self):
        document = json.loads((self.run_dir / "segments.json").read_text())
        document["sessions"][0]["regions"].append(
            {"id": "seg-extra", "entry_ids": ["one-leaf"]}
        )
        self.write("segments.json", json.dumps(document))
        self.write("segments.md", "# Segmentation\n- seg-session-1\n- seg-extra\n")
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn(
            "SEGMENT_REGION_COUNT: session-one: disposition=single_region count=2",
            result.stderr,
        )

    def test_recovery_diagnostic_for_unrelated_session_is_rejected(self):
        self.write("04-recovery-1.jsonl", '{"id":"orphan","diagnostic":{}}\n')
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("ORPHAN_RECOVERY: 04-recovery-1.jsonl", result.stderr)

    def test_mixed_bare_and_numbered_citations_are_valid(self):
        mixed = "05-timeline.jsonl 05-timeline.jsonl:1"
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row("F-mixed", "observation", "internal", evidence=mixed),
        )
        self.write(
            "REPORT.md",
            f"# Report\nEvidence: `{mixed}`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.assert_valid()
        self.assertNotIn("Traceback", result.stderr)

    def test_mixed_bare_and_out_of_range_citations_fail_closed(self):
        mixed = "05-timeline.jsonl 05-timeline.jsonl:2"
        self.write(
            "07-findings.tsv",
            FINDINGS_HEADER
            + self.finding_row("F-mixed", "observation", "internal", evidence=mixed),
        )
        self.write(
            "REPORT.md",
            f"# Report\nEvidence: `{mixed}`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn(
            "CITATION_LINE: 07-findings.tsv:2: 05-timeline.jsonl:2 (lines=1)",
            result.stderr,
        )
        self.assertIn(
            "CITATION_LINE: REPORT.md: 05-timeline.jsonl:2 (lines=1)",
            result.stderr,
        )

    def test_citation_line_and_symlink_boundary_are_enforced(self):
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `05-timeline.jsonl:2`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("CITATION_LINE: REPORT.md: 05-timeline.jsonl:2", result.stderr)
        outside = self.root / "outside.tsv"
        outside.write_text("outside\n")
        (self.run_dir / "06-stat.tsv").unlink()
        (self.run_dir / "06-stat.tsv").symlink_to(outside)
        self.write(
            "REPORT.md",
            "# Report\nEvidence: `06-stat.tsv:1`.\n\n"
            "### Key Findings & Contradictions\n- No findings.\n\n"
            "### Gaps in the Record\n- No gaps.\n",
        )
        result = self.run_validator()
        self.assertEqual(1, result.returncode, result.stderr)
        self.assertIn("ARTIFACT_BOUNDARY: 06-stat.tsv", result.stderr)
        self.assertIn("CITATION_BOUNDARY: REPORT.md: 06-stat.tsv", result.stderr)

    def test_manifest_names_ratified_contract(self):
        manifest = json.loads(SCHEMA.read_text())
        self.assertEqual(3, manifest["schema_version"])
        self.assertEqual(1, manifest["selected_sessions"]["exclusion_schema_version"])
        self.assertEqual("03-recovery-decisions.tsv", manifest["recovery"]["decisions"])
        self.assertEqual("04-recovery-index.tsv", manifest["recovery"]["index"])
        self.assertEqual(
            ["required", "optional", "internal"],
            manifest["findings"]["report_surfaces"],
        )
        self.assertEqual("- No findings.", manifest["findings"]["no_findings_marker"])
        self.assertEqual("- No gaps.", manifest["findings"]["no_gaps_marker"])


if __name__ == "__main__":
    unittest.main()
