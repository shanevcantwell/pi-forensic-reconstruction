#!/usr/bin/env python3
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "walk_session.py"


class WalkSessionExecutionTests(unittest.TestCase):
    def run_case(self, rows, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "session.jsonl"
            path.write_text("".join(row if isinstance(row, str) else json.dumps(row) + "\n" for row in rows))
            return subprocess.run([sys.executable, str(SCRIPT), *args, str(path)], text=True, capture_output=True)

    def tree(self):
        return [
            {"type": "session", "id": "root", "parentId": None, "timestamp": "2026-01-01T00:00:00Z", "cwd": "/tmp/repo", "metadata": {"gitBranch": "recorded/main"}},
            {"type": "message", "id": "old", "parentId": "root", "timestamp": "2026-01-01T00:01:00Z", "message": {"role": "user", "content": [{"type": "text", "text": "old branch"}]}},
            {"type": "message", "id": "fork", "parentId": "root", "timestamp": "2026-01-01T00:02:00Z", "message": {"role": "assistant", "model": "model-x", "content": [{"type": "text", "text": "survivor"}]}},
        ]

    def parsed(self, result):
        return [json.loads(line) for line in result.stdout.splitlines()]

    def test_default_walks_last_appended_leaf_and_uses_only_recorded_branch(self):
        result = self.run_case(self.tree())
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            '{"id":"root","leaf_id":"fork","model":"unknown","parent_id":null,'
            '"session_git_branch":"recorded/main","summary":"session(version=?, cwd=/tmp/repo)",'
            '"timestamp":"2026-01-01T00:00:00Z","type":"session"}\n'
            '{"id":"fork","leaf_id":"fork","model":"model-x","parent_id":"root",'
            '"session_git_branch":"recorded/main","summary":"survivor",'
            '"timestamp":"2026-01-01T00:02:00Z","type":"message"}\n',
            result.stdout,
        )
        rows = self.parsed(result)
        self.assertEqual(["root", "fork"], [row["id"] for row in rows])
        self.assertEqual({"fork"}, {row["leaf_id"] for row in rows})
        self.assertEqual({"recorded/main"}, {row["session_git_branch"] for row in rows})
        self.assertEqual(
            {"timestamp", "id", "parent_id", "session_git_branch", "model", "type", "leaf_id", "summary"},
            set(rows[0]),
        )

    def test_leaf_walks_requested_path(self):
        result = self.run_case(self.tree(), "--leaf", "old")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(["root", "old"], [row["id"] for row in self.parsed(result)])

    def test_all_leaves_emits_separate_leaf_identities(self):
        result = self.run_case(self.tree(), "--all-leaves")
        self.assertEqual(0, result.returncode, result.stderr)
        rows = self.parsed(result)
        self.assertEqual([("root", "old"), ("old", "old"), ("root", "fork"), ("fork", "fork")],
                         [(row["id"], row["leaf_id"]) for row in rows])

    def test_missing_recorded_branch_is_unknown_not_current_checkout(self):
        rows = self.tree(); del rows[0]["metadata"]
        result = self.run_case(rows)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual({"unknown"}, {row["session_git_branch"] for row in self.parsed(result)})

    def test_diagnostic_preserves_context_edits_physical_lines_and_null_distinctions(self):
        replacement = {"role": "assistant", "content": [{"type": "text", "text": "retry\nexactly"}]}
        rows = [
            {"type": "session", "id": "root", "parentId": None},
            "\n",
            {"type": "context_edit", "id": "replace", "parentId": "root", "targetId": "failed", "replacement": replacement},
            "   \n",
            {"type": "context_edit", "id": "delete", "parentId": "replace", "targetId": None, "replacement": None},
            {"type": "context_edit", "id": "large", "parentId": "delete", "replacement": "x" * 1000},
            {"type": "context_edit", "id": "unspecified", "parentId": "large"},
        ]
        result = self.run_case(rows, "--diagnostic")
        self.assertEqual(0, result.returncode, result.stderr)
        by_id = {row["id"]: row["diagnostic"] for row in self.parsed(result)}
        self.assertEqual([1, 3, 5, 6, 7], [by_id[name]["sourceLine"] for name in ("root", "replace", "delete", "large", "unspecified")])
        compacted = by_id["replace"]["contextEdit"]
        self.assertEqual("failed", compacted["targetId"])
        self.assertEqual("object", compacted["replacement"]["type"])
        self.assertEqual("assistant", compacted["replacement"]["role"])
        self.assertEqual("retry\\nexactly", compacted["replacement"]["summary"])
        self.assertLessEqual(len(compacted["replacement"]["preview"]), 200)
        self.assertNotIn("content", compacted["replacement"])
        self.assertEqual(
            {"targetId": None, "replacement": None},
            by_id["delete"]["contextEdit"],
        )
        self.assertEqual(
            {"type": "string", "length": 1000, "preview": "x" * 200},
            by_id["large"]["contextEdit"]["replacement"],
        )
        self.assertNotIn("contextEdit", by_id["unspecified"])

    def test_diagnostic_preserves_usage_stop_error_and_call_result_linkage(self):
        rows = [
            {"type": "session", "id": "root", "parentId": None},
            {"type": "message", "id": "call", "parentId": "root", "message": {
                "role": "assistant",
                "content": [
                    {"type": "toolCall", "id": "call-1", "name": "bash", "arguments": {"command": "true"}},
                    {"type": "toolCall", "id": None, "arguments": {}},
                ],
                "usage": {"input": 11, "output": 7, "cacheRead": 101, "cacheWrite": 3, "totalTokens": 122, "cost": {"total": 1}},
                "stopReason": "error",
                "rawStopReason": None,
                "errorMessage": "context overflow",
            }},
            {"type": "message", "id": "result", "parentId": "call", "message": {
                "role": "toolResult", "toolCallId": "call-1", "toolName": "bash", "isError": False,
                "content": [{"type": "text", "text": "ok"}],
            }},
            {"type": "message", "id": "nulls", "parentId": "result", "message": {
                "role": "assistant", "content": [], "usage": None, "stopReason": None, "errorMessage": None,
            }},
        ]
        result = self.run_case(rows, "--diagnostic")
        self.assertEqual(0, result.returncode, result.stderr)
        by_id = {
            row["id"]: row["diagnostic"]["message"]
            for row in self.parsed(result)
            if "message" in row["diagnostic"]
        }
        self.assertEqual(
            {"input": 11, "output": 7, "cacheRead": 101, "cacheWrite": 3, "totalTokens": 122},
            by_id["call"]["usage"],
        )
        self.assertEqual("error", by_id["call"]["stopReason"])
        self.assertIsNone(by_id["call"]["rawStopReason"])
        self.assertEqual("context overflow", by_id["call"]["errorMessage"])
        self.assertEqual(
            [{"id": "call-1", "name": "bash"}, {"id": None}],
            by_id["call"]["toolCalls"],
        )
        self.assertEqual(
            {"toolCallId": "call-1", "toolName": "bash", "isError": False},
            by_id["result"]["toolResult"],
        )
        self.assertEqual(by_id["call"]["toolCalls"][0]["id"], by_id["result"]["toolResult"]["toolCallId"])
        self.assertEqual(
            {"role": "assistant", "usage": None, "stopReason": None, "errorMessage": None},
            by_id["nulls"],
        )
        self.assertNotIn("rawStopReason", by_id["nulls"])

    def test_diagnostic_keeps_result_envelopes_and_recursive_histories(self):
        nested_result = {
            "role": "toolResult", "toolCallId": "child-call", "toolName": "bash", "isError": True,
            "content": [{"type": "text", "text": "failed"}],
            "details": {"results": [{"agent": "deep", "messages": [{
                "role": "assistant", "content": [{"type": "text", "text": "deep retry"}],
                "usage": {"cacheRead": 55}, "stopReason": "length",
            }]}]},
        }
        rows = [
            {"type": "session", "id": "root", "parentId": None},
            {"type": "message", "id": "subagent-result", "parentId": "root", "message": {
                "role": "toolResult", "toolCallId": "outer-call", "toolName": "subagent", "isError": False,
                "content": [{"type": "text", "text": "child summary"}],
                "details": {"results": [
                    {
                        "agent": "worker", "model": "model-y", "status": "error",
                        "stopReason": "length", "errorMessage": None, "exitCode": 1,
                        "usage": {"input": 20, "output": 3, "cacheRead": 17},
                        "messages": [
                            {"role": "assistant", "content": [{"type": "toolCall", "id": "child-call", "name": "bash", "arguments": {}}]},
                            nested_result,
                        ],
                    },
                    {"agent": "no-history", "error": "E" * 1000},
                    {"agent": "empty", "errorMessage": None, "messages": []},
                ]},
            }},
        ]
        result = self.run_case(rows, "--diagnostic")
        self.assertEqual(0, result.returncode, result.stderr)
        output = self.parsed(result)
        self.assertEqual(["root", "subagent-result"], [row["id"] for row in output])
        results = output[1]["diagnostic"]["message"]["results"]
        self.assertEqual(
            {
                "resultIndex": 0, "agent": "worker", "model": "model-y", "status": "error",
                "stopReason": "length", "errorMessage": None, "exitCode": 1,
                "usage": {"input": 20, "output": 3, "cacheRead": 17},
            },
            {key: value for key, value in results[0].items() if key != "messages"},
        )
        embedded = results[0]["messages"]
        self.assertEqual(2, len(embedded))
        self.assertEqual(2, embedded[0]["sourceLine"])
        self.assertEqual("$.message.details.results[0].messages[0]", embedded[0]["sourcePath"])
        self.assertNotIn("id", embedded[0])
        self.assertNotIn("timestamp", embedded[0])
        self.assertEqual("toolCall(bash{})", embedded[0]["summary"])
        self.assertEqual([{"id": "child-call", "name": "bash"}], embedded[0]["message"]["toolCalls"])
        deep = embedded[1]["message"]["results"][0]["messages"]
        self.assertEqual("$.message.details.results[0].messages[1].details.results[0].messages[0]", deep[0]["sourcePath"])
        self.assertEqual(2, deep[0]["sourceLine"])
        self.assertEqual("deep retry", deep[0]["summary"])
        self.assertEqual({"cacheRead": 55}, deep[0]["message"]["usage"])
        self.assertEqual(1, results[1]["resultIndex"])
        self.assertEqual("E" * 500, results[1]["error"])
        self.assertNotIn("messages", results[1])
        self.assertEqual(
            {"resultIndex": 2, "agent": "empty", "errorMessage": None, "messages": []},
            results[2],
        )

    def test_all_leaves_retains_embedded_evidence_only_on_abandoned_leaf(self):
        rows = [
            {"type": "session", "id": "root", "parentId": None},
            {"type": "message", "id": "call", "parentId": "root", "message": {
                "role": "assistant", "content": [{"type": "toolCall", "id": "outer", "name": "subagent", "arguments": {}}],
            }},
            {"type": "message", "id": "abandoned", "parentId": "call", "message": {
                "role": "toolResult", "toolCallId": "outer", "toolName": "subagent", "isError": True,
                "content": [], "details": {"results": [{"agent": "worker", "messages": [
                    {
                        "role": "assistant",
                        "content": [{"type": "toolCall", "id": "child", "name": "bash", "arguments": {}}],
                        "usage": {"input": 9, "output": 2, "cacheRead": 88},
                    },
                    {"role": "toolResult", "toolCallId": "child", "toolName": "bash", "isError": True, "content": []},
                ]}]},
            }},
            {"type": "message", "id": "survivor", "parentId": "call", "message": {
                "role": "assistant", "content": [{"type": "text", "text": "continued elsewhere"}],
            }},
        ]
        result = self.run_case(rows, "--diagnostic", "--all-leaves")
        self.assertEqual(0, result.returncode, result.stderr)
        walked = self.parsed(result)
        abandoned = next(
            row for row in walked
            if row["id"] == "abandoned" and row["leaf_id"] == "abandoned"
        )
        messages = abandoned["diagnostic"]["message"]["results"][0]["messages"]
        self.assertEqual({"input": 9, "output": 2, "cacheRead": 88}, messages[0]["message"]["usage"])
        self.assertEqual([{"id": "child", "name": "bash"}], messages[0]["message"]["toolCalls"])
        self.assertEqual(
            {"toolCallId": "child", "toolName": "bash", "isError": True},
            messages[1]["message"]["toolResult"],
        )
        self.assertEqual(3, messages[0]["sourceLine"])
        self.assertEqual("$.message.details.results[0].messages[0]", messages[0]["sourcePath"])
        survivor_path = [row for row in walked if row["leaf_id"] == "survivor"]
        self.assertEqual(["root", "call", "survivor"], [row["id"] for row in survivor_path])
        for row in survivor_path:
            self.assertNotIn("results", row["diagnostic"].get("message", {}))

    def test_diagnostic_preserves_compact_custom_subagent_failure_rows(self):
        rows = [
            {"type": "session", "id": "root", "parentId": None},
            {"type": "custom", "customType": "subagents:record", "id": "failure", "parentId": "root", "data": {
                "id": "f9b4aa80-c262-4c8", "type": "worker", "status": "error",
                "error": "Context size has been exceeded.", "result": "x" * 5000,
            }},
            {"type": "custom", "customType": "subagents:record", "id": "nulls", "parentId": "failure", "data": {
                "id": None, "status": None, "error": None,
            }},
            {"type": "custom", "customType": "subagents:record", "id": "missing", "parentId": "nulls", "data": {}},
        ]
        result = self.run_case(rows, "--diagnostic")
        self.assertEqual(0, result.returncode, result.stderr)
        by_id = {row["id"]: row["diagnostic"]["custom"] for row in self.parsed(result) if "custom" in row["diagnostic"]}
        self.assertEqual(
            {
                "customType": "subagents:record",
                "data": {
                    "id": "f9b4aa80-c262-4c8", "type": "worker", "status": "error",
                    "error": "Context size has been exceeded.",
                },
            },
            by_id["failure"],
        )
        self.assertNotIn("result", by_id["failure"]["data"])
        self.assertEqual(
            {"id": None, "status": None, "error": None}, by_id["nulls"]["data"]
        )
        self.assertEqual({}, by_id["missing"]["data"])

    def test_diagnostic_rejects_excessive_depth_and_variable_nodes(self):
        nested = {"role": "assistant", "content": []}
        for _ in range(33):
            nested = {
                "role": "toolResult", "content": [],
                "details": {"results": [{"messages": [nested]}]},
            }
        cases = {
            "depth": (
                [{"type": "session", "id": "root", "parentId": None},
                 {"type": "message", "id": "deep", "parentId": "root", "message": nested}],
                "ERROR DIAGNOSTIC_DEPTH_LIMIT",
                None,
            ),
            "embedded-messages": (
                [{"type": "session", "id": "root", "parentId": None},
                 {"type": "message", "id": "many", "parentId": "root", "message": {
                     "role": "toolResult", "content": [],
                     "details": {"results": [{"messages": [
                         {"role": "user", "content": []} for _ in range(5001)
                     ]}]},
                 }}],
                "ERROR DIAGNOSTIC_NODE_LIMIT",
                "kind=embeddedMessage",
            ),
            "tool-calls": (
                [{"type": "session", "id": "root", "parentId": None},
                 {"type": "message", "id": "calls", "parentId": "root", "message": {
                     "role": "assistant", "content": [
                         {"type": "toolCall", "id": str(index), "name": "bash", "arguments": {}}
                         for index in range(5001)
                     ],
                 }}],
                "ERROR DIAGNOSTIC_NODE_LIMIT",
                "kind=toolCall",
            ),
            "empty-results": (
                [{"type": "session", "id": "root", "parentId": None},
                 {"type": "message", "id": "results", "parentId": "root", "message": {
                     "role": "toolResult", "content": [],
                     "details": {"results": [{} for _ in range(5001)]},
                 }}],
                "ERROR DIAGNOSTIC_NODE_LIMIT",
                "kind=result",
            ),
        }
        for name, (case_rows, error, kind) in cases.items():
            with self.subTest(name=name):
                result = self.run_case(case_rows, "--diagnostic")
                self.assertNotEqual(0, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertTrue(result.stderr.startswith(error), result.stderr)
                if kind:
                    self.assertIn(kind, result.stderr)

    def test_diagnostic_combines_with_default_leaf_and_all_leaves_selection(self):
        cases = [
            (("--diagnostic",), ["root", "fork"]),
            (("--diagnostic", "--leaf", "old"), ["root", "old"]),
            (("--diagnostic", "--all-leaves"), ["root", "old", "root", "fork"]),
        ]
        for args, expected_ids in cases:
            with self.subTest(args=args):
                diagnostic = self.run_case(self.tree(), *args)
                self.assertEqual(0, diagnostic.returncode, diagnostic.stderr)
                rows = self.parsed(diagnostic)
                self.assertEqual(expected_ids, [row["id"] for row in rows])
                self.assertTrue(all("diagnostic" in row for row in rows))
                plain_args = tuple(arg for arg in args if arg != "--diagnostic")
                plain = self.run_case(self.tree(), *plain_args)
                self.assertEqual(
                    self.parsed(plain),
                    [{key: value for key, value in row.items() if key != "diagnostic"} for row in rows],
                )

    def test_deep_valid_json_uses_controlled_line_numbered_error(self):
        deep_json = (
            '{"type":"session","id":"deep","parentId":null,"payload":'
            + "[" * 20000 + "0" + "]" * 20000 + "}\n"
        )
        result = self.run_case(["\n", deep_json])
        self.assertNotEqual(0, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn("ERROR MALFORMED_JSON line=2: nesting exceeds parser limit", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_legacy_single_conversation_tree_keeps_root_compatibility_identity(self):
        rows = [
            {"type": "model_change", "id": "conversation", "parentId": None},
            {"type": "message", "id": "leaf", "parentId": "conversation"},
        ]
        result = self.run_case(rows, "--all-leaves")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [("conversation", None, "leaf"), ("leaf", "conversation", "leaf")],
            [
                (row["id"], row["parent_id"], row["leaf_id"])
                for row in self.parsed(result)
            ],
        )

    def test_modern_detached_session_envelope_preserves_both_identities(self):
        rows = [
            {"type": "session", "id": "envelope", "parentId": None},
            {"type": "model_change", "id": "conversation", "parentId": None},
            {"type": "message", "id": "leaf", "parentId": "conversation"},
        ]
        result = self.run_case(rows, "--all-leaves")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [
                ("envelope", None, "envelope"),
                ("conversation", None, "leaf"),
                ("leaf", "conversation", "leaf"),
            ],
            [
                (row["id"], row["parent_id"], row["leaf_id"])
                for row in self.parsed(result)
            ],
        )

    def test_invalid_forests_envelopes_and_multiple_conversation_roots_fail_closed(self):
        cases = {
            "multiple-conversation-roots": [
                {"type": "session", "id": "envelope", "parentId": None},
                {"type": "model_change", "id": "conversation-a", "parentId": None},
                {"type": "message", "id": "conversation-b", "parentId": None},
            ],
            "extra-detached-non-session-root": [
                {"type": "model_change", "id": "conversation", "parentId": None},
                {"type": "message", "id": "extra", "parentId": None},
            ],
            "envelope-with-children": [
                {"type": "session", "id": "envelope", "parentId": None},
                {"type": "message", "id": "envelope-child", "parentId": "envelope"},
                {"type": "model_change", "id": "conversation", "parentId": None},
            ],
            "multiple-envelopes": [
                {"type": "session", "id": "envelope", "parentId": None},
                {"type": "model_change", "id": "conversation", "parentId": None},
                {"type": "session", "id": "second-envelope", "parentId": "conversation"},
            ],
        }
        for name, rows in cases.items():
            with self.subTest(name=name):
                result = self.run_case(rows, "--all-leaves")
                self.assertNotEqual(0, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertIn("ERROR SESSION_LAYOUT", result.stderr)

    def test_corruption_fails_nonzero_and_emits_no_chronology(self):
        cases = {
            "malformed": self.tree() + ["{not json\n"],
            "duplicate": self.tree() + [{"type": "message", "id": "old", "parentId": "root"}],
            "missing-parent": [{"type": "message", "id": "x", "parentId": "missing"}],
            "cycle": [{"type": "message", "id": "a", "parentId": "b"}, {"type": "message", "id": "b", "parentId": "a"}],
            "invalid-timestamp": self.tree() + [{"type": "message", "id": "bad-time", "parentId": "fork", "timestamp": "yesterday"}],
            "space-separated-timestamp": self.tree() + [{"type": "message", "id": "bad-space-time", "parentId": "fork", "timestamp": "2026-01-01 00:03:00Z"}],
        }
        for name, rows in cases.items():
            with self.subTest(name=name):
                result = self.run_case(rows, "--all-leaves")
                self.assertNotEqual(0, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertIn("ERROR", result.stderr)


if __name__ == "__main__":
    unittest.main()
