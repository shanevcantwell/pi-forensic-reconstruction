from __future__ import annotations

from dataclasses import FrozenInstanceError, asdict, replace
import json
from pathlib import Path
import sys
import tempfile
import unittest

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from context_inventory.model import build_inventory, digest
from context_inventory.sources import load_source


def call(tool_name, call_id, **arguments):
    return {"type": "toolCall", "name": tool_name, "id": call_id, "arguments": arguments}


def message(role, content=None, **fields):
    return {"type": "message", "message": {"role": role, "content": content, **fields}}


def reply(name, call_id, content, **fields):
    return message("toolResult", [{"type": "text", "text": content}],
                   toolName=name, toolCallId=call_id, **fields)


def notice(agent_id="child", call_id="call", status="completed", *,
           header_status="Done", output_file="/tmp/output", **changes):
    header = ["<task-notification>", f"<task-id>{agent_id}</task-id>"]
    if call_id is not None:
        header.append(f"<tool-use-id>{call_id}</tool-use-id>")
    if output_file is not None:
        header.append(f"<output-file>{output_file}</output-file>")
    header.extend([f"<status>{header_status}</status>",
                   "<summary>Synthetic child preview</summary>", "</task-notification>"])
    details = {"id": agent_id, "status": status, "resultPreview": "Synthetic child preview"}
    if output_file is not None:
        details["outputFile"] = output_file
    row = {
        "type": "custom_message", "customType": "subagent-notification", "display": True,
        "content": "\n".join(header),
        "details": details,
    }
    row.update(changes)
    return row


class InteractionSourceTests(unittest.TestCase):
    """Exercise observed protocols through frozen bytes and the canonical walker."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.path = Path(self.temporary.name) / "session.jsonl"

    def tearDown(self):
        self.temporary.cleanup()

    def load(self, rows, *, blank_before=(), leaf=None):
        entries = [{"type": "session", "id": "root", "parentId": None}]
        for index, row in enumerate(rows, 1):
            entries.append({"id": f"e{index}", "parentId": entries[-1]["id"], **row})
        lines = []
        for index, row in enumerate(entries):
            if index in blank_before:
                lines.append("")
            lines.append(json.dumps(row, ensure_ascii=False))
        self.path.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
        return load_source(self.path, str(self.path), leaf)

    def test_multicall_requests_keep_block_and_physical_pointers_without_prompts(self):
        source = self.load([message("assistant", [
            {"type": "thinking", "thinking": "omitted reasoning"},
            call("Agent", "first", prompt="SYNTHETIC-REDACTED-PROMPT", run_in_background=True, name="first-child"),
            call("Agent", "second", prompt="SYNTHETIC-REDACTED-PROMPT", run_in_background=False, resume="existing"),
            call("get_subagent_result", "get", agent_id="first-child"),
            call("steer_subagent", "steer", agent_id="existing", message="SYNTHETIC-REDACTED-STEER"),
        ])], blank_before=(1,))
        self.assertEqual([1, 2, 3, 4], [e.block_index for e in source.events])
        self.assertEqual({3}, {e.source_line for e in source.events})
        self.assertEqual(["dispatch", "dispatch", "retrieve", "steer"],
                         [e.payload["operation"] for e in source.events])
        self.assertIs(source.events[0].payload["background_requested"], True)
        self.assertIs(source.events[1].payload["background_requested"], False)
        self.assertEqual("existing", source.events[1].payload["resume_target"])
        self.assertEqual("first-child", source.events[2].payload["agent_reference"])
        self.assertNotIn("SYNTHETIC-REDACTED", json.dumps([asdict(e) for e in source.events]))
        with self.assertRaises(FrozenInstanceError):
            source.events[0].source_line = 1

    def test_query_replies_and_callless_resume_have_no_execution_generation_key(self):
        source = self.load([
            message("user", "@child continue"),
            notice(call_id=None),
            message("assistant", [call("get_subagent_result", "query", agent_id="child")]),
            reply("get_subagent_result", "query", "Agent: child\nType: worker | Status: completed | Tool uses: 1"),
            message("assistant", [call("steer_subagent", "steer", agent_id="child", message="continue")]),
            reply("steer_subagent", "steer", "Steering message sent to agent child. The agent will process it after its current tool execution."),
        ])
        events = source.events
        self.assertEqual([], [e for e in events if e.payload.get("operation") == "dispatch"])
        notification = next(e for e in events if e.kind == "notification")
        self.assertIsNone(notification.payload["dispatch_call_id"])
        replies = [e for e in events if e.kind == "tool_reply"]
        self.assertEqual(["status", "steer_ack"], [e.payload["reply_kind"] for e in replies])
        self.assertEqual(["query", "steer"], [e.payload["call_id"] for e in replies])
        self.assertEqual(["child", "child"], [e.payload["agent_id"] for e in replies])
        for event in replies:
            self.assertEqual([], event.payload["flags"])
            self.assertNotIn("dispatch_call_id", event.payload)
            self.assertNotIn("generation_id", event.payload)

    def test_background_ack_is_distinct_from_completion_and_resume_reuses_child(self):
        source = self.load([
            reply("Agent", "initial", "Agent started in background.\nAgent ID: child\nType: worker",
                  details={"agentId": "child", "status": "background"}, isError=False),
            reply("Agent", "resume", "Agent resumed in background.\nAgent ID: child\nType: worker",
                  details={"agentId": "child", "status": "background"}, isError=False),
        ])
        self.assertEqual(["initial", "resume"], [e.payload["call_id"] for e in source.events])
        for event in source.events:
            self.assertEqual("background_ack", event.payload["reply_kind"])
            self.assertEqual("background", event.payload["reported_status"])
            self.assertEqual("child", event.payload["agent_id"])
            self.assertEqual([], event.payload["flags"])

    def test_structured_ack_and_observed_text_fallback_are_supported(self):
        source = self.load([
            reply("Agent", "structured", "other recorded text",
                  details={"agentId": "child", "status": "background"}),
            reply("Agent", "text", "Agent started in background.\nAgent ID: child\n"),
        ])
        self.assertEqual(["agent.details", "agent.ack-text"],
                         [e.payload["protocol"] for e in source.events])
        self.assertTrue(all(e.payload["reply_kind"] == "background_ack" for e in source.events))

    def test_conflicting_ack_ids_and_statuses_do_not_choose_a_winner(self):
        source = self.load([
            reply("Agent", "id-conflict", "Agent started in background.\nAgent ID: text-child\n",
                  details={"agentId": "structured-child", "status": "background"}),
            reply("Agent", "status-conflict", "Agent started in background.\nAgent ID: child\n",
                  details={"agentId": "child", "status": "completed"}),
            reply("Agent", "error-conflict", "Agent started in background.\nAgent ID: child\n",
                  details={"agentId": "child", "status": "background"}, isError=True),
        ])
        self.assertIsNone(source.events[0].payload["agent_id"])
        self.assertIn("CONFLICTING_AGENT_ID", source.events[0].payload["flags"])
        self.assertIsNone(source.events[1].payload["reported_status"])
        self.assertIn("CONFLICTING_STATUS", source.events[1].payload["flags"])
        self.assertIn("CONFLICTING_ERROR_STATUS", source.events[2].payload["flags"])
        self.assertTrue(all(e.payload["reply_kind"] == "unclassified" for e in source.events))

    def test_observed_rejections_do_not_require_is_error_true(self):
        source = self.load([
            reply("Agent", "sync", "Top-level subagents must run in the background; reissue with run_in_background: true.", isError=True),
            reply("Agent", "scope", 'Model not in scope: "provider/model".\nAdditional detail.', isError=False),
            reply("Agent", "unknown", "Something failed", isError=True),
        ])
        self.assertEqual(["rejected", "rejected", "unclassified"],
                         [e.payload["reply_kind"] for e in source.events])
        self.assertFalse(source.events[1].payload["is_error"])
        self.assertTrue(all(e.payload["agent_id"] is None for e in source.events))

    def test_retrieval_header_is_a_separate_recorded_status_not_dispatch_ack(self):
        source = self.load([
            reply("get_subagent_result", "get", "Agent: child\nType: worker | Status: completed | Tool uses: 3\n\nSYNTHETIC-REDACTED-FULL-RESULT"),
            reply("get_subagent_result", "pending", "Agent: child\nType: worker | Status: running | Tool uses: 2\n\nSYNTHETIC-REDACTED-RESULT"),
        ])
        self.assertEqual(["completed", "running"], [e.payload["reported_status"] for e in source.events])
        self.assertTrue(all(e.payload["reply_kind"] == "status" for e in source.events))
        self.assertEqual("child", source.events[0].payload["agent_id"])
        self.assertNotIn("SYNTHETIC-REDACTED", json.dumps([asdict(e) for e in source.events]))

    def test_retrieval_terminal_status_notes_remain_part_of_the_anchored_header(self):
        cases = (
            ("stopped", "STOPPED BY THE USER before completion — output is partial; the task was NOT finished"),
            ("steered", "wrapped up at the turn limit — output may be partial"),
            ("aborted", "aborted — hit the turn limit before completion; output may be incomplete"),
        )
        for status, note in cases:
            with self.subTest(status=status):
                text = f"Agent: child\nType: worker | Status: {status} ({note}) | Tool uses: 2\n\nSYNTHETIC-REDACTED-RESULT"
                payload = self.load([reply("get_subagent_result", "get", text)]).events[0].payload
                self.assertEqual("status", payload["reply_kind"])
                self.assertEqual(status, payload["reported_status"])
                self.assertEqual(status, payload["raw_reported_status"])
                self.assertEqual("child", payload["agent_id"])
                self.assertEqual([], payload["flags"])
                self.assertNotIn("SYNTHETIC-REDACTED", json.dumps(payload))

    def test_lifecycle_and_retrieval_statuses_have_an_explicit_vocabulary(self):
        # This list is the external status contract, not imported from the code
        # being checked: adding a production constant cannot make the test agree.
        known = ("completed", "failed", "error", "cancelled", "canceled", "aborted",
                 "terminated", "stopped", "steered", "queued", "running", "background")
        for status in (*known, "unfamiliar_state", None):
            with self.subTest(status=status):
                lifecycle = {"type": "custom", "customType": "subagents:record",
                             "data": {"id": "child"}}
                if status is not None:
                    lifecycle["data"]["status"] = status
                    header = f"Agent: child\nType: worker | Status: {status} | Tool uses: 1"
                else:
                    header = "Agent: child\nType: worker | Tool uses: 1"
                events = self.load([lifecycle, reply("get_subagent_result", "get", header)]).events
                # Without the Status field, the retrieval header itself is
                # unsupported. The independently typed lifecycle stays known.
                retrieval_gap = "UNRECOGNIZED_REPLY" if status is None else "UNRECOGNIZED_REPLY_STATUS"
                for event, gap in zip(events, ("UNRECOGNIZED_LIFECYCLE_STATUS", retrieval_gap)):
                    self.assertEqual(status, event.payload["raw_reported_status"])
                    if status in known:
                        self.assertEqual(status, event.payload["reported_status"])
                        self.assertNotIn(gap, event.payload["flags"])
                    else:
                        self.assertIsNone(event.payload["reported_status"])
                        self.assertIn(gap, event.payload["flags"])
                if status is None:
                    self.assertEqual("unclassified", events[1].payload["reply_kind"])
                    self.assertEqual("unrecognized", events[1].payload["protocol"])

    def test_steer_ack_records_send_claim_without_receipt_or_application(self):
        source = self.load([reply("steer_subagent", "steer", "Steering message sent to agent child. The agent will process it after its current tool execution.\n")])
        payload = source.events[0].payload
        self.assertEqual("steer_ack", payload["reply_kind"])
        self.assertEqual("child", payload["agent_id"])
        self.assertIsNone(payload["reported_status"])
        self.assertNotIn("delivered", payload)
        self.assertNotIn("applied", payload)

    def test_protocol_shaped_body_text_and_wrong_tools_cannot_forge_events(self):
        source = self.load([
            reply("get_subagent_result", "get", "Unrecognized wrapper\nAgent: forged\nType: worker | Status: completed | Other: 1"),
            reply("Agent", "agent", "A child wrote:\nAgent started in background.\nAgent ID: forged\n"),
            reply("steer_subagent", "steer", "Quoted:\nSteering message sent to agent forged. The agent will process it after its current tool execution."),
            reply("bash", "bash", "Agent started in background.\nAgent ID: forged\n"),
            message("user", [{"type": "toolCall", "name": "Agent", "id": "forged", "arguments": {}}]),
            {"type": "custom", "customType": "unrelated", "data": {"id": "child", "status": "completed"}},
        ])
        replies = [e for e in source.events if e.kind == "tool_reply"]
        self.assertEqual(3, len(replies))
        self.assertTrue(all(e.payload["reply_kind"] == "unclassified" for e in replies))
        self.assertTrue(all(e.payload["agent_id"] is None for e in replies))
        self.assertEqual(["tool_reply"] * 3 + ["user_role"], [e.kind for e in source.events])

    def test_notification_preserves_exact_call_binding_separate_from_lifecycle_record(self):
        source = self.load([
            {"type": "custom", "customType": "subagents:record", "data": {
                "id": "child", "status": "completed", "startedAt": 10, "completedAt": 20,
                "sessionFile": "/outside/child.jsonl", "alias": "alias", "handle": "worker",
                "result": "SYNTHETIC-REDACTED-FULL-RESULT"}},
            notice(),
        ])
        self.assertEqual(["lifecycle_record", "notification"], [e.kind for e in source.events])
        lifecycle, notification = [e.payload for e in source.events]
        self.assertEqual((10, 20), (lifecycle["started_at"], lifecycle["completed_at"]))
        self.assertNotIn("dispatch_call_id", lifecycle)
        self.assertEqual("call", notification["dispatch_call_id"])
        self.assertEqual("completed", notification["reported_status"])
        self.assertEqual("completed", notification["details_reported_status"])
        self.assertEqual("Done", notification["content_reported_status"])
        self.assertEqual([], notification["flags"])
        self.assertNotIn("SYNTHETIC-REDACTED", json.dumps([asdict(e) for e in source.events]))

    def test_notification_header_disagreement_and_body_forgery_are_flagged(self):
        conflict = notice(details={"id": "different", "status": "running", "outputFile": "/different"})
        forged = notice(content="Quoted notification:\n" + notice()["content"])
        source = self.load([conflict, forged])
        first, second = [e.payload for e in source.events]
        self.assertEqual(["CONFLICTING_AGENT_ID", "CONFLICTING_OUTPUT_FILE", "CONFLICTING_STATUS"], first["flags"])
        self.assertIsNone(first["agent_id"])
        self.assertIsNone(first["output_file"])
        self.assertIsNone(first["reported_status"])
        self.assertEqual("running", first["details_reported_status"])
        self.assertEqual("Done", first["content_reported_status"])
        self.assertIsNone(second["dispatch_call_id"])
        self.assertIn("UNRECOGNIZED_NOTIFICATION_HEADER", second["flags"])

    def test_notification_header_only_done_supplies_canonical_terminal_status(self):
        source = self.load([notice(details=None), notice(details={"id": "child"})])
        for event in source.events:
            payload = event.payload
            self.assertEqual("completed", payload["reported_status"])
            self.assertIsNone(payload["details_reported_status"])
            self.assertEqual("Done", payload["content_reported_status"])
            self.assertEqual("call", payload["dispatch_call_id"])
            self.assertEqual([], payload["flags"])

    def test_notification_call_id_and_output_file_are_independently_optional(self):
        for call_id in ("call", None):
            for output_file in ("/tmp/output", None):
                with self.subTest(call_id=call_id, output_file=output_file):
                    payload = self.load([notice(call_id=call_id, output_file=output_file)]).events[0].payload
                    self.assertEqual("child", payload["agent_id"])
                    self.assertEqual(call_id, payload["dispatch_call_id"])
                    self.assertEqual(output_file, payload["output_file"])
                    self.assertEqual("completed", payload["reported_status"])
                    self.assertEqual("task-notification.header", payload["protocol"])
                    self.assertEqual([], payload["flags"])

    def test_optional_fields_do_not_relax_required_notification_fields_or_header_order(self):
        minimal = notice(call_id=None, output_file=None)["content"]
        full = notice()["content"]
        malformed = (
            minimal.replace("<task-id>child</task-id>\n", ""),
            minimal.replace("<status>Done</status>\n", ""),
            minimal.replace("<task-id>child</task-id>\n<status>Done</status>",
                            "<status>Done</status>\n<task-id>child</task-id>"),
            full.replace("<tool-use-id>call</tool-use-id>\n<output-file>/tmp/output</output-file>",
                         "<output-file>/tmp/output</output-file>\n<tool-use-id>call</tool-use-id>"),
        )
        for index, content in enumerate(malformed):
            with self.subTest(shape=index):
                payload = self.load([notice(content=content)]).events[0].payload
                self.assertEqual("unrecognized", payload["protocol"])
                self.assertIsNone(payload["dispatch_call_id"])
                self.assertIn("UNRECOGNIZED_NOTIFICATION_HEADER", payload["flags"])

    def test_notification_labels_map_explicitly_and_retain_both_raw_statuses(self):
        cases = (
            ("Done", "completed"),
            ("Stopped", "stopped"),
            ("Wrapped up (turn limit)", "steered"),
            ("Aborted (max turns exceeded)", "aborted"),
            ("Error: fixture failure", "error"),
            ("Error: fixture failure\nretry could not finish", "error"),
        )
        for label, canonical in cases:
            for details_status in (canonical, None):
                with self.subTest(label=label, details_status=details_status):
                    row = notice(status=details_status, header_status=label)
                    if details_status is None:
                        # This axis is absent; an explicit null is unsupported
                        # and covered separately below.
                        row["details"].pop("status")
                    payload = self.load([row]).events[0].payload
                    self.assertEqual(canonical, payload["reported_status"])
                    self.assertEqual(details_status, payload["details_reported_status"])
                    self.assertEqual(label, payload["content_reported_status"])
                    self.assertEqual([], payload["flags"])

    def test_unknown_notification_header_status_is_preserved_without_interpretation(self):
        for label, details_status in (("New-state", None), ("New-state", "completed"),
                                      ("Done", "unfamiliar_state"), ("Done", None),
                                      ("Quoted Error: failure", None)):
            with self.subTest(label=label, details_status=details_status):
                payload = self.load([notice(status=details_status, header_status=label)]).events[0].payload
                self.assertIsNone(payload["reported_status"])
                self.assertEqual(details_status, payload["details_reported_status"])
                self.assertEqual(label, payload["content_reported_status"])
                self.assertIn("UNRECOGNIZED_NOTIFICATION_STATUS", payload["flags"])

    def test_user_role_is_text_fingerprint_and_marker_only_without_human_inference(self):
        source = self.load([
            message("user", "continue."),
            message("user", [{"type": "text", "text": "<skill name='x'>"},
                             {"type": "image", "data": "SYNTHETIC-REDACTED-IMAGE"},
                             {"type": "text", "text": "SYNTHETIC-REDACTED-SKILL.md"}]),
        ])
        first, second = [e.payload for e in source.events]
        self.assertEqual(digest(b"continue."), first["text_sha256"])
        self.assertEqual(9, first["text_length"])
        self.assertFalse(first["has_skill_marker"])
        self.assertTrue(second["has_skill_marker"])
        self.assertEqual(len("<skill name='x'>\nSYNTHETIC-REDACTED-SKILL.md"), second["text_length"])
        self.assertNotIn("human", json.dumps([asdict(e) for e in source.events]))
        self.assertNotIn("SYNTHETIC-REDACTED", json.dumps([asdict(e) for e in source.events]))

    def test_context_edits_report_presence_without_applying_or_inventing_runtime(self):
        source = self.load([
            message("assistant", [], stopReason="error"),
            {"type": "context_edit", "targetId": "e1", "replacement": None},
            {"type": "recovery_rewrite"},
            {"type": "compaction"},
            {"type": "branch_summary"},
        ])
        self.assertEqual(5, len(source.entries) - 1)
        self.assertEqual(["context_transform"] * 4, [e.kind for e in source.events])
        self.assertEqual("e1", source.events[0].payload["target_entry_id"])
        self.assertTrue(source.events[0].payload["replacement_present"])
        self.assertFalse(source.events[1].payload["replacement_present"])
        self.assertTrue(source.entries[1].response_candidate)

    def test_events_remain_derived_and_do_not_change_existing_inventory_serialization(self):
        source = self.load([message("user", "input"), message("assistant", [call("Agent", "call")]), notice()])
        self.assertTrue(source.events)
        self.assertEqual(build_inventory([replace(source, events=())]), build_inventory([source]))

    def test_episode_corroboration_keeps_outer_timestamps_and_recorded_duration(self):
        request = message("assistant", [call("Agent", "call", resume="child")], timestamp=999)
        request["timestamp"] = "2026-11-18T09:58:10.304Z"
        notification = notice(details={"id": "child", "status": "completed",
                                       "outputFile": "/tmp/output", "durationMs": 323982})
        notification["timestamp"] = "2026-11-18T10:03:34.517Z"
        source = self.load([request, notification])
        self.assertEqual("2026-11-18T09:58:10.304Z",
                         source.events[0].payload["recorded_timestamp"])
        self.assertEqual("2026-11-18T10:03:34.517Z",
                         source.events[1].payload["recorded_timestamp"])
        self.assertEqual(323982, source.events[1].payload["duration_ms"])

    def test_optional_malformed_protocol_fields_do_not_crash_valid_raw_inventory(self):
        source = self.load([
            message("assistant", [call("Agent", "bad", run_in_background=1, resume=False, name=[])]),
            reply("Agent", None, "Unknown", details={"agentId": [], "status": 42}, isError="false"),
            {"type": "custom", "customType": "subagents:record", "data": {"startedAt": True}},
            notice(display="true", details=None),
        ])
        request, result, lifecycle, notification = [e.payload for e in source.events]
        self.assertIsNone(request["background_requested"])
        self.assertIsNone(request["resume_target"])
        self.assertIsNone(request["requested_name"])
        self.assertIsNone(result["is_error"])
        self.assertIn("MISSING_CALL_ID", result["flags"])
        self.assertIsNone(lifecycle["started_at"])
        self.assertIsNone(notification["display"])


if __name__ == "__main__":
    unittest.main()
