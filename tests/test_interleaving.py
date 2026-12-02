"""Behavioral checks for branch-scoped, recorded subagent episode analysis."""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from context_inventory.interleaving import INTERLEAVING_SCHEMA_VERSION, analyze
from context_inventory import bundle
from context_inventory.sources import load_source


def tool_call(name, call_id, **arguments):
    return {"type": "toolCall", "name": name, "id": call_id, "arguments": arguments}


def request(name, call_id, **arguments):
    return {"type": "message", "message": {"role": "assistant", "content": [tool_call(name, call_id, **arguments)]}}


def reply(name, call_id, text, **fields):
    return {"type": "message", "message": {"role": "toolResult", "toolName": name,
            "toolCallId": call_id, "content": [{"type": "text", "text": text}], **fields}}


def ack(call_id, agent_id="child"):
    return reply("Agent", call_id, f"Agent started in background.\nAgent ID: {agent_id}\n",
                 details={"agentId": agent_id, "status": "background"}, isError=False)


def user(text="A recorded user-role intervention."):
    return {"type": "message", "message": {"role": "user", "content": text}}


def record(agent_id="child", status="completed", **data):
    return {"type": "custom", "customType": "subagents:record",
            "data": {"id": agent_id, "status": status, **data}}


def notification(call_id, agent_id="child", status="completed", duration_ms=None, *,
                 header_status=None, output_file="/unavailable/result.txt"):
    if header_status is None:
        header_status = "Done" if status == "completed" else status
    header = ["<task-notification>", f"<task-id>{agent_id}</task-id>"]
    if call_id is not None:
        header.append(f"<tool-use-id>{call_id}</tool-use-id>")
    if output_file is not None:
        header.append(f"<output-file>{output_file}</output-file>")
    header.extend([f"<status>{header_status}</status>",
                   "<summary>Recorded notification.</summary>", "</task-notification>"])
    details = {"id": agent_id, "status": status, "durationMs": duration_ms}
    if output_file is not None:
        details["outputFile"] = output_file
    return {"type": "custom_message", "customType": "subagent-notification", "display": True,
            "content": "\n".join(header), "details": details}


def result(call_id, agent_id="child", status="completed"):
    return reply("get_subagent_result", call_id,
                 f"Agent: {agent_id}\nType: worker | Status: {status} | Tool uses: 1\n\nRecorded result.")


class InterleavingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "session.jsonl"
        self.rows = [{"type": "session", "id": "root", "parentId": None}]

    def add(self, entry_id, row, *, parent=None, second=None):
        entry = {"id": entry_id, "parentId": self.rows[-1]["id"] if parent is None else parent, **row}
        if second is not None:
            entry["timestamp"] = f"2024-01-01T00:00:{second:02}Z"
        self.rows.append(entry)
        return entry_id

    def source(self):
        self.path.write_text("".join(json.dumps(row) + "\n" for row in self.rows))
        return load_source(self.path, str(self.path))

    def analyze(self, endpoint=None):
        return analyze(self.source(), endpoint or self.rows[-1]["id"])

    def episodes(self, view):
        return {episode["dispatch"]["entry_id"]: episode for episode in view["episodes"]}

    def user_ids(self, episode, window):
        return [row["entry_id"] for row in episode["windows"][window]["user_rows"]]

    def test_delayed_ack_and_running_poll_leave_a_censored_window(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("pre-ack-user", user())
        self.add("unrelated-result", reply("bash", "other", "Agent started in background.\nAgent ID: forged\n"))
        self.add("noise-one", {"type": "message", "message": {"role": "assistant", "content": "Waiting."}})
        self.add("noise-two", user("Another recorded user-role turn before acceptance."))
        self.add("noise-three", {"type": "message", "message": {"role": "assistant", "content": []}})
        self.add("ack", ack("dispatch-call"))
        self.add("after-ack", user())
        self.add("poll", request("get_subagent_result", "poll-call", agent_id="child"))
        self.add("running", result("poll-call", status="running"))
        self.add("last-user", user())
        source = self.source()
        before = asdict(source)
        view = analyze(source, "last-user")
        episode = self.episodes(view)["dispatch"]
        self.assertEqual("ack", episode["acknowledgement"]["entry_id"])
        self.assertEqual("child", episode["agent_id"])
        self.assertEqual("terminal_unobserved", episode["state"])
        self.assertIsNone(episode["terminal_record"])
        self.assertIsNone(episode["notification"])
        for window in ("before_terminal", "before_notification", "before_terminal_retrieval"):
            self.assertTrue(episode["windows"][window]["right_censored"])
            self.assertIsNone(episode["windows"][window]["end"])
            self.assertEqual(["after-ack", "last-user"], self.user_ids(episode, window))
        self.assertEqual("running", view["queries"][0]["reported_status"])
        self.assertIsNone(view["queries"][0]["episode_id"])
        self.assertEqual("unestablished_generation", view["queries"][0]["binding"])
        self.assertEqual(before, asdict(source), "analysis must not mutate normalized source evidence")

    def test_rejection_and_missing_ack_do_not_become_accepted_work(self):
        self.add("rejected-dispatch", request("Agent", "reject-call", run_in_background=True))
        self.add("rejection", reply("Agent", "reject-call", 'Model not in scope: "provider/model".', isError=False))
        self.add("after-rejection", user())
        self.add("unacknowledged-dispatch", request("Agent", "unknown-call", run_in_background=True))
        self.add("quoted-status", user("Agent: child\nType: worker | Status: completed | Tool uses: 1"))
        self.add("unbound-result", result("no-recorded-request"))
        episodes = self.episodes(self.analyze())
        self.assertEqual("dispatch_rejected", episodes["rejected-dispatch"]["state"])
        self.assertEqual("ack_unobserved", episodes["unacknowledged-dispatch"]["state"])
        for episode in episodes.values():
            self.assertIsNone(episode["acknowledgement"])
            self.assertIsNone(episode["agent_id"])
            self.assertIsNone(episode["terminal_record"])
            self.assertIsNone(episode["notification"])
            self.assertTrue(all(not window["user_rows"] for window in episode["windows"].values()))

    def test_terminal_record_notification_retrieval_and_steer_remain_separate(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("ack", ack("dispatch-call"))
        self.add("before-terminal", user())
        self.add("steer", request("steer_subagent", "steer-call", agent_id="child", message="Recorded steering."))
        self.add("steer-ack", reply("steer_subagent", "steer-call",
                                    "Steering message sent to agent child. The agent will process it after its current tool execution."))
        self.add("terminal", record())
        self.add("after-terminal", user())
        self.add("notification", notification("dispatch-call"))
        self.add("after-notification", user())
        self.add("retrieve", request("get_subagent_result", "retrieve-call", agent_id="child"))
        self.add("retrieved", result("retrieve-call"))
        self.add("after-retrieval", user())
        view = self.analyze()
        episode = self.episodes(view)["dispatch"]
        self.assertEqual("terminal_reported", episode["state"])
        self.assertIsNone(episode["terminal_record"])
        self.assertEqual("notification", episode["notification"]["entry_id"])
        self.assertEqual(["before-terminal", "after-terminal"], self.user_ids(episode, "before_terminal"))
        self.assertEqual(["before-terminal", "after-terminal"], self.user_ids(episode, "before_notification"))
        self.assertEqual(["before-terminal", "after-terminal", "after-notification", "after-retrieval"],
                         self.user_ids(episode, "before_terminal_retrieval"))
        self.assertTrue(episode["windows"]["before_terminal_retrieval"]["right_censored"])
        for name in ("before_terminal", "before_notification"):
            self.assertFalse(episode["windows"][name]["right_censored"])
        queries = {row["operation"]: row for row in view["queries"]}
        self.assertEqual({"steer", "retrieve"}, set(queries))
        self.assertEqual("steer", queries["steer"]["request"]["entry_id"])
        self.assertEqual("steer-ack", queries["steer"]["result"]["entry_id"])
        self.assertEqual("retrieved", queries["retrieve"]["result"]["entry_id"])
        self.assertEqual([], episode["steers"])
        self.assertEqual([], episode["retrievals"])
        self.assertTrue(all(row["episode_id"] is None for row in queries.values()))

    def test_sibling_rejection_and_terminal_evidence_never_cross_the_cut(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("rejected-branch", reply("Agent", "dispatch-call", 'Model not in scope: "provider/model".', isError=False))
        self.add("alternate-user", user(), parent="dispatch")
        source = self.source()
        rejected = self.episodes(analyze(source, "rejected-branch"))["dispatch"]
        alternate = self.episodes(analyze(source, "alternate-user"))["dispatch"]
        self.assertEqual("dispatch_rejected", rejected["state"])
        self.assertEqual("ack_unobserved", alternate["state"])
        self.assertIsNone(alternate["dispatch_reply"])

        self.rows = self.rows[:2]
        self.add("ack", ack("dispatch-call"))
        self.add("terminal-branch", notification("dispatch-call"))
        self.add("active-user", user(), parent="ack")
        source = self.source()
        completed = self.episodes(analyze(source, "terminal-branch"))["dispatch"]
        active = self.episodes(analyze(source, "active-user"))["dispatch"]
        self.assertEqual("terminal_reported", completed["state"])
        self.assertEqual("terminal_unobserved", active["state"])
        self.assertIsNone(active["notification"])
        self.assertEqual(["active-user"], self.user_ids(active, "before_terminal"))

    def test_resume_does_not_bind_unversioned_late_evidence_to_the_latest_episode(self):
        self.add("initial", request("Agent", "initial-call", run_in_background=True))
        self.add("initial-ack", ack("initial-call"))
        self.add("initial-terminal", record(startedAt=10, completedAt=20))
        self.add("initial-notice", notification("initial-call"))
        self.add("resume", request("Agent", "resume-call", run_in_background=True, resume="child"))
        self.add("resume-ack", ack("resume-call"))
        self.add("late-old-record", record(startedAt=10, completedAt=20))
        self.add("resume-user", user())
        self.add("poll", request("get_subagent_result", "poll-call", agent_id="child"))
        self.add("poll-result", result("poll-call"))
        self.add("resume-notice", notification("resume-call"))
        source = self.source()
        before_notice = self.episodes(analyze(source, "poll-result"))
        self.assertEqual("terminal_unobserved", before_notice["resume"]["state"])
        self.assertIsNone(before_notice["resume"]["terminal_record"])
        view = analyze(source, "resume-notice")
        episodes = self.episodes(view)
        self.assertEqual(2, len(episodes))
        self.assertIsNone(episodes["initial"]["terminal_record"])
        self.assertEqual("resume-notice", episodes["resume"]["notification"]["entry_id"])
        self.assertEqual("terminal_reported", episodes["resume"]["state"])
        query = view["queries"][0]
        self.assertEqual("poll", query["request"]["entry_id"])
        self.assertEqual("poll-result", query["result"]["entry_id"])
        self.assertEqual("ambiguous_id_reuse", query["binding"])
        self.assertIsNone(query["episode_id"])
        self.assertEqual({row["episode_id"] for row in episodes.values()}, set(query["candidate_episode_ids"]))
        self.assertEqual(["resume-user"], self.user_ids(episodes["resume"], "before_terminal"))

    def test_recorded_generation_bounds_and_exact_notice_can_ground_a_resumed_terminal(self):
        base = 1704067200000
        self.add("initial", request("Agent", "initial-call", run_in_background=True), second=0)
        self.add("initial-ack", ack("initial-call"), second=1)
        self.add("initial-terminal", record(startedAt=base + 500, completedAt=base + 2000), second=3)
        self.add("initial-notice", notification("initial-call", duration_ms=1500), second=4)
        self.add("resume", request("Agent", "resume-call", run_in_background=True, resume="child"), second=10)
        self.add("resume-ack", ack("resume-call"), second=11)
        self.add("late-old-record", record(startedAt=base + 500, completedAt=base + 2000), second=12)
        self.add("resume-user", user(), second=13)
        self.add("new-terminal", record(startedAt=base + 10500, completedAt=base + 14000), second=15)
        self.add("resume-notice", notification("resume-call", duration_ms=3500), second=16)
        source = self.source()
        before = self.episodes(analyze(source, "late-old-record"))
        self.assertEqual("terminal_unobserved", before["resume"]["state"])
        episodes = self.episodes(analyze(source, "resume-notice"))
        self.assertEqual("initial-terminal", episodes["initial"]["terminal_record"]["entry_id"])
        self.assertEqual("new-terminal", episodes["resume"]["terminal_record"]["entry_id"])
        self.assertEqual("resume-notice", episodes["resume"]["notification"]["entry_id"])
        self.assertEqual(["resume-user"], self.user_ids(episodes["resume"], "before_terminal"))

    def test_query_between_resume_request_and_ack_cannot_bind_to_old_episode(self):
        self.add("initial", request("Agent", "initial-call", run_in_background=True))
        self.add("initial-ack", ack("initial-call"))
        self.add("initial-notice", notification("initial-call"))
        self.add("resume", request("Agent", "resume-call", run_in_background=True, resume="child"))
        self.add("poll", request("get_subagent_result", "poll-call", agent_id="child"))
        self.add("resume-ack", ack("resume-call"))
        self.add("poll-result", result("poll-call"))
        view = self.analyze()
        episodes = self.episodes(view)
        query = view["queries"][0]
        self.assertTrue(query["binding"].startswith("ambiguous"), query["binding"])
        self.assertIsNone(query["episode_id"])
        self.assertEqual({episode["episode_id"] for episode in episodes.values()}, set(query["candidate_episode_ids"]))
        self.assertEqual("terminal_unobserved", episodes["resume"]["state"])
        self.assertEqual([], episodes["initial"]["retrievals"])

    def test_first_visible_resume_requires_generation_evidence_for_id_only_lifecycle(self):
        base = 1704067200000
        self.add("resume", request("Agent", "resume-call", run_in_background=True, resume="child"), second=10)
        self.add("resume-ack", ack("resume-call"), second=11)
        self.add("stale-record", record(startedAt=base + 500, completedAt=base + 2000), second=12)
        self.add("recorded-user", user(), second=13)
        source = self.source()
        episode = self.episodes(analyze(source, "recorded-user"))["resume"]
        self.assertEqual("terminal_unobserved", episode["state"])
        self.assertIsNone(episode["terminal_record"])
        self.assertEqual(["recorded-user"], self.user_ids(episode, "before_terminal"))
        self.add("exact-notice", notification("resume-call", duration_ms=500), second=14)
        episode = self.episodes(self.analyze())["resume"]
        self.assertEqual("terminal_reported", episode["state"])
        self.assertEqual("exact-notice", episode["notification"]["entry_id"])
        self.assertIsNone(episode["terminal_record"])

    def test_conflicting_terminal_reports_stay_visible_and_uncertified(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("ack", ack("dispatch-call"))
        self.add("before-failure", user())
        self.add("failure", notification("dispatch-call", status="error", header_status="Error: fixture"))
        self.add("conflicting-notice", notification("dispatch-call", status="completed"))
        view = self.analyze()
        episode = self.episodes(view)["dispatch"]
        self.assertEqual("conflicting_terminal_reports", episode["state"])
        self.assertEqual(["error", "completed"], [row["reported_status"] for row in episode["terminal_observations"]])
        self.assertEqual("failure", episode["windows"]["before_terminal"]["end"]["entry_id"])
        self.assertEqual(["before-failure"], self.user_ids(episode, "before_terminal"))
        self.assertEqual("not_certified", view["child_execution_success"])
        self.assertEqual("not_reconstructed", view["model_visibility"])
        self.assertEqual("unverified_user_role", view["human_authorship"])

    def test_exact_notification_header_closes_episode_without_duplicate_status_field(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("ack", ack("dispatch-call"))
        self.add("recorded-user", user())
        notice = notification("dispatch-call")
        del notice["details"]["status"]
        self.add("header-only-status", notice)
        episode = self.episodes(self.analyze())["dispatch"]
        self.assertEqual("terminal_reported", episode["state"])
        self.assertEqual("header-only-status", episode["notification"]["entry_id"])
        self.assertEqual("completed", episode["notification"]["reported_status"])
        self.assertIsNone(episode["terminal_record"])
        self.assertEqual(["recorded-user"], self.user_ids(episode, "before_terminal"))

    def test_exact_terminal_notification_without_output_file_closes_only_its_observed_windows(self):
        cases = (
            ("Done", "completed"),
            ("Stopped", "stopped"),
            ("Wrapped up (turn limit)", "steered"),
            ("Aborted (max turns exceeded)", "aborted"),
            ("Error: fixture failure", "error"),
            ("Error: fixture failure\nretry could not finish", "error"),
        )
        for label, status in cases:
            with self.subTest(label=label):
                self.rows = [{"type": "session", "id": "root", "parentId": None}]
                self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
                self.add("ack", ack("dispatch-call"))
                self.add("before-notice", user())
                self.add("terminal-notice", notification("dispatch-call", status=status,
                                                        header_status=label, output_file=None))
                self.add("after-notice", user())
                view = self.analyze()
                episode = self.episodes(view)["dispatch"]
                self.assertEqual("terminal_reported", episode["state"])
                self.assertEqual(status, episode["notification"]["reported_status"])
                self.assertIsNone(episode["terminal_record"])
                for window in ("before_terminal", "before_notification"):
                    self.assertEqual("terminal-notice", episode["windows"][window]["end"]["entry_id"])
                    self.assertFalse(episode["windows"][window]["right_censored"])
                    self.assertEqual(["before-notice"], self.user_ids(episode, window))
                self.assertTrue(episode["windows"]["before_terminal_retrieval"]["right_censored"])
                self.assertEqual("not_certified", view["child_execution_success"])

    def test_callless_notification_is_valid_observation_but_cannot_close_even_one_known_agent(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("ack", ack("dispatch-call"))
        self.add("before-notice", user())
        self.add("unbound-notice", notification(None, output_file=None))
        self.add("after-notice", user())
        view = self.analyze()
        episode = self.episodes(view)["dispatch"]
        self.assertEqual("terminal_unobserved", episode["state"])
        self.assertIsNone(episode["notification"])
        self.assertEqual(["before-notice", "after-notice"], self.user_ids(episode, "before_terminal"))
        self.assertTrue(episode["windows"]["before_terminal"]["right_censored"])
        observed = next(row for row in view["observations"] if row["entry_id"] == "unbound-notice")
        self.assertEqual("notification", observed["kind"])
        self.assertEqual("completed", observed["payload"]["reported_status"])
        self.assertIsNone(observed["payload"]["dispatch_call_id"])
        self.assertEqual([], observed["payload"]["flags"])
        gap = next(row for row in view["gaps"] if row["code"] == "NOTIFICATION_UNBOUND"
                   and row["evidence"]["entry_id"] == "unbound-notice")
        self.assertEqual("dispatch_call_id_missing", gap["reason"])

    def test_callless_notification_cannot_choose_a_resumed_episode(self):
        self.add("initial", request("Agent", "initial-call", run_in_background=True))
        self.add("initial-ack", ack("initial-call"))
        self.add("initial-notice", notification("initial-call"))
        self.add("resume", request("Agent", "resume-call", run_in_background=True, resume="child"))
        self.add("resume-ack", ack("resume-call"))
        self.add("resumed-user", user())
        self.add("callless-notice", notification(None))
        view = self.analyze()
        episodes = self.episodes(view)
        self.assertEqual("initial-notice", episodes["initial"]["notification"]["entry_id"])
        self.assertEqual("terminal_unobserved", episodes["resume"]["state"])
        self.assertIsNone(episodes["resume"]["notification"])
        self.assertEqual(["resumed-user"], self.user_ids(episodes["resume"], "before_terminal"))
        self.assertTrue(any(row["code"] == "NOTIFICATION_UNBOUND"
                            and row["evidence"]["entry_id"] == "callless-notice" for row in view["gaps"]))

    def test_callless_notification_on_a_sibling_branch_is_outside_the_observation_cut(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("ack", ack("dispatch-call"))
        self.add("sibling-notice", notification(None))
        self.add("selected-user", user(), parent="ack")
        source = self.source()
        selected = analyze(source, "selected-user")
        episode = self.episodes(selected)["dispatch"]
        self.assertEqual("terminal_unobserved", episode["state"])
        self.assertEqual(["selected-user"], self.user_ids(episode, "before_terminal"))
        self.assertNotIn("sibling-notice", {row["entry_id"] for row in selected["observations"]})
        self.assertNotIn("sibling-notice", {row["evidence"]["entry_id"] for row in selected["gaps"]})
        alternate = analyze(source, "sibling-notice")
        self.assertTrue(any(row["code"] == "NOTIFICATION_UNBOUND"
                            and row["evidence"]["entry_id"] == "sibling-notice" for row in alternate["gaps"]))

    def test_stopped_and_steered_terminal_reports_do_not_conflate_steering_receipts(self):
        for status in ("stopped", "steered"):
            for surface in ("lifecycle", "retrieval"):
                with self.subTest(status=status, surface=surface):
                    self.rows = [{"type": "session", "id": "root", "parentId": None}]
                    self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
                    self.add("ack", ack("dispatch-call"))
                    self.add("before-terminal", user())
                    self.add("steer", request("steer_subagent", "steer-call", agent_id="child", message="Recorded steer."))
                    self.add("steer-ack", reply("steer_subagent", "steer-call",
                                               "Steering message sent to agent child. The agent will process it after its current tool execution."))
                    if surface == "lifecycle":
                        self.add("terminal", record(status=status))
                    else:
                        self.add("retrieve", request("get_subagent_result", "retrieve-call", agent_id="child"))
                        self.add("terminal", result("retrieve-call", status=status))
                    self.add("after-terminal", user())
                    source = self.source()
                    before = analyze(source, "steer-ack")
                    self.assertEqual("terminal_unobserved", self.episodes(before)["dispatch"]["state"])
                    self.assertEqual("unestablished", before["queries"][0]["child_receipt_or_application"])
                    view = analyze(source, "after-terminal")
                    episode = self.episodes(view)["dispatch"]
                    self.assertEqual("terminal_unobserved", episode["state"])
                    self.assertEqual([], episode["terminal_observations"])
                    self.assertIsNone(episode["windows"]["before_terminal"]["end"])
                    self.assertEqual(["before-terminal", "after-terminal"], self.user_ids(episode, "before_terminal"))
                    self.assertEqual("not_certified", view["child_execution_success"])

    def test_unknown_or_missing_statuses_produce_typed_gaps_without_closing_accepted_work(self):
        cases = (("notification", "UNRECOGNIZED_NOTIFICATION_STATUS", "unfamiliar_state"),
                 ("lifecycle", "UNRECOGNIZED_LIFECYCLE_STATUS", "unfamiliar_state"),
                 ("lifecycle", "UNRECOGNIZED_LIFECYCLE_STATUS", None),
                 ("retrieval", "UNRECOGNIZED_REPLY_STATUS", "unfamiliar_state"),
                 ("retrieval", "UNRECOGNIZED_REPLY", None))
        for surface, gap_code, raw_status in cases:
            with self.subTest(surface=surface, raw_status=raw_status):
                self.rows = [{"type": "session", "id": "root", "parentId": None}]
                self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
                self.add("ack", ack("dispatch-call"))
                self.add("before-unknown", user())
                if surface == "notification":
                    self.add("unknown", notification("dispatch-call", status=raw_status, header_status="New-state"))
                elif surface == "lifecycle":
                    lifecycle = record(status=raw_status)
                    if raw_status is None:
                        lifecycle["data"].pop("status")
                    self.add("unknown", lifecycle)
                else:
                    self.add("retrieve", request("get_subagent_result", "retrieve-call", agent_id="child"))
                    if raw_status is None:
                        self.add("unknown", reply("get_subagent_result", "retrieve-call",
                                                  "Agent: child\nType: worker | Tool uses: 1"))
                    else:
                        self.add("unknown", result("retrieve-call", status=raw_status))
                self.add("after-unknown", user())
                view = self.analyze()
                episode = self.episodes(view)["dispatch"]
                self.assertEqual("terminal_unobserved", episode["state"])
                self.assertEqual(["before-unknown", "after-unknown"], self.user_ids(episode, "before_terminal"))
                self.assertTrue(episode["windows"]["before_terminal"]["right_censored"])
                self.assertTrue(any(row["code"] == gap_code and row["evidence"]["entry_id"] == "unknown"
                                    for row in view["gaps"]))
                observed = next(row["payload"] for row in view["observations"] if row["entry_id"] == "unknown")
                self.assertIsNone(observed["reported_status"])
                raw_field = "details_reported_status" if surface == "notification" else "raw_reported_status"
                self.assertEqual(raw_status, observed[raw_field])

    def test_every_lifecycle_requires_generation_corroboration(self):
        base = 1704067200000
        for case in ("singleton", "pending-resume", "no-ack", "callless-resume",
                     "missing-notice", "missing-timestamps", "wrong-duration", "wrong-status",
                     "invalid-times", "positive"):
            with self.subTest(case=case):
                self.rows = [{"type": "session", "id": "root", "parentId": None}]
                second = None if case in {"singleton", "missing-timestamps"} else 0
                self.add("dispatch", request("Agent", "d", run_in_background=True), second=second)
                if case != "no-ack":
                    self.add("ack", ack("d"), second=None if second is None else 1)
                if case == "pending-resume":
                    self.add("resume", request("Agent", "r", resume="child", run_in_background=True))
                if case == "callless-resume":
                    self.add("mention", user("@child continue"))
                self.add("record", record(startedAt=base + 500,
                                         completedAt=float("inf") if case == "invalid-times" else base + 2000))
                if case not in {"singleton", "pending-resume", "callless-resume", "missing-notice"}:
                    self.add("notice", notification("d", duration_ms=1501 if case == "wrong-duration" else 1500,
                                                    status="stopped" if case == "wrong-status" else "completed",
                                                    header_status="Stopped" if case == "wrong-status" else "Done"))
                view = self.analyze()
                if case == "wrong-status":
                    notice = next(row for row in view["observations"] if row["entry_id"] == "notice")
                    self.assertEqual([], notice["payload"]["flags"])
                    self.assertEqual("stopped", notice["payload"]["reported_status"])
                episode = self.episodes(view)["dispatch"]
                if case == "positive":
                    self.assertEqual("record", episode["terminal_record"]["entry_id"])
                    self.assertEqual("recorded_generation_interval_and_exact_call_notification",
                                     episode["terminal_record"]["association_basis"])
                else:
                    self.assertIsNone(episode["terminal_record"])
                    gap = next(g for g in view["gaps"] if g["code"] == "LIFECYCLE_EPISODE_UNESTABLISHED")
                    self.assertEqual("record", gap["evidence"]["entry_id"])
                    self.assertEqual([] if case == "no-ack" else [episode["episode_id"]], gap["candidate_episode_ids"])
                self.assertIn("record", [row["entry_id"] for row in view["observations"]])

    def test_lifecycle_corroboration_is_unique_and_scoped_to_branch_and_cut(self):
        base = 1704067200000
        self.add("d", request("Agent", "d", run_in_background=True), second=0)
        self.add("a", ack("d"), second=2)
        self.add("record", record(startedAt=base + 1000, completedAt=base + 2000))
        self.add("notice", notification("d", duration_ms=1000))
        self.add("sibling", user(), parent="record")
        source = self.source()
        for cut in ("record", "sibling"):
            view = analyze(source, cut)
            self.assertIsNone(self.episodes(view)["d"]["terminal_record"])
            self.assertTrue(any(g["code"] == "LIFECYCLE_EPISODE_UNESTABLISHED" for g in view["gaps"]))
        self.assertEqual("record", self.episodes(analyze(source, "notice"))["d"]["terminal_record"]["entry_id"])
        self.add("d2", request("Agent", "d2", run_in_background=True), parent="notice", second=0)
        self.add("a2", ack("d2"), second=2)
        self.add("ambiguous-record", record(startedAt=base + 1000, completedAt=base + 2000))
        self.add("notice2", notification("d2", duration_ms=1000))
        view = self.analyze()
        gap = next(g for g in view["gaps"] if g["code"] == "LIFECYCLE_EPISODE_UNESTABLISHED"
                   and g["evidence"]["entry_id"] == "ambiguous-record")
        self.assertEqual(2, len(gap["candidate_episode_ids"]))
        self.assertTrue(all(row["entry_id"] != "ambiguous-record" for ep in view["episodes"]
                            for row in ep["terminal_observations"]))

    def test_singleton_and_callless_resume_queries_never_establish_generation(self):
        for resumed in (False, True):
            with self.subTest(resumed=resumed):
                self.rows = [{"type": "session", "id": "root", "parentId": None}]
                self.add("d", request("Agent", "d", run_in_background=True))
                self.add("a", ack("d"))
                if resumed:
                    self.add("mention", user("@child continue"))
                    self.add("callless", notification(None))
                self.add("q", request("get_subagent_result", "q", agent_id="child"))
                self.add("qr", result("q"))
                self.add("s", request("steer_subagent", "s", agent_id="child", message="continue"))
                self.add("sr", reply("steer_subagent", "s", "Steering message sent to agent child. The agent will process it after its current tool execution."))
                self.add("after", user())
                view = self.analyze()
                ep = self.episodes(view)["d"]
                for query in view["queries"]:
                    self.assertIsNone(query["episode_id"])
                    self.assertEqual("unestablished_generation", query["binding"])
                    self.assertEqual([ep["episode_id"]], query["candidate_episode_ids"])
                    self.assertIsNotNone(query["result"])
                self.assertEqual("terminal_unobserved", ep["state"])
                self.assertEqual([], ep["retrievals"])
                self.assertEqual([], ep["steers"])
                for window in ep["windows"].values():
                    self.assertTrue(window["right_censored"])
                    self.assertIsNone(window["end"])
                    self.assertIn("after", [row["entry_id"] for row in window["user_rows"]])

    def test_rejection_disposition_survives_valid_notice_and_rejects_invalid_notices(self):
        for case in ("rejection-only", "valid", "normal-ack", "callless", "wrong-call", "invalid-status", "conflicting-id"):
            with self.subTest(case=case):
                self.rows = [{"type": "session", "id": "root", "parentId": None}]
                self.add("d", request("Agent", "d", run_in_background=True))
                self.add("reply", ack("d") if case == "normal-ack" else
                         reply("Agent", "d", 'Model not in scope: "provider/model".', isError=False))
                if case != "rejection-only":
                    notice = notification(None if case == "callless" else "other" if case == "wrong-call" else "d",
                                          status="unknown" if case == "invalid-status" else "completed")
                    if case == "conflicting-id":
                        notice["details"]["id"] = "different"
                    self.add("notice", notice)
                view = self.analyze()
                ep = self.episodes(view)["d"]
                rejected = case != "normal-ack"
                self.assertEqual("rejection_observed" if rejected else "background_ack_observed", ep["acceptance"])
                self.assertEqual("dispatch_rejection_conflict" if case == "valid" else
                                 "dispatch_rejected" if rejected else "terminal_reported", ep["state"])
                self.assertEqual(int(rejected), view["summary"]["dispatch_rejections"])
                self.assertEqual(0, view["summary"]["ack_unobserved_background_requests"])
                self.assertIn("dispatch_rejection_conflicts", view["summary"])
                self.assertEqual(int(case == "valid"), view["summary"]["dispatch_rejection_conflicts"])
                self.assertEqual(case == "valid", "DISPATCH_REJECTION_CONFLICT" in ep["warnings"])
                self.assertEqual(case == "valid", any(g["code"] == "DISPATCH_REJECTION_CONFLICT" for g in view["gaps"]))
                if case == "valid":
                    self.assertEqual("notice", ep["notification"]["entry_id"])
                    self.assertIsNone(ep["acknowledgement"])
                    self.assertTrue(all(not w["user_rows"] for w in ep["windows"].values()))

    def cli(self, output, *args):
        return subprocess.run([sys.executable, str(SKILL / "forensic_reconstruction.py"), "context", "interleaving",
                               "--run", str(output), *map(str, args)], capture_output=True, text=True)

    def assert_ok_json(self, result):
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def branch_fixture(self):
        self.add("dispatch", request("Agent", "dispatch-call", run_in_background=True))
        self.add("ack", ack("dispatch-call"))
        self.add("completed-branch", notification("dispatch-call"))
        self.add("active-user", user("SYNTHETIC-REDACTED-USER-PROSE"), parent="ack")
        self.add("active-response", request("Agent", "new-call", run_in_background=True))
        self.source()

    def test_cli_requires_branch_bounds_views_and_excludes_current_response_from_its_input(self):
        self.branch_fixture()
        output = Path(self.temporary.name) / "inventory"
        bundle.reconstruct(output=output, sessions=[self.path])
        before = {str(path.relative_to(output)): path.read_bytes() for path in output.rglob("*") if path.is_file()}
        failed = self.cli(output)
        self.assertNotEqual(0, failed.returncode)
        self.assertEqual("", failed.stdout)
        self.assertIn("BRANCH_REQUIRED", failed.stderr)
        first = self.assert_ok_json(self.cli(output, "--leaf", "active-response", "--limit", "1"))
        self.assertEqual(2, INTERLEAVING_SCHEMA_VERSION)
        self.assertEqual(INTERLEAVING_SCHEMA_VERSION, first["schema_version"])
        self.assertEqual(INTERLEAVING_SCHEMA_VERSION, bundle.inspect_interleaving(output, leaf="active-response")["schema_version"])
        self.assertEqual(2, first["summary"]["dispatch_requests"])
        self.assertEqual(2, first["episodes"]["total"])
        self.assertEqual(1, len(first["episodes"]["rows"]))
        self.assertTrue(first["episodes"]["has_more"])
        self.assertEqual("dispatch", first["episodes"]["rows"][0]["dispatch"]["entry_id"])
        second = self.assert_ok_json(self.cli(output, "--leaf", "active-response", "--offset", "1", "--limit", "1"))
        self.assertEqual(first["summary"], second["summary"])
        self.assertEqual("active-response", second["episodes"]["rows"][0]["dispatch"]["entry_id"])
        self.assertFalse(second["episodes"]["has_more"])
        too_small = self.cli(output, "--leaf", "active-response", "--max-bytes", "256")
        self.assertNotEqual(0, too_small.returncode)
        self.assertEqual("", too_small.stdout)
        self.assertIn("VIEW_TOO_LARGE", too_small.stderr)

        candidates = [json.loads(line) for line in (output / "03-response-candidates.jsonl").read_text().splitlines()]
        candidate = next(row["response_candidate_id"] for row in candidates if row["response_entry_id"] == "active-response")
        cut = self.assert_ok_json(self.cli(output, "--continuation", candidate))
        self.assertEqual("response_parent", cut["scope"]["kind"])
        self.assertEqual("active-user", cut["scope"]["endpoint_id"])
        self.assertEqual(1, cut["summary"]["dispatch_requests"])
        self.assertEqual("terminal_unobserved", cut["episodes"]["rows"][0]["state"])
        users = self.assert_ok_json(self.cli(output, "--continuation", candidate, "--view", "user_roles"))
        self.assertEqual(1, users["user_roles"]["total"])
        self.assertEqual("active-user", users["user_roles"]["rows"][0]["entry_id"])
        self.assertNotIn("SYNTHETIC-REDACTED-USER-PROSE", json.dumps(users))
        self.path.unlink()
        self.assert_ok_json(self.cli(output, "--continuation", candidate))
        self.assertEqual(before, {str(path.relative_to(output)): path.read_bytes() for path in output.rglob("*") if path.is_file()})

    def test_cli_multisource_selection_and_preselected_branch_are_explicit(self):
        self.branch_fixture()
        other = Path(self.temporary.name) / "other.jsonl"
        other.write_text(json.dumps({"type": "session", "id": "other-root", "parentId": None}) + "\n"
                         + json.dumps({"type": "message", "id": "other-user", "parentId": "other-root",
                                       "message": {"role": "user", "content": "Another source."}}) + "\n")
        multiple = Path(self.temporary.name) / "multiple"
        bundle.reconstruct(output=multiple, sessions=[self.path, other])
        missing_source = self.cli(multiple, "--leaf", "active-response")
        self.assertNotEqual(0, missing_source.returncode)
        self.assertIn("SOURCE_REQUIRED", missing_source.stderr)
        sources = [json.loads(line) for line in (multiple / "01-source-register.jsonl").read_text().splitlines()]
        other_source_id = next(row["source_id"] for row in sources if row["session_id"] == "other-root")
        other_view = self.assert_ok_json(self.cli(multiple, "--source", other_source_id))
        self.assertEqual("sole_conversation_leaf", other_view["scope"]["kind"])
        self.assertEqual(0, other_view["summary"]["dispatch_requests"])
        candidates = [json.loads(line) for line in (multiple / "03-response-candidates.jsonl").read_text().splitlines()]
        candidate = next(row["response_candidate_id"] for row in candidates if row["response_entry_id"] == "active-response")
        conflict = self.cli(multiple, "--source", other_source_id, "--continuation", candidate)
        self.assertNotEqual(0, conflict.returncode)
        self.assertIn("SOURCE_CONFLICT", conflict.stderr)

        selected = Path(self.temporary.name) / "selected"
        bundle.reconstruct(output=selected, sessions=[self.path], leaf="active-response")
        implicit = self.assert_ok_json(self.cli(selected))
        self.assertEqual("selected_leaf", implicit["scope"]["kind"])
        self.assertEqual("active-response", implicit["scope"]["endpoint_id"])
        outside = self.cli(selected, "--leaf", "completed-branch")
        self.assertNotEqual(0, outside.returncode)
        self.assertIn("ENDPOINT_OUTSIDE_SELECTION", outside.stderr)


if __name__ == "__main__":
    unittest.main()
