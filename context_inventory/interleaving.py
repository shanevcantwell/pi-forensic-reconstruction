"""Recorded subagent episodes over one validated ancestor path.

This pure layer consumes normalized events, never Pi records or files. Its
intervals describe observations in the parent log, not measured execution time,
human authorship, delivery into a model request, or successful child work.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime
from typing import Any

from .model import (
    TERMINAL_STATUSES as TERMINAL,
    Event, FIDELITY, InventoryError, Source, identity,
)


# Bump for semantic changes in analyzer, event normalization, or status logic.
INTERLEAVING_SCHEMA_VERSION = 2


def pointer(event: Event) -> dict[str, Any]:
    return {"entry_id": event.entry_id, "source_line": event.source_line,
            "block_index": event.block_index}


def _milliseconds(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return stamp.timestamp() * 1000 if stamp.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def analyze(source: Source, endpoint_id: str | None, *, scope_kind: str = "leaf") -> dict[str, Any]:
    """Index observed episodes through an explicit leaf or response-parent cut.

    The canonical walker has already validated the graph. Following its parent
    edges here selects scope; it does not introduce another topology validator.
    ID-only replies never establish generation. Every lifecycle record needs
    recorded generation timing plus an exact-call notice.
    """
    by_id = {entry.entry_id: entry for entry in source.entries}
    if endpoint_id is not None and endpoint_id not in by_id:
        raise InventoryError(f"ENDPOINT_NOT_FOUND id={endpoint_id}")
    if endpoint_id is not None and endpoint_id not in source.selected_ids:
        raise InventoryError(f"ENDPOINT_OUTSIDE_SELECTION id={endpoint_id}")
    chain = []
    current = endpoint_id
    while current is not None:
        chain.append(current)
        current = by_id[current].parent_id
    chain.reverse()
    positions = {entry_id: index for index, entry_id in enumerate(chain)}
    # Scope precedes correlation: even an exact-call result on a sibling branch
    # is not an observation on this path. Physical append order cannot admit it.
    events = sorted((event for event in source.events if event.entry_id in positions),
                    key=lambda event: (positions[event.entry_id],
                                       -1 if event.block_index is None else event.block_index))
    event_positions = {id(event): index for index, event in enumerate(events)}
    order = lambda event: event_positions[id(event)]
    gaps: list[dict[str, Any]] = []

    def gap(code: str, event: Event, **extra: Any) -> None:
        gaps.append({"code": code, "evidence": pointer(event), **extra})

    requests: dict[str, list[Event]] = defaultdict(list)
    replies: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.kind in {"tool_request", "tool_reply"}:
            call_id = event.payload.get("call_id")
            if call_id:
                (requests if event.kind == "tool_request" else replies)[call_id].append(event)
            else:
                gap("CALL_ID_MISSING", event)
        for flag in event.payload.get("flags", []):
            gap(flag, event)

    # Retain duplicate IDs as ambiguity; choosing the latest would lose evidence.
    matched: dict[int, Event] = {}
    for call_id, calls in requests.items():
        responses = replies.get(call_id, [])
        if len(calls) != 1 or len(responses) > 1:
            for event in calls:
                gap("CALL_CORRELATION_AMBIGUOUS", event, call_id=call_id)
            continue
        if responses:
            request, response = calls[0], responses[0]
            if (order(request) >= order(response)
                    or request.payload.get("operation") != response.payload.get("operation")):
                gap("CALL_RESULT_MISMATCH", response, call_id=call_id)
            else:
                matched[id(request)] = response
    for call_id, responses in replies.items():
        if call_id not in requests:
            for response in responses:
                gap("UNMATCHED_TOOL_REPLY", response, call_id=call_id)

    # A dispatch block identifies an attempt, including rejected/unacknowledged
    # attempts. The returned agent ID is secondary and can recur after a resume.
    episodes: list[dict[str, Any]] = []
    dispatches: dict[str, list[dict[str, Any]]] = defaultdict(list)
    accepted: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event.kind != "tool_request" or event.payload.get("operation") != "dispatch":
            continue
        payload = event.payload
        reply = matched.get(id(event))
        response = reply.payload if reply is not None else {}
        acknowledged = (response.get("reply_kind") == "background_ack"
                        and response.get("agent_id") is not None and not response.get("flags"))
        rejected = response.get("reply_kind") == "rejected" and not response.get("flags")
        episode = {
            "episode_id": identity("episode", source.source_id, event.entry_id,
                                   str(event.block_index), payload.get("call_id") or ""),
            "dispatch": {**pointer(event), "call_id": payload.get("call_id")},
            "background_requested": payload.get("background_requested"),
            "resume_target": payload.get("resume_target"),
            "agent_id": response.get("agent_id") if acknowledged else None,
            "acceptance": "background_ack_observed" if acknowledged else
                          "rejection_observed" if rejected else "unestablished",
            "dispatch_reply": pointer(reply) if reply is not None else None,
            "acknowledgement": pointer(reply) if acknowledged else None,
            "terminal_record": None, "notification": None,
            "terminal_observations": [], "retrievals": [], "steers": [],
            "warnings": [], "windows": {},
            "_request": event, "_ack": reply if acknowledged else None,
            "_notices": [], "_records": [], "_terminals": [], "_retrievals": [],
        }
        if reply is None:
            episode["warnings"].append("DISPATCH_REPLY_UNOBSERVED")
        elif not acknowledged and not rejected:
            episode["warnings"].append("DISPATCH_ACCEPTANCE_UNESTABLISHED")
        episodes.append(episode)
        if payload.get("call_id"):
            dispatches[payload["call_id"]].append(episode)
        if acknowledged:
            accepted[episode["agent_id"]].append(episode)

    def observation(event: Event, basis: str) -> dict[str, Any]:
        return {**pointer(event), "event_kind": event.kind,
                "reported_status": event.payload.get("reported_status"),
                "association_basis": basis}

    def add_terminal(episode: dict, event: Event, basis: str) -> None:
        if event.payload.get("reported_status") in TERMINAL:
            episode["_terminals"].append((event, basis))

    # A notification's dispatch ID is optional. Mention-based resumes can start
    # an unobserved generation without an Agent call, so even one prior ACK is
    # insufficient to bind an ID-only notice. Keep it as unbound evidence.
    for event in events:
        if event.kind != "notification":
            continue
        payload = event.payload
        if payload.get("dispatch_call_id") is None:
            gap("NOTIFICATION_UNBOUND", event, reason="dispatch_call_id_missing",
                agent_id=payload.get("agent_id"))
            continue
        choices = dispatches.get(payload.get("dispatch_call_id"), [])
        if (len(choices) != 1 or len(requests.get(payload.get("dispatch_call_id"), [])) != 1
                or payload.get("flags") or payload.get("agent_id") is None):
            gap("NOTIFICATION_UNBOUND", event)
            continue
        episode = choices[0]
        if (order(episode["_request"]) >= order(event)
                or (episode["agent_id"] is not None and episode["agent_id"] != payload["agent_id"])):
            gap("NOTIFICATION_DISPATCH_CONFLICT", event, episode_id=episode["episode_id"])
            continue
        if episode["acceptance"] == "rejection_observed":
            episode["warnings"].append("DISPATCH_REJECTION_CONFLICT")
            gap("DISPATCH_REJECTION_CONFLICT", event, episode_id=episode["episode_id"])
        episode["_notices"].append(event)
        if episode["notification"] is None:
            episode["notification"] = observation(event, "exact_dispatch_call_id")
        add_terminal(episode, event, "exact_dispatch_call_id")
        if episode["agent_id"] is None:
            episode["warnings"].append("NOTIFICATION_WITHOUT_BACKGROUND_ACK")

    def generation_matches(episode: dict, record: Event) -> bool:
        """Corroborate an ID-only record against one dispatch generation.

        Its recorded start must fit the dispatch/ACK interval, and its duration
        must agree with an exact-call notice. Arrival after a resume is not enough.
        """
        ack = episode["_ack"]
        if ack is None or record.payload.get("flags"):
            return False
        start, end = record.payload.get("started_at"), record.payload.get("completed_at")
        before = _milliseconds(episode["_request"].payload.get("recorded_timestamp"))
        after = _milliseconds(ack.payload.get("recorded_timestamp"))
        if (isinstance(start, bool) or isinstance(end, bool)
                or not isinstance(start, (int, float)) or not isinstance(end, (int, float))
                or not float("-inf") < start <= end < float("inf")
                or before is None or after is None or not before <= start <= after):
            return False
        return any(notice.payload.get("agent_id") == record.payload.get("agent_id")
                   and notice.payload.get("reported_status") == record.payload.get("reported_status")
                   and notice.payload.get("duration_ms") == end - start
                   for notice in episode["_notices"])

    for event in events:
        if event.kind != "lifecycle_record":
            continue
        prior_candidates = [episode for episode in accepted.get(event.payload.get("agent_id"), [])
                            if order(episode["_ack"]) < order(event)]
        candidates = [episode for episode in prior_candidates if generation_matches(episode, event)]
        basis = "recorded_generation_interval_and_exact_call_notification"
        if len(candidates) != 1:
            gap("LIFECYCLE_EPISODE_UNESTABLISHED", event,
                candidate_episode_ids=[episode["episode_id"] for episode in prior_candidates])
            continue
        episode = candidates[0]
        episode["_records"].append(event)
        if event.payload.get("reported_status") in TERMINAL and episode["terminal_record"] is None:
            episode["terminal_record"] = observation(event, basis)
        add_terminal(episode, event, basis)

    # A query's own request/result correlation is exact. Its returned agent ID
    # does not identify an execution generation, even with only one visible ACK.
    queries: list[dict[str, Any]] = []
    for event in events:
        operation = event.payload.get("operation")
        if event.kind != "tool_request" or operation not in {"retrieve", "steer"}:
            continue
        reply = matched.get(id(event))
        payload = reply.payload if reply is not None else {}
        agent_id = payload.get("agent_id")
        candidates = [episode for episode in accepted.get(agent_id, [])
                      if order(episode["_ack"]) < order(event)]
        known_references = {agent_id} | {episode["_request"].payload.get("requested_name")
                                        for episode in candidates}
        known_references.discard(None)
        crossing = []
        # A resume may already be waiting for its ACK when the query starts, or
        # begin before the reply arrives. Neither case permits binding by recency.
        for episode in episodes:
            if reply is None or episode["acceptance"] == "rejection_observed":
                continue
            same_agent = (agent_id is not None and episode["agent_id"] == agent_id)
            possible_resume = episode["resume_target"] in known_references
            if not (same_agent or possible_resume):
                continue
            request_order = order(episode["_request"])
            ack = episode["_ack"]
            pending_at_query = (request_order < order(event)
                                and (ack is None or order(event) < order(ack)))
            began_during_query = order(event) < request_order < order(reply)
            if pending_at_query or began_during_query:
                crossing.append(episode)
        binding = "unestablished_generation"
        if crossing:
            binding = "ambiguous_generation_crossing"
        elif len(candidates) > 1:
            binding = "ambiguous_id_reuse"
        elif any(episode["resume_target"] is not None for episode in candidates):
            binding = "ambiguous_unobserved_predecessor"
        query = {"operation": operation, "request": pointer(event),
                 "result": pointer(reply) if reply is not None else None,
                 "agent_reference": event.payload.get("agent_reference"),
                 "agent_id": agent_id, "reported_status": payload.get("reported_status"),
                 "episode_id": None,
                 "candidate_episode_ids": list(dict.fromkeys(episode["episode_id"]
                                                              for episode in candidates + crossing)),
                 "binding": binding,
                 "child_receipt_or_application": "unestablished" if operation == "steer" else None}
        queries.append(query)
        if binding.startswith("ambiguous"):
            gap("QUERY_EPISODE_AMBIGUOUS", event, binding=binding,
                candidate_episode_ids=query["candidate_episode_ids"])

    users = [event for event in events if event.kind == "user_role"]

    def window(ack: Event | None, end: Event | None) -> dict[str, Any]:
        """Bound observations by recorded events, not presumed execution time.

        Missing end means censored at the selected cut, not still running.
        Without an ACK there is no accepted-task window to populate.
        """
        return {"end": pointer(end) if end is not None else None,
                "right_censored": end is None,
                "user_rows": [pointer(event) for event in users
                              if ack is not None and order(ack) < order(event)
                              and (end is None or order(event) < order(end))]}

    # Terminal evidence, notification, and terminal retrieval have their own
    # boundaries. A nonterminal poll is retained but closes none of these windows.
    for episode in episodes:
        terminals = sorted(episode["_terminals"], key=lambda item: order(item[0]))
        episode["terminal_observations"] = [observation(event, basis) for event, basis in terminals]
        statuses = {event.payload.get("reported_status") for event, _ in terminals}
        terminal = terminals[0][0] if terminals else None
        notices = [event for event in episode["_notices"] if event.payload.get("reported_status") in TERMINAL]
        notification = min(notices, key=order) if notices else None
        retrieved = [event for event in episode["_retrievals"] if event.payload.get("reported_status") in TERMINAL]
        retrieval = min(retrieved, key=order) if retrieved else None
        if episode["acceptance"] == "rejection_observed" and episode["_notices"]:
            state = "dispatch_rejection_conflict"
        elif len(statuses) > 1:
            state = "conflicting_terminal_reports"
        elif terminals:
            state = "terminal_reported"
        elif episode["acceptance"] == "rejection_observed":
            state = "dispatch_rejected"
        elif episode["_ack"] is None:
            state = "ack_unobserved"
        else:
            state = "terminal_unobserved"
        episode["state"] = state
        episode["windows"] = {"before_terminal": window(episode["_ack"], terminal),
                              "before_notification": window(episode["_ack"], notification),
                              "before_terminal_retrieval": window(episode["_ack"], retrieval)}
        episode["warnings"] = sorted(set(episode["warnings"]))
        for key in list(episode):
            if key.startswith("_"):
                del episode[key]

    established = [episode for episode in episodes if episode["acknowledgement"] is not None]
    # One user-role row can intersect several episodes; associations and distinct
    # source rows answer different questions and must not share a count.
    associations = [row for episode in established
                    for row in episode["windows"]["before_terminal"]["user_rows"]]
    summary = {
        "dispatch_requests": len(episodes),
        "background_requests": sum(episode["background_requested"] is True for episode in episodes),
        "background_acknowledgements": len(established),
        "unique_acknowledged_agent_ids": len({episode["agent_id"] for episode in established}),
        "dispatch_rejections": sum(episode["acceptance"] == "rejection_observed" for episode in episodes),
        "dispatch_rejection_conflicts": sum(episode["state"] == "dispatch_rejection_conflict" for episode in episodes),
        "ack_unobserved_background_requests": sum(episode["background_requested"] is True
                                                   and episode["acknowledgement"] is None
                                                   and episode["acceptance"] != "rejection_observed" for episode in episodes),
        "terminal_reported_episodes": sum(bool(episode["terminal_observations"]) for episode in episodes),
        "terminal_unobserved_acknowledged_episodes": sum(episode["state"] == "terminal_unobserved" for episode in established),
        "retrieval_requests": sum(query["operation"] == "retrieve" for query in queries),
        "steer_requests": sum(query["operation"] == "steer" for query in queries),
        "ambiguous_query_episode_bindings": sum(query["binding"].startswith("ambiguous") for query in queries),
        "user_role_records": len(users),
        "episodes_with_user_rows_before_terminal": sum(bool(episode["windows"]["before_terminal"]["user_rows"])
                                                       for episode in established),
        "user_role_associations_before_terminal": len(associations),
        "distinct_user_role_records_before_terminal": len({row["entry_id"] for row in associations}),
    }
    return {"schema_version": INTERLEAVING_SCHEMA_VERSION, "evidence_kind": "recorded_subagent_interleaving",
            "fidelity_tier": FIDELITY,
            "scope": {"source_id": source.source_id, "actor_id": source.actor_id,
                      "session_id": source.session_id, "endpoint_id": endpoint_id,
                      "kind": scope_kind, "ancestor_entry_count": len(chain),
                      "source_sha256": source.sha256},
            "model_visibility": "not_reconstructed", "human_authorship": "unverified_user_role",
            "child_execution_success": "not_certified", "child_receipt_or_application": "unestablished",
            "summary": summary, "episodes": episodes, "queries": queries,
            "observations": [{**pointer(event), "kind": event.kind, "payload": event.payload} for event in events],
            "user_roles": [{**pointer(event), **event.payload} for event in users], "gaps": gaps}
