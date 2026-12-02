"""Bounded CLI views over T0 evidence; shared by the unified façade and -m usage."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Any

from .bundle import INDEX_NAMES, inspect_interleaving, inspect_source, reconstruct, validate_bundle
from .model import FIDELITY, InventoryError, canonical, raw_ancestor_rows


def _bounded(value: str) -> int:
    number = int(value)
    if not 1 <= number <= 200:
        raise argparse.ArgumentTypeError("must be between 1 and 200")
    return number


def _offset(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be nonnegative")
    return number


def _byte_limit(value: str) -> int:
    number = int(value)
    if not 256 <= number <= 1048576:
        raise argparse.ArgumentTypeError("must be between 256 and 1048576")
    return number


def _paging(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--offset", type=_offset, default=0)
    parser.add_argument("--limit", type=_bounded, default=50)
    parser.add_argument("--max-bytes", type=_byte_limit, default=32768,
                        help="fail without partial stdout if the JSON view exceeds this bound")


def _commands(parser: argparse.ArgumentParser) -> None:
    commands = parser.add_subparsers(dest="context_action", required=True)
    build = commands.add_parser("reconstruct", help="freeze selected raw sessions and inventory T0 cuts")
    source = build.add_mutually_exclusive_group(required=True)
    source.add_argument("--forensic-run", type=Path)
    source.add_argument("--session", action="append", type=Path)
    build.add_argument("--output", required=True, type=Path)
    build.add_argument("--leaf", help="selected path endpoint; exactly one explicit session required")
    build.set_defaults(handler=_dispatch)

    inspect = commands.add_parser("inspect-source", help="inspect raw source metadata or one exact record")
    inspect.add_argument("--source", required=True, type=Path)
    inspect.add_argument("--entry", help="raw entry ID; emits analyst evidence, not model context")
    _paging(inspect)
    inspect.set_defaults(handler=_dispatch)

    show = commands.add_parser("show", help="show a bounded raw parent path before a recorded response")
    show.add_argument("--run", required=True, type=Path)
    show.add_argument("--continuation", "--response-candidate", dest="candidate", required=True,
                      help="response_candidate_id from 03-response-candidates.jsonl (T0, not verified invocation)")
    _paging(show)
    show.set_defaults(handler=_dispatch)

    diff = commands.add_parser("diff", help="compare raw parent paths for two responses in one actor")
    diff.add_argument("--run", required=True, type=Path)
    diff.add_argument("--from", dest="from_id", required=True)
    diff.add_argument("--to", dest="to_id", required=True)
    _paging(diff)
    diff.set_defaults(handler=_dispatch)

    interleaving = commands.add_parser("interleaving", help="inspect recorded subagent episodes on one ancestor path")
    interleaving.add_argument("--run", required=True, type=Path)
    interleaving.add_argument("--source", dest="source_id", help="source_id; required for multiple sources")
    cut = interleaving.add_mutually_exclusive_group()
    cut.add_argument("--leaf", help="raw path endpoint; required when the source has several conversation leaves")
    cut.add_argument("--continuation", dest="candidate", help="inspect only the parent cut of this response candidate")
    interleaving.add_argument("--view", choices=("episodes", "queries", "observations", "user_roles", "gaps"),
                              default="episodes")
    _paging(interleaving)
    interleaving.set_defaults(handler=_dispatch, limit=10)

    validate = commands.add_parser("validate", help="recompute T0 inventory from its frozen sources")
    validate.add_argument("--run", required=True, type=Path)
    validate.add_argument("--check-originals", action="store_true",
                          help="also fail if live original paths are missing or differ from frozen evidence")
    validate.set_defaults(handler=_dispatch)


def add_subparsers(subparsers: argparse._SubParsersAction) -> None:
    """Register ``context``; each leaf supplies ``args.handler(args) -> int``."""
    parser = subparsers.add_parser("context", help="raw session inventory (T0); model visibility is unestablished")
    _commands(parser)


def _emit(value: Any, bound: int = 32768) -> None:
    data = canonical(value)
    if len(data) > bound:
        raise InventoryError(f"VIEW_TOO_LARGE bytes={len(data)} max_bytes={bound}; reduce --limit or increase --max-bytes")
    sys.stdout.write(data.decode("utf-8"))


def _candidate(inventory: dict[str, list[dict[str, Any]]], candidate_id: str) -> dict[str, Any]:
    for row in inventory[INDEX_NAMES[2]]:
        if row["response_candidate_id"] == candidate_id:
            return row
    raise InventoryError(f"RESPONSE_CANDIDATE_NOT_FOUND id={candidate_id}")


def _page(rows: list[dict[str, Any]], args: argparse.Namespace) -> dict[str, Any]:
    end = args.offset + args.limit
    return {"offset": args.offset, "total": len(rows), "rows": rows[args.offset:end],
            "has_more": end < len(rows)}


def _inspect(args: argparse.Namespace) -> dict[str, Any]:
    result = inspect_source(args.source, entry_id=args.entry)
    if args.entry is None:
        result["entries"] = _page(result["entries"], args)
        selected = {row["entry_id"] for row in result["entries"]["rows"]}
        result["response_candidates"] = [row for row in result["response_candidates"]
                                         if row["response_entry_id"] in selected]
    return result


def _show(args: argparse.Namespace) -> dict[str, Any]:
    inventory = validate_bundle(args.run)
    candidate = _candidate(inventory, args.candidate)
    source = next(row for row in inventory[INDEX_NAMES[0]] if row["source_id"] == candidate["source_id"])
    return {"fidelity_tier": FIDELITY, "evidence_kind": "raw_ancestor_path",
            "model_visibility": "not_reconstructed", "response_candidate": candidate,
            "raw_source": {"path": source["raw_path"], "sha256": source["sha256"]},
            "ancestors": _page(raw_ancestor_rows(inventory, candidate), args)}


def _diff(args: argparse.Namespace) -> dict[str, Any]:
    inventory = validate_bundle(args.run)
    left = _candidate(inventory, args.from_id)
    right = _candidate(inventory, args.to_id)
    if left["actor_id"] != right["actor_id"]:
        raise InventoryError("CROSS_ACTOR_DIFF compare raw paths within one actor")
    before = raw_ancestor_rows(inventory, left)
    after = raw_ancestor_rows(inventory, right)
    before_ids, after_ids = {r["entry_id"] for r in before}, {r["entry_id"] for r in after}
    common = 0
    for a, b in zip(before, after):
        if a["entry_id"] != b["entry_id"]:
            break
        common += 1
    relationship = "different_branches"
    if args.from_id == args.to_id:
        relationship = "same_response"
    elif left["response_entry_id"] in after_ids:
        relationship = "from_response_is_ancestor"
    elif right["response_entry_id"] in before_ids:
        relationship = "to_response_is_ancestor"
    return {"fidelity_tier": FIDELITY, "comparison": "explicit_raw_path_difference",
            "model_visibility": "not_reconstructed", "actor_id": left["actor_id"],
            "from_response_candidate_id": args.from_id, "to_response_candidate_id": args.to_id,
            "relationship": relationship, "common_prefix_count": common,
            "added": _page([r for r in after if r["entry_id"] not in before_ids], args),
            "removed": _page([r for r in before if r["entry_id"] not in after_ids], args)}


def _interleaving(args: argparse.Namespace) -> dict[str, Any]:
    result = inspect_interleaving(args.run, source_id=args.source_id, leaf=args.leaf,
                                  continuation=args.candidate)
    rows = result[args.view]
    for name in ("episodes", "queries", "observations", "user_roles", "gaps"):
        del result[name]
    result["view"] = args.view
    result[args.view] = _page(rows, args)
    return result


def _dispatch(args: argparse.Namespace) -> int:
    try:
        if args.context_action == "reconstruct":
            _emit(reconstruct(output=args.output, sessions=args.session,
                              forensic_run=args.forensic_run, leaf=args.leaf))
        elif args.context_action == "inspect-source":
            _emit(_inspect(args), args.max_bytes)
        elif args.context_action == "show":
            _emit(_show(args), args.max_bytes)
        elif args.context_action == "diff":
            _emit(_diff(args), args.max_bytes)
        elif args.context_action == "interleaving":
            _emit(_interleaving(args), args.max_bytes)
        else:
            inventory = validate_bundle(args.run, check_originals=args.check_originals)
            _emit({"status": "valid", "fidelity_tier": FIDELITY,
                   "source_count": len(inventory[INDEX_NAMES[0]]),
                   "original_source_liveness": "passed" if args.check_originals else "not_checked",
                   "model_visibility": "not_run", "analysis": "not_run"})
        return 0
    except (InventoryError, OSError, UnicodeError, ValueError) as exc:
        print(f"ERROR CONTEXT_INVENTORY {exc}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    _commands(parser)
    args = parser.parse_args(argv)
    return args.handler(args)
