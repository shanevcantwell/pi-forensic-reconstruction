#!/usr/bin/env python3
"""One command surface for forensic collection, materialization, and validation."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from context_inventory.interleaving import INTERLEAVING_SCHEMA_VERSION
from context_inventory.model import VERSION as CONTEXT_INVENTORY_VERSION
from forensic_tool import legacy, pipeline
from forensic_tool.receipt import VERSION as RECEIPT_VERSION

ROOT = Path(__file__).resolve().parent
SCRIPT_METADATA_SCHEMA_VERSION = 1


def version_text() -> str:
    """Return release and independent machine-contract versions."""
    release = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    bundle = json.loads((ROOT / "run_bundle_schema.json").read_text(encoding="utf-8"))["schema_version"]
    return "\n".join(
        (
            f"pi-forensic-reconstruction {release}",
            f"bundle {bundle}",
            f"receipt {RECEIPT_VERSION}",
            f"context inventory {CONTEXT_INVENTORY_VERSION}",
            f"interleaving {INTERLEAVING_SCHEMA_VERSION}",
            f"script metadata {SCRIPT_METADATA_SCHEMA_VERSION}",
        )
    )


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    cli.add_argument("--version", action="version", version=version_text())
    commands = cli.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("collect", help="collect evidence into a new run; leaves analyst decisions open")
    collect.add_argument("--run", required=True)
    collect.add_argument("--subject", required=True)
    collect.add_argument("--since", required=True)
    collect.add_argument("--until", default="now")
    collect.add_argument("--repo", action="append", required=True)
    collect.add_argument("--session-root", action="append", default=[])
    collect.add_argument("--search-root", action="append", default=[])
    collect.add_argument("--target", help="caller-supplied target pointer or label, preserved verbatim; not a selector")
    collect.set_defaults(handler=pipeline.collect)
    for name, help_text, handler in [
        ("materialize", "build staged chronology, recovery diagnostics, and timeline", pipeline.materialize),
        ("status", "inspect readiness and canonical bundle-gate problems", pipeline.status),
        ("validate", "run the unchanged v3 completion gate plus receipt integrity", pipeline.validate),
    ]:
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--run", required=True)
        command.set_defaults(handler=handler)
        if name == "status":
            command.add_argument("--json", action="store_true")
    for name, script in legacy.ALIASES.items():
        commands.add_parser(name, add_help=False,
                            help=f"forward all arguments unchanged to scripts/{script}")
    from context_inventory import add_subparsers
    add_subparsers(commands)
    return cli


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in legacy.ALIASES:
        return subprocess.call(legacy.command(legacy.ALIASES[argv[0]], *argv[1:]))
    args = parser().parse_args(argv)
    try:
        return args.handler(args)
    except (legacy.ToolError, OSError, UnicodeError, ValueError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("ERROR INTERRUPTED: operation did not complete", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
