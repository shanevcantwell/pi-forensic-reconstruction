"""Orchestrate collection and materialization around the original forensic tools.

This module owns stage order, run-file ownership, and readiness reporting. The
``legacy`` boundary mediates access to the original parsers, CLIs, and validators.
The original scripts retain session interpretation. ``receipt`` owns integrity
checks; ``publication`` owns writer exclusion, staged replacement, and rollback.

Collection publishes a new directory. Materialization rebuilds mechanical
artifacts in a copy, preserves analyst work, and publishes only its owned files.
Neither phase creates analyst findings or certifies semantic completion.
"""
from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import legacy
from .legacy import SKILL_DIR, ToolError
from .publication import check_pending, file_hashes, locked, publish, sync_directory
from .receipt import (
    COLLECTED,
    DECISIONS,
    DYNAMIC,
    RECEIPT,
    VERSION,
    Receipt,
    artifact,
    check_artifacts,
    check_sources,
    clean_path,
    digest,
    json_text,
    load,
)


def run_path(value: str) -> Path:
    """Resolve a caller path only after checking its line-list-safe spelling.

    Validate again after expansion because the resolved path is what the bundle
    records. Tabs, line breaks, and surrounding whitespace cannot round-trip
    through the existing selected-session and TSV formats.
    """
    clean_path(value)
    path = Path(value).expanduser().resolve()
    clean_path(str(path))
    return path


def output(value: dict) -> None:
    """Emit the canonical one-line JSON result used by the unified CLI."""
    print(json_text(value), end="")


def git(repo: Path, *args: str) -> str:
    """Read Git metadata, translating command failure into the wrapper error."""
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True)
    if result.returncode:
        raise ToolError(f"GIT_READ repo={repo}: {result.stderr.strip()}")
    return result.stdout.rstrip("\n")


def source_files(roots: list[str], subject: str) -> list[str]:
    """Return sorted, deduplicated paths containing the literal subject bytes.

    Search ignored regular files too. Prune .git entries during directory walks
    and exclude file and directory symlinks encountered beneath roots. These paths later supply file
    corroboration, not the Pi-session candidate set. Read/traversal errors fail
    collection instead of silently reducing its scope.
    """
    needle = subject.encode("utf-8")
    candidates: set[Path] = set()

    def traversal_error(exc: OSError) -> None:
        raise exc

    for value in roots:
        root = Path(value)
        if root.is_file():
            candidates.add(root.resolve())
        elif root.is_dir():
            for directory, dirs, files in os.walk(root, followlinks=False, onerror=traversal_error):
                dirs[:] = sorted(name for name in dirs if name != ".git"
                                 and not (Path(directory) / name).is_symlink())
                for name in sorted(files):
                    if name == ".git":
                        continue
                    path = Path(directory) / name
                    if not path.is_symlink() and path.is_file():
                        candidates.add(path.resolve())
        else:
            raise ToolError(f"SEARCH_ROOT: not a file or directory: {root}")
    matches = []
    for path in sorted(candidates):
        with path.open("rb") as handle:
            tail = b""
            while block := handle.read(1024 * 1024):
                chunk = tail + block
                if needle in chunk:
                    matches.append(clean_path(str(path)))
                    break
                # Retain enough overlap to find a subject split across reads.
                # A one-byte subject needs no overlap; [-0:] would retain it all.
                if len(needle) > 1:
                    tail = chunk[-(len(needle) - 1):]
                else:
                    tail = b""
    return matches


def tool_provenance() -> dict:
    """Fingerprint consumed code; Git identity is optional descriptive metadata.

    The per-file hashes, not the checkout commit alone, bind a collection to the
    code that produced it. Materialization refuses to reuse different code.
    """
    paths = [SKILL_DIR / "forensic_reconstruction.py", SKILL_DIR / "run_bundle_schema.json"]
    paths += sorted((SKILL_DIR / "scripts").glob("*.py"))
    paths += sorted((SKILL_DIR / "forensic_tool").glob("*.py"))
    paths += sorted((SKILL_DIR / "context_inventory").glob("*.py"))
    result = {
        "bundle_schema_version": legacy.schema()["schema_version"],
        "script_metadata_schema_version": 1,
        "sha256": {str(path.relative_to(SKILL_DIR)): digest(path) for path in paths},
    }
    try:
        result["git_commit"] = git(SKILL_DIR, "rev-parse", "HEAD")
        result["release_tags"] = git(SKILL_DIR, "tag", "--points-at", "HEAD").splitlines()
    except ToolError:
        result["git_commit"] = None
        result["release_tags"] = []
    return result


def collect(args) -> int:
    """Create a new receipt-backed run and stop at candidate disposition.

    Repositories and sessions remain read-only. All collection outputs are built
    beside the destination and renamed into place only after source rechecks.
    Evidence narratives and exclusions start as analyst-editable scaffolds;
    findings, segmentation, and the report are deliberately left uncreated.
    """
    run = run_path(args.run)
    if (
        not args.subject
        or not args.subject.strip()
        or any(c in args.subject for c in "\r\n\0")
    ):
        raise ToolError("SUBJECT: a nonempty single-line literal is required")
    run.parent.mkdir(parents=True, exist_ok=True)
    with locked(run):
        if run.exists():
            raise ToolError(f"RUN_EXISTS: collect requires a new run: {run}")

        # Resolve scope once. Keep first-seen repository order, and freeze "now"
        # so the window collector and the recorded scope use the same end time.
        repos = []
        for value in args.repo:
            repo = clean_path(git(run_path(value), "rev-parse", "--show-toplevel"))
            if repo not in repos:
                repos.append(repo)
        search_roots = [str(run_path(value)) for value in args.search_root] or repos
        session_roots = [str(run_path(value)) for value in args.session_root]
        for value in session_roots:
            if not Path(value).exists():
                raise ToolError(f"SESSION_ROOT: does not exist: {value}")
        until = datetime.now(timezone.utc).isoformat() if args.until == "now" else args.until
        inputs = {
            "subject": args.subject,
            "since": args.since,
            "until": until,
            "repos": repos,
            "search_roots": search_roots,
            "session_roots": session_roots,
            "caller_target": args.target,
        }
        # Discover subject files before creating scope text that could match itself.
        subjects = source_files(search_roots, args.subject)
        with tempfile.TemporaryDirectory(prefix=f".{run.name}.collect-", dir=run.parent) as temporary:
            stage = Path(temporary)

            # Collect through the original CLIs. Origin history is intentionally
            # unbounded; it is a separate evidence axis from the time window.
            repo_args = []
            for repo in repos:
                repo_args.extend(["--repo", repo])
            window_args = [
                *repo_args,
                "--kind", "GIT-WIN",
                "--since", args.since,
                "--until", until,
                "--output", str(stage / "01-git-window.jsonl"),
            ]
            legacy.execute("collect_git.py", window_args)
            origin_args = [
                *repo_args,
                "--kind", "GIT-ORIGIN",
                "--subject", args.subject,
                "--output", str(stage / "01-git-origin.jsonl"),
            ]
            legacy.execute("collect_git.py", origin_args)
            discovery = ["--subject", args.subject]
            for value in session_roots:
                discovery.extend(["--root", value])
            legacy.execute("discover_sessions.py", discovery, output=stage / "02-candidates.jsonl")
            candidates = legacy.candidate_paths(stage / "02-candidates.jsonl")

            # A candidate may change after discovery. Capture only bytes that
            # still satisfy the original Pi-envelope and literal-subject rule.
            sources = {}
            for path in candidates:
                safe_path = clean_path(path)
                sources[safe_path] = legacy.capture_candidate_hash(Path(path), args.subject)

            # These machine indexes are receipted. The Markdown scaffolds below
            # are not: the analyst must be able to ground and amend them later.
            scope_lists = [
                ("00-repos.txt", repos),
                ("00-search-terms.txt", [args.subject]),
                ("00-subject-files.txt", subjects),
            ]
            for name, lines in scope_lists:
                (stage / name).write_text("".join(value + "\n" for value in lines), encoding="utf-8")
            checkouts = []
            for repo in repos:
                checkouts.append({
                    "repository": repo,
                    "branch": git(Path(repo), "branch", "--show-current"),
                    "head": git(Path(repo), "rev-parse", "HEAD"),
                    "scope": "analysis-time checkout",
                })
            (stage / "03-analysis-checkouts.txt").write_text("".join(json_text(row) for row in checkouts), encoding="utf-8")
            tool = tool_provenance()
            scope = ("# Scope and method\n\nCollected inputs (caller target is a claim to ground):\n\n"
                     + "```json\n" + json.dumps(inputs, ensure_ascii=False, indent=2) + "\n```\n\n"
                     + "Tool provenance and exact consumed-file hashes: forensic-tool.json.\n"
                     + f"Bundle schema: {tool['bundle_schema_version']}; script metadata schema: 1.\n"
                     + f"Consumed skill Git commit: {tool['git_commit'] or 'unavailable'}; release tags: {tool['release_tags']}.\n\n"
                     + "Git origin search is unbounded. Session discovery tests literal byte containment, not target identity.\n"
                     + "Subject-file search includes regular files beneath the explicit roots, excluding .git directories; it excludes file and directory symlinks encountered beneath roots.\n"
                     + "File mtime/ctime are corroborators, not dates of an in-place edit or creation.\n"
                     + "Complete target grounding, scope limitations, and interpretation in this document before the final gate.\n")
            (stage / "00-scope-and-method.md").write_text(scope, encoding="utf-8")
            (stage / "01-git-evidence.md").write_text(
                "# Git evidence\n\nWindow rows: 01-git-window.jsonl. Unbounded origin rows: 01-git-origin.jsonl.\n"
                "Current checkout observations: 03-analysis-checkouts.txt; these do not establish historical session branches.\n",
                encoding="utf-8")
            (stage / "02-session-evidence.md").write_text(
                f"# Session evidence\n\nDiscovery contains {len(candidates)} candidate(s): 02-candidates.jsonl.\n"
                "Containment does not establish caller-target identity. Record raw session_info.name evidence and any exclusion rationale here.\n",
                encoding="utf-8")
            (stage / "03-excluded-candidates.txt").write_bytes(b"")
            (stage / "README.md").write_text(
                "# Forensic run\n\nScope and time window: 00-scope-and-method.md. Repositories: 00-repos.txt.\n"
                "Evidence: 01-git-evidence.md and 02-session-evidence.md. Primary report: REPORT.md (analyst-authored).\n"
                "Run the unified tool's status and validate commands for current mechanical status; collection and materialization do not complete analysis.\n",
                encoding="utf-8")
            collection_hashes = {name: digest(stage / name) for name in sorted(COLLECTED)}
            Receipt(
                schema_version=VERSION,
                phase="collected",
                inputs=inputs,
                tool=tool,
                artifacts=collection_hashes,
                sources=sources,
                materialization_inputs={},
            ).write(stage)

            # Recheck sources and sync files before publishing the new directory.
            # Check the destination again to catch a creation during staging.
            check_sources(load(stage), candidates)
            for path in stage.iterdir():
                with path.open("rb") as handle:
                    os.fsync(handle.fileno())
            sync_directory(stage)
            if run.exists():
                raise ToolError(f"RUN_EXISTS: {run}")
            os.rename(stage, run)
            sync_directory(run.parent)
    output({
        "state": "READY_FOR_CANDIDATE_DISPOSITION",
        "run": str(run),
        "candidates": len(candidates),
        "bundle_schema": "not_run",
    })
    return 0


def generated_names(run: Path) -> set[str]:
    """Return fixed mechanical outputs plus numbered outputs already present.

    Fixed names remain in the set even when their valid result is empty. Numbered
    files depend on the current selection and recovery decisions; old ones must
    be removed from staging and pruned from the published run only after success.
    """
    numbered_names = set()
    patterns = [
        "04-session-*.chrono.jsonl",
        "04-session-*.err",
        "04-recovery-*.jsonl",
    ]
    for pattern in patterns:
        for path in run.glob(pattern):
            numbered_names.add(path.name)
    return DYNAMIC | numbered_names


def preserve_analyst_triggers(run: Path, stage: Path) -> list[list[str]]:
    """Merge prior analyst cells into freshly derived recovery decisions.

    Both TSVs are parsed by the original validators. Fresh identity and machine
    trigger fields remain authoritative; only the canonical analyst-trigger
    cell is carried forward, keyed by exact path and matching session identity.
    Missing prior rows or a removed session's nonempty analyst cells must fail
    rather than silently erase work. Only the staged TSV is rewritten.
    """
    fresh = legacy.read_decisions(stage)
    previous_selected = run / "03-selected-sessions.txt"
    if not (run / DECISIONS).exists():
        # A first materialization has no prior selection or decision table. Once
        # a selection exists, a missing table could conceal analyst triggers.
        if previous_selected.exists():
            raise ToolError("RECOVERY_DECISION_SET: previous decisions are missing; analyst state cannot be recovered implicitly")
        return fresh
    old = legacy.read_decisions(run)
    if previous_selected.exists():
        expected = previous_selected.read_text(encoding="utf-8").splitlines()
        previous_paths = {row[1] for row in old}
        if previous_paths != set(expected):
            raise ToolError("RECOVERY_DECISION_SET: previous decisions must cover the previous selected session set before regeneration")

    # TSV columns: session_id, path, decision, machine_triggers, analyst_triggers.
    # Update fresh rows in place so their original analyzer order is preserved;
    # iterating prior rows must not determine the new diagnostic numbering.
    by_path = {row[1]: row for row in fresh}
    for row in old:
        previous_id, path, _, machine, analyst = row
        current = by_path.get(path)
        if current is None:
            if json.loads(analyst):
                raise ToolError(f"ANALYST_TRIGGERS_UNSELECTED: {path}; retain or explicitly reconcile those triggers first")
            continue
        if current[0] != previous_id or current[3] != machine:
            raise ToolError(f"RECOVERY_MACHINE_CHANGED: {path}; existing identity/machine fields disagree with canonical source")
        current[4] = analyst
        if json.loads(current[3]) or json.loads(analyst):
            current[2] = "required"
        else:
            current[2] = "not_required"
    legacy.write_decisions(stage, fresh)
    return fresh


def stat_subjects(run: Path) -> None:
    """Write current file-stat corroboration for the collected subject paths.

    An empty path collection produces a valid empty file, without a header.
    These observations are not historical edit or creation times; missing paths
    and read failures propagate instead of producing an apparently complete set.
    """
    paths = (run / "00-subject-files.txt").read_text(encoding="utf-8").splitlines()
    with (run / "06-stat.tsv").open("w", encoding="utf-8", newline="") as handle:
        if not paths:
            return
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow(["path", "size_bytes", "mtime_ns", "ctime_ns"])
        for path in paths:
            clean_path(path)
            info = Path(path).stat()
            writer.writerow([path, info.st_size, info.st_mtime_ns, info.st_ctime_ns])


def materialize(args) -> int:
    """Rebuild mechanical evidence from a collected run, preserving analyst work.

    Validate the prior receipt before copying anything. Run the original stages
    sequentially in a private sibling directory, reconcile analyst trigger cells,
    and validate the staged mechanical result. Publication owns the final edit
    check, receipt-last replacement, stale-file pruning, and rollback.

    A successful return means READY_FOR_ANALYSIS, not a completed analyst report.
    """
    run = run_path(args.run)
    if not run.is_dir():
        raise ToolError(f"RUN_MISSING: {run}")
    with locked(run):
        # Refuse interrupted publication, edited mechanical evidence, or a new
        # producer revision before starting. Reusing an old receipt must not
        # silently relabel evidence as the output of the currently loaded code.
        check_pending(run)
        receipt = load(run)
        check_artifacts(run, receipt)
        if tool_provenance()["sha256"] != receipt.tool["sha256"]:
            raise ToolError("TOOL_CHANGED: consumed code differs from collection; collect a new run for this tool revision")

        # Snapshot all top-level files. publish() checks again so a staged result
        # cannot be published against analyst inputs that have changed.
        before = file_hashes(run)
        for name in generated_names(run):
            # Decisions are mixed ownership and are reconciled field by field
            # below. Other generated-looking files need existing receipt cover.
            if (
                (run / name).exists()
                and name not in receipt.artifacts
                and name != DECISIONS
            ):
                raise ToolError(f"UNMANAGED_ARTIFACT: {name}; materialize does not replace legacy or analyst-owned files")
        with tempfile.TemporaryDirectory(prefix=f".{run.name}.materialize-", dir=run.parent) as temporary:
            stage = Path(temporary)

            # Keep analyst evidence available to the canonical validators, but
            # remove old mechanical outputs from the copy. The published run
            # stays untouched if any later walk, diagnostic, or validation fails.
            shutil.copytree(run, stage, dirs_exist_ok=True, symlinks=True)
            for name in generated_names(stage):
                artifact(stage, name).unlink(missing_ok=True)

            # Partitioning is still the original script's decision. Exclusions
            # remain analyst input and must not be replaced by an empty scaffold.
            partition_args = [
                "--candidates", str(stage / "02-candidates.jsonl"),
                "--excluded", str(stage / "03-excluded-candidates.txt"),
                "--selected-output", str(stage / "03-selected-sessions.txt"),
            ]
            legacy.execute("partition_candidates.py", partition_args)
            selected = (stage / "03-selected-sessions.txt").read_text(encoding="utf-8").splitlines()
            for path in selected:
                clean_path(path)

            # The collection binds every discovered candidate, even excluded
            # ones. Checking only selected paths would weaken that provenance.
            check_sources(receipt, list(receipt.sources))

            # Selection order defines stable one-based session artifact names.
            # All leaves and error sidecars belong to the same selected session.
            for index, path in enumerate(selected, 1):
                legacy.execute(
                    "walk_session.py",
                    ["--all-leaves", path],
                    output=stage / f"04-session-{index}.chrono.jsonl",
                    error_output=stage / f"04-session-{index}.err",
                    require_output=True,
                )

            # Recompute machine triggers first, then carry forward analyst
            # triggers. The merged decision determines whether diagnostics run.
            legacy.execute(
                "recovery_analysis.py",
                [str(stage / "03-selected-sessions.txt")],
                output=stage / DECISIONS,
                require_output=True,
            )
            decisions = preserve_analyst_triggers(run, stage)
            index_rows = []
            for session_id, path, decision, _, _ in decisions:
                if decision != "required":
                    continue
                # Diagnostic numbering follows required-decision order, which
                # can differ from the session chronology's numbering.
                number = len(index_rows) + 1
                name = f"04-recovery-{number}.jsonl"
                legacy.execute(
                    "walk_session.py",
                    ["--diagnostic", "--all-leaves", path],
                    output=stage / name,
                    require_output=True,
                )
                index_rows.append([str(number), session_id, path, name])
            legacy.write_recovery_index(stage, index_rows)

            # Match shell glob order, including 1, 10, 11, ..., 2. Input order is
            # significant for the original merger's timestamp ties/unknowns.
            inputs = [stage / "01-git-window.jsonl"]
            inputs.extend(sorted(stage.glob("01-git-origin*.jsonl")))
            inputs.extend(sorted(stage.glob("04-session-*.chrono.jsonl")))
            legacy.execute(
                "merge_timeline.py",
                [str(path) for path in inputs],
                output=stage / "05-timeline.jsonl",
                require_output=True,
            )
            stat_subjects(stage)

            # This gate checks mechanical axes only. It must not require or
            # manufacture findings, semantic segmentation, or a final report.
            problems = legacy.materialized_problems(stage)
            if problems:
                raise ToolError("MATERIALIZED_INVALID: " + json_text(problems).strip())

            # Catch source changes during long walks before any publication.
            check_sources(receipt, list(receipt.sources))
            names = generated_names(stage)
            generated = {name: digest(stage / name) for name in sorted(names)}

            # Retain collection hashes and replace only mechanical output hashes.
            # Exclusions stay analyst-owned input: record their consumed bytes
            # separately so a later edit asks for materialization, not adoption.
            previous_generated = generated_names(run)
            retained = {}
            for name, value in receipt.artifacts.items():
                if name not in previous_generated:
                    retained[name] = value
            materialized_artifacts = {**retained, **generated}
            materialization_inputs = {
                "03-excluded-candidates.txt": digest(run / "03-excluded-candidates.txt"),
            }
            Receipt(
                schema_version=VERSION,
                phase="materialized",
                inputs=receipt.inputs,
                tool=receipt.tool,
                artifacts=materialized_artifacts,
                sources=receipt.sources,
                materialization_inputs=materialization_inputs,
            ).write(stage)
            stale = (set(receipt.artifacts) & previous_generated) - names

            # publish() alone mutates the existing run: it checks the snapshot,
            # removes obsolete owned outputs, installs the receipt last, and
            # rolls back handled failures without overwriting analyst files.
            publish(run, stage, names, stale, before)
    output({
        "state": "READY_FOR_ANALYSIS",
        "run": str(run),
        "selected_sessions": len(selected),
        "recovery_sessions": len(index_rows),
        "bundle_schema": "not_run",
    })
    return 0


def status(args) -> int:
    """Report readiness while keeping receipt integrity and schema axes separate.

    A successfully inspected run returns zero even when it is incomplete. Legacy
    runs may have no wrapper receipt. Always run the original bundle validator
    as its own axis, including when a receipt/source/publication check fails.
    """
    run = run_path(args.run)
    if not run.is_dir():
        raise ToolError(f"RUN_MISSING: {run}")
    with locked(run):
        receipt = None
        integrity = []
        try:
            check_pending(run)
            if (run / RECEIPT).exists():
                receipt = load(run)
                check_artifacts(run, receipt)
                check_sources(receipt, list(receipt.sources))
                if receipt.phase == "materialized":
                    for name, expected in receipt.materialization_inputs.items():
                        if digest(artifact(run, name)) != expected:
                            raise ToolError(f"INPUT_CHANGED: {name}; rerun materialize")
        except (ToolError, OSError, ValueError) as exc:
            # Keep integrity failure visible without attributing it to the v3
            # validator, whose contract does not include the wrapper receipt.
            integrity.append(str(exc))
        problems = legacy.bundle_problems(run)

        # Integrity failures outrank stage readiness. Otherwise distinguish the
        # two unfinished workflow boundaries from complete schema validation.
        valid = not problems and not integrity
        if valid:
            state = "BUNDLE_VALID"
        elif integrity:
            state = "INCOMPLETE"
        elif receipt is not None and receipt.phase == "collected":
            state = "READY_FOR_CANDIDATE_DISPOSITION"
        elif (
            receipt is not None
            and receipt.phase == "materialized"
            and not legacy.materialized_problems(run)
        ):
            state = "READY_FOR_ANALYSIS"
        else:
            state = "INCOMPLETE"
        if integrity:
            receipt_integrity = "failed"
        elif receipt is not None:
            receipt_integrity = "passed"
        else:
            receipt_integrity = "not_applicable"
        value = {
            "state": state,
            "run": str(run),
            "bundle_schema": "failed" if problems else "passed",
            "receipt_integrity": receipt_integrity,
            "integrity_problems": integrity,
            "problems": problems,
            "semantic_analysis": "not_certified",
            "model_visibility": "not_certified",
        }
    if args.json:
        output(value)
    else:
        print(f"{state}: {run}\nBundle-schema axis: {value['bundle_schema']}")
        for problem in integrity:
            print(f"- {problem}")
        for problem in problems:
            print(f"- {problem['code']}: {problem['detail']}")
        print("Semantic truth and model visibility are not certified by this gate.")
    return 0


def validate(args) -> int:
    """Apply wrapper integrity checks, then delegate the unchanged final gate.

    Leave the original validator's stdout, stderr, and exit code intact. It also
    owns the missing-directory diagnostic; a receipt is optional for legacy runs.
    Exclusion edits invalidate a materialized receipt until materialize reruns.
    """
    run = run_path(args.run)
    if not run.is_dir():
        return subprocess.call(legacy.command("validate_run_bundle.py", str(run)))
    with locked(run):
        check_pending(run)
        if (run / RECEIPT).exists():
            receipt = load(run)
            check_artifacts(run, receipt)
            check_sources(receipt, list(receipt.sources))
            for name, expected in receipt.materialization_inputs.items():
                if digest(artifact(run, name)) != expected:
                    raise ToolError(f"INPUT_CHANGED: {name}; rerun materialize")
        return subprocess.call(legacy.command("validate_run_bundle.py", str(run)))
