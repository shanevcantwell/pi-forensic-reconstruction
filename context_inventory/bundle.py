"""Freeze, validate and atomically publish a standalone T0 inventory bundle.

The unified gate preserves legacy v3 validation and checks publication/receipt
integrity for forensic-run intake. An archived inventory validates against its frozen copies; checking live original paths is
a separate, optional axis because logs can move or legitimately receive appends.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from .model import FIDELITY, VERSION, InventoryError, Source, build_inventory, canonical, digest
from .sources import SKILL, WALKER_PATH, load_source, raw_record, read_bytes

MANIFEST = "00-inventory-manifest.json"
INDEX_NAMES = ("01-source-register.jsonl", "02-entry-index.jsonl", "03-response-candidates.jsonl")
VALIDATION = {
    "schema_version": VERSION,
    "fidelity_tier": FIDELITY,
    "axes": {
        "frozen_sources": "passed", "raw_topology": "passed",
        "raw_inventory_parity": "passed", "original_source_liveness": "not_checked",
        "model_visibility": "not_run", "cross_actor_delivery": "not_run", "analysis": "not_run",
    },
}


def _json(data: bytes, name: str) -> Any:
    def reject_constant(value: str) -> None:
        raise InventoryError(f"INVALID_JSON_CONSTANT path={name} value={value}")
    try:
        return json.loads(data, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InventoryError(f"INVALID_JSON path={name}: {exc}") from exc


def _selection(sessions: list[Path], forensic_run: Path | None,
               leaf: str | None) -> tuple[dict[str, Any], list[Path], dict[str, str]]:
    if (bool(sessions) + (forensic_run is not None)) != 1:
        raise InventoryError("SELECTION_REQUIRED use --session or --forensic-run")
    if leaf is not None and (forensic_run is not None or len(sessions) != 1):
        raise InventoryError("LEAF_AMBIGUOUS --leaf requires exactly one explicit --session")
    gate_source_hashes: dict[str, str] = {}
    if forensic_run is not None:
        run = forensic_run.expanduser().resolve()
        gate = SKILL / "forensic_reconstruction.py"
        bundle_validator = SKILL / "scripts" / "validate_run_bundle.py"
        schema = _json((SKILL / "run_bundle_schema.json").read_bytes(), "run_bundle_schema.json")
        selected_name = schema["selected_sessions"]["list"]
        selected_bytes = read_bytes(run / selected_name)
        sessions = [Path(line.strip()) for line in selected_bytes.decode("utf-8").splitlines()
                    if line.strip()]
        # These are acquisition fingerprints, not a substitute for the full gate.
        # No derived source is admitted until that gate succeeds. The later capture
        # must use precisely the bytes against which the gate ran.
        for path in sessions:
            resolved = path.expanduser().resolve()
            gate_source_hashes[str(resolved)] = digest(read_bytes(resolved))
        result = subprocess.run([sys.executable, str(gate), "validate", "--run", str(run)],
                                capture_output=True, text=True, check=False)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout).strip()
            raise InventoryError(f"FORENSIC_GATE_FAILED exit={result.returncode}: {detail}")
        if read_bytes(run / selected_name) != selected_bytes:
            raise InventoryError(f"FORENSIC_SELECTION_DRIFT path={run / selected_name}")
        selection = {
            "kind": "forensic_run", "forensic_run": str(run),
            "selected_file": selected_name, "selected_sha256": digest(selected_bytes),
            "intake_gate_kind": "unified_validate",
            "intake_gate_command": "forensic_reconstruction.py validate --run",
            "intake_gate_command_sha256": digest(gate.read_bytes()),
            "intake_gate_schema_version": schema["schema_version"],
            "intake_gate_validator_sha256": digest(bundle_validator.read_bytes()),
        }
    else:
        selection = {"kind": "explicit_sessions"}
    paths = [path.expanduser().resolve() for path in sessions]
    if len(paths) != len(set(paths)):
        raise InventoryError("SOURCE_DUPLICATE repeated resolved session path")
    if leaf == "":
        raise InventoryError("LEAF_EMPTY nonempty ID required")
    selection.update({"locators": [str(path) for path in paths], "leaf": leaf})
    return selection, paths, gate_source_hashes


def _check_selection(selection: Any) -> dict[str, Any]:
    if not isinstance(selection, dict):
        raise InventoryError("MANIFEST_SELECTION expected object")
    keys = {"kind", "locators", "leaf"}
    if selection.get("kind") == "forensic_run":
        keys |= {"forensic_run", "selected_file", "selected_sha256",
                 "intake_gate_kind", "intake_gate_command", "intake_gate_command_sha256",
                 "intake_gate_schema_version", "intake_gate_validator_sha256"}
        if (type(selection.get("intake_gate_schema_version")) is not int or
                selection["intake_gate_schema_version"] != 3):
            raise InventoryError("MANIFEST_SELECTION forensic gate schema must be 3")
        if (selection.get("intake_gate_kind") != "unified_validate" or
                selection.get("intake_gate_command") != "forensic_reconstruction.py validate --run"):
            raise InventoryError("MANIFEST_SELECTION unsupported intake gate")
        for field in ("forensic_run", "selected_file", "selected_sha256",
                      "intake_gate_command_sha256", "intake_gate_validator_sha256"):
            if not isinstance(selection.get(field), str) or not selection[field]:
                raise InventoryError(f"MANIFEST_SELECTION invalid {field}")
        if selection["selected_file"] != "03-selected-sessions.txt":
            raise InventoryError("MANIFEST_SELECTION unsupported forensic selection file")
        if not Path(selection["forensic_run"]).is_absolute():
            raise InventoryError("MANIFEST_SELECTION forensic_run must be absolute")
        for key in ("selected_sha256", "intake_gate_command_sha256", "intake_gate_validator_sha256"):
            _check_digest(selection[key], key)
    elif selection.get("kind") != "explicit_sessions":
        raise InventoryError("MANIFEST_SELECTION unknown kind")
    if set(selection) != keys:
        raise InventoryError("MANIFEST_SELECTION unexpected fields")
    locators = selection.get("locators")
    if not isinstance(locators, list) or any(not isinstance(p, str) or not p or
                                            not Path(p).is_absolute() for p in locators):
        raise InventoryError("MANIFEST_SELECTION absolute locators required")
    if len(locators) != len(set(locators)):
        raise InventoryError("SOURCE_DUPLICATE repeated source locator")
    if selection["kind"] == "explicit_sessions" and not locators:
        raise InventoryError("SELECTION_EMPTY explicit sessions required")
    leaf = selection.get("leaf")
    if leaf is not None and (not isinstance(leaf, str) or not leaf or len(locators) != 1
                             or selection["kind"] != "explicit_sessions"):
        raise InventoryError("LEAF_AMBIGUOUS one explicit session required")
    return selection


def _check_digest(value: Any, field: str) -> None:
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise InventoryError(f"MANIFEST_HASH invalid {field}")


def _artifacts(inventory: dict[str, list[dict[str, Any]]]) -> dict[str, bytes]:
    output = {name: b"".join(canonical(row) for row in rows)
              for name, rows in inventory.items()}
    output["VALIDATION.json"] = canonical(VALIDATION)
    output["README.md"] = (
        "# Raw context inventory\n\n"
        "Fidelity: **T0_RAW_GRAPH**. This bundle inventories frozen Pi records and "
        "response-parent cuts. It does not reconstruct a model request.\n\n"
        f"Sources: {len(inventory[INDEX_NAMES[0]])}. "
        f"Recorded response candidates: {len(inventory[INDEX_NAMES[2]])}.\n\n"
        "`01-source-register.jsonl` records structural session identities, exact raw labels, "
        "source hashes and missing runtime evidence. `02-entry-index.jsonl` records raw "
        "parents and physical lines. `03-response-candidates.jsonl` records parent cuts "
        "and nearest ancestor responses; a persisted assistant record is not proof of "
        "a distinct invocation. Full raw bytes, including every branch and nested detail, "
        "are frozen under `sources/`. Their presence establishes no model visibility.\n\n"
        "Use `context show --run PATH --continuation RESPONSE_CANDIDATE_ID` to inspect "
        "a bounded raw ancestor path. `context diff` compares two such paths in the same "
        "actor; it does not infer a causal transition between sibling branches.\n\n"
        "`context validate --run PATH` recomputes the indexes from frozen raw bytes "
        "through the canonical walker. Add `--check-originals` to require current source "
        "paths to match those captures. Moving or appending an original does not invalidate "
        "the frozen evidence. The intake forensic-gate metadata is a provenance receipt, "
        "not a new validation of a possibly changed external forensic bundle.\n\n"
        "Runtime identity, conversation transformations, child-actor delivery, system "
        "prompts, tool schemas, provider requests, and behavioral interpretation remain "
        "unestablished. No finding or T1/T2/T3 certification is emitted.\n"
    ).encode("utf-8")
    return output


def _manifest(selection: dict[str, Any], sources: list[Source],
              artifacts: dict[str, bytes]) -> dict[str, Any]:
    return {
        "schema_version": VERSION, "kind": "forensic_context_inventory",
        "fidelity_tier": FIDELITY,
        "generator": {"name": "context_inventory", "version": VERSION,
                      "walker_sha256": digest(WALKER_PATH.read_bytes())},
        "selection": selection,
        "sources": [{"locator": source.locator, "sha256": source.sha256,
                     "size_bytes": source.size_bytes} for source in sources],
        "artifacts": {name: digest(content) for name, content in artifacts.items()},
    }


def _assert_originals(sources: list[Source]) -> None:
    for source in sources:
        if digest(read_bytes(Path(source.locator))) != source.sha256:
            raise InventoryError(f"SOURCE_DRIFT path={source.locator}")


def inspect_source(path: Path, *, entry_id: str | None = None) -> dict[str, Any]:
    """Inspect a stable private capture as raw evidence, never model-visible input.

    Without an entry ID, return the source summary, normalized entry index and
    response candidates. The CLI bounds and pages those rows before display.
    With an entry ID, return one exact parsed raw record and its physical line.
    """
    original = path.expanduser().resolve()
    data = read_bytes(original)
    with tempfile.TemporaryDirectory(prefix="forensic-context-inspect-") as tmp:
        frozen = Path(tmp) / "source.jsonl"
        frozen.write_bytes(data)
        source = load_source(frozen, str(original))
        inventory = build_inventory([source])
        result = {"fidelity_tier": FIDELITY, "evidence_kind": "raw_analyst_evidence",
                  "source": inventory[INDEX_NAMES[0]][0]}
        if entry_id is not None:
            result["record"] = raw_record(frozen, entry_id)
        else:
            result["entries"] = inventory[INDEX_NAMES[1]]
            result["response_candidates"] = inventory[INDEX_NAMES[2]]
    if read_bytes(original) != data:
        raise InventoryError(f"SOURCE_DRIFT path={original}")
    return result


def reconstruct(*, output: Path, sessions: list[Path] | None = None,
                forensic_run: Path | None = None, leaf: str | None = None) -> dict[str, Any]:
    """Create a new complete inventory, refusing destinations observed to exist.

    The final existence check and rename are not atomic no-replace: an empty
    destination created between them can be replaced (see ROADMAP.md's
    TRACK_RISK — empty-destination rename race).
    """
    output = output.expanduser().absolute()
    if output.exists() or output.is_symlink():
        raise InventoryError(f"OUTPUT_EXISTS path={output}")
    selection, paths, gate_source_hashes = _selection(sessions or [], forensic_run, leaf)
    output.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    try:
        (staging / "sources").mkdir()
        sources: list[Source] = []
        for path in paths:
            data = read_bytes(path)
            if str(path) in gate_source_hashes and digest(data) != gate_source_hashes[str(path)]:
                raise InventoryError(f"SOURCE_DRIFT path={path}: changed during forensic gate")
            frozen = staging / "sources" / f"sha256-{digest(data)}.jsonl"
            frozen.write_bytes(data)
            sources.append(load_source(frozen, str(path), leaf))
        inventory = build_inventory(sources)
        artifacts = _artifacts(inventory)
        for name, content in artifacts.items():
            (staging / name).write_bytes(content)
        manifest = _manifest(selection, sources, artifacts)
        (staging / MANIFEST).write_bytes(canonical(manifest))
        validate_bundle(staging)
        _assert_originals(sources)
        if selection["kind"] == "forensic_run":
            selected = Path(selection["forensic_run"]) / selection["selected_file"]
            if digest(read_bytes(selected)) != selection["selected_sha256"]:
                raise InventoryError(f"FORENSIC_SELECTION_DRIFT path={selected}")
        for path in sorted(staging.rglob("*")):
            if path.is_file():
                with path.open("rb") as handle:
                    os.fsync(handle.fileno())
        if output.exists() or output.is_symlink():
            raise InventoryError(f"OUTPUT_EXISTS path={output}")
        os.rename(staging, output)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return {"output": str(output.resolve()), "fidelity_tier": FIDELITY,
            "source_count": len(sources),
            "response_candidate_count": len(inventory[INDEX_NAMES[2]])}


def validate_bundle(run: Path, *, check_originals: bool = False
                    ) -> dict[str, list[dict[str, Any]]]:
    """Recompute canonical artifacts, not merely hashes/claims listed in a manifest.

    This is an independent raw read through the same canonical walker. It is not
    an independent implementation of that walker's topology rules, nor a source
    authenticity attestation.
    """
    run = run.expanduser().resolve()
    if not run.is_dir():
        raise InventoryError(f"BUNDLE_DIRECTORY path={run}")
    for path in run.rglob("*"):
        if path.is_symlink():
            raise InventoryError(f"ARTIFACT_SYMLINK path={path}")
    manifest = _json((run / MANIFEST).read_bytes(), MANIFEST)
    expected_keys = {"schema_version", "kind", "fidelity_tier", "generator",
                     "selection", "sources", "artifacts"}
    if not isinstance(manifest, dict) or set(manifest) != expected_keys:
        raise InventoryError("MANIFEST_FIELDS unexpected fields")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != VERSION:
        raise InventoryError("MANIFEST_VERSION unsupported inventory schema")
    selection = _check_selection(manifest["selection"])
    recipes = manifest["sources"]
    if not isinstance(recipes, list) or len(recipes) != len(selection["locators"]):
        raise InventoryError("MANIFEST_SOURCES selection mismatch")
    sources: list[Source] = []
    raw_paths: set[str] = set()
    for locator, recipe in zip(selection["locators"], recipes):
        if not isinstance(recipe, dict) or set(recipe) != {"locator", "sha256", "size_bytes"}:
            raise InventoryError("MANIFEST_SOURCE_FIELDS unexpected source fields")
        if recipe["locator"] != locator:
            raise InventoryError("MANIFEST_SOURCE_ORDER selection mismatch")
        _check_digest(recipe["sha256"], "source.sha256")
        if type(recipe["size_bytes"]) is not int or recipe["size_bytes"] <= 0:
            raise InventoryError("MANIFEST_SOURCE_SIZE positive integer required")
        relative = f"sources/sha256-{recipe['sha256']}.jsonl"
        raw_paths.add(relative)
        data = read_bytes(run / relative)
        if digest(data) != recipe["sha256"] or len(data) != recipe["size_bytes"]:
            raise InventoryError(f"FROZEN_SOURCE_DRIFT path={relative}")
        sources.append(load_source(run / relative, locator, selection["leaf"]))
    inventory = build_inventory(sources)
    artifacts = _artifacts(inventory)
    expected_manifest = _manifest(selection, sources, artifacts)
    if canonical(manifest) != canonical(expected_manifest):
        raise InventoryError("MANIFEST_PARITY manifest differs from recomputed contract")
    expected_files = set(artifacts) | raw_paths | {MANIFEST}
    actual_files = {path.relative_to(run).as_posix() for path in run.rglob("*") if path.is_file()}
    actual_dirs = {path.relative_to(run).as_posix() for path in run.rglob("*") if path.is_dir()}
    if actual_files != expected_files or actual_dirs != {"sources"}:
        raise InventoryError("ARTIFACT_SET unexpected or missing inventory files/directories")
    if (run / MANIFEST).read_bytes() != canonical(expected_manifest):
        raise InventoryError("MANIFEST_ENCODING canonical JSON required")
    for name, content in artifacts.items():
        if (run / name).read_bytes() != content:
            raise InventoryError(f"INVENTORY_PARITY path={name}")
    if check_originals:
        _assert_originals(sources)
    return inventory


def inspect_interleaving(run: Path, *, source_id: str | None = None,
                         leaf: str | None = None, continuation: str | None = None) -> dict[str, Any]:
    """Analyze recorded interactions on an explicit, validated frozen branch."""
    from .interleaving import analyze

    if leaf is not None and continuation is not None:
        raise InventoryError("SCOPE_CONFLICT choose a leaf or response candidate")
    run = run.expanduser().resolve()
    inventory = validate_bundle(run)
    candidate = None
    if continuation is not None:
        matches = [row for row in inventory[INDEX_NAMES[2]]
                   if row["response_candidate_id"] == continuation]
        if len(matches) != 1:
            raise InventoryError(f"RESPONSE_CANDIDATE_NOT_FOUND id={continuation}")
        candidate = matches[0]
        if source_id is not None and source_id != candidate["source_id"]:
            raise InventoryError("SOURCE_CONFLICT response candidate belongs to a different source")
        source_id = candidate["source_id"]
    choices = [row for row in inventory[INDEX_NAMES[0]]
               if source_id is None or row["source_id"] == source_id]
    if len(choices) != 1:
        raise InventoryError("SOURCE_REQUIRED choose one source_id from 01-source-register.jsonl")
    row = choices[0]
    source = load_source(run / row["raw_path"], row["locator"], row["selected_leaf"])
    if source.sha256 != row["sha256"]:
        raise InventoryError("FROZEN_SOURCE_DRIFT source changed after inventory validation")
    if candidate is not None:
        endpoint, scope_kind = candidate["input_leaf_id"], "response_parent"
    elif leaf is not None:
        endpoint, scope_kind = leaf, "leaf"
    elif source.selected_leaf is not None:
        endpoint, scope_kind = source.selected_leaf, "selected_leaf"
    else:
        endpoints = [entry_id for entry_id in source.leaves if entry_id != source.envelope_id]
        if len(endpoints) != 1:
            raise InventoryError("BRANCH_REQUIRED choose --leaf or --continuation; conversation leaves="
                                 + ",".join(endpoints))
        endpoint, scope_kind = endpoints[0], "sole_conversation_leaf"
    result = analyze(source, endpoint, scope_kind=scope_kind)
    result["scope"]["response_candidate_id"] = continuation
    result["raw_source"] = {"path": row["raw_path"], "sha256": row["sha256"]}
    return result
