from __future__ import annotations

import argparse
import ast
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from context_inventory import add_subparsers
from context_inventory import bundle, cli
from context_inventory.model import InventoryError, canonical, digest, raw_ancestor_rows


class ContextInventoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / "session.jsonl"
        self.output = self.root / "inventory"
        self.rows = [
            {"type": "session", "id": "root", "parentId": None, "version": 3},
            {"type": "session_info", "id": "label", "parentId": "root", "name": "actual label"},
            {"type": "message", "id": "human", "parentId": "label",
             "message": {"role": "user", "content": "other label is only prose"}},
            {"type": "message", "id": "a", "parentId": "human",
             "message": {"role": "assistant", "model": "recorded-model",
                         "provider": "recorded-provider", "content": "first"}},
            {"type": "message", "id": "tool", "parentId": "a", "message": {
                "role": "toolResult", "content": "visible status is not reconstructed",
                "details": {"results": [{"messages": [
                    {"role": "assistant", "content": "child-only secret"}]}]}}},
            {"type": "message", "id": "b", "parentId": "tool",
             "message": {"role": "assistant", "content": "second"}},
            {"type": "message", "id": "sibling-human", "parentId": "human",
             "message": {"role": "user", "content": "branch"}},
            {"type": "message", "id": "c", "parentId": "sibling-human",
             "message": {"role": "assistant", "content": "sibling response"}},
        ]
        self.write_source(self.rows)

    def tearDown(self):
        self.temporary.cleanup()

    def write_source(self, rows, path=None):
        path = path or self.source
        path.write_text("\n".join("" if row is None else json.dumps(row, ensure_ascii=False)
                                  for row in rows) + "\n", encoding="utf-8")
        return path

    def build(self, **kwargs):
        return bundle.reconstruct(output=kwargs.pop("output", self.output),
                                  sessions=kwargs.pop("sessions", [self.source]), **kwargs)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(map(str, args)))
        return code, out.getvalue(), err.getvalue()

    def candidates(self, inventory):
        return {row["response_entry_id"]: row for row in inventory[bundle.INDEX_NAMES[2]]}

    def test_reconstruct_freezes_exact_bytes_and_leaves_walker_and_source_unchanged(self):
        walker = SKILL / "scripts" / "walk_session.py"
        original_walker, original_source = walker.read_bytes(), self.source.read_bytes()
        self.build()
        inventory = bundle.validate_bundle(self.output, check_originals=True)
        source = inventory[bundle.INDEX_NAMES[0]][0]
        self.assertEqual(original_source, (self.output / source["raw_path"]).read_bytes())
        self.assertEqual(digest(original_source), source["sha256"])
        self.assertEqual(original_source, self.source.read_bytes())
        self.assertEqual(original_walker, walker.read_bytes())
        self.assertEqual("T0_RAW_GRAPH", source["fidelity_tier"])
        self.assertEqual([{"name": "actual label", "entry_id": "label", "source_line": 2}], source["labels"])
        self.assertEqual("session_owner_unresolved", source["actor_kind"])

    def test_parent_cut_excludes_response_siblings_and_nested_child_records(self):
        self.build()
        inventory = bundle.validate_bundle(self.output)
        candidates = self.candidates(inventory)
        self.assertEqual({"a", "b", "c"}, set(candidates))
        self.assertEqual("recorded-model", candidates["a"]["recorded_model"])
        self.assertEqual("recorded-provider", candidates["a"]["recorded_provider"])
        self.assertIsNone(candidates["b"]["recorded_model"])
        self.assertIsNone(candidates["b"]["recorded_provider"])
        ancestors = raw_ancestor_rows(inventory, candidates["b"])
        self.assertEqual(["root", "label", "human", "a", "tool"], [row["entry_id"] for row in ancestors])
        self.assertEqual(candidates["a"]["response_candidate_id"], candidates["b"]["previous_response_candidate_id"])
        self.assertIsNone(candidates["c"]["previous_response_candidate_id"])
        self.assertEqual("not_reconstructed", candidates["b"]["visibility_status"])
        self.assertTrue(inventory[bundle.INDEX_NAMES[0]][0]["nested_child_history_field_present"])

    def test_appending_future_records_preserves_existing_response_cuts(self):
        self.build()
        before = bundle.validate_bundle(self.output)
        old = self.candidates(before)["b"]
        self.write_source(self.rows + [
            {"type": "message", "id": "future", "parentId": "b", "message": {"role": "user", "content": "future"}},
            {"type": "message", "id": "future-response", "parentId": "future", "message": {"role": "assistant"}},
        ])
        second = self.root / "later"
        self.build(output=second)
        after = bundle.validate_bundle(second)
        new = self.candidates(after)["b"]
        self.assertEqual(old, new)
        self.assertEqual(raw_ancestor_rows(before, old), raw_ancestor_rows(after, new))
        self.assertNotEqual(before[bundle.INDEX_NAMES[0]][0]["sha256"], after[bundle.INDEX_NAMES[0]][0]["sha256"])

    def test_sibling_insertion_changes_only_raw_envelope_not_ancestor_membership(self):
        self.build()
        before = bundle.validate_bundle(self.output)
        self.write_source(self.rows[:3] + self.rows[6:] + self.rows[3:6])
        second = self.root / "reordered"
        self.build(output=second)
        after = bundle.validate_bundle(second)
        left, right = self.candidates(before)["b"], self.candidates(after)["b"]
        self.assertEqual(left["response_candidate_id"], right["response_candidate_id"])
        self.assertEqual(left["previous_response_candidate_id"], right["previous_response_candidate_id"])
        self.assertEqual([r["entry_id"] for r in raw_ancestor_rows(before, left)],
                         [r["entry_id"] for r in raw_ancestor_rows(after, right)])

    def test_modern_envelope_is_identity_but_not_conversation_ancestor(self):
        self.write_source([
            {"type": "session", "id": "envelope", "parentId": None, "version": 3},
            {"type": "model_change", "id": "conversation", "parentId": None, "modelId": "m"},
            {"type": "message", "id": "response", "parentId": "conversation", "message": {"role": "assistant"}},
        ])
        self.build()
        inventory = bundle.validate_bundle(self.output)
        source = inventory[bundle.INDEX_NAMES[0]][0]
        self.assertEqual(("envelope", "conversation"), (source["session_id"], source["conversation_root_id"]))
        response = self.candidates(inventory)["response"]
        self.assertEqual(["conversation"], [r["entry_id"] for r in raw_ancestor_rows(inventory, response)])
        self.assertIsNone(response["recorded_model"])

    def test_legacy_non_session_root_keeps_walker_identity(self):
        self.write_source([
            {"type": "model_change", "id": "legacy", "parentId": None, "modelId": "m"},
            {"type": "message", "id": "response", "parentId": "legacy", "message": {"role": "assistant"}},
        ])
        self.build()
        source = bundle.validate_bundle(self.output)[bundle.INDEX_NAMES[0]][0]
        self.assertEqual("legacy", source["session_id"])
        self.assertIsNone(source["envelope_id"])
        self.assertIsNone(source["recorded_session_version"])

    def test_selected_leaf_limits_candidates_but_preserves_full_frozen_evidence(self):
        self.build(leaf="b")
        inventory = bundle.validate_bundle(self.output)
        self.assertEqual({"a", "b"}, set(self.candidates(inventory)))
        all_entries = {row["entry_id"]: row for row in inventory[bundle.INDEX_NAMES[1]]}
        self.assertIn("c", all_entries)
        self.assertFalse(all_entries["c"]["in_selected_path"])
        self.assertTrue(all_entries["b"]["in_selected_path"])

    def test_ambiguous_leaf_and_empty_explicit_scope_fail_without_publication(self):
        second = self.write_source([{"type": "session", "id": "second", "parentId": None}], self.root / "second.jsonl")
        with self.assertRaisesRegex(InventoryError, "LEAF_AMBIGUOUS"):
            self.build(sessions=[self.source, second], leaf="b")
        with self.assertRaisesRegex(InventoryError, "SELECTION_REQUIRED"):
            self.build(sessions=[])
        self.assertFalse(self.output.exists())

    def test_invalid_raw_invalidates_whole_capture_and_cleans_staging(self):
        for bad in (
            [{"type": "session", "id": "r", "parentId": None}, {"type": "message", "id": "r", "parentId": None}],
            [{"type": "message", "id": "a", "parentId": "missing"}],
            [{"type": "message", "id": "a", "parentId": "b"}, {"type": "message", "id": "b", "parentId": "a"}],
            [],
        ):
            with self.subTest(bad=bad):
                self.write_source(bad)
                with self.assertRaises(InventoryError):
                    self.build()
                self.assertFalse(self.output.exists())
                self.assertEqual([], list(self.root.glob(".inventory.*")))

    def test_physical_lines_preserve_blanks_and_crlf(self):
        rows = [self.rows[0], None, self.rows[1], None] + self.rows[2:]
        self.write_source(rows)
        self.source.write_bytes(self.source.read_bytes().replace(b"\n", b"\r\n"))
        self.build()
        inventory = bundle.validate_bundle(self.output)
        indexed = {row["entry_id"]: row for row in inventory[bundle.INDEX_NAMES[1]]}
        self.assertEqual(3, indexed["label"]["source_line"])
        self.assertEqual(6, indexed["a"]["source_line"])

    def test_canonical_outputs_are_deterministic_across_destination_paths(self):
        self.build()
        second = self.root / "second-inventory"
        self.build(output=second)
        left = {p.relative_to(self.output): p.read_bytes() for p in self.output.rglob("*") if p.is_file()}
        right = {p.relative_to(second): p.read_bytes() for p in second.rglob("*") if p.is_file()}
        self.assertEqual(left, right)

    def test_validator_recomputes_raw_indexes_even_when_hash_claims_are_rewritten(self):
        self.build()
        candidates = self.output / bundle.INDEX_NAMES[2]
        rows = [json.loads(line) for line in candidates.read_text().splitlines()]
        rows[1]["input_leaf_id"] = "c"
        candidates.write_bytes(b"".join(canonical(row) for row in rows))
        manifest_path = self.output / bundle.MANIFEST
        manifest = json.loads(manifest_path.read_text())
        manifest["artifacts"][candidates.name] = digest(candidates.read_bytes())
        manifest_path.write_bytes(canonical(manifest))
        with self.assertRaisesRegex(InventoryError, "MANIFEST_PARITY"):
            bundle.validate_bundle(self.output)

    def test_frozen_source_drift_and_fidelity_upgrade_fail(self):
        self.build()
        source = next((self.output / "sources").iterdir())
        raw = source.read_bytes()
        source.write_bytes(raw + b"\n")
        with self.assertRaisesRegex(InventoryError, "FROZEN_SOURCE_DRIFT"):
            bundle.validate_bundle(self.output)
        source.write_bytes(raw)
        manifest_path = self.output / bundle.MANIFEST
        manifest = json.loads(manifest_path.read_text())
        manifest["fidelity_tier"] = "T1_CONVERSATION"
        manifest_path.write_bytes(canonical(manifest))
        with self.assertRaisesRegex(InventoryError, "MANIFEST_PARITY"):
            bundle.validate_bundle(self.output)

    def test_original_drift_is_optional_axis_frozen_archive_remains_usable(self):
        self.build()
        self.source.write_bytes(self.source.read_bytes() + b"\n")
        bundle.validate_bundle(self.output)
        with self.assertRaisesRegex(InventoryError, "SOURCE_DRIFT"):
            bundle.validate_bundle(self.output, check_originals=True)
        self.source.unlink()
        bundle.validate_bundle(self.output)
        code, stdout, stderr = self.run_cli("validate", "--run", self.output, "--check-originals")
        self.assertEqual(1, code)
        self.assertEqual("", stdout)
        self.assertIn("ERROR CONTEXT_INVENTORY", stderr)

    def test_original_change_during_build_aborts_publication(self):
        real_validate = bundle.validate_bundle

        def change_source_after_validation(run, **kwargs):
            result = real_validate(run, **kwargs)
            self.source.write_bytes(self.source.read_bytes() + b"\n")
            return result

        with mock.patch.object(bundle, "validate_bundle", side_effect=change_source_after_validation):
            with self.assertRaisesRegex(InventoryError, "SOURCE_DRIFT"):
                self.build()
        self.assertFalse(self.output.exists())
        self.assertEqual([], list(self.root.glob(".inventory.*")))

    def test_existing_output_and_publication_failure_preserve_prior_files(self):
        self.output.mkdir()
        sentinel = self.output / "analyst.txt"
        sentinel.write_text("preserve me")
        with self.assertRaisesRegex(InventoryError, "OUTPUT_EXISTS"):
            self.build()
        self.assertEqual("preserve me", sentinel.read_text())
        new_output = self.root / "new-output"
        with mock.patch.object(bundle.os, "rename", side_effect=OSError("publish failed")):
            with self.assertRaises(OSError):
                self.build(output=new_output)
        self.assertFalse(new_output.exists())
        self.assertEqual([], list(self.root.glob(".new-output.*")))

    def test_bounded_show_diff_and_exact_raw_inspection(self):
        self.build()
        candidates = self.candidates(bundle.validate_bundle(self.output))
        a, b, c = (candidates[key]["response_candidate_id"] for key in ("a", "b", "c"))
        code, out, err = self.run_cli("show", "--run", self.output, "--continuation", b, "--limit", 2)
        self.assertEqual(0, code, err)
        view = json.loads(out)
        self.assertEqual(5, view["ancestors"]["total"])
        self.assertEqual(2, len(view["ancestors"]["rows"]))
        self.assertTrue(view["ancestors"]["has_more"])
        self.assertNotIn("child-only secret", out)
        code, out, err = self.run_cli("diff", "--run", self.output, "--from", a, "--to", b)
        self.assertEqual(0, code, err)
        difference = json.loads(out)
        self.assertEqual("from_response_is_ancestor", difference["relationship"])
        self.assertEqual(3, difference["common_prefix_count"])
        self.assertEqual(["a", "tool"], [row["entry_id"] for row in difference["added"]["rows"]])
        self.assertEqual([], difference["removed"]["rows"])
        code, out, err = self.run_cli("diff", "--run", self.output, "--from", b, "--to", c)
        self.assertEqual(0, code, err)
        difference = json.loads(out)
        self.assertEqual("different_branches", difference["relationship"])
        self.assertEqual(3, difference["common_prefix_count"])
        self.assertEqual(["sibling-human"], [row["entry_id"] for row in difference["added"]["rows"]])
        self.assertEqual(["a", "tool"], [row["entry_id"] for row in difference["removed"]["rows"]])
        for offset, added_ids, removed_ids, removed_has_more in (
            (0, ["sibling-human"], ["a"], True),
            (1, [], ["tool"], False),
        ):
            with self.subTest(diff_offset=offset):
                code, out, err = self.run_cli("diff", "--run", self.output, "--from", b, "--to", c,
                                              "--offset", offset, "--limit", 1)
                self.assertEqual(0, code, err)
                difference = json.loads(out)
                self.assertEqual(3, difference["common_prefix_count"])
                self.assertEqual(1, difference["added"]["total"])
                self.assertEqual(2, difference["removed"]["total"])
                self.assertEqual(offset, difference["added"]["offset"])
                self.assertEqual(offset, difference["removed"]["offset"])
                self.assertEqual(added_ids, [row["entry_id"] for row in difference["added"]["rows"]])
                self.assertEqual(removed_ids, [row["entry_id"] for row in difference["removed"]["rows"]])
                self.assertFalse(difference["added"]["has_more"])
                self.assertEqual(removed_has_more, difference["removed"]["has_more"])
        code, out, err = self.run_cli("inspect-source", "--source", self.source, "--entry", "tool")
        self.assertEqual(0, code, err)
        self.assertEqual("raw_analyst_evidence", json.loads(out)["evidence_kind"])
        self.assertIn("child-only secret", out)
        code, out, err = self.run_cli("show", "--run", self.output, "--continuation", b, "--max-bytes", 256)
        self.assertEqual(1, code)
        self.assertEqual("", out)
        self.assertIn("VIEW_TOO_LARGE", err)

    def test_cross_actor_diff_is_rejected(self):
        second = self.write_source([
            {"type": "session", "id": "second", "parentId": None},
            {"type": "message", "id": "second-response", "parentId": "second", "message": {"role": "assistant"}},
        ], self.root / "second.jsonl")
        self.build(sessions=[self.source, second])
        candidates = self.candidates(bundle.validate_bundle(self.output))
        code, out, err = self.run_cli("diff", "--run", self.output,
                                    "--from", candidates["a"]["response_candidate_id"],
                                    "--to", candidates["second-response"]["response_candidate_id"])
        self.assertEqual(1, code)
        self.assertEqual("", out)
        self.assertIn("CROSS_ACTOR_DIFF", err)

    def test_unified_parser_registration_uses_same_handler(self):
        parser = argparse.ArgumentParser()
        add_subparsers(parser.add_subparsers(required=True))
        args = parser.parse_args(["context", "reconstruct", "--session", str(self.source), "--output", str(self.output)])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(0, args.handler(args))
        bundle.validate_bundle(self.output)

    def test_neutral_core_cannot_import_source_adapters_or_scripts(self):
        tree = ast.parse((SKILL / "context_inventory" / "model.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn(node.module, {"sources", "bundle", "cli", "walk_session"})
            elif isinstance(node, ast.Import):
                self.assertFalse(any("walk_session" in item.name or "sources" in item.name for item in node.names))

    def test_cli_consumes_public_services_without_concrete_source_imports(self):
        tree = ast.parse((SKILL / "context_inventory" / "cli.py").read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn(node.module, {"sources", "context_inventory.sources", "walk_session"})
            elif isinstance(node, ast.Import):
                self.assertFalse(any("walk_session" in item.name or "sources" in item.name for item in node.names))

    def test_symlinks_and_extra_files_are_not_admitted_as_inventory_artifacts(self):
        self.build()
        extra = self.output / "unlisted.txt"
        extra.write_text("extra")
        with self.assertRaisesRegex(InventoryError, "ARTIFACT_SET"):
            bundle.validate_bundle(self.output)
        extra.unlink()
        original = self.output / bundle.INDEX_NAMES[1]
        other = self.root / "copied-index"
        other.write_bytes(original.read_bytes())
        original.unlink()
        original.symlink_to(other)
        with self.assertRaisesRegex(InventoryError, "ARTIFACT_SYMLINK"):
            bundle.validate_bundle(self.output)

    @contextlib.contextmanager
    def legacy_bundle_fixture(self):
        spec = importlib.util.spec_from_file_location("_context_legacy_fixture", Path(__file__).with_name("test_validate_run_bundle.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.RunBundleValidatorTests()
        fixture.setUp()
        try:
            yield fixture
        finally:
            fixture.tearDown()

    def test_forensic_intake_uses_full_gate_and_does_not_modify_existing_artifacts(self):
        with self.legacy_bundle_fixture() as fixture:
            original = {p.name: p.read_bytes() for p in fixture.run_dir.iterdir() if p.is_file()}
            output = fixture.run_dir / "context"
            bundle.reconstruct(output=output, forensic_run=fixture.run_dir)
            self.assertEqual(original, {p.name: p.read_bytes() for p in fixture.run_dir.iterdir() if p.is_file()})
            bundle.validate_bundle(output)
            selection = json.loads((output / bundle.MANIFEST).read_text())["selection"]
            self.assertEqual("unified_validate", selection["intake_gate_kind"])
            self.assertEqual("forensic_reconstruction.py validate --run", selection["intake_gate_command"])
            self.assertEqual(digest((SKILL / "forensic_reconstruction.py").read_bytes()), selection["intake_gate_command_sha256"])
            self.assertEqual(digest((SKILL / "scripts" / "validate_run_bundle.py").read_bytes()), selection["intake_gate_validator_sha256"])
            (fixture.run_dir / "REPORT.md").unlink()
            with self.assertRaisesRegex(InventoryError, "FORENSIC_GATE_FAILED"):
                bundle.reconstruct(output=fixture.run_dir / "invalid", forensic_run=fixture.run_dir)
            self.assertFalse((fixture.run_dir / "invalid").exists())

    def test_pending_forensic_publication_cannot_be_admitted_through_legacy_gate(self):
        with self.legacy_bundle_fixture() as fixture:
            (fixture.run_dir / ".forensic-tool-pending.json").write_text("{}\n")
            fixture.assert_valid()  # v3 does not own the unified publication marker.
            with self.assertRaisesRegex(InventoryError, "PUBLICATION_INTERRUPTED"):
                bundle.reconstruct(output=self.output, forensic_run=fixture.run_dir)
            self.assertFalse(self.output.exists())

    @contextlib.contextmanager
    def unified_bundle_fixture(self):
        spec = importlib.util.spec_from_file_location("_context_unified_fixture", Path(__file__).with_name("test_forensic_tool.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fixture = module.ForensicToolTests()
        fixture.setUp()
        try:
            yield fixture
        finally:
            fixture.doCleanups()

    def test_receipt_source_drift_cannot_be_admitted_as_completed_forensic_bundle(self):
        with self.unified_bundle_fixture() as fixture:
            source = fixture.session()
            fixture.assert_ok(fixture.collect())
            fixture.assert_ok(fixture.materialize())
            fixture.complete_analyst_files()
            fixture.assert_ok(fixture.tool("validate", "--run", fixture.run))
            source.write_bytes(source.read_bytes() + b"\n")
            fixture.assert_ok(fixture.primitive("validate_run_bundle.py", fixture.run))
            with self.assertRaisesRegex(InventoryError, "SOURCE_CHANGED"):
                bundle.reconstruct(output=self.output, forensic_run=fixture.run)
            self.assertFalse(self.output.exists())

    def test_valid_empty_forensic_selection_is_distinct_from_empty_explicit_scope(self):
        with self.legacy_bundle_fixture() as fixture:
            fixture.write("02-candidates.jsonl", "")
            fixture.write("03-selected-sessions.txt", "")
            (fixture.run_dir / "04-session-1.chrono.jsonl").unlink()
            (fixture.run_dir / "04-session-1.err").unlink()
            fixture.write("03-recovery-decisions.tsv", "session_id\tsession_path\tdecision\tmachine_triggers\tanalyst_triggers\n")
            fixture.write("04-recovery-index.tsv", "recovery_id\tsession_id\tsession_path\tdiagnostic_path\n")
            fixture.write("segments.json", '{"sessions":[]}\n')
            fixture.write("segments.md", "# Segmentation\n- No selected sessions.\n")
            bundle.reconstruct(output=self.output, forensic_run=fixture.run_dir)
            inventory = bundle.validate_bundle(self.output)
            self.assertEqual([], inventory[bundle.INDEX_NAMES[0]])
            self.assertEqual([], inventory[bundle.INDEX_NAMES[2]])

    def test_source_append_between_forensic_gate_and_capture_is_rejected(self):
        with self.legacy_bundle_fixture() as fixture:
            real_run = bundle.subprocess.run

            def append_after_gate(*args, **kwargs):
                result = real_run(*args, **kwargs)
                source = Path(fixture.paths[0])
                source.write_bytes(source.read_bytes() + b"\n")
                return result

            with mock.patch.object(bundle.subprocess, "run", side_effect=append_after_gate):
                with self.assertRaisesRegex(InventoryError, "SOURCE_DRIFT"):
                    bundle.reconstruct(output=self.output, forensic_run=fixture.run_dir)
            self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
