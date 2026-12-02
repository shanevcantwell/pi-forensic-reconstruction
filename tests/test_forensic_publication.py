"""Fault-injection checks at the unified tool's publication and receipt boundary."""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SKILL = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SKILL))

from forensic_tool import legacy, pipeline, publication, receipt
import test_forensic_tool as fixtures


class PublicationBoundaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.run = self.root / "run"
        self.stage = self.root / "stage"
        self.run.mkdir()
        self.stage.mkdir()
        for name, data in {
            "01-existing.txt": b"old evidence\n",
            "04-stale.jsonl": b"old extra\n",
            receipt.RECEIPT: b"old receipt\n",
            "REPORT.md": b"analyst work\n",
        }.items():
            (self.run / name).write_bytes(data)
        for name, data in {
            "01-existing.txt": b"new evidence\n",
            "02-new.txt": b"new extra\n",
            receipt.RECEIPT: b"new receipt\n",
        }.items():
            (self.stage / name).write_bytes(data)
        self.names = {"01-existing.txt", "02-new.txt"}
        self.stale = {"04-stale.jsonl"}
        self.before = publication.file_hashes(self.run)
        self.bytes_before = {p.name: p.read_bytes() for p in self.run.iterdir()}

    def publish(self):
        publication.publish(self.run, self.stage, self.names, self.stale, self.before)

    def assert_originals(self):
        actual = {p.name: p.read_bytes() for p in self.run.iterdir() if p.name != publication.PENDING}
        self.assertEqual(self.bytes_before, actual)

    def test_success_publishes_receipt_last_and_preserves_analysis(self):
        replacements = []
        replace = os.replace
        def record(source, destination):
            replacements.append(Path(destination).name)
            return replace(source, destination)
        with patch.object(publication.os, "replace", side_effect=record):
            self.publish()
        self.assertEqual(receipt.RECEIPT, replacements[-1])
        self.assertEqual(b"analyst work\n", (self.run / "REPORT.md").read_bytes())
        self.assertEqual(b"new evidence\n", (self.run / "01-existing.txt").read_bytes())
        self.assertFalse((self.run / "04-stale.jsonl").exists())
        self.assertFalse((self.run / publication.PENDING).exists())
        self.assertFalse(list(self.root.glob(".run.rollback-*")))

    def test_late_replace_failure_restores_prior_files_and_removes_new_files(self):
        replace = os.replace
        def fail_receipt(source, destination):
            if Path(source).parent == self.stage and Path(source).name == receipt.RECEIPT:
                raise OSError("injected receipt publication failure")
            return replace(source, destination)
        with patch.object(publication.os, "replace", side_effect=fail_receipt):
            with self.assertRaises(OSError):
                self.publish()
        self.assert_originals()
        self.assertFalse((self.run / publication.PENDING).exists())
        self.assertFalse(list(self.root.glob(".run.rollback-*")))

    def test_pending_marker_never_outlives_its_only_recovery_backup(self):
        # A failure durably recording the marker precedes all data replacement.
        sync = publication.sync_directory
        def fail_run_sync(path):
            if path == self.run:
                raise OSError("injected run-directory fsync failure")
            return sync(path)
        with patch.object(publication, "sync_directory", side_effect=fail_run_sync):
            with self.assertRaises((OSError, legacy.ToolError)):
                self.publish()
        self.assert_originals()
        marker = self.run / publication.PENDING
        if marker.exists():
            recorded = json.loads(marker.read_text())
            self.assertTrue(Path(recorded["backup"]).is_dir(), "pending marker points to deleted backup")

    def test_failed_rollback_retains_backup_and_blocks_reuse(self):
        replace = os.replace
        def fail_publish_and_rollback(source, destination):
            source = Path(source)
            if source.parent == self.stage and source.name == receipt.RECEIPT:
                raise OSError("injected publication failure")
            if source.parent.name.startswith(".run.rollback-"):
                raise OSError("injected rollback failure")
            return replace(source, destination)
        with patch.object(publication.os, "replace", side_effect=fail_publish_and_rollback):
            with self.assertRaisesRegex(legacy.ToolError, "PUBLICATION_ROLLBACK_FAILED"):
                self.publish()
        marker = json.loads((self.run / publication.PENDING).read_text())
        backup = Path(marker["backup"])
        self.assertTrue(backup.is_dir())
        self.assertEqual(b"old evidence\n", (backup / "01-existing.txt").read_bytes())
        with self.assertRaisesRegex(legacy.ToolError, "PUBLICATION_INTERRUPTED"):
            publication.check_pending(self.run)

    def test_cleanup_failures_keep_recovery_bytes_and_name_existing_backup(self):
        for rollback in (False, True):
            for phase in ("unlink", "post-unlink-fsync", "marker-restore"):
                with self.subTest(rollback=rollback, phase=phase):
                    # Each fault has an independent real directory generation.
                    self.setUp()
                    marker = self.run / publication.PENDING
                    unlink, sync, replace, opened = Path.unlink, publication.sync_directory, os.replace, Path.open
                    cleanup_reached = False
                    def fail_unlink(path, *args, **kwargs):
                        nonlocal cleanup_reached
                        if path == marker:
                            cleanup_reached = True
                            if phase == "unlink":
                                raise OSError("injected marker unlink cleanup")
                        return unlink(path, *args, **kwargs)
                    def fail_sync(path):
                        if path == self.run and cleanup_reached and phase != "unlink":
                            raise OSError("injected post-unlink cleanup fsync")
                        return sync(path)
                    def fail_replace(source, destination):
                        if rollback and Path(source).parent == self.stage and Path(source).name == receipt.RECEIPT:
                            raise OSError("injected publication before rollback")
                        return replace(source, destination)
                    def fail_open(path, *args, **kwargs):
                        if path == marker and cleanup_reached and phase == "marker-restore":
                            raise OSError("injected marker restoration failure")
                        return opened(path, *args, **kwargs)
                    with patch.object(Path, "unlink", fail_unlink), patch.object(publication, "sync_directory", fail_sync), \
                         patch.object(publication.os, "replace", fail_replace), patch.object(Path, "open", fail_open):
                        with self.assertRaisesRegex(legacy.ToolError, "PUBLICATION_CLEANUP_FAILED") as caught:
                            self.publish()
                    backups = list(self.root.glob(".run.rollback-*"))
                    self.assertEqual(1, len(backups))
                    backup = backups[0]
                    self.assertIn(f"backup={backup}", str(caught.exception))
                    self.assertTrue((backup / "01-existing.txt").is_file())
                    self.assertTrue((backup / receipt.RECEIPT).is_file())
                    self.assertEqual(b"old evidence\n", (backup / "01-existing.txt").read_bytes())
                    self.assertEqual(b"old receipt\n", (backup / receipt.RECEIPT).read_bytes())
                    expected = "injected marker unlink cleanup" if phase == "unlink" else "injected post-unlink cleanup fsync"
                    self.assertIn(expected, str(caught.exception))
                    self.assertEqual(expected, str(caught.exception.__cause__))
                    self.assertNotIn("injected marker restoration failure", str(caught.exception))
                    if phase != "marker-restore":
                        self.assertEqual(str(backup), json.loads(marker.read_text())["backup"])
                        with self.assertRaisesRegex(legacy.ToolError, "PUBLICATION_INTERRUPTED"):
                            publication.check_pending(self.run)
                    else:
                        self.assertFalse(marker.exists())
                    if rollback:
                        self.assert_originals()
                    else:
                        self.assertEqual(b"new evidence\n", (self.run / "01-existing.txt").read_bytes())

    def test_changed_analyst_work_prevents_any_publication(self):
        (self.run / "REPORT.md").write_text("analyst updated this while staging\n")
        now = {p.name: p.read_bytes() for p in self.run.iterdir()}
        with self.assertRaisesRegex(legacy.ToolError, "RUN_CHANGED"):
            self.publish()
        self.assertEqual(now, {p.name: p.read_bytes() for p in self.run.iterdir()})
        self.assertFalse(list(self.root.glob(".run.rollback-*")))

    def test_subject_discovery_excludes_internal_and_external_file_and_directory_links(self):
        search = self.root / "search"
        search.mkdir()
        real = search / "real.txt"
        real.write_text("subject")
        external = self.root / "external.txt"
        external.write_text("subject")
        hidden = search / ".git"
        hidden.mkdir()
        (hidden / "hidden.txt").write_text("subject")
        (search / "internal-file").symlink_to(real)
        (search / "external-file").symlink_to(external)
        (search / "hidden-file").symlink_to(hidden / "hidden.txt")
        (search / "internal-directory").symlink_to(hidden, target_is_directory=True)
        (search / "external-directory").symlink_to(self.stage, target_is_directory=True)
        (self.stage / "external-nested.txt").write_text("subject")
        self.assertEqual([str(real)], pipeline.source_files([str(search)], "subject"))
        # A link to an internal file alone is not a discovery path.
        links = search / "only-links"
        links.mkdir()
        (links / "internal").symlink_to(real)
        self.assertEqual([], pipeline.source_files([str(links)], "subject"))

    def test_cooperating_writer_lock_rejects_second_writer(self):
        with publication.locked(self.run):
            with self.assertRaisesRegex(legacy.ToolError, "RUN_BUSY"):
                with publication.locked(self.run):
                    self.fail("second writer entered")
        with publication.locked(self.run):
            pass


class ReceiptBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.ForensicToolTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_missing_collection_digest_is_rejected_before_mutation(self):
        f = self.fixture
        f.assert_ok(f.collect())
        path = f.run / receipt.RECEIPT
        data = json.loads(path.read_text())
        del data["artifacts"]["01-git-window.jsonl"]
        path.write_text(json.dumps(data))
        (f.run / "01-git-window.jsonl").write_text(
            '{"kind":"GIT-WIN","timestamp":"2026-01-01T00:00:00Z","id":"injected"}\n'
        )
        before = f.snapshot()
        result = f.materialize()
        self.assertNotEqual(0, result.returncode, result.stdout.decode())
        self.assertIn(b"RECEIPT_INVALID", result.stderr)
        self.assertEqual(before, f.snapshot())

    def test_invalid_phase_type_is_a_controlled_receipt_error(self):
        f = self.fixture
        f.assert_ok(f.collect())
        path = f.run / receipt.RECEIPT
        data = json.loads(path.read_text())
        data["phase"] = []
        path.write_text(json.dumps(data))
        result = f.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"RECEIPT_INVALID", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_changed_consumed_tool_hash_preserves_materialized_run(self):
        f = self.fixture
        f.session()
        f.assert_ok(f.collect())
        f.assert_ok(f.materialize())
        path = f.run / receipt.RECEIPT
        data = json.loads(path.read_text())
        data["tool"]["sha256"]["scripts/walk_session.py"] = "0" * 64
        path.write_text(json.dumps(data))
        before = f.snapshot()
        result = f.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"TOOL_CHANGED", result.stderr)
        self.assertEqual(before, f.snapshot())

    def test_malformed_nested_receipt_shapes_fail_without_mutation(self):
        f = self.fixture
        source = f.session()
        f.assert_ok(f.collect())
        path = f.run / receipt.RECEIPT
        original = path.read_text()
        mutations = {
            "repository scalar": lambda data: data["inputs"].update(repos=str(f.repo)),
            "tool hash array": lambda data: data["tool"].update(sha256=[]),
            "source hash object": lambda data: data["sources"].update({str(source): {"sha256": "0" * 64}}),
            "materialization input array": lambda data: data.update(materialization_inputs=[]),
            "boolean version": lambda data: data.update(schema_version=True),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                data = json.loads(original)
                mutate(data)
                path.write_text(json.dumps(data))
                before = f.snapshot()
                result = f.materialize()
                self.assertNotEqual(0, result.returncode)
                self.assertIn(b"RECEIPT_INVALID", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
                self.assertEqual(before, f.snapshot())

    def test_status_keeps_bundle_schema_and_receipt_integrity_separate(self):
        f = self.fixture
        source = f.session()
        f.assert_ok(f.collect())
        f.assert_ok(f.materialize())
        f.complete_analyst_files()
        # Same IDs and topology, changed raw message. Existing v3 gate checks
        # chronology topology, while receipt integrity detects the changed bytes.
        source.write_text(source.read_text().replace("1 a", "changed answer"))
        gate = f.primitive("validate_run_bundle.py", f.run)
        self.assertEqual(0, gate.returncode, gate.stderr.decode())
        result = f.assert_ok(f.tool("status", "--run", f.run, "--json"))
        status = json.loads(result.stdout)
        self.assertEqual("INCOMPLETE", status["state"])
        self.assertEqual("passed", status["bundle_schema"])
        self.assertTrue(status["integrity_problems"])

    def test_collection_binds_discovery_to_the_hashed_candidate_bytes(self):
        f = self.fixture
        source = f.session()
        args = argparse.Namespace(run=str(f.run), subject=fixtures.SUBJECT,
                                  since="2025-01-01T00:00:00Z", until="2027-01-01T00:00:00Z",
                                  repo=[str(f.repo)], session_root=[str(f.sessions)],
                                  search_root=[str(f.repo)], target=None)
        execute = legacy.execute
        def mutate_after_discovery(script, arguments, **kwargs):
            execute(script, arguments, **kwargs)
            if script == "discover_sessions.py":
                source.write_text(source.read_text().replace(fixtures.SUBJECT, "no-longer-the-subject"))
        with patch.object(legacy, "execute", side_effect=mutate_after_discovery), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(legacy.ToolError):
                pipeline.collect(args)
        self.assertFalse(f.run.exists())

    def test_extra_origin_input_is_rejected_without_mutation(self):
        f = self.fixture
        f.assert_ok(f.collect())
        extra = f.run / "01-git-origin-extra.jsonl"
        extra.write_text('{"kind":"GIT-ORIGIN","id":"extra","timestamp":"2026-01-01T00:00:00Z"}\n')
        before = f.snapshot()
        result = f.materialize()
        self.assertNotEqual(0, result.returncode)
        self.assertIn(b"ARTIFACT_CHANGED", result.stderr)
        self.assertIn(b"untracked origin inputs: 01-git-origin-extra.jsonl", result.stderr)
        self.assertEqual(before, f.snapshot())


if __name__ == "__main__":
    unittest.main()
