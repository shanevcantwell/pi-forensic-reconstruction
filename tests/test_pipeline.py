#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SKILL = Path(__file__).resolve().parents[1]
SCRIPTS = SKILL / "scripts"
PARTITION = SCRIPTS / "partition_candidates.py"
CATALOG_GENERATOR = SKILL / "tools" / "generate_script_catalog.py"

_catalog_spec = importlib.util.spec_from_file_location("forensic_script_catalog", CATALOG_GENERATOR)
if _catalog_spec is None or _catalog_spec.loader is None:
    raise RuntimeError(f"cannot load script catalog generator: {CATALOG_GENERATOR}")
SCRIPT_CATALOG = importlib.util.module_from_spec(_catalog_spec)
sys.modules[_catalog_spec.name] = SCRIPT_CATALOG
_catalog_spec.loader.exec_module(SCRIPT_CATALOG)


class DocumentedPipelineSmokeTests(unittest.TestCase):
    def run_script(self, name: str, *args: str, stdout=None):
        return subprocess.run(
            [sys.executable, str(SCRIPTS / name), *args],
            text=True,
            stdout=stdout or subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def fixture_repository(self, root: Path, *, subject: str = "fixture subject") -> Path:
        repo = root / "repository"
        repo.mkdir()
        env = dict(
            os.environ,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_AUTHOR_NAME="Fixture Author",
            GIT_AUTHOR_EMAIL="fixture@example.invalid",
            GIT_COMMITTER_NAME="Fixture Author",
            GIT_COMMITTER_EMAIL="fixture@example.invalid",
            GIT_AUTHOR_DATE="2026-01-01T00:00:00+00:00",
            GIT_COMMITTER_DATE="2026-01-01T00:00:00+00:00",
        )
        for args in (("init", "--quiet"), ("add", "evidence.txt"),
                     ("commit", "--quiet", "-m", "Record fixture evidence")):
            if args[0] == "add":
                (repo / "evidence.txt").write_text(subject + "\n")
            result = subprocess.run(
                ["git", "-C", str(repo), *args], env=env,
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
        return repo

    def test_recursive_discovery_walk_git_collection_and_jsonl_merge(self):
        subject = "needle | with spaces"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "sessions" / "real project" / "2026" / "session.jsonl"
            nested.parent.mkdir(parents=True)
            rows = [
                {"type": "session", "id": "root", "parentId": None,
                 "timestamp": "2026-01-01T00:00:00Z", "cwd": "/tmp/project"},
                {"type": "message", "id": "leaf", "parentId": "root", "timestamp": None,
                 "message": {"role": "user", "content": [{"type": "text", "text": subject}]}},
            ]
            nested.write_text("".join(json.dumps(row) + "\n" for row in rows))
            claude = root / "sessions" / "claude.jsonl"
            claude.write_text(json.dumps({"type": "user", "uuid": "flat", "message": subject}) + "\n")
            repo = self.fixture_repository(root, subject="forensic-reconstruction")

            candidates = root / "02-candidates.jsonl"
            with candidates.open("w") as output:
                result = self.run_script("discover_sessions.py", "--subject", subject,
                                         "--root", str(root / "sessions"), stdout=output)
            self.assertEqual(0, result.returncode, result.stderr)
            records = [json.loads(line) for line in candidates.read_text().splitlines()]
            self.assertEqual({"pi-session-jsonl"}, {row["format"] for row in records})
            discovered = [row["path"] for row in records]
            self.assertEqual([str(nested.resolve())], discovered)

            session_out = root / "04-session-1.chrono.jsonl"
            with session_out.open("w") as output:
                result = self.run_script("walk_session.py", discovered[0], stdout=output)
            self.assertEqual(0, result.returncode, result.stderr)

            git_window = root / "01-git-window.jsonl"
            result = self.run_script("collect_git.py", "--kind", "GIT-WIN", "--repo", str(repo),
                                     "--since", "1970-01-01T00:00:00Z", "--until", "now",
                                     "--output", str(git_window))
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertTrue(git_window.read_text().strip())

            git_origin = root / "01-git-origin.jsonl"
            result = self.run_script("collect_git.py", "--kind", "GIT-ORIGIN", "--repo", str(repo),
                                     "--subject", "forensic-reconstruction", "--output", str(git_origin))
            self.assertEqual(0, result.returncode, result.stderr)

            merged = root / "05-timeline.jsonl"
            with merged.open("w") as output:
                result = self.run_script("merge_timeline.py", str(git_window), str(git_origin),
                                         str(session_out), stdout=output)
            self.assertEqual(0, result.returncode, result.stderr)
            timeline = [json.loads(line) for line in merged.read_text().splitlines()]
            self.assertIn("GIT-WIN", {row["kind"] for row in timeline})
            self.assertIn("SESSION", {row["kind"] for row in timeline})
            unknown = [row for row in timeline if not row["timestamp_known"]]
            self.assertEqual(1, len(unknown))
            self.assertEqual("unknown", unknown[0]["timestamp"])
            self.assertEqual("unknown", unknown[0]["mountain_time"])
            self.assertTrue(unknown[0]["sort_key"].startswith("1:unknown:"))
            self.assertIs(unknown[0], timeline[-1])

    def test_git_window_and_origin_have_exact_independent_membership(self):
        # A controlled history distinguishes a date window from an unbounded
        # pickaxe. A nonempty result from this checkout cannot prove either.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "repository"
            repo.mkdir()
            env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_AUTHOR_NAME="Fixture | Author", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                       GIT_COMMITTER_NAME="Fixture | Author", GIT_COMMITTER_EMAIL="fixture@example.invalid")

            def git(*args, day=None):
                command_env = env.copy()
                if day is not None:
                    stamp = f"2026-01-{day:02d}T00:00:00+00:00"
                    command_env.update(GIT_AUTHOR_DATE=stamp, GIT_COMMITTER_DATE=stamp)
                result = subprocess.run(["git", "-C", str(repo), *args], env=command_env,
                                        text=True, capture_output=True, check=False)
                self.assertEqual(0, result.returncode, result.stderr)
                return result.stdout.strip()

            git("init", "--quiet")
            commits = []
            subject = "needle | with spaces"
            for day, content, message in (
                (1, subject + "\n", "origin | introduction"),
                (2, subject + "\ninside\n", "inside window"),
                (3, "inside\n", "origin | removal"),
                (4, "inside\nlater\n", "after window"),
            ):
                (repo / "evidence.txt").write_text(content)
                git("add", "evidence.txt")
                git("commit", "--quiet", "-m", message, day=day)
                commits.append(git("rev-parse", "HEAD"))

            window = root / "window.jsonl"
            result = self.run_script("collect_git.py", "--kind", "GIT-WIN", "--repo", str(repo),
                                     "--since", "2026-01-01T12:00:00Z",
                                     "--until", "2026-01-03T12:00:00Z", "--output", str(window))
            self.assertEqual(0, result.returncode, result.stderr)
            rows = [json.loads(line) for line in window.read_text().splitlines()]
            self.assertEqual([commits[2], commits[1]], [row["id"] for row in rows])
            self.assertEqual(["GIT-WIN", "GIT-WIN"], [row["kind"] for row in rows])

            origin = root / "origin.jsonl"
            result = self.run_script("collect_git.py", "--kind", "GIT-ORIGIN", "--repo", str(repo),
                                     "--subject", subject, "--output", str(origin))
            self.assertEqual(0, result.returncode, result.stderr)
            rows = [json.loads(line) for line in origin.read_text().splitlines()]
            self.assertEqual([commits[2], commits[0]], [row["id"] for row in rows])
            self.assertEqual(["ORIGIN: origin | removal", "ORIGIN: origin | introduction"],
                             [row["summary"] for row in rows])
            self.assertEqual(["Fixture | Author"] * 2, [row["author"] for row in rows])

    def test_merge_orders_instants_preserves_ties_and_converts_mountain_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first, second = root / "first.jsonl", root / "second.jsonl"
            first.write_text("".join(json.dumps(row) + "\n" for row in (
                {"id": "later", "timestamp": "2026-01-01T01:00:00-07:00"},
                {"id": "unknown-first", "timestamp": "unknown"},
                {"id": "tie-first", "timestamp": "2026-07-01T12:00:00Z"},
            )))
            second.write_text("".join(json.dumps(row) + "\n" for row in (
                {"id": "earlier", "timestamp": "2026-01-01T08:30:00+01:00"},
                {"id": "tie-second", "timestamp": "2026-07-01T06:00:00-06:00"},
                {"id": "unknown-second", "timestamp": "unknown"},
            )))
            result = self.run_script("merge_timeline.py", str(first), str(second))
            self.assertEqual(0, result.returncode, result.stderr)
            rows = [json.loads(line) for line in result.stdout.splitlines()]
            # These literals exercise UTC ordering, both Denver offsets, stable
            # equal-instant ordering, and uncertainty without using the parser
            # under test to compute its own expected answer.
            self.assertEqual([
                ("earlier", True, "2026-01-01 00:30:00 MST"),
                ("later", True, "2026-01-01 01:00:00 MST"),
                ("tie-first", True, "2026-07-01 06:00:00 MDT"),
                ("tie-second", True, "2026-07-01 06:00:00 MDT"),
                ("unknown-first", False, "unknown"),
                ("unknown-second", False, "unknown"),
            ], [(row["id"], row["timestamp_known"], row["mountain_time"]) for row in rows])

    def test_invalid_timestamp_fails_and_literal_unknown_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index, timestamp in enumerate(("not-a-date", None, "2026-01-01T00:00:00",
                                                "2026-01-01 00:00:00Z")):
                path = root / f"bad-{index}.jsonl"
                path.write_text(json.dumps({"id": "x", "timestamp": timestamp}) + "\n")
                result = self.run_script("merge_timeline.py", str(path))
                self.assertNotEqual(0, result.returncode)
                self.assertIn("TIMELINE_TIMESTAMP", result.stderr)
            unknown = root / "unknown.jsonl"
            unknown.write_text(json.dumps({"id": "x", "timestamp": "unknown"}) + "\n")
            self.assertEqual(0, self.run_script("merge_timeline.py", str(unknown)).returncode)

    def test_empty_timeline_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.jsonl"; empty.write_text("")
            result = self.run_script("merge_timeline.py", str(empty))
            self.assertNotEqual(0, result.returncode)
            self.assertIn("TIMELINE_EMPTY", result.stderr)

    def test_failed_git_collection_never_replaces_prior_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); output = root / "git.jsonl"
            repo = self.fixture_repository(root)
            output.write_text("prior-complete-output\n")
            result = self.run_script("collect_git.py", "--kind", "GIT-WIN",
                                     "--repo", str(repo), "--repo", str(root / "missing-repo"),
                                     "--since", "1970-01-01T00:00:00Z", "--until", "now",
                                     "--output", str(output))
            self.assertNotEqual(0, result.returncode)
            self.assertIn("GIT_READ", result.stderr)
            self.assertEqual("prior-complete-output\n", output.read_text())
            self.assertEqual([], list(root.glob(".git.jsonl.*.tmp")))

    def test_candidate_partition_defaults_to_all_and_applies_structured_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidates = root / "02-candidates.jsonl"
            excluded = root / "03-excluded-candidates.txt"
            selected = root / "03-selected-sessions.txt"
            paths = ["/sessions/one.jsonl", "/sessions/two.jsonl"]
            candidates.write_text(
                "".join(
                    json.dumps({"format": "pi-session-jsonl", "path": path}) + "\n"
                    for path in paths
                )
            )
            excluded.write_text("")
            result = self.run_script(
                PARTITION.name,
                "--candidates", str(candidates),
                "--excluded", str(excluded),
                "--selected-output", str(selected),
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("".join(path + "\n" for path in paths), selected.read_text())

            excluded.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "path": paths[1],
                        "reason": "quoted unrelated material",
                        "evidence": ["02-session-evidence.md:4"],
                    }
                )
                + "\n"
            )
            result = self.run_script(
                PARTITION.name,
                "--candidates", str(candidates),
                "--excluded", str(excluded),
                "--selected-output", str(selected),
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(paths[0] + "\n", selected.read_text())

            excluded.write_text(
                json.dumps(
                    {"schema_version": 1, "path": paths[1], "reason": "", "evidence": []}
                )
                + "\n"
            )
            result = self.run_script(
                PARTITION.name,
                "--candidates", str(candidates),
                "--excluded", str(excluded),
                "--selected-output", str(selected),
            )
            self.assertNotEqual(0, result.returncode)
            self.assertEqual(paths[0] + "\n", selected.read_text())

    def test_unreadable_pi_session_fails_discovery_instead_of_skipping(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "selected.jsonl"
            path.write_text(json.dumps({"type": "session", "id": "root", "parentId": None,
                                        "timestamp": "2026-01-01T00:00:00Z", "message": "needle"}) + "\n")
            path.chmod(0)
            try:
                try:
                    path.read_bytes()
                except PermissionError:
                    pass
                else:
                    self.skipTest("effective environment can read mode-000 files")
                result = self.run_script("discover_sessions.py", "--subject", "needle", "--root", tmp)
            finally:
                path.chmod(0o600)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("ERROR SESSION_READ", result.stderr)
            self.assertEqual("", result.stdout)

    def test_skill_uses_installed_path_and_cataloged_scripts(self):
        text = (SKILL / "SKILL.md").read_text()
        self.assertIn(
            'SKILL_DIR="${FORENSIC_RECONSTRUCTION_SKILL_DIR:-$HOME/.pi/agent/skills/forensic-reconstruction}"',
            text,
        )
        self.assertNotIn("$RUN/../../agent/skills/forensic-reconstruction", text)
        catalog = SCRIPT_CATALOG.load_catalog()
        self.assertEqual(
            {item.path.name for item in catalog},
            {path.name for path in SCRIPTS.glob("*.py")},
        )
        for item in catalog:
            self.assertTrue(item.path.is_file(), item.path.name)
            if item.role in SCRIPT_CATALOG.OPERATIONAL_ROLES:
                self.assertTrue(item.path.stat().st_mode & 0o111, item.path.name)
            else:
                self.assertFalse(item.path.stat().st_mode & 0o111, item.path.name)

    def test_generated_script_catalog_is_current(self):
        result = subprocess.run(
            [sys.executable, str(CATALOG_GENERATOR), "--check"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("catalog ok:", result.stdout)
        readme = (SKILL / "README.md").read_text()
        self.assertNotIn("the four scripts", readme)
        self.assertNotIn("All codes across the four scripts", readme)


if __name__ == "__main__":
    unittest.main()
