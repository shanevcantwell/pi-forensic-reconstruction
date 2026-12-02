"""Guard explicit semantic boundaries without freezing implementation-file hashes."""
from __future__ import annotations

import ast
from pathlib import Path
import unittest

SKILL = Path(__file__).resolve().parents[1]
PRIMITIVES = {path.stem for path in (SKILL / "scripts").glob("*.py")}
RAW_PI_FIELDS = {"parentId", "message", "details", "toolCallId", "targetId", "replacement"}
PURE_IMPORTS = {
    "model.py": {"__future__", "dataclasses", "hashlib", "json", "typing"},
    "interleaving.py": {"__future__", "collections", "datetime", "typing", ".model"},
}
PURE_FORBIDDEN_CALLS = {"open", "input", "print", "breakpoint", "__import__", "eval", "exec"}


def violations(text: str) -> list[str]:
    problems = []
    for node in ast.walk(ast.parse(text)):
        names = []
        if isinstance(node, ast.Import):
            names = [item.name for item in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or "", *[item.name for item in node.names]]
        for name in names:
            if any(part in PRIMITIVES for part in name.split(".")):
                problems.append(f"line {node.lineno}: primitive import {name}")
            if name == "importlib" or name.startswith("importlib."):
                problems.append(f"line {node.lineno}: dynamic loader outside compatibility boundary")
        if isinstance(node, ast.Subscript):
            if isinstance(node.slice, ast.Constant) and node.slice.value in RAW_PI_FIELDS:
                problems.append(f"line {node.lineno}: raw Pi field {node.slice.value}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "_module":
                problems.append(f"line {node.lineno}: private compatibility loader")
            if node.func.attr in {"get", "pop", "setdefault"} and node.args:
                value = node.args[0]
                if isinstance(value, ast.Constant) and value.value in RAW_PI_FIELDS:
                    problems.append(f"line {node.lineno}: raw Pi field {value.value}")
    return problems


def pure_violations(text: str, allowed_imports: set[str]) -> list[str]:
    """Check explicit imports and direct calls, not aliases or transitive purity."""
    problems = violations(text)
    for node in ast.walk(ast.parse(text)):
        names = []
        if isinstance(node, ast.Import):
            names = [item.name for item in node.names]
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            names = ([prefix + node.module] if node.module else
                     [prefix + item.name for item in node.names])
        for name in names:
            if name not in allowed_imports:
                problems.append(f"line {node.lineno}: disallowed pure-module import {name}")
        if isinstance(node, ast.Call):
            function = node.func
            name = None
            if isinstance(function, ast.Name):
                name = function.id
            elif (isinstance(function, ast.Attribute)
                  and isinstance(function.value, ast.Name)
                  and function.value.id == "builtins"):
                name = function.attr
            if name in PURE_FORBIDDEN_CALLS:
                problems.append(f"line {node.lineno}: disallowed direct builtin call {name}")
    return problems


class ImportBoundaryTests(unittest.TestCase):
    def test_orchestration_reaches_semantics_only_through_legacy_boundary(self):
        files = [SKILL / "forensic_reconstruction.py"]
        files += sorted((SKILL / "forensic_tool").glob("*.py"))
        for path in files:
            if path.name == "legacy.py":
                continue
            with self.subTest(path=path.name):
                self.assertEqual([], violations(path.read_text(encoding="utf-8")))

    def test_boundary_guard_detects_primitive_and_raw_schema_bypasses(self):
        for code in (
            "from walk_session import process_session\n",
            "import scripts.recovery_analysis\n",
            "from scripts import walk_session\n",
            "import importlib.util\n",
            "legacy._module('walk_session')\n",
            "record['parentId']\n",
            "record.get('message')\n",
        ):
            with self.subTest(code=code):
                self.assertTrue(violations(code))
        self.assertEqual([], violations("from . import legacy\nlegacy.execute('walk_session.py', [])\n"))

    def test_pure_modules_use_allowed_imports_and_no_direct_io(self):
        package = SKILL / "context_inventory"
        for name, allowed in PURE_IMPORTS.items():
            with self.subTest(path=name):
                self.assertEqual([], pure_violations((package / name).read_text(), allowed))

    def test_pure_guard_detects_disallowed_imports_and_direct_calls(self):
        allowed = PURE_IMPORTS["interleaving.py"]
        for code, expected in (
            ("import pathlib\n", "import pathlib"),
            ("import subprocess\n", "import subprocess"),
            ("from .sources import load_source\n", "import .sources"),
            ("from . import bundle\n", "import .bundle"),
            ("open('source.jsonl')\n", "call open"),
            ("input('source: ')\n", "call input"),
            ("print('result')\n", "call print"),
            ("__import__('pathlib')\n", "call __import__"),
            ("eval('expression')\n", "call eval"),
            ("exec('import pathlib')\n", "call exec"),
            ("builtins.open('source.jsonl')\n", "call open"),
            ("builtins.__import__('pathlib')\n", "call __import__"),
        ):
            with self.subTest(code=code):
                problems = pure_violations(code, allowed)
                self.assertTrue(any(expected in problem for problem in problems), problems)
        self.assertEqual([], pure_violations(
            "from collections import defaultdict\nfrom .model import Source\nlen([])\n",
            allowed,
        ))

    def test_raw_pi_schema_stays_in_source_adapter(self):
        package = SKILL / "context_inventory"
        for path in sorted(package.glob("*.py")):
            if path.name == "sources.py":
                continue
            with self.subTest(path=path.name):
                self.assertEqual([], violations(path.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
