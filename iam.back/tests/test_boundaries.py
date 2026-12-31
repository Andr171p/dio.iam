"""Проверка импортов без запуска роутеров и чтения конфигурации."""

import ast
import unittest
from importlib.util import resolve_name
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
CONTEXTS = {"iam", "organizations", "directory", "access", "apps", "branding"}


def imports(path: Path):
    package = ".".join(path.parent.relative_to(SRC.parent).parts)
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))):
        if isinstance(node, ast.Import):
            for name in node.names:
                yield node.lineno, name.name
        elif isinstance(node, ast.ImportFrom):
            module = resolve_name("." * node.level + (node.module or ""), package)
            for name in node.names:
                yield node.lineno, f"{module}.{name.name}"


class BoundaryTests(unittest.TestCase):
    def test_imports(self):
        for path in SRC.rglob("*.py"):
            context, layer, *_ = (*path.relative_to(SRC).parts, "")
            for line, name in imports(path):
                root, target, module, *_ = (*name.split("."), "", "")
                where = f"{path.relative_to(SRC)}:{line} imports {name}"
                if root != "src":
                    continue
                self.assertIn(target, CONTEXTS | {"bootstrap", "main"}, where)
                if context not in CONTEXTS:
                    continue
                if target != context:
                    self.assertIn(target, CONTEXTS, where)
                    self.assertEqual(module, "public", where)
                    self.assertNotEqual(layer, "domain", where)
                elif layer == "domain":
                    self.assertEqual(module, "domain", where)
                elif layer == "application":
                    self.assertNotIn(module, {"api", "infra"}, where)
                elif layer == "public.py":
                    self.assertNotIn(module, {"domain", "application", "api", "infra"}, where)
