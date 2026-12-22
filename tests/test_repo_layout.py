"""The shipped kit tree: manifest, versions and the rule files that exist so far."""

from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

import sapho
from sapho.lint import lint, load_lint_config
from sapho.loader import collect_kit, load_manifest
from sapho.paths import default_kit_root

ROOT = Path(__file__).resolve().parent.parent


class ShippedKit(unittest.TestCase):
    def test_default_root_is_the_source_tree_or_the_installed_kit(self) -> None:
        root = default_kit_root()
        if Path(sapho.__file__).resolve().is_relative_to(ROOT / "src"):
            self.assertEqual(root, ROOT)
        else:
            self.assertEqual(root, Path(sapho.__file__).resolve().parent / "_kit")
        self.assertTrue((root / "sapho.toml").is_file())

    def test_shipped_manifest_is_valid(self) -> None:
        manifest = load_manifest(ROOT)
        self.assertEqual(manifest.name, "sapho")
        self.assertEqual(len(manifest.modules), 12)
        self.assertEqual(manifest.budget("tiny"), 1351)
        self.assertEqual(manifest.budget("small"), 2703)
        self.assertEqual(manifest.budget("standard"), 10813)
        self.assertEqual(manifest.budget("large"), 43253)
        self.assertTrue(manifest.params["offline_posture"].security_impact)
        self.assertTrue(manifest.params["push_policy"].security_impact)

    def test_versions_agree(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["version"], sapho.__version__)
        self.assertEqual(load_manifest(ROOT).version, sapho.__version__)

    def test_shipped_rule_files_validate(self) -> None:
        """With no rule files yet, the only findings are the missing authority rule and the missing harness adapters
        the manifest names; with rule files, none."""
        kit, issues = collect_kit(ROOT)
        rule_files = list((ROOT / "rules").rglob("*.toml"))
        if rule_files:
            self.assertEqual([str(i) for i in issues], [])
            self.assertIsNotNone(kit)
        else:
            self.assertEqual({issue.code for issue in issues}, {"authority-rule-invalid", "missing-reference"})
            self.assertTrue(all("harness" in i.message for i in issues if i.code == "missing-reference"))

    def test_the_shipped_tree_passes_its_own_disclosure_lint(self) -> None:
        config = load_lint_config(ROOT / "lint.toml")
        self.assertEqual([str(finding) for finding in lint(ROOT, config)], [])

    def test_the_shipped_lint_config_lists_no_private_names(self) -> None:
        config = load_lint_config(ROOT / "lint.toml")
        self.assertEqual(config.deny_terms, ())

    def test_kit_tree_holds_only_known_top_level_entries(self) -> None:
        allowed = {
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "LICENSE",
            "NOTICE",
            "PAYLOAD-MANIFEST.json",
            "PROVENANCE.toml",
            "README.md",
            "adapters",
            "backend",
            "commands",
            "conformance",
            "docs",
            "lint.toml",
            "pyproject.toml",
            "rules",
            "sapho.toml",
            "src",
            "tests",
        }
        present = {p.name for p in ROOT.iterdir() if not p.name.startswith(".") and p.name != "__pycache__"}
        self.assertLessEqual(present, allowed, sorted(present - allowed))


if __name__ == "__main__":
    unittest.main()
