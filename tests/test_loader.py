"""The loader and validator: a clean fixture kit loads, and every validation rule has a negative fixture."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import kitfactory as kf
from sapho import model as m
from sapho.errors import KitError
from sapho.loader import collect_kit, load_kit, load_manifest


class TempKit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = kf.make_kit(Path(self._tmp.name) / "kit")

    def codes(self) -> set[str]:
        _, issues = collect_kit(self.root)
        return {issue.code for issue in issues}


class CleanKit(TempKit):
    def test_fixture_kit_loads(self) -> None:
        kit = load_kit(self.root)
        self.assertEqual(
            set(kit.rules),
            {"FX-CORE-001", "FX-CORE-002", "FX-CORE-003", "FX-DEL-001", "FX-DEL-002", "FX-GRD-001", "FX-TRK-001"},
        )
        self.assertEqual(set(kit.commands), {"FX-CMD-PING"})
        self.assertEqual(set(kit.model_adapters), {"alpha"})
        self.assertEqual(set(kit.harness_adapters), {"h1", "h2"})
        self.assertEqual(kit.rules["FX-DEL-001"].module, "delivery")
        self.assertIsNone(kit.rules["FX-CORE-001"].module)
        self.assertEqual(len(kit.all_ids()), 11)

    def test_digest_is_stable_and_tracks_content(self) -> None:
        first = load_kit(self.root).digest
        self.assertEqual(first, load_kit(self.root).digest)
        kf.edit(self.root, "rules/core/FX-CORE-003.toml", "Answer in as few words", "Answer in fewer words")
        self.assertNotEqual(first, load_kit(self.root).digest)

    def test_hidden_files_are_ignored(self) -> None:
        kf.write(self.root, "rules/core/.gitkeep", "")
        self.assertEqual(self.codes(), set())

    def test_release_provenance_is_metadata_not_an_instruction_input(self) -> None:
        before = load_kit(self.root)
        kf.write(self.root, "PROVENANCE.toml", 'schema = 1\nversion = "1.0.0"\n')
        after = load_kit(self.root)
        self.assertEqual(after.digest, before.digest)
        self.assertEqual(after.files, before.files)
        self.assertEqual(after.rules, before.rules)

    def test_provenance_lookalike_is_still_a_stray_file(self) -> None:
        kf.write(self.root, "PROVENANCE-extra.toml", "schema = 1\n")
        self.assertIn("stray-file", self.codes())

    def test_errors_carry_every_finding(self) -> None:
        kf.edit(self.root, "rules/core/FX-CORE-003.toml", 'topics = ["brevity"]', 'topics = ["whimsy"]')
        kf.edit(self.root, "rules/modules/delivery/FX-DEL-002.toml", 'requires = ["tools"]', 'requires = ["telepathy"]')
        with self.assertRaises(KitError) as caught:
            load_kit(self.root)
        self.assertEqual(caught.exception.codes(), {"unknown-topic", "unknown-capability"})

    def test_manifest_alone_loads_without_rule_files(self) -> None:
        bare = Path(self._tmp.name) / "bare"
        kf.write(bare, "sapho.toml", kf.MANIFEST)
        manifest = load_manifest(bare)
        self.assertEqual(manifest.name, "fixture")
        self.assertEqual(manifest.budget("tiny"), 240)
        self.assertEqual(manifest.band_for_window(500), "tiny")
        self.assertEqual(manifest.band_for_window(5000), "standard")
        self.assertEqual(manifest.band_for_window(40000), "large")
        self.assertIsNone(manifest.band_for_window(100))


class Models(unittest.TestCase):
    def test_form_selection_takes_the_most_specific_match(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kit = load_kit(kf.make_kit(Path(tmp) / "kit"))
        ping = kit.commands["FX-CMD-PING"]
        form = ping.form_for(frozenset({"text"}))
        self.assertIsNotNone(form)
        assert form is not None
        self.assertEqual(form.key, "text")
        files_form = ping.form_for(frozenset({"text", "files", "tools"}))
        assert files_form is not None
        self.assertEqual(files_form.key, "files")
        self.assertIsNone(ping.form_for(frozenset({"files"})))

    def test_security_parameter_ordering(self) -> None:
        spec = m.ParamSpec("reach", True, ("closed", "limited", "open"), "closed")
        self.assertFalse(spec.looser_than_default("closed"))
        self.assertTrue(spec.looser_than_default("limited"))
        self.assertTrue(spec.looser_than_default("open"))
        self.assertFalse(spec.looser_than_default("unknown"))

    def test_text_helpers(self) -> None:
        self.assertEqual(m.placeholders("a {{x}} b {{ y }} c {{x}}"), ("x", "y"))
        self.assertEqual(m.parse_semver("1.2.3"), (1, 2, 3))
        self.assertIsNone(m.parse_semver("1.2"))
        self.assertEqual(m.normalize_text("\r\n\nline\r\n\n"), "line\n")
        self.assertEqual(m.text_digest("a\n"), m.text_digest("\n\na"))


class NegativeFixtures(TempKit):
    """Each case edits one fixture file and must produce the named finding."""

    CASES: tuple[tuple[str, str, str, str, str], ...] = (
        ("toml syntax", "rules/core/FX-CORE-003.toml", "priority = 70", "priority = = 70", "toml-syntax"),
        ("unknown key", "rules/core/FX-CORE-003.toml", 'since = "1.0.0"', 'since = "1.0.0"\nextra = 1', "unknown-key"),
        ("missing key", "rules/core/FX-CORE-003.toml", 'title = "Fixture rule FX-CORE-003"\n', "", "missing-key"),
        ("bad type", "rules/core/FX-CORE-003.toml", "security = false", 'security = "no"', "bad-type"),
        (
            "layer mismatch",
            "rules/core/FX-CORE-003.toml",
            'layer = "core"',
            'layer = "module:delivery"',
            "layer-mismatch",
        ),
        (
            "filename mismatch",
            "rules/core/FX-CORE-003.toml",
            'id = "FX-CORE-003"',
            'id = "FX-CORE-004"',
            "filename-id-mismatch",
        ),
        (
            "unknown capability",
            "rules/core/FX-CORE-003.toml",
            'requires = ["text"]',
            'requires = ["telepathy"]',
            "unknown-capability",
        ),
        (
            "capability not declared",
            "rules/modules/delivery/FX-DEL-001.toml",
            'requires = ["files"]',
            'requires = ["vcs"]',
            "capability-not-declared",
        ),
        (
            "core beyond text",
            "rules/core/FX-CORE-003.toml",
            'requires = ["text"]',
            'requires = ["text", "files"]',
            "core-requires-beyond-text",
        ),
        (
            "unknown topic",
            "rules/core/FX-CORE-003.toml",
            'topics = ["brevity"]',
            'topics = ["whimsy"]',
            "unknown-topic",
        ),
        ("no topic", "rules/core/FX-CORE-003.toml", 'topics = ["brevity"]', "topics = []", "no-topic"),
        (
            "missing reference",
            "rules/modules/delivery/FX-DEL-002.toml",
            'depends_on = ["FX-CORE-002"]',
            'depends_on = ["FX-NOPE-001"]',
            "missing-reference",
        ),
        (
            "core depends on module",
            "rules/core/FX-CORE-002.toml",
            "depends_on = []",
            'depends_on = ["FX-DEL-001"]',
            "core-depends-on-module",
        ),
        (
            "security not required",
            "rules/core/FX-CORE-003.toml",
            "security = false",
            "security = true",
            "security-not-required",
        ),
        (
            "security has short",
            "rules/modules/guard/FX-GRD-001.toml",
            "supersedes = []",
            'supersedes = []\nshort = "x"',
            "security-has-short",
        ),
        ("missing short", "rules/core/FX-CORE-003.toml", 'short = "Answer briefly."\n', "", "missing-short"),
        (
            "short too long",
            "rules/core/FX-CORE-003.toml",
            'short = "Answer briefly."',
            'short = "' + "word " * 40 + '"',
            "short-too-long",
        ),
        (
            "undeclared param",
            "rules/modules/delivery/FX-DEL-001.toml",
            'params = ["runner"]',
            "params = []",
            "undeclared-param",
        ),
        ("unused param", "rules/core/FX-CORE-003.toml", "params = []", 'params = ["runner"]', "unused-param"),
        (
            "unknown param",
            "rules/modules/delivery/FX-DEL-001.toml",
            'params = ["runner"]',
            'params = ["runner", "ghost"]',
            "unknown-param",
        ),
        ("bad since", "rules/core/FX-CORE-003.toml", 'since = "1.0.0"', 'since = "2.0.0"', "bad-since"),
        (
            "authority rule invalid",
            "sapho.toml",
            'authority_rule = "FX-CORE-001"',
            'authority_rule = "FX-CORE-003"',
            "authority-rule-invalid",
        ),
        (
            "duplicate form",
            "commands/FX-CMD-PING.toml",
            'requires = ["text", "files"]',
            'requires = ["text"]',
            "duplicate-form",
        ),
        ("command name", "commands/FX-CMD-PING.toml", 'name = "!ping"', 'name = "ping"', "bad-value"),
        ("command form short", "commands/FX-CMD-PING.toml", 'short = "Reply pong."\n', "", "missing-short"),
        (
            "memory managed",
            "adapters/harnesses/FX-HRN-H1.toml",
            "memory_managed = false",
            "memory_managed = true",
            "memory-managed-unsupported",
        ),
        (
            "unknown target",
            "adapters/harnesses/FX-HRN-H1.toml",
            'target = "agents-md"',
            'target = "nowhere"',
            "unknown-target",
        ),
        (
            "bad discovery",
            "adapters/harnesses/FX-HRN-H1.toml",
            'discovery = ["global", "project-root", "nested"]',
            'discovery = ["global", "attic"]',
            "bad-value",
        ),
        (
            "bad reload",
            "adapters/harnesses/FX-HRN-H1.toml",
            'reload = "session-start"',
            'reload = "sometimes"',
            "bad-value",
        ),
        ("target harness mismatch", "sapho.toml", 'harness = "h1"', 'harness = "other"', "target-harness-mismatch"),
        (
            "droppable violation",
            "adapters/models/FX-ADP-ALPHA.toml",
            'drop_first = ["FX-DEL-002"]',
            'drop_first = ["FX-CORE-002"]',
            "droppable-violation",
        ),
        ("manifest schema", "sapho.toml", "schema = 1", "schema = 2", "bad-value"),
        ("manifest fraction", "sapho.toml", "fraction = 0.5", "fraction = 1.5", "bad-value"),
        ("manifest floors", "sapho.toml", "tiny = 480", "tiny = 9000", "bad-value"),
        ("param default", "sapho.toml", 'default = "closed"', 'default = "ajar"', "bad-value"),
        ("security param values", "sapho.toml", 'values = ["closed", "limited", "open"]\n', "", "missing-key"),
        ("acknowledgement field", "sapho.toml", "loaded: {profile}", "loaded: {host}", "bad-value"),
        (
            "id pattern",
            "sapho.toml",
            "id_pattern = '^FX-[A-Z]{2,4}-([0-9]{3}|[A-Z0-9]+)$'",
            "id_pattern = '^FX-(('",
            "bad-value",
        ),
        (
            "module capability",
            "sapho.toml",
            'requires = ["vcs"]',
            'requires = ["vcs", "psychic"]',
            "unknown-capability",
        ),
        (
            "target format",
            "sapho.toml",
            'filename = "AGENTS.md"\nformat = "markdown"',
            'filename = "AGENTS.md"\nformat = "rtf"',
            "bad-value",
        ),
    )

    def test_each_negative_fixture_reports_its_finding(self) -> None:
        for number, (name, rel, old, new, expected) in enumerate(self.CASES):
            with self.subTest(name):
                fresh = kf.make_kit(Path(self._tmp.name) / f"case-{number}")
                kf.edit(fresh, rel, old, new)
                _, issues = collect_kit(fresh)
                self.assertIn(expected, {issue.code for issue in issues}, [str(i) for i in issues])

    def test_bad_id_is_refused(self) -> None:
        kf.write(self.root, "rules/core/BAD-ID.toml", kf.rule_text("BAD-ID", short="x", text="Text."))
        self.assertIn("bad-id", self.codes())

    def test_duplicate_ids_are_refused(self) -> None:
        kf.write(
            self.root,
            "rules/modules/guard/FX-CORE-003.toml",
            kf.rule_text("FX-CORE-003", layer="module:guard", requires='["vcs"]', short="x", text="Text."),
        )
        self.assertIn("duplicate-id", self.codes())

    def test_unknown_module_directory_is_refused(self) -> None:
        kf.write(
            self.root,
            "rules/modules/ghost/FX-GST-001.toml",
            kf.rule_text("FX-GST-001", layer="module:ghost", short="x", text="Text."),
        )
        self.assertIn("unknown-module", self.codes())

    def test_stray_file_is_refused(self) -> None:
        kf.write(self.root, "rules/core/README.md", "notes")
        self.assertIn("stray-file", self.codes())

    def test_a_second_adapter_with_the_same_name_is_refused_not_swallowed(self) -> None:
        text = (self.root / "adapters/harnesses/FX-HRN-H1.toml").read_text(encoding="utf-8")
        kf.write(
            self.root,
            "adapters/harnesses/FX-HRN-H3.toml",
            text.replace('id = "FX-HRN-H1"', 'id = "FX-HRN-H3"').replace(
                'target = "agents-md"', 'target = "agents-md"'
            ),
        )
        self.assertIn("duplicate-name", self.codes())
        model = (self.root / "adapters/models/FX-ADP-ALPHA.toml").read_text(encoding="utf-8")
        fresh = kf.make_kit(Path(self._tmp.name) / "dup-model")
        kf.write(fresh, "adapters/models/FX-ADP-BETA.toml", model.replace('id = "FX-ADP-ALPHA"', 'id = "FX-ADP-BETA"'))
        _, issues = collect_kit(fresh)
        self.assertIn("duplicate-name", {i.code for i in issues})

    def test_two_commands_with_the_same_name_are_refused(self) -> None:
        text = (self.root / "commands/FX-CMD-PING.toml").read_text(encoding="utf-8")
        kf.write(self.root, "commands/FX-CMD-PONG.toml", text.replace('id = "FX-CMD-PING"', 'id = "FX-CMD-PONG"'))
        self.assertIn("duplicate-name", self.codes())

    def test_a_target_must_name_a_harness_that_exists(self) -> None:
        (self.root / "adapters/harnesses/FX-HRN-H2.toml").unlink()
        _, issues = collect_kit(self.root)
        found = [i for i in issues if i.code == "missing-reference" and "h2" in i.message]
        self.assertEqual(len(found), 1, [str(i) for i in issues])

    def test_links_that_leave_the_kit_root_are_refused(self) -> None:
        outside = Path(self._tmp.name) / "elsewhere"
        kf.write(
            outside,
            "FX-GRD-009.toml",
            kf.rule_text("FX-GRD-009", layer="module:guard", requires='["vcs"]', security=True, required=True),
        )
        (self.root / "rules/modules/guard/FX-GRD-009.toml").symlink_to(outside / "FX-GRD-009.toml")
        self.assertIn("outside-root", self.codes())
        fresh = kf.make_kit(Path(self._tmp.name) / "linked-module")
        kf.write(
            outside, "linked/FX-GRD-010.toml", kf.rule_text("FX-GRD-010", layer="module:guard", requires='["vcs"]')
        )
        (fresh / "rules/modules/linked").symlink_to(outside / "linked", target_is_directory=True)
        _, issues = collect_kit(fresh)
        self.assertIn("outside-root", {i.code for i in issues})

    def test_a_whitespace_only_short_form_is_a_missing_one(self) -> None:
        kf.write(self.root, "rules/core/FX-CORE-004.toml", kf.rule_text("FX-CORE-004", short="   ", text="Text."))
        self.assertIn("missing-short", self.codes())

    def test_unknown_keys_in_the_manifest_tables_are_refused(self) -> None:
        for number, (old, new) in enumerate(
            (
                ("fraction = 0.5", "fraction = 0.5\nfractoin = 1"),
                ('[capabilities]\nnames = ["text"', '[capabilities]\nextra = 1\nnames = ["text"'),
                ('[topics]\nnames = ["accuracy"', '[topics]\nextra = 1\nnames = ["accuracy"'),
            )
        ):
            with self.subTest(old):
                fresh = kf.make_kit(Path(self._tmp.name) / f"keys-{number}")
                kf.edit(fresh, "sapho.toml", old, new)
                _, issues = collect_kit(fresh)
                self.assertIn("unknown-key", {i.code for i in issues}, [str(i) for i in issues])

    def test_a_malformed_acknowledgement_is_a_finding_not_a_traceback(self) -> None:
        for number, bad in enumerate(("fixture {version loaded", "fixture } loaded", "fixture {0} loaded")):
            with self.subTest(bad):
                fresh = kf.make_kit(Path(self._tmp.name) / f"ack-{number}")
                kf.edit(fresh, "sapho.toml", "fixture {version} loaded: {profile}", bad)
                _, issues = collect_kit(fresh)
                self.assertIn("bad-value", {i.code for i in issues})

    def test_a_placeholder_that_would_stay_literal_is_refused(self) -> None:
        for number, bad in enumerate(("{{Runner}}", "{{run-ner}}", "{{ }}", "{{1st}}")):
            with self.subTest(bad):
                fresh = kf.make_kit(Path(self._tmp.name) / f"ph-{number}")
                kf.write(
                    fresh, "rules/core/FX-CORE-004.toml", kf.rule_text("FX-CORE-004", short="x", text=f"Run {bad}.")
                )
                _, issues = collect_kit(fresh)
                self.assertIn("bad-placeholder", {i.code for i in issues}, [str(i) for i in issues])

    def test_directories_and_files_the_loader_does_not_read_are_findings(self) -> None:
        kf.write(self.root, "rules/attic/FX-OLD-001.toml", kf.rule_text("FX-OLD-001", short="x", text="Text."))
        kf.write(self.root, "adapters/others/FX-ADP-NEW.toml", "id = 'x'\n")
        kf.write(self.root, "stray-rule.toml", kf.rule_text("FX-CORE-005", short="x", text="Text."))
        stray = {i.message for i in collect_kit(self.root)[1] if i.code == "stray-file"}
        self.assertEqual(len(stray), 3, stray)

    def test_command_without_forms_is_refused(self) -> None:
        kf.write(
            self.root,
            "commands/FX-CMD-NONE.toml",
            'id = "FX-CMD-NONE"\nname = "!none"\ntitle = "None"\ntopics = ["commands"]\n'
            'priority = 10\nsince = "1.0.0"\n',
        )
        self.assertIn("no-forms", self.codes())

    def test_dependency_cycle_is_refused(self) -> None:
        kf.edit(self.root, "rules/modules/delivery/FX-DEL-001.toml", "depends_on = []", 'depends_on = ["FX-DEL-002"]')
        kf.edit(
            self.root,
            "rules/modules/delivery/FX-DEL-002.toml",
            'depends_on = ["FX-CORE-002"]',
            'depends_on = ["FX-DEL-001"]',
        )
        self.assertIn("dependency-cycle", self.codes())

    def test_missing_manifest_is_refused(self) -> None:
        kf.remove(self.root, "sapho.toml")
        self.assertEqual(self.codes(), {"missing-manifest"})


if __name__ == "__main__":
    unittest.main()
