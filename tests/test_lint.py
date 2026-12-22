"""The disclosure lint. Trigger strings are assembled at run time so this file passes the lint it tests."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import kitfactory as kf
from sapho.errors import KitError
from sapho.lint import LintConfig, LintException, lint, lint_text, lint_tree, load_lint_config
from sapho.render import render

import sapho.model as m  # isort: skip
from sapho.loader import load_kit


def j(*parts: str) -> str:
    return "".join(parts)


SYNTHETIC = {
    "home path": ("note.md", j("see ", "/Us", "ers/jdoe/work for details"), "home-path"),
    "home path linux": ("note.md", j("see ", "/ho", "me/jdoe/work"), "home-path"),
    "private ten": ("note.md", j("host ", "10.", "0.0.5"), "private-address"),
    "private 172": ("note.md", j("host ", "172.", "16.4.9"), "private-address"),
    "private 192": ("note.md", j("host ", "192.", "168.1.20"), "private-address"),
    "loopback": ("note.md", j("host ", "127.", "0.0.1"), "private-address"),
    "link local": ("note.md", j("host ", "169.", "254.1.1"), "private-address"),
    "ipv6 loopback": ("note.md", j("host ", ":", ":1"), "private-address"),
    "ipv6 link local": ("note.md", j("host ", "fe", "80::1"), "private-address"),
    "loopback name": ("note.md", j("use local", "host here"), "private-address"),
    "url host": ("note.md", j("see https://", "docs.vendor-example.", "net/guide"), "hostname"),
    "bare host": ("note.md", j("reach it at build.", "internal today"), "hostname"),
    "ticket": ("note.md", j("fixed in ", "T", "-788"), "ticket-id"),
    "ticket two": ("note.md", j("see ", "ABC", "-1234"), "ticket-id"),
    "aws key": ("note.md", j("key ", "AK", "IA", "A" * 16), "credential"),
    "private key": ("note.md", j("-----BEGIN RSA ", "PRIVATE KEY-----"), "credential"),
    "github token": ("note.md", j("token ", "ghp", "_", "a" * 36), "credential"),
    "bearer": ("note.md", j("Authorization: Bear", "er ", "q" * 24), "credential"),
    "assignment": ("note.md", j("pass", "word = hunter2hunter2hunter2"), "credential"),
    "email": ("note.md", j("write to jane", "@", "corp.net"), "email-address"),
}


class TextRules(unittest.TestCase):
    config = LintConfig(
        allow_hosts=frozenset({"docs.good-host.org", "example.com"}),
        allow_email_domains=frozenset({"example.com"}),
        ticket_allow=frozenset({"SHA-256"}),
        deny_terms=(j("acme", "-widget"), j("Zeta", "Project")),
    )

    def rules(self, text: str) -> set[str]:
        return {finding.rule for finding in lint_text("x.md", text, self.config)}

    def test_each_synthetic_leak_is_found(self) -> None:
        for name, (_, text, rule) in SYNTHETIC.items():
            with self.subTest(name):
                self.assertIn(rule, self.rules(text), text)

    def test_denied_terms_are_matched_case_insensitively(self) -> None:
        self.assertEqual(self.rules(j("the ", "ACME", "-Widget service")), {"denied-term"})
        self.assertEqual(self.rules(j("a zeta", "project note")), {"denied-term"})
        self.assertEqual(self.rules("an ordinary sentence"), set())

    def test_allowed_things_pass(self) -> None:
        for text in (
            j("see https://", "docs.good-host.org", "/page"),
            j("mail jane", "@", "example.com"),
            j("digest ", "SHA", "-256"),
            j("public address ", "8.8.", "8.8"),
            j("version ", "1.2.", "3.4"),
            j("time ", "12:30:", "45"),
            "namespaced IDs like SPH-CORE-013 or SPH-CMD-CRYT or FX-DEL-001 are fine",
            "a path like src/sapho/render.py and a URL path /v1/messages are fine",
        ):
            with self.subTest(text):
                self.assertEqual(self.rules(text), set(), text)

    def test_a_dotted_host_entry_allows_the_names_beneath_it_and_not_the_bare_name(self) -> None:
        config = LintConfig(allow_hosts=frozenset({".reserved", "exact.org"}))

        def rules(text: str) -> set[str]:
            return {finding.rule for finding in lint_text("x.md", text, config)}

        self.assertEqual(rules(j("see https://", "box.reserved", "/x")), set())
        self.assertEqual(rules(j("see https://", "a.b.reserved", "/x")), set())
        self.assertEqual(rules(j("see https://", "reserved", "/x")), {"hostname"})
        self.assertEqual(rules(j("see https://", "exact.org", "/x")), set())
        self.assertEqual(rules(j("see https://", "sub.exact.org", "/x")), {"hostname"})
        self.assertEqual(rules(j("see https://", "box.notreserved", "/x")), {"hostname"})

    def test_kit_rule_ids_pass_and_real_ticket_references_fail(self) -> None:
        for good in ("SPH-CORE-013", "SPH-SDL-025", "SPH-CMD-CRYT", "SPH-HRN-CODEX", "SPH-ADP-LOCAL", "SPH-TOOL-SIZER"):
            self.assertEqual(self.rules(f"rule {good} applies"), set(), good)
        for bad in (j("T", "-788"), j("T", "-5837"), j("D", "-024"), j("REM", "-0104"), j("GH", "-12")):
            self.assertIn("ticket-id", self.rules(f"see {bad} for context"), bad)

    def test_findings_name_file_line_rule_and_match(self) -> None:
        finding = lint_text("docs/a.md", j("one\ntwo ", "10.", "0.0.5"), self.config)[0]
        self.assertEqual(
            (finding.path, finding.line, finding.rule, finding.match),
            ("docs/a.md", 2, "private-address", j("10.", "0.0.5")),
        )
        self.assertIn("docs/a.md:2: [private-address]", str(finding))


class CodeRules(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "src" / "pkg").mkdir(parents=True)
        (self.root / "src" / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (self.root / "tests").mkdir()
        (self.root / "tests" / "helper.py").write_text("", encoding="utf-8")

    def findings(self, source: str, config: LintConfig | None = None) -> set[tuple[str, str]]:
        (self.root / "src" / "pkg" / "mod.py").write_text(source, encoding="utf-8")
        return {(f.rule, f.match) for f in lint_tree(self.root, config or LintConfig()) if f.path.endswith("mod.py")}

    def test_imports(self) -> None:
        self.assertEqual(self.findings("import os\nimport json\nfrom pathlib import Path\n"), set())
        self.assertEqual(self.findings("import pkg\nfrom pkg import x\nfrom . import y\nimport helper\n"), set())
        self.assertEqual(self.findings("import requests\n"), {("import", "requests")})
        self.assertEqual(self.findings("from yaml import safe_load\n"), {("import", "yaml")})
        self.assertEqual(self.findings("import os.path, numpy.linalg\n"), {("import", "numpy")})

    def test_environment_reads(self) -> None:
        config = LintConfig(env_allowlist=frozenset({"ALLOWED_VAR"}))
        self.assertEqual(
            self.findings('import os\nx = os.environ["ALLOWED_VAR"]\ny = os.getenv("ALLOWED_VAR")\n', config), set()
        )
        self.assertEqual(self.findings('import os\nx = os.environ["OTHER"]\n', config), {("env-read", "OTHER")})
        self.assertEqual(
            self.findings('import os\nx = os.environ.get("OTHER", "d")\n', config), {("env-read", "OTHER")}
        )
        self.assertEqual(self.findings('import os\nx = os.getenv("OTHER")\n', config), {("env-read", "OTHER")})
        self.assertEqual(
            self.findings("import os\nname = 'A'\nx = os.environ[name]\n", config), {("env-read", "<dynamic>")}
        )

    def test_the_whole_environment_passed_around_is_a_finding(self) -> None:
        config = LintConfig(env_allowlist=frozenset({"ALLOWED_VAR"}))
        whole = {("env-read", "<mapping>")}
        self.assertEqual(self.findings("import os\nread_it(os.environ)\n", config), whole)
        self.assertEqual(self.findings("import os\ncopy = dict(os.environ)\n", config), whole)
        self.assertEqual(self.findings("import os\nfor key in os.environ:\n    pass\n", config), whole)
        self.assertEqual(self.findings("from os import environ\n", config), whole)
        self.assertEqual(self.findings("from os import getenv\n", config), whole)
        # Reads by a literal name are unchanged, and a read through the mapping is not also reported as a pass-around.
        self.assertEqual(self.findings('import os\nx = os.environ["ALLOWED_VAR"]\n', config), set())
        self.assertEqual(self.findings('import os\nx = os.environ.get("ALLOWED_VAR")\n', config), set())

    def test_file_references_outside_the_tree(self) -> None:
        for literal in (
            j("/e", "tc/passwd"),
            j("/t", "mp/x"),
            j("~", "/.ssh"),
            j(".", "./secret"),
            j("a/", "..", "/b"),
        ):
            with self.subTest(literal):
                found = self.findings(f"path = {literal!r}\n")
                self.assertEqual({rule for rule, _ in found}, {"file-reference"}, literal)
        self.assertEqual(self.findings("url = '/v1/messages'\nname = 'src/pkg/x.py'\nroot = Path(__file__)\n"), set())

    def test_a_syntax_error_is_a_finding(self) -> None:
        self.assertEqual({rule for rule, _ in self.findings("def broken(:\n")}, {"syntax"})


class Exceptions(unittest.TestCase):
    def test_macos_fixed_root_alias_contract_is_independent_of_caller_uid(self) -> None:
        from sapho import lint as lint_module

        for name in ("etc", "tmp", "var"):
            alias = Path("/") / name
            correct = str(Path("private") / name)
            for caller in (0, 501):
                for platform, path, destination, owner, accepted in (
                    ("darwin", alias, correct, 0, True),
                    ("darwin", alias, correct, 501, False),
                    ("darwin", alias, str(Path("/") / "elsewhere"), 0, False),
                    ("darwin", Path("/") / "ordinary", correct, 0, False),
                    ("darwin", self.root / name, correct, 0, False),
                    ("linux", alias, correct, 0, False),
                ):
                    with (
                        self.subTest(caller=caller, platform=platform, path=path, owner=owner, accepted=accepted),
                        mock.patch.object(lint_module.sys, "platform", platform),
                        mock.patch.object(os, "getuid", return_value=caller),
                        mock.patch.object(os, "geteuid", return_value=caller),
                        mock.patch.object(os, "readlink", return_value=destination),
                        mock.patch.object(Path, "lstat", return_value=SimpleNamespace(st_uid=owner)),
                    ):
                        self.assertEqual(lint_module._system_link(path), accepted)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "doc.md").write_text(j("loopback ", "127.", "0.0.1\n"), encoding="utf-8")

    def config(self, *exceptions: LintException) -> LintConfig:
        return LintConfig(exceptions=exceptions)

    def test_long_file_reference_exception_keeps_the_whole_key(self) -> None:
        reviewed = j("/Lib", "rary/", "a" * 80, "/reviewed")
        changed = reviewed[: -len("reviewed")] + "different"
        path = self.root / "module.py"
        path.write_text(f"path = {reviewed!r}\n")
        config = self.config(LintException("module.py", "file-reference", reviewed, "public runtime path"))
        self.assertEqual([f for f in lint(self.root, config) if f.path == "module.py"], [])
        path.write_text(f"path = {changed!r}\n")
        findings = [f for f in lint(self.root, config) if f.path == "module.py" and f.rule == "file-reference"]
        self.assertEqual([f.match for f in findings], [changed])

    def test_an_exact_reviewed_exception_silences_the_finding(self) -> None:
        exception = LintException(
            "doc.md", "private-address", j("127.", "0.0.1"), "the loopback default of the example"
        )
        self.assertEqual(lint(self.root, self.config(exception)), [])

    def test_an_exception_for_another_path_rule_or_text_does_not(self) -> None:
        for exception in (
            LintException("other.md", "private-address", j("127.", "0.0.1"), "r"),
            LintException("doc.md", "hostname", j("127.", "0.0.1"), "r"),
            LintException("doc.md", "private-address", j("127.", "0.0.2"), "r"),
        ):
            with self.subTest(exception):
                found = lint(self.root, self.config(exception))
                self.assertEqual({f.rule for f in found}, {"private-address", "stale-exception"})

    def test_a_stale_exception_is_a_finding(self) -> None:
        stale = LintException("doc.md", "ticket-id", j("T", "-1"), "was needed once")
        exception = LintException("doc.md", "private-address", j("127.", "0.0.1"), "the loopback default")
        found = lint(self.root, self.config(exception, stale))
        self.assertEqual([f.rule for f in found], ["stale-exception"])

    def test_a_binary_file_is_a_finding(self) -> None:
        (self.root / "blob.bin").write_bytes(b"\x00\x01")
        (self.root / "bad.md").write_bytes(b"\xff\xfe\x00")
        rules = {(f.path, f.rule) for f in lint_tree(self.root, LintConfig())}
        self.assertIn(("blob.bin", "binary-file"), rules)
        self.assertIn(("bad.md", "binary-file"), rules)

    def test_caches_and_version_control_are_skipped(self) -> None:
        (self.root / "__pycache__").mkdir()
        (self.root / "__pycache__" / "x.pyc").write_bytes(b"\x00")
        (self.root / ".git").mkdir()
        (self.root / ".git" / "config").write_text(j("url = ", "10.", "0.0.1"), encoding="utf-8")
        self.assertEqual({f.path for f in lint_tree(self.root, LintConfig())}, {"doc.md"})


class ConfigFile(unittest.TestCase):
    def test_the_match_lines_of_the_lint_config_are_not_scanned_but_nothing_else_is(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            address = j("10.", "0.0.5")
            (root / "lint.toml").write_text(
                f'[[exceptions]]\npath = "x"\nrule = "private-address"\nmatch = "{address}"\nreason = "see {address}"\n',
                encoding="utf-8",
            )
            found = lint_tree(root, LintConfig())
            self.assertEqual([(f.path, f.line) for f in found], [("lint.toml", 5)])


class Config(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def write(self, name: str, text: str) -> Path:
        path = self.dir / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_config_and_deny_list_load(self) -> None:
        config = self.write(
            "lint.toml",
            'allow_hosts = ["a.example.org"]\nenv_allowlist = ["X"]\nticket_allow = ["SHA-256"]\n'
            '[[exceptions]]\npath = "p"\nrule = "hostname"\nmatch = "m"\nreason = "because"\n',
        )
        deny = self.write("deny.toml", 'terms = ["alpha", "beta"]\n')
        loaded = load_lint_config(config, deny)
        self.assertEqual(loaded.allow_hosts, {"a.example.org"})
        self.assertEqual(loaded.deny_terms, ("alpha", "beta"))
        self.assertEqual(loaded.exceptions, (LintException("p", "hostname", "m", "because"),))

    def test_each_config_mistake_is_named(self) -> None:
        cases = {
            "toml": "allow_hosts = [",
            "type": 'allow_hosts = "x"',
            "exception shape": '[[exceptions]]\npath = "p"\nrule = "r"\n',
            "exception empty": '[[exceptions]]\npath = "p"\nrule = "r"\nmatch = ""\nreason = "x"\n',
            "pattern": 'ticket_pattern = "(("',
        }
        for name, body in cases.items():
            with self.subTest(name), self.assertRaises(KitError):
                load_lint_config(self.write("bad.toml", body))
        with self.assertRaises(KitError):
            load_lint_config(None, self.write("deny.toml", "terms = [1]\n"))

    def test_the_default_config_has_no_deny_list_and_no_exceptions(self) -> None:
        config = load_lint_config(None)
        self.assertEqual((config.deny_terms, config.exceptions), ((), ()))


class Renders(unittest.TestCase):
    def test_a_kit_only_render_passes_the_lint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kit = load_kit(kf.make_kit(Path(tmp) / "kit"))
            profile = m.Profile(
                name="p", capabilities=("text", "files", "vcs", "tools"), target="boot-prompt", band="standard"
            )
            result = render(kit, profile)
            self.assertEqual(lint_text("boot-prompt.md", result.text, LintConfig(allow_hosts=frozenset())), [])
            self.assertEqual(lint_text(POLICY_NAME, result.policy_json, LintConfig(ticket_allow=frozenset())), [])

    def test_a_render_that_carries_a_denied_name_is_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = kf.make_kit(Path(tmp) / "kit")
            kf.edit(root, "rules/core/FX-CORE-002.toml", "Check a claim", j("Check the acme", "-widget claim"))
            result = render(
                load_kit(root), m.Profile(name="p", capabilities=("text",), target="boot-prompt", band="standard")
            )
            found = lint_text("boot-prompt.md", result.text, LintConfig(deny_terms=(j("acme", "-widget"),)))
            self.assertEqual({f.rule for f in found}, {"denied-term"})


POLICY_NAME = "effective-policy.json"

if __name__ == "__main__":
    unittest.main()
