"""The pieces of the standalone harness. The full run happens where the whole tree is available (see the maintainers'
repository tests), because running it from inside its own test suite would recurse."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sapho import cli, standalone
from sapho.conformance.prices import load_prices
from sapho.errors import KitError
from sapho.standalone import (
    COPY_IGNORE,
    DECLARED_ENVIRONMENT,
    NETWORK_GUARD,
    StandaloneResult,
    Step,
    describe,
    isolated_environment,
)

GUARD_PROBE = (
    NETWORK_GUARD
    + """
import socket

def attempt(label, action):
    try:
        action()
    except OSError as exc:
        print(label, "refused")
    else:
        print(label, "allowed")

attempt("literal", lambda: socket.getaddrinfo("203.0.113." + "1", 80))
server = socket.socket()
server.bind(("127.0.0." + "1", 0))
server.listen(1)
attempt("loopback", lambda: socket.create_connection(server.getsockname(), timeout=2))
"""
)


class NetworkGuard(unittest.TestCase):
    def test_loopback_connections_and_numeric_lookup_are_allowed(self) -> None:
        out = subprocess.run([sys.executable, "-I", "-c", GUARD_PROBE], capture_output=True, text=True, check=True)
        lines = dict(line.split(" ", 1) for line in out.stdout.strip().splitlines())
        self.assertEqual(lines["literal"], "allowed")
        self.assertEqual(lines["loopback"], "allowed")

    def test_dns_and_addressed_sendmsg_refuse_before_system_io(self) -> None:
        prefix = """
import socket

def unexpected_io(*args, **kwargs):
    raise AssertionError("an outbound operation reached the system")

socket.gethostbyname = unexpected_io
socket.gethostbyname_ex = unexpected_io
socket.gethostbyaddr = unexpected_io
socket.getnameinfo = unexpected_io
socket.getaddrinfo = unexpected_io
socket.socket.connect = unexpected_io
socket.socket.connect_ex = unexpected_io
socket.socket.sendto = unexpected_io
if hasattr(socket.socket, "sendmsg"):
    socket.socket.sendmsg = unexpected_io
"""
        probes = """
def refuse(action):
    try:
        action()
    except OSError:
        return
    raise AssertionError("outbound operation was allowed")

refuse(lambda: socket.gethostbyname("ordinary.invalid"))
refuse(lambda: socket.gethostbyname_ex("ordinary.invalid"))
refuse(lambda: socket.gethostbyaddr("203.0.113." + "1"))
refuse(lambda: socket.getnameinfo(("203.0.113." + "1", 53), 0))
refuse(lambda: socket.getaddrinfo("ordinary.invalid", 80))
refuse(lambda: socket.getaddrinfo("127." + "example.invalid", 80))
remote = ("203.0.113." + "1", 9)
with socket.socket() as connection:
    refuse(lambda: connection.connect(remote))
    refuse(lambda: connection.connect_ex(remote))
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    refuse(lambda: sender.sendto(b"probe", remote))
loopback = str(ipaddress.IPv4Address(socket.INADDR_LOOPBACK))
assert socket.gethostbyname(_LOCAL[-1]) == loopback
assert socket.gethostbyname_ex(_LOCAL[-1])[2] == [loopback]
assert socket.gethostbyaddr(loopback)[2] == [loopback]
if hasattr(socket.socket, "sendmsg"):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        refuse(lambda: sender.sendmsg([b"probe"], [], 0, ("203.0.113." + "1", 9)))
"""
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", prefix + NETWORK_GUARD + probes],
            capture_output=True,
            text=True,
            check=True,
        )


class Interpreter(unittest.TestCase):
    def test_readme_price_example_matches_public_parser(self) -> None:
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        _, block = readme.split("<!-- price-file example -->", 1)
        opening = chr(96) * 3 + "toml\n"
        self.assertTrue(block.lstrip().startswith(opening))
        example = block.lstrip().removeprefix(opening).split(chr(96) * 3, 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            price_file = Path(directory) / "prices.toml"
            price_file.write_text(example, encoding="utf-8")
            prices = load_prices(price_file)
            self.assertEqual(prices.source, "Illustrative rates")
            self.assertEqual(set(prices.models), {"example-model"})
            self.assertEqual(prices.of("example-model")["output"], 5.0)
            for broken in (
                example.replace('currency = "USD"', 'currency = "EUR"'),
                example.replace('source = "Illustrative rates"\n', ""),
                example.replace('[model."example-model"]', "[unrelated]"),
            ):
                with self.subTest(broken=broken):
                    price_file.write_text(broken, encoding="utf-8")
                    with self.assertRaises(KitError):
                        load_prices(price_file)

    def test_documented_contributor_command_resolves_kit_in_clean_checkout(self) -> None:
        kit = Path(__file__).resolve().parents[1]
        guide = (kit / "CONTRIBUTING.md").read_text(encoding="utf-8")
        (line,) = [line for line in guide.splitlines() if "unittest discover -s tests" in line]
        assignment, interpreter, *arguments = shlex.split(line)
        self.assertEqual(interpreter, "python")
        key, value = assignment.split("=", 1)
        self.assertEqual(key, "PYTHONPATH")
        with tempfile.TemporaryDirectory() as directory:
            clean = Path(directory)
            shutil.copytree(kit / "src", clean / "src")
            tests = clean / "tests"
            tests.mkdir()
            expected = clean / "src" / "sapho" / "__init__.py"
            (tests / "test_local.py").write_text(
                "import unittest\nfrom pathlib import Path\nimport sapho\n"
                "class Check(unittest.TestCase):\n"
                f"    def test_checkout(self): self.assertEqual(Path(sapho.__file__).resolve(), Path({str(expected.resolve())!r}))\n",
                encoding="utf-8",
            )
            argv = [sys.executable, "-B", "-S", *arguments]
            clean_run = subprocess.run(argv, cwd=clean, env={key: value}, capture_output=True, text=True, timeout=30)
            self.assertEqual(clean_run.returncode, 0, clean_run.stderr)
            self.assertIn("Ran 1 test", clean_run.stderr)
            absent = subprocess.run(argv, cwd=clean, env={}, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(absent.returncode, 0)
            self.assertIn("No module named 'sapho'", absent.stderr)

    def test_interpreter_is_resolved_before_entering_isolated_work_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            interpreter = directory / "fixture-python"
            interpreter.symlink_to(sys.executable)
            empty_tree = directory / "tree"
            empty_tree.mkdir()

            def run(
                name: str, command: list[str], cwd: Path, environment: dict[str, str], result: StandaloneResult
            ) -> Step:
                self.assertEqual(name, "venv")
                self.assertEqual(command[0], str(interpreter))
                self.assertNotEqual(cwd, Path.cwd())
                self.assertNotIn("PATH", environment)
                return Step(name, tuple(command), 1, "fixture stops after interpreter verification")

            with mock.patch.object(standalone, "_run", side_effect=run) as launch:
                with mock.patch.dict("os.environ", {"PATH": str(directory)}):
                    standalone.run_standalone(empty_tree, python=interpreter.name)
                standalone.run_standalone(empty_tree, python=os.path.relpath(interpreter))
            self.assertEqual(launch.call_count, 2)

    def test_bad_interpreter_is_a_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp)
            (tree / "pyproject.toml").touch()
            (tree / "backend").mkdir()
            (tree / "backend/sapho_build.py").touch()
            (tree / "tests").mkdir()
            with mock.patch("builtins.print"):
                self.assertEqual(
                    cli.main(["standalone", "--tree", tmp, "--python", str(tree / "missing")]), cli.EXIT_USAGE
                )


class Environment(unittest.TestCase):
    def test_only_the_declared_variables_remain(self) -> None:
        environment = isolated_environment(Path("/work"))
        self.assertEqual(set(environment), set(DECLARED_ENVIRONMENT) | {"TMPDIR", "HOME"})
        self.assertEqual(environment["PIP_NO_INDEX"], "1")
        self.assertNotIn("PATH", environment)
        self.assertNotIn("PYTHONPATH", environment)


class Result(unittest.TestCase):
    def test_result_reports_the_failed_step(self) -> None:
        result = StandaloneResult([Step("a", (), 0, "fine"), Step("b", ("x",), 1, "boom"), Step("c", (), 0, "")])
        self.assertFalse(result.ok)
        failed = result.failed()
        assert failed is not None
        self.assertEqual(failed.name, "b")
        text = describe(result)
        self.assertIn("ok   a", text)
        self.assertIn("FAIL b", text)
        self.assertIn("boom", text)
        self.assertIn("standalone test FAILED", text)

    def test_an_empty_result_is_not_a_pass(self) -> None:
        self.assertFalse(StandaloneResult().ok)
        self.assertTrue(StandaloneResult([Step("a", (), 0, "")]).ok)


class Copy(unittest.TestCase):
    def test_caches_and_version_control_are_not_copied(self) -> None:
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "src"
            for rel in (
                "keep.py",
                "pkg/mod.py",
                ".git/config",
                "__pycache__/x.pyc",
                ".ruff_cache/y",
                "build/z",
                "pkg/__pycache__/q.pyc",
            ):
                path = source / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x", encoding="utf-8")
            target = Path(tmp) / "dst"
            shutil.copytree(source, target, ignore=COPY_IGNORE)
            copied = sorted(p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file())
            self.assertEqual(copied, ["keep.py", "pkg/mod.py"])


if __name__ == "__main__":
    unittest.main()
