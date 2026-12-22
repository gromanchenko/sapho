"""The standalone test (RFC section 11): prove the kit works with nothing around it.

A copy of the tree is made in a new, empty directory. A new virtual environment is built, the kit is installed into it
offline, and the kit's own tests run there:

- under `python -I -B`, so no `PYTHON*` variable, user site directory or working directory leaks into `sys.path`;
- with the process environment replaced by a short declared list;
- with a Python socket guard for local-only fixtures (loopback and Unix sockets stay available);
- from an empty working directory, with the original tree out of reach.

Everything is the standard library. The run needs no installed package and no network.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

STEP_TIMEOUT_SECONDS = 900
COPY_IGNORE = shutil.ignore_patterns(
    ".git",
    "__pycache__",
    "*.pyc",
    ".ruff_cache",
    ".mypy_cache",
    ".pytest_cache",
    ".venv",
    "build",
    "dist",
    "*.egg-info",
)
DECLARED_ENVIRONMENT = {
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PIP_NO_INDEX": "1",
    "PIP_NO_CACHE_DIR": "1",
    "PIP_DISABLE_PIP_VERSION_CHECK": "1",
}

NETWORK_GUARD = '''\
"""Guard the test interpreter’s Python sockets; keep its local fixtures usable.

Resolving a numeric address needs no lookup, so it is allowed; connecting to one is still refused."""
import ipaddress
import socket

_connect = socket.socket.connect
_connect_ex = socket.socket.connect_ex
_sendto = socket.socket.sendto
_sendmsg = getattr(socket.socket, "sendmsg", None)
_getnameinfo = socket.getnameinfo
_getaddrinfo = socket.getaddrinfo
_LOCAL = ("127.0.0.1", "::1", "localhost")


def _loopback(host):
    if host in _LOCAL:
        return True
    try:
        return ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _local(address):
    if isinstance(address, (str, bytes)):
        return True
    return _loopback(address[0])


def _literal(host):
    try:
        ipaddress.ip_address(str(host).split("%", 1)[0])
    except ValueError:
        return False
    return True


def _refuse():
    raise OSError("network access is disabled by the standalone test")


def _guarded_connect(self, address):
    if self.family == socket.AF_UNIX or _local(address):
        return _connect(self, address)
    _refuse()


def _guarded_connect_ex(self, address):
    if self.family == socket.AF_UNIX or _local(address):
        return _connect_ex(self, address)
    _refuse()


def _guarded_sendto(self, data, *rest):
    if self.family == socket.AF_UNIX or _local(rest[-1]):
        return _sendto(self, data, *rest)
    _refuse()


def _guarded_sendmsg(self, buffers, *rest):
    if self.family != socket.AF_UNIX and len(rest) == 3 and rest[2] is not None and not _local(rest[2]):
        _refuse()
    return _sendmsg(self, buffers, *rest)


def _refuse_resolution():
    raise socket.gaierror(socket.EAI_NONAME, "name resolution is disabled by the standalone test")


def _guarded_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if host is None:
        return _getaddrinfo(host, port, family, type, proto, flags)
    if host == "localhost" and not flags & socket.AI_NUMERICHOST:
        return [
            row
            for addr, version in (("::1", socket.AF_INET6), ("127.0.0.1", socket.AF_INET))
            if family in (0, version) and not (version == socket.AF_INET6 and not socket.has_ipv6)
            for row in _getaddrinfo(addr, port, version, type, proto, flags | socket.AI_NUMERICHOST)
        ]
    if _literal(host):
        return _getaddrinfo(host, port, family, type, proto, flags | socket.AI_NUMERICHOST)
    _refuse_resolution()


def _guarded_gethostbyname(host):
    if host == "localhost":
        return "127.0.0.1"
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        _refuse_resolution()


def _guarded_gethostbyname_ex(host):
    return host, [], [_guarded_gethostbyname(host)]


def _guarded_gethostbyaddr(host):
    if not _loopback(host):
        _refuse_resolution()
    return "localhost", [], ["127.0.0.1" if host == "localhost" else host]


def _guarded_getnameinfo(address, flags):
    if not _local(address):
        _refuse_resolution()
    return _getnameinfo(address, flags | socket.NI_NUMERICHOST | socket.NI_NUMERICSERV)


socket.socket.connect = _guarded_connect
socket.socket.connect_ex = _guarded_connect_ex
socket.socket.sendto = _guarded_sendto
if _sendmsg is not None:
    socket.socket.sendmsg = _guarded_sendmsg
socket.getaddrinfo = _guarded_getaddrinfo
socket.gethostbyname = _guarded_gethostbyname
socket.gethostbyname_ex = _guarded_gethostbyname_ex
socket.gethostbyaddr = _guarded_gethostbyaddr
socket.getnameinfo = _guarded_getnameinfo
'''


@dataclass(frozen=True)
class Step:
    name: str
    command: tuple[str, ...]
    returncode: int
    output: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass
class StandaloneResult:
    steps: list[Step] = field(default_factory=list)
    work_dir: Path | None = None

    @property
    def ok(self) -> bool:
        return bool(self.steps) and all(step.ok for step in self.steps)

    def failed(self) -> Step | None:
        return next((step for step in self.steps if not step.ok), None)


def isolated_environment(work: Path) -> dict[str, str]:
    """The only environment the child processes see."""
    return {**DECLARED_ENVIRONMENT, "TMPDIR": str(work / "tmp"), "HOME": str(work / "home")}


def _run(name: str, command: list[str], cwd: Path, environment: dict[str, str], result: StandaloneResult) -> Step:
    try:
        completed = subprocess.run(
            command, cwd=cwd, env=environment, capture_output=True, text=True, timeout=STEP_TIMEOUT_SECONDS, check=False
        )
        step = Step(name, tuple(command), completed.returncode, completed.stdout + completed.stderr)
    except subprocess.TimeoutExpired as exc:
        step = Step(name, tuple(command), 124, f"timed out after {exc.timeout} seconds")
    except OSError as exc:
        step = Step(name, tuple(command), 1, f"process could not start ({type(exc).__name__})")
    result.steps.append(step)
    return step


def _owner_writable(root: Path) -> None:
    """Give the owner write access below `root`: a copy of a read-only tree must still build and be removed."""
    for directory, _dirs, files in os.walk(root):
        for path in (Path(directory), *(Path(directory) / name for name in files)):
            if path.is_symlink():
                continue
            try:
                mode = path.stat().st_mode
                if not mode & stat.S_IWUSR:
                    path.chmod(stat.S_IMODE(mode) | stat.S_IWUSR)
            except OSError:
                continue


def run_standalone(tree: Path, *, python: str | None = None, keep: bool = False) -> StandaloneResult:
    """Run the standalone test on a kit tree; returns every step, stopping at the first failure."""
    if os.name != "posix":
        return StandaloneResult([Step("platform", (), 2, "standalone requires POSIX locks and process groups")])
    interpreter = shutil.which(python or sys.executable)
    if interpreter is None:
        return StandaloneResult([Step("python", (), 2, "Python interpreter was not found or is not executable")])
    # Keep symlinks in the selected path so Python can still locate its virtual environment.
    interpreter = os.path.abspath(interpreter)
    work = Path(tempfile.mkdtemp(prefix="sapho-standalone-")).resolve()
    result = StandaloneResult(work_dir=work if keep else None)
    try:
        for sub in ("tmp", "home", "run"):
            (work / sub).mkdir()
        environment = isolated_environment(work)
        copy = work / "tree"
        shutil.copytree(tree, copy, ignore=COPY_IGNORE, symlinks=True)
        _owner_writable(copy)
        if any(member.is_symlink() for member in copy.rglob("*")):
            result.steps.append(Step("copy", (str(tree), str(copy)), 1, "source tree contains a symbolic link"))
            return result
        note = f"copied {tree.resolve().name} into an empty directory"
        result.steps.append(Step("copy", (str(tree), str(copy)), 0, note))
        run_dir = work / "run"
        venv_dir = work / "venv"
        if not _run("venv", [interpreter, "-m", "venv", str(venv_dir)], run_dir, environment, result).ok:
            return result
        venv_python = venv_dir / "bin" / "python"
        library = _run(
            "purelib",
            [str(venv_python), "-I", "-c", "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
            run_dir,
            environment,
            result,
        )
        if not library.ok:
            return result
        purelib = Path(library.output.strip()).resolve()
        if not purelib.is_dir() or not purelib.is_relative_to(venv_dir):
            result.steps.append(Step("purelib-location", (), 1, "library directory is outside the fresh environment"))
            return result
        (purelib / "sitecustomize.py").write_text(NETWORK_GUARD, encoding="utf-8")
        result.steps.append(
            Step("network-guard", (), 0, f"Python socket guard installed via {purelib / 'sitecustomize.py'}")
        )
        if not _run(
            "install",
            [str(venv_python), "-I", "-m", "pip", "install", "--no-index", "--no-deps", str(copy)],
            run_dir,
            environment,
            result,
        ).ok:
            return result
        check = _run(
            "import",
            [str(venv_python), "-I", "-c", "import sapho; print(sapho.__file__)"],
            run_dir,
            environment,
            result,
        )
        if not check.ok:
            return result
        if not Path(check.output.strip()).resolve().is_relative_to(venv_dir.resolve()):
            result.steps[-1] = Step(
                "import", check.command, 1, f"sapho resolved outside the new environment: {check.output.strip()}"
            )
            return result
        for name, args in (
            ("smoke-version", ["-m", "sapho", "version"]),
            ("smoke-manifest", ["-m", "sapho", "validate", "--manifest-only"]),
            ("smoke-lint", ["-m", "sapho", "lint", "--tree", str(copy)]),
        ):
            if not _run(name, [str(venv_python), "-I", "-B", *args], run_dir, environment, result).ok:
                return result
        tests = copy / "tests"
        _run(
            "tests",
            [str(venv_python), "-I", "-B", "-m", "unittest", "discover", "-s", str(tests), "-t", str(tests)],
            run_dir,
            environment,
            result,
        )
        return result
    finally:
        if not keep:
            _owner_writable(work)
            shutil.rmtree(work, ignore_errors=True)


def describe(result: StandaloneResult) -> str:
    """A short report: one line per step and the output of the step that failed."""
    lines = [f"{'ok  ' if step.ok else 'FAIL'} {step.name}" for step in result.steps]
    failed = result.failed()
    if failed is not None:
        lines.append(failed.output.rstrip()[-4000:])
    lines.append("standalone test passed" if result.ok else "standalone test FAILED")
    return "\n".join(lines)
