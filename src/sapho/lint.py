"""Disclosure lint (RFC section 11): a bounded check that a public tree carries no project detail.

It scans every text file of a tree, and any render, for:

- names from a deny list the consumer supplies (the kit ships none: a list of private names would itself disclose them);
- absolute home paths;
- private, loopback and link-local addresses;
- hostnames outside an allowlist;
- ticket-shaped IDs. The pattern never matches the kit's own namespaced rule IDs;
- credential-like strings;
- e-mail addresses.

Python files are also checked as code: imports outside the standard library and the tree itself, environment-variable
reads outside a declared list, and file references that leave the tree.

Only exact, reviewed exceptions silence a finding, each with a reason, and an exception that matches nothing is a
finding too. The lint is not a guarantee: an unfamiliar nickname or a new secret format can pass it.
"""

from __future__ import annotations

import ast
import ipaddress
import os
import re
import sys
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from .errors import Issue, KitError, SaphoError

CONFIG_NAME = "lint.toml"
SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", ".mypy_cache", ".pytest_cache", ".venv", "node_modules"}
TEXT_NAMES = {"LICENSE", "NOTICE"}
TEXT_SUFFIXES = {".py", ".md", ".toml", ".json", ".txt", ".cfg", ".ini", ".yaml", ".yml", ".golden", ""}
SYSTEM_PATH = re.compile(
    r"^(?:/(?:etc|usr|var|tmp|Users|home|opt|private|Library|System|mnt|dev|proc|root)/|~/|\.\./)|/\.\./"
)
LOOPBACK_NAME = "local" + "host"
KNOWN_TLDS = (
    "com", "org", "net", "io", "dev", "ai", "app", "cloud", "edu", "gov", "ch", "de", "eu", "uk", "local", "lan",
    "internal", "corp", "home",
)  # fmt: skip

HOME_PATH = re.compile(r"(?<![A-Za-z0-9_])(?:/Users|/home)/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+")
IPV4 = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])")
URL_HOST = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://(?:[^/\s@]*@)?([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])")
BARE_HOST = re.compile(r"(?<![A-Za-z0-9_./@-])((?:[A-Za-z0-9-]+\.)+(?:" + "|".join(KNOWN_TLDS) + r"))(?![A-Za-z0-9_-])")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CREDENTIALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws-secret-access-key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}")),
    ("private-key-block", re.compile(r"-----BEGIN(?:\s+[A-Z0-9]+)*\s+PRIVATE KEY-----")),
    ("github-token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}")),
    (
        "secret-assignment",
        re.compile(
            r"(?i)\b(?:secret|password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)"
            r"[\"']?\s*[=:]\s*[\"']?[A-Za-z0-9./+=_\-]{12,}"
        ),
    ),
    ("docker-auth", re.compile(r'(?i)"auth"\s*:\s*"[A-Za-z0-9+/=_-]{8,}"')),
)


@dataclass(frozen=True, order=True)
class Finding:
    path: str
    line: int
    rule: str
    match: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: [{self.rule}] {self.message} ({self.match})"


@dataclass(frozen=True)
class LintException:
    """A reviewed exception: the exact path, rule and matched text, with the reason it is acceptable."""

    path: str
    rule: str
    match: str
    reason: str


@dataclass(frozen=True)
class LintConfig:
    allow_hosts: frozenset[str] = frozenset()
    allow_email_domains: frozenset[str] = frozenset()
    env_allowlist: frozenset[str] = frozenset()
    ticket_pattern: str = r"(?<![A-Za-z0-9-])[A-Z]{1,6}-[0-9]{2,6}(?![A-Za-z0-9-])"
    ticket_allow: frozenset[str] = frozenset()
    deny_terms: tuple[str, ...] = ()
    exceptions: tuple[LintException, ...] = ()
    source: str = field(default="defaults", compare=False)


def load_lint_config(config: Path | None, deny_list: Path | None = None) -> LintConfig:
    """Read `lint.toml` (and an optional consumer deny list) or raise `KitError`."""
    issues: list[Issue] = []
    data: dict[str, object] = {}
    if config is not None:
        try:
            data = tomllib.loads(config.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise KitError([Issue(config.name, "toml-syntax", str(exc))]) from exc
    terms: list[str] = []
    if deny_list is not None:
        try:
            denied = tomllib.loads(deny_list.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise KitError([Issue(deny_list.name, "toml-syntax", str(exc))]) from exc
        if set(denied) != {"terms"}:
            # A misspelled key would otherwise read as an empty list and switch the protection off.
            found = ", ".join(sorted(denied)) or "nothing"
            issues.append(Issue(deny_list.name, "bad-value", f"needs exactly one key, 'terms'; found: {found}"))
        raw = denied.get("terms", [])
        if not isinstance(raw, list) or not all(isinstance(t, str) and t.strip() for t in raw):
            issues.append(Issue(deny_list.name, "bad-type", "'terms' must be a list of non-empty strings"))
        else:
            terms = [t for t in raw]

    def strings(key: str) -> tuple[str, ...]:
        value = data.get(key, [])
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            issues.append(Issue(CONFIG_NAME, "bad-type", f"{key!r} must be a list of strings"))
            return ()
        return tuple(value)

    exceptions: list[LintException] = []
    raw_exceptions = data.get("exceptions", [])
    if not isinstance(raw_exceptions, list):
        issues.append(Issue(CONFIG_NAME, "bad-type", "'exceptions' must be an array of tables"))
        raw_exceptions = []
    for number, body in enumerate(raw_exceptions, start=1):
        if not isinstance(body, dict) or set(body) != {"path", "rule", "match", "reason"}:
            issues.append(
                Issue(f"{CONFIG_NAME}[[exceptions]] #{number}", "bad-value", "needs exactly path, rule, match, reason")
            )
            continue
        if not all(isinstance(body[key], str) and body[key].strip() for key in body):
            issues.append(
                Issue(f"{CONFIG_NAME}[[exceptions]] #{number}", "bad-type", "every field is a non-empty string")
            )
            continue
        exceptions.append(LintException(body["path"], body["rule"], body["match"], body["reason"]))
    ticket_pattern = data.get("ticket_pattern", LintConfig().ticket_pattern)
    if not isinstance(ticket_pattern, str):
        issues.append(Issue(CONFIG_NAME, "bad-type", "'ticket_pattern' must be a string"))
        ticket_pattern = LintConfig().ticket_pattern
    else:
        try:
            re.compile(ticket_pattern)
        except re.error as exc:
            issues.append(Issue(CONFIG_NAME, "bad-value", f"ticket_pattern is not a regular expression: {exc}"))
    allow_hosts = strings("allow_hosts")
    allow_email_domains = strings("allow_email_domains")
    env_allowlist = strings("env_allowlist")
    ticket_allow = strings("ticket_allow")
    if issues:
        raise KitError(issues)
    return LintConfig(
        allow_hosts=frozenset(allow_hosts),
        allow_email_domains=frozenset(allow_email_domains),
        env_allowlist=frozenset(env_allowlist),
        ticket_pattern=ticket_pattern,
        ticket_allow=frozenset(ticket_allow),
        deny_terms=tuple(terms),
        exceptions=tuple(exceptions),
        source=str(config) if config is not None else "defaults",
    )


def _address_finding(token: str) -> bool:
    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        return False
    return bool(address.is_private or address.is_loopback or address.is_link_local) and not address.is_unspecified


def _host_allowed(host: str, allowed: frozenset[str]) -> bool:
    """An entry allows that host; an entry that starts with a dot allows every name beneath it, not the bare name."""
    if host in allowed:
        return True
    return any(entry.startswith(".") and host.endswith(entry) and len(host) > len(entry) for entry in allowed)


def lint_text(name: str, text: str, config: LintConfig, *, code: bool = False) -> list[Finding]:
    """Text checks on one file's content. `code` skips the bare-hostname scan, which is noisy in source."""
    found: list[Finding] = []
    ticket = re.compile(config.ticket_pattern)
    terms = [(term, re.compile(re.escape(term), re.IGNORECASE)) for term in config.deny_terms]
    for number, line in enumerate(text.splitlines(), start=1):
        for term, pattern in terms:
            for match in pattern.finditer(line):
                found.append(Finding(name, number, "denied-term", match.group(0), f"contains the denied name {term!r}"))
        for match in HOME_PATH.finditer(line):
            found.append(Finding(name, number, "home-path", match.group(0), "an absolute home path"))
        for match in IPV4.finditer(line):
            if _address_finding(match.group(0)):
                found.append(Finding(name, number, "private-address", match.group(0), "a private or loopback address"))
        for match in IPV6.finditer(line):
            if _address_finding(match.group(0)):
                found.append(Finding(name, number, "private-address", match.group(0), "a private or loopback address"))
        for word in re.finditer(rf"(?<![A-Za-z0-9_.-]){LOOPBACK_NAME}(?![A-Za-z0-9_-])", line):
            found.append(Finding(name, number, "private-address", word.group(0), "a loopback host name"))
        hosts: list[str] = [m.group(1).strip("[]").lower() for m in URL_HOST.finditer(line)]
        if not code:
            hosts += [m.group(1).lower() for m in BARE_HOST.finditer(line)]
        for host in hosts:
            if _host_allowed(host, config.allow_hosts) or host == LOOPBACK_NAME or _address_finding(host):
                continue
            if not re.fullmatch(r"[0-9.]+", host):
                found.append(Finding(name, number, "hostname", host, "a host name outside the allowlist"))
        for match in ticket.finditer(line):
            if match.group(0) not in config.ticket_allow:
                found.append(Finding(name, number, "ticket-id", match.group(0), "a ticket-shaped ID"))
        for kind, pattern in CREDENTIALS:
            for match in pattern.finditer(line):
                found.append(Finding(name, number, "credential", kind, "a credential-like string"))
        for match in EMAIL.finditer(line):
            domain = match.group(0).rsplit("@", 1)[1].lower()
            if domain not in config.allow_email_domains:
                found.append(Finding(name, number, "email-address", match.group(0), "an e-mail address"))
    return found


def _local_modules(root: Path) -> frozenset[str]:
    """Module names under the tree's own source directories. A linked directory or entry is not the tree's own: it
    could bring modules from anywhere, so it neither is searched nor names a module."""
    names: set[str] = {"__future__"}
    for base in (root / "src", root / "tests", root / "backend"):
        if base.is_symlink() or not base.is_dir():
            continue
        for entry in base.iterdir():
            if entry.is_symlink():
                continue
            if entry.is_dir() and not entry.name.startswith((".", "__")):
                names.add(entry.name)
            if entry.name.endswith(".py"):
                names.add(entry.stem)
    return frozenset(names)


WHOLE_ENVIRONMENT = "<mapping>"


def _environment_keys(tree: ast.AST) -> Iterator[tuple[int, str | None]]:
    """(line, key) for every environment read; key is None when it is not a literal, and WHOLE_ENVIRONMENT when the
    whole of `os.environ` is referenced other than through a read (passed to a function, copied, iterated)."""

    def is_environ(node: ast.expr) -> bool:
        return (
            isinstance(node, ast.Attribute)
            and node.attr == "environ"
            and isinstance(node.value, ast.Name)
            and node.value.id == "os"
        )

    def literal(node: ast.expr | None) -> str | None:
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

    read_through: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and is_environ(node.value):
            read_through.add(id(node.value))
            yield node.lineno, literal(node.slice)
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and (
                (func.attr in {"get", "setdefault", "pop"} and is_environ(func.value))
                or (func.attr in {"getenv", "putenv"} and isinstance(func.value, ast.Name) and func.value.id == "os")
            ):
                if is_environ(func.value):
                    read_through.add(id(func.value))
                yield node.lineno, literal(node.args[0]) if node.args else None
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and is_environ(node) and id(node) not in read_through:
            yield node.lineno, WHOLE_ENVIRONMENT
        elif (
            isinstance(node, ast.ImportFrom)
            and node.module == "os"
            and any(a.name in {"environ", "getenv"} for a in node.names)
        ):
            yield node.lineno, WHOLE_ENVIRONMENT


def lint_code(name: str, source: str, config: LintConfig, local: frozenset[str]) -> list[Finding]:
    """Code checks on one Python file."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return [Finding(name, exc.lineno or 1, "syntax", "", f"not valid Python: {exc.msg}")]
    found: list[Finding] = []
    allowed = set(sys.stdlib_module_names) | set(local)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots = [alias.name.split(".")[0] for alias in node.names]
            line = node.lineno
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots = [node.module.split(".")[0]]
            line = node.lineno
        else:
            roots, line = [], 0
        for root in roots:
            if root not in allowed:
                message = "an import outside the standard library and the tree"
                found.append(Finding(name, line, "import", root, message))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and SYSTEM_PATH.search(node.value):
            found.append(Finding(name, node.lineno, "file-reference", node.value, "a file reference outside the tree"))
    for line, key in _environment_keys(tree):
        if key == WHOLE_ENVIRONMENT:
            found.append(
                Finding(
                    name, line, "env-read", WHOLE_ENVIRONMENT, "the whole environment is referenced, not read by name"
                )
            )
        elif key is None:
            found.append(Finding(name, line, "env-read", "<dynamic>", "an environment read with a computed name"))
        elif key not in config.env_allowlist:
            found.append(Finding(name, line, "env-read", key, "an environment variable outside the declared list"))
    return found


def _tree_files(root: Path) -> Iterator[Path]:
    def refuse(exc: OSError) -> None:
        where = Path(exc.filename).name if exc.filename else root.name
        raise KitError([Issue(where, "unreadable-tree", f"cannot scan directory ({type(exc).__name__})")]) from exc

    # os.walk does not descend into linked directories; they are yielded, like linked files, to be reported.
    for directory, subdirs, names in os.walk(root, onerror=refuse):
        linked = sorted(name for name in set(subdirs) - SKIP_DIRS if (Path(directory) / name).is_symlink())
        subdirs[:] = sorted(set(subdirs) - SKIP_DIRS - set(linked))
        for name in linked:
            yield Path(directory) / name
        for name in sorted(set(names) - SKIP_DIRS):
            path = Path(directory) / name
            if path.is_symlink() or path.is_file():
                yield path


def _link_finding(rel: str) -> Finding:
    return Finding(rel, 1, "symlink", "", "a link; the lint reads the files of the tree itself and follows no link")


def lint_file_text(rel: str, text: str, config: LintConfig, local: frozenset[str]) -> list[Finding]:
    """Every check on one file's text, the same in tree and file mode: text checks, and code checks on Python."""
    if rel == CONFIG_NAME:
        # The `match` lines of the lint configuration name the very strings they except; they are not scanned.
        text = "\n".join("" if line.lstrip().startswith("match") else line for line in text.splitlines())
    is_code = rel.endswith(".py")
    found = lint_text(rel, text, config, code=is_code)
    if is_code:
        found += lint_code(rel, text, config, local)
    return found


def lint_tree(root: Path, config: LintConfig) -> list[Finding]:
    """Every finding in a tree, before exceptions."""
    root = root.resolve()
    if not root.is_dir():
        raise KitError([Issue(root.name, "missing-tree", "lint needs a readable directory")])
    local = local_modules(root)
    found: list[Finding] = []
    for path in _tree_files(root):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            found.append(_link_finding(rel))
            continue
        if path.suffix not in TEXT_SUFFIXES and path.name not in TEXT_NAMES:
            found.append(Finding(rel, 1, "binary-file", path.suffix, "a file that is not plain text"))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            found.append(Finding(rel, 1, "binary-file", path.suffix, "a file that is not UTF-8 text"))
            continue
        except OSError as exc:
            raise KitError([Issue(rel, "unreadable-file", f"cannot read lint input ({type(exc).__name__})")]) from exc
        found += lint_file_text(rel, text, config, local)
    return found


def local_modules(root: Path) -> frozenset[str]:
    """The module names a tree defines itself, which its Python files may import."""
    try:
        return _local_modules(root) if root.is_dir() else frozenset({"__future__"})
    except OSError as exc:
        raise KitError([Issue(root.name, "unreadable-tree", f"cannot inspect modules ({type(exc).__name__})")]) from exc


# The fixed top-level aliases of macOS into `/private`, by name and destination.
_SYSTEM_ALIASES = {"etc": "private/etc", "tmp": "private/tmp", "var": "private/var"}


def _system_link(path: Path) -> bool:
    """One of the fixed macOS aliases `/etc`, `/tmp` and `/var`, directly under the root, leading where the system
    puts it and owned by the superuser: an alias of the system, not content of a tree. Any other link is not one,
    whoever owns it (under the superuser or on Windows every owner reads as the superuser)."""
    return (
        sys.platform == "darwin"
        and path.parent == Path(path.anchor)
        and _SYSTEM_ALIASES.get(path.name) == os.readlink(path)
        and path.lstat().st_uid == 0
    )


def _named_file(path: Path, root: Path) -> tuple[str, bool, bool]:
    """(the name a given file is reported under, whether a link lies on its way, whether it belongs to the tree).

    A file inside the tree, as spelled or where it physically is, is named by its path relative to the tree, as in tree
    mode, and every directory between the tree and the file is checked. A file elsewhere keeps the path it was given;
    below the working directory the same check runs from there, otherwise every directory on its way is checked,
    except a fixed macOS system alias above the file. Only a file of the tree takes the tree's exceptions.
    """
    given = Path(os.path.abspath(path))
    tree = Path(os.path.abspath(root))
    # The tree as spelled and where it physically is (the working directory is always physical), then the working
    # directory itself.
    for base, of_tree in ((tree, True), (tree.resolve(), True), (Path.cwd(), False)):
        if given.is_relative_to(base) and given != base:
            rel = given.relative_to(base)
            current = base
            linked = False
            for part in rel.parts:
                current = current / part
                linked = linked or current.is_symlink()
            # A '..' that passes through a link leaves the tree although the spelled path stays inside it.
            linked = linked or path.resolve() != base.resolve() / rel
            return (rel.as_posix() if of_tree else path.as_posix()), linked, of_tree
    current = Path(given.anchor)
    linked = False
    for part in given.parts[1:]:
        current = current / part
        linked = linked or (current.is_symlink() and (current == given or not _system_link(current)))
    # As above: a '..' through a link reaches a file other than the one spelled.
    linked = linked or path.resolve() != given.resolve()
    return path.as_posix(), linked, False


def linked_input(path: Path, root: Path) -> bool:
    """Whether a link lies on the way to an input file given to a lint of the tree `root` (a named file or a
    configuration), with the same checks as a named file."""
    return _named_file(path, root)[1]


def disclosure_config(root: Path, config: Path | None, deny_list: Path | None) -> LintConfig:
    """Validate the inputs to either lint entry point before reading its rules or deny terms."""
    config_path = config
    if config_path is None:
        default = root / CONFIG_NAME
        try:
            default.lstat()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise SaphoError(f"lint configuration {default.name!r} must be a readable file") from exc
        else:
            config_path = default
    for label, path in (("configuration", config_path), ("deny list", deny_list)):
        if path is None:
            continue
        if linked_input(path, root):
            raise SaphoError(f"lint {label} {path.name!r} must not be a link or be reached through one")
        if not path.is_file():
            raise SaphoError(f"lint {label} {path.name!r} must be a readable file")
    return load_lint_config(config_path, deny_list)


def lint_paths(paths: Sequence[Path], config: LintConfig, local: frozenset[str], root: Path) -> list[Finding]:
    """Lint the given files by name, with the checks of tree mode.

    A file inside the tree `root` is named by its path relative to it and takes the tree's exceptions as in tree mode;
    any other file is named by the path it was given and takes none, because a tree exception reviewed one of the
    tree's files and not another file spelled the same way. Only exceptions for the tree files given can be stale
    here: the others belong to files this run does not read. A link on the way to a file is a finding and is never
    followed.
    """
    in_tree: list[Finding] = []
    elsewhere: list[Finding] = []
    names: set[str] = set()
    for path in paths:
        rel, linked, of_tree = _named_file(path, root)
        found = in_tree if of_tree else elsewhere
        if of_tree:
            names.add(rel)
        if linked:
            found.append(_link_finding(rel))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            raise SaphoError(f"cannot read UTF-8 lint input {path.name!r} ({type(exc).__name__})") from exc
        found += lint_file_text(rel, text, config, local)
    scoped = replace(config, exceptions=tuple(e for e in config.exceptions if e.path in names))
    remaining, stale = apply_exceptions(in_tree, scoped)
    return sorted([*set(remaining + stale), *set(elsewhere)])


def apply_exceptions(findings: Iterable[Finding], config: LintConfig) -> tuple[list[Finding], list[Finding]]:
    """(remaining findings, stale exceptions reported as findings)."""
    used: set[LintException] = set()
    remaining: list[Finding] = []
    for finding in findings:
        covering = next(
            (e for e in config.exceptions if (e.path, e.rule, e.match) == (finding.path, finding.rule, finding.match)),
            None,
        )
        if covering is None:
            remaining.append(finding)
        else:
            used.add(covering)
    stale = [
        Finding(e.path, 0, "stale-exception", e.match, f"the exception for rule {e.rule!r} matches nothing")
        for e in config.exceptions
        if e not in used
    ]
    return sorted(set(remaining)), sorted(stale)


def lint(root: Path, config: LintConfig) -> list[Finding]:
    """Lint a tree and apply the reviewed exceptions; stale exceptions are findings too."""
    remaining, stale = apply_exceptions(lint_tree(root, config), config)
    return sorted(remaining + stale)
