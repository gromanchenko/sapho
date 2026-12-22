"""Command line entry point. Each subcommand is a function that takes the parsed arguments and returns an exit code."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import replace
from pathlib import Path

from . import __version__
from .check import DEFAULT_WINDOW_DAYS, check_expiry, parse_as_of
from .conformance.commands import add_parsers as add_conformance_parsers
from .diffpolicy import default_profile_for, diff_policies, load_policy_json
from .errors import (
    Issue,
    KitError,
    LosslessViolationError,
    NoDropViolationError,
    PolicyViolationError,
    SaphoError,
    UnsupportedBandError,
    UnsupportedSelectionError,
)
from .lint import disclosure_config, lint, lint_paths, local_modules
from .loader import collect_kit, load_kit, load_manifest
from .overlay import POLICY_FILE, load_overlay, load_policy, overlay_profile
from .overrides import OverridePolicy
from .paths import default_kit_root
from .profile import load_profile
from .render import render, write_result
from .standalone import describe, run_standalone

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _root(arguments: argparse.Namespace) -> Path:
    return Path(arguments.root) if arguments.root else default_kit_root()


def cmd_validate(arguments: argparse.Namespace) -> int:
    """Validate a kit tree and print every finding."""
    root = _root(arguments)
    if arguments.manifest_only:
        try:
            manifest = load_manifest(root)
        except KitError as exc:
            for issue in exc.issues:
                print(issue)
            print(f"{len(exc.issues)} finding(s)")
            return EXIT_FINDINGS
        print(f"ok: manifest of {manifest.name} {manifest.version}, {len(manifest.modules)} modules")
        return EXIT_OK
    kit, issues = collect_kit(root)
    if kit is None:
        for issue in issues:
            print(issue)
        print(f"{len(issues)} finding(s)")
        return EXIT_FINDINGS
    print(
        f"ok: {kit.manifest.name} {kit.manifest.version}: {len(kit.rules)} rules, {len(kit.commands)} commands, "
        f"{len(kit.model_adapters)} model adapters, {len(kit.harness_adapters)} harness adapters; "
        f"digest {kit.digest[:16]}"
    )
    return EXIT_OK


def _load_policy_for(arguments: argparse.Namespace, overlay_root: Path | None) -> OverridePolicy:
    if arguments.policy:
        return load_policy(Path(arguments.policy))
    if overlay_root is not None:
        implicit = overlay_root / POLICY_FILE
        if implicit.exists() or implicit.is_symlink():
            return load_policy(implicit, root=overlay_root)
    return OverridePolicy()


def cmd_render(arguments: argparse.Namespace) -> int:
    """Render one target for one profile and write it next to its effective policy."""
    if arguments.profile and arguments.target:
        raise SaphoError("--profile and --target cannot be combined")
    kit = load_kit(_root(arguments))
    overlay = load_overlay(Path(arguments.overlay), kit) if arguments.overlay else None
    if arguments.profile:
        profile = load_profile(Path(arguments.profile))
        if overlay is not None:
            profile = replace(profile, params={**overlay.params, **profile.params})
    elif arguments.target and overlay is not None:
        profile = overlay_profile(overlay, kit, arguments.target)
    else:
        raise SaphoError("give --profile FILE, or --overlay DIR with --target NAME")
    policy = _load_policy_for(arguments, overlay.root if overlay is not None else None)
    result = render(kit, profile, policy=policy, overlay=overlay)
    plan = result.plan
    if arguments.stdout:
        print(result.text, end="")
        return EXIT_OK
    written = write_result(result, Path(arguments.out))
    resolved = result.resolved
    size = (
        f"{plan.tokens} of {resolved.budget_tokens} tokens, band {resolved.band}"
        if resolved.budget_tokens
        else f"{plan.tokens} tokens, archive"
    )
    print(f"rendered {resolved.target.name}: {size}")
    for path in written:
        print(f"wrote {path}")
    shortened, dropped = plan.ids("short"), plan.ids("dropped")
    print(f"shortened: {', '.join(shortened) or 'none'}")
    print(f"dropped: {', '.join(dropped) or 'none'}")
    return EXIT_OK


def cmd_check(arguments: argparse.Namespace) -> int:
    """Check an override policy for expired and soon-to-expire entries, as of an explicit date."""
    policy_path = Path(arguments.policy) if arguments.policy else None
    if policy_path is None and arguments.overlay:
        policy_path = Path(arguments.overlay) / POLICY_FILE
    if policy_path is None:
        raise SaphoError("give --policy FILE or --overlay DIR")
    policy = load_policy(policy_path, root=Path(arguments.overlay) if not arguments.policy else None)
    report = check_expiry(policy, parse_as_of(arguments.as_of), arguments.window_days)
    for line in report.warnings:
        print(f"warning: {line}")
    for line in report.expired:
        print(f"expired: {line}")
    print(
        f"checked {len(policy.entries)} entries ({report.checked} with an expiry) as of {arguments.as_of}: "
        f"{len(report.expired)} expired, {len(report.warnings)} expiring within {arguments.window_days} days"
    )
    return EXIT_FINDINGS if report.expired else EXIT_OK


def cmd_diff_policy(arguments: argparse.Namespace) -> int:
    """Compare two effective policies, or one against the kit default for the same profile."""
    base = load_policy_json(Path(arguments.base))
    if arguments.other:
        other = load_policy_json(Path(arguments.other))
        left, right = base, other
    else:
        kit = load_kit(_root(arguments))
        try:
            default = render(kit, default_profile_for(base))
        except UnsupportedBandError as exc:
            raise KitError(
                [
                    Issue(
                        "diff-policy",
                        "unsupported-baseline",
                        f"the generated kit-default baseline cannot be rendered: {exc}; "
                        "pass two effective-policy files",
                    )
                ]
            ) from exc
        left, right = json.loads(default.policy_json), base
    lines = diff_policies(left, right)
    for line in lines:
        print(line)
    print(f"{len(lines)} difference(s)")
    return EXIT_FINDINGS if lines and arguments.fail_on_diff else EXIT_OK


def cmd_lint(arguments: argparse.Namespace) -> int:
    """Disclosure lint over a tree, or over the given render files."""
    root = Path(arguments.tree) if arguments.tree else _root(arguments)
    if not arguments.paths and root.name == "_kit" and not (root / "pyproject.toml").is_file():
        raise SaphoError("whole-tree lint needs the full source directory: sapho lint --tree DIR")
    if (arguments.tree or not arguments.paths) and not root.is_dir():
        raise SaphoError(f"lint tree {root.name!r} must be a directory")
    config = disclosure_config(
        root,
        Path(arguments.config) if arguments.config else None,
        Path(arguments.deny_list) if arguments.deny_list else None,
    )
    if arguments.paths:
        findings = lint_paths([Path(name) for name in arguments.paths], config, local_modules(root), root)
    else:
        findings = lint(root, config)
    for finding in findings:
        print(finding)
    print(f"{len(findings)} finding(s)")
    return EXIT_FINDINGS if findings else EXIT_OK


def cmd_standalone(arguments: argparse.Namespace) -> int:
    """Run the kit's own tests in a new environment with nothing around it."""
    tree = Path(arguments.tree) if arguments.tree else _root(arguments)
    if not all((tree / name).exists() for name in ("pyproject.toml", "backend/sapho_build.py", "tests")):
        raise SaphoError("standalone needs the full source directory: sapho standalone --tree DIR")
    result = run_standalone(tree, python=arguments.python, keep=arguments.keep)
    print(describe(result))
    if arguments.keep and result.work_dir is not None:
        print(f"kept {result.work_dir}")
    failed = result.failed()
    if failed is not None and failed.name in {"platform", "python"}:
        return EXIT_USAGE
    return EXIT_OK if result.ok else EXIT_FINDINGS


def cmd_version(arguments: argparse.Namespace) -> int:
    print(__version__)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sapho",
        description="Layered session-bootstrap rules for language models: validate, render, check, lint, conformance.",
    )
    parser.add_argument("--root", help="kit root (default: the packaged kit, or the source tree)")
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="validate the kit tree and print every finding")
    validate.add_argument("--manifest-only", action="store_true", help="check sapho.toml only")
    validate.set_defaults(handler=cmd_validate)

    render_cmd = sub.add_parser("render", help="render one target for one profile")
    render_cmd.add_argument("--profile", help="profile TOML file")
    render_cmd.add_argument("--overlay", help="overlay directory (overlay.toml, rules/, override-policy.toml)")
    render_cmd.add_argument("--target", help="render this target as the overlay defines it")
    render_cmd.add_argument("--policy", help="override policy file (default: override-policy.toml in the overlay)")
    render_cmd.add_argument("--out", default=".", help="directory to write the target and effective-policy.json to")
    render_cmd.add_argument("--stdout", action="store_true", help="print the target instead of writing files")
    render_cmd.set_defaults(handler=cmd_render)

    check = sub.add_parser("check", help="check an override policy for expired entries as of a date")
    check.add_argument("--as-of", required=True, help="the date to check against (YYYY-MM-DD, or an ISO instant)")
    check.add_argument("--policy", help="override policy file")
    check.add_argument("--overlay", help="overlay directory holding override-policy.toml")
    check.add_argument("--window-days", type=int, default=DEFAULT_WINDOW_DAYS, help="warn this many days before expiry")
    check.set_defaults(handler=cmd_check)

    lint_cmd = sub.add_parser("lint", help="disclosure lint over a tree, or over render files")
    lint_cmd.add_argument("paths", nargs="*", help="render files to check instead of a tree")
    lint_cmd.add_argument("--tree", help="the tree to scan (default: the kit root)")
    lint_cmd.add_argument("--config", help="lint configuration (default: lint.toml in the tree)")
    lint_cmd.add_argument("--deny-list", help="consumer-supplied TOML file with a 'terms' list of denied names")
    lint_cmd.set_defaults(handler=cmd_lint)

    standalone = sub.add_parser("standalone", help="run the kit's tests in a new, isolated environment")
    standalone.add_argument("--tree", help="the tree to test (default: the kit root)")
    standalone.add_argument("--python", help="interpreter that builds the new environment (default: this one)")
    standalone.add_argument("--keep", action="store_true", help="keep the working directory")
    standalone.set_defaults(handler=cmd_standalone)

    diff = sub.add_parser("diff-policy", help="compare effective policies, or one against the kit default")
    diff.add_argument("base", help="effective-policy.json")
    diff.add_argument(
        "other", nargs="?", help="a second effective-policy.json; omit it to compare with the kit default"
    )
    diff.add_argument("--fail-on-diff", action="store_true", help="exit 1 when they differ")
    diff.set_defaults(handler=cmd_diff_policy)

    add_conformance_parsers(sub)

    version = sub.add_parser("version", help="print the installed Sapho package version")
    version.set_defaults(handler=cmd_version)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] = arguments.handler
    try:
        return handler(arguments)
    except (KitError, PolicyViolationError) as exc:
        for issue in exc.issues:
            print(issue)
        print(f"{len(exc.issues)} finding(s)")
        return EXIT_FINDINGS
    except (UnsupportedBandError, UnsupportedSelectionError, LosslessViolationError, NoDropViolationError) as exc:
        print(f"sapho: unsupported: {exc}", file=sys.stderr)
        return EXIT_FINDINGS
    except SaphoError as exc:
        print(f"sapho: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"sapho: file operation failed ({type(exc).__name__})", file=sys.stderr)
        return EXIT_USAGE
