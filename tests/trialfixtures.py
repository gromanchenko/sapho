"""Shared setup for the trial tests: a fixture kit, a rendered packet and a probe directory."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import kitfactory as kf
from sapho.cli import EXIT_OK, main
from sapho.conformance.packet import Packet, load_packet
from sapho.conformance.probes import ProbeSet, load_probe_set
from sapho.loader import load_kit
from sapho.model import Kit


def run(*argv: str) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = main(list(argv))
    return code, out.getvalue()


class Fixture(unittest.TestCase):
    """A fixture kit, a rendered packet and a probe directory."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        self.kit_root = kf.make_kit(self.base / "kit")
        self.probe_dir = kf.make_probes(self.kit_root / "conformance" / "probes")
        self.render_dir = self.base / "render"
        self.profile = self.write_profile("demo", "boot-prompt", '["text"]')
        code, _ = run("--root", str(self.kit_root), "render", "--profile", self.profile, "--out", str(self.render_dir))
        assert code == EXIT_OK
        self.packet_path = self.render_dir / "boot-prompt.md"
        self.policy_path = self.render_dir / "effective-policy.json"

    def write_profile(self, name: str, target: str, capabilities: str) -> str:
        path = self.base / f"{name}-{target}.toml"
        path.write_text(
            f'name = "{name}"\ntarget = "{target}"\ncapabilities = {capabilities}\nband = "standard"\n',
            encoding="utf-8",
        )
        return str(path)

    def load(self) -> tuple[Kit, ProbeSet, Packet]:
        kit = load_kit(self.kit_root)
        return kit, load_probe_set(self.probe_dir, kit=kit), load_packet(self.packet_path, self.policy_path)
