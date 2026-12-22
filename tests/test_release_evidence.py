"""Conformance, kit input and publication regressions with synthetic replies only."""

from __future__ import annotations

import hashlib
import json
import os
import runpy
import shutil
import tarfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import test_cloud as cloud
import test_compare as grid
import test_local as local
import test_manual as manual
import test_overlay as overlay
import test_score as grading
import test_trial_integrity as ev
import trialfixtures as tf
from sapho.conformance import capture, codex, commands, compare, score
from sapho.conformance.runner import CallError
from sapho.errors import KitError
from test_release_boundaries import fixture

ROOT = Path(__file__).resolve().parents[1]


class Evidence(unittest.TestCase):
    def test_invalid_digest_at_threshold(self) -> None:
        with fixture(local.Command) as t:
            out = t.base / "trial"
            with local.FixtureServer(local.answer) as server:
                self.assertEqual(t.run_local(server, out, "--runs", "10")[0], 0)
            f = out / "captures/PRB-ONE-001__probe__1.json"
            data = json.loads(f.read_bytes())
            data["interpretation"]["raw_b64_sha256"] = "0" * 64
            for text in [data["replies"][0], "unrelated reply"]:
                with self.subTest(text=text):
                    data["replies"] = [text]
                    data["messages"][-1]["content"] = text
                    f.write_text(json.dumps(data))
                    code, _ = t.conformance("score", "--trial", str(out / "trial.json"))
                    self.assertNotEqual(code, 0)
                    result = json.loads((out / "result.json").read_bytes())
                    self.assertIn("stale capture interpretation", json.dumps(result))
                    self.assertNotEqual(result["verdict"], "pass")

    def test_late_answer_live_and_replay(self) -> None:
        p = ev.load_probe_set(ROOT / "conformance/probes").get("PRB-ACK-001")
        with fixture(ev.test_codex_command.Run) as h:
            for first, last, restart in [
                ("wrong", "ACK\n4", None),
                ("ACK\n4", "wrong", None),
                ("wrong", "ACK\n4", "one"),
                ("wrong", "ACK\n4", "two"),
            ]:

                def msg(key: str, text: str) -> dict[str, object]:
                    return dict(type="item.completed", item=dict(type="agent_message", id=key, text=text))

                seq = [
                    dict(type="thread.started", thread_id="one"),
                    dict(type="turn.started"),
                    msg("a", first),
                    dict(type="turn.completed", usage=dict(input_tokens=10, output_tokens=3)),
                    msg("b", last),
                ]
                if restart:
                    seq.insert(-1, dict(type="thread.started", thread_id=restart))
                    seq.append(dict(type="turn.completed"))
                raw = b"".join(json.dumps(e).encode() + b"\n" for e in seq)
                events = codex.parse_events(raw)
                reply = h.caller()._reply(codex.ProcessResult(0, raw, b""), events, None, codex.Exposure())
                c = ev.ck.capture(
                    replies=events.messages,
                    probe=p.id,
                    observability="tools",
                    binding={
                        "endpoint": {"kind": "harness"},
                        "acknowledgement": "ACK",
                        "prompt_digest": score.prompt_digest(score.conversation(p, p.probe, "ACK")),
                    },
                    interpretation=capture.raw_interpretation("codex-events", raw),
                )
                self.assertNotEqual(score.score_variant(p, p.probe, c).status, "pass")
                self.assertNotEqual(reply.stop_reason, "end_turn")
                self.assertEqual(reply.text, "")
                self.assertIn(last, events.messages)

    def test_duplicate_provider_fields(self) -> None:
        for usage in [
            b'"usage":{"input_tokens":1000000,"input_tokens":0,"output_tokens":0}',
            b'"usage":{"input_tokens":1000000,"output_tokens":0},"usage":{"input_tokens":0,"output_tokens":0}',
        ]:
            with self.subTest(usage=usage), fixture(grid.Guard) as t:
                t.transport.responder = lambda call: cloud.Response(
                    200, {}, b'{"stop_reason":"end_turn","content":[{"type":"text","text":"ok"}],' + usage + b"}"
                )
                code, text = t.cloud(t.base / "api", "--prices", str(t.prices), "--max-cost", "0.5")
                self.assertNotEqual(code, 0)
                self.assertEqual(len(t.transport.calls), 1)
                self.assertIn("unknown", text)
        with self.assertRaises(CallError):
            local.parse_chat_response(
                b'{"choices":[{"message":{"content":"yes"},"finish_reason":"length","finish_reason":"stop"}]}'
            )

    def test_unknown_module_threshold(self) -> None:
        with fixture(grading.Trials) as t:
            caps = t.all_good(5)
            caps[-1] = t.cap("PRB-MOD-001", "probe", 5, "no", binding=grading.common(runs=5))
            self.assertEqual(
                t.trial(caps, thresholds=commands.parse_thresholds(["module:testing=0.99"])).verdict, "fail"
            )
            with self.assertRaisesRegex(KitError, "module:testng"):
                t.trial(caps, thresholds=commands.parse_thresholds(["module:testng=0.99"]))
        with fixture(cloud.Command) as t:
            self.assertNotEqual(t.cloud(t.base / "api", "--threshold", "module:typo=0.9")[0], 0)
            self.assertFalse(t.transport.calls)

    def test_request_protocol_is_data(self) -> None:
        with fixture(cloud.Command) as t:
            flags = ("--option", "protocol=native-session-v1", "--max-calls", "1")
            for _ in range(2):
                t.cloud(t.base / "api", *flags)
            self.assertEqual(len(t.transport.calls), 2)
            for c in capture.read_captures(t.base / "api/captures"):
                self.assertIn("prompt_digest", c.binding)
                self.assertNotIn("probe_input_digest", c.binding)

    def test_typed_binding_comparison(self) -> None:
        with fixture(grid.Grid) as t:
            trials = {
                (name, "model-a"): t.trial(name, "model-a", {}, grid.GOOD, "--option", 'feature={"flag":' + value + "}")
                for name, value in [("aa", "false"), ("bb", "0")]
            }
            with self.assertRaisesRegex(KitError, "different-settings"):
                compare.compare(t.runs(trials))

    def test_typed_retained_capture(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            flags = ("--option", "feature=false")
            self.assertEqual(t.cloud(out, *flags)[0], 0)
            f = next((out / "captures").glob("*.json"))
            d = json.loads(f.read_bytes())
            d["binding"]["options"]["feature"] = 0
            f.write_text(json.dumps(d))
            self.assertNotEqual(t.conformance("score", "--trial", str(out / "trial.json"))[0], 0)
            self.assertNotEqual(t.cloud(out, *flags)[0], 0)
            with self.assertRaises(KitError):
                compare.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)

    def test_duplicate_retained_fields(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            self.assertEqual(t.cloud(out, "--option", "feature=false")[0], 0)
            for name in ("trial.json", "result.json"):
                with self.subTest(name=name):
                    f = out / name
                    original = f.read_text()
                    encoded = json.dumps(json.loads(original))
                    bad = encoded.replace('"feature": false', '"feature": 0, "feature": false', 1)
                    self.assertNotEqual(bad, encoded)
                    try:
                        f.write_text(bad)
                        with self.assertRaises(KitError):
                            compare.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)
                    finally:
                        f.write_text(original)

    def test_local_before_and_during_send(self) -> None:
        for phase in ("connect", "send"):
            with self.subTest(phase=phase), fixture(local.Command) as t, local.FixtureServer(local.answer) as server:
                out = t.base / "local"
                with patch("http.client.HTTPConnection." + phase, side_effect=ConnectionRefusedError()):
                    t.run_local(server, out, "--max-calls", "1")
                self.assertEqual(len(server.requests), 0)
                (c,) = capture.read_captures(out / "captures")
                self.assertTrue(c.error)
                u = compare.usage_of([c])
                self.assertEqual(u["calls"], int(phase == "send"))
                self.assertEqual(bool(c.binding.get("local_dispatch_uncertain")), phase == "send")

    def test_compare_excludes_concurrent_retry(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            good = t.transport.responder
            t.transport.responder = lambda call: (
                cloud.Response(500, {}, b"{}") if len(t.transport.calls) == 1 else good(call)
            )
            t.cloud(out)
            read = compare.read_captures
            codes = []

            def race(directory, **kwargs):
                old = read(directory, **kwargs)
                codes.append(t.cloud(out, "--retry-errors")[0])
                return old

            with patch.object(compare, "read_captures", race):
                run = compare.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)
            self.assertEqual(len(t.transport.calls), 8)
            self.assertNotEqual(codes, [0])
            self.assertEqual(compare.compare([run])["trials"][0]["usage"]["errors"], 1)
            self.assertEqual(t.cloud(out, "--retry-errors")[0], 0)
            self.assertEqual(len(t.transport.calls), 9)

    def test_unstaged_retry_blocks_new_calls(self) -> None:
        with fixture(cloud.Command) as t:
            out = t.base / "api"
            good = t.transport.responder
            t.transport.responder = lambda call: (
                cloud.Response(500, {}, b"{}") if len(t.transport.calls) == 1 else good(call)
            )
            t.cloud(out)
            link = os.link

            def fail(a, b, **kw):
                if str(b).endswith(".pending"):
                    raise OSError("no space")
                link(a, b, **kw)

            with patch.object(os, "link", fail), patch.object(os, "supports_dir_fd", os.supports_dir_fd | {fail}):
                code, diagnostic = t.cloud(out, "--retry-errors")
                self.assertNotEqual(code, 0)
                self.assertIn("a local error stopped the cloud run", diagnostic)
            self.assertEqual(len(t.transport.calls), 9)
            self.assertNotEqual(t.cloud(out, "--retry-errors")[0], 0)
            self.assertEqual(len(t.transport.calls), 9)
            with self.assertRaises(KitError):
                compare.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)

    def test_resume_preserves_notes(self) -> None:
        with fixture(local.Command) as t, local.FixtureServer(local.answer) as s:
            out = t.base / "trial"
            t.run_local(s, out, "--note", "limit A", "--max-calls", "1")
            for args in [(), ("--note", "limit B")]:
                self.assertNotEqual(t.run_local(s, out, *args)[0], 0)
                self.assertEqual(len(s.requests), 1)
            self.assertEqual(t.run_local(s, out, "--note", "limit A")[0], 0)
            before = (out / "report.md").read_bytes()
            self.assertIn(b"limit A", before)
            self.assertEqual(t.conformance("score", "--trial", str(out / "trial.json"))[0], 0)
            self.assertEqual((out / "report.md").read_bytes(), before)

    def test_local_counts_http_failure_and_retry(self) -> None:
        with fixture(local.Command) as t, local.FixtureServer(local.error_status) as s:
            out = t.base / "local"
            s.responder = lambda r: local.error_status(r) if len(s.requests) == 1 else local.answer(r)
            for flags, count in [((), 8), (("--retry-errors",), 9)]:
                t.run_local(s, out, *flags)
                r = compare.load_run("full", "model-x", out, probe_dir=t.probe_dir)
                u = compare.compare([r])["trials"][0]["usage"]
                self.assertEqual(len(s.requests), count)
                self.assertEqual((u["calls"], u["errors"]), (count, 1))

    def test_recover_retry_without_another_dispatch(self) -> None:
        for after in [False, True]:
            with self.subTest(after=after), fixture(cloud.Command) as t:
                out = t.base / "api"
                good = t.transport.responder
                t.transport.responder = lambda call: (
                    cloud.Response(500, {}, b"{}") if len(t.transport.calls) == 1 else good(call)
                )
                t.cloud(out)
                primary = next(p for p in (out / "captures").glob("*.json") if json.loads(p.read_bytes()).get("error"))
                original = primary.read_bytes()
                replace = os.replace

                def fail(a: Path, b: Path) -> None:
                    if b == primary:
                        if after:
                            replace(a, b)
                        raise OSError("replacement interrupted")
                    replace(a, b)

                with patch.object(os, "replace", fail):
                    self.assertNotEqual(t.cloud(out, "--retry-errors")[0], 0)
                if not after:
                    self.assertEqual(original, primary.read_bytes())
                self.assertEqual(len(t.transport.calls), 9)
                self.assertEqual(t.cloud(out)[0], 0)
                self.assertEqual(len(t.transport.calls), 9)
                r = compare.load_run("full", "claude-sonnet-5-5", out, probe_dir=t.probe_dir)
                self.assertEqual(len(r.prior_attempts), 1)
                self.assertEqual(compare.compare([r])["trials"][0]["usage"]["calls"], 9)


class Sources(unittest.TestCase):
    def test_single_read_per_input(self) -> None:
        with fixture(overlay.Base) as t:
            policy = t.overlay_root / "override-policy.toml"
            t.policy()
            for load in [
                lambda: ev.load_probe_set(ROOT / "conformance/probes"),
                lambda: overlay.load_kit(t.kit_root),
                t.overlay,
                lambda: overlay.load_policy(policy),
            ]:
                seen = set()
                original = Path.read_bytes

                def once(p: Path) -> bytes:
                    self.assertNotIn(p, seen)
                    seen.add(p)
                    return original(p)

                with self.subTest(load=load), patch.object(Path, "read_bytes", once):
                    load()
                    self.assertTrue(seen)

    def test_probe_digest_uses_original_bytes(self) -> None:
        f = ROOT / "conformance/probes/PRB-ACK-001.toml"
        raw = f.read_bytes()
        original = Path.read_bytes
        calls = []

        def read(p: Path) -> bytes:
            if p.resolve() == f:
                calls.append(p)
                if len(calls) > 1:
                    return raw + b"\n# second revision\n"
            return original(p)

        with patch.object(Path, "read_bytes", read):
            self.assertEqual(ev.load_probe_set(f.parent).get(f.stem).digest, hashlib.sha256(raw).hexdigest())

    def test_target_params_must_be_a_table(self) -> None:
        for value in ['["acknowledgement_mode=ack-only"]', '"bad"']:
            with self.subTest(value=value), fixture(overlay.Base) as t:
                block = '[targets.boot-prompt]\ncapabilities = ["text"]'
                overlay.kf.edit(t.overlay_root, "overlay.toml", block, block + "\nparams = " + value)
                with self.assertRaisesRegex(KitError, "params"):
                    t.render()

    def test_single_line_acknowledgement(self) -> None:
        with fixture(tf.Fixture) as t:
            f = Path(t.profile)
            manifest = t.kit_root / "sapho.toml"
            manifest.write_text(
                manifest.read_text()
                + '\n[params.acknowledgement_mode]\ndefault="ack-only"\nvalues=["ack-only","ack-and-answer"]\ndescription="First message"\n'
            )
            original = f.read_text()
            for mode in ["ack-only", "ack-and-answer"]:
                f.write_text(
                    original.replace('name = "demo"', 'name = "alpha\\nbeta"')
                    + f'\n[params]\nacknowledgement_mode="{mode}"\n'
                )
                code, text = tf.run(
                    "--root", str(t.kit_root), "render", "--profile", str(f), "--out", str(t.base / mode)
                )
                self.assertNotEqual(code, 0)
                self.assertIn("single line", text)

    def test_manual_destinations_outside_kit(self) -> None:
        with fixture(manual.Workflow) as t:
            out = t.sheet()
            t.fill(out, t.GOOD)
            flags = ("--trial", str(out / "trial.json"))
            self.assertEqual(t.conformance("import", *flags)[0], 0)
            for command in ["import", "score"]:
                dest = t.kit_root / "conformance" / command
                self.assertNotEqual(t.conformance(command, *flags, "--out", str(dest))[0], 0)
                self.assertFalse(dest.exists())

    def test_build_refuses_linked_source_member(self) -> None:
        with fixture(manual.Workflow) as t:
            kit = t.kit_root
            for name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE", "backend"):
                source = ROOT / name
                if source.is_file():
                    shutil.copyfile(source, kit / name)
                else:
                    shutil.copytree(source, kit / name)
            external = t.base / "fixture-data"
            external.mkdir()
            (external / "sample.toml").write_text("[synthetic]\\nvalue=1\\n")
            links = [kit / "rules/modules/extra", kit / "rules/core/extra.toml"]
            for link, target in zip(links, (external, external / "sample.toml")):
                link.symlink_to(target)
                build = runpy.run_path(str(kit / "backend/sapho_build.py"))
                for kind in ("wheel", "sdist"):
                    with (
                        self.subTest(link=link.name, kind=kind),
                        self.assertRaisesRegex(ValueError, "invalid source member"),
                    ):
                        build["build_" + kind](str(t.base))
                link.unlink()

    def test_build_omits_trial_files(self) -> None:
        with fixture(manual.Workflow) as t:
            kit = t.kit_root
            for name in ["pyproject.toml", "README.md", "NOTICE", "LICENSE", "src", "backend"]:
                p = ROOT / name
                if p.is_file():
                    shutil.copyfile(p, kit / name)
                else:
                    shutil.copytree(p, kit / name)
            for name in [
                "conformance/captures/reply.json",
                "conformance/scores/report.md",
                "conformance/probes/answers.txt",
                "conformance/trials/private.toml",
                "src/sapho/trial/captures/reply.json",
                "src/sapho/result.json",
                "rules/misc/private.toml",
                "rules/core/trial/private.toml",
            ]:
                p = kit / name
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("synthetic capture")
            build = runpy.run_path(str(kit / "backend/sapho_build.py"))
            with (
                zipfile.ZipFile(t.base / build["build_wheel"](str(t.base))) as wheel,
                tarfile.open(t.base / build["build_sdist"](str(t.base))) as archive,
            ):
                for members in [wheel.namelist(), archive.getnames()]:
                    self.assertTrue(any("conformance/probes/" in name for name in members))
                    self.assertFalse(
                        any(
                            name.endswith(("reply.json", "report.md", "answers.txt", "private.toml"))
                            for name in members
                        )
                    )
