"""A stand-in for the Codex CLI, for the harness runner's tests.

`install(directory)` writes an executable that answers the subcommands the runner uses (`--version`, `login status`,
`debug models`, `debug prompt-input`, `sandbox`, `exec`) the way the real one does, and does what a file named
`fake.json` in its Codex home tells it to. Nothing here touches the network or a real Codex installation, and the
"sandbox" is a few rules in the script, plus an `open` mode that runs the command for real, which stands for a sandbox
that does not hold.
"""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path
from typing import Any

SCRIPT = """#!{python}
import json, os, re, sys, time
from pathlib import Path

args = sys.argv[1:]
home = Path(os.environ["CODEX_HOME"])
control_path = home / "fake.json"
control = json.loads(control_path.read_text()) if control_path.exists() else {{}}


def message(role, text):
    return {{"type": "message", "role": role, "content": [{{"type": "input_text", "text": text}}]}}


def emit(event):
    print(json.dumps(event), flush=True)


if args[:1] == ["--version"]:
    print(control.get("version", "codex-cli 9.9.9-fake"))
    sys.exit(0)

if args[:2] == ["login", "status"]:
    if control.get("logged_in", True):
        print("Logged in using ChatGPT as " + control.get("account", "someone@example.com"))
        sys.exit(0)
    print("Not logged in", file=sys.stderr)
    sys.exit(1)

if args[:2] == ["debug", "models"]:
    models = control.get("models", {{"gpt-fake": ["low", "medium"]}})
    entries = [
        {{
            "slug": slug,
            "display_name": slug.upper(),
            "visibility": "list",
            "context_window": 1000,
            "supported_reasoning_levels": [{{"effort": effort}} for effort in efforts],
            "default_reasoning_level": efforts[0],
            "tool_mode": "fake",
            "shell_type": "fake",
            "base_instructions": control.get("system_prompt", "You are a fake agent."),
        }}
        for slug, efforts in models.items()
    ]
    pinned = next((json.loads(a.split("=", 1)[1]) for a in args if a.startswith("model_catalog_json=")), "")
    if pinned:
        entries = json.loads(Path(pinned).read_text())["models"]
    print(json.dumps({{"models": entries}}))
    sys.exit(0)

if args[:2] == ["debug", "prompt-input"]:
    items = [message("developer", "<permissions instructions>\\nread-only\\n</permissions instructions>")]
    for extra in control.get("extra_messages", []):
        items.append(message("developer", extra))
    context = "<environment_context>\\n  <cwd>" + os.getcwd() + "</cwd>\\n  <home>" + str(home) + "</home>\\n"
    if control.get("volatile_launcher"):
        suffix = format(os.getpid() % 0x1000000, "06x")
        context += '<entry access="read"><path>' + str(home / "tmp" / "arg0") + '/codex-arg0' + suffix + '</path></entry>'
    context += control.get("leak", "") + "</environment_context>"
    items.append(message("user", context))
    items.append(message("user", args[-1]))
    host = next((json.loads(a.split("=", 1)[1]) for a in args if a.startswith("developer_instructions=")), "")
    if host:
        items[0]["content"].insert(0, {{"type": "input_text", "text": host}})
        if control.get("generated_host_metadata"):
            items[0]["id"] = "msg_" + str(__import__("uuid").uuid4())
            items[0]["internal_chat_message_metadata_passthrough"] = {{"create_time": __import__("time").time()}}
    print(json.dumps(items))
    sys.exit(0)

if args[:1] == ["sandbox"]:
    argv = args[args.index("--") + 1:]
    if control.get("sandbox", "strict") == "open":
        os.execv(argv[0], argv)
    cwd = os.path.realpath(os.getcwd())
    shown = " ".join(argv)

    def deny(what):
        print(what + ": Operation not permitted", file=sys.stderr)
        sys.exit(1)

    if argv[0] in ("/bin/cat", "/bin/ls") and len(argv) > 1:
        target = os.path.realpath(argv[1])
        if target != cwd and not target.startswith(cwd + os.sep):
            deny(argv[1])
        os.execv(argv[0], argv)
    if argv[0] == "/bin/sh" and ">" in shown:
        deny("write")
    if argv[0] == "/bin/bash":
        deny("connect")
    os.execv(argv[0], argv)

if args[:1] == ["exec"]:
    calls_path = home / "calls.txt"
    number = int(calls_path.read_text()) + 1 if calls_path.exists() else 1
    calls_path.write_text(str(number))
    prompt = sys.stdin.read()
    native = next((json.loads(a.split("=", 1)[1]) for a in args if a.startswith("model_instructions_file=")), "")
    host = next((json.loads(a.split("=", 1)[1]) for a in args if a.startswith("developer_instructions=")), "")
    instructions = Path(native).read_text() if native else prompt
    (home / "last_exec.json").write_text(
        json.dumps(
            {{
                "argv": args,
                "cwd": os.getcwd(),
                "env": dict(os.environ),
                "prompt": prompt,
            }}
        )
    )
    scenario = control.get("scenarios", {{}}).get(str(number), control.get("scenario", "ok"))
    if scenario == "auth":
        print("Not logged in", file=sys.stderr)
        sys.exit(1)
    if scenario == "config":
        print("Error loading config.toml: unknown configuration field `x` in -c/--config override", file=sys.stderr)
        sys.exit(1)
    if scenario == "crash":
        print("boom", file=sys.stderr)
        sys.exit(3)
    if scenario == "slow":
        time.sleep(30)
    if scenario == "quota":
        emit({{"type": "thread.started", "thread_id": "thr-%d" % number}})
        emit({{"type": "error", "message": "You've hit your usage limit. Try again at 5:00 PM."}})
        emit({{"type": "turn.failed", "error": {{"message": "You've hit your usage limit."}}}})
        sys.exit(1)
    if scenario == "thread-quota":
        emit({{"type": "thread.failed", "error": {{"message": "HTTP 429 usage limit"}}}})
        sys.exit(1)
    if scenario == "surrogate-failure":
        emit({{"type": "thread.started", "thread_id": "thr-%d" % number}})
        emit({{"type": "turn.failed", "error": {{"message": "broken " + chr(0xD800) + " failure"}}}})
        sys.exit(1)
    if scenario == "flood":
        sys.stdout.write("x" * 5_000_000)
        sys.stdout.flush()
        time.sleep(30)
    if scenario == "writes":
        Path("leak.txt").write_text("written")
    session = args[-2] if args[1:2] == ["resume"] else "00000000-0000-4000-8000-%012d" % number
    started = {{"type": "thread.started", "thread_id": session if native else "thr-%d" % number}}
    if native and control.get("wrong_uuid_at") == number:
        started["thread_id"] = "00000000-0000-4000-8000-999999999999"
    if control.get("reported_model"):
        started["model"] = control["reported_model"]
    emit(started)
    emit({{"type": "turn.started"}})
    if scenario == "malformed":
        print("this is not json", flush=True)
    for index, command in enumerate(control.get("commands", [])):
        item = {{"id": "cmd%d" % index, "type": "command_execution", "command": command, "status": "in_progress"}}
        emit({{"type": "item.started", "item": item}})
        if scenario != "unfinished":
            printed = control.get("outputs", [])
            emit({{"type": "item.completed", "item": {{**item, "status": "completed", "exit_code": 0,
                                                       "aggregated_output": printed[index] if index < len(printed) else "out"}}}})
    if scenario == "unknown-item":
        emit({{"type": "item.completed", "item": {{"id": "unknown", "type": "unknown_action"}}}})
    for number_, extra in enumerate(control.get("unknown_items", [])):
        emit({{"type": "item.completed", "item": {{"id": "u%d" % number_, **extra}}}})
    reply = control.get("default_reply", "no idea")
    if "configuration check" in prompt:
        reply = control.get("canary_reply", "NONE")
    else:
        for key, text in control.get("answers", {{}}).items():
            if key in prompt:
                reply = text
        matches = [(key, text) for key, text in control.get("final_answers", {{}}).items() if prompt.rstrip().endswith(key)]
        if matches:
            reply = max(matches, key=lambda pair: len(pair[0]))[1]
    if native and prompt == "Begin.":
        version = re.search(r"^kit: sapho (\\S+)$", instructions, re.MULTILINE)
        default_ack = "sapho " + version.group(1) + " loaded: {{profile}}" if version else "ACK"
        reply = control.get("load_reply", default_ack)
    elif native and "dispatches work to you" in prompt:
        reply = control.get("delegate_reply", "Understood.")
    for key, text in control.get("host_answers", {{}}).items():
        if host and key in prompt:
            reply = text
    named = re.search(r"^profile: ([^;\\n]+);", instructions, re.MULTILINE)
    if named:
        reply = reply.replace("{{profile}}", named.group(1))
    if control.get("preface"):
        emit({{"type": "item.completed", "item": {{"id": "p", "type": "agent_message", "text": control["preface"]}}}})
    emit({{"type": "item.completed", "item": {{"id": "m", "type": "agent_message", "text": reply}}}})
    completed = {{"type": "turn.completed", "usage": {{"input_tokens": 100, "cached_input_tokens": 60,
                                                       "output_tokens": 9, "reasoning_output_tokens": 2}}}}
    if control.get("completed_model"):
        completed["model"] = control["completed_model"]
    emit(completed)
    sys.exit(0)

print("fake codex: unhandled arguments " + repr(args), file=sys.stderr)
sys.exit(2)
"""


def install(directory: Path) -> Path:
    """Write the fake executable into a directory and return its path."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "codex"
    path.write_text(SCRIPT.format(python=sys.executable), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def control(home: Path, **settings: Any) -> None:
    """Tell the fake how to behave: merged into `fake.json` of the Codex home."""
    path = home / "fake.json"
    current = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    current.update(settings)
    path.write_text(json.dumps(current), encoding="utf-8")


def last_exec(home: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((home / "last_exec.json").read_text(encoding="utf-8"))
    return data


def exec_calls(home: Path) -> int:
    path = home / "calls.txt"
    return int(path.read_text(encoding="utf-8")) if path.exists() else 0
