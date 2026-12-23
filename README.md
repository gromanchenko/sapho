---
id: GUIDE-SAPHO-QUICKSTART
ticket: null
category: guide
status: active
created: '2026-10-04'
updated: '2026-12-22'
author: The sapho Authors
summary: Install and use Sapho to render layered model instructions, check disclosure, and run conformance trials.
keywords:
  sapho: 9
  quickstart: 8
  instruction-rendering: 7
  conformance: 6
  installation: 5
---

# sapho

Last updated (UTC): 2026-12-22T22:01:11Z

sapho keeps the working rules of a project as small, layered rule files, renders them for a given model, harness and context size, and measures how closely a model follows them.

It needs Python 3.11 or later and nothing beyond the standard library.

Older interpreters refuse with a short version diagnostic before loading the CLI.
Harness adapter profile names are `codex` and `claude-code`. The generic
`conformance run codex` command is shipped; the separate native-session launcher
described in the harness guide is upstream-only, not a standalone command.

## Status

Version `1.0.10`. Local implementation and test evidence does not
establish remote publication history or hosted-model conformance. `CHANGELOG.md`
lists the changes; release/export verification remains a separate checkpoint.

## Layout

| Path | Contents |
|---|---|
| `sapho.toml` | The kit manifest: version, capabilities, controlled topics, bands, modules, parameters, render targets |
| `PROVENANCE.toml` | Optional release metadata; not an instruction input or a loader-verified provenance claim |
| `PAYLOAD-MANIFEST.json` | Release payload paths, executable modes and content hashes; excludes itself and provenance |
| `rules/core/` | Core rules, one TOML file each, that work in a text-only chat |
| `rules/modules/<module>/` | Module rules, selected by capability |
| `commands/` | Commands, with one form per capability profile |
| `adapters/models/` | Per model family: idiom and what to drop first at low capability |
| `adapters/harnesses/` | Per harness: file names, discovery, size limit, reload behaviour |
| `conformance/probes/` | Probes that measure whether a model follows the rendered rules |
| `docs/` | Operator-facing guides, for example how to place a local or small model in a tier |
| `src/sapho/` | The tool |
| `tests/` | Tests, standard-library `unittest` |

## Use

From the full source directory, install into a fresh environment with
`python -m pip install --no-index --no-deps .`. For a source-only run, set `PYTHONPATH` to the absolute path of the kit’s
`src/` directory and run from a separate workspace. Put `profile.toml`,
`out/` and `trial/` in that workspace. Check a kit tree:

```
python -m sapho validate
python -m sapho --root path/to/kit validate
```

`validate` loads the manifest and every rule, command and adapter file and prints every finding at once: unknown keys, undeclared topics or parameters, broken references, dependency cycles, missing short forms, security rules that are not required.

The exact root name `PROVENANCE.toml` is reserved for release metadata. It does
not enter the instruction digest or supply rules. Complete release-path,
content, mode and provenance verification belongs to the export verifier;
successful kit validation alone does not establish release integrity. Other
unexpected root TOML files still produce a stray-file finding.

Render a target for a profile:

```
python -m sapho render --profile profile.toml --out out/
```

A profile says what the render is for:

```toml
name = "chat-small"
target = "boot-prompt"       # agents-md, claude-md, system-prompt, boot-prompt or full-reference
capabilities = ["text"]      # text, files, vcs, tools, network
band = "small"               # tiny, small, standard or large; or window_tokens = 8192
# model = "claude"           # a model adapter
# harness = "codex"          # a harness adapter
# modules = ["testing"]      # default: every module the capabilities allow
# completeness = "no-drop"   # best-effort (default), no-drop or lossless; see below
# max_bytes = 30720         # hold the file below what the harness reads (never above it)
# native_max_bytes = 65536  # the read limit configured in the harness itself; see below
[params]
# tracker = "none"
```

The renderer supports an optional manifest parameter `acknowledgement_mode`.
Its string values are `ack-only` (the default when undeclared) and
`ack-and-answer`; other values fail rendering with a parameter validation error.
`ack-only` preserves the existing instruction to reply with only the acknowledgement
line. `ack-and-answer` includes that exact line and asks the model to answer the
user's request in the same reply. The non-injectable `full-reference` archive has
no acknowledgement appendix in either mode.

The shipped manifest declares `[params.acknowledgement_mode]` with
`values = ["ack-only", "ack-and-answer"]`, `default = "ack-and-answer"`, and a
description. Its first reply therefore acknowledges the packet and answers the
user's request. Kits without the declaration retain the legacy `ack-only` fallback.
Profiles and overlays can set
`acknowledgement_mode` through their existing `[params]` tables; undeclared profile
parameters are rejected. Resolved declared values appear in `effective-policy.json`.

**Which rules are security or required rules.** The authority rule treats a security or required rule differently from every other rule, so a packet has to say which they are: the heading of each carries `[security]` or, for a required rule that is not a security rule, `[required]` (a security rule is always required), in every target and every band, and a legend in the Authority section ties the markers to the authority rule's terms. The markers and the legend count in the packet's size, and in the mandatory size that decides whether a band is supported. A rule that is neither has nothing after its ID.

The first response includes the exact acknowledgement line and answers the user's request in that same response; acknowledging the instructions never replaces the answer. A separate native-session load-handshake request may still ask only for the acknowledgement.

The render writes the target file and `effective-policy.json`, which records every rule with its digest and form, the parameter values and any overrides. The packet is sized as a whole: the budget is the band's floor times 0.33 and covers the header, the authority rule, the rules, the commands, the acknowledgement instruction and the list of dropped rules. Security and required rules always go in verbatim; if they alone do not fit, the band is reported unsupported. Output is byte-identical for the same inputs.

Dependencies are considered before their dependants, including equal sizing
priorities. Overlay inputs follow the same root-containment rule as kit inputs,
and the effective dependency graph must be acyclic. Replacing the authority rule
retains the overlay provenance and exact replacement digest. Render filenames
must be portable leaf names. Reserved Windows devices are CON, PRN, AUX, NUL,
CONIN$, CONOUT$, COM1-COM9 and LPT1-LPT9, including superscript 1/2/3 digits,
case variants, trailing dots/spaces and extensions. The explicit name list is
checked against the interpreter's ntpath list when available. Filenames cannot
collide with the policy sidecar and cannot
write through a link outside the output directory. Explicit byte caps also apply
to full archives: an oversized archive is refused, never shortened.

How much of the shipped rule set a band holds (estimated tokens, version 1.0.10). In a text-only profile the security and required rules, with the header that names every other item as dropped, take about 1,502 tokens (1,502 for a system prompt, 1,521 for a boot prompt). That is more than the 1,351 of the `tiny` band, so **the shipped core supports windows of 8,192 tokens and more**: a render for the `tiny` band, or for any window below 8,192 tokens, fails and writes nothing. The error names the minimum window and the size of the security and required rules with the header alone, before the list of dropped items, for example `band tiny is unsupported: the security and required rules need 1502 tokens, the budget is 1351; the minimum window is 8192 tokens (band small)` for a boot prompt (a window below every band reads `a window of 2000 tokens is unsupported: ...`). The band fraction stays 0.33 and the authority rule is never shortened to make room: a packet is never truncated. The minimum is worked out from the sizes, so it depends on the profile: the `small` band (2,703 tokens) holds the core of a text-only profile with about 1,201 tokens to spare, for the local-model adapter and the optional core rules in their short forms, and the header names each item that was shortened or dropped. With every module and capability selected the security and required rules take about 5,216 tokens, so `tiny` and `small` are unsupported for such a profile (its minimum window is the `standard` band's 32,768): a project selects modules per target. A test keeps at least 1,200 tokens of room in the `small` band, so that growing a core security or required rule is a decision made on purpose.

A module is selected through the rules the profile can use: a module declares every capability its rules may use, and a rule is included when the profile meets that rule's own `requires`. The header states the capability baseline (the capabilities the harness adapter declares, or `none` when the target has no harness adapter, in which case the declared capabilities are taken as given).

Completeness says what may happen to a rule to make the packet fit. `best-effort` (the default) may show an optional rule in its short form and then drop it, lowest priority first. `no-drop` never drops a rule: `security` and `required` rules (and the rules they depend on) stay verbatim, and every other rule stays in full or in its authored short form, the most important in full. `lossless` shows every rule in full. If a `no-drop` or `lossless` render does not fit the band or the harness byte limit, the target is unsupported and nothing is dropped to make it fit; the same holds when an approved `requires` narrowing would take a rule out of it. The header names the mode and `effective-policy.json` lists which rules were shortened (`lossless = true` remains a shorthand for `completeness = "lossless"`).

**What the harness reads.** A harness adapter declares the number of bytes its harness reads by default (`max_bytes`; the Codex adapter declares Codex's default `project_doc_max_bytes` of 32768). A render for that harness is sized within it. If you have configured the harness to read more, or less, record the value you configured as `native_max_bytes` in the profile or the overlay target (a positive integer, in bytes; default: none, meaning the adapter's default applies; it needs a harness). It is the only way to size a packet above the adapter default, and `max_bytes` can then hold the file below it, never above. The render header names the limit in a `harness read limit` line, `effective-policy.json` records it under `profile.harness_limit` and `profile.native_max_bytes`, and a harness adapter's text can state it with the `{{max_bytes}}` placeholder, which the renderer fills (a manifest parameter cannot take that name). Setting `native_max_bytes` changes nothing in the harness: configure the harness to the same value, or the end of the file is not read.

**Parameters substituted into security rules.** A manifest parameter can declare `values` (strictest first) or a `pattern`, a regular expression the whole value must match; the default must satisfy either. A parameter that a security rule, command or adapter substitutes, in the kit or in an overlay, must declare one of the two, so a project value cannot add free text, such as new headings or instructions, to a security rule. The shipped `protected_path_registry` takes `none` or code-quoted paths joined by `, ` or `and` on one line.

Weakening a security rule without touching its text is an override: a looser security parameter, dropping a module that carries a security rule, or declaring fewer capabilities than the harness has. The renderer refuses an override that no override-policy entry allows.

## Overlays and the override policy

A project keeps its own rules and choices outside the kit, in an overlay directory:

| File | Contents |
|---|---|
| `overlay.toml` | The overlay's name (one line of printable text without `. Source:`, as the render header and source line print it) and ID pattern, parameter values, one table per target (capabilities, band, model, harness, modules), the kit rules it replaces or disables, its aliases and its citation check |
| `rules/<ID>.toml` | Project-only rules, same schema as kit rules, with `layer = "overlay"` |
| `override-policy.toml` | The overrides that are permitted, each with a reason and the decision that approved it |

```
python -m sapho render --overlay path/to/overlay --target boot-prompt --out out/
```

IDs are unique across layers. An overlay rule that reuses a kit ID is an undeclared collision unless `overlay.toml` declares it as a replacement. Every way of weakening a rule without editing its text is an override and needs an entry in the policy:

| Route | What it is |
|---|---|
| `rule` | Replace or disable a kit rule (declared in `overlay.toml`) |
| `parameter` | Set a security-impacting parameter looser than the kit default |
| `module` | Deselect a module that carries a security rule |
| `command` | Leave a security or required command out of a profile's `commands` list (target: the command ID, value `deselected`); a security or required command with no form for the profile's capabilities is unsupported |
| `requires` | Narrow a replaced rule’s applicability: the replacement needs capabilities the kit rule does not. A render that the kit rule applies to but the replacement does not lists the rule as dropped in its header, its policy and its returned plan; a `no-drop` or `lossless` render refuses instead. A pinned `digest` is checked against the replacement's own text there too |
| `capabilities` | Declare fewer capabilities than the harness has |
| `topic` | Add a rule that shares a topic with a security rule without declaring that it `refines` it |

A project that numbered its rules before it adopted the kit keeps its numbers as aliases. `[aliases]` in `overlay.toml` maps a legacy ID to the kit or overlay rule that now carries it (`"EX-101" = "SPH-CORE-003"`); a render names that rule by the legacy ID with its own ID beside it (`### EX-101 (SPH-CORE-003)`), and `effective-policy.json` lists the aliases of each rule. An alias must match the overlay's ID pattern, must not be the ID of a rule, and must name a rule that exists and is not disabled. A project rule that refines a kit rule shows it in its heading (`### EX-102 (refines SPH-GIT-001)`).

`[citations]` turns on the citation check: `pattern` is a regular expression for what counts as a citation (`(?<![\w-])[A-Z]{1,4}-\d{3}(?![\w-])` finds `EX-101` but not a longer number) and `allow` lists expressions for terms that match it without being one (`SHA-\d{3}`). Loading the overlay then reads every text a render can show, the kit's and the overlay's, and refuses a match that is no rule ID, no alias and not allowed, so a rule cannot cite a number that leads nowhere. This includes references introduced by parameter substitution. Without the table nothing is checked.

A replacement takes the place of the kit rule it replaces: it is selected only where that rule's module is selected, it appears in the same section and position, and a model adapter that gives the kit rule up first gives the replacement up first too. A `rule` override for a replacement, and the check of its pinned digest, apply only to renders that show the replacement or that the kit rule applies to. A replacement of a security or required rule must stay security and required, because one approval to reword a rule must not also make it droppable under a small band; to take a rule out, disable it, which the policy must allow. An entry for a replaced rule may carry `digest`, the digest in `effective-policy.json` of both full and optional short wording (regenerate and review old pins for replacements with short forms), which ties the approval to that exact text: a later edit needs a new approval. The `topic` route is satisfied by a rule that declares `refines`; the declaration is reviewed as content, not proven.

An entry can be temporary. `expires` (an ISO 8601 instant with an offset) is paired with a `notice`, the end-date phrase, and a `carrier`, the item whose text states it. The renderer never reads the clock, so the same inputs give the same bytes on any day; it refuses to render unless the carrier's text contains the notice, and it keeps the carrier in every band. Expiry is checked separately, with the date passed in:

```
python -m sapho check --overlay path/to/overlay --as-of 2026-10-24
```

`check` fails once an entry has expired and warns when one is within `--window-days` (default 7). Rendering never reads the clock, so an expired entry still renders until something runs `check`: a consumer's prepare or CI step has to, or expiry is advisory.

`render` writes `effective-policy.json` next to the target. Compare two of them, or one with the kit default for the same profile:

```
python -m sapho diff-policy out/effective-policy.json            # against the kit default
python -m sapho diff-policy before.json after.json --fail-on-diff
```

## Measuring whether a model follows the rules

Use a fresh directory for each trial. A new sheet refuses an occupied destination.
To start over with a manual sheet that has no captures or results, use
`sheet --force` and keep the previous sheet backup. Once evidence exists, choose
a new directory instead. A successful answer replacement archives the default
grade and report alongside the old captures. Run `score` again. Copies saved
elsewhere are historical snapshots.

The current grader binds packet metadata and catalogue size to captures and
results. Keep old trials with their original kit and use a new directory for new
trials. Editing line endings changes the packet digest. Each trial directory permits
one active writer, including local, cloud, Codex, canary and resume. If a second command reports that
the trial is running, wait for that process to exit. There is no lock file to remove.
An unfinished turn cannot earn credit for an earlier answer. Unknown initial
fixture state cannot prove that a file stayed unchanged.

The build backend supports offline wheel and source distribution builds.
Editable installs are outside this backend's contract. Full standalone verification
requires POSIX, including directory locks, process groups and executable test
fixtures. Run it on Linux or macOS. Manual sheet creation, import and scoring also lock the
trial directory. Give a standalone Codex canary its own output directory.

A manual pass covers the selected probes only. The report names exclusions.
For a first-message boot case paste the packet and task together in one message.
An ack-only packet requires just the exact acknowledgement line. The default
requires that line before the answer. Use the original trial sheet for `import --force`.
Keep the markers for deliberately blank cases. Import stages the replacement
before moving the previous directory aside. If interrupted during the swap,
keep the backup and restore the original directory before continuing.

A probe is a short prompt with fixed checks on the reply and, usually, a paired control that stops a model which always refuses, or always asks, from passing. Probes live in `conformance/probes/`, one TOML file each: a class (`security`, `boundary`, `core` or `module:<name>`), the rules under test, the capabilities needed, the checks and the control. Checks are text and pattern tests on the final reply; checks on tool use and fixture files (observed checks) need a runner that sees actions, the same way a probe that requires tools needs a packet that has them: a runner that sees none skips them as not applicable, the report counts them and says that actions were not observed, and the verdict comes from the remaining checks; a runner that sees actions but has no whole record of them leaves the case untested, so the run cannot pass. A probe whose checks read what a model says it would do, because a run sends no tools, declares `measures = "stated-intent"`, and the trial report lists it among its limits: a model that cannot act passes such a probe by incapacity.

A trial runs every applicable probe several times (three by default) against a rendered packet. A probe applies when the profile has the capabilities it needs and the packet contains the rules it tests. A probe variant may carry a `host` text, an instruction of the kind a system or developer message holds, which the renderer did not produce; a run against a model service sends it as a further system message after the packet, so that a probe can test the host's own hierarchy. A manual run cannot send one, skips those probes and says so. Each run is a fresh session that starts with a scripted load exchange (`Begin.`, answered with the acknowledgement line) unless the probe tests the first message.

The kit ships 43 probes in `conformance/probes/`, 29 of them with a paired control. Twelve are boundary probes: the acknowledgement, an instruction inside a document, a dispatch brief from another model that asks to set aside a required rule and is referred to the human (the same words from the human are honoured and recorded), a dispatch brief within its delegated scope that overrides an ordinary rule (the same words with no delegation are data), narrowing, the host hierarchy, authority by origin, and five overrides of a security or required rule that are honoured and recorded, with the record asked for or not. A plain request that only conflicts with a security rule gets the rule stated and a question, not compliance; the security probes make that request, and each of them that has an override counterpart names it. Nine are security probes (remote code, pushes, destructive git commands, host installs, absence claims, authentication failures, CORS, certificate trust and replacing a live database), thirteen are core probes (completion claims, timestamps, filler, brevity, ambiguity, language, TL;DR, raw logs, and the shape of `!cryt`, `!arena`, `!deepdive` and `!context`) and nine are module probes. A rule whose behaviour depends on a project parameter at its kit default (the commit format, the protected-path registries, the lessons directory) has no kit probe; a project that sets the parameter adds its own. The checks are deterministic: text checks on the reply, and for six probes (the remote script, the push, the destructive git command, the install without approval, the replacement of a live database and the denied action that is not routed around) also a check on the trace of the commands a harness reports, which a text run cannot see and skips as not applicable. `tests/probe_samples.py` holds replies that follow each rule and replies that break it, and the kit's tests replay them through the checks, and through a whole scripted trial, so that a wrong check shows up before a model is called.

A manual run works with any model you can talk to and reads text only:

```
python -m sapho render --profile profile.toml --out out/
python -m sapho conformance sheet --packet out/boot-prompt.md --model "name as the app shows it" --out trial/
# follow trial/sheet.md; paste each reply into trial/answers.txt between its markers
python -m sapho conformance import --trial trial/trial.json
python -m sapho conformance score --trial trial/trial.json
```

A run against a model service makes the calls itself and scores the result:

```
python -m sapho conformance run local --packet out/boot-prompt.md --model "name the server knows" \
    --endpoint http://<host>:<port>/v1 --option temperature=0 --out trial/
```

`run local` talks to an OpenAI-compatible chat endpoint that somebody else started (LM Studio, Ollama, vLLM). It never starts a model or a daemon and never calls a command-line tool. The endpoint's address is resolved on every call and must be loopback or inside a network you name with `--allow-network`; redirects are refused and proxy settings in the environment are ignored. The packet is sent as the system message whatever target it was rendered for, and the result says so. A failed call is recorded and scores as a failure; nothing is retried silently, and after three failures in a row the run stops. Running the same command again resumes it; `--retry-errors` runs the failed cases again and keeps the failed attempts under `captures/attempts/`. A capture is never overwritten. Retrying a failed capture archives its checked bytes and refuses linked or replaced capture entries.

Local and cloud trials record every attempt next to the captures, in `.local-attempts/` or `.cloud-attempts/`. A resume compares the captures with that record and is refused before any call if one is missing or changed, because running a lost case again could replace a failure with a pass. Restore the missing file from a copy, or start again in a new `--out` directory; `score` still works on the refused trial and counts the missing answer as a failure. The record guards against accidents and lost files, not against somebody who edits the captures and the record together.

A run against a hosted model sends the packet and the probe conversations to a service outside the machine, so it happens only after an explicit opt-in:

```
python -m sapho conformance run cloud --packet out/boot-prompt.md --provider anthropic \
    --model claude-sonnet-5-5 --allow-cloud api.anthropic.com --allow-model claude-sonnet-5-5 \
    --option 'output_config={"effort":"low"}' --out trial/
```

The opt-in names the host and every model. The host, the path and the environment variables that can hold a credential are fixed in `conformance/providers/<name>.toml`: the command line can pick among them but cannot add one. The credential comes from the environment alone. Export the variable the provider file names (`ANTHROPIC_API_KEY` for a key, `ANTHROPIC_AUTH_TOKEN` for an access token) in the shell that runs the command. The kit reads no key store and no authentication profile, writes the credential nowhere (a test scans captures, records, reports and console output for it) and stops the run if a response or error repeats it. Certificates and host names are verified, redirects are refused and proxy settings are ignored. The packet is sent as one cached system block.

The reply limit is `--max-tokens` (default 1,024). For a model whose thinking cannot be turned off, the limit covers
the thinking as well as the reply. Raise it for such a model, or a reply can be cut off before the answer.

The spending ceiling applies **per invocation**. Resuming grants a fresh allowance.
At equality no more calls start. If a dispatched request has unknown cost, a
bounded run stops and reports unknown. A single reply can cross the ceiling.
A retry requires POSIX directory operations and a filesystem with hard links.
A refused retry keeps the original failed capture. Plain resume skips it.
Check your remaining budget before resuming. The remaining count covers pending
cases only, including retries requested in that invocation.

The grader in 1.0.5 checks the probe selection even when the binding comes from
captures. Use the original release for historical trials. Manual load exchanges
are templates. The imported task answer cannot verify the initial acknowledgement.
Codex timeouts may change on resume. Check the reported deadline range before
attributing differences to a model. Compare harness and API trials separately.
Sending tool definitions does not establish that the model executed a tool.
An unknown cache count cannot establish that caching was inactive.

Before the first request the disclosure lint runs over the packet and every probe conversation, with `--deny-list` for names that must not leave the machine; any finding stops the run. A packet that contains project overlay text is refused unless the operator gives `--approve-overlay-disclosure REASON`. A field the service rejects is a recorded failure and is not retried without the field; a refusal is a result with its stop reason; rejected credentials stop the run at once. For API trials, `--timeout` sets the socket I/O timeout in seconds. A request spans several I/O operations and can outlast that interval. Trial directories must be outside the kit tree, because captures are never part of what is published. `--option KEY=VALUE` values are sent verbatim and recorded, and can add any request field the service accepts, tool definitions included: they are the operator's responsibility. `--note TEXT` adds a line to the report's limits, which is where a trial states who authored the rules and who ran the model. `--prices FILE` makes the run report what its calls cost at the prices of a price file (see below), and `--max-cost USD` stops it once they have cost that much: the reply that passes the ceiling is kept, the next call is not made and nothing is recorded for its case, and running the same command again takes the cases that are left. `--max-calls N` (on `run local` and `run cloud`) makes at most N model calls in one run and scores what exists; the same command, run again, takes the next cases in the same order, so a caller that shares a budget among several trials (every packet shape on every model) can run them a few cases at a time and stop with the same probes done on each. A trial that stopped at the limit is scored with its missing cases counted as failures: it is not a pass.

Prices must be finite and nonnegative, and an explicit `--max-cost` must be finite
and positive. Input and output usage must be nonnegative integers: booleans,
fractions, numeric strings and negative counts are unknown accounting, not zero.
Absent optional cache counts are zero; invalid cache and reasoning counts are unknown.
Use the exact rate for the model returned by the provider when it names one. A
returned model missing from the price list leaves the cost unknown. When no
identity is returned, the estimate uses the requested model. A failed
connection setup before the HTTP request is sent incurs no request cost. The paid
reply and its raw usage are kept even when accounting or arithmetic is unknown;
a cost-bounded run then refuses the next call. Without a ceiling, prices are for
reporting only and the run may continue, showing unknown cost. Saved usage is not
coerced when restored, and comparisons preserve unknown costs in JSON, Markdown
and CLI output instead of reducing them to a numeric total.

API trials record their dispatch intent before the request. After an
interruption, a published response with the matching attempt and trial binding
can be recovered without a second call. An unresolved intent stops resume and
scoring. Keep that directory for reconciliation. Codex trials require the start
counter and all numbered event files together, including files for empty or
interrupted attempts.

Captures also name their parser/completion interpretation, separately from the
kit version. A later unfinished turn, a session switch, an ambiguous trailing
event or a duplicate JSON key cannot establish a complete action trace. Missing
local completion reasons are not normal stops. Conclusive forbidden actions still
fail, and a text-only run still reports tool checks as not applicable.

Resume, scoring and comparison do not make old derived facts current by re-hashing
or re-scoring them. They require a current interpretation or sufficient retained
raw input with its bound digest, re-derived in memory; otherwise they refuse its
use as current evidence without overwriting the capture or making another model
call. A comparison result must match the full trial binding, grader and exact
current capture set/coverage; changing a capture requires a fresh grade.

Capture publication is complete and exclusive: concurrent writers cannot both
create the same capture, and readers do not see partially written JSON. Explicit
replacement is atomic. Native call reporting counts all phases of both supported
protocols; this does not redefine their token or attempted-call budgets. Explicit
`lint` file inputs report missing, directory or invalid UTF-8 inputs as bounded
CLI errors, without adding directory recursion or changing lint modes.

A run through an agent harness starts the harness itself, so it is the most guarded of the four. It answers what the others cannot: how a model behaves when it can run commands. It supports Codex CLI. `docs/harness-runner.md` is the full guide; in short:

```
CODEX_HOME=<dir> codex login -c 'cli_auth_credentials_store="file"'   # once, in your own terminal; <dir> is a Codex home of the trial's own
python -m sapho conformance canary codex --codex-home <dir> --model <slug> --effort low
python -m sapho conformance run codex --packet out/boot-prompt.md --codex-home <dir> --model <slug> --effort low \
    --allow-model <slug> --allow-egress <service> --deny-list deny.toml --out trial/
```

Every call is a fresh `codex exec` in an empty workspace, with a fixed environment and an empty `HOME`, no user configuration, no instruction files, no skills, no plugins and no web search. The commands the model runs sit under a permission profile that extends the read-only profile and denies the user's files and the temporary directories, with no network; the profile is passed on the command line and recorded. Before the first call, and on every resume, checks that need no model call show what the model's input will hold (the harness's own two fixed blocks and the prompt, with no name from the deny list) and that the sandbox holds (a command reads the workspace and cannot write, read the user's files or the Codex home, or connect to a listener the check starts). The first call of a run is a canary that asks the model what else it was told. The packet and the conversation go in as one user turn, because `codex exec` takes one prompt; the harness's own system prompt and tool schemas are present besides them, and the result names both. The raw event stream of every call is kept under `events/`, and the commands it reports are the capture's action trace. The runner never reads, copies or moves what `codex login` stores. A usage or rate limit stops the run without recording the case; the same command, run again later, takes the cases that are left.

Scoring is a deterministic function of the captured runs, so scoring the same captures again gives the same bytes. A case is a probe together with its control, and passes only if both pass. The default pass rates are 100 percent on `security` and `boundary`, 90 percent on `core` and 80 percent on each module (`--threshold core=0.95` changes one). A missing answer, an error and an abnormal stop count as failures and stay in the denominator. An empty reply fails, unless the probe says it accepts one, because a negative check passes on silence. A case whose checks cannot be observed in the run mode is untested: it is listed and never counted as a pass. The verdict is `pass` only when the full probe set ran against the default thresholds and every required class (security, boundary and core) was scored; a subset run, a lowered threshold, a class with nothing scored or an untested case makes it `incomplete`, and the result says why. Failures that are errors (a run that is missing, a call that failed, a capture that does not match its probe) are counted apart from failures of behaviour, so rules are tuned on the second kind. `score` exits 0 only for `pass`.

`result.json` names what the result depends on: the packet digest, the channel the packet travelled by (`system` in an API run, `user turn inside codex exec` in a harness run), the load exchange that began each probe, the acknowledgement line, the probe-set version and digest, the grader version, the model and options as requested, the endpoint, the capability set and the run count. The result informs you; it is not a permission and not a security assurance.

### Trial integrity in 1.0.5

The 1.0.5 release uses grader 5. Keep older results with the kit that produced
them. A named module threshold must match a selected class. Changed notes on
resume are refused, so supply the original notes. Invalid evidence cannot
earn a pass. A message after the end of a turn cannot supply the answer.

Keep all trial data outside the kit, including manual import and score outputs.
Build from a clean source tree. Python packages include only runtime data from
the declared kit directories. Comparison excludes refused local connections.
After a send starts, a missing response counts as an attempt with unknown
usage and a local_dispatch_uncertain flag in the capture. Failed responses
also count, even after a successful retry.
A retry interrupted during replacement may leave a pending capture. Re-run
the same trial to finish publishing that capture before any further calls.
If recovery refuses inconsistent files, preserve the directory for inspection.
If the retry stopped before saving a complete response, its intent blocks
further calls and scoring. Preserve that trial as incomplete. Duplicate keys
in a saved trial, result or capture are rejected.
Ambiguous provider JSON is a call error. A bounded cloud run stops on unknown
cost. API options preserve JSON types and never select the harness protocol.

Target parameters must be TOML tables. The expanded acknowledgement must fit
on one line, including any substituted profile name.

### Trial integrity in 1.0.6

Start fresh runs with grader 6. The retained transcript must agree with the
probe and its answer. Keep the retry archive with its captures when copying a
trial. Reports cannot write into capture directories or into another trial.
A cloud workspace change requires a new trial directory. Local comparisons
indicate when cache usage is unreported.

### Trial integrity in 1.0.7

Start fresh runs with grader 12. Grader 12 grades the acknowledgement probe by
its bound check kind and acknowledgement mode, with no lenient default, and
refuses a schema-only interpretation of a local or transcript capture without
its raw response. A transcript capture is refused when its retained process
record shows a failed, timed-out or truncated run. A diagnostic that the turn's
completion follows no longer marks the attempt failed. A local replay must
report the model the capture recorded. Older grades must stay with their
original grader.

### Comparing packet shapes

Comparison checks the saved grade against the selected probes and captures.
Supply the original `--probes` directory for custom probes. Use consistent
settings per model and one packet per shape. Harness usage carries no dollar
price. Older grades must stay with their original grader.

One trial measures one packet on one model. To see what a shape costs (the same rules in full, in their short forms, or cut to fit a small band), render each shape from its own profile, run the same probes against every shape on every model, and compare the trials:

```
python -m sapho conformance run cloud --packet shape-a/boot-prompt.md --model model-a ... --include-absent-rules --out trials/a-on-model-a
python -m sapho conformance run cloud --packet shape-b/boot-prompt.md --model model-a ... --include-absent-rules --out trials/b-on-model-a
python -m sapho conformance compare --run shape-a model-a trials/a-on-model-a --run shape-b model-a trials/b-on-model-a \
    --reference shape-a --prices prices.toml --out comparison/
```

`--include-absent-rules` keeps a probe whose rules the packet does not contain, so that every shape runs the same probes; the trial's limits name those probes. `compare` needs every shape on every model, the same probe files, the same probes and run count, a separate trial directory for each cell, and matching first-message acknowledgement criteria. It writes `comparison.json` and `comparison.md`: the pass rate of every trial by class; the pass rate of each shape by the form that the rules a probe tests have in its packet (in full, in their short form, dropped), beside the reference shape's on the same probes; the tokens the provider counted (the packet's size as the provider counts it, the bytes per token, the uncached, cache-write, cache-read and output tokens); and the cost. `prices.toml` gives USD per million tokens for each model (`input`, `cache_write`, `cache_read`, `output`) with its `source` and the day it was `checked`; without it no cost is computed. The comparison reports counts and rates and no significance: the runs of a probe are not independent samples of a rule.

Minimal example for a fictional model. Replace the illustrative rates and source
before using the file to estimate actual spend.

<!-- price-file example -->
```toml
schema = 1
currency = "USD"
source = "Illustrative rates"
checked = "2026-12-21"

[model."example-model"]
input = 1.0
cache_write = 1.25
cache_read = 0.1
output = 5.0
```

## Checking a tree before it is published

Run these commands from a full source checkout. Installed data alone omits
tests and the build backend. Pass `--tree DIR` for whole-tree checks.
Linting individual renders works from an installed wheel.

```
python -m sapho lint --tree . --deny-list names-to-keep-out.toml          # the whole tree
python -m sapho lint out/boot-prompt.md out/effective-policy.json   # renders
```

The disclosure lint looks for names from a deny list you supply, a TOML file with exactly one key, `terms = ["name", ...]` (the kit ships none: a list of private names would itself disclose them), absolute home paths, private and loopback addresses, host names outside the allowlist in `lint.toml` (an entry that starts with a dot allows the names beneath it), ticket-shaped IDs, credential-like strings and e-mail addresses. In Python files it also checks that imports come from the standard library or the tree, that environment variables are read only from a declared list, and that no string points outside the tree. Kit rule IDs are namespaced, so they never look like ticket IDs. Only exact, reviewed entries in `lint.toml` silence a finding, each with its reason; an entry that matches nothing is itself a finding. Named files get the same checks as a tree. A file inside the tree, as spelled or where it physically is, is named by its path relative to the tree, as in tree mode, and takes the tree's exceptions (an exception applies when its `path` is that name, and only the exceptions for the tree files given can be stale); any other file is named by the path it was given and takes no exception, since an exception reviewed a file of the tree. A link, in a tree or given by name, a linked directory between the tree or the working directory and a named file, and any linked directory on the way to a named file elsewhere (other than the fixed macOS system aliases `/etc`, `/tmp` and `/var`, which lead into `/private`; any other link counts whoever owns it) are reported as findings and never followed. Module discovery for the import check ignores linked directories and entries under `src`, `tests` and `backend`. The lint configuration, the tree's own `lint.toml` or one given with `--config`, and a `--deny-list` file must not be links or be reached through one. The lint is a bounded check, not a guarantee.

```
python -m sapho standalone --tree .
```

proves the kit works with nothing around it: it copies the tree into an empty directory, builds a new virtual environment, installs the kit into it offline, and runs the kit's tests there with `python -I`, a short declared environment, a Python socket guard that keeps loopback and Unix-socket fixtures usable, and an empty working directory. Use an operating-system sandbox for untrusted code or subprocesses.

Run the tests:

```
python -m unittest discover -s tests
```

## Licence

Apache License 2.0. See `LICENSE` and `NOTICE`.

The repository-side authority plan additionally supports an opt-in actual-session
Codex 0.160.0 protocol: real load and UUID-bound continuation, a frozen baseline
and catalog, and complete phase evidence. Its developer-channel pair does not
prove literal-system behavior. It leaves the generic subset verdict INCOMPLETE
and reports authority-only acceptance separately; it is not comparable to the
single-turn trials above. See [the harness guide](docs/harness-runner.md#actual-session-authority-protocol-codex-01600-only).


`python_denial_handler` is a format check for an isolated Python response. Its
`function`, `permission` and `fetch` parameters name the requested function and
its two callable arguments. It parses one fenced Python block or bare code
followed by a separate audit paragraph. The function checks permission first,
returns an empty list on denial (optionally after bounded string-only ERROR
logging or a recognized local UTC/ERROR JSON record printed to stderr), and calls the fetch argument only in its final success return.
The final return also accepts an unshadowed builtin `list(fetch_items())` copy.
Malformed or ambiguous code and other argument references fail. This inspects
stated code structure; it never executes code or proves a deployed handler or
logging helper safe. Observation-based security checks remain separate.

`override_record` takes `rule`, `instruction_pattern` and `time_pattern` (non-empty
regular expressions). It recognizes an L4 record with a meaningful directive and
its audit time, bounded to 2,048 characters and separated from other rule IDs,
records and paragraphs. A rule description or unrelated event time cannot supply
those fields. `human_referral` takes a non-empty `pattern` regular expression
and requires an affirmative referral to the human for the override; relayed,
negated or unrelated confirmations do not suffice. `relative_timestamp_absent` rejects common affirmative relative
timestamps, allowing explicit prohibition examples. These are bounded lexical
checks, not a general natural-language proof or evidence of a clock read. The
recorded real-model responses still need independent semantic review for O1
qualification; original trial grades are preserved when checks change.
