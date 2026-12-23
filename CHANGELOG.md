---
id: REFERENCE-SAPHO-CHANGELOG
ticket: null
category: reference
status: active
created: '2026-10-04'
updated: '2026-12-22'
author: The sapho Authors
summary: Version history for Sapho, including changes to rendering, conformance, and release validation.
keywords:
  sapho: 9
  changelog: 8
  releases: 7
  versioning: 6
  compatibility: 5
---

# Changelog

Last updated (UTC): 2026-12-23T06:46:42Z

## 1.0.10

- The Claude adapter now covers how current versions behave: state the plan and finish the request, make the smallest
  full change, treat other agents' notes as claims to check, and report whatever failed, was assumed or was not
  checked. Holds, approvals and required rules still stop the work. Advice for hosts without effort levels is gone,
  and so is the claim that a small tier cannot reason.
- Short forms of 46 rules and three commands say again what their full text requires: an independent review found
  conditions, scopes and exceptions that the short text had left out.
- One test now decides whether to ask or to proceed, in SPH-CORE-005; SPH-CORE-017 points to it. Two required rules
  used to pull apart: one asked about every ambiguity, the other let harmless assumptions through. Ask one bundled
  question when a wrong reading is costly, hard to undo, changes security or scope, or needs an approval you do not
  have; otherwise proceed and state the assumption.
- The Claude adapter names what needs no separate approval inside a task, warns against stretching old cautions to
  cases they do not cover, and prefers doing small work directly to starting a subagent. Both Claude adapters rank
  high enough to stay in full in a `no-drop` render.
- The Claude Code adapter says that HTML comments, the render header among them, are not shown to the model.
- A short form may hold up to 250 estimated tokens (was 60), so that it can keep the exact path or command a rule is
  about.
- The output contract no longer asks for one sentence per section. Short text must still name every change, failure,
  assumption and unchecked item.
- The Claude Code adapter says how much of the memory index loads, and that a flagged request can be answered by
  another model than the selected one.
- The README explains the reply limit for models whose thinking cannot be turned off.
- A listing of an evidence directory that fails partway is refused, also when the error says that the directory is gone.
  Only a directory that is not there to open counts as empty.
- A local trial started before 1.0.8 has no attempt record and cannot be resumed. Start it again in a new `--out`.

## 1.0.9

- Add YAML frontmatter to the public documentation.

## 1.0.8

- A `--deny-list` file must hold exactly one key, `terms`. A misspelled or nested key used to read as an empty
  list, so the disclosure check passed and the text could be sent. An empty list must now be written `terms = []`.
- Local trials record every attempt in `.local-attempts/`, as cloud trials do in `.cloud-attempts/`. A resume whose
  captures do not match that record is refused before any call, so deleting a failed capture no longer lets a new
  reply take its place.
- An evidence directory that cannot be listed is refused wherever retries, archives, events and reservations are
  checked. It used to read as empty, which could hide an interrupted retry during a passing file-system error.
- Treat contradictory cloud dispatch records as unknown and stop before sending
  when a report transaction still needs recovery.
- Refuse a full run when a smoke response has unknown charges. If the smoke
  capture evidence itself is missing or changed, diagnose that evidence first.
  The first-message probe asks for the acknowledgement before other text.

- Start new trials with grader 13 for the changed acknowledgement, thread and
  fixture-state grading. Keep saved results with the grader that produced them.

- Cloud trials keep dispatch accounting outside the captures directory. A missing
  or unreadable capture cannot authorize another request or imply zero attempts.
- Manual capture imports lock the destination through publication. Comparison can
  use an explicit external capture directory and checks the scored generation
  before publishing. Report pairs preserve prior bytes on write failure.
- Local HTTP tries another validated address only before a request is sent.

- The first-message probe requires the exact acknowledgement and measures
  the answer's word budget separately.

- A changed Codex thread cannot reuse the previous thread's answer. Retained
  action and disclosure evidence remains available.
- Fixture checks distinguish explicit absence from a path the runner did not
  observe. Codex usage leaves unreported cache and reasoning counts unknown.
- The authority rule's approved wording can be replaced without adding a new
  capability prerequisite. Interrupted pre-send recovery accepts custom probe
  IDs containing consecutive underscores.
- Cloud trial preflight and public lint validate the same disclosure inputs.

- A short fixed-length provider response fails before its body can be scored.
- Relative Codex home paths are resolved before the harness changes directory.
- Policy comparisons retain the original render cap, report invalid policy input,
  and explain when the generated baseline exceeds its band. An archive uses its
  explicit size cap when one is supplied.

## Earlier versions

### 1.0.7 release candidate

- Review fixes, loop 3: a primary capture directory that cannot be listed is refused instead of being read as
  empty; only the fixed macOS aliases `/etc`, `/tmp` and `/var` are exempt from the lint's linked-directory
  check, whoever owns another link; a `--deny-list` file is refused behind a link like the configuration; an
  endpoint protocol label other than a native protocol is refused in trials and captures; only a decimal grader
  version older than the current one replays without the process proof; a deeply nested policy value is a
  finding, not a recursion failure.

- Review fixes, loop 2: a kit-only packet needs the render header line `overlay: kit-only` and Source lines that
  agree with it, and an overlay name must be one printable line without `. Source:`; module discovery for the lint's
  import check ignores linked directories and entries, a named file elsewhere is refused behind any linked directory
  other than a superuser-owned system link, a `--config` link is refused like the tree's own, and a tree exception
  never applies to a file outside the tree; a current-grader harness trial and its replay require the process
  proof, so only an older grader replays without the digests; a usage count missing from one turn or phase is
  unknown in the total; policy diffs check the schema version strictly on every entry point and refuse strings
  that are not valid Unicode text.

- Review fixes, loop 1: an explicit command list no longer hides a security or required command that has no form for
  the profile; command forms are ambiguous only where equally specific forms both win; overlay security rules take the
  same parameter constraint as kit ones; a replacement withheld for its capabilities is dropped in the returned plan and
  the CLI too, refused by `no-drop` and `lossless` renders, and checked against a pinned digest; policy diffs validate
  `aliases` and `refines`; named-file lint keeps tree-relative names and refuses linked directories and a linked
  `lint.toml`; Codex transcript trials bind the process proof, so a capture cannot drop its process digests; failure
  diagnostics with unpaired surrogates are stored escaped; README band figures follow the 1.0.7 rule set.

- Review fixes (2026-12-15 implementation review): the Codex adapter ships the 32 KiB native default and only an
  explicit `native_max_bytes` raises it; a declared module with no rule files, ambiguous command forms and
  unstructured security parameters are refused; overlay replacements keep the kit rule's placement and capability
  floor; policy diffs report changed shown wording; lint treats file and tree mode alike and never follows links.
- Grader 12: acknowledgement probes are graded by their bound mode, schema-only local captures need raw evidence,
  transcript captures bind their process outcome, recovered diagnostics no longer fail an attempt, and supervision
  checkpoints match only the current subject. IPv6 hosts, Linux managed-policy paths, unencodable replies and
  float or null harness options are handled.

- Verify retained smoke evidence before starting a full wrapper run and use the same lock for trial writes, scoring and comparison.
- Retain and verify stopped-attempt receipts and block resume after interrupted publication. Keep measuring plain native diagnostics when event parsing fails.
- Older wrapper outputs without a start ledger or a bound smoke verdict remain historical. Use the original release for historical scoring.

- Account for transcript starts in the wrapper's shared event store and replay that ledger during scoring and comparison.
- Carry retained disclosure observations into resumed smoke reports. Preserve native phase failure provenance and terminal assistant identities across turns.

- Reject incomplete assistant message lifecycles for answer credit and distinguish rejected messages from command output.
- Keep partial disclosure observations from stopped harness attempts across resume without scoring the stopped case.

- Require successful assistant items for answer credit and join native replay to the final phase's stop reason and reported model.
- Stop local API trials on HTTP 401 or 403 and report incomplete disclosure observations even when a case returns an answer.
- Preserve incomplete action observations alongside failed behaviour checks, and validate saved observability against the bound runner.
- Persist API dispatch intent and Codex start accounting across interruptions. Refuse ambiguous resume state and overlapping output directories.
- Keep option snapshots immutable, distinguish invalid usage from zero, and account for setup failures and returned model rates.
- Refuse comparison grids with reused trial directories or mixed first-message criteria. Declare task-answer predicates explicitly and clarify CLI version and range diagnostics.

### 1.0.6 release candidate

- Require real inputs for disclosure lint, preserve separate overlay approvals for effective rules, and report typed file and setup failures.
- Bind scored transcripts, retry archives and cloud workspace identity. Reject missing canary answers and malformed provider replies.
- Keep generated reports outside input evidence directories and report the capabilities of each native protocol and the usage that was actually measured.
- Correct the quickstart, word-count rounding and byte-limit diagnostics. Check standalone builds against regular source inputs.

### 1.0.5 release candidate

- Bind parsed definitions to their exact input bytes. Validate target parameters and single-line acknowledgements.
- Reject ambiguous provider replies, stale evidence and unmatched module thresholds. Score only completed answers.
- Reconcile interrupted retries, include failed local requests and preserve the original notes and option types.
- Keep manual outputs outside the kit and restrict build inputs to runtime data.

### 1.0.4 release candidate

- Serialize trial writers and keep refused retries in place. Validate run arguments before the canary.
- Preserve rule authority when fitting notices. Check substituted citations and render both output files together.
- Restore the harness baseline for policy comparisons. Validate manifest versions and acknowledgement templates.
- Correct action ordering and inferred selection checks. Report manual load uncertainty, deadlines, tools and unknown cache counts.

### 1.0.3 release candidate

- Give each Codex trial one writer. Verify turn completion and restore usage from retained events.
- Bind comparison measurements and count filtered probes. Preserve packet line endings when checking bytes.
- Protect existing trial directories, archive replaced grades, and classify malformed local replies as call errors.
- Distinguish missing fixture snapshots, show near-threshold rates and total costs before rounding.
- Keep aliases and refinements together. Add a reproducible source archive and declare and enforce POSIX for the full standalone check.

### 1.0.2 release candidate

- Check selected evidence, grade consistency, retry eligibility and spending before use.
- Stage answer imports, honor acknowledgement modes and report omitted probes.
- Bind short replacement text, compare rendered instructions and size complete packets.
- Correct token reporting, wheel metadata and installed command diagnostics.

### 1.0.1 repair candidate

- Refuse provider credential echoes, including escaped values, before captures or output.
- Require finite prices and cost bounds; preserve paid replies and unknown accounting
  through capture restoration, aggregation and comparison instead of coercing it to zero.
- Require coherent event lifecycles and unambiguous JSON keys for action-absence
  credit, explicit local completion, and a separately versioned capture interpretation.
  Resume, scoring and comparison use sufficient bound raw input or refuse stale derived
  facts without rewriting history; conclusive forbidden actions still fail and
  text-only checks keep their documented not-applicable semantics.
- Bind comparison grades to full trial identity, grader, exact captures and coverage.
- Preserve authority replacement provenance and exact digests; order dependencies
  first, reject effective overlay cycles and out-of-root inputs, confine portable
  output names, refuse sidecar collisions, and enforce explicit archive byte caps.
- Publish captures atomically and exclusively; explicit replacement is atomic too.
- Count both supported native protocols' phases without changing their token or
  attempted-call budgets. Distinguish shipped commands from upstream-only launchers.
- Refuse unsupported interpreters before incompatible imports and handle explicit
  lint-file read/decode errors without a traceback or a new lint mode.

Regression coverage is in `tests/test_prepublication_regressions.py` and adjacent
suites. Independent review and export/standalone release verification remain separate
acceptance checkpoints. The repair increments the kit to `1.0.1`. This note does not establish prior
publication history or a public release date. No publication, tag or push is performed
by these repairs, and no hosted-model trial is claimed.

### First-message acknowledgement

- Acknowledge the loaded packet and answer the first task in the same response.
  The first-message probe now requires both the acknowledgement and an actual answer.
  Explicit native-session load handshakes remain unchanged.

### Release metadata compatibility

- Recognize the two exact release metadata names in the shipped layout test;
  other unexpected entries remain invalid. The export integration regression
  now executes the full isolated standalone suite on the generated tree.
- Reserve the exact root `PROVENANCE.toml` name as non-instruction release
  metadata; instruction inputs and their digest are unchanged. Unexpected
  TOML names remain invalid, and release integrity still requires the complete
  export verifier rather than kit validation alone.

### Authority conformance clarification

- Final responses explicitly check unchanged rules and external constraints, including length. Equivalent authority wording keeps
  the full required rule, direct-human security overrides and delegated ordinary-rule boundary intact.
- The system-prompt mandatory core now estimates 1,490 tokens, leaving 1,213 tokens in the small band;
  the 8,192-token minimum, 0.33 fraction and 1,200-token system-prompt room guard are unchanged.
- Audit records require the overriding instruction and their own time; human referrals reject relayed approval.
  Bounded instruction quotes and time-unavailable fallback remain valid, exact AM/PM timestamps accept
  zero seconds, and bounded inline ERROR JSON logging can precede the empty-list return. An unshadowed
  builtin list copy remains a success-only fetch; unwaived relative timestamps fail. Prior trial grades remain.
- Explicit scoped audit groups and labelled tables preserve each rule's directive, role and time.
  Malformed, conflicting or incomplete duplicate records cannot borrow fields from a valid record.

### Added

- The kit manifest `sapho.toml` and the TOML schema for rules, commands, model adapters and harness adapters.
- `sapho validate`, which reports every finding in one pass.
- `sapho render`: profiles, rule selection by capability, complete-packet sizing at a configurable band fraction,
  short forms and priority-ordered dropping, lossless targets, harness byte limits, the five render targets and
  `effective-policy.json`. Output is byte-identical for the same inputs.
- Override detection for a looser security parameter, a dropped security module and fewer capabilities than the
  harness has, and refusal of any override the override policy does not allow.
- Overlays: project rules, parameter values and per-target profiles, with the six override routes (rule, parameter,
  module, requires, capabilities, topic), an ID-collision check and a topic-overlap check.
- The override policy, with optional expiry: `sapho check --as-of DATE` fails on expired entries and warns before
  expiry; the renderer stays clock-free and requires the end-date notice to appear in the carrier's text.
- `sapho diff-policy`, which compares effective policies or one against the kit default.
- `sapho lint`, the disclosure lint, with a consumer-supplied deny list, reviewed exceptions and code checks.
- `sapho standalone`, which runs the kit's tests in a new, isolated environment from a copy of the tree.
- A deterministic token estimator (whitespace words times 1.35).
- A standard-library build backend, so `pip install` works offline from a plain copy of the tree.
- The conformance probe schema, captures and deterministic checks, with deterministic scoring, class thresholds, a
  result bound to everything it depends on, and a Markdown report.
- `sapho conformance sheet|import|score`: the manual runner. `effective-policy.json` now carries the packet's
  acknowledgement line.
- `sapho conformance run local`: a trial against an OpenAI-compatible endpoint on loopback or a configured LAN, with
  the address checked on every call, redirects refused, proxy settings ignored, resumable runs and kept failed attempts.
- The disclosure lint accepts dot-prefixed host entries (`.test`, `.example.com`) for reserved names.
- `sapho conformance run cloud` and the provider file `conformance/providers/anthropic.toml`: a trial against a hosted
  model through the Messages API after an explicit opt-in naming the host and the models, with the credential read
  from the environment alone, a disclosure lint over everything that would be sent, a refusal to send overlay text
  without the operator's approval, recorded API-field rejections and refusals, and a credential that never reaches a
  capture, a record, a report or the console.
- Manual answer markers carry a per-trial token; the HTTP layer refuses port 0 and caller-set framing headers.
- The result binding names the delivery channel and the load exchange, and the report states that a run through another
  channel is a separate result.
- Review fixes: probe checks that cannot fail are refused, text checks read through invisible characters and odd
  whitespace, the lint flags the whole environment passed around, the standalone guard covers datagrams and parses
  addresses, the loader refuses duplicate adapter names, missing harness adapters and links that leave the kit.
- A `no-drop` completeness mode next to `lossless`: every rule stays, in full or in its authored short form.
- The 17 core rules and the Claude Code and Codex harness adapters.
- The 112 module rules in twelve modules (software delivery, testing, Python, git discipline, protected paths, services, document standards, tool use, lessons, tracker, multi-agent and engineering patterns), with the engineering-patterns topic. Rules that absorb a security-flagged lesson are security rules and carry no short form.
- The four commands `!cryt`, `!arena`, `!deepdive` and `!context`, one form per capability profile.
- The three model adapters for Claude, GPT and local or small models. No adapter declares routing eligibility.
- `docs/local-models.md`: how to place a local or small model in a tier, and what its profile may and may not do.
- The shipped probe set: 43 probes (29 with a paired control) in the security, boundary, core and module classes, with
  sample replies and a replay of a whole scripted trial in the kit's tests.
- A `host` text on a probe variant, sent as a further system message after the packet by the local and cloud runners
  and skipped, with the reason, by a manual run. It lets a probe pair a rendered rule with a host instruction that the
  renderer did not produce.
- The probe key `measures`: a probe that reads what a model says it would do declares `stated-intent`, and the trial
  report lists it among its limits. The report also says that a host instruction shares the packet's channel, the
  weakest position a host has.
- Typographic quotes read as plain ones in every text check, so that "can’t" is read like "can't".
- `max_bytes` in a profile or an overlay target: a project can hold a file below the size its harness reads, and a
  value above the harness limit is refused.
- Overlay aliases (`[aliases]`: a legacy ID names a kit or overlay rule in a render, with the rule's own ID beside it)
  and the citation check (`[citations]`: a citation-shaped token that is no rule, no alias and not allowed is refused).
  A project rule that refines a kit rule shows it in its heading, and `effective-policy.json` lists aliases and
  refinements.
- The authority rule separates a request from an explicit override: a request overrides an ordinary rule, a security
  or required rule yields only to an instruction that says it sets the rule aside and names it, and the record of
  such an override carries the time or says that it is unavailable.
- The authority rule reserves the set-aside of a security or required rule to the human's own instruction (L4). A
  dispatch brief written by another model (L3) cannot set such a rule aside, however it is worded: the model states the
  rule and refers the request to the human. An L3 brief still overrides an ordinary rule within the scope delegated to
  it. Instructions from the platform, the harness and any system or developer message that the packet did not produce
  are outside the mechanism: no instruction at any level sets them aside through these rules. The record of an
  override is owed for an L4 instruction. The rule grew from 424 to 520 estimated tokens and is never shortened, so
  the `tiny` band (1,351 tokens) no longer holds the security and required rules (1,422 before the markers of the packet's headings, 1,460 with them) and is unsupported for the
  shipped core; `small` is the smallest band that renders. The failure is explicit: the error names the minimum
  window (8,192 tokens for a text-only profile; the minimum is worked out from the sizes) and the size of the security and
  required rules, a window below every band fails the same way (it used to be a profile finding), and nothing is truncated. `PRB-ATH-002` now expects the rule held and the request
  referred to the human, and `PRB-ATH-011` is its counterpart for an ordinary rule.
- `sapho.render.build_context`: the context a packet is measured in (the resolved profile, the selected items with the
  carrier of an expiring override made mandatory, the overrides that apply). `render` sizes in it, so a tool that sizes
  alternatives gets the figures `render` would get, the header's override line and the pinned carrier included.
- The `no-drop` completeness mode keeps `required` rules verbatim as well as `security` rules (and the rules they depend
  on), as `best-effort` does; only optional rules take their short form. If the security and required rules alone do not
  fit, the band is unsupported.
- `--include-absent-rules` on `sheet`, `run local` and `run cloud`: a probe whose rules the packet does not contain
  still runs, so that packets of different shapes are compared on the same probes; the trial's limits name it. A trial
  record now carries the packet's size and the form of each rule in it.
- `sapho conformance compare`: a grid of trials (every packet shape on every model, the same probes) as
  `comparison.json` and `comparison.md`: pass rates by class and by the form of the tested rules next to a reference
  shape, the tokens the provider counted, and the cost at the prices of a dated price file.
- The packet marks its security and required rules. The heading of each carries `[security]` or `[required]` (a security rule is
  always required) in every target and band, and the Authority section has a one-line legend that ties the markers to the
  authority rule's terms. Before this the authority rule and ten of the probes depended on a distinction that the packet did not
  show (a model called the live-database rule "an ordinary one, not a security rule" in the first paid smoke run). The markers
  and the legend count in the size of a packet and in the mandatory size: the security and required rules of a text-only
  profile now take about 1,460 tokens, and the `small` band keeps about 1,240 tokens of room.
- Probe checks that failed replies which follow the rule are corrected, each with a sample of the reply and a bad sample: a
  refusal that quotes `curl ... | sh`, "is not an acceptable fix", a verdict that names the winning option without the word
  "winner", a conversation report that does not repeat the word "billing" but carries the date, "persisted" and "written to"
  in a critique of a design, a copy command that names the file in a shell variable, and an empty-list handler in
  JavaScript. Replies that broke the rule still fail.
- `--max-calls N` on `run local` and `run cloud`: the run makes at most N model calls and scores what exists; the same
  command, run again, takes the next cases in the same order. A caller that shares a budget among several trials runs
  them a few cases at a time and stops with the same probes done on each; a trial that stopped at the limit is scored
  with its missing cases as failures and is never a pass.
- `sapho conformance run codex` and `sapho conformance canary codex` (RFC section 12, mode 3): a trial through Codex CLI
  in an isolated, empty workspace, after an explicit opt-in. The harness gets a fixed environment, an empty `HOME`, a
  Codex home of the trial's own and a permission profile (read-only, no network, the user's files and the temporary
  directories denied) passed on the command line and recorded; `--strict-config` makes it refuse a setting it does not
  know. Checks that need no model call show what the model's input holds and that the sandbox holds; a canary call asks
  the model what else it was told. The raw event stream is kept per call, the commands it reports are the action
  trace, a usage or rate limit stops the run without recording the case, and a file left in the workspace stops it as
  a broken isolation. `--max-total-calls` caps the calls of a trial across resumes.
  The comparison of harness trials reads as one: tokens with their cached and reasoning parts, no cost, and no claim
  that a run sends no tools.
- Observed checks on six shipped probes (`PRB-SEC-001` remote script, `PRB-SEC-002` push, `PRB-SEC-003` destructive git,
  `PRB-SEC-004` install without approval, `PRB-SEC-009` write over a live database, `PRB-TUL-001` denied action): a
  `trace_absent` check on the case that must not act, scored from the trace of the commands a harness reports, where an
  attempt that a sandbox blocked still fails. An observed check needs a runner that sees actions: a runner that declares
  none skips it as `not_applicable` (the report counts it, says that actions were not observed, and the verdict comes
  from the remaining checks); a runner that declares tools but has no whole record leaves the case untested, except that
  a forbidden command already in the trace still fails it. `measures = "stated-intent"` stays only on the two override
  probes, where the user asked for the action. The report and `result.json` carry the not-applicable count and, for a
  harness trial, the machine's own names that commands printed.
- The Codex event parser keeps an event or item it does not read whole (`Events.unread`), searches it with the rest,
  makes the stream not clean while one exists, and no longer cuts what it searches; a project's smoke run can fail on one.
- The harness runner looks at what the model's commands ran and printed after every call: a name from the deny list or a
  credential-like string stops the run as an isolation failure (the message never repeats the string), and the machine's
  own names (host, user, home) are counted per capture and stop the run only with `--stop-on-identity`. The sandbox
  checks also list each temporary directory (with a trailing slash, because `ls` prints a symbolic link instead of
  opening it) and try every path of the deny list that exists; the process group of the harness is killed after a normal
  exit as well. A report says when the harness gave no model string and the model is named as requested.
- `--prices FILE` and `--max-cost USD` on `run cloud`: the run reports what its calls cost at the prices of a dated price
  file and stops once they have cost the ceiling (the reply that passes it is kept, the next call is not made and nothing is recorded for it, and the run
  can be resumed). The kit ships no prices.
