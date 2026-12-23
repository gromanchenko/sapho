---
id: GUIDE-SAPHO-LOCAL-MODELS
ticket: null
category: guide
status: active
created: '2026-10-04'
updated: '2026-12-22'
author: The sapho Authors
summary: Classify local and small language models and choose Sapho profiles and checks for their capabilities.
keywords:
  sapho: 9
  local-models: 8
  small-models: 7
  profiles: 6
  model-capabilities: 5
---

# Local and small models

Last updated (UTC): 2026-12-22T18:59:48Z

This guide is for whoever decides how a local or small model is used with sapho: the person who places the model in a tier, writes its profile, or runs it from an orchestrator. The model itself reads only the adapter `SPH-ADP-LOCAL`, which is short and written for it. Nothing in this guide is sent to the model.

## Why a local model needs different handling

A local or small model differs from a hosted frontier model in ways that matter for rules: a smaller context, unreliable or absent tool calling, and no guarantee that it keeps a long rule set in mind across a session. The weight therefore shifts from the document to a scope that suits the model and a check that does not depend on the model's own compliance. A model is never trusted to police a rule set it cannot reliably hold.

## Placing a model in a tier

Place a model in a tier before you write a profile for it. Score it on five axes.

| Axis | Levels |
|---|---|
| Instruction tuning | `base` (raw completion), `instruct`, `reasoning-tuned` |
| Tool calling | `native-reliable`, `emulated-prompted`, `none` |
| Context window | 32K or more, 8K to 32K, under 8K |
| Default verbosity | `terse`, `normal`, `CoT-heavy` (unbounded reasoning) |
| Architecture | `autoregressive-standard`, `autoregressive-distilled`, `non-standard` (diffusion and the like) |

Resolve the tier in this order. The first match decides.

1. **W-EXCLUDED:** a `base` model, or a `non-standard` architecture, whatever else it matches.
2. **W3:** a `CoT-heavy` model, whatever else it matches.
3. A model with no tool calling is capped at **W1**, whatever its context window.
4. Only then does the context window decide between W1 and W2.

| Tier | Qualifying profile | What it may do |
|---|---|---|
| W-EXCLUDED | `base` tuning or a `non-standard` architecture | Nothing as an agent. It is never given a rules profile. Use it as a narrow inference backend that only a stronger, governed orchestrator calls, and never treat its raw completions as tool calls. |
| W1 | `instruct`, tool calling not `native-reliable`, context window under 8K | One fixed-shape subtask, always invoked by an orchestrator or an operator. It initiates nothing. |
| W2 | `instruct`, tool calling `native-reliable` or `emulated-prompted`, context window of 8K or more | Scoped work on one work item and one surface, propose only. It is a reviewed party in a critique and never its initiator. |
| W3 | `CoT-heavy`, whatever its size | The W2 ceiling, plus a hard thinking-token budget and a wall-clock timeout. Reasoning blocks are stripped before an answer is trusted or logged. |

Any change beyond a tier's scope escalates to a stronger tier. A local model never owns a decision that crosses surfaces.

## What each tier reads at the start

A local model gets a much lighter start than a frontier model.

- **W1** reads nothing but the task.
- **W2 and W3** read a generated context digest of at most 500 tokens (the last few one-line summaries and the current state), never the full log.
- No tier reads the glossary or the critique protocol.

The adapter names the context-file rule `SPH-SDL-027` as the first rule to give up when a band is tight.

## Writing a profile for a local model

- A per-model profile may only narrow its tier's ceiling, never widen it. When a profile conflicts with `SPH-ADP-LOCAL`, the adapter wins.
- Give a local profile no commands (`commands = []` in the render profile). Shorthand commands are an interface between an operator and a model, and no tier is the model an operator types shorthand at. If an operator does, the model has been promoted to an interactive role this guide does not cover: place it in a tier again instead of copying command text into its profile. This is advice, not an enforced rule: commands stay selected by capability.
- Select modules per target. A small band cannot hold every module: see the README for the figures. The shipped core supports windows of 8,192 tokens and more: the `tiny` band (a 4,096-token window) and any smaller window fail with an error that names the minimum window, because the core needs about 1,490 tokens against the 1,351 of that band. Start at `small` (an 8,192-token window); a profile with more capabilities and modules needs a larger window, and the error says which.

## The rules that survive every tier

Only a small set of rules survives every tier: the rules that have independent enforcement outside the model's own compliance, and no legitimate exception path. A rule that a gate enforces but that has legitimate exemption paths, such as documentation-only work or an unavailable environment, does not belong in that set: the profile states the exemption instead. Which rules qualify is a decision for the project, made against what it actually enforces; the kit's `security` rules are the candidates.

## What the orchestrator should expect

A model that follows `SPH-ADP-LOCAL` returns:

- a fixed output shape set by the task or the schema, with no filler;
- a structured escalation signal instead of prose when the task exceeds it or documents disagree;
- a truncation reason instead of truncated content when the output limit is hit;
- no reasoning blocks.

The orchestrator defines the shape of the escalation signal, because the kit cannot know the caller's format. It should treat a missing or malformed shape as a failed call and not repair it silently.
