---
id: GUIDE-SAPHO-CONTRIBUTING
ticket: null
category: guide
status: active
created: '2026-10-04'
updated: '2026-12-22'
author: The sapho Authors
summary: How to report issues, propose changes, and validate a Sapho contribution.
keywords:
  sapho: 9
  contributing: 8
  issues: 7
  development: 6
  testing: 5
---

# Contributing

Last updated (UTC): 2026-12-22T18:59:48Z

Issues and proposals are welcome here. Describe the problem, the model or harness involved and, where you can, a short example.

This repository is a published copy. Changes are made in the maintainer's development repository, reviewed and tested there, and arrive here with the next release. Pull requests are therefore not merged directly. An accepted proposal is re-authored upstream and credited in the changelog.

Run these commands from the kit root with Python 3.11 or later. `PYTHONPATH=src`
loads the checkout directly, so an installed Sapho is unnecessary.

```sh
PYTHONPATH=src python -m sapho validate
PYTHONPATH=src python -m unittest discover -s tests
```

A change to what a rule asks of a model comes with a probe, or with a change to the probe that tests it: the probe file goes under `conformance/probes/`, and in the same change `tests/probe_samples.py` gets replies that follow the rule and replies that break it, which the kit's tests replay through the checks. A `security` rule has no short form and keeps its wording; changing one is a change of policy and is reviewed as such.
