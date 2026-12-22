"""Conformance check v1: probes, captures, deterministic scoring, runners and trials (RFC section 12).

The result informs the operator; it is not a permission, and passing it is not general security assurance. Scoring is
a pure function of a captured run. Running a model is not deterministic, so a trial repeats each probe and reports pass
counts.
"""

GRADER_VERSION = "13"
