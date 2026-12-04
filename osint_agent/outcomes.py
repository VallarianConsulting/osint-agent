"""The outcome codes, in one place: what a fact is, and the weakest fact the run printed.

Three codes, no others:

  0  measured — the thing was looked at and the answer is there
  2  looked and not there — refused by a rule, or nothing matched
  3  could not be looked at — a file that is not a file, a tool that failed, a claim that is not a record

A tool status maps to a code because the code is what the exit means:

  ok              -> 0    the finding is a record with its evidence
  no_match        -> 2    looked, nothing matched
  refused         -> 2    a rule said no before anything was looked at
  skipped         -> 2    the target is not the kind this tool looks at; nothing was looked for
  rate_limited    -> 3    we could not look, so this is an absence, not a verdict about the data
  error           -> 3    the lookup failed

Nothing here decides what a finding means. It only says which code a fact carries, so the exit can be the
weakest one the run printed.
"""
from __future__ import annotations

from . import prompt

CONFIRMED = 0
REFUSED = 2
NOT_READ = 3
CODE_NAME = {CONFIRMED: "OK", REFUSED: "NO MATCH", NOT_READ: "NOT READ"}
CODE_BY_NAME = {v: k for k, v in CODE_NAME.items()}

STATUS_TO_CODE = {
    "ok": CONFIRMED,
    "no_match": REFUSED,
    "refused": REFUSED,
    "skipped": REFUSED,
    "rate_limited": NOT_READ,
    "error": NOT_READ,
}


def describe(looked_for: str, showed: str) -> str:
    return f"looked for {looked_for}; {showed}"


def weakest(codes):
    if NOT_READ in codes:
        return NOT_READ
    if REFUSED in codes:
        return REFUSED
    return CONFIRMED


def tool_fact(finding) -> tuple[int, str]:
    code = STATUS_TO_CODE.get(finding.status)
    if code is None:
        return NOT_READ, describe("a known status for " + finding.tool,
                                 f"{finding.status!r}, so nothing is read from it")
    return code, f"{finding.tool}: {prompt.escape_control(finding.claim)}"
