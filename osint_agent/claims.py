"""The narrative half, in the product path: the model turns measured findings into claims, and every claim must
point at something that was actually retrieved.

Three rules, enforced in the code rather than promised in the README:

  - with no judgement layer supplied there are no claims. Nothing is invented in its place, and the run says so;
  - a claim that names no evidence ref, or names one the evidence index does not contain, is refused and named;
  - a claim that is not a record, or has no text, is reported as unread rather than quietly skipped.

This module does not decide what a conclusion means. It decides whether a conclusion is allowed to appear.
Every fact it returns is a pair: the code and the line. Nothing is assumed in place of a fact.
"""
from __future__ import annotations

from typing import Callable, Optional

from .models import Finding
from .prompt import index_for
from .report import Claim

from . import prompt
from .outcomes import CODE_NAME, CONFIRMED, NOT_READ, REFUSED, describe, weakest


def build_claims(findings, source: Optional[Callable]):
    """source(findings, refs) returns claim records, or None when no judgement layer was supplied.

    Returns (code, accepted_claims, facts) where facts are (code, line) pairs — the caller prints them and
    exits with the weakest one. A refusal is named, not dropped quietly.
    """
    refs = index_for(findings)
    values = sorted(refs.values())

    if source is None:
        return NOT_READ, [], [(NOT_READ, describe("the judgement layer",
                                                  "none was supplied, so no claims are generated and nothing is invented in their place"))]

    raw = source(findings, values)
    if raw is None:
        return NOT_READ, [], [(NOT_READ, describe("a set of claims",
                                                  "the model returned nothing, so the report records what was retrieved and draws no conclusion"))]
    if not isinstance(raw, list):
        return NOT_READ, [], [(NOT_READ, describe("a list of claim records",
                                                  f"it came back as {type(raw).__name__}, so nothing is taken from it"))]

    facts, accepted = [], []
    for item in raw:
        if not isinstance(item, dict):
            facts.append((NOT_READ, describe("a claim record", f"it is a {type(item).__name__}, so nothing is read from it")))
            continue
        text = str(item.get("text", "")).strip()
        ref = str(item.get("evidence_ref", "")).strip()
        if not text:
            facts.append((NOT_READ, describe("a claim with text", "there is none, so nothing is assumed in its place")))
            continue
        if not ref:
            facts.append((REFUSED, describe("evidence for the claim " + repr(text), "none was named")))
            continue
        if ref not in values:
            facts.append((REFUSED, describe("the claim " + repr(text) + " citing " + repr(ref),
                                           "that ref is not in the evidence index "
                                           + (f"({', '.join(values)})" if values else "(the index is empty: nothing was retrieved)"))))
            continue
        clean, note = prompt.clean_claim(text)
        accepted.append(Claim(clean, ref))
        line = describe("a citation for " + repr(clean), f"{ref} is a record in the index")
        if note:
            line += f" — and {note}"
        facts.append((CONFIRMED, line))

    if not facts:
        return REFUSED, [], [(REFUSED, describe("any claim to render",
                                                "the judgement layer returned none, so the report records what was retrieved only"))]

    return weakest([c for c, _ in facts]), accepted, facts


def recorded_claims(findings, values):
    """The stand-in used by --offline: it claims only what a finding itself recorded, and cites its own ref.

    It is a fixture-shaped stub, not a model. A demo run should be reproducible; this is what makes the claims
    half of the report visible without a key, and it says so in the line the run prints.
    """
    refs = index_for(findings)
    out = []
    for f in findings:
        if f.evidence is None:
            continue
        ref = refs.get(f.evidence.sha256)
        if ref:
            out.append({"text": str(f.claim), "evidence_ref": ref})
    return out
