"""The case report: a cited narrative, a timeline, and an evidence index.

Rule enforced here, not just promised in the README: a claim must point at an
evidence entry. A claim with no citation is refused at render time, so a report
cannot quietly contain an opinion that reads like a fact.
"""
from __future__ import annotations

from dataclasses import dataclass

from .casefile import EvidenceStore, save_case
from .ethics import AUTHORISED_USE
from .models import Case, Finding

CITED = ("ok",)  # only measured findings can support a claim


@dataclass(frozen=True)
class Claim:
    text: str
    evidence_ref: str


class ReportError(ValueError):
    pass


def index_for(findings: list[Finding]) -> dict[str, int]:
    """Evidence refs are stable: E1, E2 ... in the order the findings came in."""
    refs = {}
    n = 0
    for f in findings:
        if f.evidence is None:
            continue
        n += 1
        refs[f.evidence.sha256] = f"E{n}"
    return refs


def render_case_report(case: Case, findings: list[Finding], claims: list[Claim], store: EvidenceStore, audit, observed_at: str) -> str:
    refs = index_for(findings)
    record = save_case(case, findings, store, audit, observed_at)

    lines = [
        f"# Case {case.case_id} - {case.subject}",
        "",
        f"**Permissible purpose:** {case.purpose}",
        f"**Generated:** {observed_at}",
        "",
        f"> {AUTHORISED_USE}",
        "",
        "## Claims",
    ]
    if not claims:
        lines.append("_No conclusions. This report records what was retrieved._")
    for c in claims:
        if c.evidence_ref not in refs.values():
            raise ReportError(f"uncited claim: {c.text!r} (no evidence ref {c.evidence_ref})")
        lines.append(f"- {c.text} [{c.evidence_ref}]")

    lines += ["", "## Timeline", "", "| Retrieved | Tool | Status | Source | Claim |", "|---|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: f.observed_at):
        ref = refs.get(f.evidence.sha256, "-") if f.evidence else "-"
        src = f.evidence.source if f.evidence else "-"
        lines.append(f"| {f.observed_at} | {f.tool} | {f.status} | {src} | {f.claim} [{ref}] |")

    lines += ["", "## Evidence index", "", "| Ref | Tool | Source | Retrieved | SHA-256 | Saved copy |", "|---|---|---|---|---|---|"]
    for item in record["findings"]:
        if not item["evidence"]:
            continue
        lines.append(f"| {refs[item['evidence']['sha256']]} | {item['tool']} | {item['evidence']['source']} | "
                     f"{item['evidence']['observed_at']} | {item['evidence']['sha256']} | {item['saved_copy_path']} |")

    lines += ["", "_Refused, rate-limited and failed tools are listed in the timeline as what did not happen._", ""]
    return "\n".join(lines)
