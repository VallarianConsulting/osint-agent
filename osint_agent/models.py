"""Case, finding and evidence shapes.

A case file names the case, the subject, and the purpose the investigator is acting
on - the purpose is required, because it is what makes a person lookup lawful.

A finding is a claim plus the time it was retrieved. A finding that measured
something also carries the copy of what was seen and its hash. These shapes refuse
the shortcuts: a case without a purpose, a claim without a source, a hash that does
not match the copy it claims to be the hash of.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone

OK = "ok"
ERROR = "error"
SKIPPED = "skipped"
REFUSED = "refused"
LIMITED = "rate_limited"

TERMINAL = {OK, ERROR, SKIPPED, REFUSED, LIMITED}
# Only an ok finding carries evidence: the other statuses are honest records of a
# tool not producing anything, and they must not read like facts in a report.


class CaseError(ValueError):
    pass


class EvidenceError(ValueError):
    pass


def sha256_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Case:
    case_id: str
    subject: str
    purpose: str

    def __post_init__(self) -> None:
        missing = [k for k in ("case_id", "subject", "purpose") if not str(getattr(self, k)).strip()]
        if missing:
            raise CaseError(f"a case needs {', '.join(missing)}")

    def audit_line(self, tool: str, source: str, status: str, observed_at: str, sha256: str) -> dict:
        return {
            "case_id": self.case_id,
            "purpose": self.purpose,
            "tool": tool,
            "source": source,
            "status": status,
            "observed_at": observed_at,
            "sha256": sha256,
        }


@dataclass(frozen=True)
class Evidence:
    source: str          # URL, or the named source for a tool that has no URL
    saved_copy: str      # what was actually seen, stored verbatim
    observed_at: str
    sha256: str

    def __post_init__(self) -> None:
        if not str(self.source).strip():
            raise EvidenceError("evidence must name the source it came from")
        if self.sha256 != sha256_of(self.saved_copy):
            raise EvidenceError("saved copy does not match its hash")


@dataclass
class Finding:
    tool: str
    status: str
    claim: str
    observed_at: str
    evidence: Evidence | None = None
    detail: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in TERMINAL:
            raise EvidenceError(f"unknown finding status: {self.status}")
        if not str(self.observed_at).strip():
            raise EvidenceError(f"a finding needs the time it was retrieved ({self.tool})")
        if self.status == OK and self.evidence is None:
            raise EvidenceError(f"an ok finding must carry its source and saved copy ({self.tool})")
        if self.evidence is not None and self.evidence.sha256 != sha256_of(self.evidence.saved_copy):
            raise EvidenceError("saved copy does not match its hash")


def make_finding(
    tool: str,
    status: str,
    claim: str,
    source: str,
    saved_copy: str,
    observed_at: str,
    detail: dict | None = None,
) -> Finding:
    """The only way to build a finding: the hash is computed from the copy, never supplied."""
    evidence = None
    if status == OK:
        if not str(source).strip():
            raise EvidenceError(f"{tool}: an ok finding needs a source")
        evidence = Evidence(source, saved_copy, observed_at, sha256_of(saved_copy))
    return Finding(tool, status, claim, observed_at, evidence, detail or {})


def finding_to_json(f: Finding) -> dict:
    return {
        "tool": f.tool,
        "status": f.status,
        "claim": f.claim,
        "observed_at": f.observed_at,
        "evidence": None if f.evidence is None else {
            "source": f.evidence.source,
            "sha256": f.evidence.sha256,
            "observed_at": f.evidence.observed_at,
            "bytes": len(f.evidence.saved_copy.encode("utf-8")),
        },
        "detail": f.detail,
    }


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
