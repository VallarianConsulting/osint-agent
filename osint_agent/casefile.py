"""Case files and the per-case audit log.

Every run belongs to a case. A case file names the case, the subject, and the
purpose the investigator is acting on - the purpose is required, not optional,
because it is what makes a person lookup lawful. Each query is written to the
audit log with that purpose, the source, the time, and the hash of the copy that
was saved.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .models import Case, CaseError, Finding, finding_to_json

REQUIRED = ("case_id", "subject", "purpose")


def load_case(path: str | Path) -> Case:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    missing = [k for k in REQUIRED if not str(data.get(k, "")).strip()]
    if missing:
        raise CaseError(f"case file is missing {', '.join(missing)}: a run needs a case id, a subject and a stated purpose")
    return Case(str(data["case_id"]).strip(), str(data["subject"]).strip(), str(data["purpose"]).strip())


class AuditLog:
    """Append-only JSONL, one line per query, with the purpose carried on every line."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def record(self, case: Case, tool: str, source: str, status: str, observed_at: str, sha256: str) -> None:
        line = case.audit_line(tool, source, status, observed_at, sha256)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line, sort_keys=True) + "\n")


class EvidenceStore:
    """Saved copies, one file per finding, named after the case and the source."""

    def __init__(self, root: str | Path):
        self.root = Path(root)

    def write(self, case: Case, index: int, finding: Finding) -> str | None:
        if finding.evidence is None:
            return None
        d = self.root / case.case_id
        d.mkdir(parents=True, exist_ok=True)
        name = f"{index:02d}-{_slug(finding.tool)}-{finding.evidence.sha256[:12]}.txt"
        p = d / name
        p.write_text(finding.evidence.saved_copy, encoding="utf-8")
        return str(p.relative_to(self.root))


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9_-]+", "_", (text or "tool").lower())[:40] or "tool"


def save_case(case: Case, findings: list[Finding], store: EvidenceStore, audit: AuditLog, observed_at: str) -> dict:
    """Write the case record: findings with the saved copy path and the hash."""
    record = {
        "case_id": case.case_id,
        "subject": case.subject,
        "purpose": case.purpose,
        "generated_at": observed_at,
        "findings": [],
    }
    for i, f in enumerate(findings, start=1):
        item = finding_to_json(f)
        item["saved_copy_path"] = store.write(case, i, f)
        record["findings"].append(item)
        audit.record(case, f.tool, f.evidence.source if f.evidence else "", f.status,
                    f.observed_at,
                    f.evidence.sha256 if f.evidence else "")
    return record
