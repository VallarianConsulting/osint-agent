import json
from pathlib import Path

import pytest

from osint_agent.casefile import AuditLog, EvidenceStore
from osint_agent.models import Case, make_finding
from osint_agent.report import Claim, ReportError, render_case_report

CASE = Case("DEMO-1", "A fictional subject, demo.example", "Verify a stated business domain for an insurance claim.")


def build(tmp_path):
    early = make_finding("dns", "ok", "demo.example resolves to 1.2.3.4", "dns-resolver", "early copy", "2026-12-03T09:00:00+00:00")
    late = make_finding("crtsh", "ok", "crt.sh has 3 entries", "crt.sh", "later copy", "2026-12-03T10:00:00+00:00")
    refused = make_finding("people_scrape", "refused", "refused: terms do not permit automated scraping", "whitepages.com", "", "2026-12-03T09:30:00+00:00")
    return [early, refused, late], tmp_path


def test_an_uncited_claim_is_refused_at_render_time(tmp_path):
    findings, _ = build(tmp_path)
    with pytest.raises(ReportError) as e:
        render_case_report(CASE, findings, [Claim("the subject is a business", "")],
                           EvidenceStore(tmp_path / "ev"), AuditLog(tmp_path / "audit.jsonl"), "2026-12-03T11:00:00+00:00")
    assert "uncited claim" in str(e.value)


def test_a_claim_points_at_a_real_evidence_entry(tmp_path):
    findings, root = build(tmp_path)
    out = render_case_report(CASE, findings, [Claim("the domain is registered and in the certificate log", "E2")],
                             EvidenceStore(root / "ev"), AuditLog(root / "audit.jsonl"), "2026-12-03T11:00:00+00:00")
    assert "[E2]" in out
    assert "the domain is registered" in out


def test_timeline_is_ordered_by_when_it_was_retrieved(tmp_path):
    findings, root = build(tmp_path)
    out = render_case_report(CASE, findings, [], EvidenceStore(root / "ev"), AuditLog(root / "audit.jsonl"), "2026-12-03T11:00:00+00:00")
    timeline = out.split("## Timeline")[1].split("## Evidence index")[0]
    times = [l.split("|")[1].strip() for l in timeline.splitlines() if l.startswith("| ") and "Retrieved" not in l]
    assert times == sorted(times)
    assert "refused" in timeline  # what did not happen is part of the record


def test_evidence_index_names_the_saved_copy_and_the_hash(tmp_path):
    findings, root = build(tmp_path)
    audit = AuditLog(root / "audit.jsonl")
    out = render_case_report(CASE, findings, [], EvidenceStore(root / "ev"), audit, "2026-12-03T11:00:00+00:00")
    assert "## Evidence index" in out
    assert findings[0].evidence.sha256 in out
    saved = sorted((root / "ev" / "DEMO-1").glob("*.txt"))
    assert len(saved) == 2  # only measured findings have a saved copy
    assert saved[0].read_text() == "early copy"
    lines = [json.loads(l) for l in audit.path.read_text().splitlines()]
    assert len(lines) == 3 and all(l["purpose"] == CASE.purpose for l in lines)


def test_report_carries_the_authorised_use_notice_and_the_purpose(tmp_path):
    findings, root = build(tmp_path)
    out = render_case_report(CASE, findings, [], EvidenceStore(root / "ev"), AuditLog(root / "audit.jsonl"), "2026-12-03T11:00:00+00:00")
    assert "authorised purpose" in out.lower()
    assert CASE.purpose in out
    assert CASE.case_id in out
