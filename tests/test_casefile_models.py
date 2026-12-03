import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from osint_agent.casefile import AuditLog, EvidenceStore, load_case
from osint_agent.models import Case, CaseError, Evidence, EvidenceError, Finding, make_finding, sha256_of

CASE = {"case_id": "DEMO-0001", "subject": "A fictional subject", "purpose": "Verify a stated business domain for a claim."}


def write_case(tmp_path, data):
    p = tmp_path / "case.json"
    p.write_text(json.dumps(data), encoding="utf-8")
    return p


def test_case_needs_a_stated_purpose():
    with pytest.raises(CaseError):
        Case("X-1", "someone", "")


def test_load_case_refuses_a_file_without_a_purpose(tmp_path):
    p = write_case(tmp_path, {"case_id": "X-1", "subject": "someone"})
    with pytest.raises(CaseError) as e:
        load_case(p)
    assert "purpose" in str(e.value)


def test_load_case_accepts_a_complete_file(tmp_path):
    case = load_case(write_case(tmp_path, CASE))
    assert case.case_id == "DEMO-0001"
    assert case.purpose


def test_audit_line_carries_the_purpose():
    case = Case("X-1", "someone", "fraud review")
    line = case.audit_line("dns", "dns-resolver", "ok", "2026-12-03T10:00:00+00:00", "abc")
    assert line["purpose"] == "fraud review"
    assert line["case_id"] == "X-1"


def test_audit_log_appends_one_line_per_query(tmp_path):
    audit = AuditLog(tmp_path / "audit.jsonl")
    case = Case("X-1", "someone", "fraud review")
    audit.record(case, "dns", "dns-resolver", "ok", "t1", "h1")
    audit.record(case, "hibp", "api.example", "error", "t2", "")
    lines = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert len(lines) == 2
    assert all(l["purpose"] == "fraud review" for l in lines)


def test_an_ok_finding_must_carry_its_source():
    with pytest.raises(EvidenceError):
        make_finding("dns", "ok", "a claim", "", "copy", "2026-12-03T10:00:00+00:00")


def test_the_hash_is_computed_from_the_copy_never_supplied():
    f = make_finding("dns", "ok", "a claim", "https://example.test", "what was seen", "t")
    assert f.evidence.sha256 == sha256_of("what was seen")
    with pytest.raises(EvidenceError):
        Evidence("https://example.test", "what was seen", "t", "0" * 64)


def test_a_saved_copy_that_does_not_match_its_hash_is_refused():
    with pytest.raises(EvidenceError):
        Evidence("https://example.test", "original", "2026-12-03T10:00:00+00:00", sha256_of("altered"))


def test_a_refused_tool_still_produces_a_finding_without_evidence():
    f = make_finding("person", "refused", "refused by policy", "whitepages.com", "", "t")
    assert f.evidence is None
    assert f.status == "refused"
    with pytest.raises(EvidenceError):
        Finding("dns", "banana", "claim", None)


def test_saved_copies_are_written_per_case_and_hash_named(tmp_path):
    store = EvidenceStore(tmp_path / "evidence")
    audit = AuditLog(tmp_path / "audit.jsonl")
    case = Case("X-1", "someone", "fraud review")
    f = make_finding("dns", "ok", "claim", "dns-resolver", "copy", "2026-12-03T10:00:00+00:00")
    record = {"findings": []}
    path = store.write(case, 1, f)
    assert path and (store.root / path).exists()
    assert "dns" in path and f.evidence.sha256[:12] in path
    from osint_agent.casefile import save_case
    saved = save_case(case, [f], store, audit, "2026-12-03T10:00:00+00:00")
    assert saved["purpose"] == "fraud review"
    assert saved["findings"][0]["evidence"]["sha256"] == f.evidence.sha256
    assert saved["findings"][0]["saved_copy_path"]
    written = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert len(written) == 1
