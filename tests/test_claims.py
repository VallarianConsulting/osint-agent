from osint_agent import claims
from osint_agent.models import Evidence, Finding, sha256_of

NOT_READ, NO_MATCH = claims.NOT_READ, claims.REFUSED
TIME = "2026-12-04T10:00:00+00:00"


def ok_finding(claim="the domain answers with the stated range"):
    copy = "record: demo.example -> 203.0.113.7"
    return Finding("dns", "ok", claim, TIME, Evidence("https://demo.example/record", copy, TIME, sha256_of(copy)))


def test_with_no_judgement_layer_nothing_is_invented():
    code, out, facts = claims.build_claims([ok_finding()], None)
    assert code == NOT_READ and not out
    assert facts[0][0] == NOT_READ and "nothing is invented in their place" in facts[0][1]


def test_a_claim_that_names_no_evidence_is_refused_and_named():
    src = lambda findings, refs: [{"text": "the subject is a shell company", "evidence_ref": ""}]
    code, out, facts = claims.build_claims([ok_finding()], src)
    assert code == NO_MATCH and facts[0][0] == NO_MATCH
    assert "shell company" in facts[0][1] and "none was named" in facts[0][1]
    assert not out, "a refused claim does not become a line in the report"


def test_a_claim_citing_a_ref_the_index_does_not_contain_is_refused():
    src = lambda findings, refs: [{"text": "the domain answers as stated", "evidence_ref": "E7"}]
    code, out, facts = claims.build_claims([ok_finding()], src)
    assert code == NO_MATCH and "E7" in facts[0][1] and "not in the evidence index" in facts[0][1]
    assert "E1" in facts[0][1], "the line names what the index does hold, so the gap is visible"


def test_a_claim_that_is_not_a_record_is_reported_as_unread_not_skipped():
    src = lambda findings, refs: ["the subject looks dormant"]
    code, out, facts = claims.build_claims([ok_finding()], src)
    assert code == NOT_READ and "it is a str" in facts[0][1] and facts[0][0] == NOT_READ and not out


def test_a_judgement_layer_that_returns_nothing_is_an_absence_not_a_pass():
    src = lambda findings, refs: []
    code, out, facts = claims.build_claims([ok_finding()], src)
    assert code == NO_MATCH and not out and "the judgement layer returned none" in facts[0][1]


def test_control_a_claim_that_cites_real_evidence_is_accepted():
    src = lambda findings, refs: [{"text": "the domain answers as recorded", "evidence_ref": refs[0]}]
    code, out, facts = claims.build_claims([ok_finding()], src)
    assert code == 0 and len(out) == 1 and out[0].evidence_ref == "E1"
    assert "is a record in the index" in facts[0][1]


def test_the_offline_stand_in_claims_only_what_a_finding_itself_recorded():
    f = ok_finding("the domain answers with the stated range")
    out = claims.recorded_claims([f], ["E1"])
    assert len(out) == 1 and out[0]["evidence_ref"] == "E1" and out[0]["text"] == f.claim
    code, rendered, facts = claims.build_claims([f], claims.recorded_claims)
    assert code == 0 and rendered
    assert "stand-in" in claims.recorded_claims.__doc__, "the stub names itself as a stub"


def test_a_fact_is_always_a_code_and_a_line():
    for facts in (claims.build_claims([ok_finding()], None)[2],
                  claims.build_claims([ok_finding()], lambda f, r: [{"text": "x", "evidence_ref": ""}])[2]):
        for code, line in facts:
            assert code in claims.CODE_NAME and line and "looked for" in line
