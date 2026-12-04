import json

import osint_agent.cli as cli
from osint_agent.cli import main
from osint_agent.providers import MockPersonProvider, PersonRecord

CASE = {"case_id": "CLI-0001", "subject": "A fictional subject, demo.example",
        "purpose": "Check the stated business domain for an insurance claim."}
NOT_READ, NO_MATCH = 3, 2
TIME = "2026-12-04T10:00:00+00:00"


def case_file(tmp_path):
    p = tmp_path / "case.json"
    p.write_text(json.dumps(CASE), encoding="utf-8")
    return p


def args(tmp_path):
    return ["--case", str(case_file(tmp_path)), "--target", "fictional.handle",
            "--out", str(tmp_path / "report.md"), "--evidence-dir", str(tmp_path / "ev"),
            "--audit-log", str(tmp_path / "audit.jsonl"), "--offline"]


def test_a_case_file_that_cannot_be_read_exits_with_that_fact(tmp_path, capsys):
    p = tmp_path / "case.json"
    p.write_text("{ not json", encoding="utf-8")
    code = main(["--case", str(p), "--target", "fictional.handle", "--offline"])
    assert code == NOT_READ, "we could not look, so nothing is claimed about the case"
    assert "could not be read" in capsys.readouterr().err


def test_a_refused_claim_in_a_real_run_is_not_rendered_and_changes_the_exit(tmp_path, capsys):
    src = lambda findings, refs: [{"text": "the subject is a shell company", "evidence_ref": ""}]
    code = main(args(tmp_path) + ["--target-type", "handle"], claims_source=src)
    out = capsys.readouterr()
    assert code == NO_MATCH
    assert "[claim] NO MATCH" in out.out and "shell company" in out.out
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "shell company" not in report, "a refused conclusion does not become a line in the report"
    assert "No conclusions" in report


def test_control_a_run_that_has_evidence_and_a_cited_claim_exits_zero(tmp_path, monkeypatch, capsys):
    class FixtureProvider(MockPersonProvider):
        def __init__(self, records=None):
            super().__init__([PersonRecord("fictional.handle", "address", "Somewhere, Testville",
                                           "mock-licensed-provider/rec-1", TIME)])

    monkeypatch.setattr(cli, "MockPersonProvider", FixtureProvider)
    src = lambda findings, refs: [{"text": "the recorded address is as filed", "evidence_ref": refs[0]}]
    code = main(args(tmp_path) + ["--target-type", "handle"], claims_source=src)
    assert code == 0, "the claim cites a record that is really in the index"
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "the recorded address is as filed [E1]" in report
    assert "[claim] OK" in capsys.readouterr().out


def test_no_judgement_layer_is_said_as_an_absence_and_not_a_pass(tmp_path, capsys):
    code = main(args(tmp_path), claims_source=None)
    out = capsys.readouterr()
    assert code == NOT_READ and "[claim] NOT READ" in out.out and "no claims are generated" in out.out
