import json
from pathlib import Path

from osint_agent.cli import main

CASE = {"case_id": "DEMO-0001", "subject": "A fictional subject, demo.example",
        "purpose": "Verify the stated business domain and public web presence for an insurance claim."}


def write_case(tmp_path):
    p = tmp_path / "case.json"
    p.write_text(json.dumps(CASE), encoding="utf-8")
    return p


def test_offline_run_produces_a_report_without_touching_the_network(tmp_path, capsys):
    code = main(["--case", str(write_case(tmp_path)), "--target", "demo.example",
                 "--out", str(tmp_path / "report.md"), "--evidence-dir", str(tmp_path / "ev"),
                 "--audit-log", str(tmp_path / "audit.jsonl"), "--offline"])
    # The mocks in this path hold nothing, so the run reports that as an absence and exits 2.
    assert code == 2
    out = capsys.readouterr().out
    assert "[claim] NO MATCH" in out and "the judgement layer returned none" in out
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "Case DEMO-0001" in report
    assert CASE["purpose"] in report
    assert "## Evidence index" in report


def test_a_case_without_a_purpose_is_refused_before_anything_runs(tmp_path, capsys):
    p = tmp_path / "case.json"
    p.write_text(json.dumps({"case_id": "X", "subject": "someone"}), encoding="utf-8")
    assert main(["--case", str(p), "--target", "demo.example", "--offline"]) == 2
    assert "purpose" in capsys.readouterr().err


def test_no_planner_config_is_said_clearly(tmp_path, monkeypatch, capsys):
    case = write_case(tmp_path)
    for key in ("OPENAI_BASE_URL", "OPENAI_API_KEY", "OPENAI_MODEL"):
        monkeypatch.delenv(key, raising=False)
    assert main(["--case", str(case), "--target", "demo.example"]) == 2
    err = capsys.readouterr().err
    assert "OPENAI_BASE_URL" in err
