import json

import osint_agent.cli as cli
from osint_agent import outcomes
from osint_agent.cli import main

CASE = {"case_id": "EXIT-0001", "subject": "A fictional subject, demo.example",
        "purpose": "Check the stated business domain for an insurance claim."}
NOT_READ, NO_MATCH, OK = outcomes.NOT_READ, outcomes.REFUSED, outcomes.CONFIRMED


def args(tmp_path):
    p = tmp_path / "case.json"
    p.write_text(json.dumps(CASE), encoding="utf-8")
    return ["--case", str(p), "--target", "demo.example", "--out", str(tmp_path / "report.md"),
            "--evidence-dir", str(tmp_path / "ev"), "--audit-log", str(tmp_path / "audit.jsonl"), "--offline"]


def test_a_tool_that_could_not_be_read_sets_the_exit_and_is_printed_as_a_fact(tmp_path, monkeypatch, capsys):
    class Broken:
        def exchange(self, payload):
            raise OSError("connection refused")

    monkeypatch.setattr(cli, "_NullTransport", Broken)
    code = main(args(tmp_path))
    out = capsys.readouterr().out
    assert code == NOT_READ, "the run could not look, so that is the weakest fact"
    assert "[tool] NOT READ" in out and "connection refused" in out


def test_a_refused_lookup_and_an_absence_are_different_facts_and_the_exit_is_the_weaker_one(tmp_path, capsys):
    code = main(args(tmp_path))
    out = capsys.readouterr().out
    assert code == NO_MATCH, "the target is not the kind the offered tool looks at: looked, refused"
    assert "[tool] NO MATCH" in out, "the skipped tool is named as what did not happen, not hidden"


def test_the_mapping_is_stated_and_a_status_outside_it_is_an_absence():
    assert outcomes.STATUS_TO_CODE["error"] == NOT_READ
    assert outcomes.STATUS_TO_CODE["rate_limited"] == NOT_READ, "we could not look, so this is not a verdict about data"
    assert outcomes.STATUS_TO_CODE["no_match"] == NO_MATCH
    assert outcomes.weakest([OK, NO_MATCH, NOT_READ]) == NOT_READ
    assert outcomes.weakest([OK, NO_MATCH]) == NO_MATCH
    assert outcomes.weakest([OK]) == OK
    fake = type("F", (), {"tool": "dns", "status": "maybe", "claim": "x"})()
    code, line = outcomes.tool_fact(fake)
    assert code == NOT_READ and "maybe" in line


def test_the_cli_prints_each_fact_as_a_code_and_a_line_and_exits_with_the_weakest(tmp_path, capsys):
    code = main(args(tmp_path))
    out = capsys.readouterr().out
    lines = [l for l in out.splitlines() if l.startswith("[tool]")]
    assert lines, "the run prints what it knows before it writes the report"
    # "NO MATCH" is two words, so the code is read from the prefix, not from a token.
    codes = []
    for l in lines:
        hit = [c for c, name in outcomes.CODE_NAME.items() if l.startswith(f"[tool] {name} ")]
        assert hit, f"the line does not start with a code: {l!r}"
        codes.append(hit[0])
    assert codes, "the run prints what it knows before it writes the report"
    assert code == outcomes.weakest(codes), "the exit is the weakest fact the CLI printed, not the last one"
