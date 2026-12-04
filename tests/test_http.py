import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from osint_agent.http import DEFAULT_USER_AGENT, UrllibFetcher
from osint_agent.models import Case
from osint_agent.planner import OpenAICompatiblePlanner
from tests.fakes import FakeFetcher, settings

URL = "https://example.test/ping"


def test_a_request_always_carries_a_user_agent():
    # Cloudflare rejects urllib's default, so the interface applies one, not the caller.
    fake = FakeFetcher({URL: {"status": 200, "body": "ok"}})
    r = fake.fetch(URL)
    assert fake.calls[0]["headers"]["User-Agent"] == DEFAULT_USER_AGENT
    assert r.status == 200


def test_a_caller_can_still_override_it():
    fake = FakeFetcher({URL: {"status": 200, "body": "ok"}})
    fake.fetch(URL, headers={"User-Agent": "case-tool/1.0"})
    assert fake.calls[0]["headers"]["User-Agent"] == "case-tool/1.0"


def test_post_sends_the_body_as_the_request():
    fake = FakeFetcher({URL: {"status": 200, "body": "{\"ok\": true}"}})
    fake.post(URL, json.dumps({"model": "m", "messages": []}))
    call = fake.calls[0]
    assert call["method"] == "POST"
    assert json.loads(call["body"]) == {"model": "m", "messages": []}
    assert call["headers"]["Content-Type"] == "application/json"
    assert call["headers"]["User-Agent"] == DEFAULT_USER_AGENT


def test_the_planner_posts_its_request_and_sends_the_body():
    fake = FakeFetcher({"https://example.internal/v1/chat/completions": {
        "status": 200,
        "body": json.dumps({"choices": [{"message": {"content": json.dumps({"plan": [{"tool": "dns", "reason": "check it"}]})}}]}),
    }})
    p = OpenAICompatiblePlanner(fake, settings(model={"base_url": "https://example.internal/v1", "api_key": "k", "model": "m"}))
    steps = p.plan(Case("X-1", "someone", "fraud review"), "example.test", ["dns"])
    assert [s.tool for s in steps] == ["dns"]
    call = fake.calls[0]
    assert call["method"] == "POST", "a GET to the completions endpoint is what produced the 404 in a live run"
    sent = json.loads(call["body"])
    assert sent["model"] == "m"
    assert len(sent["messages"]) == 2
    assert call["headers"]["Authorization"] == "Bearer k"


def test_the_package_runs_as_a_program(tmp_path):
    case = tmp_path / "case.json"
    case.write_text(json.dumps({"case_id": "DEMO-1", "subject": "someone", "purpose": "fraud review"}), encoding="utf-8")
    root = Path(__file__).resolve().parent.parent
    out = tmp_path / "report.md"
    p = subprocess.run([sys.executable, "-m", "osint_agent", "--case", str(case), "--target", "example.com",
                        "--offline", "--out", str(out), "--evidence-dir", str(tmp_path / "ev"),
                        "--audit-log", str(tmp_path / "audit.jsonl")], cwd=str(root), capture_output=True, text=True, timeout=60)
    # Empty mocks retrieve nothing, so there is nothing to claim: the honest exit is 2, and the run says why.
    assert p.returncode == 2, p.stdout + p.stderr
    assert "[claim] NO MATCH" in p.stdout and "the judgement layer returned none" in p.stdout
    assert out.exists()
    assert "Case DEMO-1" in out.read_text(encoding="utf-8")


LIVE = os.environ.get("OSINT_LIVE_TEST")


@pytest.mark.skipif(not LIVE, reason="opt-in live test: set OSINT_LIVE_TEST=1 to make a real call")
def test_live_smoke_against_example_com_with_the_real_fetcher():
    r = UrllibFetcher().fetch("https://example.com/")
    assert r.status == 200, f"live fetch returned {r.status}"
    assert "example domain" in r.body.lower()


def test_the_real_fetcher_builds_its_headers_with_the_agent():
    # No network here: this checks the code path the live call below uses.
    f = UrllibFetcher("case-tool/1.0")
    assert f.headers() == {"User-Agent": "case-tool/1.0"}
    assert f.headers({"hibp-api-key": "k"})["User-Agent"] == "case-tool/1.0"
