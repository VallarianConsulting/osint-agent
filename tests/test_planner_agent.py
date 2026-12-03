import json

import pytest

from osint_agent.agent import CaseRun
from osint_agent.clock import RateLimiter
from osint_agent.models import Case
from osint_agent.planner import MockPlanner, OpenAICompatiblePlanner
from osint_agent.tools.base import Registry, Tool
from tests.fakes import FakeFetcher, clock, settings


class RecordingTool(Tool):
    name = "dns"
    source = "allowed.example"

    def __init__(self):
        self.ran = []

    def run(self, ctx):
        self.ran.append(ctx.target)
        from osint_agent.models import make_finding
        return make_finding(self.name, "ok", "queried", self.source, "copy", ctx.clock.now().isoformat())


CASE = Case("DEMO-1", "A fictional subject", "Verify a stated business domain for a claim.")


def test_planner_needs_the_endpoint_from_the_environment_not_from_code():
    with pytest.raises(ValueError):
        OpenAICompatiblePlanner(FakeFetcher(), settings(model={"base_url": "", "api_key": "k", "model": "m"}))


def test_the_request_is_built_from_env_config_only():
    fake = FakeFetcher({})
    p = OpenAICompatiblePlanner(fake, settings(model={"base_url": "https://example.internal/v1", "api_key": "k", "model": "m"}))
    fake.responses["https://example.internal/v1/chat/completions"] = {
        "status": 200, "body": json.dumps({"choices": [{"message": {"content": json.dumps({"plan": [{"tool": "dns", "reason": "check the domain"}]})}}]})}
    p.plan(CASE, "example.test", ["dns"])
    call = fake.calls[0]
    assert call["url"] == "https://example.internal/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer k"
    assert call["timeout"] == settings().timeout_seconds


def test_a_model_naming_a_tool_that_does_not_exist_is_recorded_not_run():
    fake = FakeFetcher({"https://example.internal/v1/chat/completions": {
        "status": 200, "body": json.dumps({"choices": [{"message": {"content": json.dumps({"plan": [{"tool": "dns", "reason": "ok"}, {"tool": "made_up", "reason": "invented"}]})}}]})}})
    p = OpenAICompatiblePlanner(fake, settings(model={"base_url": "https://example.internal/v1", "api_key": "k", "model": "m"}))
    steps = p.plan(CASE, "example.test", ["dns"])
    assert [s.tool for s in steps] == ["dns"]
    assert p.dropped == ["made_up"]


def test_a_non_200_planner_response_is_a_clear_error():
    p = OpenAICompatiblePlanner(FakeFetcher({"https://example.internal/v1/chat/completions": {"status": 503, "body": "down"}}),
                                settings(model={"base_url": "https://example.internal/v1", "api_key": "k", "model": "m"}))
    with pytest.raises(ValueError):
        p.plan(CASE, "example.test", ["dns"])


def test_the_agent_runs_only_what_the_plan_names():
    tool = RecordingTool()
    other = type("Other", (Tool,), {"name": "hibp", "source": "allowed.example", "run": lambda self, ctx: (_ for _ in ()).throw(AssertionError("should not run"))})()
    run = CaseRun(Registry([tool, other]), MockPlanner([tool.name]), clock(), RateLimiter(clock(), 5, 60), settings())
    steps, findings = run.run(CASE, "example.test")
    assert [s.tool for s in steps] == ["dns"]
    assert len(findings) == 1 and findings[0].status == "ok"
    assert tool.ran == ["example.test"]


def test_an_unknown_tool_name_from_the_planner_does_not_stop_the_case():
    tool = RecordingTool()
    p = type("P", (), {"plan": lambda self, case, target, available: [type("S", (), {"tool": "made_up", "reason": "invented"})(), type("S2", (), {"tool": "dns", "reason": "ok"})]})()
    run = CaseRun(Registry([tool]), p, clock(), RateLimiter(clock(), 5, 60), settings())
    steps, findings = run.run(CASE, "example.test")
    assert findings[0].status == "skipped"
    assert "unknown tool" in findings[0].claim
    assert findings[1].status == "ok"
