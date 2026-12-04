import json
from datetime import datetime, timezone

from osint_agent.agent import CaseRun
from osint_agent.clock import RateLimiter, FixedClock
from osint_agent.models import Case, make_finding
from osint_agent.planner import MockPlanner
from osint_agent.settings import Settings
from osint_agent.tools.base import Registry, RunContext, Tool, classify_target


def ctx(target, target_type):
    c = FixedClock(datetime.fromisoformat("2026-12-03T10:00:00+00:00"))
    return RunContext(case=Case("X-1", "someone", "fraud review"), target=target, target_type=target_type,
                      settings=Settings(), clock=c, limiter=RateLimiter(c, 5, 60))


class DomainOnly(Tool):
    name = "whois"
    source = "whois-port-43"
    accepts = ("domain",)

    def run(self, ctx_):
        return make_finding(self.name, "ok", "read the registration", self.source, "copy", ctx_.clock.now().isoformat())


class EmailOnly(Tool):
    name = "hibp"
    source = "api.example.test"
    accepts = ("email",)

    def run(self, ctx_):
        return make_finding(self.name, "ok", "read the breach record", self.source, "copy", ctx_.clock.now().isoformat())


class HandleOnly(Tool):
    name = "username"
    source = "sherlock"
    accepts = ("handle",)

    def run(self, ctx_):
        return make_finding(self.name, "ok", "searched the handle", self.source, "copy", ctx_.clock.now().isoformat())


def test_target_type_is_classified_by_a_stated_rule_not_a_guess():
    assert classify_target("demo.example") == "domain"
    assert classify_target("someone@example.test") == "email"
    assert classify_target("someone") == "handle"
    # A handle that looks like a domain is read as a domain by the stated rule; when a
    # caller knows better it says so, and the explicit kind wins. That is what --target-type is for.
    assert classify_target("fictional.handle") == "domain"
    c = ctx("fictional.handle", "handle")
    assert c.target_type == "handle"


def test_a_tool_is_skipped_when_the_target_is_not_the_kind_it_accepts():
    findings = Registry([DomainOnly(), EmailOnly(), HandleOnly()]).run_all(ctx("someone@example.test", "email"))
    assert findings[0].status == "skipped"
    assert "does not accept" in findings[0].claim
    assert findings[1].status == "ok"  # the tool that does accept this kind still runs
    assert findings[2].status == "skipped"


def test_the_planner_is_only_offered_tools_that_accept_the_target():
    c = FixedClock(datetime.fromisoformat("2026-12-03T10:00:00+00:00"))
    run = CaseRun(Registry([DomainOnly(), HandleOnly()]), MockPlanner(), c, RateLimiter(c, 5, 60), Settings())
    steps, findings = run.run(Case("X-1", "someone", "fraud review"), "demo.example")
    assert [s.tool for s in steps] == ["whois"]            # the handle tool was never offered
    assert findings[0].status == "ok"


def test_the_registry_still_refuses_a_tool_the_planner_named_anyway():
    c = FixedClock(datetime.fromisoformat("2026-12-03T10:00:00+00:00"))

    class AnyPlanner:
        def plan(self, case, target, available):
            return [type("S", (), {"tool": "username", "reason": "invented"})()]

    run = CaseRun(Registry([DomainOnly(), HandleOnly()]), AnyPlanner(), c, RateLimiter(c, 5, 60), Settings())
    _, findings = run.run(Case("X-1", "someone", "fraud review"), "demo.example")
    assert findings[0].status == "skipped"
    assert "does not accept" in findings[0].claim


def test_the_cli_honours_a_stated_kind(tmp_path):
    from osint_agent.cli import main
    case = tmp_path / "case.json"
    case.write_text(json.dumps({"case_id": "DEMO-2", "subject": "someone", "purpose": "fraud review"}), encoding="utf-8")
    out = tmp_path / "report.md"
    rc = main(["--case", str(case), "--target", "fictional.handle", "--target-type", "handle",
               "--offline", "--out", str(out), "--evidence-dir", str(tmp_path / "ev"),
               "--audit-log", str(tmp_path / "audit.jsonl")])
    assert rc == 2, "the run looked and had nothing to claim; that is what the exit says"
    text = out.read_text(encoding="utf-8")
    # A stated handle means the domain tools are not offered; the handle tool is.
    assert "dns" not in text
    assert "person" in text
