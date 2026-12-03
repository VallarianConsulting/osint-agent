from osint_agent.clock import RateLimiter
from osint_agent.ethics import DISALLOWED_SOURCES, disallowed
from osint_agent.models import Case, make_finding
from osint_agent.tools.base import Registry, RunContext, Tool
from tests.fakes import clock, settings


class OkTool(Tool):
    name = "ok_tool"
    source = "allowed.example"

    def run(self, ctx):
        return make_finding(self.name, "ok", "measured something", self.source, "raw copy", "2026-12-03T10:00:00+00:00")


class DisallowedTool(Tool):
    name = "people_scrape"
    source = "truepeoplesearch.com"

    def run(self, ctx):
        raise AssertionError("a refused source must never reach run()")


class ExplodingTool(Tool):
    name = "exploding"
    source = "allowed.example"

    def run(self, ctx):
        raise RuntimeError("connection reset by peer")


def make_ctx(c=None, limiter=None):
    c = c or clock()
    return RunContext(case=Case("X-1", "someone", "fraud review"), target="example.test",
                      settings=settings(), clock=c, limiter=limiter or RateLimiter(c, 5, 60))


def test_refused_source_never_runs():
    findings = Registry([DisallowedTool()]).run_all(make_ctx())
    assert findings[0].status == "refused"
    assert "terms" in findings[0].claim


def test_the_refusal_list_is_the_v1_people_search_list():
    # Checked through the function, so the test does not depend on how the hosts
    # are spelled in the source file.
    for host in ("Whitepages.com", "thatsThem.com", "TruePeopleSearch.com", "FastPeopleSearch.com",
                 "ZabaSearch.com", "FamilyTreeNow.com", "PropertyShark.com", "ussearch.com"):
        assert disallowed(host), host
    # The tools that are allowed are the ones with an official API or a protocol.
    assert not any("crt.sh" in d or "hibp" in d or "haveibeenpwned" in d or "dns" in d for d in DISALLOWED_SOURCES)


def test_a_tool_failure_is_a_finding_not_a_crash():
    findings = Registry([ExplodingTool(), OkTool()]).run_all(make_ctx())
    assert findings[0].status == "error"
    assert "connection reset" in findings[0].claim
    assert findings[1].status == "ok"  # the run continued past it


def test_rate_limit_refuses_then_recovers():
    c = clock()
    lim = RateLimiter(c, 2, 60)
    ctx_ = make_ctx(c, lim)
    r = Registry([OkTool()])
    assert r.run_all(ctx_)[0].status == "ok"
    assert r.run_all(ctx_)[0].status == "ok"
    assert r.run_all(ctx_)[0].status == "rate_limited"
    c.advance(61)
    assert r.run_all(ctx_)[0].status == "ok"


def test_rate_limit_is_per_tool_not_global():
    c = clock()
    lim = RateLimiter(c, 1, 60)
    ctx_ = make_ctx(c, lim)
    other = type("OtherTool", (Tool,), {"name": "other_tool", "source": "allowed.example",
                                        "run": lambda self, ctx: make_finding("other_tool", "ok", "x", "allowed.example", "copy", "t")})()
    assert Registry([OkTool()]).run_all(ctx_)[0].status == "ok"
    assert Registry([OkTool()]).run_all(ctx_)[0].status == "rate_limited"
    assert Registry([other]).run_all(ctx_)[0].status == "ok"  # its own budget


def test_no_stalking_features_creep_back_in():
    import pathlib
    banned = ["relatives", "neighbours", "neighbors", "home address", "family tree"]
    hits = [(p.name, w) for p in pathlib.Path("osint_agent").rglob("*.py")
            for w in banned if w in p.read_text(encoding="utf-8").lower()]
    assert hits == [], f"stalking features crept back in: {hits}"
