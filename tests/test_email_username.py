from osint_agent.models import Case
from osint_agent.subprocess import FakeRunner
from osint_agent.tools.base import Registry
from osint_agent.tools.email import HibpTool
from osint_agent.tools.username import UsernameTool
from tests.fakes import FakeFetcher, ctx, settings

# HIBP answers an address, so these tests use one; the kind rule is checked separately.
TARGET = "someone@example.test"
URL = "https://api.haveibeenpwned.com/api/v3/breachedaccount/someone@example.test?truncateResponse=false"


def test_a_missing_key_is_a_clear_skip_and_no_request_is_made():
    # The tool could not run: nothing was measured, so it is a skip, not a fault.
    fake = FakeFetcher()
    f = HibpTool(fake).run(ctx(settings_=settings(hibp_key=""), target=TARGET))
    assert f.status == "skipped"
    assert "no API key" in f.claim
    assert fake.calls == []  # nothing was queried


def test_key_and_headers_are_sent_and_the_answer_is_kept_verbatim():
    body = [{"Name": "TestBreach", "BreachDate": "2021-01-01"}]
    fake = FakeFetcher({URL: body})
    f = HibpTool(fake).run(ctx(settings_=settings(hibp_key="key"), target=TARGET))
    assert f.status == "ok"
    assert "TestBreach" in f.claim
    sent = fake.calls[0]
    assert sent["headers"]["hibp-api-key"] == "key"
    assert sent["timeout"] == settings().timeout_seconds
    assert "TestBreach" in f.evidence.saved_copy


def test_not_in_the_dataset_is_reported_as_that_not_as_a_failure():
    f = HibpTool(FakeFetcher({URL: {"status": 404, "body": "[]"}})).run(ctx(settings_=settings(hibp_key="key"), target=TARGET))
    assert f.status == "skipped"
    assert "not in the official breach dataset" in f.claim


def test_rate_limited_by_the_provider_is_an_error_not_a_silent_miss():
    # A provider refusing us is a measured answer, not a tool that could not run.
    f = HibpTool(FakeFetcher({URL: {"status": 429, "body": "slow down"}})).run(ctx(settings_=settings(hibp_key="key"), target=TARGET))
    assert f.status == "error"
    assert "429" in f.claim


def test_a_network_timeout_does_not_stop_the_case():
    registry = Registry([HibpTool(FakeFetcher(error=OSError("timed out"))),
                         UsernameTool(FakeRunner(available_binaries=["sherlock"], answers={"sherlock": "https://example.test/someone\n"}))])
    findings = registry.run_all(ctx(target=TARGET, settings_=settings(hibp_key="key")))
    assert findings[0].status == "error"      # the provider call failed
    assert findings[1].status == "skipped"    # a username search does not answer an address
    findings = registry.run_all(ctx(target="someone", settings_=settings(hibp_key="key")))
    assert findings[0].status == "skipped"    # HIBP answers an address, not a handle
    assert findings[1].status == "ok"         # the handle tool does


def test_missing_binary_is_reported_and_the_run_continues():
    f = UsernameTool(FakeRunner()).run(ctx(target="someone"))
    assert f.status == "skipped"
    assert "not installed" in f.claim
