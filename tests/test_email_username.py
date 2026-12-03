from osint_agent.models import Case
from osint_agent.subprocess import FakeRunner
from osint_agent.tools.base import Registry
from osint_agent.tools.email import HibpTool
from osint_agent.tools.username import UsernameTool
from tests.fakes import FakeFetcher, ctx, settings

URL = "https://api.haveibeenpwned.com/api/v3/breachedaccount/someone?truncateResponse=false"


def test_no_key_is_a_clear_error_and_no_request_is_made():
    fake = FakeFetcher()
    f = HibpTool(fake).run(ctx(settings_=settings(hibp_key="")))
    assert f.status == "error"
    assert "no API key" in f.claim
    assert fake.calls == []  # nothing was queried


def test_key_and_headers_are_sent_and_the_answer_is_kept_verbatim():
    body = [{"Name": "TestBreach", "BreachDate": "2021-01-01"}]
    fake = FakeFetcher({URL: body})
    f = HibpTool(fake).run(ctx(settings_=settings(hibp_key="key"), target="someone"))
    assert f.status == "ok"
    assert "TestBreach" in f.claim
    sent = fake.calls[0]
    assert sent["headers"]["hibp-api-key"] == "key"
    assert sent["timeout"] == settings().timeout_seconds
    assert "TestBreach" in f.evidence.saved_copy


def test_not_in_the_dataset_is_reported_as_that_not_as_a_failure():
    f = HibpTool(FakeFetcher({URL: {"status": 404, "body": "[]"}})).run(ctx(settings_=settings(hibp_key="key"), target="someone"))
    assert f.status == "skipped"
    assert "not in the official breach dataset" in f.claim


def test_rate_limited_by_the_provider_is_an_error_not_a_silent_miss():
    f = HibpTool(FakeFetcher({URL: {"status": 429, "body": "slow down"}})).run(ctx(settings_=settings(hibp_key="key"), target="someone"))
    assert f.status == "error"
    assert "429" in f.claim


def test_a_network_timeout_does_not_stop_the_case():
    registry = Registry([HibpTool(FakeFetcher(error=OSError("timed out"))),
                         UsernameTool(FakeRunner(available_binaries=["sherlock"], answers={"sherlock": "https://example.test/someone\n"}))])
    findings = registry.run_all(ctx(target="someone"))
    assert findings[0].status == "error"
    assert findings[1].status == "ok"


def test_missing_binary_is_reported_and_the_run_continues():
    f = UsernameTool(FakeRunner()).run(ctx(target="someone"))
    assert f.status == "skipped"
    assert "not installed" in f.claim


def test_username_output_is_counted_and_kept():
    runner = FakeRunner(available_binaries=["sherlock"], answers={"sherlock": "someone: https://example.test/someone\nnoise line\n"})
    f = UsernameTool(runner).run(ctx(target="someone"))
    assert f.status == "ok"
    assert "1 page" in f.claim
    assert f.evidence.saved_copy == runner.answers["sherlock"]


def test_nonzero_exit_is_an_error():
    runner = type("R", (FakeRunner,), {"run": lambda self, argv, timeout: type("C", (), {"argv": argv, "exit_code": 1, "stdout": "", "stderr": "boom"})()})()
    runner.available = lambda b: True
    f = UsernameTool(runner).run(ctx(target="someone"))
    assert f.status == "error"
    assert "exited 1" in f.claim
