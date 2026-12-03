from osint_agent.models import Case
from osint_agent.tools.base import Registry, RunContext
from osint_agent.tools.infra import CertTransparencyTool, DnsTool, HttpHeaderTool, WhoisTool
from tests.fakes import FakeFetcher, FakeTransport, clock, dns_packet, settings


def ctx(limiter=None):
    from osint_agent.clock import RateLimiter
    c = clock()
    return RunContext(case=Case("X-1", "someone", "fraud review"), target="example.test",
                      settings=settings(), clock=c, limiter=limiter or RateLimiter(c, 5, 60))


def test_dns_claim_comes_from_the_answer_and_the_copy_is_kept():
    t = FakeTransport(dns_packet(["93.184.216.34"]))
    f = DnsTool(t).run(ctx())
    assert f.status == "ok"
    assert "93.184.216.34" in f.claim
    assert f.evidence.sha256 and b"example" in t.payloads[0] and b"test" in t.payloads[0]


def test_dns_with_no_answer_is_reported_as_nothing_not_as_a_fact():
    f = DnsTool(FakeTransport(dns_packet([]))).run(ctx())
    assert f.status == "skipped"
    assert "no A record" in f.claim


def test_a_dns_failure_does_not_take_the_run_down():
    t = FakeTransport(error=OSError("dns 1.1.1.1: timed out"))
    registry = Registry([DnsTool(t), WhoisTool(FakeTransport(b"Creation Date: 2020-01-01T00:00:00Z\nRegistrar: Example Registrar, Inc.\n"))])
    findings = registry.run_all(ctx())
    assert findings[0].status == "error"
    assert findings[1].status == "ok"  # the case continued


def test_whois_reads_the_registration_fields():
    raw = "Domain Name: EXAMPLE.TEST\nCreation Date: 2020-01-01T00:00:00Z\nRegistrar: Example Registrar, Inc.\n"
    f = WhoisTool(FakeTransport(raw.encode())).run(ctx())
    assert f.status == "ok"
    assert "2020-01-01" in f.claim
    assert f.evidence.saved_copy == raw


def test_whois_without_readable_fields_is_not_invented():
    f = WhoisTool(FakeTransport(b"no record found")).run(ctx())
    assert f.status == "skipped"


def test_cert_transparency_counts_names_and_keeps_the_response():
    body = [{"name_value": "example.test"}, {"name_value": "*.example.test"}]
    f = CertTransparencyTool(FakeFetcher({"https://crt.sh/?q=example.test&output=json": body})).run(ctx())
    assert f.status == "ok"
    assert "2 distinct name entries" in f.claim


def test_cert_transparency_non_json_is_an_error_not_a_crash():
    f = CertTransparencyTool(FakeFetcher({"https://crt.sh/?q=example.test&output=json": "<html>not json</html>"})).run(ctx())
    assert f.status == "error"


def test_headers_are_reported_and_an_empty_200_is_not_a_finding():
    f = HttpHeaderTool(FakeFetcher({"https://example.test/": {"status": 200, "headers": {"strict-transport-security": "max-age=63072000"}, "body": ""}})).run(ctx())
    assert f.status == "ok"
    assert "strict-transport-security" in f.claim
    f2 = HttpHeaderTool(FakeFetcher({"https://example.test/": {"status": 200, "headers": {"x-powered-by": "x"}, "body": ""}})).run(ctx())
    assert f2.status == "ok"
    f3 = HttpHeaderTool(FakeFetcher({})).run(ctx())  # unknown URL -> 404
    assert f3.status == "ok" and "404" in f3.claim
