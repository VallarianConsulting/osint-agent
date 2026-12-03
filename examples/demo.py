"""Run the whole package against stand-ins, with no network and no keys.

  python3 examples/demo.py

Every adapter here is the same interface a real one implements, so this is the real
report shape - only the answers are supplied."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from osint_agent.agent import CaseRun
from osint_agent.casefile import AuditLog, EvidenceStore
from osint_agent.clock import RateLimiter
from osint_agent.fakes import FakeFetcher, FakeTransport, dns_packet, fixed_clock
from osint_agent.models import Case
from osint_agent.providers import PersonRecord
from osint_agent.planner import MockPlanner
from osint_agent.providers import MockPersonProvider, MockSearchProvider
from osint_agent.report import render_case_report
from osint_agent.settings import load_settings
from osint_agent.subprocess import FakeRunner
from osint_agent.tools.base import Registry
from osint_agent.tools.email import HibpTool
from osint_agent.tools.infra import CertTransparencyTool, DnsTool, HttpHeaderTool, WhoisTool
from osint_agent.tools.person import PersonTool
from osint_agent.tools.username import UsernameTool
from osint_agent.tools.web import WebSearchTool

CASE = Case(
    case_id="DEMO-0001",
    subject="A fictional subject",
    purpose="Verify the stated business domain and public web presence for an insurance claim.",
)

clock = fixed_clock("2026-12-03T09:00:00+00:00")
cfg = load_settings({})
cfg.hibp_key = "demo-key"
audit = AuditLog("/tmp/demo-audit.jsonl")
store = EvidenceStore("/tmp/demo-evidence")

http = FakeFetcher({
    "https://crt.sh/?q=demo.example&output=json": [{"name_value": "demo.example"}, {"name_value": "*.demo.example"}],
    "https://demo.example/": {"status": 200, "headers": {"server": "nginx", "strict-transport-security": "max-age=63072000"}, "body": ""},
    "https://api.haveibeenpwned.com/api/v3/breachedaccount/demo@example.test?truncateResponse=false": [
        {"Name": "DemoBreach", "BreachDate": "2021-06-01"},
    ],
})

clock = fixed_clock("2026-12-03T09:05:00+00:00")
provider = MockPersonProvider([PersonRecord("A fictional subject", "address", "10 Example Street", "mock-licensed-provider/rec-1", "2026-12-03T09:05:00+00:00")])
person = PersonTool(provider, audit)

registry = Registry([DnsTool(FakeTransport(dns_packet(["198.51.100.7"]))), WhoisTool(FakeTransport(b"Domain Name: DEMO.EXAMPLE\nCreation Date: 2019-04-11T09:12:00Z\nRegistrar: Example Registrar, Inc.\n")), CertTransparencyTool(http), HttpHeaderTool(http), person])
run = CaseRun(registry, MockPlanner(), clock, RateLimiter(clock, cfg.max_calls_per_minute, cfg.window_seconds), cfg)
_, findings = run.run(CASE, "demo.example")

# A second pass on the same case, for the email address on the file.
clock = fixed_clock("2026-12-03T09:07:00+00:00")
run2 = CaseRun(Registry([HibpTool(http), WebSearchTool(MockSearchProvider([{"title": "A fictional subject - demo.example", "url": "https://demo.example/about"}])), UsernameTool(FakeRunner())]), MockPlanner(), clock, RateLimiter(clock, cfg.max_calls_per_minute, cfg.window_seconds), cfg)
_, more = run2.run(CASE, "demo@example.test")
findings.extend(more)

print(render_case_report(CASE, findings, [], store, audit, clock.now().isoformat()))
