"""CLI first. The GUI is optional; this package does not need one.

  python -m osint_agent --case case.json --target example.com --out report.md
  python -m osint_agent --case case.json --target demo.example --offline

`--offline` runs the shipped mock planner and mock providers: no network, no keys,
same shapes the real adapters produce. It is what makes a demo reproducible.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from .agent import CaseRun
from .casefile import AuditLog, EvidenceStore, load_case
from .clock import SystemClock
from .http import UrllibFetcher
from .models import CaseError
from .net import TcpTransport, UdpTransport
from .planner import MockPlanner, OpenAICompatiblePlanner
from .providers import MockPersonProvider, MockSearchProvider
from .report import render_case_report
from .settings import load_settings
from .subprocess import SystemRunner
from .tools.base import Registry, TARGET_KINDS
from .tools.email import HibpTool
from .tools.infra import CertTransparencyTool, DnsTool, HttpHeaderTool, WhoisTool
from .tools.person import PersonTool
from .tools.username import UsernameTool
from .tools.web import WebSearchTool


def default_registry(settings, http, audit) -> Registry:
    return Registry([
        DnsTool(UdpTransport("1.1.1.1", timeout=settings.timeout_seconds)),
        WhoisTool(TcpTransport("whois.iana.org", timeout=settings.timeout_seconds)),
        CertTransparencyTool(http),
        HttpHeaderTool(http),
        HibpTool(http),
        WebSearchTool(MockSearchProvider([], base_url="")),   # replace with your provider
        PersonTool(MockPersonProvider([]), audit),            # replace with your licensed provider
        UsernameTool(SystemRunner(), binary="sherlock"),
    ])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="osint-agent", description="Cited OSINT case report.")
    ap.add_argument("--case", required=True, help="case file (JSON: case_id, subject, purpose)")
    ap.add_argument("--target", required=True, help="the handle, domain or address to look up")
    ap.add_argument("--out", default="report.md")
    ap.add_argument("--evidence-dir", default="evidence")
    ap.add_argument("--audit-log", default="audit.jsonl")
    ap.add_argument("--offline", action="store_true", help="mock planner and providers, no network")
    ap.add_argument("--target-type", default="", choices=list(TARGET_KINDS),
                      help="state the kind of target; by default it is read from the shape of the target")
    args = ap.parse_args(argv)

    try:
        case = load_case(args.case)
    except CaseError as e:
        print(f"case file rejected: {e}", file=sys.stderr)
        return 2

    settings = load_settings()
    for w in settings.warnings:
        print(f"config: {w}", file=sys.stderr)

    clock = SystemClock()
    audit = AuditLog(args.audit_log)
    store = EvidenceStore(args.evidence_dir)

    if args.offline:
        registry = Registry([DnsTool(_NullTransport()), PersonTool(MockPersonProvider([]), audit)])
        planner = MockPlanner()
        http = None
    else:
        http = UrllibFetcher(settings.user_agent)
        registry = default_registry(settings, http, audit)
        try:
            planner = OpenAICompatiblePlanner(http, settings)
        except ValueError as e:
            print(f"planner: {e} - set OPENAI_BASE_URL, OPENAI_API_KEY and OPENAI_MODEL, or run with --offline", file=sys.stderr)
            return 2

    run = CaseRun(registry, planner, clock, _limiter(settings, clock), settings)
    steps, findings = run.run(case, args.target, target_type=args.target_type)

    report = render_case_report(case, findings, [], store, audit, clock.now().isoformat())
    Path(args.out).write_text(report, encoding="utf-8")
    print(f"{len(steps)} planned step(s), {len(findings)} finding(s) -> {args.out}")
    return 0


class _NullTransport:
    def exchange(self, payload: bytes) -> bytes:
        return b""


def _limiter(settings, clock):
    from .clock import RateLimiter
    return RateLimiter(clock, settings.max_calls_per_minute, settings.window_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
