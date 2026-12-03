"""Test helpers. The doubles themselves are the ones shipped in the package, so the
tests exercise the same code a reader would use."""
from datetime import datetime, timezone

from osint_agent.fakes import FakeFetcher, FakeTransport, dns_packet, fixed_clock
from osint_agent.settings import Settings

__all__ = ["FakeFetcher", "FakeTransport", "dns_packet", "clock", "settings", "limiter", "ctx"]


def clock(at="2026-12-03T10:00:00+00:00"):
    return fixed_clock(at)


def settings(timeout=10, per_minute=5, window=60, hibp_key="", model=None, user_agent=None):
    return Settings(timeout_seconds=timeout, max_calls_per_minute=per_minute, window_seconds=window,
                    hibp_key=hibp_key, model=model or {}, user_agent=user_agent)


def limiter(cap, c=None):
    from osint_agent.clock import RateLimiter
    return RateLimiter(c or clock(), cap, 60)


def ctx(limiter_=None, target="example.test", case=None, c=None, settings_=None):
    from osint_agent.models import Case
    from osint_agent.tools.base import RunContext
    c = c or clock()
    return RunContext(case=case or Case("X-1", "someone", "fraud review"), target=target,
                      settings=settings_ or settings(), clock=c, limiter=limiter_ or limiter(5, c))
