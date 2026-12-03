import json
from datetime import datetime, timezone

from osint_agent.clock import FixedClock
from osint_agent.http import Fetcher, HttpResponse


class FakeFetcher(Fetcher):
    """Canned responses; no test in this suite makes a live call."""

    def __init__(self, responses=None, error=None):
        self.responses = dict(responses or {})
        self.error = error
        self.calls = []

    def fetch(self, url, headers=None, timeout=10):
        self.calls.append({"url": url, "headers": dict(headers or {}), "timeout": timeout})
        if self.error:
            raise self.error
        r = self.responses.get(url)
        if r is None:
            return HttpResponse(url, 404, {}, "")
        if isinstance(r, dict) and "status" in r:
            return HttpResponse(url, r["status"], dict(r.get("headers") or {}), str(r.get("body", "")))
        body = json.dumps(r) if isinstance(r, (dict, list)) else str(r)
        return HttpResponse(url, 200, {"server": "fake"}, body)


class FakeTransport:
    def __init__(self, answer=b"", error=None):
        self.answer = answer
        self.error = error
        self.payloads = []

    def exchange(self, payload: bytes) -> bytes:
        self.payloads.append(payload)
        if self.error:
            raise self.error
        return self.answer


def clock(at="2026-12-03T10:00:00+00:00"):
    return FixedClock(datetime.fromisoformat(at))


def settings(timeout=10, per_minute=5, window=60, hibp_key="", model=None):
    from osint_agent.settings import Settings
    return Settings(timeout_seconds=timeout, max_calls_per_minute=per_minute, window_seconds=window,
                    hibp_key=hibp_key, model=model or {})


def limiter(cap, c=None):
    from osint_agent.clock import RateLimiter
    return RateLimiter(c or clock(), cap, 60)


def ctx(limiter_=None, target="example.test", case=None, c=None, settings_=None):
    from osint_agent.models import Case
    from osint_agent.tools.base import RunContext
    c = c or clock()
    return RunContext(case=case or Case("X-1", "someone", "fraud review"), target=target,
                      settings=settings_ or settings(), clock=c, limiter=limiter_ or limiter(5, c))


def dns_packet(ips, name="example.test", qid=0x1234):
    import struct
    parts = [p.encode() for p in name.split(".")]
    question = b"".join(bytes([len(p)]) + p for p in parts) + b"\x00" + struct.pack(">HH", 1, 1)
    head = struct.pack(">HHHHHH", qid, 0x8180, 1, len(ips), 0, 0)
    answers = b""
    for ip in ips:
        raw = bytes(int(x) for x in ip.split("."))
        answers += b"\x00" + struct.pack(">HHIH", 1, 1, 300, 4) + raw
    return head + question + answers
