"""Stand-ins for the outside world, shipped with the package.

They are what make a demo reproducible and a test honest: the same interfaces the
real transports implement, with answers supplied instead of a network call."""
from __future__ import annotations

import json
from datetime import datetime, timezone

from .clock import FixedClock
from .http import DEFAULT_USER_AGENT, Fetcher, HttpResponse


class FakeFetcher(Fetcher):
    def __init__(self, responses=None, error=None, user_agent=DEFAULT_USER_AGENT):
        super().__init__(user_agent)
        self.responses = dict(responses or {})
        self.error = error
        self.calls = []

    def _send(self, url, body, headers, timeout, method):
        self.calls.append({"url": url, "method": method, "body": body,
                           "headers": self.headers(headers), "timeout": timeout})
        if self.error:
            raise self.error
        r = self.responses.get(url)
        if r is None:
            return HttpResponse(url, 404, {}, "")
        if isinstance(r, dict) and "status" in r:
            return HttpResponse(url, r["status"], dict(r.get("headers") or {}), str(r.get("body", "")))
        return HttpResponse(url, 200, {"server": "demo"}, json.dumps(r) if isinstance(r, (dict, list)) else str(r))

    def fetch(self, url, headers=None, timeout=10):
        return self._send(url, None, headers, timeout, "GET")

    def post(self, url, body, headers=None, timeout=10):
        return self._send(url, body, {"Content-Type": "application/json", **(headers or {})}, timeout, "POST")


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


def fixed_clock(at="2026-12-03T09:00:00+00:00"):
    return FixedClock(datetime.fromisoformat(at))


def dns_packet(ips, name="demo.example", qid=0x1234):
    import struct
    parts = [p.encode() for p in name.split(".")]
    question = b"".join(bytes([len(p)]) + p for p in parts) + b"\x00" + struct.pack(">HH", 1, 1)
    head = struct.pack(">HHHHHH", qid, 0x8180, 1, len(ips), 0, 0)
    answers = b""
    for ip in ips:
        raw = bytes(int(x) for x in ip.split("."))
        answers += b"\x00" + struct.pack(">HHIH", 1, 1, 300, 4) + raw
    return head + question + answers
