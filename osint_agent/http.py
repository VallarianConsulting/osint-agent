"""One place that talks to the network, behind an interface, with a timeout on
every request and a User-Agent on every request.

Two things a live run proved:
 - the interface has to support POST with a body. A planner that builds a JSON body
   and calls a GET-only fetch gets a 404 from the endpoint.
 - urllib's default User-Agent is rejected by Cloudflare. The interface applies one,
   so no caller has to remember it. A caller may still override it.

Tests inject a fake; nothing in the test suite makes a live call unless asked.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_USER_AGENT = "osint-agent/2.0 (case-file OSINT tool)"


class FetchError(Exception):
    """A network failure is reported as a typed error with the URL, not as a crash."""


@dataclass(frozen=True)
class HttpResponse:
    url: str
    status: int
    headers: dict = field(default_factory=dict)
    body: str = ""

    def json(self):
        return json.loads(self.body)


class Fetcher:
    def __init__(self, user_agent: str = DEFAULT_USER_AGENT):
        self.user_agent = user_agent or DEFAULT_USER_AGENT

    def headers(self, extra: Optional[dict] = None) -> dict:
        # Caller values win, but nothing is sent without a User-Agent.
        return {"User-Agent": self.user_agent, **(extra or {})}

    def fetch(self, url: str, headers: Optional[dict] = None, timeout: int = 10) -> HttpResponse:
        raise NotImplementedError

    def post(self, url: str, body: str, headers: Optional[dict] = None, timeout: int = 10) -> HttpResponse:
        raise NotImplementedError


class UrllibFetcher(Fetcher):
    def fetch(self, url: str, headers: Optional[dict] = None, timeout: int = 10) -> HttpResponse:
        return self._request(url, None, headers, timeout)

    def post(self, url: str, body: str, headers: Optional[dict] = None, timeout: int = 10) -> HttpResponse:
        return self._request(url, body, {"Content-Type": "application/json", **(headers or {})}, timeout)

    def _request(self, url: str, body: Optional[str], headers: Optional[dict], timeout: int) -> HttpResponse:
        import urllib.error
        import urllib.request

        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers(headers),
                                    method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return HttpResponse(url, resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as e:
            # A non-2xx is data, not a crash: the caller decides what it means.
            return HttpResponse(url, e.code, dict(e.headers or {}), e.read().decode("utf-8", errors="replace"))
        except Exception as e:  # timeout, DNS, connection refused
            raise FetchError(f"{url}: {e}") from e
