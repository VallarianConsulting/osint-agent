"""One place that talks to the network, behind an interface, with a timeout on
every request. Tests inject a fake; nothing in the test suite makes a live call."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional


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
    def fetch(self, url: str, headers: Optional[dict] = None, timeout: int = 10) -> HttpResponse:
        raise NotImplementedError


class UrllibFetcher(Fetcher):
    def fetch(self, url: str, headers: Optional[dict] = None, timeout: int = 10) -> HttpResponse:
        import urllib.error
        import urllib.request

        req = urllib.request.Request(url, headers=dict(headers or {}))
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return HttpResponse(url, resp.status, dict(resp.headers), body)
        except urllib.error.HTTPError as e:
            # A non-2xx is data, not a crash: the caller decides what it means.
            return HttpResponse(url, e.code, dict(e.headers or {}), e.read().decode("utf-8", errors="replace"))
        except Exception as e:  # timeout, DNS, connection refused
            raise FetchError(f"{url}: {e}") from e
