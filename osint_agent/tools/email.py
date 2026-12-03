"""Breach exposure through the official API only. No scraping, no mirror site.

A missing key is recorded as a skip: the tool could not run, and nothing was
measured. A provider answer - 404, 429, a timeout - is an error, because something
was asked and something came back wrong. The response is kept verbatim as the saved copy."""
from __future__ import annotations

from ..clock import iso
from ..models import Finding, ERROR, SKIPPED, make_finding
from .base import RunContext, Tool

SOURCE = "api.haveibeenpwned.com"


class HibpTool(Tool):
    accepts = ("email",)  # an email address
    name = "hibp"
    source = SOURCE

    def __init__(self, http):
        self.http = http

    def run(self, ctx: RunContext) -> Finding:
        url = f"https://{SOURCE}/api/v3/breachedaccount/{ctx.target}?truncateResponse=false"
        when = iso(ctx.clock.now())
        key = ctx.settings.hibp_key
        if not key:
            return make_finding(self.name, SKIPPED,
                                "no API key for the official breach API, so nothing was queried.",
                                SOURCE, "", when)
        resp = self.http.fetch(url, headers={"User-Agent": "osint-agent/2.0", "hibp-api-key": key},
                               timeout=ctx.settings.timeout_seconds)
        if resp.status == 404:
            return make_finding(self.name, SKIPPED, f"{ctx.target} is not in the official breach dataset", SOURCE, resp.body, when, {"status": 404})
        if resp.status == 429:
            return make_finding(self.name, ERROR, f"official breach API answered 429 (rate limit) for {ctx.target}", SOURCE, resp.body, when, {"status": 429})
        if resp.status != 200:
            return make_finding(self.name, ERROR, f"official breach API answered {resp.status}", SOURCE, resp.body, when, {"status": resp.status})
        try:
            rows = resp.json()
        except Exception as e:
            return make_finding(self.name, ERROR, f"breach API response was not JSON: {e}", SOURCE, resp.body, when)
        names = sorted({r.get("Name", "") for r in rows if r.get("Name")})
        if not names:
            return make_finding(self.name, SKIPPED, f"breach API returned no entries for {ctx.target}", SOURCE, resp.body, when)
        claim = f"{ctx.target} appears in {len(names)} official breach record(s): {', '.join(names)}"
        return make_finding(self.name, "ok", claim, url, resp.body, when, {"breaches": names})
