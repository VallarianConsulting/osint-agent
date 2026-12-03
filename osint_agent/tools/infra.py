"""Infrastructure tools: DNS, WHOIS, certificate transparency, HTTP headers.

These are the parts of a case that hold up well: what a name resolves to, what a
registration says, what certificates were issued for it, what the server answers.
Each keeps its raw response as the saved copy, so the claim can be checked later.
"""
from __future__ import annotations

from ..clock import iso
from ..models import Finding, SKIPPED, make_finding
from ..net import Transport, build_query, parse_answers
from .base import RunContext, Tool


class DnsTool(Tool):
    accepts = ("domain",)
    name = "dns"
    source = "dns-resolver"

    def __init__(self, transport: Transport):
        self.transport = transport

    def run(self, ctx: RunContext) -> Finding:
        name = ctx.target
        if not name:
            return make_finding(self.name, SKIPPED, "no name to query", self.source, "", iso(ctx.clock.now()))
        payload = build_query(name)
        raw = self.transport.exchange(payload)
        answers = parse_answers(raw)
        when = iso(ctx.clock.now())
        if not answers:
            return make_finding(self.name, SKIPPED, f"DNS returned no A record for {name}", self.source, raw.decode("latin-1"), when)
        claim = f"{name} resolves to {', '.join(answers)} (DNS A query)."
        return make_finding(self.name, "ok", claim, self.source, raw.decode("latin-1"), when, {"name": name, "answers": answers})


class WhoisTool(Tool):
    accepts = ("domain",)
    name = "whois"
    source = "whois-port-43"

    def __init__(self, transport: Transport):
        self.transport = transport

    def run(self, ctx: RunContext) -> Finding:
        raw = self.transport.exchange((ctx.target + "\r\n").encode("utf-8"))
        text = raw.decode("utf-8", errors="replace")
        when = iso(ctx.clock.now())
        if not text.strip():
            return make_finding(self.name, SKIPPED, f"WHOIS returned nothing for {ctx.target}", self.source, "", when)
        fields = {}
        for line in text.splitlines():
            low = line.lower()
            for key in ("creation date", "created", "registry expiry date", "expiry date", "registrar"):
                if low.startswith(key):
                    fields[key.split()[0]] = line.split(":", 1)[-1].strip()
                    break
        if not fields:
            return make_finding(self.name, SKIPPED, f"WHOIS answer for {ctx.target} had no readable registration fields", self.source, text, when)
        claim = "; ".join(f"{k}: {v}" for k, v in sorted(fields.items()))
        return make_finding(self.name, "ok", f"WHOIS for {ctx.target}: {claim}", self.source, text, when, fields)


class CertTransparencyTool(Tool):
    accepts = ("domain",)
    name = "crtsh"
    source = "crt.sh"

    def __init__(self, http):
        self.http = http

    def run(self, ctx: RunContext) -> Finding:
        url = f"https://crt.sh/?q={ctx.target}&output=json"
        resp = self.http.fetch(url, timeout=ctx.settings.timeout_seconds)
        when = iso(ctx.clock.now())
        if resp.status != 200:
            return make_finding(self.name, "error", f"crt.sh answered {resp.status} for {ctx.target}", self.source, resp.body, when, {"status": resp.status})
        try:
            rows = resp.json()
        except Exception as e:
            return make_finding(self.name, "error", f"crt.sh response for {ctx.target} was not JSON: {e}", self.source, resp.body, when)
        names = sorted({r.get("name_value", "") for r in rows if r.get("name_value")})
        if not names:
            return make_finding(self.name, SKIPPED, f"no certificate entries for {ctx.target}", self.source, resp.body, when)
        claim = f"crt.sh has {len(names)} distinct name entries for {ctx.target}"
        return make_finding(self.name, "ok", claim, url, resp.body, when, {"names": names[:100], "count": len(names)})


class HttpHeaderTool(Tool):
    accepts = ("domain",)
    name = "http_headers"
    source = "target-host"

    def __init__(self, http, scheme: str = "https"):
        self.http = http
        self.scheme = scheme

    def run(self, ctx: RunContext) -> Finding:
        url = f"{self.scheme}://{ctx.target}/"
        resp = self.http.fetch(url, timeout=ctx.settings.timeout_seconds)
        when = iso(ctx.clock.now())
        interesting = {k: v for k, v in resp.headers.items() if k.lower() in (
            "server", "www-authenticate", "x-frame-options", "content-security-policy",
            "strict-transport-security", "x-powered-by")}
        if resp.status == 200 and not interesting:
            return make_finding(self.name, SKIPPED, f"{url} answered 200 with no informative headers", self.source, resp.body, when)
        claim = f"{url} answered {resp.status}" + (f"; headers: {', '.join(sorted(interesting))}" if interesting else "")
        return make_finding(self.name, "ok", claim, url, "\n".join(f"{k}: {v}" for k, v in sorted(resp.headers.items())), when, {"status": resp.status, "headers": interesting})
