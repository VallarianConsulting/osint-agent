"""Public web search behind the provider interface. Nothing here hardcodes a host:
the endpoint comes from the environment, and the mock is what runs in tests."""
from __future__ import annotations

from ..clock import iso
from ..models import Finding, ERROR, SKIPPED, make_finding
from ..providers import SearchProvider
from .base import RunContext, Tool


class WebSearchTool(Tool):
    accepts = ("domain", "email", "handle",)  # any named target
    name = "web_search"

    def __init__(self, provider: SearchProvider):
        self.provider = provider
        self.source = getattr(provider, "name", "web-search")

    def run(self, ctx: RunContext) -> Finding:
        base = getattr(self.provider, "base_url", "") or self.source
        query = f'{ctx.case.subject} "{ctx.target}"'
        rows = self.provider.search(query)
        when = iso(ctx.clock.now())
        if not rows:
            return make_finding(self.name, SKIPPED, f"search returned nothing for {query}", base, "", when, {"query": query})
        copy = "\n".join(f"{r.get('title','')} | {r.get('url','')}" for r in rows)
        claim = f"search for {query} returned {len(rows)} result(s): " + ", ".join(r.get("url", "") for r in rows[:10])
        return make_finding(self.name, "ok", claim, base, copy, when, {"query": query, "results": rows[:20]})
