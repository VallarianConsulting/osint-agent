"""Person and address lookups: the only place a named person is queried, and only
through a licensed provider the investigator brought a key for. The purpose stated
on the case file is recorded with the query.

No people-search site whose terms forbid automated scraping is reachable from
here - the registry refuses those sources before a tool runs.
"""
from __future__ import annotations

from ..casefile import AuditLog
from ..clock import iso
from ..models import Finding, ERROR, SKIPPED, make_finding, sha256_of
from ..providers import PersonProvider
from .base import RunContext, Tool


class PersonTool(Tool):
    accepts = ("handle",)  # a person name, through a licensed provider
    name = "person"

    def __init__(self, provider: PersonProvider, audit: AuditLog):
        self.provider = provider
        self.audit = audit
        self.source = getattr(provider, "name", "licensed-provider")

    def run(self, ctx: RunContext) -> Finding:
        if not ctx.case.purpose:
            return make_finding(self.name, ERROR, "no permissible purpose on the case file; nothing was queried", self.source, "", iso(ctx.clock.now()))
        rows = self.provider.lookup(ctx.case, ctx.target)
        when = iso(ctx.clock.now())
        if not rows:
            return make_finding(self.name, SKIPPED,
                                f"{self.source} returned nothing for {ctx.target}; the purpose was recorded.",
                                self.source, "", when, {"purpose": ctx.case.purpose})
        copy = "\n".join(f"{r.field}: {r.value} (record {r.source}, {r.observed_at})" for r in rows)
        # The purpose is logged with the query, on the audit line, not only in the report.
        self.audit.record(ctx.case, self.name, self.source, "ok", when, sha256_of(copy))
        claim = f"{self.source} returned {len(rows)} record(s) for {ctx.target}: " + "; ".join(f"{r.field}: {r.value}" for r in rows)
        return make_finding(self.name, "ok", claim, self.source, copy, when, {"purpose": ctx.case.purpose, "records": len(rows)})
