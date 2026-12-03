"""The one tool interface, and the registry that runs it.

A tool is small on purpose: a name, the source it reads, and `run`. It returns a
Finding; it does not raise. The registry is what guarantees the three things an
investigator depends on:

  - a source whose terms do not permit automated access is refused before it runs;
  - a tool that has used its rate limit is refused, not queued;
  - a tool that fails is recorded and the run continues.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..clock import Clock, RateLimiter, iso
from ..ethics import disallowed
from ..models import Case, Finding, ERROR, LIMITED, REFUSED, make_finding
from ..settings import Settings


@dataclass
class RunContext:
    case: Case
    target: str
    settings: Settings
    clock: Clock
    limiter: RateLimiter
    extras: dict = field(default_factory=dict)


class Tool:
    name = "tool"
    source = ""

    def run(self, ctx: RunContext) -> Finding:  # pragma: no cover - interface
        raise NotImplementedError


class Registry:
    def __init__(self, tools: list[Tool]):
        self.tools = list(tools)

    def names(self) -> list[str]:
        return [t.name for t in self.tools]

    def run_one(self, tool: Tool, ctx: RunContext, reason: str = "") -> Finding:
        when = iso(ctx.clock.now())
        if disallowed(tool.source):
            return make_finding(tool.name, REFUSED,
                                f"{tool.source} is refused: its terms do not permit automated scraping, so nothing was queried.",
                                tool.source, "", when, {"reason": reason})
        if not ctx.limiter.allow(tool.name):
            return make_finding(tool.name, LIMITED,
                                f"rate limit reached for {tool.name} ({ctx.limiter.max_calls} per {ctx.limiter.window_seconds}s); nothing was queried.",
                                tool.source, "", when, {"reason": reason})
        try:
            finding = tool.run(ctx)
            finding.detail.setdefault("reason", reason)
            return finding
        except Exception as e:
            # A tool failure is a finding, not an exception: one bad source must
            # not take the whole case down with it.
            return Finding(tool.name, ERROR, f"{tool.name} failed: {e}", when, None, {"error": str(e), "reason": reason})

    def run_all(self, ctx: RunContext) -> list[Finding]:
        return [self.run_one(t, ctx) for t in self.tools]
