"""The one tool interface, and the registry that runs it.

A tool is small on purpose: a name, the source it reads, the kinds of target it
accepts, and `run`. It returns a Finding; it does not raise. The registry is what
guarantees the four things an investigator depends on:

  - a source whose terms do not permit automated access is refused before it runs;
  - a tool is not run against a kind of target it cannot answer for (a username
    search on a domain produces nothing, and a plan that names it wastes a step);
  - a tool that has used its rate limit is refused, not queued;
  - a tool that fails is recorded and the run continues.

The target-kind rule is a stated classification, not a per-tool guess: an address
containing @ is an email, a dotted name is a domain, anything else is a handle. A
caller can pass the kind explicitly when it already knows it.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ..clock import Clock, RateLimiter, iso
from ..ethics import disallowed
from ..models import Case, Finding, ERROR, LIMITED, REFUSED, SKIPPED, make_finding
from ..settings import Settings

TARGET_KINDS = ("domain", "email", "handle")


def classify_target(target: str) -> str:
    t = (target or "").strip()
    if "@" in t:
        return "email"
    if "." in t and all(part for part in t.split(".")) and " " not in t:
        return "domain"
    return "handle"


@dataclass
class RunContext:
    case: Case
    target: str
    settings: Settings
    clock: Clock
    limiter: RateLimiter
    target_type: str = ""
    extras: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        # A caller that knows the kind passes it; otherwise the stated rule applies.
        self.target_type = self.target_type or classify_target(self.target)


class Tool:
    name = "tool"
    source = ""
    accepts = TARGET_KINDS

    def run(self, ctx: RunContext) -> Finding:  # pragma: no cover - interface
        raise NotImplementedError


class Registry:
    def __init__(self, tools: list[Tool]):
        self.tools = list(tools)

    def names(self, target_type: str = "") -> list[str]:
        if not target_type:
            return [t.name for t in self.tools]
        return [t.name for t in self.tools if target_type in t.accepts]

    def run_one(self, tool: Tool, ctx: RunContext, reason: str = "") -> Finding:
        when = iso(ctx.clock.now())
        if disallowed(tool.source):
            return make_finding(tool.name, REFUSED,
                                f"{tool.source} is refused: its terms do not permit automated scraping, so nothing was queried.",
                                tool.source, "", when, {"reason": reason})
        if ctx.target_type not in tool.accepts:
            return make_finding(tool.name, SKIPPED,
                                f"{tool.name} does not accept a {ctx.target_type} target (it answers {'/'.join(tool.accepts)}); nothing was queried.",
                                tool.source, "", when, {"reason": reason, "target_type": ctx.target_type})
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
