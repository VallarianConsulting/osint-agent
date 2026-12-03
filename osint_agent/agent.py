"""Run a case: plan, gather, record. A failure in one tool does not stop the run."""
from __future__ import annotations

from .clock import Clock, RateLimiter, iso
from .models import Case, Finding, SKIPPED, make_finding
from .planner import Planner, PlanStep
from .tools.base import Registry, RunContext


class CaseRun:
    def __init__(self, registry: Registry, planner: Planner, clock: Clock, limiter: RateLimiter, settings):
        self.registry = registry
        self.planner = planner
        self.clock = clock
        self.limiter = limiter
        self.settings = settings

    def run(self, case: Case, target: str, extras: dict | None = None, target_type: str = "") -> tuple[list[PlanStep], list[Finding]]:
        ctx = RunContext(case=case, target=target, settings=self.settings, clock=self.clock,
                         limiter=self.limiter, extras=extras or {}, target_type=target_type)
        available = self.registry.names(ctx.target_type)
        steps = self.planner.plan(case, target, available)
        findings: list[Finding] = []
        by_name = {t.name: t for t in self.registry.tools}
        for step in steps:
            tool = by_name.get(step.tool)
            if tool is None:
                # Unreachable through a normal planner; kept because a model can
                # name a tool that does not exist, and that must not stop a case.
                findings.append(make_finding(step.tool, SKIPPED,
                                            f"planner named an unknown tool ({step.tool}); nothing was queried.",
                                            "", "", iso(self.clock.now()), {"reason": step.reason}))
                continue
            findings.append(self.registry.run_one(tool, ctx, reason=step.reason))
        return steps, findings
