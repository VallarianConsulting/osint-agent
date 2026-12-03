"""Username enumeration through the existing tools, as subprocesses.

Sherlock and Maigret are not reimplemented here: they are called when they are
installed. A missing binary or a timeout is reported as a finding and the run
continues. Output is kept verbatim as the saved copy."""
from __future__ import annotations

from ..clock import iso
from ..models import Finding, ERROR, SKIPPED, make_finding
from ..subprocess import Runner
from .base import RunContext, Tool


class UsernameTool(Tool):
    accepts = ("handle",)  # a handle
    name = "username"

    def __init__(self, runner: Runner, binary: str = "sherlock"):
        self.runner = runner
        self.binary = binary
        self.source = binary

    def run(self, ctx: RunContext) -> Finding:
        handle = (ctx.extras.get("username") or ctx.target).strip().lstrip("@")
        if not handle:
            return make_finding(self.name, SKIPPED, "no username to enumerate", self.source, "", iso(ctx.clock.now()))
        if not self.runner.available(self.binary):
            return make_finding(self.name, SKIPPED,
                                f"{self.binary} is not installed here; install it or remove this tool from the registry.",
                                self.source, "", iso(ctx.clock.now()))
        result = self.runner.run([self.binary, handle], timeout=ctx.settings.timeout_seconds)
        when = iso(ctx.clock.now())
        if result.exit_code != 0:
            return make_finding(self.name, ERROR, f"{self.binary} exited {result.exit_code} for {handle}",
                                self.source, result.stderr or result.stdout, when, {"exit_code": result.exit_code})
        hits = [line.strip() for line in result.stdout.splitlines() if "://" in line]
        if not hits:
            return make_finding(self.name, SKIPPED, f"{self.binary} found nothing for {handle}", self.source, result.stdout, when)
        claim = f"{self.binary} reported {len(hits)} page(s) for {handle}: {', '.join(hits[:20])}"
        return make_finding(self.name, "ok", claim, self.source, result.stdout, when, {"handle": handle, "hits": hits})
