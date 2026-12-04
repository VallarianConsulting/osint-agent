"""The planner: a model decides which tools to run and why.

Two rules the code enforces even when the model does not behave:
 - it may only name tools that exist in the registry; an unknown name is dropped
   with a record, never executed and never fatal;
 - the endpoint is whatever the environment says. No host is written in this file.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import prompt
from .clock import SystemClock
from .models import Case
from .settings import Settings


@dataclass(frozen=True)
class PlanStep:
    tool: str
    reason: str


class Planner:
    def plan(self, case: Case, target: str, available: list[str]) -> list[PlanStep]:
        raise NotImplementedError

    def claims(self, case, findings, refs):
        """The judgement call. A planner that does not answer it returns None, and the caller reports the
        absence rather than writing a conclusion in its place."""
        return None


class MockPlanner(Planner):
    """Deterministic planner for tests and for a reproducible demo run."""

    def __init__(self, steps=None, claims=None):
        self.steps = list(steps or [])
        self.recorded_claims = list(claims) if claims is not None else None

    def plan(self, case: Case, target: str, available: list[str]) -> list[PlanStep]:
        chosen = self.steps or list(available)
        return [PlanStep(s, "preset plan") for s in chosen if s in available]

    def claims(self, case, findings, refs):
        """Answers from the recorded fixture only. Nothing is invented here."""
        return self.recorded_claims


class OpenAICompatiblePlanner(Planner):
    SYSTEM = (
        "You are an OSINT planning assistant for a licensed investigator. "
        'Return JSON: {"plan": [{"tool": "name", "reason": "one line"}]}. '
        "Use only the tool names you are given. Do not invent sources or facts. "
        + prompt.DATA_ONLY
    )

    def __init__(self, http, settings: Settings, audit=None, clock=None):
        self.http = http
        self.settings = settings
        self.audit = audit
        self.clock = clock or SystemClock()
        self.dropped: list[str] = []
        for key in ("base_url", "api_key", "model"):
            if not settings.model.get(key):
                raise ValueError(f"planner needs {key} from the environment")

    def plan(self, case: Case, target: str, available: list[str]) -> list[PlanStep]:
        url = self.settings.model["base_url"].rstrip("/") + "/chat/completions"
        body = json.dumps({
            "model": self.settings.model["model"],
            "messages": [
                {"role": "system", "content": self.SYSTEM},
                {"role": "user", "content": f"case: {case.case_id} | tools: {', '.join(available)}\n"
                                            + prompt.box(f"subject: {case.subject}\ntarget: {target}")},
            ],
            "response_format": {"type": "json_object"},
        })
        resp = self.http.post(url, body, headers={"Authorization": f"Bearer {self.settings.model['api_key']}"},
                              timeout=self.settings.timeout_seconds)
        if resp.status != 200:
            raise ValueError(f"planner endpoint answered {resp.status}")
        data = resp.json()
        content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        try:
            raw = json.loads(content)
        except json.JSONDecodeError as e:
            raise ValueError(f"planner returned something that is not JSON: {e}") from e

        steps = []
        for s in raw.get("plan", []):
            name = str(s.get("tool", "")).strip()
            if name in available:
                steps.append(PlanStep(name, str(s.get("reason", ""))[:200]))
            else:
                self.dropped.append(name)  # recorded, not executed
        return steps


    CLAIMS_SYSTEM = (
        "You are an OSINT claims assistant for a licensed investigator. "
        'Return JSON: {"claims": [{"text": "one line", "evidence_ref": "E1"}]}. '
        "Use only the evidence refs you are given. A claim with no ref is not allowed; "
        "if nothing is supported by the evidence given, return an empty list. Do not invent sources. "
        + prompt.DATA_ONLY
    )

    def claims(self, case, findings, refs):
        url = self.settings.model["base_url"].rstrip("/") + "/chat/completions"
        body = json.dumps({
            "model": self.settings.model["model"],
            "messages": [
                {"role": "system", "content": self.CLAIMS_SYSTEM},
                {"role": "user", "content": f"case: {case.case_id} | refs: {', '.join(refs)}\n"
                                            + prompt.box(prompt.findings_for_prompt(
                                                findings, include_values=self.settings.model_send_values))},
            ],
            "response_format": {"type": "json_object"},
        })
        if self.settings.model_send_values and self.audit is not None:
            # Written before the call: a call that fails is still a disclosure that happened.
            self.audit.record(case, "model", "claims-call", "disclosed_values",
                              self.clock.now().isoformat(), "")

        try:
            resp = self.http.post(url, body, headers={"Authorization": f"Bearer {self.settings.model['api_key']}"},
                                  timeout=self.settings.timeout_seconds)
        except Exception as e:
            raise ValueError(f"claims call failed: {e}") from e
        if resp.status != 200:
            raise ValueError(f"claims endpoint answered {resp.status}")
        data = resp.json()
        content = data.get("choices", [{}])[0].get("message", {}).get("content", "")
        try:
            raw = json.loads(content)
        except json.JSONDecodeError:
            raise ValueError("claims call returned something that is not JSON")
        return raw.get("claims", [])
