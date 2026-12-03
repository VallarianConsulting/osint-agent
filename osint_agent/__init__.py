"""osint_agent - a case-file OSINT agent.

Public shapes: Case, Finding, Evidence, the Tool interface, the provider interfaces,
the planner interface, and the report renderer. Everything that talks to the outside
world is behind an interface so it can be replaced or mocked.
"""
from .models import Case, Evidence, Finding, make_finding, sha256_of
from .casefile import AuditLog, EvidenceStore, load_case
from .planner import PlanStep
from .report import Claim, ReportError, render_case_report
from .settings import load_settings
from .tools.base import Registry, RunContext, Tool

__all__ = [
    "Case", "Evidence", "Finding", "make_finding", "sha256_of",
    "AuditLog", "EvidenceStore", "load_case",
    "PlanStep", "Claim", "ReportError", "render_case_report",
    "load_settings", "Registry", "RunContext", "Tool",
]
