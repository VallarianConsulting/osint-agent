"""Licensed data providers, behind interfaces.

People and address lookups go through a provider the investigator brings a key for
(TLOxp, IRB, or anything with a similar contract). The package ships a mock so it
runs and tests without a key. Each query is recorded with the case's stated purpose -
that is what a case file is for.

No people-search site whose terms forbid automated scraping is reachable from here.
"""
from __future__ import annotations

from dataclasses import dataclass

from .models import Case


@dataclass(frozen=True)
class PersonRecord:
    subject: str
    field: str          # e.g. "address", "name_variant"
    value: str
    source: str         # provider name + record id, not a scraped page
    observed_at: str


class PersonProvider:
    name = "licensed-provider"

    def lookup(self, case: Case, target: str) -> list[PersonRecord]:
        raise NotImplementedError


class MockPersonProvider(PersonProvider):
    """Deterministic stand-in for a licensed provider. Fictional subject only."""

    name = "mock-licensed-provider"

    def __init__(self, records=None):
        self.records = list(records or [])
        self.queries = []

    def lookup(self, case: Case, target: str) -> list[PersonRecord]:
        self.queries.append({"case_id": case.case_id, "purpose": case.purpose, "target": target})
        return [r for r in self.records if r.subject == target]


class SearchProvider:
    """Public web search behind an interface. Any OpenAI-compatible or SearxNG-style
    endpoint can be plugged in; nothing is hardcoded in this package."""

    name = "web-search"

    def search(self, query: str) -> list[dict]:
        raise NotImplementedError


class MockSearchProvider(SearchProvider):
    def __init__(self, results=None, base_url=""):
        self.results = list(results or [])
        self.base_url = base_url
        self.queries = []

    def search(self, query: str) -> list[dict]:
        self.queries.append(query)
        return self.results
