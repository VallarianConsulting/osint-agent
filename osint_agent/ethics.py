"""Scope rules enforced in code, not only in the README.

v1 scraped a list of people-search sites. Their terms do not allow automated
scraping, so v2 does not scrape them: they are refused by the tool registry, and
person/address lookups go through a licensed data provider the investigator
brings a key for. No stalking features either - no home-address or relative
aggregation anywhere in this package.
"""
from __future__ import annotations

AUTHORISED_USE = (
    "This report is produced for an authorised purpose stated on the case file. "
    "It is a record of what public and licensed sources showed at the time each was "
    "retrieved. It is not a finding of fact about a person."
)

# Carried over from v1's tool list. Kept as data so the refusal is testable and
# so a future contributor cannot quietly add one back.
DISALLOWED_SOURCES = {
    "whitepages.com",
    "thatsThem.com".lower(),
    "truepeoplesearch.com",
    "fastpeoplesearch.com",
    "zabasearch.com".lower(),
    "familytreenow.com",
    "propertyshark.com",
    "ussearch.com",
}


def disallowed(source: str) -> bool:
    host = (source or "").lower().split("/")[0]
    return host in DISALLOWED_SOURCES
