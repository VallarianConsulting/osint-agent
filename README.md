# osint-agent (v2)

A case-file OSINT agent for investigators — private investigators and insurance fraud
investigators. An LLM plans the investigation, tool plugins gather, every finding is
cited to its source with the time it was retrieved and a saved copy of what was seen,
and the output is a case report with a timeline and an evidence index.

This is a rebuild of a v1 desktop app. What v1 did well was tool breadth; what it could
not do was say where a fact came from, or hold a lookup to a stated purpose. v2 is
smaller and stricter on purpose: fewer tools, but every line in a report can be stood
behind.

## What it does

1. **A run belongs to a case.** A case file carries a case id, the subject, and the
   investigator's stated permissible purpose. A case file without a purpose is refused
   before anything runs.
2. **A model plans.** It is given only the tool names that exist and returns a plan as
   JSON. A name it invents is recorded as dropped, not executed. The endpoint comes from
   the environment (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_MODEL`); no host is
   written in the code.
3. **Tools gather** through one interface: a name, the source it reads, and `run`. Every
   tool has a timeout, a per-tool rate limit, and an error path that returns a finding
   instead of raising.
4. **Every finding is recorded** with its source, the time retrieved, and a saved copy
   plus its SHA-256. A claim in the report must point at an evidence entry — an uncited
   claim is refused at render time.
5. **The report** is markdown: purpose, claims with citations, a timeline ordered by when
   each thing was retrieved (including what did not happen), and an evidence index.

## The parts that are not obvious

- **Findings that measured nothing are recorded as what they are.** `refused`,
  `rate_limited`, `skipped` and `error` are statuses, not facts: they carry no evidence
  and appear in the timeline as what did not happen. An `ok` finding cannot exist without
  a source and a saved copy, and a hash that does not match its copy is refused.
- **Refused sources are enforced in code.** The people-search sites v1 scraped — their
  terms do not permit automated access — are a list in `ethics.py` that the registry
  checks before a tool runs. A test proves a refused source never reaches `run()`.
- **Rate limits refuse rather than queue.** A tool that has used its window returns a
  finding saying so; it does not hold up the rest of the case. The limit is per tool,
  not global, and is tested with an injected clock so recovery is proven, not assumed.
- **A tool that fails does not take the run down.** Exceptions become findings.
- **People and address lookups go through a licensed provider** behind an interface. The
  package ships a mock adapter so it runs without a key, and each query is written to the
  audit log with the purpose from the case file.
- **No stalking features.** No home-address or relative aggregation anywhere in the
  package; a test fails if one creeps back in.
- **The DNS parser follows name compression** and skips the question section before
  reading records — a fixed-offset parser reads the wrong bytes and reports no answer at
  all. That was caught by a test, not by eye.
- **A plain 200 with no informative headers is not a finding**, and "not in the dataset"
  is reported as that, not as a failure.
- **Every external call is behind an interface**, so the tests run with no network and no
  keys, and a demo is reproducible.

## Layout

```
osint_agent/
  models.py      Case, Evidence, Finding + the rules that refuse a shortcut
  casefile.py    case loading, audit log (purpose on every line), saved copies
  ethics.py      refused sources + the authorised-use notice
  clock.py       injectable clock + per-tool rate limiter
  http.py        one network interface, timeout on every request
  net.py         DNS over UDP, WHOIS over TCP, response parser
  subprocess.py  runner interface (sherlock / maigret as subprocesses)
  providers.py   licensed person provider + web search interfaces, mocks shipped
  planner.py     planner interface + an OpenAI-compatible implementation
  agent.py       plan -> tools -> findings
  report.py      the cited case report: timeline + evidence index
  cli.py         CLI
  fakes.py       the same interfaces with supplied answers (demo + tests)
  tools/         base (registry) + dns/whois/crtsh/headers/hibp/search/person/username
tests/           51 tests, all against mocks; nothing in the suite makes a live call
examples/        case.example.json + demo.py (the sample report below comes from this)
```

## Running it

```bash
python3 -m pip install -r requirements.txt      # runtime needs nothing beyond the standard library
python3 -m pytest -q                            # 51 tests, no network
python3 examples/demo.py                        # the sample report, generated with mocks
python3 -m osint_agent --case examples/case.example.json --target demo.example --offline
python3 -m osint_agent --case examples/case.example.json --target demo.example
```

Environment (all optional, see `.env.example`): the OpenAI-compatible endpoint, an
official breach API key, a search endpoint, timeouts and the per-tool rate limit.
Invalid values keep the default and are reported; nothing throws at import time.

A licensed provider (TLOxp, IRB or similar) plugs in by implementing one method:

```python
class TloxProvider(PersonProvider):
    name = "tlox"
    def lookup(self, case, target):
        # call the provider with your key; return PersonRecord rows naming their source
        ...
```

## Sample case report

Generated by `python3 examples/demo.py` on a fictional subject, with mock adapters:

```markdown
# Case DEMO-0001 - A fictional subject

**Permissible purpose:** Verify the stated business domain and public web presence for an insurance claim.
**Generated:** 2026-12-03T09:07:00+00:00

> This report is produced for an authorised purpose stated on the case file. It is a record
> of what public and licensed sources showed at the time each was retrieved. It is not a
> finding of fact about a person.

## Timeline

| Retrieved | Tool | Status | Source | Claim |
|---|---|---|---|---|
| 2026-12-03T09:05:00+00:00 | dns | ok | dns-resolver | demo.example resolves to 198.51.100.7 (DNS A query). [E1] |
| 2026-12-03T09:05:00+00:00 | whois | ok | whois-port-43 | WHOIS for demo.example: creation: 2019-04-11T09:12:00Z; registrar: Example Registrar, Inc. [E2] |
| 2026-12-03T09:05:00+00:00 | crtsh | ok | https://crt.sh/?q=demo.example&output=json | crt.sh has 2 distinct name entries for demo.example [E3] |
| 2026-12-03T09:05:00+00:00 | http_headers | ok | https://demo.example/ | https://demo.example/ answered 200; headers: server, strict-transport-security [E4] |
| 2026-12-03T09:05:00+00:00 | person | skipped | - | mock-licensed-provider returned nothing for demo.example; the purpose was recorded. [-] |
| 2026-12-03T09:07:00+00:00 | hibp | ok | https://api.haveibeenpwned.com/api/v3/breachedaccount/demo@example.test?truncateResponse=false | demo@example.test appears in 1 official breach record(s): DemoBreach [E5] |
| 2026-12-03T09:07:00+00:00 | web_search | ok | web-search | search returned 1 result(s): https://demo.example/about [E6] |
| 2026-12-03T09:07:00+00:00 | username | skipped | - | sherlock is not installed here; install it or remove this tool from the registry. [-] |

## Evidence index

| Ref | Tool | Source | Retrieved | SHA-256 | Saved copy |
|---|---|---|---|---|---|
| E1 | dns | dns-resolver | 2026-12-03T09:05:00+00:00 | dedfe63fe9090b50f8f2c5e274dce8c5786e211c5b97f4b30302b1ffc81a9056 | DEMO-0001/01-dns-dedfe63fe909.txt |
| E5 | hibp | https://api.haveibeenpwned.com/... | 2026-12-03T09:07:00+00:00 | (hash of the saved copy) | DEMO-0001/05-hibp-....txt |

_Refused, rate-limited and failed tools are listed in the timeline as what did not happen._
```

## Test results

```
51 passed in 0.05s
```

Covered: a case without a purpose is refused; an `ok` finding without a source is refused;
a hash that does not match its copy is refused; a refused source never reaches a tool;
the rate limit refuses and then recovers; a failing tool does not stop the case; the DNS
parser follows compression; non-200 and "not in the dataset" are reported as what they
are; the planner cannot name a tool that does not exist and the endpoint is built only
from env config; the report refuses an uncited claim; the timeline is ordered by time; the
audit log carries the purpose on every line. The suite makes no live network calls.

MIT licensed.
