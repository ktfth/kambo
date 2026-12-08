# Kambo — Bug Bounty MCP Server

## Project Overview

MCP server for bug bounty hunting. Its value is **proof a triager accepts**:
checks send real requests, record every request/response, and grade findings
CONFIRMED/FIRM/TENTATIVE from that recorded evidence. Container tools run in a
Kali Docker image; HTTP checks run in the server process through one probe.

## Architecture

- `src/kambo/server.py` — the tool registry (one entry per tool: schema + function)
- `src/kambo/probe.py` — every HTTP request: scope (incl. redirect hops), rate, identity, recording
- `src/kambo/docker_runner.py` — container commands as argv, real timeouts, scope check, failure ≠ empty
- `src/kambo/findings.py` — the only write path for findings (FIRM+ only, deduplicated, CVSS 3.1)
- `src/kambo/database.py` — one SQLite store: exchanges, findings, assets, notes (per engagement)
- `src/kambo/scope.py`, `host_parse.py` — the scope matcher (fail closed)
- `src/kambo/sessions.py` — named identities for authorization checks (memory only)
- `src/kambo/evidence.py` — payload placement and response comparison
- `src/kambo/tools/` — `web.py` (HTTP checks), `checks.py` (sqlmap/takeover/secrets),
  `recon.py`, `scan.py`, `reporting.py`, `notes.py`, `context.py`, `platforms.py` (HackerOne)
- `kali/` — the tool image; `kali/scripts/health_check.sh` must list every binary the tools call
- `tests/` — real SQLite, real probe over `httpx.MockTransport`, fake runner recording argv

## Invariants (do not weaken)

- Confidence comes from a check's evidence chain, never from a caller. No MCP
  argument becomes evidence weight; `EvidenceItem.weight` is bounded to [0, 1].
- Nothing below FIRM is stored as a finding; a manual finding is capped at TENTATIVE.
- Every network touch passes the scope gate — HTTP via `probe.send`, container
  commands via `runner.run(scope_targets=…)`.
- Commands are argv lists; user values go through `safe_arg` where a tool could read them as options.
- A tool failure (timeout, missing binary, refusal) is reported as such, never as "not vulnerable".
- Session secrets are never returned over MCP and are dropped when the engagement changes.
- Report submission is two-step (preview token) and requires FIRM+ with impact written.

## Conventions

- Python 3.11+ (CI tests 3.11–3.14), async/await everywhere
- Pydantic models with `frozen=True` for immutability
- No hardcoded paths — use config or environment variables (`KAMBO_*`)
- Tests required for all new functionality; a new check needs a false-positive scenario test
- Adding a tool: implement it, add one `REGISTRY` entry; `tests/test_reporting_and_server.py`
  checks schema ↔ signature parity

## Skill Routing

When the user's request matches an available skill, invoke it via the Skill tool.

| Pattern | Skill |
|---------|-------|
| Start hunting, bug bounty, resume a hunt | `/kambo-hunt` |
| Report, generate report, submit | `/kambo-report` |
| Take a note, what to work on next, blind spots, coverage | `/kambo-notes` |
| Business logic, flow bypass, price manipulation, race condition, chaining | `/kambo-logic-hunt` |
| JS analysis, client-side secrets, source maps, hidden endpoints | `/kambo-js-hunt` |
| GraphQL, introspection, query batching | `/kambo-graphql` |
| WAF bypass, payload blocked | `/kambo-waf-evade` |
| One-liner, recipe, technique catalog | `/kambo-kingrecon` |

### Context feeding

`hunt_context` is the single entry point for engagement state: scope, sessions
(names only), assets with what is new, findings with confidence and triage, the
notes board, blind spots and `next_moves`. Everything it reads is scoped to the
active engagement.

## Feedback loop

The only ground truth is what programs decide. Record it with `finding_triage`
(synced from HackerOne for reports submitted through Kambo); `hunt_context`
shows the accepted/rejected record. Tune checks from that record, not from
self-assessed precision.

## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues for `ktfth/kambo` (via the `gh` CLI). See `docs/agents/issue-tracker.md`.

### Triage labels

Canonical triage roles map 1:1 to label strings (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`). See `docs/agents/triage-labels.md`.

### Domain docs

Single-context layout (`CONTEXT.md` + `docs/adr/` at the repo root). See `docs/agents/domain.md`.
