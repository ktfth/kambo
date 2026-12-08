---
name: kambo-hunt
description: Bug bounty hunt with Kambo — scope, two identities, surface, checks that record their own evidence, and only FIRM+ findings reach a report. Use when starting or resuming a hunt on a program.
triggers:
  - hunt
  - start hunting
  - bug bounty hunt
  - autonomous hunt
---

# Kambo Hunt

Kambo's value is **proof a triager accepts**: the request that was sent, the
response that came back, and a comparison that rules out "that's normal".
Every check sends its requests through the recorder, so evidence exists before
any finding does. You never assert confidence — the checks compute it.

## 0. Start or resume

```
hunt_context()
```

Read `next_moves` first. If `scope` is null, nothing else runs.

## 1. Scope (once per program)

- HackerOne: `platform_fetch_program(handle)` → read the policy (rate limits,
  required header, banned tests) → `platform_fetch_scope(handle, apply=true)`.
- Otherwise: `set_scope(targets, exclusions, engagement_id, platform, handle)`.

If the policy asks for an identification header or a rate, the operator sets
`KAMBO_EXTRA_HEADERS` / `KAMBO_RATE_LIMIT_RPS` before the server starts — say
so and stop if they are missing.

## 2. Two identities (before any authz work)

Ask the operator for two test accounts they own, then:

```
session_set("alice", headers={"Authorization": "Bearer …"})
session_set("bob",   cookies={"session": "…"})
```

Never invent or reuse credentials. Switching engagement drops all sessions.

## 3. Surface

1. `recon_subdomains(domain)` per in-scope apex → live hosts with tech; note
   `new_hosts` (new assets are where the untested bugs are).
2. `scan_api_spec(url)` on API hosts → `object_id_routes` are the BOLA surface,
   `unauthenticated_routes` are worth a direct look.
3. `recon_urls(url)` → URLs with parameters, JS files, API-looking paths.
4. Only when it adds signal: `scan_content`, `scan_params`, `recon_ports`,
   `scan_nuclei(tags=…)` (narrow tags beat a full template run).

## 4. Checks — pick by what the surface shows

| Surface | Check |
|---|---|
| Route with an object id, two sessions | `vuln_authz(url, owner, attacker, owner_marker=…)` |
| Privileged route, admin + low-priv session | `vuln_authz(url, "admin", "user")` |
| Reflected parameter | `vuln_xss`, `vuln_ssti` |
| Parameter that takes a URL | `vuln_ssrf` |
| DB-backed parameter | `vuln_sqli` |
| JWT in auth | `vuln_jwt` |
| Authenticated API with CORS headers | `vuln_cors(url, session)` |
| Dangling-looking subdomain | `vuln_takeover` |
| Public repo of the org | `secret_scan` |
| Anything else (logic, races, chains) | `http_request` per step → `finding_manual` |

Always pass `owner_marker` to `vuln_authz` — a value only the owner's response
contains. Without it the best possible result is FIRM.

## 5. Reading a result

- `finding.recorded: true` → a FIRM/CONFIRMED finding exists (`finding_id`).
  Re-running the same bug merges into it; it never duplicates.
- `finding.lead: true` → TENTATIVE: real signal, not provable yet. Write a
  `note_add(stance="suspected")` with the exchange ids and the missing signal
  (`evidence.gates` says what capped it).
- `status: tool_error | refused | invalid_input` → a failure, **not** a
  negative. Fix and re-run; never record "not vulnerable" from it.

Track vectors with `note_add` / `note_query(view="board")`; `coverage` shows
vectors never touched.

## 6. Before reporting

For each FIRM+ finding: `platform_check_duplicate(handle, keywords)`, then
`finding_annotate(id, impact=…, cvss_vector=…, reproduction_steps=…)`.
Then `/kambo-report`.

## Hard rules

- Stay in scope; Kambo refuses otherwise — never work around a refusal.
- No destructive payloads, no data pulled beyond proof, no brute force,
  no DoS. State-changing authz tests only against objects of your own second
  account.
- Never claim a confidence a check did not return.
