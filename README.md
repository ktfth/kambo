# Kambo — Bug Bounty MCP Server

> **[English](#english)** | **[Português](#portugues)**

---

<a id="english"></a>

## English

Kambo is an MCP server that lets an AI assistant (Claude Code) hunt bugs on a
bug bounty program and hand you findings a triager will accept: each one comes
with the **requests that were sent, the responses that came back, and the
comparison that rules out "that's normal"** — recorded by Kambo itself, not
described by the model.

```
Claude Code ⇄ MCP (stdio) ⇄ Kambo ─┬─ HTTP probe ── target   (scope, rate, identity, recording)
                                   ├─ Docker ── Kali tools   (argv, real timeouts, scope)
                                   └─ SQLite: exchanges · findings · assets · notes
```

### How a finding is born

1. A check (e.g. `vuln_authz`) sends real requests through the probe. Every
   request/response is stored and gets an id (`X12`).
2. The check compares them (owner vs second account vs anonymous, baseline vs
   payload, real token vs forged token…) and builds an evidence chain.
3. Only a chain of **FIRM** or **CONFIRMED** becomes a finding. TENTATIVE is a
   *lead* returned to you. The same bug found twice is one finding.
4. You write the impact (`finding_annotate`); `report_export` renders the raw
   HTTP and a `curl` per exchange, credentials masked.

The model cannot set confidence: no tool argument becomes evidence.

### Requirements

- Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or pip)
- Docker Desktop / Docker Engine

### Install

```bash
git clone <repo-url> && cd kambo
docker compose build        # Kali image with subfinder, httpx, katana, gau, nuclei, interactsh, ffuf, sqlmap, arjun, trufflehog
docker compose up -d
uv sync                     # or: python -m venv .venv && .venv/bin/pip install -e ".[dev]"
```

The repo's `.mcp.json` starts the server with `uv run kambo` from the project
directory — no machine-specific paths. Check readiness with the
`container_status` tool (it lists any missing binary).

### Configuration (`KAMBO_*`)

| Variable | Default | What for |
|---|---|---|
| `KAMBO_RATE_LIMIT_RPS` | `5` | Requests/second per host (probe and container tools) |
| `KAMBO_EXTRA_HEADERS` | — | JSON headers on every request, e.g. `{"X-Bugbounty":"h1-you"}` |
| `KAMBO_USER_AGENT` | `… kambo` | User-Agent on every request |
| `KAMBO_PROXY` | — | Proxy for the probe (Caido/Burp on the host) |
| `KAMBO_CONTAINER_PROXY` | — | Same proxy as seen from the container, e.g. `http://host.docker.internal:8080` |
| `KAMBO_OOB_SERVER` / `KAMBO_OOB_TOKEN` | interactsh public | Your own interactsh server for blind SSRF |
| `KAMBO_DOCKER_TIMEOUT` | `300` | Default command timeout (seconds) |
| `KAMBO_OUTPUT_DIR` / `KAMBO_DB_PATH` | `./output` | Reports and the SQLite store |
| `HACKERONE_API_USER` / `HACKERONE_API_TOKEN` | — | HackerOne Hacker API (read from `.env`) |

### Tools (31)

| Area | Tools |
|---|---|
| Engagement | `set_scope`, `hunt_context`, `container_status`, `session_set`, `http_request` |
| Recon | `recon_subdomains` (subfinder + httpx, new-asset detection), `recon_urls` (katana + gau), `recon_ports` |
| Surface | `scan_content` (ffuf `-ac`), `scan_api_spec` (parses OpenAPI), `scan_params` (arjun), `scan_nuclei` |
| Checks | `vuln_authz` (BOLA/BFLA, 3 identities), `vuln_xss`, `vuln_ssti`, `vuln_sqli`, `vuln_ssrf` (OOB), `vuln_cors`, `vuln_jwt` (forgeries sent to target), `vuln_takeover`, `secret_scan` |
| Findings | `finding_manual`, `finding_annotate`, `finding_triage`, `report_export` |
| Notes | `note_add`, `note_query` |
| HackerOne | `platform_fetch_program`, `platform_fetch_scope` (`apply`), `platform_check_duplicate`, `platform_submit_report` (preview → confirm) |

### Safety

- Every request — including each redirect hop — and every container command
  is checked against the scope; exclusions win.
- Commands are argument vectors (no shell); option-looking values are refused.
- sqlmap stops at banner/current user; no `--dump`. No brute force tools.
- Sessions live in memory, are never echoed back, and are dropped when the
  engagement changes.
- Submitting to HackerOne takes two calls (preview, then confirm token). Do
  not allowlist `platform_submit_report`.

---

<a id="portugues"></a>

## Português

Kambo é um servidor MCP para caçar bugs em programas de bug bounty com um
assistente (Claude Code) e entregar achados que o triager aceita: cada um vem
com **as requisições enviadas, as respostas recebidas e a comparação que
descarta "isso é normal"**, gravadas pelo próprio Kambo, não descritas pelo
modelo.

### Como nasce um achado

1. Um check (ex.: `vuln_authz`) envia requisições reais pelo probe; cada
   requisição/resposta é gravada e recebe um id (`X12`).
2. O check compara (dono × segunda conta × anônimo, linha de base × payload,
   token real × forjado…) e monta a cadeia de evidência.
3. Só cadeia **FIRM** ou **CONFIRMED** vira achado; TENTATIVE volta como
   *pista*. O mesmo bug encontrado duas vezes é um achado só.
4. Você escreve o impacto (`finding_annotate`); `report_export` gera o HTTP
   bruto e um `curl` por troca, com credenciais mascaradas.

O modelo não define confiança: nenhum argumento de tool vira evidência.

### Instalação

```bash
docker compose build && docker compose up -d
uv sync
```

O `.mcp.json` do repositório sobe o servidor com `uv run kambo`. Confira com
`container_status`. Configure rate, header de identificação exigido pelo
programa e proxy pelas variáveis `KAMBO_*` da tabela acima.

### Fluxo

`hunt_context` → `platform_fetch_scope(apply=true)` ou `set_scope` → duas
contas com `session_set` → `recon_subdomains` / `scan_api_spec` /
`recon_urls` → checks → `finding_annotate` → `report_export` →
`platform_submit_report` (prévia, depois confirmação) → `finding_triage`.
Veja `.claude/skills/kambo-hunt/SKILL.md`.
