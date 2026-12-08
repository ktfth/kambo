"""Kambo MCP server — one registry, every tool defined once.

Each entry binds the MCP schema to the implementation; ``call_tool`` passes the
arguments straight through as keyword arguments, so a schema and its function
cannot drift apart without a test noticing (tests/test_server.py).
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from kambo.tools import checks, context, notes, platforms, recon, reporting, scan, scope_tool, web

server = Server("kambo")

# -- schema helpers ---------------------------------------------------------


def _s(desc: str, **extra: Any) -> dict[str, Any]:
    return {"type": "string", "description": desc, **extra}


def _i(desc: str, **extra: Any) -> dict[str, Any]:
    return {"type": "integer", "description": desc, **extra}


def _b(desc: str) -> dict[str, Any]:
    return {"type": "boolean", "description": desc}


def _arr(desc: str) -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string"}, "description": desc}


def _obj(desc: str) -> dict[str, Any]:
    return {"type": "object", "additionalProperties": {"type": "string"}, "description": desc}


_SESSION = _s("Named session (session_set) whose headers/cookies to send; default 'anon'")
_METHOD = _s("HTTP method", default="GET")
_PARAM = _s("Parameter to inject into (query/form key, or dotted JSON path)")
_BODY = {"type": "object", "description": "Request body fields (form or JSON) — the injected parameter is replaced in it"}
_BODY_TYPE = _s("Where the parameter lives", enum=["query", "form", "json"], default="query")


@dataclass(frozen=True)
class Entry:
    description: str
    properties: dict[str, Any]
    required: tuple[str, ...]
    fn: Callable[..., Awaitable[dict[str, Any]]]

    def tool(self, name: str) -> Tool:
        return Tool(
            name=name,
            description=self.description,
            inputSchema={"type": "object", "properties": self.properties, "required": list(self.required)},
        )


REGISTRY: dict[str, Entry] = {
    # ── engagement ───────────────────────────────────────────────────────
    "set_scope": Entry(
        "Set the engagement scope. Nothing touches a host outside it — every command and every HTTP "
        "request (including redirect hops) is checked. Switching engagement drops all sessions.",
        {"targets": _arr("Domains, *.wildcards, IPs, CIDRs or URLs"),
         "exclusions": _arr("Out-of-scope patterns (win over targets)"),
         "engagement_id": _s("Stable id for this program, e.g. h1:acme"),
         "platform": _s("hackerone, bugcrowd, intigriti…"),
         "handle": _s("Program handle on the platform")},
        ("targets",), scope_tool.set_scope),
    "hunt_context": Entry(
        "Where the engagement stands: scope, sessions, assets (with what is new), findings with their "
        "confidence and triage, the notes board, blind spots and the next moves. Call it first.",
        {"target": _s("Optional filter on findings/notes target")}, (), context.hunt_context),
    "container_status": Entry(
        "Check the Kali container and list any tool binaries missing from it.", {}, (),
        scope_tool.container_status),
    "session_set": Entry(
        "Define a named identity (headers and/or cookies) used by checks via `session`. Authorization "
        "bugs need two: the object owner and a second account. Values are never echoed back.",
        {"name": _s("Session name, e.g. alice, bob, admin"),
         "headers": _obj("Headers, e.g. {\"Authorization\": \"Bearer …\"}"),
         "cookies": _obj("Cookies, e.g. {\"session\": \"…\"}"),
         "remove": _b("Delete this session instead")},
        ("name",), web.session_set),
    "http_request": Entry(
        "Send one request as a session and record it (returns an exchange id X… usable as evidence in "
        "finding_manual). For logic bugs, replays and anything the checks don't cover.",
        {"method": _METHOD, "url": _s("Full URL"), "session": _SESSION,
         "headers": _obj("Extra headers (override session headers)"),
         "body": {"description": "Body: object for json/form, string for raw"},
         "body_type": _s("json, form or raw", enum=["json", "form", "raw"], default="json"),
         "follow_redirects": _b("Follow in-scope redirects (each hop recorded)")},
        ("method", "url"), web.http_request),
    # ── recon ────────────────────────────────────────────────────────────
    "recon_subdomains": Entry(
        "Passive subdomains (subfinder), scope-filtered, then live probe (httpx: status, title, tech). "
        "Reports which hosts are new since the last run.",
        {"domain": _s("Apex domain"), "probe_live": _b("Probe for live web services (default true)")},
        ("domain",), recon.recon_subdomains),
    "recon_urls": Entry(
        "Crawl (katana) plus archived URLs (gau) for a live host; returns URLs with parameters, JS files "
        "and API-looking paths.",
        {"url": _s("Base URL of a live host"), "depth": _i("Crawl depth 1-5", default=2)},
        ("url",), recon.recon_urls),
    "recon_ports": Entry(
        "nmap open ports (optionally with service versions).",
        {"target": _s("Host or IP"), "ports": _s("'top-1000' or '80,443,8000-8100'", default="top-1000"),
         "service_detection": _b("Add -sV")},
        ("target",), recon.recon_ports),
    # ── surface scans ────────────────────────────────────────────────────
    "scan_content": Entry(
        "Hidden files/directories with ffuf (auto-calibrated, so catch-all 200s don't flood results).",
        {"url": _s("Base URL"), "wordlist": _s("Path under /usr/share/seclists/ or /wordlists/custom/"),
         "extensions": _s("e.g. .php,.bak"), "session": _SESSION},
        ("url",), scan.scan_content),
    "scan_api_spec": Entry(
        "Find and parse an OpenAPI/Swagger document into endpoints; highlights object-id routes (BOLA "
        "surface) and routes that declare no auth.",
        {"url": _s("Base URL"), "spec_url": _s("Known spec URL (skips discovery)"), "session": _SESSION},
        ("url",), scan.scan_api_spec),
    "scan_params": Entry(
        "Hidden parameter discovery (arjun).",
        {"url": _s("URL"), "method": _s("GET, POST, JSON or XML", default="GET"), "session": _SESSION},
        ("url",), scan.scan_params),
    "scan_nuclei": Entry(
        "nuclei templates at the program's rate; each match stores nuclei's request/response and becomes "
        "a FIRM finding to reproduce by hand.",
        {"target": _s("URL"), "tags": _s("e.g. exposure,misconfig,takeover"),
         "severity": _s("Comma list", default="low,medium,high,critical"), "session": _SESSION},
        ("target",), scan.scan_nuclei),
    # ── checks ───────────────────────────────────────────────────────────
    "vuln_authz": Entry(
        "Broken access control (BOLA/IDOR, and BFLA with owner=admin). Sends the same request as the "
        "owner, as a second account and anonymously. CONFIRMED needs the owner's private marker in the "
        "attacker's response and the anonymous request refused.",
        {"url": _s("Request URL of an object/function the owner can access"),
         "owner_session": _s("Session that owns the object (or the admin)"),
         "attacker_session": _s("Different account that must not access it"),
         "method": _METHOD, "body": {"description": "Request body"},
         "body_type": _s("json, form or raw", enum=["json", "form", "raw"], default="json"),
         "owner_marker": _s("A value only the owner's response contains (their email, an order id)")},
        ("url", "owner_session", "attacker_session"), web.vuln_authz),
    "vuln_xss": Entry(
        "Reflected XSS: entropy marker, then tag/quote breakout; checks the response is HTML. Max FIRM — "
        "confirm execution in a browser.",
        {"url": _s("URL"), "parameter": _PARAM, "method": _METHOD, "body": _BODY,
         "body_type": _BODY_TYPE, "session": _SESSION},
        ("url", "parameter"), web.vuln_xss),
    "vuln_ssti": Entry(
        "Server-side template injection across common syntaxes; CONFIRMED when two unrelated arithmetic "
        "canaries both evaluate.",
        {"url": _s("URL"), "parameter": _PARAM, "method": _METHOD, "body": _BODY,
         "body_type": _BODY_TYPE, "session": _SESSION},
        ("url", "parameter"), web.vuln_ssti),
    "vuln_sqli": Entry(
        "SQL injection with sqlmap — detection plus proof (banner, current user), never --dump. The "
        "payload is replayed through the recorder so the report has a real request.",
        {"url": _s("URL (GET parameters in the query)"), "parameter": _s("Parameter to test (-p)"),
         "method": _METHOD, "data": _s("POST body, e.g. id=1&x=2"), "session": _SESSION,
         "level": _i("1-5", default=2), "risk": _i("1-3", default=1)},
        ("url",), checks.vuln_sqli),
    "vuln_ssrf": Entry(
        "Blind SSRF via an out-of-band listener (interactsh): each probe has its own tag, so a callback "
        "names the exact request that caused it.",
        {"url": _s("URL"), "parameter": _PARAM, "method": _METHOD, "body": _BODY,
         "body_type": _BODY_TYPE, "session": _SESSION},
        ("url", "parameter"), web.vuln_ssrf),
    "vuln_cors": Entry(
        "CORS: arbitrary, null, prefix/suffix-bypass and http origins; only credentialed reflection that "
        "exposes user data counts. Returns a PoC page.",
        {"url": _s("Authenticated endpoint URL"), "session": _SESSION}, ("url",), web.vuln_cors),
    "vuln_jwt": Entry(
        "JWT forgery sent to the target: unverified signature, alg=none, weak HMAC secret (re-signed). "
        "Counts only when the forgery is accepted like the real token and garbage is refused.",
        {"url": _s("Endpoint that requires the token"), "token": _s("A valid JWT"),
         "location": _s("bearer | cookie:<name> | header:<name>", default="bearer"),
         "method": _METHOD, "session": _SESSION},
        ("url", "token"), web.vuln_jwt),
    "vuln_takeover": Entry(
        "Subdomain takeover: dangling CNAME, NXDOMAIN and the provider's unclaimed-resource page.",
        {"host": _s("Subdomain")}, ("host",), checks.vuln_takeover),
    "secret_scan": Entry(
        "trufflehog over a public repo of the target; verified credentials become findings. Verification "
        "calls the provider's API with the key (read-only) — pass verify=false if the program forbids it.",
        {"repo_url": _s("https://github.com/<org>/<repo>"),
         "verify": _b("Let trufflehog verify keys against provider APIs (default true)")},
        ("repo_url",), checks.secret_scan),
    # ── findings & report ────────────────────────────────────────────────
    "finding_manual": Entry(
        "Record a finding you established by hand from recorded exchanges (X… ids from http_request or "
        "checks). Capped at TENTATIVE — the exchanges are real, the interpretation is yours.",
        {"vuln_class": _s("e.g. business_logic, race, access_control"), "title": _s("Report title"),
         "target": _s("Affected URL"), "exchange_ids": _arr("Recorded exchange ids"),
         "description": _s("What is wrong"), "severity": _s("critical|high|medium|low|info", default="medium"),
         "impact": _s("Concrete impact"), "reproduction_steps": _arr("Steps"), "parameter": _s("Parameter")},
        ("vuln_class", "title", "target", "exchange_ids", "description"), reporting.finding_manual),
    "finding_annotate": Entry(
        "Edit a finding's human parts (title, description, impact, steps, severity, CVSS vector — score is "
        "computed). Evidence and confidence cannot be edited.",
        {"finding_id": _s("F-…"), "title": _s("Title"), "description": _s("Summary"), "impact": _s("Impact"),
         "reproduction_steps": _arr("Steps"), "severity": _s("critical|high|medium|low|info"),
         "cvss_vector": _s("CVSS:3.1/AV:N/AC:L/…")},
        ("finding_id",), reporting.finding_annotate),
    "finding_triage": Entry(
        "Record the program's decision (resolved, triaged, duplicate, informative, not_applicable, spam) "
        "and payout. Without outcome, syncs a finding submitted through Kambo from HackerOne.",
        {"finding_id": _s("F-…"),
         "outcome": _s("Decision", enum=["pending", "resolved", "triaged", "duplicate", "informative",
                                         "not_applicable", "spam"]),
         "payout": {"type": "number", "description": "Bounty paid"}},
        ("finding_id",), reporting.finding_triage),
    "report_export": Entry(
        "Markdown report built from recorded evidence: raw requests/responses (credentials masked) and a "
        "curl per exchange. Written to output/reports/.",
        {"finding_ids": _arr("Specific findings (default: all at min_confidence)"),
         "min_confidence": _s("tentative|firm|confirmed", default="firm"),
         "redact": _b("Mask credential headers (default true)")},
        (), reporting.report_export),
    # ── notes ────────────────────────────────────────────────────────────
    "note_add": Entry(
        "Working memory per attack vector. Stance: untested, suspected, probing, ruled_out, or confirmed "
        "(refs must name an existing finding). Reuse note_id to move a vector forward.",
        {"vector": _s("Attack vector (access_control, function_level_authz, sqli, xss, ssrf, ssti, jwt, "
                      "cors, business_logic, race, graphql, subdomain_takeover, secrets, …)"),
         "target": _s("Asset or endpoint"), "observation": _s("What you saw"),
         "stance": _s("Stance", default="untested"), "refs": _arr("F-… / X… / URLs"),
         "note_id": _s("Stable id to supersede earlier notes")},
        ("vector", "target", "observation"), notes.note_add),
    "note_query": Entry(
        "Read notes as board (what next), list, or coverage (vectors never touched).",
        {"view": _s("board|list|coverage", default="board"), "vector": _s("Filter"), "target": _s("Filter"),
         "keyword": _s("Filter"), "limit": _i("Max rows", default=50)},
        (), notes.note_query),
    # ── platform (HackerOne) ─────────────────────────────────────────────
    "platform_fetch_program": Entry(
        "HackerOne program details and policy text.", {"handle": _s("Program handle")}, ("handle",),
        platforms.platform_fetch_program),
    "platform_fetch_scope": Entry(
        "HackerOne structured scope; apply=true makes it the active scope (ineligible assets become "
        "exclusions).",
        {"handle": _s("Program handle"), "apply": _b("Activate as the engagement scope")},
        ("handle",), platforms.platform_fetch_scope),
    "platform_check_duplicate": Entry(
        "Search the program's disclosed reports and your own reports for title keywords.",
        {"handle": _s("Program handle"), "keywords": _arr("Endpoint, parameter, bug class…")},
        ("handle", "keywords"), platforms.platform_check_duplicate),
    "platform_submit_report": Entry(
        "Submit a FIRM+ finding (with impact) to HackerOne. First call returns a preview and confirm_token; "
        "a second call with that token submits. Never allowlist this tool.",
        {"finding_id": _s("F-…"), "weakness_id": _i("HackerOne weakness id"),
         "structured_scope_id": _s("Asset id (auto-matched from the applied scope)"),
         "confirm_token": _s("Token from the preview")},
        ("finding_id",), platforms.platform_submit_report),
}


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [entry.tool(name) for name, entry in REGISTRY.items()]


async def dispatch(name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    entry = REGISTRY.get(name)
    if entry is None:
        return {"error": f"unknown tool: {name}"}
    args = dict(arguments or {})
    unknown = sorted(set(args) - set(entry.properties))
    if unknown:
        return {"status": "invalid_input", "detail": f"unknown argument(s) for {name}: {unknown}"}
    missing = [r for r in entry.required if r not in args]
    if missing:
        return {"status": "invalid_input", "detail": f"missing required argument(s): {missing}"}
    return await entry.fn(**args)


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[TextContent]:
    try:
        result = await dispatch(name, arguments)
    except Exception as exc:  # last resort: never crash the stdio loop
        result = {"status": "error", "error": f"{exc.__class__.__name__}: {exc}"}
    return [TextContent(type="text", text=json.dumps(result, indent=2, default=str))]


def main() -> None:
    """Run the Kambo MCP server over stdio."""
    from kambo.database import close_database, get_database
    from kambo.env_loader import load_dotenv

    load_dotenv()

    async def run() -> None:
        await get_database()
        try:
            async with stdio_server() as (read_stream, write_stream):
                await server.run(read_stream, write_stream, server.create_initialization_options())
        finally:
            await close_database()

    asyncio.run(run())


if __name__ == "__main__":
    main()
