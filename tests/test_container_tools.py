"""Tools that drive container binaries: argv shape, parsing, scope filtering."""

from __future__ import annotations

import json

import httpx

from kambo.tools import checks, recon, scan

ENG = "id:test-001"

SQLMAP_OUT = """
[INFO] testing connection to the target URL
sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 4821=4821

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: id=1 AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)
---
back-end DBMS: MySQL >= 5.0.12
banner: '8.0.33-0ubuntu0.22.04.2'
current user: 'app@localhost'
"""


async def test_sqli_with_banner_is_confirmed_and_payload_replayed(web, db, runner) -> None:
    runner.outputs["sqlmap"] = SQLMAP_OUT
    seen = web(lambda r: httpx.Response(200, text="item"))
    res = await checks.vuln_sqli("https://shop.example.com/item?id=1", parameter="id")
    assert res["evidence"]["confidence"] == "confirmed"
    assert res["replay_ref"].startswith("X")
    assert seen[0].url.query == b"id=1%20AND%204821=4821" or "4821" in str(seen[0].url)
    argv = runner.calls[0]
    assert "--dump" not in argv and "--banner" in argv
    assert argv[argv.index("-p") + 1] == "id"


async def test_sqli_negative_is_not_recorded(web, db, runner) -> None:
    runner.outputs["sqlmap"] = "[WARNING] all tested parameters do not appear to be injectable."
    res = await checks.vuln_sqli("https://shop.example.com/item?id=1")
    assert res["finding"]["recorded"] is False


async def test_sqli_missing_binary_is_reported_not_negative(web, db, runner) -> None:
    runner.outputs["sqlmap"] = (127, "", "sqlmap: not found")
    res = await checks.vuln_sqli("https://shop.example.com/item?id=1")
    assert res["status"] == "tool_error" and res["reason"] == "missing_binary"


async def test_sqli_refuses_option_injection_in_parameter(db, runner) -> None:
    res = await checks.vuln_sqli("https://shop.example.com/item?id=1", parameter="--os-shell")
    assert res["status"] == "invalid_input"
    assert runner.calls == []


async def test_out_of_scope_target_never_reaches_the_runner(db, runner) -> None:
    res = await checks.vuln_sqli("https://evil.test/item?id=1")
    assert res["status"] == "refused" and runner.calls == []


async def test_takeover_third_party_cname_with_unclaimed_page_is_firm(web, db, runner) -> None:
    runner.outputs["dig"] = "old-site.github.io.\n"
    web(lambda r: httpx.Response(404, text="There isn't a GitHub Pages site here."))
    res = await checks.vuln_takeover("docs.example.com")
    assert res["finding"]["recorded"] is True
    assert res["evidence"]["confidence"] == "firm"


async def test_takeover_account_bound_cname_is_ruled_out(web, db, runner) -> None:
    runner.outputs["dig"] = "my-lb-123.us-east-1.elb.amazonaws.com.\n"
    res = await checks.vuln_takeover("api.example.com")
    assert res["finding"]["recorded"] is False


async def test_secret_scan_verified_becomes_finding_unverified_stays_lead(db, runner) -> None:
    git = {"SourceMetadata": {"Data": {"Git": {"file": "config.js", "commit": "abcdef1234567", "line": 3}}}}
    runner.outputs["trufflehog"] = "\n".join([
        json.dumps({"DetectorName": "Stripe", "Verified": True, "Redacted": "sk_live_****", **git}),
        json.dumps({"DetectorName": "Generic", "Verified": False, "Redacted": "x****", **git}),
    ])
    res = await checks.secret_scan("https://github.com/acme/web")
    assert len(res["verified"]) == 1 and res["verified"][0]["finding"]["recorded"] is True
    assert len(res["unverified_leads"]) == 1
    findings = await db.list_findings(ENG)
    assert [f.vuln_class for f in findings] == ["leaked_secret"]


async def test_subdomains_are_scope_filtered_and_new_ones_flagged(db, runner) -> None:
    runner.outputs["subfinder"] = "a.example.com\nblocked.example.com\nb.example.com\nexample.org\n"
    runner.outputs["httpx"] = json.dumps({"url": "https://a.example.com", "status_code": 200, "title": "A",
                                          "tech": ["nginx"]})
    first = await recon.recon_subdomains("example.com")
    assert first["hosts"] == 2 and first["out_of_scope_dropped"] == 2
    assert sorted(first["new_hosts"]) == ["a.example.com", "b.example.com"]
    assert first["live"][0]["tech"] == ["nginx"]

    runner.outputs["subfinder"] = "a.example.com\nc.example.com\n"
    second = await recon.recon_subdomains("example.com", probe_live=False)
    assert second["new_hosts"] == ["c.example.com"]


async def test_content_scan_uses_autocalibration_and_program_rate(db, runner) -> None:
    await scan.scan_content("https://app.example.com/")
    argv = runner.calls[0]
    assert "-ac" in argv and "-rate" in argv
    assert argv[argv.index("-w") + 1].startswith("/usr/share/seclists/")


async def test_content_scan_refuses_wordlists_outside_known_roots(db, runner) -> None:
    res = await scan.scan_content("https://app.example.com/", wordlist="/etc/shadow")
    assert res["status"] == "invalid_input" and runner.calls == []


SPEC = {
    "openapi": "3.0.0",
    "servers": [{"url": "https://api.example.com/v1"}],
    "security": [{"bearer": []}],
    "paths": {
        "/orders/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
        "/health": {"get": {"security": []}},
    },
}


async def test_api_spec_is_parsed_into_endpoints(web, db) -> None:
    web(lambda r: httpx.Response(200, json=SPEC) if r.url.path == "/openapi.json" else httpx.Response(404))
    res = await scan.scan_api_spec("https://api.example.com/")
    assert res["endpoints"] == 2
    assert [e["url"] for e in res["object_id_routes"]] == ["https://api.example.com/v1/orders/{id}"]
    assert [e["url"] for e in res["unauthenticated_routes"]] == ["https://api.example.com/v1/health"]


async def test_spa_catch_all_is_not_mistaken_for_a_spec(web, db) -> None:
    web(lambda r: httpx.Response(200, text="<!doctype html><div id=root></div>"))
    res = await scan.scan_api_spec("https://app.example.com/")
    assert res["spec"] is None


async def test_nuclei_match_keeps_request_and_response(db, runner) -> None:
    runner.outputs["nuclei"] = json.dumps({
        "template-id": "git-config", "info": {"name": "Git config exposed", "severity": "medium"},
        "matched-at": "https://app.example.com/.git/config", "request": "GET /.git/config HTTP/1.1",
        "response": "HTTP/1.1 200 OK\r\n\r\n[core]",
    })
    res = await scan.scan_nuclei("https://app.example.com/")
    match = res["matches"][0]
    assert match["finding"]["recorded"] is True
    rows = await db.get_exchanges([match["ref"]], ENG)
    assert "[core]" in rows[0]["response_raw"]
