"""Report, notes, context, platform gate and the MCP registry."""

from __future__ import annotations

import inspect
import json

import httpx
import pytest

import kambo.server as srv
from kambo.models import EngagementScope, ScopeTarget
from kambo.scope import get_scope_manager
from kambo.sessions import get_sessions
from kambo.tools import context, notes, platforms, reporting, scope_tool, web

ENG = "id:test-001"


async def _bola_finding(install) -> str:
    get_sessions().set("alice", {"Authorization": "Bearer ALICE-SECRET"}, {"sid": "alice-cookie"})
    get_sessions().set("bob", {"Authorization": "Bearer BOB-SECRET"}, None)

    def server(r: httpx.Request) -> httpx.Response:
        if "authorization" not in r.headers:
            return httpx.Response(401)
        return httpx.Response(200, json={"email": "alice@corp.example"})

    install(server)
    res = await web.vuln_authz("https://api.example.com/orders/9", "alice", "bob", owner_marker="alice@corp.example")
    return res["finding"]["finding_id"]


# ── report ──────────────────────────────────────────────────────────────────


async def test_report_carries_raw_http_and_masks_credentials(web, db) -> None:
    fid = await _bola_finding(web)
    out = await reporting.report_export()
    md = out["markdown"]
    assert fid in json.dumps(out["findings"])
    assert "GET /orders/9 HTTP/1.1" in md
    assert "alice@corp.example" in md
    assert "ALICE-SECRET" not in md and "alice-cookie" not in md
    assert "Authorization: <REDACTED>" in md
    assert "curl -sk -X GET" in md
    assert "Quality Metrics" not in md


async def test_report_without_redaction_keeps_credentials(web, db) -> None:
    await _bola_finding(web)
    out = await reporting.report_export(redact=False)
    assert "ALICE-SECRET" in out["markdown"]


async def test_report_default_excludes_tentative(web, db) -> None:
    ref = await db.save_exchange(engagement_key=ENG, tool="http_request", session="", method="GET",
                                 url="https://a.example.com/", status=200, request_raw="GET / HTTP/1.1\r\n\r\n",
                                 response_raw="HTTP/1.1 200\r\n\r\n")
    await reporting.finding_manual("business_logic", "coupon reuse", "https://a.example.com/", [ref], "d")
    assert (await reporting.report_export())["findings"] == []
    assert len((await reporting.report_export(min_confidence="tentative"))["findings"]) == 1


async def test_triage_outcome_is_recorded(web, db) -> None:
    fid = await _bola_finding(web)
    await reporting.finding_triage(fid, outcome="duplicate")
    assert (await db.get_finding(fid, ENG)).triage_outcome.value == "duplicate"


# ── notes ───────────────────────────────────────────────────────────────────


async def test_note_cannot_claim_confirmed_without_a_finding(db) -> None:
    res = await notes.note_add("xss", "https://a.example.com/", "looks injectable", stance="confirmed")
    assert res["status"] == "invalid_input"


async def test_note_confirmed_with_real_finding_and_board_progression(web, db) -> None:
    fid = await _bola_finding(web)
    await notes.note_add("access_control", "/orders", "ids look sequential", stance="suspected", note_id="n1")
    await notes.note_add("access_control", "/orders", "bob reads alice's order", stance="confirmed",
                         refs=[fid], note_id="n1")
    board = (await notes.note_query())["board"]
    assert board[0]["stance"] == "confirmed" and len(board) == 1
    cov = await notes.note_query(view="coverage")
    assert "access_control" in cov["touched"] and "sqli" in cov["untouched"]


# ── context ─────────────────────────────────────────────────────────────────


async def test_context_asks_for_two_identities_first(db) -> None:
    ctx = await context.hunt_context()
    assert any("two accounts" in m for m in ctx["next_moves"])
    assert ctx["sessions"][0]["name"] == "anon"


async def test_context_flags_findings_without_impact(web, db) -> None:
    fid = await _bola_finding(web)
    ctx = await context.hunt_context()
    assert any(fid in m and "impact" in m for m in ctx["next_moves"])
    assert ctx["exchanges_recorded"] >= 3


async def test_context_never_shows_session_secrets(web, db) -> None:
    await _bola_finding(web)
    assert "ALICE-SECRET" not in json.dumps(await context.hunt_context())


# ── scope switching ─────────────────────────────────────────────────────────


async def test_switching_engagement_drops_sessions(db) -> None:
    get_sessions().set("alice", {"Authorization": "Bearer A"}, None)
    await scope_tool.set_scope(["*.other.example.com"], engagement_id="OTHER")
    assert get_sessions().names() == ["anon"]


async def test_resetting_the_same_engagement_keeps_sessions(db) -> None:
    get_sessions().set("alice", {"Authorization": "Bearer A"}, None)
    await scope_tool.set_scope(["*.example.com"], engagement_id="TEST-001")
    assert "alice" in get_sessions().names()


# ── platform submission gate ────────────────────────────────────────────────


@pytest.fixture
def h1_scope() -> None:
    get_scope_manager().set_scope(EngagementScope(
        engagement_id="TEST-001", platform="hackerone", handle="acme",
        targets=[ScopeTarget(target="*.example.com")], platform_asset_ids={"*.example.com": "4242"},
    ))


async def test_submit_refuses_finding_without_impact(web, db, h1_scope) -> None:
    fid = await _bola_finding(web)
    res = await platforms.platform_submit_report(fid)
    assert res["status"] == "refused"
    assert any("impact" in p for p in res["problems"])


async def test_submit_previews_then_posts_attributes_not_relationships(web, db, h1_scope, monkeypatch) -> None:
    fid = await _bola_finding(web)
    await reporting.finding_annotate(fid, impact="Any user reads any order, including address and phone.")
    posted: list[dict] = []

    async def fake_h1(method: str, path: str, **kwargs):
        posted.append({"method": method, "path": path, **kwargs})
        return {"data": {"id": "123456", "type": "report"}}

    monkeypatch.setattr(platforms, "_h1", fake_h1)
    preview = await platforms.platform_submit_report(fid)
    assert preview["status"] == "preview" and posted == []
    assert "ALICE-SECRET" not in preview["report"]

    done = await platforms.platform_submit_report(fid, confirm_token=preview["confirm_token"])
    assert done["status"] == "submitted"
    body = posted[0]["json"]["data"]
    assert "relationships" not in body
    assert body["attributes"]["team_handle"] == "acme"
    assert body["attributes"]["structured_scope_id"] == 4242
    assert body["attributes"]["severity_rating"] == "high"
    assert (await db.get_finding(fid, ENG)).platform_report_id == "123456"

    again = await platforms.platform_submit_report(fid, confirm_token=preview["confirm_token"])
    assert again["status"] == "refused"


async def test_submit_with_stale_token_only_previews(web, db, h1_scope, monkeypatch) -> None:
    fid = await _bola_finding(web)
    await reporting.finding_annotate(fid, impact="impact")
    monkeypatch.setattr(platforms, "_h1", lambda *a, **k: pytest.fail("must not post"))
    res = await platforms.platform_submit_report(fid, confirm_token="deadbeef0000")
    assert res["status"] == "preview"


async def test_fetch_scope_apply_turns_ineligible_assets_into_exclusions(db, monkeypatch) -> None:
    async def fake_h1(method: str, path: str, **kwargs):
        return {"data": [
            {"id": "1", "attributes": {"asset_identifier": "*.acme.example.com", "asset_type": "WILDCARD",
                                       "eligible_for_submission": True}},
            {"id": "2", "attributes": {"asset_identifier": "legacy.acme.example.com", "asset_type": "URL",
                                       "eligible_for_submission": False}},
            {"id": "3", "attributes": {"asset_identifier": "com.acme.app", "asset_type": "GOOGLE_PLAY_APP_ID",
                                       "eligible_for_submission": True}},
        ], "links": {}}

    monkeypatch.setattr(platforms, "_h1", fake_h1)
    res = await platforms.platform_fetch_scope("acme", apply=True)
    assert res["applied"]["targets"] == ["*.acme.example.com"]
    assert res["applied"]["exclusions"] == ["legacy.acme.example.com"]
    scope = get_scope_manager().scope
    assert scope.handle == "acme" and scope.platform_asset_ids["*.acme.example.com"] == "1"


# ── MCP registry ────────────────────────────────────────────────────────────


def test_every_schema_matches_its_function_signature() -> None:
    for name, entry in srv.REGISTRY.items():
        params = set(inspect.signature(entry.fn).parameters)
        assert params == set(entry.properties), name
        for req in entry.required:
            assert inspect.signature(entry.fn).parameters[req].default is inspect.Parameter.empty, (name, req)


async def test_listed_tools_match_the_registry() -> None:
    names = [t.name for t in await srv.list_tools()]
    assert names == list(srv.REGISTRY) and len(names) == len(set(names))


async def test_unknown_tool_and_unknown_argument_are_reported(db) -> None:
    assert "unknown tool" in (await srv.dispatch("vuln_idor", {}))["error"]
    res = await srv.dispatch("hunt_context", {"mode": "brief"})
    assert res["status"] == "invalid_input" and "mode" in res["detail"]


async def test_missing_required_argument_is_reported(db) -> None:
    res = await srv.dispatch("vuln_xss", {"url": "https://a.example.com/"})
    assert res["status"] == "invalid_input" and "parameter" in res["detail"]


async def test_call_tool_returns_json_text(db) -> None:
    out = await srv.call_tool("hunt_context", {})
    assert json.loads(out[0].text)["scope"]["engagement"] == "TEST-001"
