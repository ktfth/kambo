"""The probe is the evidence and scope chokepoint for every web check."""

from __future__ import annotations

import httpx
import pytest

from kambo.probe import get_probe
from kambo.scope import ScopeViolationError
from kambo.sessions import get_sessions


async def test_out_of_scope_url_is_refused_before_sending(web) -> None:
    seen = web(lambda r: httpx.Response(200))
    with pytest.raises(ScopeViolationError):
        await get_probe().send("GET", "https://evil.test/", tool="t")
    assert seen == []


async def test_excluded_host_is_refused(web) -> None:
    seen = web(lambda r: httpx.Response(200))
    with pytest.raises(ScopeViolationError):
        await get_probe().send("GET", "https://blocked.example.com/", tool="t")
    assert seen == []


async def test_redirect_to_out_of_scope_host_is_not_followed(web) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "app.example.com":
            return httpx.Response(302, headers={"Location": "https://evil.test/steal"})
        return httpx.Response(200, text="should never be reached")

    seen = web(handler)
    ex = await get_probe().send("GET", "https://app.example.com/", tool="t", follow_redirects=True)
    assert [r.url.host for r in seen] == ["app.example.com"]
    assert "not followed" in ex.error


async def test_in_scope_redirects_are_followed_and_each_hop_recorded(web) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "/b"})
        return httpx.Response(200, text="final")

    web(handler)
    ex = await get_probe().send("GET", "https://app.example.com/a", tool="t", follow_redirects=True)
    assert ex.body == "final"
    assert len(ex.redirects) == 1 and ex.redirects[0].startswith("X")


async def test_session_headers_and_cookies_are_sent(web) -> None:
    seen = web(lambda r: httpx.Response(200))
    get_sessions().set("alice", {"Authorization": "Bearer A"}, {"sid": "1"})
    await get_probe().send("GET", "https://app.example.com/", tool="t", session="alice")
    assert seen[0].headers["authorization"] == "Bearer A"
    assert seen[0].headers["cookie"] == "sid=1"


async def test_set_cookie_from_one_request_does_not_leak_into_the_next(web) -> None:
    seen = web(lambda r: httpx.Response(200, headers={"Set-Cookie": "leak=1; Path=/"}))
    await get_probe().send("GET", "https://app.example.com/", tool="t")
    await get_probe().send("GET", "https://app.example.com/", tool="t")
    assert "cookie" not in seen[1].headers


async def test_program_header_and_user_agent_apply_to_every_request(web, monkeypatch) -> None:
    monkeypatch.setenv("KAMBO_EXTRA_HEADERS", '{"X-Bugbounty": "h1-me"}')
    monkeypatch.setenv("KAMBO_USER_AGENT", "kambo-test")
    from kambo.probe import HttpProbe, set_probe

    seen: list[httpx.Request] = []
    set_probe(HttpProbe(transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200))))
    await get_probe().send("GET", "https://app.example.com/", tool="t")
    assert seen[0].headers["x-bugbounty"] == "h1-me"
    assert seen[0].headers["user-agent"] == "kambo-test"


async def test_explicit_header_overrides_session_header_case_insensitively(web) -> None:
    seen = web(lambda r: httpx.Response(200))
    get_sessions().set("alice", {"Authorization": "Bearer A"}, None)
    await get_probe().send("GET", "https://app.example.com/", tool="t", session="alice",
                           headers={"authorization": "Bearer forged"})
    assert seen[0].headers.get_list("authorization") == ["Bearer forged"]


async def test_exchange_is_recorded_with_raw_request_and_response(web, db) -> None:
    web(lambda r: httpx.Response(201, text="created", headers={"X-Test": "1"}))
    ex = await get_probe().send("POST", "https://app.example.com/items?a=1", tool="t", json_body={"n": 1})
    rows = await db.get_exchanges([ex.ref], "id:test-001")
    assert rows and rows[0]["status"] == 201
    assert rows[0]["request_raw"].startswith("POST /items?a=1 HTTP/1.1")
    assert '{"n":1}' in rows[0]["request_raw"].replace(" ", "")
    assert "created" in rows[0]["response_raw"]


async def test_unknown_session_is_an_error_not_an_anonymous_request(web) -> None:
    seen = web(lambda r: httpx.Response(200))
    with pytest.raises(ValueError):
        await get_probe().send("GET", "https://app.example.com/", tool="t", session="nobody")
    assert seen == []
