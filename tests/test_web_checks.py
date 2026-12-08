"""HTTP checks against simulated targets — each scenario is a real server
behaviour, including the classic false positives the old checks reported."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import httpx
import pytest

from kambo.sessions import get_sessions
from kambo.tools import web as checks

ENG = "id:test-001"


def _who(request: httpx.Request) -> str:
    auth = request.headers.get("authorization", "")
    return {"Bearer A": "alice", "Bearer B": "bob"}.get(auth, "anon")


@pytest.fixture
def two_users() -> None:
    get_sessions().set("alice", {"Authorization": "Bearer A"}, None)
    get_sessions().set("bob", {"Authorization": "Bearer B"}, None)


# ── vuln_authz ──────────────────────────────────────────────────────────────


async def test_bola_confirmed_with_marker_and_anon_denied(web, db, two_users) -> None:
    def server(r: httpx.Request) -> httpx.Response:
        if _who(r) == "anon":
            return httpx.Response(401, json={"error": "login"})
        # Broken: any logged-in user gets alice's order.
        return httpx.Response(200, json={"order": 77, "email": "alice@corp.example", "ts": time.time_ns()})

    web(server)
    res = await checks.vuln_authz("https://api.example.com/orders/77", "alice", "bob",
                               owner_marker="alice@corp.example")
    assert res["evidence"]["confidence"] == "confirmed"
    finding = await db.get_finding(res["finding"]["finding_id"], ENG)
    assert len(finding.exchange_ids) >= 3  # owner, attacker, anon all on record


async def test_bola_without_marker_is_capped_at_firm(web, db, two_users) -> None:
    web(lambda r: httpx.Response(401) if _who(r) == "anon" else httpx.Response(200, json={"order": 77}))
    res = await checks.vuln_authz("https://api.example.com/orders/77", "alice", "bob")
    assert res["evidence"]["confidence"] == "firm"
    assert any("owner_marker" in g for g in res["evidence"]["gates"])


async def test_public_object_is_not_bola(web, db, two_users) -> None:
    web(lambda r: httpx.Response(200, json={"product": "public catalogue item"}))
    res = await checks.vuln_authz("https://api.example.com/products/1", "alice", "bob",
                               owner_marker="public catalogue item")
    assert res["evidence"]["confidence"] == "tentative"
    assert res["finding"]["recorded"] is False


async def test_attacker_denied_is_not_a_finding(web, db, two_users) -> None:
    web(lambda r: httpx.Response(200, json={"email": "alice@corp.example"}) if _who(r) == "alice"
        else httpx.Response(403))
    res = await checks.vuln_authz("https://api.example.com/orders/77", "alice", "bob",
                               owner_marker="alice@corp.example")
    assert res["finding"]["recorded"] is False
    assert any("denied" in c for c in res["evidence"]["fp_checks_performed"])


async def test_attackers_own_view_differs_so_no_finding(web, db, two_users) -> None:
    # Old check flagged "bodies differ" as BOLA; here each user sees their own data.
    def server(r: httpx.Request) -> httpx.Response:
        who = _who(r)
        if who == "anon":
            return httpx.Response(401)
        return httpx.Response(200, json={"me": who, "orders": [f"{who}-order-{i}" for i in range(20)]})

    web(server)
    res = await checks.vuln_authz("https://api.example.com/me/orders", "alice", "bob", owner_marker="alice-order-1")
    assert res["finding"]["recorded"] is False


async def test_owner_must_be_able_to_read_the_object(web, db, two_users) -> None:
    web(lambda r: httpx.Response(404))
    res = await checks.vuln_authz("https://api.example.com/orders/1", "alice", "bob")
    assert res["status"] == "precondition_failed"


# ── vuln_xss ────────────────────────────────────────────────────────────────


def _reflect(content_type: str, encode: bool = False):
    def server(r: httpx.Request) -> httpx.Response:
        q = r.url.params.get("q", "")
        if encode:
            q = q.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#39;")
        return httpx.Response(200, text=f"<p>results for {q}</p>", headers={"Content-Type": content_type})

    return server


async def test_xss_raw_tag_in_html_is_recorded_firm_with_browser_flag(web, db) -> None:
    web(_reflect("text/html"))
    res = await checks.vuln_xss("https://app.example.com/search?q=shoes", "q")
    assert res["finding"]["recorded"] is True
    assert res["evidence"]["confidence"] == "firm"
    assert "needs-browser-verification" in res["evidence"]["flags"]


async def test_xss_reflection_in_json_is_not_recorded(web, db) -> None:
    web(_reflect("application/json"))
    res = await checks.vuln_xss("https://app.example.com/search?q=shoes", "q")
    assert res["finding"]["recorded"] is False


async def test_xss_encoded_output_is_not_recorded(web, db) -> None:
    web(_reflect("text/html", encode=True))
    res = await checks.vuln_xss("https://app.example.com/search?q=shoes", "q")
    assert res["finding"]["recorded"] is False


async def test_xss_payload_replaces_the_existing_value(web, db) -> None:
    seen = web(_reflect("text/html"))
    await checks.vuln_xss("https://app.example.com/search?q=shoes&page=2", "q")
    for request in seen:
        assert request.url.params.get_list("q") != ["shoes"]
        assert len(request.url.params.get_list("q")) == 1
        assert request.url.params["page"] == "2"


# ── vuln_ssti ───────────────────────────────────────────────────────────────


async def test_ssti_two_canaries_confirm(web, db) -> None:
    import re

    def jinja(r: httpx.Request) -> httpx.Response:
        name = r.url.params.get("name", "")
        m = re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", name)
        rendered = str(int(m.group(1)) * int(m.group(2))) if m else name
        return httpx.Response(200, text=f"Hello {rendered}")

    web(jinja)
    res = await checks.vuln_ssti("https://app.example.com/greet?name=x", "name")
    assert res["evidence"]["confidence"] == "confirmed"


async def test_ssti_number_already_on_page_cannot_pass(web, db) -> None:
    web(lambda r: httpx.Response(200, text="order 41897569 and 58070027 shipped"))
    res = await checks.vuln_ssti("https://app.example.com/greet?name=x", "name")
    assert res["finding"]["recorded"] is False


# ── vuln_cors ───────────────────────────────────────────────────────────────


async def test_cors_credentialed_reflection_with_user_data_is_firm(web, db, two_users) -> None:
    def server(r: httpx.Request) -> httpx.Response:
        origin = r.headers.get("origin", "")
        body = {"email": "alice@corp.example"} if _who(r) == "alice" else {"error": "login"}
        return httpx.Response(200, json=body, headers={
            "Access-Control-Allow-Origin": origin, "Access-Control-Allow-Credentials": "true"})

    web(server)
    res = await checks.vuln_cors("https://api.example.com/me", session="alice")
    assert res["evidence"]["confidence"] == "firm"
    assert "fetch(" in res["poc_html"]


async def test_cors_reflection_without_credentials_is_not_recorded(web, db, two_users) -> None:
    web(lambda r: httpx.Response(200, headers={"Access-Control-Allow-Origin": r.headers.get("origin", "")}))
    res = await checks.vuln_cors("https://api.example.com/me", session="alice")
    assert res["finding"]["recorded"] is False


# ── vuln_jwt ────────────────────────────────────────────────────────────────


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).rstrip(b"=").decode()


def _token(secret: bytes = b"s3cr3t-unguessable-value", alg: str = "HS256") -> str:
    head, body = _b64({"alg": alg, "typ": "JWT"}), _b64({"sub": "alice"})
    sig = base64.urlsafe_b64encode(hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest())
    return f"{head}.{body}.{sig.rstrip(b'=').decode()}"


def _jwt_server(accept_none: bool):
    secret = b"s3cr3t-unguessable-value"

    def server(r: httpx.Request) -> httpx.Response:
        token = r.headers.get("authorization", "").removeprefix("Bearer ")
        parts = token.split(".")
        if len(parts) != 3:
            return httpx.Response(401)
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
        if header.get("alg", "").lower() == "none":
            ok = accept_none
        else:
            expected = base64.urlsafe_b64encode(
                hmac.new(secret, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
            ).rstrip(b"=").decode()
            ok = hmac.compare_digest(expected, parts[2])
        return httpx.Response(200, json={"user": "alice", "role": "member"}) if ok else httpx.Response(401)

    return server


async def test_jwt_alg_none_accepted_is_confirmed(web, db, runner) -> None:
    web(_jwt_server(accept_none=True))
    res = await checks.vuln_jwt("https://api.example.com/me", _token())
    assert res["evidence"]["confidence"] == "confirmed"
    assert "alg=none" in json.dumps(res["attempts"])


async def test_jwt_properly_verified_is_not_recorded(web, db, runner) -> None:
    web(_jwt_server(accept_none=False))
    res = await checks.vuln_jwt("https://api.example.com/me", _token())
    assert res["finding"]["recorded"] is False


async def test_jwt_weak_secret_found_and_forgery_accepted(web, db, runner) -> None:
    weak = b"hunter2kambo"

    def server(r: httpx.Request) -> httpx.Response:
        token = r.headers.get("authorization", "").removeprefix("Bearer ")
        parts = token.split(".")
        if len(parts) != 3:
            return httpx.Response(401)
        expected = base64.urlsafe_b64encode(
            hmac.new(weak, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        return httpx.Response(200, json={"ok": 1}) if parts[2] == expected else httpx.Response(401)

    web(server)
    runner.files["/usr/share/seclists/Passwords/scraped-JWT-secrets.txt"] = "password\nhunter2kambo\nadmin\n"
    res = await checks.vuln_jwt("https://api.example.com/me", _token(weak))
    assert res["evidence"]["confidence"] == "confirmed"
    assert "hunter2kambo" not in json.dumps(res)  # the secret itself is never echoed


# ── vuln_ssrf (out-of-band) ─────────────────────────────────────────────────


async def test_ssrf_http_callback_is_recorded_and_names_the_probe(web, db, runner, monkeypatch) -> None:
    import kambo.oob as oob_module

    domain = "abc123.oast.example"

    class FakeOob(oob_module.OobSession):
        async def poll(self):
            self.seen = [{"protocol": "http", "full-id": f"p1.{domain}", "remote-address": "203.0.113.9",
                          "raw-request": f"GET / HTTP/1.1\r\nHost: p1.{domain}"}]
            return self.seen

        async def close(self) -> None:
            return None

    async def fake_open(wait_seconds: float = 15.0):
        return FakeOob(session_id="s", domain=domain, runner=runner)

    monkeypatch.setattr(oob_module, "open_session", fake_open)
    seen = web(lambda r: httpx.Response(200, text="fetched"))
    res = await checks.vuln_ssrf("https://app.example.com/preview?url=https://x", "url")
    assert res["finding"]["recorded"] is True
    assert res["interactions"][0]["probe"] == "p1"
    assert any(f"p1.{domain}" in str(r.url) for r in seen)


async def test_short_own_view_without_marker_is_not_bola(web, db, two_users) -> None:
    # Two users' small JSON bodies share most characters; that must not read as "same object".
    web(lambda r: httpx.Response(401) if _who(r) == "anon"
        else httpx.Response(200, json={"email": f"{_who(r)}@corp.example", "plan": "free"}))
    res = await checks.vuln_authz("https://api.example.com/me", "alice", "bob")
    assert res["finding"]["recorded"] is False
