"""End-to-end against OWASP Juice Shop — the only test that shows Kambo finds
real bugs. Needs Docker, the kambo-kali image and Juice Shop on
http://localhost:3000. Opt in with KAMBO_INTEGRATION=1 (CI: integration.yml).
"""

from __future__ import annotations

import os
import secrets

import httpx
import pytest

from kambo.models import EngagementScope, ScopeTarget
from kambo.scope import get_scope_manager
from kambo.tools import checks, reporting, scope_tool, web

pytestmark = pytest.mark.skipif(os.environ.get("KAMBO_INTEGRATION") != "1", reason="needs KAMBO_INTEGRATION=1")

BASE = os.environ.get("JUICE_SHOP_URL", "http://localhost:3000")


@pytest.fixture(autouse=True)
def juice_scope() -> None:
    get_scope_manager().set_scope(EngagementScope(engagement_id="JUICE", targets=[ScopeTarget(target="localhost")]))


def _account() -> tuple[str, int, int]:
    """Register and log in a fresh user; return (token, basket id, user id)."""
    email = f"kambo-{secrets.token_hex(4)}@juice.test"
    password = "Kambo-" + secrets.token_hex(6)
    with httpx.Client(base_url=BASE, timeout=20) as client:
        created = client.post("/api/Users", json={
            "email": email, "password": password, "passwordRepeat": password,
            "securityQuestion": {"id": 1}, "securityAnswer": "kambo",
        })
        created.raise_for_status()
        auth = client.post("/rest/user/login", json={"email": email, "password": password}).json()["authentication"]
    return auth["token"], int(auth["bid"]), int(created.json()["data"]["id"])


async def test_container_is_ready(db) -> None:
    status = await scope_tool.container_status()
    assert status["ready"], status


async def test_basket_bola_is_confirmed(db) -> None:
    alice_token, alice_basket, alice_id = _account()
    bob_token, _, _ = _account()
    await web.session_set("alice", headers={"Authorization": f"Bearer {alice_token}"})
    await web.session_set("bob", headers={"Authorization": f"Bearer {bob_token}"})
    res = await web.vuln_authz(f"{BASE}/rest/basket/{alice_basket}", "alice", "bob",
                               owner_marker=f'"UserId":{alice_id}')
    assert res["evidence"]["confidence"] == "confirmed", res
    report = await reporting.report_export(finding_ids=[res["finding"]["finding_id"]])
    assert f"GET /rest/basket/{alice_basket} HTTP/1.1" in report["markdown"]
    assert alice_token not in report["markdown"]


async def test_product_search_sqli_is_confirmed(db) -> None:
    res = await checks.vuln_sqli(f"{BASE}/rest/products/search?q=apple", parameter="q", level=1, risk=1)
    assert res.get("evidence", {}).get("confidence") == "confirmed", res
    assert res["replay_ref"].startswith("X")


async def test_search_api_is_not_reported_as_xss(db) -> None:
    # The search endpoint reflects input in JSON; a browser will not render it.
    res = await web.vuln_xss(f"{BASE}/rest/products/search?q=apple", "q")
    assert res["finding"]["recorded"] is False
