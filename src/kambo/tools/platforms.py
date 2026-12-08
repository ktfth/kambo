"""HackerOne Hacker API: program, scope, duplicates, submission, triage status.

Credentials: ``HACKERONE_API_USER`` / ``HACKERONE_API_TOKEN`` (repo-root .env
is loaded at startup). Only HackerOne is supported — the other platforms'
public APIs are for program owners, not researchers.

Submission is the one irreversible action in Kambo, so it is gated twice:
the finding must be FIRM or stronger with an impact written, be in the active
scope, and mention no host from another engagement; and it happens in two
calls — a preview returns a token bound to the exact report text, and only a
second call carrying that token submits. Never allowlist this tool: the
permission prompt on the second call is the human check.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any
from urllib.parse import quote

import httpx

from kambo.database import get_database
from kambo.host_parse import extract_host
from kambo.models import Confidence, EngagementScope, ScopeTarget, confidence_meets
from kambo.scope import active_engagement_key, get_scope_manager, in_scope
from kambo.tools.common import tool_errors

_H1 = "https://api.hackerone.com/v1"
_SCOPE_TYPES = {"URL", "WILDCARD", "DOMAIN", "CIDR", "IP_ADDRESS", "API"}
_SEVERITY_RATING = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "info": "none"}


def _auth() -> tuple[str, str]:
    user, token = os.environ.get("HACKERONE_API_USER", ""), os.environ.get("HACKERONE_API_TOKEN", "")
    if not user or not token:
        raise ValueError("set HACKERONE_API_USER and HACKERONE_API_TOKEN (e.g. in the repo .env)")
    return user, token


async def _h1(method: str, path: str, **kwargs: Any) -> dict[str, Any]:
    async with httpx.AsyncClient(auth=_auth(), timeout=30, headers={"Accept": "application/json"}) as client:
        resp = await client.request(method, f"{_H1}{path}", **kwargs)
    if resp.status_code >= 400:
        raise ValueError(f"HackerOne API {method} {path} → {resp.status_code}: {resp.text[:400]}")
    return resp.json()


@tool_errors
async def platform_fetch_program(handle: str) -> dict[str, Any]:
    data = (await _h1("GET", f"/hackers/programs/{quote(handle)}")).get("data", {})
    a = data.get("attributes", {})
    return {
        "handle": a.get("handle", handle),
        "name": a.get("name"),
        "submission_state": a.get("submission_state"),
        "offers_bounties": a.get("offers_bounties"),
        "gold_standard_safe_harbor": a.get("gold_standard_safe_harbor"),
        "your_reports": a.get("number_of_reports_for_user"),
        "your_valid_reports": a.get("number_of_valid_reports_for_user"),
        "policy": (a.get("policy") or "")[:6000],
    }


async def _structured_scopes(handle: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    page = 1
    while True:
        data = await _h1("GET", f"/hackers/programs/{quote(handle)}/structured_scopes",
                         params={"page[number]": page, "page[size]": 100})
        items = data.get("data", [])
        out.extend(items)
        if len(items) < 100 or not data.get("links", {}).get("next"):
            return out
        page += 1


@tool_errors
async def platform_fetch_scope(handle: str, apply: bool = False) -> dict[str, Any]:
    """Program scope; with ``apply`` it becomes the active engagement scope,
    ineligible assets turned into exclusions."""
    in_scope_assets, out_of_scope_assets, ids = [], [], {}
    for item in await _structured_scopes(handle):
        a = item.get("attributes", {})
        entry = {
            "asset": a.get("asset_identifier", ""),
            "type": a.get("asset_type", ""),
            "bounty": a.get("eligible_for_bounty", False),
            "max_severity": a.get("max_severity", ""),
            "instruction": (a.get("instruction") or "")[:500],
        }
        (in_scope_assets if a.get("eligible_for_submission") else out_of_scope_assets).append(entry)
        ids[entry["asset"]] = str(item.get("id", ""))
    result: dict[str, Any] = {"handle": handle, "in_scope": in_scope_assets, "out_of_scope": out_of_scope_assets}
    if apply:
        targets = [e["asset"] for e in in_scope_assets if e["type"] in _SCOPE_TYPES and e["asset"]]
        exclusions = [e["asset"] for e in out_of_scope_assets if e["type"] in _SCOPE_TYPES and e["asset"]]
        if not targets:
            raise ValueError("no web/network assets eligible for submission — nothing to apply")
        from kambo.tools.scope_tool import activate

        activate(EngagementScope(
            engagement_id=f"h1:{handle}",
            platform="hackerone",
            handle=handle,
            targets=[ScopeTarget(target=t) for t in targets],
            exclusions=exclusions,
            platform_asset_ids={k: v for k, v in ids.items() if v},
        ))
        result["applied"] = {"targets": targets, "exclusions": exclusions,
                             "skipped_types": sorted({e["type"] for e in in_scope_assets} - _SCOPE_TYPES)}
    return result


@tool_errors
async def platform_check_duplicate(handle: str, keywords: list[str]) -> dict[str, Any]:
    """Disclosed reports on the program and your own reports whose titles share
    a keyword. Undisclosed duplicates are invisible to everyone — a miss here
    is not a guarantee."""
    words = [k.lower() for k in keywords if k.strip()]
    if not words:
        raise ValueError("give at least one keyword (endpoint, parameter, bug class)")
    disclosed = await _h1("GET", "/hackers/hacktivity", params={"queryString": f"team:{handle}", "page[size]": 100})
    mine = await _h1("GET", "/hackers/me/reports", params={"page[size]": 100})

    def matches(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out = []
        for item in items:
            a = item.get("attributes", {})
            title = str(a.get("title", ""))
            if any(w in title.lower() for w in words):
                out.append({"title": title, "state": a.get("substate") or a.get("state"),
                            "severity": a.get("severity_rating"), "url": a.get("url", ""),
                            "disclosed_at": a.get("disclosed_at")})
        return out

    return {"disclosed_matches": matches(disclosed.get("data", [])), "your_matches": matches(mine.get("data", [])),
            "note": "only disclosed reports and your own are searchable"}


def _structured_scope_id(target: str, ids: dict[str, str]) -> str:
    host = extract_host(target)
    for asset, sid in ids.items():
        pattern = asset.strip().lower()
        base = extract_host(pattern)
        if pattern.startswith("*.") and host.endswith(pattern[1:]):
            return sid
        if base and base == host:
            return sid
    return ""


@tool_errors
async def platform_submit_report(
    finding_id: str,
    weakness_id: int = 0,
    structured_scope_id: str = "",
    confirm_token: str = "",
) -> dict[str, Any]:
    from kambo.tools.reporting import render_finding

    scope = get_scope_manager().scope
    engagement = active_engagement_key()
    if scope is None or scope.platform.lower() != "hackerone" or not scope.handle:
        raise ValueError("active scope is not a HackerOne program — use platform_fetch_scope(handle, apply=true)")
    db = await get_database()
    finding = await db.get_finding(finding_id, engagement)
    if finding is None:
        raise ValueError(f"no finding {finding_id} in this engagement")
    problems = []
    if not confidence_meets(finding.confidence, Confidence.FIRM):
        problems.append(f"confidence is {finding.confidence.value}; FIRM or stronger required")
    if not finding.impact.strip():
        problems.append("no impact written — finding_annotate first")
    if finding.platform_report_id:
        problems.append(f"already submitted as report {finding.platform_report_id}")
    if not in_scope(finding.target):
        problems.append(f"{finding.target} is not in the active scope")
    body = await render_finding(finding, redact=True)
    foreign = {extract_host(t) for t in await db.finding_hosts_outside(engagement)} - {""}
    cited = sorted(h for h in foreign if h in body.lower() and not in_scope(h))
    if cited:
        problems.append(f"report mentions hosts from another engagement: {cited}")
    if problems:
        return {"status": "refused", "problems": problems}

    sid = structured_scope_id or _structured_scope_id(finding.target, scope.platform_asset_ids)
    attributes: dict[str, Any] = {
        "team_handle": scope.handle,
        "title": finding.title,
        "vulnerability_information": body,
        "impact": finding.impact,
        "severity_rating": _SEVERITY_RATING[finding.severity.value],
    }
    if weakness_id:
        attributes["weakness_id"] = int(weakness_id)
    if sid:
        attributes["structured_scope_id"] = int(sid)
    token = hashlib.sha256(repr(sorted(attributes.items())).encode()).hexdigest()[:12]
    if confirm_token != token:
        return {
            "status": "preview",
            "confirm_token": token,
            "detail": "review the report below, then call again with confirm_token to submit",
            "attributes": {k: v for k, v in attributes.items() if k != "vulnerability_information"},
            "report": body,
        }
    data = (await _h1("POST", "/hackers/reports", json={"data": {"type": "report", "attributes": attributes}})).get("data", {})
    report_id = str(data.get("id", ""))
    from kambo.findings import set_triage

    await set_triage(finding_id, "pending", platform_report_id=report_id)
    return {"status": "submitted", "report_id": report_id, "url": f"https://hackerone.com/reports/{report_id}"}


async def h1_report_status(report_id: str) -> dict[str, Any]:
    data = (await _h1("GET", f"/hackers/reports/{quote(report_id)}")).get("data", {})
    state = data.get("attributes", {}).get("state", "")
    bounties = data.get("relationships", {}).get("bounties", {}).get("data", []) or []
    awarded = sum(float(b.get("attributes", {}).get("awarded_amount") or 0) for b in bounties)
    return {"state": state, "awarded": awarded or None}
