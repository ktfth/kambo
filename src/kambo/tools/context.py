"""hunt_context — where the engagement stands, read from the one store."""

from __future__ import annotations

from typing import Any

from kambo.database import get_database
from kambo.models import Confidence, TriageOutcome
from kambo.notes import board, coverage
from kambo.scope import active_engagement_key, get_scope_manager
from kambo.sessions import get_sessions
from kambo.tools.common import tool_errors


def _next_moves(
    scope_set: bool,
    sessions: list[str],
    assets: dict[str, int],
    findings: list[dict[str, Any]],
    rows: list[dict[str, Any]],
) -> list[str]:
    if not scope_set:
        return ["set_scope (or platform_fetch_scope with apply=true) — nothing runs without it"]
    moves: list[str] = []
    if not assets.get("host") and not assets.get("url"):
        moves.append("recon_subdomains on each in-scope domain; recon_urls on the live hosts")
    elif not assets.get("endpoint"):
        moves.append("scan_api_spec on live hosts — object-id routes are the BOLA surface")
    if len([s for s in sessions if s != "anon"]) < 2:
        moves.append("create two accounts and session_set both — authorization bugs need two identities")
    for f in findings:
        if f["confidence"] != Confidence.TENTATIVE.value and not f["has_impact"]:
            moves.append(f"finding_annotate {f['id']}: write the concrete impact before reporting")
    moves += [f"{r['vector']} on {r['target']}: {r['next_action']}" for r in rows if r["stance"] in ("suspected", "probing")][:5]
    return moves[:8]


@tool_errors
async def hunt_context(target: str = "") -> dict[str, Any]:
    scope = get_scope_manager().scope
    engagement = active_engagement_key()
    sessions = get_sessions().describe()
    if scope is None:
        return {"scope": None, "next_moves": _next_moves(False, [], {}, [], [])}
    db = await get_database()
    assets = await db.count_assets(engagement)
    newest = await db.list_assets(engagement, limit=15)
    findings = [
        {
            "id": f.id,
            "title": f.title,
            "severity": f.severity.value,
            "confidence": f.confidence.value,
            "gates": f.evidence_chain.gates,
            "triage": f.triage_outcome.value,
            "exchanges": len(f.exchange_ids),
            "has_impact": bool(f.impact),
        }
        for f in await db.list_findings(engagement)
        if not target or target.lower() in f.target.lower()
    ]
    notes = await db.list_notes(engagement)
    if target:
        notes = [n for n in notes if target.lower() in n["target"].lower()]
    rows = board(notes)
    decided = [f for f in findings if f["triage"] != TriageOutcome.PENDING.value]
    return {
        "scope": {
            "engagement": scope.engagement_id or scope.handle,
            "platform": scope.platform,
            "targets": [t.target for t in scope.targets],
            "exclusions": scope.exclusions,
        },
        "sessions": sessions,
        "assets": assets,
        "newest_assets": [{"kind": a["kind"], "value": a["value"], "first_seen": a["first_seen"][:19]} for a in newest],
        "exchanges_recorded": await db.count_exchanges(engagement),
        "findings": findings,
        "triage_record": {
            "decided": len(decided),
            "accepted": len([f for f in decided if f["triage"] in ("resolved", "triaged")]),
            "rejected": len([f for f in decided if f["triage"] in ("duplicate", "informative", "not_applicable", "spam")]),
        },
        "board": rows[:15],
        "blind_spots": coverage(notes)["untouched"],
        "next_moves": _next_moves(True, [s["name"] for s in sessions], assets, findings, rows),
    }
