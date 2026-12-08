"""note_add / note_query — working memory stored with the engagement."""

from __future__ import annotations

from typing import Any

from kambo.database import get_database
from kambo.notes import AttackVector, VectorStance, board, coverage
from kambo.scope import active_engagement_key
from kambo.tools.common import tool_errors


@tool_errors
async def note_add(
    vector: str,
    target: str,
    observation: str,
    stance: str = "untested",
    refs: list[str] | None = None,
    note_id: str = "",
) -> dict[str, Any]:
    """Record an observation. Re-using ``note_id`` supersedes the earlier note
    (how a vector moves from untested to ruled_out or confirmed)."""
    engagement = active_engagement_key()
    if not engagement:
        raise ValueError("set the scope first — notes belong to an engagement")
    vec = AttackVector(vector)
    stc = VectorStance(stance)
    refs = list(refs or [])
    db = await get_database()
    if stc is VectorStance.CONFIRMED:
        finding_refs = [r for r in refs if r.startswith("F-")]
        if not finding_refs or not all([await db.get_finding(r, engagement) for r in finding_refs]):
            raise ValueError("stance 'confirmed' needs refs naming an existing finding (F-…); "
                             "otherwise use 'suspected' or 'probing'")
    row = await db.add_note(engagement_key=engagement, vector=vec.value, target=target,
                            observation=observation, stance=stc.value, refs=refs, note_id=note_id)
    return {"status": "saved", "row": row}


@tool_errors
async def note_query(
    view: str = "board",
    vector: str = "",
    target: str = "",
    keyword: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """``board`` (what to work on next), ``list`` (raw notes) or ``coverage``
    (vectors never touched — the blind spots)."""
    engagement = active_engagement_key()
    if not engagement:
        raise ValueError("set the scope first")
    notes = await (await get_database()).list_notes(engagement)
    if vector:
        notes = [n for n in notes if n["vector"] == AttackVector(vector).value]
    if target:
        notes = [n for n in notes if target.lower() in n["target"].lower()]
    if keyword:
        notes = [n for n in notes if keyword.lower() in n["observation"].lower()]
    if view == "list":
        return {"notes": list(reversed(notes))[:limit], "count": len(notes)}
    if view == "coverage":
        return coverage(notes)
    if view == "board":
        return {"board": board(notes)[:limit]}
    raise ValueError("view must be board, list or coverage")
