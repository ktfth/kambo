"""Engagement notes — the operator's working memory, one vector at a time.

A note says how far a vector has been pushed against a target and what was
seen. It is not evidence: proof lives in exchanges and findings, and a note
claiming ``confirmed`` must point at a finding id that exists. That keeps one
source of truth for "is this real" — the findings table.
"""

from __future__ import annotations

from enum import Enum

from kambo.notes_playbooks import playbook_action


class AttackVector(str, Enum):
    ACCESS_CONTROL = "access_control"  # object-level (IDOR/BOLA)
    FUNCTION_LEVEL_AUTHZ = "function_level_authz"  # privileged actions (BFLA)
    AUTH = "auth"
    JWT = "jwt"
    SQLI = "sqli"
    XSS = "xss"
    SSTI = "ssti"
    SSRF = "ssrf"
    RCE = "rce"
    LFI = "lfi"
    XXE = "xxe"
    OPEN_REDIRECT = "open_redirect"
    CSRF = "csrf"
    CORS = "cors"
    BUSINESS_LOGIC = "business_logic"
    RACE = "race"
    GRAPHQL = "graphql"
    SUBDOMAIN_TAKEOVER = "subdomain_takeover"
    SECRETS = "secrets"
    INFO_DISCLOSURE = "info_disclosure"
    MISCONFIG = "misconfig"
    DESERIALIZATION = "deserialization"
    PROTOTYPE_POLLUTION = "prototype_pollution"
    RECON = "recon"
    OTHER = "other"


class VectorStance(str, Enum):
    UNTESTED = "untested"  # candidate, not probed yet
    SUSPECTED = "suspected"  # a signal, nothing verified
    PROBING = "probing"  # being worked right now
    CONFIRMED = "confirmed"  # a finding exists (refs must name it)
    RULED_OUT = "ruled_out"  # tested and eliminated — a known negative


STANCE_RANK: dict[VectorStance, int] = {
    VectorStance.UNTESTED: 0,
    VectorStance.RULED_OUT: 1,
    VectorStance.SUSPECTED: 2,
    VectorStance.PROBING: 3,
    VectorStance.CONFIRMED: 4,
}
ACTIVE = {VectorStance.SUSPECTED, VectorStance.PROBING}

_GENERIC_NEXT: dict[VectorStance, str] = {
    VectorStance.UNTESTED: "probe this vector — nothing recorded yet",
    VectorStance.SUSPECTED: "run the check that turns the signal into recorded evidence",
    VectorStance.PROBING: "push to a finding or rule it out — don't leave it open",
    VectorStance.CONFIRMED: "annotate impact and steps, then report_export",
    VectorStance.RULED_OUT: "closed — revisit only with new information",
}


def next_action_for(vector: str, stance: VectorStance) -> str:
    return playbook_action(vector, stance.value) or _GENERIC_NEXT[stance]


def board(notes: list[dict]) -> list[dict]:
    """One row per (vector, target): strongest stance reached, latest note,
    next step. Active rows first."""
    rows: dict[tuple[str, str], dict] = {}
    for n in notes:
        key = (n["vector"], n["target"])
        stance = VectorStance(n["stance"])
        row = rows.get(key)
        if row is None or STANCE_RANK[stance] >= STANCE_RANK[VectorStance(row["stance"])]:
            rows[key] = {
                "vector": n["vector"],
                "target": n["target"],
                "stance": stance.value,
                "latest": n["observation"],
                "refs": n["refs"],
                "next_action": next_action_for(n["vector"], stance),
            }
    out = list(rows.values())
    out.sort(key=lambda r: (VectorStance(r["stance"]) not in ACTIVE, -STANCE_RANK[VectorStance(r["stance"])]))
    return out


def coverage(notes: list[dict]) -> dict:
    touched = sorted({n["vector"] for n in notes})
    every = [v.value for v in AttackVector if v not in (AttackVector.RECON, AttackVector.OTHER)]
    return {
        "touched": touched,
        "untouched": [v for v in every if v not in touched],
        "coverage_pct": round(100 * len([v for v in touched if v in every]) / len(every)),
    }
