"""The only write path for findings.

* Checks call :func:`record` with the chain their validator built and the ids
  of the exchanges that prove it. Nothing a caller sends over MCP becomes
  evidence weight, so a finding cannot be talked into CONFIRMED.
* Below FIRM nothing is stored: a TENTATIVE result is a *lead* returned to the
  caller (with its exchange ids) — worth a note, not a report.
* The same bug found twice is one finding. The identity is the vulnerability
  class plus the endpoint with object ids collapsed plus the parameter, so
  ``/users/1`` and ``/users/2`` with the same flaw merge, keeping the stronger
  chain and every exchange.
* A finding an operator builds by hand from recorded exchanges
  (:func:`record_manual`) is kept, but capped at TENTATIVE: the exchanges are
  real, the interpretation is not machine-checked.
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from kambo.database import get_database
from kambo.models import (
    Confidence,
    EvidenceChain,
    Finding,
    Severity,
    TriageOutcome,
    chain_rank,
    confidence_meets,
)
from kambo.scope import active_engagement_key

_ID_SEGMENT = re.compile(
    r"^(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{16,})$", re.I
)


def endpoint_key(target: str) -> str:
    """``scheme://host:port/path`` with object-id segments collapsed and query
    reduced to sorted parameter *names*."""
    parts = urlsplit(target if "://" in target else f"https://{target}")
    host = (parts.hostname or "").lower()
    port = f":{parts.port}" if parts.port else ""
    segments = ["{id}" if _ID_SEGMENT.match(s) else s for s in parts.path.split("/")]
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = f"?{'&'.join(names)}" if names else ""
    return f"{parts.scheme.lower()}://{host}{port}{'/'.join(segments) or '/'}{query}"


def finding_id(engagement: str, vuln_class: str, target: str, parameter: str) -> str:
    basis = f"{engagement}|{vuln_class}|{endpoint_key(target)}|{parameter}"
    return "F-" + hashlib.sha256(basis.encode()).hexdigest()[:8]


def _exchange_ids(chain: EvidenceChain, extra: list[str]) -> list[str]:
    ids: list[str] = []
    for item in chain.items:
        ids.extend(item.exchange_ids)
    ids.extend(extra)
    return list(dict.fromkeys(i for i in ids if i))


async def record(
    *,
    vuln_class: str,
    title: str,
    severity: Severity,
    target: str,
    chain: EvidenceChain,
    tool: str,
    parameter: str = "",
    description: str = "",
    reproduction_steps: list[str] | None = None,
    exchange_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Store (or strengthen) a finding when the chain is at least FIRM.

    Returns a small dict the tool embeds in its output: either the finding id
    or ``lead`` with the reason it was not stored.
    """
    ids = _exchange_ids(chain, exchange_ids or [])
    if not confidence_meets(chain.confidence, Confidence.FIRM):
        return {
            "recorded": False,
            "lead": chain.total_weight > 0,
            "confidence": chain.confidence.value,
            "exchange_ids": ids,
            "why_not_recorded": "below FIRM — keep it as a note and gather the missing signal",
        }
    engagement = active_engagement_key()
    fid = finding_id(engagement, vuln_class, target, parameter)
    db = await get_database()
    existing = await db.get_finding(fid, engagement)
    now = datetime.now(timezone.utc)
    if existing is not None:
        stronger = chain_rank(chain) > chain_rank(existing.evidence_chain)
        merged = existing.model_copy(update={
            "evidence_chain": chain if stronger else existing.evidence_chain,
            "exchange_ids": list(dict.fromkeys([*existing.exchange_ids, *ids])),
            "updated_at": now,
        })
        await db.save_finding(merged)
        return {
            "recorded": True,
            "finding_id": fid,
            "deduplicated": True,
            "chain_upgraded": stronger,
            "confidence": merged.confidence.value,
        }
    finding = Finding(
        id=fid,
        engagement_key=engagement,
        vuln_class=vuln_class,
        title=title,
        severity=severity,
        target=target,
        parameter=parameter,
        tool=tool,
        description=description,
        reproduction_steps=list(reproduction_steps or []),
        exchange_ids=ids,
        evidence_chain=chain,
        created_at=now,
        updated_at=now,
    )
    await db.save_finding(finding)
    return {"recorded": True, "finding_id": fid, "deduplicated": False, "confidence": finding.confidence.value}


async def record_manual(
    *,
    vuln_class: str,
    title: str,
    severity: Severity,
    target: str,
    exchange_ids: list[str],
    description: str,
    impact: str = "",
    reproduction_steps: list[str] | None = None,
    parameter: str = "",
) -> dict[str, Any]:
    """A finding built by hand from exchanges Kambo recorded (logic bugs,
    chains). The exchanges must exist in this engagement; confidence is capped
    at TENTATIVE because no check verified the interpretation."""
    if not exchange_ids:
        return {"error": "a manual finding needs at least one recorded exchange id (X…)"}
    engagement = active_engagement_key()
    db = await get_database()
    found = await db.get_exchanges(exchange_ids, engagement)
    missing = sorted(set(exchange_ids) - {e["ref"] for e in found})
    if missing:
        return {"error": f"unknown exchange ids for this engagement: {missing}"}
    chain = (
        EvidenceChain()
        .add(
            signal=f"operator interpretation of {len(found)} recorded exchange(s)",
            source="manual",
            weight=0.5,
            exchange_ids=[e["ref"] for e in found],
        )
        .cap(Confidence.TENTATIVE, "manual finding — exchanges are real, interpretation is not machine-checked")
    )
    fid = finding_id(engagement, vuln_class, target, parameter)
    now = datetime.now(timezone.utc)
    finding = Finding(
        id=fid,
        engagement_key=engagement,
        vuln_class=vuln_class,
        title=title,
        severity=severity,
        target=target,
        parameter=parameter,
        tool="manual",
        description=description,
        impact=impact,
        reproduction_steps=list(reproduction_steps or []),
        exchange_ids=[e["ref"] for e in found],
        evidence_chain=chain,
        created_at=now,
        updated_at=now,
    )
    existing = await db.get_finding(fid, engagement)
    if existing is not None and existing.tool != "manual":
        return {"error": f"{fid} already exists from {existing.tool}; annotate it instead"}
    await db.save_finding(finding)
    return {"recorded": True, "finding_id": fid, "confidence": finding.confidence.value}


# ---------------------------------------------------------------------------
# CVSS 3.1 base score (FIRST specification, including its Roundup function)
# ---------------------------------------------------------------------------

_CVSS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def _roundup(value: float) -> float:
    i = int(round(value * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector: str) -> float:
    """Base score of a CVSS 3.1 vector; raises ``ValueError`` on a bad vector."""
    body = vector.strip()
    if body.startswith("CVSS:3.1/"):
        body = body[len("CVSS:3.1/"):]
    elif body.startswith("CVSS:3.0/"):
        body = body[len("CVSS:3.0/"):]
    metrics = dict(part.split(":", 1) for part in body.split("/") if ":" in part)
    required = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    if any(m not in metrics for m in required):
        raise ValueError(f"CVSS vector must define {required}: {vector!r}")
    try:
        scope = metrics["S"]
        av, ac, ui = (_CVSS[m][metrics[m]] for m in ("AV", "AC", "UI"))
        c, i, a = (_CVSS[m][metrics[m]] for m in ("C", "I", "A"))
        pr = _PR[scope][metrics["PR"]]
    except KeyError as exc:
        raise ValueError(f"invalid CVSS metric value in {vector!r}") from exc
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _roundup(min(impact + exploitability, 10))
    return _roundup(min(1.08 * (impact + exploitability), 10))


async def annotate(finding_id: str, **fields: Any) -> dict[str, Any]:
    """Edit the human parts of a finding. Evidence and confidence are not editable."""
    engagement = active_engagement_key()
    db = await get_database()
    finding = await db.get_finding(finding_id, engagement)
    if finding is None:
        return {"error": f"no finding {finding_id} in this engagement"}
    allowed = {"title", "description", "impact", "reproduction_steps", "severity", "cvss_vector"}
    update = {k: v for k, v in fields.items() if k in allowed and v not in (None, "", [])}
    if "severity" in update:
        update["severity"] = Severity(str(update["severity"]).lower())
    if "cvss_vector" in update:
        update["cvss"] = cvss31(update["cvss_vector"])
    update["updated_at"] = datetime.now(timezone.utc)
    saved = finding.model_copy(update=update)
    await db.save_finding(saved)
    return {"finding_id": finding_id, "updated": sorted(k for k in update if k != "updated_at"),
            "cvss": saved.cvss}


async def set_triage(finding_id: str, outcome: str, payout: float | None = None,
                     platform_report_id: str = "") -> dict[str, Any]:
    engagement = active_engagement_key()
    db = await get_database()
    finding = await db.get_finding(finding_id, engagement)
    if finding is None:
        return {"error": f"no finding {finding_id} in this engagement"}
    update: dict[str, Any] = {
        "triage_outcome": TriageOutcome(outcome),
        "updated_at": datetime.now(timezone.utc),
    }
    if payout is not None:
        update["payout"] = payout
    if platform_report_id:
        update["platform_report_id"] = platform_report_id
    await db.save_finding(finding.model_copy(update=update))
    return {"finding_id": finding_id, "triage_outcome": outcome, "payout": update.get("payout", finding.payout)}
