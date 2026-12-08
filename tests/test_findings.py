"""Findings: written only by checks, never below FIRM, one per bug."""

from __future__ import annotations

import pytest

from kambo.findings import annotate, cvss31, endpoint_key, record, record_manual
from kambo.models import Confidence, EvidenceChain, Severity


def _chain(*weights: float) -> EvidenceChain:
    chain = EvidenceChain()
    for i, w in enumerate(weights):
        chain = chain.add(signal=f"s{i}", source="test", weight=w, exchange_ids=[f"X{i + 1}"])
    return chain


async def _record(target: str, chain: EvidenceChain, **kw) -> dict:
    return await record(vuln_class=kw.pop("vuln_class", "xss"), title="t", severity=Severity.MEDIUM,
                        target=target, chain=chain, tool="test", **kw)


async def test_tentative_is_a_lead_not_a_finding(db) -> None:
    res = await _record("https://a.example.com/x", _chain(0.5))
    assert res["recorded"] is False and res["lead"] is True
    assert await db.list_findings("id:test-001") == []


async def test_firm_is_recorded_with_its_exchange_ids(db) -> None:
    res = await _record("https://a.example.com/x", _chain(1.0))
    assert res["recorded"] is True
    finding = await db.get_finding(res["finding_id"], "id:test-001")
    assert finding.confidence == Confidence.FIRM
    assert finding.exchange_ids == ["X1"]


async def test_same_bug_on_another_object_id_is_one_finding(db) -> None:
    a = await _record("https://a.example.com/users/1/profile", _chain(1.0), vuln_class="broken_access_control")
    b = await _record("https://a.example.com/users/2/profile", _chain(1.0, 1.0), vuln_class="broken_access_control")
    assert a["finding_id"] == b["finding_id"]
    assert b["deduplicated"] is True and b["chain_upgraded"] is True
    findings = await db.list_findings("id:test-001")
    assert len(findings) == 1
    assert findings[0].confidence == Confidence.CONFIRMED


async def test_weaker_rerun_does_not_downgrade(db) -> None:
    await _record("https://a.example.com/x", _chain(1.0, 1.0))
    res = await _record("https://a.example.com/x", _chain(1.0))
    assert res["chain_upgraded"] is False and res["confidence"] == "confirmed"


async def test_different_parameters_are_different_findings(db) -> None:
    a = await _record("https://a.example.com/s?q=1", _chain(1.0), parameter="q")
    b = await _record("https://a.example.com/s?q=1", _chain(1.0), parameter="lang")
    assert a["finding_id"] != b["finding_id"]


def test_endpoint_key_collapses_ids_and_query_values() -> None:
    assert endpoint_key("https://A.example.com/api/orders/123?b=2&a=1") == \
        "https://a.example.com/api/orders/{id}?a&b"
    assert endpoint_key("https://a.example.com/u/3f2a1b9c-0000-4000-8000-123456789abc") == \
        "https://a.example.com/u/{id}"


async def test_manual_finding_requires_recorded_exchanges(db) -> None:
    res = await record_manual(vuln_class="business_logic", title="t", severity=Severity.HIGH,
                              target="https://a.example.com/", exchange_ids=["X999"], description="d")
    assert "unknown exchange ids" in res["error"]


async def test_manual_finding_is_capped_at_tentative(db) -> None:
    ref = await db.save_exchange(engagement_key="id:test-001", tool="http_request", session="a", method="GET",
                                 url="https://a.example.com/", status=200, request_raw="GET / HTTP/1.1",
                                 response_raw="HTTP/1.1 200")
    res = await record_manual(vuln_class="business_logic", title="t", severity=Severity.HIGH,
                              target="https://a.example.com/", exchange_ids=[ref], description="d")
    assert res["recorded"] and res["confidence"] == "tentative"


async def test_exchange_from_another_engagement_cannot_back_a_finding(db) -> None:
    ref = await db.save_exchange(engagement_key="id:other", tool="t", session="", method="GET",
                                 url="https://a.example.com/", status=200, request_raw="r", response_raw="r")
    res = await record_manual(vuln_class="x", title="t", severity=Severity.LOW,
                              target="https://a.example.com/", exchange_ids=[ref], description="d")
    assert "error" in res


async def test_annotate_cannot_touch_evidence_or_confidence(db) -> None:
    res = await _record("https://a.example.com/x", _chain(1.0))
    out = await annotate(res["finding_id"], impact="steal sessions", evidence_chain="forged",
                         confidence="confirmed", cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert out["updated"] == ["cvss", "cvss_vector", "impact"]
    finding = await db.get_finding(res["finding_id"], "id:test-001")
    assert finding.confidence == Confidence.FIRM and finding.cvss == 6.1


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),  # reflected XSS — old code said 6.0
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 6.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss31_matches_the_specification(vector: str, score: float) -> None:
    assert cvss31(vector) == score


def test_cvss31_rejects_incomplete_vectors() -> None:
    with pytest.raises(ValueError):
        cvss31("CVSS:3.1/AV:N/AC:L")
