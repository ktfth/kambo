"""Findings maintenance and the report a triager reads.

The report is built from what was recorded: each finding's exchanges are
rendered as raw HTTP plus a ``curl`` that resends them, credentials masked.
Nothing in it comes from a caller's description of the evidence.
"""

from __future__ import annotations

import re
import shlex
from datetime import datetime, timezone
from typing import Any

from kambo.config import get_config
from kambo.database import get_database
from kambo.findings import annotate, record_manual, set_triage
from kambo.models import Confidence, Finding, Severity, confidence_meets
from kambo.scope import active_engagement_key, get_scope_manager
from kambo.tools.common import tool_errors

_SECRET_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key", "api-key", "x-auth-token",
                   "x-csrf-token", "proxy-authorization", "x-access-token"}
_MAX_RESPONSE_IN_REPORT = 3000


def redact_raw(raw: str) -> str:
    """Mask credential header values in a raw HTTP message."""
    head, sep, body = raw.partition("\r\n\r\n")
    lines = head.split("\r\n")
    out = [lines[0]] if lines else []
    for line in lines[1:]:
        name, colon, _ = line.partition(":")
        if colon and name.strip().lower() in _SECRET_HEADERS:
            out.append(f"{name}: <REDACTED>")
        else:
            out.append(line)
    return "\r\n".join(out) + sep + body


def curl_from_raw(raw_request: str, url: str, redact: bool) -> str:
    head, _, body = raw_request.partition("\r\n\r\n")
    lines = head.split("\r\n")
    method = lines[0].split(" ", 1)[0] if lines and lines[0] else "GET"
    parts = ["curl", "-sk", "-X", method or "GET", shlex.quote(url)]
    for line in lines[1:]:
        name, colon, value = line.partition(":")
        if not colon or name.lower() in ("host", "content-length", "accept-encoding", "connection"):
            continue
        if redact and name.strip().lower() in _SECRET_HEADERS:
            value = " <REDACTED>"
        parts += ["-H", shlex.quote(f"{name}:{value}")]
    if body:
        parts += ["--data-raw", shlex.quote(body)]
    return " ".join(parts)


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}http\n{text}\n{ticks}"


async def render_finding(finding: Finding, redact: bool = True) -> str:
    db = await get_database()
    chain = finding.evidence_chain
    lines = [
        f"## {finding.title}",
        "",
        f"- **Severity:** {finding.severity.value}"
        + (f" (CVSS {finding.cvss} `{finding.cvss_vector}`)" if finding.cvss is not None else ""),
        f"- **Asset:** {finding.target}" + (f" — parameter `{finding.parameter}`" if finding.parameter else ""),
        f"- **Weakness class:** {finding.vuln_class}",
        "",
        "### Summary",
        finding.description or "_(no description yet — finding_annotate)_",
        "",
        "### Impact",
        finding.impact or "_(state the concrete impact — finding_annotate)_",
        "",
        "### Steps to reproduce",
    ]
    lines += [f"{i}. {step}" for i, step in enumerate(finding.reproduction_steps, 1)] or ["_(none yet)_"]
    lines += ["", "### What was observed"]
    lines += [f"- {item.signal}" for item in chain.items]
    if chain.false_positive_checks:
        lines += ["", "Ruled out:"] + [f"- {c}" for c in chain.false_positive_checks]
    exchanges = await db.get_exchanges(finding.exchange_ids, finding.engagement_key)
    if exchanges:
        lines += ["", "### Requests and responses"]
    for ex in exchanges:
        req = redact_raw(ex["request_raw"]) if redact else ex["request_raw"]
        resp = redact_raw(ex["response_raw"]) if redact else ex["response_raw"]
        if len(resp) > _MAX_RESPONSE_IN_REPORT:
            resp = resp[:_MAX_RESPONSE_IN_REPORT] + f"\n… ({len(ex['response_raw'])} bytes total)"
        lines += [
            "",
            f"**{ex['ref']}** — session `{ex['session'] or 'n/a'}`, {ex['created_at'][:19]}Z",
            "",
            _fence(req),
            "",
            _fence(resp),
        ]
        if ex["method"]:
            lines += ["", "```bash", curl_from_raw(ex["request_raw"], ex["url"], redact), "```"]
    return "\n".join(lines)


@tool_errors
async def report_export(
    finding_ids: list[str] | None = None,
    min_confidence: str = "firm",
    redact: bool = True,
) -> dict[str, Any]:
    engagement = active_engagement_key()
    if not engagement:
        raise ValueError("no scope set — reports are per engagement")
    db = await get_database()
    minimum = Confidence(min_confidence)
    findings = await db.list_findings(engagement)
    if finding_ids:
        wanted = set(finding_ids)
        findings = [f for f in findings if f.id in wanted]
    else:
        findings = [f for f in findings if confidence_meets(f.confidence, minimum)]
    order = list(Severity)
    findings.sort(key=lambda f: order.index(f.severity))
    scope = get_scope_manager().scope
    header = [
        f"# Findings — {scope.engagement_id or scope.handle or 'engagement'}" if scope else "# Findings",
        "",
        f"_Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC — {len(findings)} finding(s)._",
    ]
    sections = [await render_finding(f, redact) for f in findings]
    markdown = "\n\n".join(["\n".join(header), *sections])
    out_dir = get_config().output_dir / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    base = (scope.engagement_id or scope.handle or "report") if scope else "report"
    safe_name = re.sub(r"[^\w.-]", "_", base)
    path = out_dir / f"{safe_name}.md"
    path.write_text(markdown, encoding="utf-8")
    return {
        "status": "done",
        "path": str(path),
        "findings": [{"id": f.id, "title": f.title, "severity": f.severity.value,
                      "confidence": f.confidence.value} for f in findings],
        "markdown": markdown if len(markdown) < 20000 else markdown[:20000] + "\n… (truncated; see path)",
    }


@tool_errors
async def finding_manual(
    vuln_class: str,
    title: str,
    target: str,
    exchange_ids: list[str],
    description: str,
    severity: str = "medium",
    impact: str = "",
    reproduction_steps: list[str] | None = None,
    parameter: str = "",
) -> dict[str, Any]:
    return await record_manual(
        vuln_class=vuln_class, title=title, severity=Severity(severity.lower()), target=target,
        exchange_ids=exchange_ids, description=description, impact=impact,
        reproduction_steps=reproduction_steps, parameter=parameter,
    )


@tool_errors
async def finding_annotate(
    finding_id: str,
    title: str = "",
    description: str = "",
    impact: str = "",
    reproduction_steps: list[str] | None = None,
    severity: str = "",
    cvss_vector: str = "",
) -> dict[str, Any]:
    return await annotate(finding_id, title=title, description=description, impact=impact,
                          reproduction_steps=reproduction_steps, severity=severity, cvss_vector=cvss_vector)


_H1_STATE = {
    "resolved": "resolved", "triaged": "triaged", "duplicate": "duplicate", "informative": "informative",
    "not-applicable": "not_applicable", "spam": "spam", "new": "pending", "pending-program-review": "pending",
    "needs-more-info": "pending", "retesting": "triaged",
}


@tool_errors
async def finding_triage(finding_id: str, outcome: str = "", payout: float | None = None) -> dict[str, Any]:
    """Record what the program decided. With no ``outcome``, a finding that was
    submitted through Kambo is synced from the platform."""
    if outcome:
        return await set_triage(finding_id, outcome, payout)
    db = await get_database()
    finding = await db.get_finding(finding_id, active_engagement_key())
    if finding is None:
        return {"error": f"no finding {finding_id} in this engagement"}
    if not finding.platform_report_id:
        raise ValueError("pass an outcome — this finding was not submitted through Kambo")
    from kambo.tools.platforms import h1_report_status

    status = await h1_report_status(finding.platform_report_id)
    mapped = _H1_STATE.get(status["state"], "pending")
    result = await set_triage(finding_id, mapped, status.get("awarded"))
    return {**result, "platform_state": status["state"]}
