"""Surface scans: hidden content, API specs, parameters, known-issue templates."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

import yaml

from kambo.config import get_config
from kambo.database import get_database
from kambo.docker_runner import get_runner, safe_arg
from kambo.findings import record
from kambo.models import Confidence, EvidenceChain, Severity
from kambo.parsers import parse_ffuf
from kambo.probe import get_probe
from kambo.scope import active_engagement_key, in_scope, validate_scope
from kambo.sessions import ANON
from kambo.tools.common import header_args, rate, scratch, tool_errors

_DEFAULT_WORDLIST = "/usr/share/seclists/Discovery/Web-Content/common.txt"
_WORDLIST_ROOTS = ("/usr/share/seclists/", "/wordlists/custom/")
_SAFE_PATH = re.compile(r"^[\w./\-]+$")
_EXTENSIONS = re.compile(r"^[\w.,]*$")
_SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/swagger/v1/swagger.json",
    "/api/openapi.json", "/api/swagger.json", "/api-docs", "/openapi.yaml", "/swagger.yaml",
]
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def _proxy(flag: str) -> list[str]:
    proxy = get_config().container_proxy
    return [flag, proxy] if proxy else []


def _wordlist(path: str | None) -> str:
    path = path or _DEFAULT_WORDLIST
    if not (path.startswith(_WORDLIST_ROOTS) and _SAFE_PATH.match(path) and ".." not in path):
        raise ValueError(f"wordlist must live under {_WORDLIST_ROOTS}: {path!r}")
    return path


@tool_errors
async def scan_content(
    url: str,
    wordlist: str | None = None,
    extensions: str = "",
    session: str = ANON,
) -> dict[str, Any]:
    """ffuf with auto-calibration (``-ac``): SPAs and wildcard-200 sites stop
    producing thousands of fake hits."""
    validate_scope(url)
    if not _EXTENSIONS.match(extensions):
        raise ValueError("extensions must look like '.php,.bak'")
    out = scratch("ffuf", "json")
    argv = ["ffuf", "-u", safe_arg(url.rstrip("/"), "url") + "/FUZZ", "-w", _wordlist(wordlist),
            "-ac", "-mc", "all", "-fc", "404", "-t", "10", "-rate", str(rate()),
            "-of", "json", "-o", out, "-s", *header_args("-H", session), *_proxy("-x")]
    if extensions:
        argv += ["-e", extensions]
    runner = get_runner()
    res = await runner.run(argv, tool="scan_content", scope_targets=[url], timeout=1800)
    if res.status in ("timeout", "missing_binary"):
        return res.failure()
    parsed = parse_ffuf((await runner.read_file(out, tool="scan_content")).stdout or "{}")
    hits = [r for r in parsed.get("results", []) if in_scope(r.get("url", ""))]
    await (await get_database()).upsert_assets(
        active_engagement_key(), "url", [h["url"] for h in hits], "ffuf", meta={h["url"]: h for h in hits}
    )
    by_status: dict[str, int] = {}
    for h in hits:
        by_status[str(h.get("status"))] = by_status.get(str(h.get("status")), 0) + 1
    return {"status": "done", "hits": hits[:200], "count": len(hits), "by_status": by_status}


def _parse_spec(text: str) -> dict[str, Any] | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict):
        return data
    return None


def _spec_base(spec: dict[str, Any], spec_url: str) -> str:
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict) and servers[0].get("url"):
        return urljoin(spec_url, servers[0]["url"])
    parts = urlsplit(spec_url)
    return f"{parts.scheme}://{spec.get('host') or parts.netloc}{spec.get('basePath', '')}"


@tool_errors
async def scan_api_spec(url: str, spec_url: str = "", session: str = ANON) -> dict[str, Any]:
    """Find and *parse* an OpenAPI/Swagger document into concrete endpoints.

    A spec only counts when the body really is one — a single-page app that
    answers 200 for every path is not mistaken for an API description.
    """
    validate_scope(url)
    probe = get_probe()
    candidates = [spec_url] if spec_url else [urljoin(url, p) for p in _SPEC_PATHS]
    for candidate in candidates:
        ex = await probe.send("GET", candidate, tool="scan_api_spec", session=session)
        spec = _parse_spec(ex.body) if ex.ok else None
        if spec is None:
            continue
        base = _spec_base(spec, candidate).rstrip("/")
        global_security = bool(spec.get("security"))
        endpoints = []
        for path, ops in spec["paths"].items():
            if not isinstance(ops, dict):
                continue
            for method, op in ops.items():
                if method.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                    continue
                params = [p.get("name", "") for p in op.get("parameters", []) if isinstance(p, dict)]
                needs_auth = bool(op["security"]) if "security" in op else global_security
                endpoints.append({
                    "method": method.upper(),
                    "url": base + path,
                    "params": params,
                    "has_body": "requestBody" in op,
                    "declares_auth": needs_auth,
                    "summary": (op.get("summary") or "")[:100],
                })
        kept = [e for e in endpoints if in_scope(e["url"])]
        await (await get_database()).upsert_assets(
            active_engagement_key(), "endpoint", [f"{e['method']} {e['url']}" for e in kept], "openapi",
            meta={f"{e['method']} {e['url']}": e for e in kept},
        )
        id_routes = [e for e in kept if "{" in e["url"]]
        return {
            "status": "done",
            "spec": candidate,
            "spec_ref": ex.ref,
            "endpoints": len(kept),
            "object_id_routes": id_routes[:100],
            "unauthenticated_routes": [e for e in kept if not e["declares_auth"]][:100],
            "all": kept[:300],
        }
    return {"status": "done", "spec": None, "detail": f"no OpenAPI/Swagger document at {len(candidates)} locations"}


@tool_errors
async def scan_params(url: str, method: str = "GET", session: str = ANON) -> dict[str, Any]:
    validate_scope(url)
    if method.upper() not in ("GET", "POST", "JSON", "XML"):
        raise ValueError("method must be GET, POST, JSON or XML (arjun modes)")
    out = scratch("arjun", "json")
    headers = "\n".join(f"{line}" for line in header_args("-H", session)[1::2])
    runner = get_runner()
    res = await runner.run(
        ["arjun", "-u", safe_arg(url, "url"), "-m", method.upper(), "-oJ", out, "-t", "5",
         "--stable", "--headers", headers],
        tool="scan_params", scope_targets=[url], timeout=1200,
    )
    if res.status in ("timeout", "missing_binary"):
        return res.failure()
    raw = (await runner.read_file(out, tool="scan_params")).stdout
    try:
        data = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return {"status": "tool_error", "reason": "unparseable arjun output", "stderr": res.stderr[-800:]}
    params = sorted({p for v in data.values() if isinstance(v, dict) for p in v.get("params", [])})
    return {"status": "done", "url": url, "parameters": params}


_SEVERITY = {"critical": Severity.CRITICAL, "high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}
_TAGS = re.compile(r"^[\w,\-]*$")


@tool_errors
async def scan_nuclei(
    target: str,
    tags: str = "",
    severity: str = "low,medium,high,critical",
    session: str = ANON,
) -> dict[str, Any]:
    """nuclei with the program's rate and identity; every match keeps the
    request/response nuclei sent, stored as an exchange."""
    validate_scope(target)
    if not _TAGS.match(tags) or not _TAGS.match(severity):
        raise ValueError("tags and severity are comma-separated words")
    argv = ["nuclei", "-u", safe_arg(target, "target"), "-jsonl", "-silent", "-duc", "-ni",
            "-rl", str(rate()), "-severity", severity, *header_args("-H", session), *_proxy("-proxy")]
    if tags:
        argv += ["-tags", tags]
    res = await get_runner().run(argv, tool="scan_nuclei", scope_targets=[target], timeout=3600)
    if res.status in ("timeout", "missing_binary"):
        return res.failure()
    db = await get_database()
    engagement = active_engagement_key()
    results = []
    for line in res.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        matched = item.get("matched-at") or item.get("host") or target
        if not in_scope(matched):
            continue
        info = item.get("info", {})
        sev = str(info.get("severity", "info")).lower()
        ref = ""
        if item.get("request"):
            ref = await db.save_exchange(
                engagement_key=engagement, tool="nuclei", session=session, method="",
                url=matched, status=None, request_raw=item.get("request", ""),
                response_raw=str(item.get("response", ""))[:512 * 1024],
            )
        entry = {"template": item.get("template-id"), "name": info.get("name"), "severity": sev,
                 "matched_at": matched, "extracted": item.get("extracted-results"), "ref": ref}
        if sev in _SEVERITY:
            chain = EvidenceChain().add(
                signal=f"nuclei template {item.get('template-id')} matched"
                       + (f" ({item['matcher-name']})" if item.get("matcher-name") else ""),
                source="nuclei", raw_data=json.dumps(item.get("extracted-results") or "")[:500],
                weight=1.0, exchange_ids=[ref] if ref else [],
            ).cap(Confidence.FIRM, "template match — reproduce by hand before reporting")
            entry["finding"] = await record(
                vuln_class=f"nuclei:{item.get('template-id')}",
                title=str(info.get("name") or item.get("template-id")),
                severity=_SEVERITY[sev],
                target=matched,
                chain=chain,
                tool="scan_nuclei",
                description=str(info.get("description") or ""),
                reproduction_steps=[f"Replay the request stored as {ref}."] if ref else [],
            )
        results.append(entry)
    return {"status": "done", "matches": results, "count": len(results)}
