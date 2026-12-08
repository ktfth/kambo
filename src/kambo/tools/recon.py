"""Recon: what exists, what is alive, what is new since the last run.

Every discovered value passes the scope gate before it is stored or returned,
and the store remembers when each asset was first seen — so "new since last
time" (where the untested attack surface usually is) falls out of every run.
"""

from __future__ import annotations

import json
import re
from typing import Any

from kambo.config import get_config
from kambo.database import get_database
from kambo.docker_runner import get_runner, safe_arg
from kambo.host_parse import extract_host
from kambo.parsers import parse_nmap
from kambo.scope import active_engagement_key, in_scope, validate_scope
from kambo.tools.common import header_args, rate, scratch, tool_errors

_PORTS = re.compile(r"^[0-9][0-9,\-]*$")
_INTERESTING_PATH = re.compile(r"/(api|v\d+|graphql|admin|internal|debug|upload|export|oauth|sso|callback)\b", re.I)


def _proxy_args(flag: str) -> list[str]:
    proxy = get_config().container_proxy
    return [flag, proxy] if proxy else []


async def _probe_live(hosts: list[str], tool: str) -> list[dict[str, Any]]:
    """httpx over a host list: status, title, technologies."""
    runner = get_runner()
    path = scratch("hosts", "txt")
    await runner.write_file(path, "\n".join(hosts) + "\n")
    res = await runner.run(
        ["httpx", "-l", path, "-silent", "-json", "-sc", "-title", "-td", "-server",
         "-rl", str(rate()), *header_args("-H"), *_proxy_args("-http-proxy")],
        tool=tool, scope_targets=hosts, timeout=900,
    )
    live: list[dict[str, Any]] = []
    for line in res.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = item.get("url", "")
        if not url or not in_scope(url):
            continue
        live.append({
            "url": url,
            "status": item.get("status_code"),
            "title": (item.get("title") or "")[:120],
            "tech": item.get("tech") or [],
            "server": item.get("webserver", ""),
        })
    return live


@tool_errors
async def recon_subdomains(domain: str, probe_live: bool = True) -> dict[str, Any]:
    """Passive subdomain enumeration (subfinder), scope-filtered, then a live probe."""
    host = extract_host(domain)
    if not host:
        raise ValueError(f"not a domain: {domain!r}")
    validate_scope(host)
    runner = get_runner()
    res = await runner.run(["subfinder", "-d", safe_arg(host, "domain"), "-silent"],
                           tool="recon_subdomains", scope_targets=[host], timeout=600)
    if not res.ok:
        return res.failure()
    found = sorted({line.strip().lower().lstrip("*.") for line in res.stdout.splitlines() if line.strip()})
    allowed = [s for s in found if in_scope(s)]
    engagement = active_engagement_key()
    db = await get_database()
    new_hosts = await db.upsert_assets(engagement, "host", allowed, "subfinder")
    out: dict[str, Any] = {
        "status": "done",
        "domain": host,
        "hosts": len(allowed),
        "out_of_scope_dropped": len(found) - len(allowed),
        "new_hosts": new_hosts[:200],
        "new_count": len(new_hosts),
    }
    if probe_live and allowed:
        live = await _probe_live(allowed, "recon_subdomains")
        new_live = await db.upsert_assets(
            engagement, "url", [x["url"] for x in live], "httpx", meta={x["url"]: x for x in live}
        )
        out.update(live_count=len(live), live=live[:150], new_live=new_live[:100])
    return out


@tool_errors
async def recon_urls(url: str, depth: int = 2) -> dict[str, Any]:
    """Crawl (katana) plus archived URLs (gau); scope-filtered, deduplicated."""
    validate_scope(url)
    host = extract_host(url)
    runner = get_runner()
    crawl = await runner.run(
        ["katana", "-u", safe_arg(url, "url"), "-silent", "-jsonl", "-d", str(max(1, min(depth, 5))),
         "-rl", str(rate()), "-jc", *header_args("-H"), *_proxy_args("-proxy")],
        tool="recon_urls", scope_targets=[url], timeout=900,
    )
    archived = await runner.run(["gau", "--threads", "2", safe_arg(host, "host")],
                                tool="recon_urls", scope_targets=[host], timeout=600)
    urls: set[str] = set()
    for line in crawl.stdout.splitlines():
        try:
            endpoint = json.loads(line).get("request", {}).get("endpoint", "")
        except json.JSONDecodeError:
            continue
        if endpoint:
            urls.add(endpoint)
    urls.update(line.strip() for line in archived.stdout.splitlines() if line.strip().startswith("http"))
    kept = sorted(u for u in urls if in_scope(u))
    db = await get_database()
    new = await db.upsert_assets(active_engagement_key(), "url", kept, "katana+gau")
    with_params = [u for u in kept if "?" in u]
    return {
        "status": "done",
        "urls": len(kept),
        "new_count": len(new),
        "with_parameters": with_params[:100],
        "javascript": [u for u in kept if u.split("?")[0].endswith(".js")][:100],
        "interesting": [u for u in kept if _INTERESTING_PATH.search(u)][:100],
        "sources_failed": [name for name, r in (("katana", crawl), ("gau", archived)) if not r.ok],
    }


@tool_errors
async def recon_ports(target: str, ports: str = "top-1000", service_detection: bool = False) -> dict[str, Any]:
    host = extract_host(target)
    if not host:
        raise ValueError(f"not a host: {target!r}")
    argv = ["nmap", "-Pn", "-T4", "--open", "-oX", "-"]
    if ports == "top-1000":
        argv += ["--top-ports", "1000"]
    elif _PORTS.match(ports):
        argv += ["-p", ports]
    else:
        raise ValueError("ports must be 'top-1000' or a list like '80,443,8000-8100'")
    if service_detection:
        argv.append("-sV")
    argv.append(safe_arg(host, "host"))
    res = await get_runner().run(argv, tool="recon_ports", scope_targets=[host], timeout=1800)
    if not res.ok:
        return res.failure()
    parsed = parse_nmap(res.stdout)
    services = []
    for h in parsed.get("hosts", []):
        for p in h.get("ports", []):
            services.append(f"{host}:{p.get('port')}/{p.get('protocol', 'tcp')} {p.get('service', '')} "
                            f"{p.get('version', '')}".strip())
    new = await (await get_database()).upsert_assets(active_engagement_key(), "service", services, "nmap")
    return {"status": "done", "host": host, "open": services, "new": new}
