"""Checks driven by container tools: SQL injection, subdomain takeover, leaked secrets."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from kambo.config import get_config
from kambo.docker_runner import get_runner, safe_arg
from kambo.findings import record
from kambo.host_parse import extract_host
from kambo.models import Confidence, EvidenceChain, Severity
from kambo.probe import get_probe
from kambo.scope import ScopeViolationError, active_engagement_key, validate_scope
from kambo.sessions import ANON
from kambo.tools.common import identity_headers, rate, tool_errors, verdict

# ---------------------------------------------------------------------------
# SQL injection (sqlmap) — detection and proof in one step
# ---------------------------------------------------------------------------

_INJ_BLOCK = re.compile(r"Parameter: (?P<param>.+?) \((?P<place>[^)]+)\)\n(?P<body>(?:    .+\n?)+)")
_PAYLOAD = re.compile(r"^\s+Payload: (.+)$", re.M)
_TYPE = re.compile(r"^\s+Type: (.+)$", re.M)
_BANNER = re.compile(r"banner:\s+'([^']+)'")
_USER = re.compile(r"current user:\s+'([^']+)'")
_DBMS = re.compile(r"back-end DBMS:\s*(.+)")
_PARAM_NAME = re.compile(r"^[\w.\[\]\-]+$")


def _sqlmap_argv(url: str, parameter: str, method: str, data: str, session: str,
                 level: int, risk: int) -> list[str]:
    headers = identity_headers(session)
    ua = headers.pop("User-Agent", "")
    cookie = headers.pop("Cookie", "")
    argv = ["sqlmap", "-u", safe_arg(url, "url"), "--batch", "--flush-session", "--disable-coloring",
            "--banner", "--current-user", "--level", str(level), "--risk", str(risk),
            "--output-dir", "/tmp/kambo/sqlmap", "--delay", f"{1 / rate():.2f}", "--method", method.upper()]
    if ua:
        argv += ["--user-agent", ua]
    if cookie:
        argv += ["--cookie", cookie]
    if headers:
        argv += ["--headers", "\n".join(f"{k}: {v}" for k, v in headers.items())]
    if parameter:
        if not _PARAM_NAME.match(safe_arg(parameter, "parameter")):
            raise ValueError(f"invalid parameter name {parameter!r}")
        argv += ["-p", parameter]
    if data:
        argv += ["--data", data]
    if get_config().container_proxy:
        argv += ["--proxy", get_config().container_proxy]
    return argv


@tool_errors
async def vuln_sqli(
    url: str,
    parameter: str = "",
    method: str = "GET",
    data: str = "",
    session: str = ANON,
    level: int = 2,
    risk: int = 1,
) -> dict[str, Any]:
    """sqlmap stops at proof — banner and current user — never ``--dump``:
    programs forbid pulling real data, and the banner already proves control."""
    validate_scope(url)
    level, risk = max(1, min(level, 5)), max(1, min(risk, 3))
    res = await get_runner().run(_sqlmap_argv(url, parameter, method, data, session, level, risk),
                                 tool="vuln_sqli", scope_targets=[url], timeout=1800)
    if res.status in ("timeout", "missing_binary"):
        return res.failure()
    out = res.stdout
    chain = EvidenceChain()
    blocks = list(_INJ_BLOCK.finditer(out))
    if not blocks:
        reason = "sqlmap found no injectable parameter"
        if "all tested parameters do not appear to be injectable" not in out:
            reason += " (no explicit negative in output — check stderr)"
        chain = chain.add_fp_check(reason)
        return verdict(chain.summary(), {"recorded": False}, sqlmap_tail=out[-1500:])

    block = blocks[0]
    types = _TYPE.findall(block.group("body"))
    chain = chain.add(
        signal=f"sqlmap confirmed injection in {block.group('param')} ({block.group('place')}): {', '.join(types)}",
        source="sqlmap", raw_data=block.group(0), weight=1.0,
    )
    banner, user, dbms = _BANNER.search(out), _USER.search(out), _DBMS.search(out)
    if banner or user:
        chain = chain.add(
            signal="data retrieved through the injection: "
                   + "; ".join(x for x in [f"banner '{banner.group(1)}'" if banner else "",
                                            f"current user '{user.group(1)}'" if user else ""] if x),
            source="sqlmap", raw_data=(banner.group(0) if banner else "") + "\n" + (user.group(0) if user else ""),
            weight=1.0,
        )
    else:
        chain = chain.cap(Confidence.FIRM, "injection detected but no data retrieved")

    # Replay sqlmap's first payload through the probe so the report carries a
    # real request/response a triager can resend.
    replay_ref = ""
    payloads = _PAYLOAD.findall(block.group("body"))
    if payloads:
        payload = payloads[0].strip()
        try:
            if block.group("place").upper() == "GET":
                replay_url = urlunsplit(urlsplit(url)._replace(query=payload))
                ex = await get_probe().send("GET", replay_url, tool="vuln_sqli", session=session)
            else:
                ex = await get_probe().send(method, url, tool="vuln_sqli", session=session, content=payload,
                                            headers={"Content-Type": "application/x-www-form-urlencoded"})
            replay_ref = ex.ref
        except ScopeViolationError:
            pass
    param = block.group("param").strip()
    recorded = await record(
        vuln_class="sqli",
        title=f"SQL injection in `{param}` at {urlsplit(url).path or '/'}",
        severity=Severity.HIGH,
        target=url,
        chain=chain,
        tool="vuln_sqli",
        parameter=param,
        description=f"`{param}` ({block.group('place')}) is injectable"
                    + (f"; back-end DBMS: {dbms.group(1).strip()}" if dbms else "") + ".",
        reproduction_steps=[
            f"Send the payload request {replay_ref or '(see sqlmap block)'}: {payloads[0] if payloads else ''}",
            "Reproduce with: sqlmap -u '<url>' -p " + param + " --banner --batch",
        ],
        exchange_ids=[replay_ref] if replay_ref else [],
    )
    return verdict(chain.summary(), recorded, injection=block.group(0), replay_ref=replay_ref)


# ---------------------------------------------------------------------------
# subdomain takeover
# ---------------------------------------------------------------------------

_TAKEOVER_FINGERPRINTS: dict[str, list[str]] = {
    "github_pages": ["there isn't a github pages site here"],
    "heroku": ["no such app", "herokucdn.com/error-pages/no-such-app"],
    "aws_s3": ["nosuchbucket", "the specified bucket does not exist"],
    "shopify": ["sorry, this shop is currently unavailable"],
    "fastly": ["fastly error: unknown domain"],
    "pantheon": ["the gods are wise"],
    "tumblr": ["whatever you were looking for doesn't currently exist at this address"],
    "wordpress": ["do you want to register"],
    "helpjuice": ["we could not find what you're looking for"],
    "helpscout": ["no settings were found for this company"],
    "cargo": ["if you're moving your domain away"],
    "uservoice": ["this uservoice subdomain is currently available"],
    "surge": ["project not found"],
    "intercom": ["this page is reserved for artistic dogs"],
    "webflow": ["the page you are looking for doesn't exist or has been moved"],
    "ghost": ["the thing you were looking for is no longer here"],
    "azure": ["404 web site not found"],
    "readme": ["project doesnt exist... yet!"],
    "netlify": ["not found - request id"],
}

_NON_CLAIMABLE = (".elb.", ".execute-api.", ".rds.amazonaws.com", ".cache.amazonaws.com",
                  ".es.amazonaws.com", ".compute.amazonaws.com", ".compute-1.amazonaws.com",
                  ".vpce.amazonaws.com", ".lambda-url.")


@tool_errors
async def vuln_takeover(host: str) -> dict[str, Any]:
    name = extract_host(host)
    if not name:
        raise ValueError(f"not a host: {host!r}")
    validate_scope(name)
    runner = get_runner()
    res = await runner.run(["dig", "+short", "CNAME", safe_arg(name, "host")],
                           tool="vuln_takeover", scope_targets=[name], timeout=30)
    if not res.ok:
        return res.failure()
    cname = res.stdout.strip().splitlines()[-1].rstrip(".").lower() if res.stdout.strip() else ""
    chain = EvidenceChain()
    if not cname:
        chain = chain.add_fp_check("no CNAME record")
        return verdict(chain.summary(), {"recorded": False}, host=name, cname="")
    if any(marker in cname for marker in _NON_CLAIMABLE):
        chain = chain.add_fp_check(f"CNAME {cname} is an account-bound name nobody else can register")
        return verdict(chain.summary(), {"recorded": False}, host=name, cname=cname)

    if ".".join(cname.split(".")[-2:]) != ".".join(name.split(".")[-2:]):
        chain = chain.add(signal=f"CNAME delegates {name} to third-party host {cname}", source="dig",
                          raw_data=res.stdout[:200], weight=0.3)
    status = await runner.run(["dig", "+noall", "+comments", cname], tool="vuln_takeover",
                              scope_targets=[], timeout=30)
    nxdomain = "status: NXDOMAIN" in status.stdout
    if nxdomain:
        chain = chain.add(signal=f"CNAME target {cname} does not exist (NXDOMAIN)", source="dig",
                          raw_data=status.stdout[:400], weight=0.5)
    refs = []
    for scheme in ("https", "http"):
        ex = await get_probe().send("GET", f"{scheme}://{name}/", tool="vuln_takeover")
        if ex.ref:
            refs.append(ex.ref)
        body = ex.body.lower()
        service = next((svc for svc, fps in _TAKEOVER_FINGERPRINTS.items() if any(fp in body for fp in fps)), "")
        if service:
            chain = chain.add(signal=f"unclaimed-resource page of {service} served on {name}", source="vuln_takeover",
                              raw_data=ex.body[:400], weight=0.8, exchange_ids=[ex.ref])
            break
        if ex.status is not None:
            break
    chain = chain.cap(Confidence.FIRM, "not proven until the resource is claimed — only if the program allows it")
    recorded = await record(
        vuln_class="subdomain_takeover",
        title=f"Subdomain takeover of {name} (dangling CNAME to {cname})",
        severity=Severity.HIGH,
        target=f"https://{name}/",
        chain=chain,
        tool="vuln_takeover",
        description=f"{name} points to {cname}, which is unclaimed.",
        reproduction_steps=[f"dig CNAME {name}", f"Open https://{name}/ and see the provider's unclaimed page."],
        exchange_ids=refs,
    )
    return verdict(chain.summary(), recorded, host=name, cname=cname, nxdomain=nxdomain)


# ---------------------------------------------------------------------------
# leaked secrets in public repositories
# ---------------------------------------------------------------------------

_REPO = re.compile(r"^https://(github\.com|gitlab\.com|bitbucket\.org)/[\w.\-]+/[\w.\-]+?(\.git)?/?$")


@tool_errors
async def secret_scan(repo_url: str, verify: bool = True) -> dict[str, Any]:
    """trufflehog over a public repository. Only *verified* credentials (the
    detector logged in with them, read-only) become findings; the rest are
    leads. Pass ``verify=False`` when the program forbids using found
    credentials — then everything is a lead."""
    if not _REPO.match(repo_url):
        raise ValueError("repo_url must be https://github.com|gitlab.com|bitbucket.org/<owner>/<repo>")
    if not active_engagement_key():
        raise ValueError("set the scope first — secrets are filed under the active engagement")
    argv = ["trufflehog", "git", repo_url, "--json", "--no-update"]
    if not verify:
        argv.append("--no-verification")
    res = await get_runner().run(argv,
                                 tool="secret_scan", scope_targets=[], timeout=1800)
    if res.status in ("timeout", "missing_binary"):
        return res.failure()
    verified, unverified = [], []
    for line in res.stdout.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        git = item.get("SourceMetadata", {}).get("Data", {}).get("Git", {}) or {}
        entry = {
            "detector": item.get("DetectorName", ""),
            "redacted": item.get("Redacted", "") or "(redacted by kambo)",
            "file": git.get("file", ""),
            "commit": str(git.get("commit", ""))[:12],
            "line": git.get("line"),
            "link": f"{repo_url.rstrip('/').removesuffix('.git')}/blob/{git.get('commit', '')}/{git.get('file', '')}",
        }
        (verified if item.get("Verified") else unverified).append(entry)
    for entry in verified:
        chain = (
            EvidenceChain()
            .add(signal=f"{entry['detector']} credential verified live by trufflehog", source="trufflehog", weight=1.0)
            .add(signal=f"located at {entry['file']} (commit {entry['commit']})", source="trufflehog",
                 raw_data=entry["link"], weight=1.0)
        )
        entry["finding"] = await record(
            vuln_class="leaked_secret",
            title=f"Valid {entry['detector']} credential committed to {repo_url}",
            severity=Severity.HIGH,
            target=repo_url,
            parameter=f"{entry['detector']}:{entry['file']}:{entry['commit']}",
            chain=chain,
            tool="secret_scan",
            description=f"A working {entry['detector']} credential is publicly readable at {entry['link']}.",
            reproduction_steps=[f"Open {entry['link']}", "Validate the credential with a read-only API call."],
        )
    return {"status": "done", "verified": verified, "unverified_leads": unverified[:50]}
