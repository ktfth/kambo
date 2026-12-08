"""HTTP-level checks. Each one sends real requests through the probe, so the
evidence behind every verdict is a set of recorded exchanges (``X…`` ids)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any
from urllib.parse import urlsplit

from kambo.canary import make_arithmetic_canary, make_entropy_token
from kambo.config import get_config
from kambo.docker_runner import DockerUnavailableError, get_runner
from kambo.evidence import BodyType, excerpt, place_payload, similarity
from kambo.findings import record
from kambo.models import Confidence, EvidenceChain, Severity
from kambo.probe import Exchange, get_probe
from kambo.sessions import ANON, get_sessions
from kambo.tools.common import tool_errors, verdict

_IDEMPOTENT = {"GET", "HEAD", "OPTIONS"}


def _body_kwargs(body: Any, body_type: str) -> dict[str, Any]:
    if body is None:
        return {}
    if body_type == "form":
        return {"data": body}
    if body_type == "raw":
        return {"content": body if isinstance(body, str) else json.dumps(body)}
    return {"json_body": body}


# ---------------------------------------------------------------------------
# sessions / raw requests
# ---------------------------------------------------------------------------


@tool_errors
async def session_set(
    name: str,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    remove: bool = False,
) -> dict[str, Any]:
    store = get_sessions()
    if remove:
        return {"removed": store.remove(name), "sessions": store.describe()}
    store.set(name, headers, cookies)
    return {"status": "saved", "sessions": store.describe()}


@tool_errors
async def http_request(
    method: str,
    url: str,
    session: str = ANON,
    headers: dict[str, str] | None = None,
    body: Any = None,
    body_type: str = "json",
    follow_redirects: bool = False,
) -> dict[str, Any]:
    ex = await get_probe().send(
        method, url, tool="http_request", session=session, headers=headers,
        follow_redirects=follow_redirects, **_body_kwargs(body, body_type),
    )
    return {
        "status": "done",
        "exchange": ex.brief(max_body=8000),
        "response_headers": dict(ex.response_headers),
    }


# ---------------------------------------------------------------------------
# authorization (BOLA / BFLA)
# ---------------------------------------------------------------------------


@tool_errors
async def vuln_authz(
    url: str,
    owner_session: str,
    attacker_session: str,
    method: str = "GET",
    body: Any = None,
    body_type: str = "json",
    owner_marker: str = "",
) -> dict[str, Any]:
    """Three identities, one request.

    The owner must get the object; the attacker must not; nobody must not. A
    finding needs the attacker to receive the owner's response (beyond the
    natural variance of the owner asking twice), and is capped unless the
    owner's private marker shows up in it and the anonymous request is denied.
    """
    if owner_session == attacker_session:
        raise ValueError("owner_session and attacker_session must differ")
    probe = get_probe()
    method = method.upper()
    kw = _body_kwargs(body, body_type)
    tool = "vuln_authz"

    owner = await probe.send(method, url, tool=tool, session=owner_session, **kw)
    if not owner.ok:
        return {
            "status": "precondition_failed",
            "detail": f"owner session got {owner.status}; use an object the owner can access",
            "exchange": owner.brief(),
        }
    variance = 1.0
    if method in _IDEMPOTENT:
        owner2 = await probe.send(method, url, tool=tool, session=owner_session, **kw)
        variance = similarity(owner.body, owner2.body)
    attacker = await probe.send(method, url, tool=tool, session=attacker_session, **kw)
    anon = await probe.send(method, url, tool=tool, session=ANON, **kw)

    threshold = max(0.85, variance - 0.05)
    sim_attacker = similarity(owner.body, attacker.body)
    sim_anon = similarity(owner.body, anon.body)
    chain = EvidenceChain().set_baseline({"owner_variance": round(variance, 3), "threshold": round(threshold, 3)})

    if not attacker.ok:
        chain = chain.add_fp_check(f"attacker session denied ({attacker.status})")
    elif sim_attacker < threshold:
        chain = chain.add_fp_check(
            f"attacker got {attacker.status} but a different body (similarity {sim_attacker:.2f} < {threshold:.2f}) "
            "— likely their own or an empty view"
        )
    else:
        chain = chain.add(
            signal=f"attacker session received the owner's response (similarity {sim_attacker:.2f}, "
                   f"owner's own variance {variance:.2f})",
            source=tool, weight=0.8, exchange_ids=[owner.ref, attacker.ref],
        )
        if owner_marker:
            if owner_marker not in owner.body:
                chain = chain.add_fp_check("owner_marker absent from the owner's own response — marker unusable")
                chain = chain.cap(Confidence.FIRM, "owner_marker not found in owner response")
            elif owner_marker in attacker.body:
                chain = chain.add(
                    signal="owner-private marker present in the attacker's response",
                    source=tool, raw_data=excerpt(attacker.body, owner_marker), weight=1.0,
                    exchange_ids=[attacker.ref],
                )
        else:
            chain = chain.cap(
                Confidence.FIRM,
                "no owner_marker: an identical response could be a public object — pass a value only the owner sees",
            )
        if anon.ok and sim_anon >= threshold:
            chain = chain.cap(
                Confidence.TENTATIVE,
                "anonymous request gets the same response — object is public, not an authorization bypass",
            )
        else:
            chain = chain.add(
                signal=f"anonymous request denied or different ({anon.status}, similarity {sim_anon:.2f})",
                source=tool, weight=0.3, exchange_ids=[anon.ref],
            )

    recorded = await record(
        vuln_class="broken_access_control",
        title=f"Broken access control: {method} {urlsplit(url).path or '/'} returns another user's data",
        severity=Severity.HIGH,
        target=url,
        chain=chain,
        tool=tool,
        description=(
            f"`{method} {url}` returns the response of session `{owner_session}` to session "
            f"`{attacker_session}`, while an anonymous request is refused."
        ),
        reproduction_steps=[
            f"As the owner (`{owner_session}`), send the request in {owner.ref}; note the response.",
            f"As a different user (`{attacker_session}`), send the same request ({attacker.ref}).",
            f"Without credentials, send it again ({anon.ref}) and see it refused.",
        ],
    )
    return verdict(
        chain.summary(), recorded,
        exchanges=[owner.brief(300), attacker.brief(300), anon.brief(300)],
    )


# ---------------------------------------------------------------------------
# reflected XSS
# ---------------------------------------------------------------------------


@tool_errors
async def vuln_xss(
    url: str,
    parameter: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    body_type: BodyType = "query",
    session: str = ANON,
) -> dict[str, Any]:
    probe = get_probe()
    tool = "vuln_xss"
    token = make_entropy_token(f"xss|{url}|{parameter}|{time.time_ns()}")

    u, kw = place_payload(url, parameter, token, body=body, body_type=body_type)
    control = await probe.send(method, u, tool=tool, session=session, **kw)
    chain = EvidenceChain()
    if token not in control.body:
        chain = chain.add_fp_check("plain marker not reflected — nothing to inject into")
        recorded = await record(vuln_class="xss", title="", severity=Severity.MEDIUM, target=url,
                                chain=chain, tool=tool, parameter=parameter)
        return verdict(chain.summary(), recorded, exchanges=[control.brief(200)])

    chain = chain.add(signal="marker reflected in the response", source=tool, weight=0.3,
                      exchange_ids=[control.ref])
    tag = f"<{token}x>"
    payload = f"{token}'\"{tag}"
    u, kw = place_payload(url, parameter, payload, body=body, body_type=body_type)
    attack = await probe.send(method, u, tool=tool, session=session, **kw)
    if tag in attack.body:
        chain = chain.add(
            signal="angle brackets reflected unencoded — arbitrary tag injection",
            source=tool, raw_data=excerpt(attack.body, tag), weight=0.8, exchange_ids=[attack.ref],
        )
    elif f"{token}'\"" in attack.body:
        chain = chain.add(
            signal="quotes reflected unencoded (attribute-context breakout possible)",
            source=tool, raw_data=excerpt(attack.body, token), weight=0.5, exchange_ids=[attack.ref],
        )
    else:
        chain = chain.add_fp_check("special characters encoded or stripped")

    if attack.content_type and "html" not in attack.content_type:
        chain = chain.cap(Confidence.TENTATIVE, f"response is {attack.content_type}, not rendered as HTML")
    chain = chain.cap(Confidence.FIRM, "no execution proof — confirm the payload fires in a browser").add_flag(
        "needs-browser-verification"
    )
    recorded = await record(
        vuln_class="xss",
        title=f"Reflected XSS in `{parameter}` at {urlsplit(url).path or '/'}",
        severity=Severity.MEDIUM,
        target=url,
        chain=chain,
        tool=tool,
        parameter=parameter,
        description=f"The `{parameter}` parameter is reflected into an HTML response without encoding.",
        reproduction_steps=[f"Send the request in {attack.ref} and observe the injected tag in the response."],
    )
    return verdict(chain.summary(), recorded, exchanges=[control.brief(200), attack.brief(400)])


# ---------------------------------------------------------------------------
# SSTI
# ---------------------------------------------------------------------------

_SSTI_TEMPLATES = ["{{%s}}", "${%s}", "<%%= %s %%>", "#{%s}", "${{%s}}", "@(%s)", "{%s}"]


@tool_errors
async def vuln_ssti(
    url: str,
    parameter: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    body_type: BodyType = "query",
    session: str = ANON,
) -> dict[str, Any]:
    """Evaluation is proven twice with two unrelated products, so a number that
    happens to be on the page cannot pass."""
    probe = get_probe()
    tool = "vuln_ssti"
    first = make_arithmetic_canary()
    second = make_arithmetic_canary(7919, 7333)
    u, kw = place_payload(url, parameter, "kambo", body=body, body_type=body_type)
    baseline = await probe.send(method, u, tool=tool, session=session, **kw)
    chain = EvidenceChain().set_baseline({"status": baseline.status, "length": len(baseline.body)})
    if first.expected_render in baseline.body or second.expected_render in baseline.body:
        chain = chain.add_fp_check("canary product already present in baseline — check unusable here")
        return verdict(chain.summary(), {"recorded": False}, exchanges=[baseline.brief(200)])

    shown = [baseline.brief(200)]
    engine_hit = ""
    for template in _SSTI_TEMPLATES:
        expr = template % first.expression
        u, kw = place_payload(url, parameter, expr, body=body, body_type=body_type)
        ex = await probe.send(method, u, tool=tool, session=session, **kw)
        if first.expected_render in ex.body and expr not in ex.body:
            chain = chain.add(
                signal=f"{expr} evaluated to {first.expected_render}",
                source=tool, raw_data=excerpt(ex.body, first.expected_render), weight=1.0,
                exchange_ids=[ex.ref],
            )
            shown.append(ex.brief(300))
            expr2 = template % second.expression
            u, kw = place_payload(url, parameter, expr2, body=body, body_type=body_type)
            ex2 = await probe.send(method, u, tool=tool, session=session, **kw)
            if second.expected_render in ex2.body:
                chain = chain.add(
                    signal=f"independent canary {expr2} evaluated to {second.expected_render}",
                    source=tool, raw_data=excerpt(ex2.body, second.expected_render), weight=1.0,
                    exchange_ids=[ex2.ref],
                )
                shown.append(ex2.brief(300))
            engine_hit = template
            break
    if not engine_hit:
        chain = chain.add_fp_check(f"no evaluation for {len(_SSTI_TEMPLATES)} template syntaxes")

    recorded = await record(
        vuln_class="ssti",
        title=f"Server-side template injection in `{parameter}` at {urlsplit(url).path or '/'}",
        severity=Severity.HIGH,
        target=url,
        chain=chain,
        tool=tool,
        parameter=parameter,
        description=(
            f"Template expressions placed in `{parameter}` are evaluated server-side "
            f"(syntax `{engine_hit % 'expr' if engine_hit else ''}`)."
        ),
        reproduction_steps=["Send the requests listed in the evidence; each renders the product of its expression."],
    )
    return verdict(chain.summary(), recorded, exchanges=shown)


# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------


@tool_errors
async def vuln_cors(url: str, session: str = ANON) -> dict[str, Any]:
    probe = get_probe()
    tool = "vuln_cors"
    host = urlsplit(url).hostname or ""
    labels = host.split(".")
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    rnd = secrets.token_hex(3)
    origins = {
        "arbitrary": f"https://kambo{rnd}.example",
        "null": "null",
        "suffix": f"https://{host}.kambo{rnd}.example",
        "prefix": f"https://kambo{rnd}{registrable}",
        "insecure_scheme": f"http://{host}",
    }
    chain = EvidenceChain()
    shown: list[dict[str, Any]] = []
    exploitable: list[tuple[str, Exchange]] = []
    for kind, origin in origins.items():
        ex = await probe.send("GET", url, tool=tool, session=session, headers={"Origin": origin})
        acao = ex.header("access-control-allow-origin")
        acac = ex.header("access-control-allow-credentials").lower() == "true"
        shown.append({"origin_kind": kind, "origin": origin, "acao": acao, "acac": acac, "ref": ex.ref})
        if acao == origin and acac:
            exploitable.append((kind, ex))
        elif acao == origin:
            chain = chain.add_fp_check(f"{kind} origin reflected without credentials — not readable cross-user")

    if exploitable:
        kinds = [k for k, _ in exploitable]
        first = exploitable[0][1]
        chain = chain.add(
            signal=f"untrusted origin(s) {kinds} reflected with Access-Control-Allow-Credentials: true",
            source=tool, weight=0.8, exchange_ids=[ex.ref for _, ex in exploitable],
        )
        if session != ANON:
            anon = await probe.send("GET", url, tool=tool, session=ANON, headers={"Origin": origins[kinds[0]]})
            if first.ok and similarity(first.body, anon.body) < 0.9:
                chain = chain.add(
                    signal="authenticated response differs from the anonymous one — user data is readable cross-origin",
                    source=tool, weight=0.7, exchange_ids=[first.ref, anon.ref],
                )
            else:
                chain = chain.cap(Confidence.TENTATIVE, "response carries no user-specific data")
        else:
            chain = chain.cap(Confidence.TENTATIVE, "tested without a session — cannot show user data is exposed")
        chain = chain.cap(Confidence.FIRM, "show the read with the generated PoC page before reporting")

    poc = ""
    if exploitable:
        origin = origins[exploitable[0][0]]
        poc = (
            f"<!-- host on {origin} -->\n<script>\nfetch({json.dumps(url)}, {{credentials: 'include'}})\n"
            "  .then(r => r.text()).then(t => { document.body.innerText = t; });\n</script>"
        )
    recorded = await record(
        vuln_class="cors",
        title=f"CORS misconfiguration on {urlsplit(url).path or '/'} allows credentialed cross-origin reads",
        severity=Severity.MEDIUM,
        target=url,
        chain=chain,
        tool=tool,
        description="The endpoint reflects untrusted origins together with Access-Control-Allow-Credentials: true.",
        reproduction_steps=["Host the PoC page on the reflected origin, log in as a victim, open the page."],
    )
    return verdict(chain.summary(), recorded, origins=shown, poc_html=poc)


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------

_JWT_WORDLIST = "/usr/share/seclists/Passwords/scraped-JWT-secrets.txt"


def _b64d(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _jwt_headers(location: str, token: str) -> dict[str, str]:
    if location == "bearer":
        return {"Authorization": f"Bearer {token}"}
    kind, _, name = location.partition(":")
    if kind == "cookie" and name:
        return {"Cookie": f"{name}={token}"}
    if kind == "header" and name:
        return {name: token}
    raise ValueError("location must be 'bearer', 'cookie:<name>' or 'header:<name>'")


def _sign_hs(alg: str, signing_input: bytes, secret: bytes) -> str:
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    return _b64e(hmac.new(secret, signing_input, digest).digest())


@tool_errors
async def vuln_jwt(
    url: str,
    token: str,
    location: str = "bearer",
    method: str = "GET",
    session: str = ANON,
) -> dict[str, Any]:
    """Forged tokens are *sent to the target*. A weakness only counts when the
    server accepts the forgery like the real token and refuses garbage."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("token is not a JWS (header.payload.signature)")
    header = json.loads(_b64d(parts[0]))
    claims = json.loads(_b64d(parts[1]))
    alg = str(header.get("alg", ""))
    probe = get_probe()
    tool = "vuln_jwt"

    async def send(tok: str) -> Exchange:
        return await probe.send(method, url, tool=tool, session=session, headers=_jwt_headers(location, tok))

    valid = await send(token)
    if not valid.ok:
        return {"status": "precondition_failed", "detail": f"the real token got {valid.status}",
                "exchange": valid.brief()}
    garbage = await send(f"{parts[0]}.{_b64e(b'{}')}.{_b64e(b'kambo')}")
    chain = EvidenceChain()
    if garbage.ok and similarity(valid.body, garbage.body) >= 0.9:
        chain = chain.add_fp_check("endpoint answers the same with a garbage token — it does not need auth")
        return verdict(chain.summary(), {"recorded": False}, exchanges=[valid.brief(200), garbage.brief(200)])
    chain = chain.add(signal=f"garbage token refused ({garbage.status})", source=tool, weight=0.3,
                      exchange_ids=[garbage.ref])

    def accepted(ex: Exchange) -> bool:
        return ex.ok and similarity(valid.body, ex.body) >= 0.9

    attempts: list[dict[str, Any]] = []
    weakness = ""
    tampered_claims = {**claims, "kambo": "1"}
    payload_b64 = _b64e(json.dumps(tampered_claims, separators=(",", ":")).encode())

    # 1. signature not verified at all
    ex = await send(f"{parts[0]}.{payload_b64}.{parts[2]}")
    attempts.append({"attack": "modified claims, original signature", "ref": ex.ref, "status": ex.status})
    if accepted(ex):
        weakness = "signature is not verified"
        chain = chain.add(signal="token with modified claims and stale signature accepted", source=tool,
                          weight=1.0, exchange_ids=[ex.ref])

    # 2. alg=none
    if not weakness:
        for variant in ("none", "None", "NONE", "nOnE"):
            h = _b64e(json.dumps({**header, "alg": variant}, separators=(",", ":")).encode())
            ex = await send(f"{h}.{payload_b64}.")
            attempts.append({"attack": f"alg={variant}", "ref": ex.ref, "status": ex.status})
            if accepted(ex):
                weakness = f"alg={variant} accepted"
                chain = chain.add(signal=f"unsigned token (alg={variant}) accepted", source=tool,
                                  weight=1.0, exchange_ids=[ex.ref])
                break

    # 3. weak HMAC secret
    secret_hint = ""
    if not weakness and alg in ("HS256", "HS384", "HS512"):
        try:
            res = await get_runner().read_file(_JWT_WORDLIST, tool=tool)
            words = res.stdout.splitlines() if res.ok else []
        except DockerUnavailableError:
            words = []
            attempts.append({"attack": "secret crack", "skipped": "docker unavailable"})
        signing_input = f"{parts[0]}.{parts[1]}".encode()
        for word in words:
            if hmac.compare_digest(_sign_hs(alg, signing_input, word.encode()), parts[2]):
                forged_input = f"{parts[0]}.{payload_b64}".encode()
                forged = f"{parts[0]}.{payload_b64}.{_sign_hs(alg, forged_input, word.encode())}"
                ex = await send(forged)
                secret_hint = word[:2] + "…" + f"({len(word)} chars)"
                attempts.append({"attack": "re-signed with cracked secret", "ref": ex.ref, "status": ex.status})
                chain = chain.add(signal=f"HMAC secret found in public wordlist ({secret_hint})", source=tool,
                                  weight=0.5)
                if accepted(ex):
                    weakness = "weak HMAC secret allows forging tokens"
                    chain = chain.add(signal="token forged with the cracked secret accepted", source=tool,
                                      weight=1.0, exchange_ids=[ex.ref])
                break

    if weakness:
        chain = chain.add(signal="forged token's response matches the real token's", source=tool, weight=0.8)
    recorded = await record(
        vuln_class="jwt",
        title=f"JWT forgery: {weakness}" if weakness else "JWT forgery",
        severity=Severity.HIGH,
        target=url,
        chain=chain,
        tool=tool,
        description=f"The server accepts forged JWTs ({weakness}); any claim, including the user id, can be set.",
        reproduction_steps=["Send the forged-token request from the evidence; compare with the garbage-token refusal."],
    )
    return verdict(chain.summary(), recorded, alg=alg, attempts=attempts)


# ---------------------------------------------------------------------------
# blind SSRF (out-of-band)
# ---------------------------------------------------------------------------


@tool_errors
async def vuln_ssrf(
    url: str,
    parameter: str,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    body_type: BodyType = "query",
    session: str = ANON,
) -> dict[str, Any]:
    from kambo.oob import open_session

    probe = get_probe()
    tool = "vuln_ssrf"
    oob = await open_session()
    sent: dict[str, Exchange] = {}
    try:
        variants = {
            "p1": f"http://{oob.payload_host('p1')}/",
            "p2": f"https://{oob.payload_host('p2')}/",
            "p3": f"//{oob.payload_host('p3')}/",
            "p4": oob.payload_host("p4"),
        }
        for tag, value in variants.items():
            u, kw = place_payload(url, parameter, value, body=body, body_type=body_type)
            sent[tag] = await probe.send(method, u, tool=tool, session=session, **kw)
        deadline = time.monotonic() + get_config().oob_wait_seconds
        while time.monotonic() < deadline:
            await oob.poll()
            if any(oob.hits_for(tag) for tag in variants):
                await asyncio.sleep(3)  # let the HTTP hit follow the DNS one
                await oob.poll()
                break
            await asyncio.sleep(2)
    finally:
        await oob.close()

    chain = EvidenceChain()
    hits: list[dict[str, Any]] = []
    for tag, ex in sent.items():
        found = oob.hits_for(tag)
        protocols = sorted({str(h.get("protocol", "")).lower() for h in found})
        if not found:
            continue
        hits.append({"probe": tag, "protocols": protocols, "ref": ex.ref,
                     "from": sorted({str(h.get("remote-address", "")) for h in found})})
        if "http" in protocols or "https" in protocols:
            chain = chain.add(signal=f"target made an HTTP request to the probe-{tag} host", source=tool,
                              raw_data=str(found[0].get("raw-request", ""))[:800], weight=1.0,
                              exchange_ids=[ex.ref])
        else:
            chain = chain.add(signal=f"target resolved the probe-{tag} host (DNS only)", source=tool,
                              weight=0.6, exchange_ids=[ex.ref])
            chain = chain.cap(Confidence.FIRM, "DNS-only interaction proves resolution, not a request")
    if not hits:
        chain = chain.add_fp_check(f"no out-of-band interaction within {get_config().oob_wait_seconds}s")
    elif chain.total_weight >= 1.0:
        chain = chain.cap(Confidence.FIRM, "blind SSRF — reach an internal service to show impact")

    recorded = await record(
        vuln_class="ssrf",
        title=f"Blind SSRF via `{parameter}` at {urlsplit(url).path or '/'}",
        severity=Severity.MEDIUM,
        target=url,
        chain=chain,
        tool=tool,
        parameter=parameter,
        description=f"A URL placed in `{parameter}` is fetched by the server (out-of-band callback received).",
        reproduction_steps=["Send the probe request from the evidence with your own OAST host; watch the callback."],
    )
    return verdict(chain.summary(), recorded, interactions=hits, payload_domain=oob.domain)
