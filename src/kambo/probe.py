"""The HTTP probe every web check goes through.

A triager accepts a finding when they can see the request that was sent and
the response that came back. So every request a check makes is sent from
here, and here only, which guarantees four things:

* **scope** — the URL is validated before sending, and so is every redirect
  hop (a redirect to an out-of-scope host is recorded but not followed);
* **rate** — a per-host minimum interval (``KAMBO_RATE_LIMIT_RPS``);
* **identity** — the configured User-Agent and program header, plus the named
  session's headers and cookies, are applied the same way every time;
* **evidence** — the raw request and response are stored and get an id
  (``X12``) that findings and reports reference.

A fresh client per request keeps cookies from leaking between sessions: a
``Set-Cookie`` answered to one identity must never ride along with another.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from kambo.config import KamboConfig, get_config
from kambo.scope import ScopeViolationError, active_engagement_key, validate_scope
from kambo.sessions import ANON, get_sessions

_MAX_STORED_BODY = 512 * 1024
_REDIRECTS = {301, 302, 303, 307, 308}


@dataclass(frozen=True)
class Exchange:
    """One request and its response, as sent and received."""

    method: str
    url: str
    session: str
    status: int | None
    request_headers: tuple[tuple[str, str], ...] = ()
    request_body: str = ""
    response_headers: tuple[tuple[str, str], ...] = ()
    body: str = ""
    elapsed_ms: int = 0
    http_version: str = "HTTP/1.1"
    error: str = ""
    ref: str = ""
    redirects: tuple[str, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status < 300

    def header(self, name: str) -> str:
        lname = name.lower()
        for k, v in self.response_headers:
            if k.lower() == lname:
                return v
        return ""

    @property
    def content_type(self) -> str:
        return self.header("content-type").split(";")[0].strip().lower()

    def request_raw(self) -> str:
        parts = urlsplit(self.url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        lines = [f"{self.method} {target} HTTP/1.1"]
        lines += [f"{k}: {v}" for k, v in self.request_headers]
        return "\r\n".join(lines) + "\r\n\r\n" + self.request_body

    def response_raw(self) -> str:
        if self.status is None:
            return f"(no response: {self.error})"
        lines = [f"{self.http_version} {self.status}"]
        lines += [f"{k}: {v}" for k, v in self.response_headers]
        return "\r\n".join(lines) + "\r\n\r\n" + self.body

    def brief(self, max_body: int = 1500) -> dict[str, Any]:
        """Compact view for tool output; the full exchange stays in the store."""
        return {
            "ref": self.ref,
            "session": self.session,
            "request": f"{self.method} {self.url}",
            "status": self.status,
            "content_type": self.content_type,
            "length": len(self.body),
            "body_excerpt": self.body[:max_body],
            **({"error": self.error} if self.error else {}),
            **({"redirects": list(self.redirects)} if self.redirects else {}),
        }


class _HostPacer:
    """Minimum spacing between requests to the same host."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}
        self._last: dict[str, float] = {}

    async def wait(self, host: str, rps: float) -> None:
        if rps <= 0:
            return
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            gap = 1.0 / rps
            elapsed = time.monotonic() - self._last.get(host, 0.0)
            if elapsed < gap:
                await asyncio.sleep(gap - elapsed)
            self._last[host] = time.monotonic()


class HttpProbe:
    def __init__(
        self,
        config: KamboConfig | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        recorder: Any = None,
    ) -> None:
        self._config = config or get_config()
        self._transport = transport
        self._recorder = recorder  # async callable(Exchange, tool) -> ref; None = database
        self._pacer = _HostPacer()

    def _client(self) -> httpx.AsyncClient:
        kwargs: dict[str, Any] = {
            "verify": False,
            "timeout": self._config.http_timeout,
            "follow_redirects": False,
            "trust_env": False,
        }
        if self._transport is not None:
            kwargs["transport"] = self._transport
        elif self._config.proxy:
            kwargs["proxy"] = self._config.proxy
        return httpx.AsyncClient(**kwargs)

    def _headers(self, session: str, headers: dict[str, str] | None) -> dict[str, str]:
        sess = get_sessions().get(session)
        merged: dict[str, str] = {"User-Agent": self._config.user_agent}
        merged.update(self._config.extra_header_map())
        merged.update(sess.headers)
        if sess.cookies:
            merged["Cookie"] = "; ".join(f"{k}={v}" for k, v in sess.cookies.items())
        for k, v in (headers or {}).items():
            # An explicit header replaces a session one regardless of case.
            for existing in [h for h in merged if h.lower() == k.lower()]:
                del merged[existing]
            merged[k] = v
        return merged

    async def send(
        self,
        method: str,
        url: str,
        *,
        tool: str,
        session: str = ANON,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        json_body: Any = None,
        content: str | None = None,
        follow_redirects: bool = False,
        max_redirects: int = 5,
    ) -> Exchange:
        """Send one request (plus followed redirects) and record it.

        Raises ``ScopeViolationError`` before anything leaves the machine when
        ``url`` is out of scope.
        """
        method = method.upper()
        validate_scope(url)
        req_headers = self._headers(session, headers)
        hops: list[str] = []
        current_url, current_method = url, method
        body_kwargs: dict[str, Any] = {"params": params, "data": data, "json": json_body, "content": content}
        exchange: Exchange | None = None

        for _ in range(max_redirects + 1):
            exchange = await self._send_one(current_method, current_url, session, req_headers, body_kwargs, tool)
            location = exchange.header("location")
            if not (follow_redirects and exchange.status in _REDIRECTS and location):
                break
            next_url = urljoin(exchange.url, location)
            try:
                validate_scope(next_url)
            except ScopeViolationError:
                exchange = _with(exchange, error=f"redirect to out-of-scope {next_url} not followed")
                break
            hops.append(exchange.ref)
            current_url = next_url
            if exchange.status == 303 or (exchange.status in (301, 302) and current_method == "POST"):
                current_method = "GET"
                body_kwargs = {"params": None, "data": None, "json": None, "content": None}
            else:
                body_kwargs = {**body_kwargs, "params": None}

        assert exchange is not None
        return _with(exchange, redirects=tuple(hops)) if hops else exchange

    async def _send_one(
        self,
        method: str,
        url: str,
        session: str,
        headers: dict[str, str],
        body_kwargs: dict[str, Any],
        tool: str,
    ) -> Exchange:
        host = urlsplit(url).hostname or ""
        await self._pacer.wait(host, self._config.rate_limit_rps)
        async with self._client() as client:
            request = client.build_request(method, url, headers=headers, **body_kwargs)
            req_body = request.content.decode("utf-8", errors="replace") if request.content else ""
            req_headers = _raw_headers(request.headers)
            start = time.monotonic()
            try:
                response = await client.send(request)
                body = response.text
            except httpx.HTTPError as exc:
                exchange = Exchange(
                    method=method, url=str(request.url), session=session, status=None,
                    request_headers=req_headers, request_body=req_body,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    error=f"{exc.__class__.__name__}: {exc}",
                )
                return exchange
        exchange = Exchange(
            method=method,
            url=str(request.url),
            session=session,
            status=response.status_code,
            request_headers=req_headers,
            request_body=req_body,
            response_headers=_raw_headers(response.headers),
            body=body[:_MAX_STORED_BODY],
            elapsed_ms=int((time.monotonic() - start) * 1000),
            http_version=response.http_version or "HTTP/1.1",
        )
        ref = await self._record(exchange, tool)
        return _with(exchange, ref=ref)

    async def _record(self, exchange: Exchange, tool: str) -> str:
        if self._recorder is not None:
            return await self._recorder(exchange, tool)
        from kambo.database import get_database

        db = await get_database()
        return await db.save_exchange(
            engagement_key=active_engagement_key(),
            tool=tool,
            session=exchange.session,
            method=exchange.method,
            url=exchange.url,
            status=exchange.status,
            request_raw=exchange.request_raw(),
            response_raw=exchange.response_raw(),
            elapsed_ms=exchange.elapsed_ms,
            error=exchange.error,
        )


def _raw_headers(headers: httpx.Headers) -> tuple[tuple[str, str], ...]:
    """Headers with their original spelling, as they went over the wire."""
    return tuple((k.decode("latin-1"), v.decode("latin-1")) for k, v in headers.raw)


def _with(exchange: Exchange, **changes: Any) -> Exchange:
    from dataclasses import replace

    return replace(exchange, **changes)


_probe: HttpProbe | None = None


def get_probe() -> HttpProbe:
    global _probe
    if _probe is None:
        _probe = HttpProbe()
    return _probe


def set_probe(probe: HttpProbe | None) -> None:
    """Swap the process-wide probe (tests inject a mock transport)."""
    global _probe
    _probe = probe
