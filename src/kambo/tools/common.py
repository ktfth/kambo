"""Shared plumbing for tool implementations."""

from __future__ import annotations

import functools
from typing import Any, Awaitable, Callable

from kambo.docker_runner import DockerUnavailableError
from kambo.scope import ScopeViolationError

ToolFn = Callable[..., Awaitable[dict[str, Any]]]


def tool_errors(fn: ToolFn) -> ToolFn:
    """Turn expected failures into structured results.

    A refused target, a bad argument or an unreachable container is reported
    as such — never as an empty, "not vulnerable" result.
    """

    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            return await fn(*args, **kwargs)
        except ScopeViolationError as exc:
            return {"status": "refused", "reason": "out_of_scope", "detail": str(exc)}
        except DockerUnavailableError as exc:
            return {"status": "tool_error", "reason": "docker_unavailable", "detail": str(exc)}
        except ValueError as exc:  # includes pydantic validation errors
            return {"status": "invalid_input", "detail": str(exc)}

    return wrapper


def verdict(chain_summary: dict[str, Any], recorded: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """Uniform result shape for checks."""
    return {"status": "done", "evidence": chain_summary, "finding": recorded, **extra}


def identity_headers(session: str = "anon") -> dict[str, str]:
    """User-Agent, program header and session credentials, as the probe sends them."""
    from kambo.config import get_config
    from kambo.sessions import get_sessions

    config = get_config()
    sess = get_sessions().get(session)
    headers = {"User-Agent": config.user_agent, **config.extra_header_map(), **sess.headers}
    if sess.cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sess.cookies.items())
    return headers


def header_args(flag: str, session: str = "anon") -> list[str]:
    """``[flag, "Name: value", ...]`` for tools that take repeated header flags."""
    args: list[str] = []
    for name, value in identity_headers(session).items():
        args += [flag, f"{name}: {value}"]
    return args


def rate() -> int:
    from kambo.config import get_config

    return max(1, int(get_config().rate_limit_rps))


def scratch(prefix: str, ext: str) -> str:
    """A unique scratch path inside the container."""
    import secrets

    return f"/tmp/kambo/{prefix}-{secrets.token_hex(4)}.{ext}"
