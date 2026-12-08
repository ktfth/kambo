"""set_scope / container_status."""

from __future__ import annotations

from typing import Any

from kambo.docker_runner import get_runner
from kambo.models import EngagementScope, ScopeTarget
from kambo.scope import engagement_key, get_scope_manager
from kambo.sessions import get_sessions
from kambo.tools.common import tool_errors

# Binaries the tools call; container_status reports which are missing.
REQUIRED_BINARIES = [
    "subfinder", "httpx", "katana", "gau", "nmap", "ffuf", "arjun", "nuclei",
    "sqlmap", "dig", "trufflehog", "interactsh-client", "timeout", "pkill",
]


def activate(scope: EngagementScope) -> None:
    """Make ``scope`` active. Credentials never cross engagements: switching
    to a different engagement drops every session."""
    manager = get_scope_manager()
    if engagement_key(manager.scope) != engagement_key(scope):
        get_sessions().clear()
    manager.set_scope(scope)


@tool_errors
async def set_scope(
    targets: list[str],
    exclusions: list[str] | None = None,
    engagement_id: str = "",
    platform: str = "",
    handle: str = "",
) -> dict[str, Any]:
    if not targets:
        raise ValueError("at least one target")
    activate(EngagementScope(
        engagement_id=engagement_id,
        platform=platform,
        handle=handle,
        targets=[ScopeTarget(target=t) for t in targets],
        exclusions=list(exclusions or []),
    ))
    return {"status": "scope_configured", "targets": targets, "exclusions": exclusions or [],
            "engagement": engagement_key(get_scope_manager().scope)}


@tool_errors
async def container_status() -> dict[str, Any]:
    runner = get_runner()
    res = await runner.run(
        ["sh", "-c", 'for b in "$@"; do command -v "$b" >/dev/null 2>&1 || echo "$b"; done', "check",
         *REQUIRED_BINARIES],
        tool="container_status", scope_targets=[], timeout=30,
    )
    missing = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    return {"status": "running" if res.ok else res.status, "missing_binaries": missing,
            "ready": res.ok and not missing}
