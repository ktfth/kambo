"""Out-of-band interaction listener (interactsh-client in the container).

Blind server-side bugs (SSRF, blind XXE/RCE) are only provable when the target
calls back. One listener is started per check: it registers a payload domain,
the check tags each probe with its own sub-label (``p3.<domain>``), and the
interactions file says exactly which probe the target fetched, over which
protocol, from which address.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from dataclasses import dataclass, field
from typing import Any

from kambo.config import get_config
from kambo.docker_runner import DockerRunner, get_runner

_DIR = "/tmp/kambo-oob"


@dataclass
class OobSession:
    session_id: str
    domain: str
    runner: DockerRunner
    seen: list[dict[str, Any]] = field(default_factory=list)

    def payload_host(self, tag: str) -> str:
        return f"{tag}.{self.domain}"

    async def poll(self) -> list[dict[str, Any]]:
        res = await self.runner.read_file(f"{_DIR}/{self.session_id}.jsonl", tool="oob")
        if not res.ok:
            return self.seen
        out = []
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        self.seen = out
        return out

    def hits_for(self, tag: str) -> list[dict[str, Any]]:
        """Interactions whose host carries ``tag`` as its first label."""
        hits = []
        prefix = f"{tag}."
        for item in self.seen:
            full = str(item.get("full-id", "")).lower()
            raw = str(item.get("raw-request", "")).lower()
            if full.startswith(prefix.lower()) or f"{prefix}{self.domain}".lower() in raw:
                hits.append(item)
        return hits

    async def close(self) -> None:
        # The bracket keeps the pattern from matching the `timeout` wrapper
        # whose own command line carries the same text.
        await self.runner.run(
            ["pkill", "-f", f"[i]nteractsh-client.*{self.session_id}"], tool="oob", scope_targets=[], timeout=10
        )


async def open_session(wait_seconds: float = 15.0) -> OobSession:
    """Start a listener and wait until it has registered a payload domain."""
    config = get_config()
    runner = get_runner()
    sid = "kambo-oob-" + secrets.token_hex(6)
    argv = [
        "interactsh-client", "-n", "1", "-json", "-duc", "-pi", "2",
        "-o", f"{_DIR}/{sid}.jsonl", "-ps", "-psf", f"{_DIR}/{sid}.payload",
    ]
    if config.oob_server:
        argv += ["-s", config.oob_server]
    if config.oob_token:
        argv += ["-t", config.oob_token]
    await runner.run(["mkdir", "-p", _DIR], tool="oob", scope_targets=[], timeout=10)
    await runner.start_background(argv, tool="oob")
    deadline = asyncio.get_running_loop().time() + wait_seconds
    while asyncio.get_running_loop().time() < deadline:
        res = await runner.read_file(f"{_DIR}/{sid}.payload", tool="oob")
        domain = res.stdout.strip().splitlines()[0].strip() if res.ok and res.stdout.strip() else ""
        if domain:
            return OobSession(session_id=sid, domain=domain, runner=runner)
        await asyncio.sleep(1)
    raise RuntimeError("interactsh-client did not register a payload domain (network or server down?)")
