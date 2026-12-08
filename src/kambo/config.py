"""Configuration for Kambo, loaded from ``KAMBO_*`` environment variables."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings


class KamboConfig(BaseSettings):
    """Server configuration loaded from environment variables."""

    model_config = {"env_prefix": "KAMBO_"}

    # Docker
    container_name: str = "kambo-kali"
    image_name: str = "kambo-kali"
    docker_timeout: int = 300  # default per-command ceiling, enforced with `timeout`

    # Paths
    output_dir: Path = Field(default_factory=lambda: Path("./output"))
    wordlists_dir: Path = Field(default_factory=lambda: Path("./wordlists"))
    db_path: Path = Field(default_factory=lambda: Path("./output/kambo.db"))

    # HTTP probes (run from the server process, every request recorded)
    rate_limit_rps: float = 5.0  # per host; programs commonly cap at 5-10 rps
    http_timeout: float = 20.0
    user_agent: str = "Mozilla/5.0 (X11; Linux x86_64) kambo"
    # JSON object of headers added to every request, e.g. the identification
    # header a program requires: '{"X-Bugbounty": "h1-yourhandle"}'
    extra_headers: str = ""
    # Proxy for the server's own HTTP probes (e.g. Caido/Burp on the host).
    proxy: str = ""
    # Proxy as seen from inside the container (sqlmap, nuclei, ffuf...),
    # e.g. http://host.docker.internal:8080
    container_proxy: str = ""

    # Out-of-band interaction server for blind SSRF (interactsh)
    oob_server: str = ""  # empty = interactsh public default
    oob_token: str = ""
    oob_wait_seconds: int = 20

    # Network mode for the container (host networking only works on Linux)
    network_mode: str = "host"

    def extra_header_map(self) -> dict[str, str]:
        """``extra_headers`` parsed; a malformed value fails loudly at use."""
        if not self.extra_headers.strip():
            return {}
        data = json.loads(self.extra_headers)
        if not isinstance(data, dict):
            raise ValueError("KAMBO_EXTRA_HEADERS must be a JSON object")
        return {str(k): str(v) for k, v in data.items()}


def get_config() -> KamboConfig:
    """Return a config instance built from the current environment."""
    return KamboConfig()
