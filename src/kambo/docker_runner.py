"""Runs tools inside the Kali container.

Three rules, each closing a failure the old shell-string runner had:

* **argv, never a shell string.** Commands are executed as an argument vector,
  so nothing a target, parameter or token contains can start a second command.
* **The timeout is real.** Every command is wrapped in coreutils ``timeout``;
  exit 124 is reported as ``timeout``, not as "nothing found".
* **A failure is not a clean result.** A missing binary (127) or any non-zero
  exit with stderr comes back as ``status != "ok"`` so callers never read an
  empty output as "not vulnerable".

Scope is checked here too: every caller passes the targets the command will
touch, and the command never starts if one of them is out of scope.
"""

from __future__ import annotations

import asyncio
import io
import tarfile
import time
from typing import Any, Literal

import structlog
from pydantic import BaseModel

from kambo.config import KamboConfig, get_config
from kambo.scope import validate_scope

logger = structlog.get_logger()

RunStatus = Literal["ok", "timeout", "missing_binary", "error"]

_EXIT_TIMEOUT = 124
_EXIT_NOT_FOUND = 127
_EXIT_NOT_EXECUTABLE = 126


class DockerUnavailableError(RuntimeError):
    """The Docker daemon or the Kali container cannot be reached."""


class RunResult(BaseModel):
    """Outcome of one command."""

    tool: str
    argv: list[str]
    status: RunStatus
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0

    model_config = {"frozen": True}

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def failure(self) -> dict[str, Any]:
        """A tool-error payload callers return instead of a verdict."""
        hint = {
            "timeout": "command hit its timeout; narrow the input or raise the timeout",
            "missing_binary": f"'{self.argv[0]}' is not installed in the container — rebuild the image",
            "error": "command failed; see stderr",
        }.get(self.status, "")
        return {
            "status": "tool_error",
            "tool": self.tool,
            "reason": self.status,
            "exit_code": self.exit_code,
            "hint": hint,
            "stderr": self.stderr[-1500:],
        }


def safe_arg(value: str, name: str) -> str:
    """Refuse values that a tool would parse as an option or that carry NUL.

    argv execution already rules out shell injection; this rules out *argument*
    injection (``--os-shell`` passed where a parameter name was expected).
    """
    if "\x00" in value:
        raise ValueError(f"{name} contains a NUL byte")
    if value.startswith("-"):
        raise ValueError(f"{name} may not start with '-': {value!r}")
    return value


def classify(exit_code: int, stderr: str) -> RunStatus:
    if exit_code == _EXIT_TIMEOUT:
        return "timeout"
    if exit_code in (_EXIT_NOT_FOUND, _EXIT_NOT_EXECUTABLE):
        return "missing_binary"
    return "ok" if exit_code == 0 else "error"


class DockerRunner:
    """Executes argument vectors in the Kali container."""

    def __init__(self, config: KamboConfig | None = None) -> None:
        self._config = config or get_config()
        self._client: Any = None
        self._container: Any = None

    def _docker(self) -> Any:
        if self._client is None:
            import docker

            try:
                self._client = docker.from_env()
                self._client.ping()
            except Exception as exc:  # docker.errors.DockerException and OS errors
                self._client = None
                raise DockerUnavailableError(
                    "Docker daemon is not reachable — start Docker Desktop / dockerd. "
                    f"({exc.__class__.__name__})"
                ) from exc
        return self._client

    def _ensure_container(self) -> Any:
        import docker

        client = self._docker()
        try:
            container = client.containers.get(self._config.container_name)
        except docker.errors.NotFound:
            container = self._start_container(client)
        if container.status != "running":
            container.start()
            container.reload()
        self._container = container
        return container

    def _start_container(self, client: Any) -> Any:
        import platform

        import docker

        logger.info("starting_kali_container", name=self._config.container_name)
        run_kwargs: dict[str, Any] = {
            "command": "sleep infinity",
            "name": self._config.container_name,
            "detach": True,
            "cap_add": ["NET_RAW", "NET_ADMIN"],
            "volumes": {
                str(self._config.output_dir.resolve()): {"bind": "/output", "mode": "rw"},
                # Mounted beside the image's lists, never over them.
                str(self._config.wordlists_dir.resolve()): {"bind": "/wordlists/custom", "mode": "ro"},
            },
        }
        if platform.system() == "Linux" and self._config.network_mode:
            run_kwargs["network_mode"] = self._config.network_mode
        else:
            run_kwargs["extra_hosts"] = {"host.docker.internal": "host-gateway"}
        try:
            return client.containers.run(self._config.image_name, **run_kwargs)
        except docker.errors.ImageNotFound as exc:
            raise DockerUnavailableError(
                f"Image '{self._config.image_name}' not built — run `docker compose build`."
            ) from exc

    async def run(
        self,
        argv: list[str],
        *,
        tool: str,
        scope_targets: list[str],
        timeout: int | None = None,
    ) -> RunResult:
        """Run ``argv`` after checking every target it touches against scope."""
        if not argv:
            raise ValueError("empty argv")
        for target in scope_targets:
            validate_scope(target)
        limit = int(timeout or self._config.docker_timeout)
        wrapped = ["timeout", "-k", "5", str(limit), *argv]
        start = time.monotonic()
        exit_code, stdout, stderr = await asyncio.to_thread(self._exec, wrapped)
        result = RunResult(
            tool=tool,
            argv=argv,
            status=classify(exit_code, stderr),
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=round(time.monotonic() - start, 2),
        )
        logger.info("command_done", tool=tool, status=result.status, seconds=result.duration_seconds)
        return result

    def _exec(self, argv: list[str]) -> tuple[int, str, str]:
        container = self._ensure_container()
        res = container.exec_run(cmd=argv, demux=True, tty=False)
        out, err = res.output if isinstance(res.output, tuple) else (res.output, b"")
        return (
            res.exit_code if res.exit_code is not None else -1,
            (out or b"").decode("utf-8", errors="replace"),
            (err or b"").decode("utf-8", errors="replace"),
        )

    async def start_background(self, argv: list[str], *, tool: str) -> None:
        """Start a long-lived process (e.g. an OOB listener) detached."""
        def _start() -> None:
            self._ensure_container().exec_run(cmd=argv, detach=True, tty=False)

        await asyncio.to_thread(_start)
        logger.info("background_started", tool=tool)

    async def write_file(self, path: str, content: str) -> None:
        """Write a text file inside the container (input lists for tools)."""
        directory, _, name = path.rpartition("/")
        data = content.encode("utf-8")

        def _put() -> None:
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tar:
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            buf.seek(0)
            container = self._ensure_container()
            container.exec_run(cmd=["mkdir", "-p", directory or "/"])
            container.put_archive(directory or "/", buf.getvalue())

        await asyncio.to_thread(_put)

    async def read_file(self, path: str, *, tool: str) -> RunResult:
        return await self.run(["cat", path], tool=tool, scope_targets=[], timeout=30)

    async def is_healthy(self) -> bool:
        try:
            return (await asyncio.to_thread(self._ensure_container)).status == "running"
        except Exception:
            return False


_runner: DockerRunner | None = None


def get_runner() -> DockerRunner:
    global _runner
    if _runner is None:
        _runner = DockerRunner()
    return _runner
