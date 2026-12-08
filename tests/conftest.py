"""Shared fixtures.

Tests exercise real code paths: a real SQLite file per test, the real probe
over an ``httpx.MockTransport`` (a fake *server*, not a fake client), and a
runner stand-in that records the argv it would execute.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

import kambo.database as database_module
import kambo.docker_runner as runner_module
import kambo.scope as scope_module
from kambo.database import Database
from kambo.docker_runner import RunResult, classify
from kambo.models import EngagementScope, ScopeTarget
from kambo.probe import HttpProbe, set_probe
from kambo.sessions import get_sessions

TEST_SCOPE = EngagementScope(
    engagement_id="TEST-001",
    targets=[
        ScopeTarget(target="*.example.com"),
        ScopeTarget(target="*.target.com"),
        ScopeTarget(target="192.168.1.0/24"),
    ],
    exclusions=["blocked.example.com"],
)


@pytest.fixture(autouse=True)
def _scope_and_sessions(monkeypatch: pytest.MonkeyPatch) -> Any:
    scope_module._scope_manager.set_scope(TEST_SCOPE)
    get_sessions().clear()
    # Probes must never wait on the pacer in tests.
    monkeypatch.setenv("KAMBO_RATE_LIMIT_RPS", "0")
    monkeypatch.setenv("KAMBO_OOB_WAIT_SECONDS", "1")
    yield
    scope_module._scope_manager.clear_scope()
    get_sessions().clear()
    set_probe(None)


@pytest.fixture
async def db(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    store = Database(tmp_path / "kambo.db")
    await store.connect()
    monkeypatch.setattr(database_module, "_db", store)
    monkeypatch.setenv("KAMBO_OUTPUT_DIR", str(tmp_path / "output"))
    yield store
    await store.close()
    monkeypatch.setattr(database_module, "_db", None)


Handler = Callable[[httpx.Request], httpx.Response]


@pytest.fixture
def web(db: Database) -> Callable[[Handler], list[httpx.Request]]:
    """Install a fake target. Returns the list of requests it received."""

    def install(handler: Handler) -> list[httpx.Request]:
        seen: list[httpx.Request] = []

        def wrapped(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            return handler(request)

        set_probe(HttpProbe(transport=httpx.MockTransport(wrapped)))
        return seen

    return install


class FakeRunner:
    """Records argv; answers from a table keyed by the binary name."""

    def __init__(self, outputs: dict[str, str | tuple[int, str, str]] | None = None) -> None:
        self.outputs = outputs or {}
        self.calls: list[list[str]] = []
        self.files: dict[str, str] = {}
        self.scope_checked: list[list[str]] = []

    async def run(self, argv: list[str], *, tool: str, scope_targets: list[str], timeout: int | None = None) -> RunResult:
        for target in scope_targets:
            scope_module.validate_scope(target)
        self.calls.append(argv)
        self.scope_checked.append(scope_targets)
        if argv[0] == "cat" and argv[1] in self.files:
            return RunResult(tool=tool, argv=argv, status="ok", exit_code=0, stdout=self.files[argv[1]])
        out = self.outputs.get(argv[0], "")
        code, stdout, stderr = (out if isinstance(out, tuple) else (0, out, ""))
        return RunResult(tool=tool, argv=argv, status=classify(code, stderr), exit_code=code,
                         stdout=stdout, stderr=stderr)

    async def write_file(self, path: str, content: str) -> None:
        self.files[path] = content

    async def read_file(self, path: str, *, tool: str) -> RunResult:
        return await self.run(["cat", path], tool=tool, scope_targets=[])

    async def start_background(self, argv: list[str], *, tool: str) -> None:
        self.calls.append(argv)


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> FakeRunner:
    fake = FakeRunner()
    monkeypatch.setattr(runner_module, "_runner", fake)
    return fake
