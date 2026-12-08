"""Named authentication sessions.

Authorization bugs are only provable with more than one identity: the owner of
an object, a second account that should not see it, and nobody at all. A
session is just the headers and cookies that make a request "be" one of those
identities. ``anon`` always exists and is always empty.

Sessions live in memory only and are dropped whenever the engagement changes,
so one program's credentials can never be sent to another program's hosts.
Their values are never echoed back over MCP.
"""

from __future__ import annotations

from dataclasses import dataclass, field

ANON = "anon"


@dataclass(frozen=True)
class Session:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def describe(self) -> dict[str, object]:
        """Shape without secrets: header and cookie *names* only."""
        return {"name": self.name, "headers": sorted(self.headers), "cookies": sorted(self.cookies)}


class SessionStore:
    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}

    def set(self, name: str, headers: dict[str, str] | None, cookies: dict[str, str] | None) -> Session:
        name = name.strip()
        if not name or name == ANON:
            raise ValueError(f"session name must be non-empty and not '{ANON}'")
        session = Session(name=name, headers=dict(headers or {}), cookies=dict(cookies or {}))
        self._sessions[name] = session
        return session

    def remove(self, name: str) -> bool:
        return self._sessions.pop(name, None) is not None

    def get(self, name: str) -> Session:
        if not name or name == ANON:
            return Session(name=ANON)
        try:
            return self._sessions[name]
        except KeyError:
            raise ValueError(
                f"unknown session '{name}' — define it with session_set first "
                f"(known: {sorted(self._sessions) or 'none'})"
            ) from None

    def names(self) -> list[str]:
        return [ANON, *sorted(self._sessions)]

    def describe(self) -> list[dict[str, object]]:
        return [Session(name=ANON).describe(), *(s.describe() for _, s in sorted(self._sessions.items()))]

    def clear(self) -> None:
        self._sessions.clear()


_store = SessionStore()


def get_sessions() -> SessionStore:
    return _store
