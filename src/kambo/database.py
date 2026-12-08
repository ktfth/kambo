"""SQLite persistence — the single store for an engagement's state.

Four tables, all keyed by engagement so one program's data never leaks into
another's report:

* ``exchanges`` — every HTTP request/response Kambo sent or captured. This is
  the evidence a triager reads; findings only reference it.
* ``findings`` — findings written by tool code from a validator's chain.
* ``assets`` — what recon found (hosts, URLs, endpoints), with first/last seen
  so "what is new since last time" is a query, not a separate subsystem.
* ``notes`` — the operator's working memory, one row per observation.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiosqlite

from kambo.config import get_config
from kambo.models import Finding

SCHEMA_VERSION = 2

_SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_key TEXT NOT NULL,
    tool TEXT NOT NULL,
    session TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    status INTEGER,
    request_raw TEXT NOT NULL,
    response_raw TEXT NOT NULL DEFAULT '',
    elapsed_ms INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_exchanges_eng ON exchanges(engagement_key);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    engagement_key TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_findings_eng ON findings(engagement_key);

CREATE TABLE IF NOT EXISTS assets (
    engagement_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT NOT NULL,
    meta TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (engagement_key, kind, value)
);

CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_key TEXT NOT NULL,
    note_id TEXT NOT NULL DEFAULT '',
    vector TEXT NOT NULL,
    target TEXT NOT NULL,
    observation TEXT NOT NULL,
    stance TEXT NOT NULL,
    refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notes_eng ON notes(engagement_key);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def exchange_ref(row_id: int) -> str:
    """Public id of an exchange row (``X12``)."""
    return f"X{row_id}"


def parse_exchange_ref(ref: str) -> int | None:
    ref = ref.strip().upper()
    if ref.startswith("X") and ref[1:].isdigit():
        return int(ref[1:])
    return None


class Database:
    """Async SQLite store."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._path = db_path or get_config().db_path
        self._db: aiosqlite.Connection | None = None

    async def connect(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._db = await aiosqlite.connect(str(self._path))
        self._db.row_factory = aiosqlite.Row
        await self._migrate_legacy()
        await self._db.executescript(_SCHEMA)
        await self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        await self._db.commit()

    async def _migrate_legacy(self) -> None:
        """Move a pre-v2 ``findings`` table aside instead of mixing it in.

        Pre-v2 findings carried a confidence the caller chose, so they cannot
        sit next to findings whose confidence comes from recorded evidence. The
        rows are kept (renamed), never deleted.
        """
        assert self._db is not None
        async with self._db.execute("PRAGMA user_version") as cur:
            version = (await cur.fetchone())[0]
        if version >= SCHEMA_VERSION:
            return
        async with self._db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='findings'"
        ) as cur:
            exists = await cur.fetchone()
        if exists:
            await self._db.execute("ALTER TABLE findings RENAME TO findings_legacy")

    async def close(self) -> None:
        if self._db:
            await self._db.close()
            self._db = None

    @property
    def conn(self) -> aiosqlite.Connection:
        assert self._db is not None, "database not connected"
        return self._db

    # -- exchanges ---------------------------------------------------------

    async def save_exchange(
        self,
        *,
        engagement_key: str,
        tool: str,
        session: str,
        method: str,
        url: str,
        status: int | None,
        request_raw: str,
        response_raw: str,
        elapsed_ms: int = 0,
        error: str = "",
    ) -> str:
        cur = await self.conn.execute(
            """INSERT INTO exchanges
               (engagement_key, tool, session, method, url, status, request_raw,
                response_raw, elapsed_ms, error, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_key, tool, session, method, url, status, request_raw,
             response_raw, elapsed_ms, error, _now()),
        )
        await self.conn.commit()
        return exchange_ref(cur.lastrowid)

    async def get_exchanges(self, refs: list[str], engagement_key: str) -> list[dict[str, Any]]:
        """Exchanges by public id, restricted to one engagement, in input order."""
        ids = [i for i in (parse_exchange_ref(r) for r in refs) if i is not None]
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        async with self.conn.execute(
            f"SELECT * FROM exchanges WHERE engagement_key = ? AND id IN ({marks})",
            (engagement_key, *ids),
        ) as cur:
            rows = {r["id"]: dict(r) for r in await cur.fetchall()}
        out = []
        for i in ids:
            if i in rows:
                row = rows[i]
                row["ref"] = exchange_ref(i)
                out.append(row)
        return out

    async def count_exchanges(self, engagement_key: str) -> int:
        async with self.conn.execute(
            "SELECT COUNT(*) FROM exchanges WHERE engagement_key = ?", (engagement_key,)
        ) as cur:
            return (await cur.fetchone())[0]

    # -- findings ----------------------------------------------------------

    async def save_finding(self, finding: Finding) -> None:
        data = finding.model_dump(mode="json")
        await self.conn.execute(
            """INSERT INTO findings (id, engagement_key, data, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET data = excluded.data,
                                             updated_at = excluded.updated_at""",
            (finding.id, finding.engagement_key, json.dumps(data),
             finding.created_at.isoformat(), finding.updated_at.isoformat()),
        )
        await self.conn.commit()

    async def get_finding(self, finding_id: str, engagement_key: str) -> Finding | None:
        async with self.conn.execute(
            "SELECT data FROM findings WHERE id = ? AND engagement_key = ?",
            (finding_id, engagement_key),
        ) as cur:
            row = await cur.fetchone()
        return Finding(**json.loads(row["data"])) if row else None

    async def list_findings(self, engagement_key: str) -> list[Finding]:
        async with self.conn.execute(
            "SELECT data FROM findings WHERE engagement_key = ? ORDER BY created_at",
            (engagement_key,),
        ) as cur:
            rows = await cur.fetchall()
        return [Finding(**json.loads(r["data"])) for r in rows]

    async def finding_hosts_outside(self, engagement_key: str) -> list[str]:
        """Targets of findings recorded under *other* engagements."""
        async with self.conn.execute(
            "SELECT data FROM findings WHERE engagement_key != ?", (engagement_key,)
        ) as cur:
            rows = await cur.fetchall()
        return [json.loads(r["data"]).get("target", "") for r in rows]

    # -- assets ------------------------------------------------------------

    async def upsert_assets(
        self,
        engagement_key: str,
        kind: str,
        values: list[str],
        source: str,
        meta: dict[str, dict[str, Any]] | None = None,
    ) -> list[str]:
        """Record assets; return the ones never seen before in this engagement."""
        meta = meta or {}
        now = _now()
        new: list[str] = []
        for value in dict.fromkeys(values):
            async with self.conn.execute(
                "SELECT 1 FROM assets WHERE engagement_key=? AND kind=? AND value=?",
                (engagement_key, kind, value),
            ) as cur:
                seen = await cur.fetchone()
            if seen:
                await self.conn.execute(
                    "UPDATE assets SET last_seen=?, meta=? WHERE engagement_key=? AND kind=? AND value=?",
                    (now, json.dumps(meta.get(value, {})), engagement_key, kind, value),
                )
            else:
                new.append(value)
                await self.conn.execute(
                    """INSERT INTO assets (engagement_key, kind, value, source, meta, first_seen, last_seen)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (engagement_key, kind, value, source, json.dumps(meta.get(value, {})), now, now),
                )
        await self.conn.commit()
        return new

    async def list_assets(
        self, engagement_key: str, kind: str | None = None, limit: int = 1000
    ) -> list[dict[str, Any]]:
        sql = "SELECT kind, value, source, meta, first_seen, last_seen FROM assets WHERE engagement_key = ?"
        params: list[Any] = [engagement_key]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " ORDER BY first_seen DESC LIMIT ?"
        params.append(limit)
        async with self.conn.execute(sql, params) as cur:
            rows = await cur.fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["meta"] = json.loads(d["meta"] or "{}")
            out.append(d)
        return out

    async def count_assets(self, engagement_key: str) -> dict[str, int]:
        async with self.conn.execute(
            "SELECT kind, COUNT(*) AS n FROM assets WHERE engagement_key = ? GROUP BY kind",
            (engagement_key,),
        ) as cur:
            return {r["kind"]: r["n"] for r in await cur.fetchall()}

    # -- notes -------------------------------------------------------------

    async def add_note(
        self,
        *,
        engagement_key: str,
        vector: str,
        target: str,
        observation: str,
        stance: str,
        refs: list[str],
        note_id: str = "",
    ) -> int:
        cur = await self.conn.execute(
            """INSERT INTO notes (engagement_key, note_id, vector, target, observation, stance, refs, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (engagement_key, note_id, vector, target, observation, stance, json.dumps(refs), _now()),
        )
        await self.conn.commit()
        return cur.lastrowid

    async def list_notes(self, engagement_key: str) -> list[dict[str, Any]]:
        """All notes oldest first; a re-added ``note_id`` supersedes earlier rows."""
        async with self.conn.execute(
            "SELECT * FROM notes WHERE engagement_key = ? ORDER BY id", (engagement_key,)
        ) as cur:
            rows = [dict(r) for r in await cur.fetchall()]
        latest: dict[str, dict[str, Any]] = {}
        journal: list[dict[str, Any]] = []
        for r in rows:
            r["refs"] = json.loads(r["refs"] or "[]")
            if r["note_id"]:
                latest[r["note_id"]] = r
            else:
                journal.append(r)
        merged = [*latest.values(), *journal]
        merged.sort(key=lambda r: r["id"])
        return merged


_db: Database | None = None


async def get_database() -> Database:
    global _db
    if _db is None:
        _db = Database()
        await _db.connect()
    return _db


async def close_database() -> None:
    global _db
    if _db is not None:
        await _db.close()
        _db = None
