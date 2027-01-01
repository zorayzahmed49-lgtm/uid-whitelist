"""SQLite storage layer using aiosqlite."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Optional

import aiosqlite

DB_PATH = os.environ.get("DB_PATH", "./data.db")


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    api_key TEXT UNIQUE NOT NULL,
    created_at REAL NOT NULL,
    is_admin INTEGER DEFAULT 0,
    blacklisted INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    uid TEXT NOT NULL,
    hwid TEXT NOT NULL,
    bound_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    last_ip TEXT,
    last_seen REAL,
    UNIQUE(uid),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    uid TEXT,
    ip TEXT
);

CREATE TABLE IF NOT EXISTS blacklist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT UNIQUE,
    hwid TEXT,
    reason TEXT,
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_uid ON devices(uid);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON logs(ts DESC);
CREATE INDEX IF NOT EXISTS idx_users_api_key ON users(api_key);
"""


class Database:
    def __init__(self, path: str = DB_PATH) -> None:
        self.path = path
        self._conn: Optional[aiosqlite.Connection] = None

    async def connect(self) -> None:
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(self.path)
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA journal_mode=WAL")
        await self._conn.execute("PRAGMA synchronous=NORMAL")
        await self._conn.executescript(SCHEMA)
        await self._conn.commit()

    async def close(self) -> None:
        if self._conn:
            await self._conn.close()
            self._conn = None

    @property
    def conn(self) -> aiosqlite.Connection:
        if not self._conn:
            raise RuntimeError("Database not connected")
        return self._conn

    async def create_user(self, email: str, password_hash: str, api_key: str) -> int:
        cur = await self.conn.execute(
            "INSERT INTO users (email, password_hash, api_key, created_at) VALUES (?, ?, ?, ?)",
            (email, password_hash, api_key, time.time()),
        )
        await self.conn.commit()
        return cur.lastrowid or 0

    async def get_user_by_api_key(self, api_key: str) -> Optional[dict[str, Any]]:
        cur = await self.conn.execute(
            "SELECT * FROM users WHERE api_key = ? AND blacklisted = 0",
            (api_key,),
        )
        row = await cur.fetchone()
        return dict(row) if row else None

    async def get_user_by_email(self, email: str) -> Optional[dict[str, Any]]:
        cur = await self.conn.execute("SELECT * FROM users WHERE email = ?", (email,))
        row = await cur.fetchone()
        return dict(row) if row else None

    async def bind_device(
        self, user_id: int, uid: str, hwid: str, expires_at: float
    ) -> bool:
        cur = await self.conn.execute("SELECT id FROM devices WHERE uid = ?", (uid,))
        if await cur.fetchone():
            return False
        cur = await self.conn.execute(
            "SELECT COUNT(*) as c FROM devices WHERE user_id = ?", (user_id,)
        )
        row = await cur.fetchone()
        if row and row["c"] >= 1:
            return False
        await self.conn.execute(
            "INSERT INTO devices (user_id, uid, hwid, bound_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (user_id, uid, hwid, time.time(), expires_at),
        )
        await self.conn.commit()
        return True

    async def unbind_uid(self, uid: str) -> bool:
        cur = await self.conn.execute("DELETE FROM devices WHERE uid = ?", (uid,))
        await self.conn.commit()
        return cur.rowcount > 0

    async def get_device(self, uid: str) -> Optional[dict[str, Any]]:
        cur = await self.conn.execute("SELECT * FROM devices WHERE uid = ?", (uid,))
        row = await cur.fetchone()
        return dict(row) if row else None

    async def update_last_seen(self, uid: str, ip: str) -> None:
        await self.conn.execute(
            "UPDATE devices SET last_ip = ?, last_seen = ? WHERE uid = ?",
            (ip, time.time(), uid),
        )
        await self.conn.commit()

    async def is_blacklisted(self, uid: str, hwid: str | None = None) -> bool:
        cur = await self.conn.execute(
            "SELECT 1 FROM blacklist WHERE uid = ? OR (hwid IS NOT NULL AND hwid = ?)",
            (uid, hwid or ""),
        )
        return await cur.fetchone() is not None

    async def add_blacklist(self, uid: str | None, hwid: str | None, reason: str) -> None:
        await self.conn.execute(
            "INSERT OR IGNORE INTO blacklist (uid, hwid, reason, created_at) VALUES (?, ?, ?, ?)",
            (uid, hwid, reason, time.time()),
        )
        await self.conn.commit()

    async def remove_blacklist(self, uid: str) -> None:
        await self.conn.execute("DELETE FROM blacklist WHERE uid = ?", (uid,))
        await self.conn.commit()

    async def log(self, level: str, message: str, uid: str | None = None, ip: str | None = None) -> None:
        await self.conn.execute(
            "INSERT INTO logs (ts, level, message, uid, ip) VALUES (?, ?, ?, ?, ?)",
            (time.time(), level, message, uid, ip),
        )
        await self.conn.commit()

    async def get_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            "SELECT * FROM logs ORDER BY ts DESC LIMIT ?", (limit,)
        )
        rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def list_users(self) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT u.*, d.uid, d.hwid, d.expires_at, d.last_ip, d.last_seen
            FROM users u
            LEFT JOIN devices d ON d.user_id = u.id
            ORDER BY u.created_at DESC
            """
        )
        rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def list_devices(self) -> list[dict[str, Any]]:
        cur = await self.conn.execute(
            """
            SELECT d.*, u.email, u.api_key
            FROM devices d
            JOIN users u ON u.id = d.user_id
            ORDER BY d.bound_at DESC
            """
        )
        rows = await cur.fetchall()
        return [dict(r) for r in rows]

    async def purge_expired(self) -> int:
        cur = await self.conn.execute(
            "DELETE FROM devices WHERE expires_at < ?", (time.time(),)
        )
        await self.conn.commit()
        return cur.rowcount
