"""
Storage layer for the tracker bot.

Everything is kept in SQLite (WAL mode) and accessed through asyncio.to_thread
so the network loop never blocks on disk I/O. Three "classes" the user asked
for -- nickname, ident, vhost -- are just columns on the same events/sessions
tables, so !lookup can query any of them without special-casing anything.
"""
import sqlite3
import asyncio
import datetime
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nickname TEXT NOT NULL,
    ident TEXT,
    vhost TEXT,
    account TEXT,
    country TEXT,
    realname TEXT,
    first_seen TEXT,
    last_seen TEXT,
    UNIQUE(nickname, ident, vhost)
);
CREATE INDEX IF NOT EXISTS idx_identities_nick ON identities(nickname);
CREATE INDEX IF NOT EXISTS idx_identities_ident ON identities(ident);
CREATE INDEX IF NOT EXISTS idx_identities_vhost ON identities(vhost);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,   -- JOIN, PART, QUIT, NICK, KICK, PRESENT
    nickname TEXT,
    ident TEXT,
    vhost TEXT,
    channel TEXT,
    old_nickname TEXT,
    reason TEXT,
    ts_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_nick ON events(nickname);
CREATE INDEX IF NOT EXISTS idx_events_ident ON events(ident);
CREATE INDEX IF NOT EXISTS idx_events_vhost ON events(vhost);
CREATE INDEX IF NOT EXISTS idx_events_channel ON events(channel);

CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nickname TEXT,
    ident TEXT,
    vhost TEXT,
    channel TEXT,
    join_ts TEXT,
    leave_ts TEXT,
    duration_seconds INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_nick ON sessions(nickname);
CREATE INDEX IF NOT EXISTS idx_sessions_ident ON sessions(ident);
CREATE INDEX IF NOT EXISTS idx_sessions_vhost ON sessions(vhost);

CREATE TABLE IF NOT EXISTS permissions (
    username TEXT PRIMARY KEY,   -- stored lowercase
    granted_by TEXT,
    granted_ts TEXT
);
"""


def utcnow_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


class Database:
    def __init__(self, path: str):
        self.path = path
        self._write_lock = asyncio.Lock()

    def _connect(self):
        conn = sqlite3.connect(self.path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.row_factory = sqlite3.Row
        return conn

    async def init(self):
        await asyncio.to_thread(self._init_sync)

    def _init_sync(self):
        with closing(self._connect()) as conn:
            conn.executescript(SCHEMA)
            conn.commit()

    # ---------------- identities ----------------

    async def upsert_identity(self, nickname, ident, vhost, account=None,
                               country=None, realname=None):
        await asyncio.to_thread(
            self._upsert_identity_sync, nickname, ident, vhost, account, country, realname
        )

    def _upsert_identity_sync(self, nickname, ident, vhost, account, country, realname):
        now = utcnow_iso()
        with closing(self._connect()) as conn:
            cur = conn.execute(
                "SELECT id FROM identities WHERE nickname=? AND ident=? AND vhost=?",
                (nickname, ident, vhost),
            )
            row = cur.fetchone()
            if row:
                conn.execute(
                    """UPDATE identities SET
                         account=COALESCE(?, account),
                         country=COALESCE(?, country),
                         realname=COALESCE(?, realname),
                         last_seen=?
                       WHERE id=?""",
                    (account, country, realname, now, row["id"]),
                )
            else:
                conn.execute(
                    """INSERT INTO identities
                         (nickname, ident, vhost, account, country, realname, first_seen, last_seen)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (nickname, ident, vhost, account, country, realname, now, now),
                )
            conn.commit()

    # ---------------- events ----------------

    async def log_event(self, event_type, nickname=None, ident=None, vhost=None,
                         channel=None, old_nickname=None, reason=None):
        await asyncio.to_thread(
            self._log_event_sync, event_type, nickname, ident, vhost, channel, old_nickname, reason
        )

    def _log_event_sync(self, event_type, nickname, ident, vhost, channel, old_nickname, reason):
        with closing(self._connect()) as conn:
            conn.execute(
                """INSERT INTO events
                     (event_type, nickname, ident, vhost, channel, old_nickname, reason, ts_utc)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (event_type, nickname, ident, vhost, channel, old_nickname, reason, utcnow_iso()),
            )
            conn.commit()

    # ---------------- sessions ----------------

    async def close_session(self, nickname, ident, vhost, channel, join_ts_iso, leave_ts_iso):
        await asyncio.to_thread(
            self._close_session_sync, nickname, ident, vhost, channel, join_ts_iso, leave_ts_iso
        )

    def _close_session_sync(self, nickname, ident, vhost, channel, join_ts_iso, leave_ts_iso):
        fmt = "%Y-%m-%d %H:%M:%S UTC"
        try:
            j = datetime.datetime.strptime(join_ts_iso, fmt)
            l = datetime.datetime.strptime(leave_ts_iso, fmt)
            duration = int((l - j).total_seconds())
        except Exception:
            duration = None
        with closing(self._connect()) as conn:
            conn.execute(
                """INSERT INTO sessions
                     (nickname, ident, vhost, channel, join_ts, leave_ts, duration_seconds)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (nickname, ident, vhost, channel, join_ts_iso, leave_ts_iso, duration),
            )
            conn.commit()

    # ---------------- permissions ----------------

    async def grant_permission(self, username, granted_by):
        await asyncio.to_thread(self._grant_permission_sync, username.lower(), granted_by)

    def _grant_permission_sync(self, username, granted_by):
        with closing(self._connect()) as conn:
            conn.execute(
                """INSERT INTO permissions (username, granted_by, granted_ts)
                   VALUES (?, ?, ?)
                   ON CONFLICT(username) DO UPDATE SET granted_by=excluded.granted_by, granted_ts=excluded.granted_ts""",
                (username, granted_by, utcnow_iso()),
            )
            conn.commit()

    async def remove_permission(self, username):
        await asyncio.to_thread(self._remove_permission_sync, username.lower())

    def _remove_permission_sync(self, username):
        with closing(self._connect()) as conn:
            conn.execute("DELETE FROM permissions WHERE username=?", (username,))
            conn.commit()

    async def has_permission(self, username):
        return await asyncio.to_thread(self._has_permission_sync, username.lower())

    def _has_permission_sync(self, username):
        with closing(self._connect()) as conn:
            cur = conn.execute("SELECT 1 FROM permissions WHERE username=?", (username,))
            return cur.fetchone() is not None

    # ---------------- lookup ----------------

    async def lookup(self, field, pattern, limit=25):
        return await asyncio.to_thread(self._lookup_sync, field, pattern, limit)

    def _lookup_sync(self, field, pattern, limit):
        assert field in ("nickname", "ident", "vhost")
        like = pattern.replace("*", "%")
        with closing(self._connect()) as conn:
            identities = conn.execute(
                f"SELECT * FROM identities WHERE {field} LIKE ? COLLATE NOCASE "
                f"ORDER BY last_seen DESC LIMIT ?",
                (like, limit),
            ).fetchall()
            events = conn.execute(
                f"SELECT * FROM events WHERE {field} LIKE ? COLLATE NOCASE "
                f"ORDER BY ts_utc DESC LIMIT ?",
                (like, limit),
            ).fetchall()
            sessions = conn.execute(
                f"SELECT * FROM sessions WHERE {field} LIKE ? COLLATE NOCASE "
                f"ORDER BY join_ts DESC LIMIT ?",
                (like, limit),
            ).fetchall()
            return {
                "identities": [dict(r) for r in identities],
                "events": [dict(r) for r in events],
                "sessions": [dict(r) for r in sessions],
            }
