"""Encrypted vault. SQLCipher holds captures, notes, wordlists, jobs, and map points.

The passphrase is applied with PRAGMA key and never written to disk or logs.
A wrong passphrase fails the HMAC check and the file stays encrypted.
"""

from __future__ import annotations

import csv
import io
import os
import secrets
import threading
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone

import sqlcipher3

from backend.errors import VaultError
from backend.hashparse import better_capture, classify_essid, mac_compact
from backend.paths import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
    id INTEGER PRIMARY KEY,
    filename TEXT NOT NULL,
    stored_path TEXT,
    hash_path TEXT,
    hash_line TEXT,
    bssid TEXT,
    essid TEXT,
    tag TEXT NOT NULL DEFAULT 'ready',
    quality INTEGER NOT NULL DEFAULT 0,
    message_pair TEXT,
    hash_type TEXT,
    lat REAL,
    lon REAL,
    signal INTEGER,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_capture_identity
    ON captures(bssid, essid)
    WHERE bssid IS NOT NULL AND tag != 'failed';

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    capture_id INTEGER REFERENCES captures(id) ON DELETE SET NULL,
    kind TEXT NOT NULL,
    message TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wordlists (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    path TEXT NOT NULL UNIQUE,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    line_count INTEGER,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jobs (
    id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    wordlist_id INTEGER NOT NULL REFERENCES wordlists(id) ON DELETE CASCADE,
    session_name TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    resume INTEGER NOT NULL DEFAULT 0,
    progress REAL NOT NULL DEFAULT 0,
    speed TEXT,
    eta TEXT,
    recovered TEXT,
    error TEXT,
    started_at TEXT,
    updated_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS attempts (
    id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
    wordlist_id INTEGER NOT NULL REFERENCES wordlists(id) ON DELETE CASCADE,
    job_id INTEGER REFERENCES jobs(id) ON DELETE CASCADE,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS map_points (
    id INTEGER PRIMARY KEY,
    bssid TEXT,
    essid TEXT,
    lat REAL NOT NULL,
    lon REAL NOT NULL,
    signal INTEGER,
    channel TEXT,
    encryption TEXT,
    source TEXT,
    capture_id INTEGER REFERENCES captures(id) ON DELETE SET NULL,
    imported_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_created ON events(created_at);
CREATE INDEX IF NOT EXISTS idx_events_capture ON events(capture_id);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status, id);
CREATE INDEX IF NOT EXISTS idx_jobs_capture ON jobs(capture_id, status);
CREATE INDEX IF NOT EXISTS idx_attempts_capture ON attempts(capture_id, wordlist_id, status);
CREATE INDEX IF NOT EXISTS idx_points_bssid ON map_points(bssid);
CREATE INDEX IF NOT EXISTS idx_captures_tag ON captures(tag, updated_at);
CREATE INDEX IF NOT EXISTS idx_captures_bssid ON captures(bssid);

CREATE TABLE IF NOT EXISTS recovered (
    capture_id INTEGER PRIMARY KEY REFERENCES captures(id) ON DELETE CASCADE,
    passphrase TEXT NOT NULL,
    wordlist_name TEXT NOT NULL DEFAULT '',
    cracked_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_recovered_at ON recovered(cracked_at);
"""

SCHEMA_VERSION = 2
PAGE_CAP = 100

EDITABLE_TAGS = {"ready", "priority", "cracked", "ignore", "failed"}
ACTIVE_JOB = ("queued", "running", "pausing")
RESUMABLE_JOB = ("paused", "interrupted", "aborted")


def _quiet_c_stderr():
    """SQLCipher writes HMAC failures straight to fd 2. Hide that on a bad password."""

    class _Quiet:
        def __enter__(self):
            self._devnull = os.open(os.devnull, os.O_WRONLY)
            self._saved = os.dup(2)
            os.dup2(self._devnull, 2)
            return self

        def __exit__(self, *_args):
            os.dup2(self._saved, 2)
            os.close(self._saved)
            os.close(self._devnull)

    return _Quiet()


def page_bounds(limit, offset, default: int = 50) -> tuple[int, int]:
    try:
        size = int(limit)
    except (TypeError, ValueError):
        size = default
    try:
        start = int(offset)
    except (TypeError, ValueError):
        start = 0
    return max(1, min(size, PAGE_CAP)), max(0, start)


def _like(text: str | None) -> str | None:
    cleaned = (text or "").replace("%", "").replace("_", "").strip()[:80]
    if not cleaned:
        return None
    return f"%{cleaned}%"


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _check_date(value: str | None) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    if len(text) != 10 or text[4] != "-" or text[7] != "-":
        raise VaultError("Use dates as YYYY-MM-DD.")
    year, month, day = text.split("-")
    if not (year.isdigit() and month.isdigit() and day.isdigit()):
        raise VaultError("Use dates as YYYY-MM-DD.")
    if not (1 <= int(month) <= 12 and 1 <= int(day) <= 31):
        raise VaultError("Use dates as YYYY-MM-DD.")
    return text


def _date_clause(column: str, since: str | None, until: str | None, where: list, args: list) -> None:
    start = _check_date(since)
    end = _check_date(until)
    if start:
        where.append(f"substr({column}, 1, 10) >= ?")
        args.append(start)
    if end:
        where.append(f"substr({column}, 1, 10) <= ?")
        args.append(end)


def _csv_cell(value) -> str:
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _apply_key(conn, password: str) -> None:
    # PRAGMA key does not accept bound parameters. Single quotes are doubled
    # so the passphrase is always one string literal.
    escaped = password.replace("'", "''")
    conn.execute(f"PRAGMA key = '{escaped}'")


class Vault:
    def __init__(self, path=None):
        self.path = path or DB_PATH
        self.conn = None
        self._guard = threading.RLock()
        self._txn = 0

    def exists(self) -> bool:
        return self.path.exists() and self.path.stat().st_size > 0

    def status(self) -> dict:
        return {"locked": self.conn is None, "exists": self.exists()}

    def unlock(self, password: str, create: bool = False) -> dict:
        with self._guard:
            if self.conn is not None:
                return self.status()
            self._check_password(password)
            if self.path.exists() and self.path.stat().st_size == 0:
                self.path.unlink()
            exists = self.exists()
            if create and exists:
                raise VaultError("A vault already exists. Unlock it instead.", 409)
            if not create and not exists:
                raise VaultError("No vault found. Create one to get started.", 404)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlcipher3.connect(str(self.path), check_same_thread=False)
            try:
                with _quiet_c_stderr():
                    _apply_key(conn, password)
                    conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                    conn.execute("PRAGMA foreign_keys = ON")
                    conn.row_factory = sqlcipher3.Row
                    version = conn.execute("PRAGMA user_version").fetchone()[0]
                    if not create and version == 0:
                        raise VaultError("Wrong password. The vault stays locked.", 401)
                    if version > SCHEMA_VERSION:
                        raise VaultError(f"Unsupported vault version {version}.", 500)
                    self._migrate(conn)
                    conn.execute("SELECT COUNT(*) FROM captures").fetchone()
            except VaultError:
                conn.close()
                if create and self.path.exists():
                    self.path.unlink(missing_ok=True)
                raise
            except sqlcipher3.DatabaseError:
                conn.close()
                if create and self.path.exists():
                    self.path.unlink(missing_ok=True)
                    raise VaultError("Could not create the vault.", 500)
                raise VaultError("Wrong password. The vault stays locked.", 401)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            self.conn = conn
            return self.status()

    def lock(self) -> None:
        with self._guard:
            if self.conn is not None:
                self.conn.close()
                self.conn = None

    def _check_password(self, password: str) -> None:
        if not isinstance(password, str) or len(password) < 8:
            raise VaultError("Use at least 8 characters.", 400)
        if len(password) > 256:
            raise VaultError("Password is too long.", 400)
        if "\x00" in password:
            raise VaultError("Password cannot include a null character.", 400)

    def _migrate(self, conn) -> None:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise VaultError(f"Unsupported vault version {version}.", 500)
        if version < SCHEMA_VERSION:
            conn.executescript(SCHEMA)
            if version >= 1:
                self._backfill_recovered(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.commit()

    def _backfill_recovered(self, conn) -> None:
        """Copy passphrases off job rows so deleting a wordlist cannot drop them."""
        conn.execute(
            """
            INSERT INTO recovered (capture_id, passphrase, wordlist_name, cracked_at, note)
            SELECT c.id,
                   j.recovered,
                   COALESCE(w.name, ''),
                   COALESCE(j.finished_at, j.updated_at, c.updated_at),
                   ''
            FROM captures c
            JOIN jobs j ON j.id = (
                SELECT j2.id FROM jobs j2
                WHERE j2.capture_id = c.id
                  AND j2.status = 'cracked'
                  AND j2.recovered IS NOT NULL
                  AND j2.recovered != ''
                ORDER BY j2.finished_at DESC, j2.id DESC
                LIMIT 1
            )
            LEFT JOIN wordlists w ON w.id = j.wordlist_id
            WHERE c.tag = 'cracked'
            ON CONFLICT(capture_id) DO NOTHING
            """
        )

    def _require(self) -> None:
        if self.conn is None:
            raise VaultError("Vault is locked.", 423)

    def _commit(self) -> None:
        if self._txn == 0:
            self.conn.commit()

    @contextmanager
    def transaction(self):
        """Batch writes. Inner vault calls do not commit until the outermost block ends."""
        with self._guard:
            self._require()
            outer = self._txn == 0
            if outer:
                self.conn.execute("BEGIN IMMEDIATE")
            self._txn += 1
            try:
                yield
                if outer:
                    self.conn.commit()
            except Exception:
                if outer:
                    self.conn.rollback()
                raise
            finally:
                self._txn -= 1

    def _one(self, sql: str, args=()):
        row = self.conn.execute(sql, args).fetchone()
        return dict(row) if row else None

    def _all(self, sql: str, args=()):
        return [dict(row) for row in self.conn.execute(sql, args).fetchall()]

    def add_event(self, capture_id: int | None, kind: str, message: str) -> dict:
        with self._guard:
            self._require()
            now = utcnow()
            cur = self.conn.execute(
                "INSERT INTO events (capture_id, kind, message, created_at) VALUES (?, ?, ?, ?)",
                (capture_id, kind, message[:2000], now),
            )
            self._commit()
            return {"id": cur.lastrowid, "capture_id": capture_id, "kind": kind, "message": message[:2000], "created_at": now}

    def list_events(self, limit: int = 80, offset: int = 0, query: str | None = None, kind: str | None = None, since: str | None = None, until: str | None = None) -> dict:
        with self._guard:
            self._require()
            limit, offset = page_bounds(limit, offset, default=80)
            where: list[str] = []
            args: list = []
            if kind:
                where.append("e.kind = ?")
                args.append(kind[:40])
            needle = _like(query)
            if needle:
                where.append("(e.message LIKE ? OR COALESCE(c.essid, '') LIKE ? OR COALESCE(c.bssid, '') LIKE ?)")
                args.extend((needle, needle, needle))
            _date_clause("e.created_at", since, until, where, args)
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = self._one(
                f"SELECT COUNT(*) AS n FROM events e LEFT JOIN captures c ON c.id = e.capture_id{clause}",
                args,
            )["n"]
            rows = self._all(
                f"""
                SELECT e.id, e.capture_id, e.kind, e.message, e.created_at, c.essid, c.bssid
                FROM events e
                LEFT JOIN captures c ON c.id = e.capture_id
                {clause}
                ORDER BY e.id DESC
                LIMIT ? OFFSET ?
                """,
                [*args, limit, offset],
            )
            return {"rows": rows, "total": total, "limit": limit, "offset": offset}

    def find_network(self, bssid: str, essid: str):
        with self._guard:
            self._require()
            return self._one(
            """
            SELECT * FROM captures
            WHERE bssid = ? AND essid = ? AND tag != 'failed'
            LIMIT 1
            """,
            (bssid, essid),
        )

    def find_failed_filename(self, filename: str):
        with self._guard:
            self._require()
            return self._one(
            "SELECT * FROM captures WHERE filename = ? AND tag = 'failed' ORDER BY id DESC LIMIT 1",
            (filename,),
        )

    def insert_capture(self, **fields) -> dict:
        with self._guard:
            self._require()
            now = utcnow()
            fields.setdefault("tag", "ready")
            fields.setdefault("quality", 0)
            fields.setdefault("notes", "")
            fields.setdefault("essid", "")
            cur = self.conn.execute(
                """
                INSERT INTO captures (
                    filename, stored_path, hash_path, hash_line, bssid, essid, tag,
                    quality, message_pair, hash_type, lat, lon, signal, notes,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fields.get("filename") or "capture",
                    fields.get("stored_path"),
                    fields.get("hash_path"),
                    fields.get("hash_line"),
                    fields.get("bssid"),
                    fields.get("essid") or "",
                    fields.get("tag"),
                    int(fields.get("quality") or 0),
                    fields.get("message_pair"),
                    fields.get("hash_type"),
                    fields.get("lat"),
                    fields.get("lon"),
                    fields.get("signal"),
                    fields.get("notes") or "",
                    now,
                    now,
                ),
            )
            self._commit()
            return self._one("SELECT * FROM captures WHERE id = ?", (cur.lastrowid,))

    def update_capture(self, capture_id: int, **fields) -> dict:
        with self._guard:
            self._require()
            allowed = {
                "filename", "stored_path", "hash_path", "hash_line", "bssid", "essid",
                "tag", "quality", "message_pair", "hash_type", "lat", "lon", "signal", "notes",
            }
            unknown = set(fields) - allowed
            if unknown:
                raise VaultError("Unsupported capture field.")
            if "tag" in fields and fields["tag"] not in EDITABLE_TAGS and fields["tag"] != "duplicate-skipped":
                raise VaultError("Unknown tag.", 400)
            current = self._one("SELECT id, tag FROM captures WHERE id = ?", (capture_id,))
            if not current:
                raise VaultError("Capture not found.", 404)
            if current["tag"] == "cracked" and fields.get("tag") not in (None, "cracked"):
                raise VaultError("A recovered handshake stays cracked.", 409)
            fields["updated_at"] = utcnow()
            keys = list(fields)
            assignments = ", ".join(f"{key} = ?" for key in keys)
            self.conn.execute(
                f"UPDATE captures SET {assignments} WHERE id = ?",
                [fields[key] for key in keys] + [capture_id],
            )
            self._commit()
            return self._one("SELECT * FROM captures WHERE id = ?", (capture_id,))

    def keep_best(self, parsed: dict, filename: str, stored_path: str, hash_path: str) -> tuple[str, dict]:
        """Insert or replace the stored handshake for this BSSID + ESSID."""
        with self._guard:
            self._require()
            current = self.find_network(parsed["bssid"], parsed["essid"])
            if current is None:
                row = self.insert_capture(
                    filename=filename,
                    stored_path=stored_path,
                    hash_path=hash_path,
                    hash_line=parsed["hash"],
                    bssid=parsed["bssid"],
                    essid=parsed["essid"],
                    tag="ready",
                    quality=parsed["quality"],
                    message_pair=parsed["message_pair"],
                    hash_type=parsed["hash_type"],
                )
                return "kept", row
            if current["hash_line"] == parsed["hash"]:
                return "skipped", current
            if not better_capture(parsed, current):
                return "skipped", current
            # A recovered network keeps its tag. The passphrase lives in `recovered`.
            tag = "cracked" if current["tag"] == "cracked" else current["tag"]
            if tag not in {"ready", "priority", "cracked", "ignore"}:
                tag = "ready"
            row = self.update_capture(
                current["id"],
                filename=filename,
                stored_path=stored_path,
                hash_path=hash_path,
                hash_line=parsed["hash"],
                quality=parsed["quality"],
                message_pair=parsed["message_pair"],
                hash_type=parsed["hash_type"],
                tag=tag,
            )
            return "replaced", row

    def list_captures(self, tag: str | None = None, query: str | None = None, limit: int = 50, offset: int = 0, hash_only: bool = False, since: str | None = None, until: str | None = None) -> dict:
        """One page of captures. Hash lines stay out of this query."""
        with self._guard:
            self._require()
            limit, offset = page_bounds(limit, offset)
            where = []
            args: list = []
            if tag:
                where.append("c.tag = ?")
                args.append(tag)
            if hash_only:
                where.append("c.hash_line IS NOT NULL AND c.hash_line != '' AND c.tag NOT IN ('failed', 'cracked')")
            needle = _like(query)
            if needle:
                where.append("(c.essid LIKE ? OR c.bssid LIKE ? OR c.filename LIKE ?)")
                args.extend((needle, needle, needle))
            _date_clause("c.created_at", since, until, where, args)
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = self._one(f"SELECT COUNT(*) AS n FROM captures c{clause}", args)["n"]
            rows = self._all(
                f"""
                SELECT c.id, c.filename, c.bssid, c.essid, c.tag, c.quality,
                       c.lat, c.lon, c.signal, c.notes, c.created_at, c.updated_at,
                       CASE WHEN c.hash_line IS NOT NULL AND c.hash_line != '' THEN 1 ELSE 0 END AS has_hash,
                       CASE WHEN EXISTS (
                           SELECT 1 FROM recovered r
                           WHERE r.capture_id = c.id AND r.passphrase != ''
                       ) THEN 1 ELSE 0 END AS has_secret,
                       (SELECT COUNT(*) FROM attempts a
                         WHERE a.capture_id = c.id
                           AND a.status IN ('exhausted','cracked','aborted','running','paused','interrupted','failed')
                       ) AS tried
                FROM captures c
                {clause}
                ORDER BY c.updated_at DESC, c.id DESC
                LIMIT ? OFFSET ?
                """,
                [*args, limit, offset],
            )
            counts = self.capture_counts()
            return {"rows": rows, "total": total, "limit": limit, "offset": offset, "counts": counts}

    def capture_counts(self) -> dict:
        with self._guard:
            self._require()
            row = self._one(
            """
            SELECT
                COUNT(*) AS all_n,
                SUM(tag = 'ready') AS ready,
                SUM(tag = 'failed') AS failed,
                SUM(tag = 'cracked') AS cracked,
                SUM(tag = 'priority') AS priority
            FROM captures
            """
        ) or {}
        return {
            "all": int(row.get("all_n") or 0),
            "ready": int(row.get("ready") or 0),
            "failed": int(row.get("failed") or 0),
            "cracked": int(row.get("cracked") or 0),
            "priority": int(row.get("priority") or 0),
        }

    def get_capture(self, capture_id: int):
        with self._guard:
            self._require()
            return self._one("SELECT * FROM captures WHERE id = ?", (capture_id,))

    def capture_detail(self, capture_id: int) -> dict:
        with self._guard:
            self._require()
            capture = self._one("SELECT * FROM captures WHERE id = ?", (capture_id,))
            if not capture:
                raise VaultError("Capture not found.", 404)
            recovered = self._one(
                "SELECT passphrase, note FROM recovered WHERE capture_id = ?",
                (capture_id,),
            )
            capture["has_secret"] = bool(recovered and recovered.get("passphrase"))
            if recovered and recovered.get("note"):
                capture["notes"] = recovered["note"]
            attempts = self._all(
                """
                SELECT a.id, a.status, a.created_at, a.job_id, w.id AS wordlist_id, w.name AS wordlist
                FROM attempts a
                JOIN wordlists w ON w.id = a.wordlist_id
                WHERE a.capture_id = ?
                ORDER BY a.id DESC
                """,
                (capture_id,),
            )
            events = self._all(
                "SELECT * FROM events WHERE capture_id = ? ORDER BY id DESC LIMIT 40",
                (capture_id,),
            )
            return {"capture": capture, "attempts": attempts, "events": events}

    def delete_capture(self, capture_id: int) -> dict:
        with self._guard:
            self._require()
            row = self._one("SELECT * FROM captures WHERE id = ?", (capture_id,))
            if not row:
                raise VaultError("Capture not found.", 404)
            self.conn.execute("DELETE FROM captures WHERE id = ?", (capture_id,))
            self._commit()
            return row

    def add_wordlist(self, name: str, path: str, size_bytes: int, line_count: int | None) -> dict:
        with self._guard:
            self._require()
            try:
                cur = self.conn.execute(
                    """
                    INSERT INTO wordlists (name, path, size_bytes, line_count, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (name[:160], path, int(size_bytes), line_count, utcnow()),
                )
                self._commit()
            except sqlcipher3.IntegrityError:
                raise VaultError("That wordlist path is already registered.", 409)
            return self._one("SELECT * FROM wordlists WHERE id = ?", (cur.lastrowid,))

    def update_wordlist(self, wordlist_id: int, **fields) -> None:
        with self._guard:
            self._require()
            allowed = {"line_count", "size_bytes", "name"}
            fields = {key: value for key, value in fields.items() if key in allowed}
            if not fields:
                return
            assignments = ", ".join(f"{key} = ?" for key in fields)
            self.conn.execute(
                f"UPDATE wordlists SET {assignments} WHERE id = ?",
                list(fields.values()) + [wordlist_id],
            )
            self._commit()

    def list_wordlists(self) -> list[dict]:
        with self._guard:
            self._require()
            return self._all(
                """
                SELECT w.*,
                    (SELECT COUNT(*) FROM attempts a WHERE a.wordlist_id = w.id) AS attempts,
                    (SELECT COUNT(*) FROM attempts a WHERE a.wordlist_id = w.id AND a.status = 'cracked') AS cracked
                FROM wordlists w
                ORDER BY w.name
                LIMIT 500
                """
            )

    def get_wordlist(self, wordlist_id: int):
        with self._guard:
            self._require()
            return self._one("SELECT * FROM wordlists WHERE id = ?", (wordlist_id,))

    def delete_wordlist(self, wordlist_id: int):
        with self._guard:
            self._require()
            row = self._one("SELECT * FROM wordlists WHERE id = ?", (wordlist_id,))
            if not row:
                raise VaultError("Wordlist not found.", 404)
            self.conn.execute("DELETE FROM wordlists WHERE id = ?", (wordlist_id,))
            self._commit()
            return row

    def prior_finished_attempt(self, capture_id: int, wordlist_id: int) -> bool:
        with self._guard:
            self._require()
            row = self._one(
                """
                SELECT id FROM attempts
                WHERE capture_id = ? AND wordlist_id = ?
                  AND status IN ('exhausted', 'cracked', 'aborted', 'failed')
                LIMIT 1
                """,
                (capture_id, wordlist_id),
            )
            return row is not None

    def active_job_for_pair(self, capture_id: int, wordlist_id: int):
        with self._guard:
            self._require()
            return self._one(
                f"""
                SELECT * FROM jobs
                WHERE capture_id = ? AND wordlist_id = ?
                  AND status IN ({",".join("?" for _ in ACTIVE_JOB + RESUMABLE_JOB)})
                ORDER BY id DESC LIMIT 1
                """,
                (capture_id, wordlist_id, *ACTIVE_JOB, *RESUMABLE_JOB),
            )

    def create_job(self, capture_id: int, wordlist_id: int) -> dict:
        with self._guard:
            self._require()
            now = utcnow()
            session_name = "vc" + secrets.token_hex(4)
            cur = self.conn.execute(
                """
                INSERT INTO jobs (
                    capture_id, wordlist_id, session_name, status, resume,
                    progress, updated_at
                ) VALUES (?, ?, ?, 'queued', 0, 0, ?)
                """,
                (capture_id, wordlist_id, session_name, now),
            )
            job_id = cur.lastrowid
            self.conn.execute(
                """
                INSERT INTO attempts (capture_id, wordlist_id, job_id, status, created_at)
                VALUES (?, ?, ?, 'queued', ?)
                """,
                (capture_id, wordlist_id, job_id, now),
            )
            self._commit()
            return self._one("SELECT * FROM jobs WHERE id = ?", (job_id,))

    def update_job(self, job_id: int, **fields) -> None:
        with self._guard:
            self._require()
            allowed = {
                "status", "resume", "progress", "speed", "eta", "recovered",
                "error", "started_at", "finished_at",
            }
            fields = {key: value for key, value in fields.items() if key in allowed}
            if not fields:
                return
            current = self._one("SELECT status, recovered FROM jobs WHERE id = ?", (job_id,))
            stored = (current or {}).get("recovered") or ""
            if stored and "recovered" in fields and fields.get("recovered") != stored:
                fields.pop("recovered", None)
            if current and current.get("status") == "cracked" and stored and fields.get("status") not in (None, "cracked"):
                fields.pop("status", None)
            if not any(key != "updated_at" for key in fields):
                return
            fields["updated_at"] = utcnow()
            keys = list(fields)
            assignments = ", ".join(f"{key} = ?" for key in keys)
            self.conn.execute(
                f"UPDATE jobs SET {assignments} WHERE id = ?",
                [fields[key] for key in keys] + [job_id],
            )
            self._commit()

    def record_attempt_status(self, job_id: int, status: str) -> None:
        with self._guard:
            self._require()
            self.conn.execute("UPDATE attempts SET status = ? WHERE job_id = ?", (status, job_id))
            self._commit()

    def get_job(self, job_id: int):
        with self._guard:
            self._require()
            return self._one(
                """
                SELECT j.*, c.essid, c.bssid, c.filename, w.name AS wordlist, w.path AS wordlist_path
                FROM jobs j
                JOIN captures c ON c.id = j.capture_id
                JOIN wordlists w ON w.id = j.wordlist_id
                WHERE j.id = ?
                """,
                (job_id,),
            )

    def has_secret(self, capture_id: int) -> bool:
        with self._guard:
            self._require()
            row = self._one(
                "SELECT capture_id FROM recovered WHERE capture_id = ? AND passphrase != ''",
                (capture_id,),
            )
            return row is not None

    def remember_secret(self, capture_id: int, passphrase: str, wordlist_name: str = "") -> dict:
        """Store a recovered passphrase once. A later job cannot replace it."""
        with self._guard:
            self._require()
            phrase = (passphrase or "").strip()
            if not phrase:
                raise VaultError("No passphrase to store.")
            capture = self._one("SELECT id, tag FROM captures WHERE id = ?", (capture_id,))
            if not capture:
                raise VaultError("Capture not found.", 404)
            existing = self._one("SELECT * FROM recovered WHERE capture_id = ?", (capture_id,))
            now = utcnow()
            if existing and existing.get("passphrase"):
                if capture["tag"] != "cracked":
                    self.conn.execute(
                        "UPDATE captures SET tag = 'cracked', updated_at = ? WHERE id = ?",
                        (now, capture_id),
                    )
                    self._commit()
                return existing
            self.conn.execute(
                """
                INSERT INTO recovered (capture_id, passphrase, wordlist_name, cracked_at, note)
                VALUES (?, ?, ?, ?, '')
                ON CONFLICT(capture_id) DO NOTHING
                """,
                (capture_id, phrase, (wordlist_name or "")[:160], now),
            )
            self.conn.execute(
                "UPDATE captures SET tag = 'cracked', updated_at = ? WHERE id = ?",
                (now, capture_id),
            )
            self._commit()
            return self._one("SELECT * FROM recovered WHERE capture_id = ?", (capture_id,))

    def set_recovered_note(self, capture_id: int, note: str) -> dict:
        with self._guard:
            self._require()
            capture = self._one("SELECT id, tag FROM captures WHERE id = ?", (capture_id,))
            if not capture or capture["tag"] != "cracked":
                raise VaultError("That handshake is not recovered.", 404)
            text = (note or "")[:280]
            existing = self._one("SELECT capture_id FROM recovered WHERE capture_id = ?", (capture_id,))
            if existing:
                self.conn.execute(
                    "UPDATE recovered SET note = ? WHERE capture_id = ?",
                    (text, capture_id),
                )
            else:
                self.conn.execute(
                    "UPDATE captures SET notes = ?, updated_at = ? WHERE id = ?",
                    (text, utcnow(), capture_id),
                )
            self._commit()
            return {"note": text}

    def list_cracked(self, limit: int = 50, offset: int = 0, query: str | None = None, since: str | None = None, until: str | None = None) -> dict:
        """Recovered handshakes only. The passphrase comes from the recovered table, not the job."""
        with self._guard:
            self._require()
            limit, offset = page_bounds(limit, offset)
            where = ["c.tag = 'cracked'"]
            args: list = []
            needle = _like(query)
            if needle:
                where.append("(c.essid LIKE ? OR c.bssid LIKE ? OR COALESCE(r.wordlist_name, '') LIKE ?)")
                args.extend((needle, needle, needle))
            _date_clause("COALESCE(r.cracked_at, c.updated_at)", since, until, where, args)
            clause = " WHERE " + " AND ".join(where)
            base = "FROM captures c LEFT JOIN recovered r ON r.capture_id = c.id"
            total = self._one(f"SELECT COUNT(*) AS n {base}{clause}", args)["n"]
            unfiltered = self._one("SELECT COUNT(*) AS n FROM captures WHERE tag = 'cracked'")["n"]
            rows = self._all(
                f"""
                SELECT
                    c.id AS capture_id,
                    c.essid,
                    c.bssid,
                    c.filename,
                    COALESCE(NULLIF(r.note, ''), c.notes, '') AS notes,
                    COALESCE(r.passphrase, '') AS passphrase,
                    COALESCE(r.wordlist_name, '') AS wordlist,
                    COALESCE(r.cracked_at, c.updated_at) AS cracked_at
                {base}
                {clause}
                ORDER BY COALESCE(r.cracked_at, c.updated_at) DESC, c.id DESC
                LIMIT ? OFFSET ?
                """,
                [*args, limit, offset],
            )
            for row in rows:
                row["essid"] = row.get("essid") or ""
                row["passphrase"] = row.get("passphrase") or ""
                row["wordlist"] = row.get("wordlist") or ""
                row["notes"] = row.get("notes") or ""
            return {"rows": rows, "total": total, "unfiltered": unfiltered, "limit": limit, "offset": offset}

    def cracked_csv(self) -> str:
        """ESSID, BSSID, passphrase, wordlist, date. Streamed in pages so a long list stays small in memory."""
        with self._guard:
            self._require()
            buffer = io.StringIO()
            writer = csv.writer(buffer, lineterminator="\n")
            writer.writerow(["essid", "bssid", "passphrase", "wordlist", "date"])
            offset = 0
            while offset < 100000:
                rows = self._all(
                    """
                    SELECT c.essid AS essid,
                           c.bssid AS bssid,
                           COALESCE(r.passphrase, '') AS passphrase,
                           COALESCE(r.wordlist_name, '') AS wordlist,
                           substr(COALESCE(r.cracked_at, c.updated_at), 1, 19) AS cracked_at
                    FROM captures c
                    LEFT JOIN recovered r ON r.capture_id = c.id
                    WHERE c.tag = 'cracked'
                    ORDER BY COALESCE(r.cracked_at, c.updated_at) DESC, c.id DESC
                    LIMIT 200 OFFSET ?
                    """,
                    (offset,),
                )
                if not rows:
                    break
                for row in rows:
                    writer.writerow([
                        _csv_cell(row["essid"]),
                        _csv_cell(row["bssid"]),
                        _csv_cell(row["passphrase"]),
                        _csv_cell(row["wordlist"]),
                        _csv_cell(row["cracked_at"]),
                    ])
                offset += len(rows)
                if len(rows) < 200:
                    break
            return buffer.getvalue()

    def export_metadata(self) -> dict:
        """Backup of labels, notes, and status. No hash lines and no passphrases."""
        with self._guard:
            self._require()

            def paged(sql: str, cap: int) -> tuple[list[dict], bool]:
                rows: list[dict] = []
                offset = 0
                while len(rows) < cap:
                    batch = self._all(sql, (min(200, cap - len(rows)), offset))
                    if not batch:
                        break
                    rows.extend(batch)
                    offset += len(batch)
                    if len(batch) < 200:
                        break
                truncated = bool(self._all(sql, (1, cap))) if offset >= cap else False
                return rows, truncated

            captures, captures_cut = paged(
                """
                SELECT id, filename, bssid, essid, tag, quality, lat, lon, signal,
                       notes, created_at, updated_at,
                       CASE WHEN hash_line IS NOT NULL AND hash_line != '' THEN 1 ELSE 0 END AS has_hash
                FROM captures
                ORDER BY id
                LIMIT ? OFFSET ?
                """,
                20000,
            )
            events, events_cut = paged(
                """
                SELECT id, capture_id, kind, message, created_at
                FROM events
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                5000,
            )
            jobs, jobs_cut = paged(
                """
                SELECT j.id, j.capture_id, j.status, j.progress, j.started_at, j.finished_at,
                       w.name AS wordlist,
                       CASE WHEN j.recovered IS NOT NULL AND j.recovered != '' THEN 1 ELSE 0 END AS has_secret
                FROM jobs j
                LEFT JOIN wordlists w ON w.id = j.wordlist_id
                ORDER BY j.id DESC
                LIMIT ? OFFSET ?
                """,
                5000,
            )
            cracked, cracked_cut = paged(
                """
                SELECT c.id AS capture_id, c.essid, c.bssid,
                       COALESCE(r.wordlist_name, '') AS wordlist,
                       COALESCE(r.cracked_at, c.updated_at) AS cracked_at,
                       COALESCE(NULLIF(r.note, ''), c.notes, '') AS note
                FROM captures c
                LEFT JOIN recovered r ON r.capture_id = c.id
                WHERE c.tag = 'cracked'
                ORDER BY c.id
                LIMIT ? OFFSET ?
                """,
                20000,
            )
            return {
                "exported_at": utcnow(),
                "includes_secrets": False,
                "truncated": {
                    "captures": captures_cut,
                    "events": events_cut,
                    "jobs": jobs_cut,
                    "cracked": cracked_cut,
                },
                "counts": self.capture_counts(),
                "captures": captures,
                "cracked": cracked,
                "events": events,
                "jobs": jobs,
                "wordlists": self._all(
                    "SELECT id, name, size_bytes, line_count, created_at FROM wordlists ORDER BY id LIMIT 500"
                ),
                "map_points": self._all(
                    """
                    SELECT id, bssid, essid, lat, lon, signal, source, imported_at
                    FROM map_points
                    ORDER BY id DESC
                    LIMIT 8000
                    """
                ),
            }

    def list_jobs(self, limit: int = 50, offset: int = 0) -> dict:
        with self._guard:
            self._require()
            limit, offset = page_bounds(limit, offset)
            total = self._one("SELECT COUNT(*) AS n FROM jobs")["n"]
            rows = self._all(
                """
                SELECT j.id, j.capture_id, j.wordlist_id, j.session_name, j.status,
                       j.resume, j.progress, j.speed, j.eta, j.error, j.started_at,
                       j.updated_at, j.finished_at,
                       CASE WHEN j.recovered IS NOT NULL AND j.recovered != '' THEN 1 ELSE 0 END AS has_secret,
                       c.essid, c.bssid, c.filename, w.name AS wordlist
                FROM jobs j
                JOIN captures c ON c.id = j.capture_id
                JOIN wordlists w ON w.id = j.wordlist_id
                ORDER BY j.id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            )
            return {"rows": rows, "total": total, "limit": limit, "offset": offset}

    def next_queued_job(self):
        with self._guard:
            self._require()
            return self._one(
                """
                SELECT j.*, c.hash_line, c.essid, c.bssid, w.path AS wordlist_path, w.name AS wordlist
                FROM jobs j
                JOIN captures c ON c.id = j.capture_id
                JOIN wordlists w ON w.id = j.wordlist_id
                WHERE j.status = 'queued'
                ORDER BY j.id
                LIMIT 1
                """
            )

    def mark_orphaned_jobs(self) -> int:
        """A restart killed the hashcat process. The session file can still resume it."""
        with self._guard:
            self._require()
            cur = self.conn.execute(
                """
                UPDATE jobs
                SET status = 'interrupted',
                    error = 'Closed before hashcat finished. Resume to continue the session.',
                    updated_at = ?
                WHERE status IN ('running', 'pausing')
                """,
                (utcnow(),),
            )
            self.conn.execute(
                """
                UPDATE attempts SET status = 'interrupted'
                WHERE job_id IN (SELECT id FROM jobs WHERE status = 'interrupted')
                  AND status IN ('running', 'pausing', 'queued')
                """
            )
            self._commit()
            return cur.rowcount

    def add_points(self, points: list[dict], source: str) -> dict:
        with self._guard:
            self._require()
            imported = 0
            linked = 0
            now = utcnow()
            for point in points:
                capture = self._one(
                    """
                    SELECT id, lat, signal FROM captures
                    WHERE bssid = ? AND tag != 'failed'
                    ORDER BY quality DESC LIMIT 1
                    """,
                    (point.get("bssid"),),
                )
                capture_id = capture["id"] if capture else None
                self.conn.execute(
                    """
                    INSERT INTO map_points (
                        bssid, essid, lat, lon, signal, channel, encryption,
                        source, capture_id, imported_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        point.get("bssid"),
                        point.get("essid") or "",
                        point["lat"],
                        point["lon"],
                        point.get("signal"),
                        point.get("channel"),
                        point.get("encryption"),
                        source[:160],
                        capture_id,
                        now,
                    ),
                )
                imported += 1
                if capture_id:
                    linked += 1
                    stronger = capture["lat"] is None
                    if (
                        not stronger
                        and point.get("signal") is not None
                        and capture["signal"] is not None
                        and point["signal"] > capture["signal"]
                    ):
                        stronger = True
                    if capture["lat"] is None or (
                        point.get("signal") is not None
                        and (capture["signal"] is None or point["signal"] > capture["signal"])
                    ):
                        self.conn.execute(
                            "UPDATE captures SET lat = ?, lon = ?, signal = ?, updated_at = ? WHERE id = ?",
                            (point["lat"], point["lon"], point.get("signal"), now, capture_id),
                        )
            self._commit()
            return {"imported": imported, "linked": linked}

    def list_points(self) -> list[dict]:
        with self._guard:
            self._require()
            return self._all(
                """
                SELECT id, bssid, essid, lat, lon, signal
                FROM map_points
                ORDER BY id DESC
                LIMIT 8000
                """
            )

    def delete_point(self, point_id: int) -> None:
        with self._guard:
            self._require()
            cur = self.conn.execute("DELETE FROM map_points WHERE id = ?", (point_id,))
            self._commit()
            if cur.rowcount == 0:
                raise VaultError("Map point not found.", 404)

    def clear_points(self) -> int:
        with self._guard:
            self._require()
            cur = self.conn.execute("DELETE FROM map_points")
            self._commit()
            return cur.rowcount

    def list_located(self, limit: int = 1500) -> list[dict]:
        with self._guard:
            self._require()
            size = max(1, min(int(limit), 2000))
            return self._all(
                """
                SELECT id, filename, bssid, essid, tag, quality, lat, lon, signal,
                       CASE WHEN hash_line IS NOT NULL AND hash_line != '' THEN 1 ELSE 0 END AS has_hash
                FROM captures
                WHERE lat IS NOT NULL AND lon IS NOT NULL AND tag != 'failed'
                ORDER BY id DESC
                LIMIT ?
                """,
                (size,),
            )

    def captures_for_plugins(self, limit: int = 200) -> list[dict]:
        with self._guard:
            self._require()
            size = max(1, min(int(limit), 200))
            return self._all(
                """
                SELECT id, filename, bssid, essid, tag, hash_line, quality, hash_type,
                       lat, lon, signal, notes
                FROM captures
                WHERE tag != 'failed'
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (size,),
            )

    def insights(self) -> dict:
        with self._guard:
            self._require()
            counts = self._one(
                """
                SELECT
                    COUNT(*) AS captures,
                    SUM(CASE WHEN tag = 'ready' THEN 1 ELSE 0 END) AS ready,
                    SUM(CASE WHEN tag = 'failed' THEN 1 ELSE 0 END) AS failed,
                    SUM(CASE WHEN tag = 'cracked' THEN 1 ELSE 0 END) AS cracked,
                    SUM(CASE WHEN tag = 'priority' THEN 1 ELSE 0 END) AS priority
                FROM captures
                """
            ) or {}
            running = self._one(
                "SELECT COUNT(*) AS n FROM jobs WHERE status IN ('queued', 'running', 'pausing')"
            )
            essids = self._all(
                "SELECT essid FROM captures WHERE tag != 'failed' ORDER BY id DESC LIMIT 8000"
            )
            patterns = Counter(classify_essid(row["essid"] or "") for row in essids)
            board = self._all(
                """
                SELECT w.id, w.name,
                    SUM(CASE WHEN a.status = 'cracked' THEN 1 ELSE 0 END) AS cracked,
                    SUM(CASE WHEN a.status = 'exhausted' THEN 1 ELSE 0 END) AS exhausted,
                    SUM(CASE WHEN a.status IN ('cracked','exhausted','aborted','failed','paused','interrupted') THEN 1 ELSE 0 END) AS tried
                FROM wordlists w
                LEFT JOIN attempts a ON a.wordlist_id = w.id
                GROUP BY w.id
                ORDER BY cracked DESC, tried DESC, w.name
                """
            )
            durations: dict[int, list[float]] = {}
            for job in self._all(
                """
                SELECT wordlist_id, started_at, finished_at FROM jobs
                WHERE status = 'cracked' AND started_at IS NOT NULL AND finished_at IS NOT NULL
                ORDER BY id DESC
                LIMIT 500
                """
            ):
                try:
                    start = datetime.fromisoformat(job["started_at"])
                    end = datetime.fromisoformat(job["finished_at"])
                    durations.setdefault(job["wordlist_id"], []).append(max(0.0, (end - start).total_seconds()))
                except ValueError:
                    continue
            leaderboard = []
            for row in board:
                cracked = int(row["cracked"] or 0)
                exhausted = int(row["exhausted"] or 0)
                sample = durations.get(row["id"]) or []
                leaderboard.append({
                    "id": row["id"],
                    "name": row["name"],
                    "cracked": cracked,
                    "exhausted": exhausted,
                    "tried": int(row["tried"] or 0),
                    "rate": (cracked / (cracked + exhausted)) if (cracked + exhausted) else None,
                    "average_seconds": (sum(sample) / len(sample)) if sample else None,
                })
            grouped: dict[str, list[str]] = {}
            for row in self._all(
                """
                SELECT w.name AS wordlist, c.essid AS essid
                FROM attempts a
                JOIN wordlists w ON w.id = a.wordlist_id
                JOIN captures c ON c.id = a.capture_id
                WHERE a.status = 'exhausted'
                ORDER BY w.name, c.essid
                LIMIT 400
                """
            ):
                grouped.setdefault(row["wordlist"], [])
                label = row["essid"] or "(hidden)"
                if label not in grouped[row["wordlist"]] and len(grouped[row["wordlist"]]) < 12:
                    grouped[row["wordlist"]].append(label)
            return {
                "totals": {
                    "captures": int(counts.get("captures") or 0),
                    "ready": int(counts.get("ready") or 0),
                    "failed": int(counts.get("failed") or 0),
                    "cracked": int(counts.get("cracked") or 0),
                    "priority": int(counts.get("priority") or 0),
                    "jobs_active": int((running or {}).get("n") or 0),
                },
                "essid_patterns": [
                    {"pattern": name, "count": count}
                    for name, count in patterns.most_common()
                ],
                "wordlist_board": leaderboard,
                "failed_groups": [
                    {"wordlist": name, "essids": essids}
                    for name, essids in grouped.items()
                ],
            }


def public_capture(row: dict, include_hash: bool = False) -> dict:
    data = dict(row)
    data["has_hash"] = bool(data.get("hash_line")) or bool(data.get("has_hash"))
    if not include_hash:
        data.pop("hash_line", None)
    for secret in ("stored_path", "hash_path", "passphrase", "recovered"):
        data.pop(secret, None)
    return data


def network_key(bssid: str) -> str:
    return mac_compact(bssid)
