"""SQLite storage. Access tokens are encrypted before they are written."""
import json
import sqlite3
import time
from contextlib import closing

from cryptography.fernet import Fernet, InvalidToken

SCHEMA = """
CREATE TABLE IF NOT EXISTS connections (
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    account_name TEXT NOT NULL,
    secrets      BLOB NOT NULL,
    expires_at   INTEGER,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (provider, account_id)
);
CREATE TABLE IF NOT EXISTS posts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    remote_id    TEXT NOT NULL,
    text         TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);
"""


class Store:
    def __init__(self, db_path, token_key):
        self.db_path = db_path
        self.fernet = Fernet(token_key.encode() if isinstance(token_key, str) else token_key)
        with closing(self._connect()) as db, db:
            db.executescript(SCHEMA)

    def _connect(self):
        db = sqlite3.connect(self.db_path)
        db.row_factory = sqlite3.Row
        return db

    def save_connection(self, provider, account_id, account_name, secrets, expires_at=None):
        blob = self.fernet.encrypt(json.dumps(secrets).encode())
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO connections (provider, account_id, account_name, secrets, expires_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(provider, account_id) DO UPDATE SET"
                " account_name=excluded.account_name, secrets=excluded.secrets,"
                " expires_at=excluded.expires_at, updated_at=excluded.updated_at",
                (provider, str(account_id), account_name, blob, expires_at, int(time.time())),
            )

    def list_connections(self):
        """Connections without their secrets, safe to show on a page."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT provider, account_id, account_name, expires_at, updated_at"
                " FROM connections ORDER BY provider, account_name"
            ).fetchall()
        return [dict(row) for row in rows]

    def get_connection(self, provider, account_id):
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM connections WHERE provider=? AND account_id=?",
                (provider, str(account_id)),
            ).fetchone()
        if row is None:
            return None
        try:
            secrets = json.loads(self.fernet.decrypt(row["secrets"]))
        except InvalidToken as exc:
            raise RuntimeError(
                "Stored tokens cannot be decrypted. HUB_TOKEN_KEY has probably changed;"
                " reconnect the account."
            ) from exc
        result = dict(row)
        result["secrets"] = secrets
        return result

    def delete_connection(self, provider, account_id):
        with closing(self._connect()) as db, db:
            db.execute(
                "DELETE FROM connections WHERE provider=? AND account_id=?",
                (provider, str(account_id)),
            )

    def record_post(self, provider, account_id, remote_id, text):
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO posts (provider, account_id, remote_id, text, created_at) VALUES (?, ?, ?, ?, ?)",
                (provider, str(account_id), str(remote_id), text, int(time.time())),
            )

    def list_posts(self, limit=20):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM posts ORDER BY created_at DESC, id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]
