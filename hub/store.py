"""SQLite storage. Access tokens are encrypted before they are written.

Every connection and post belongs to one business account. Account 1 is the
owner, who signs in with the server's admin password and has no password here.
"""
import hashlib
import json
import secrets as random
import sqlite3
import time
from contextlib import closing

from cryptography.fernet import Fernet, InvalidToken

OWNER_ID = 1

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT UNIQUE,
    business      TEXT NOT NULL,
    password_hash TEXT,
    version       INTEGER NOT NULL DEFAULT 1,
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS links (
    token_hash    TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    reset_account INTEGER,
    expires_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS connections (
    owner        INTEGER NOT NULL DEFAULT 1,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    account_name TEXT NOT NULL,
    secrets      BLOB NOT NULL,
    expires_at   INTEGER,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (owner, provider, account_id)
);
CREATE TABLE IF NOT EXISTS posts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner        INTEGER NOT NULL DEFAULT 1,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    remote_id    TEXT NOT NULL,
    text         TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);
"""


def _digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, db_path, token_key):
        self.db_path = db_path
        self.fernet = Fernet(token_key.encode() if isinstance(token_key, str) else token_key)
        with closing(self._connect()) as db, db:
            self._upgrade(db)

    def _connect(self):
        db = sqlite3.connect(self.db_path)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def _upgrade(db):
        """Create the tables. A single-business database keeps its data as the owner's."""
        def columns(table):
            return [row["name"] for row in db.execute(f"PRAGMA table_info({table})")]

        db.execute("BEGIN IMMEDIATE")
        old = columns("connections")
        rebuild = bool(old) and "owner" not in old
        if rebuild:
            db.execute("ALTER TABLE connections RENAME TO connections_old")
        if columns("posts") and "owner" not in columns("posts"):
            db.execute("ALTER TABLE posts ADD COLUMN owner INTEGER NOT NULL DEFAULT 1")
        for statement in SCHEMA.split(";"):
            db.execute(statement)
        if rebuild:
            fields = "provider, account_id, account_name, secrets, expires_at, updated_at"
            db.execute(f"INSERT INTO connections (owner, {fields}) SELECT 1, {fields} FROM connections_old")
            db.execute("DROP TABLE connections_old")
        db.execute("INSERT OR IGNORE INTO accounts (id, business, created_at) VALUES (?, 'Owner', ?)",
                   (OWNER_ID, int(time.time())))

    # ---- business accounts ---------------------------------------------
    def get_account(self, account):
        return self._one("SELECT * FROM accounts WHERE id=?", (account,))

    def find_account(self, email):
        return self._one("SELECT * FROM accounts WHERE email=?", (email,))

    def list_customers(self):
        with closing(self._connect()) as db:
            rows = db.execute("SELECT id, email, business, created_at FROM accounts"
                              " WHERE id<>? ORDER BY created_at, id", (OWNER_ID,)).fetchall()
        return [dict(row) for row in rows]

    def create_account(self, invite, email, business, password_hash):
        """Use up an invite and create the account. None if the invite is no good.

        Raises sqlite3.IntegrityError, leaving the invite unused, if the email is taken.
        """
        with closing(self._connect()) as db, db:
            if self._use_link(db, "invite", invite) is None:
                return None
            return db.execute(
                "INSERT INTO accounts (email, business, password_hash, created_at) VALUES (?, ?, ?, ?)",
                (email, business, password_hash, int(time.time()))).lastrowid

    def reset_password(self, token, password_hash):
        """Use up a reset link. The version change signs out every open session."""
        with closing(self._connect()) as db, db:
            link = self._use_link(db, "reset", token)
            if link is None:
                return False
            db.execute("UPDATE accounts SET password_hash=?, version=version+1 WHERE id=?",
                       (password_hash, link["reset_account"]))
            return True

    def delete_account(self, account):
        """Remove a customer and everything stored for them. The owner cannot be removed."""
        if account == OWNER_ID:
            raise ValueError("The owner account cannot be deleted")
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM connections WHERE owner=?", (account,))
            db.execute("DELETE FROM posts WHERE owner=?", (account,))
            db.execute("DELETE FROM links WHERE reset_account=?", (account,))
            db.execute("DELETE FROM accounts WHERE id=?", (account,))

    # ---- one-time links --------------------------------------------------
    def create_link(self, kind, lifetime, reset_account=None):
        """Return a one-time token. Only its hash is stored."""
        token = random.token_urlsafe(32)
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM links WHERE expires_at<?", (int(time.time()),))
            db.execute("INSERT INTO links (token_hash, kind, reset_account, expires_at) VALUES (?, ?, ?, ?)",
                       (_digest(token), kind, reset_account, int(time.time()) + lifetime))
        return token

    def link_is_good(self, kind, token):
        return self._one("SELECT 1 FROM links WHERE token_hash=? AND kind=? AND expires_at>=?",
                         (_digest(token), kind, int(time.time()))) is not None

    @staticmethod
    def _use_link(db, kind, token):
        return db.execute("DELETE FROM links WHERE token_hash=? AND kind=? AND expires_at>=? RETURNING *",
                          (_digest(token), kind, int(time.time()))).fetchone()

    def _one(self, query, values):
        with closing(self._connect()) as db:
            row = db.execute(query, values).fetchone()
        return dict(row) if row else None

    # ---- connections and posts, always for one business account ----------
    def save_connection(self, owner, provider, account_id, account_name, secrets, expires_at=None):
        blob = self.fernet.encrypt(json.dumps(secrets).encode())
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO connections (owner, provider, account_id, account_name, secrets, expires_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(owner, provider, account_id) DO UPDATE SET"
                " account_name=excluded.account_name, secrets=excluded.secrets,"
                " expires_at=excluded.expires_at, updated_at=excluded.updated_at",
                (owner, provider, str(account_id), account_name, blob, expires_at, int(time.time())),
            )

    def list_connections(self, owner):
        """Connections without their secrets, safe to show on a page."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT provider, account_id, account_name, expires_at, updated_at"
                " FROM connections WHERE owner=? ORDER BY provider, account_name", (owner,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_connection(self, owner, provider, account_id):
        row = self._one("SELECT * FROM connections WHERE owner=? AND provider=? AND account_id=?",
                        (owner, provider, str(account_id)))
        if row is None:
            return None
        try:
            row["secrets"] = json.loads(self.fernet.decrypt(row["secrets"]))
        except InvalidToken as exc:
            raise RuntimeError(
                "Stored tokens cannot be decrypted. HUB_TOKEN_KEY has probably changed;"
                " reconnect the account."
            ) from exc
        return row

    def delete_connection(self, owner, provider, account_id):
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM connections WHERE owner=? AND provider=? AND account_id=?",
                       (owner, provider, str(account_id)))

    def record_post(self, owner, provider, account_id, remote_id, text):
        with closing(self._connect()) as db, db:
            db.execute(
                "INSERT INTO posts (owner, provider, account_id, remote_id, text, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (owner, provider, str(account_id), str(remote_id), text, int(time.time())),
            )

    def list_posts(self, owner, limit=20):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT * FROM posts WHERE owner=? ORDER BY created_at DESC, id DESC LIMIT ?", (owner, limit)
            ).fetchall()
        return [dict(row) for row in rows]
