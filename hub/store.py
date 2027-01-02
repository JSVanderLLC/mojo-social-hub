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
CREATE TABLE IF NOT EXISTS broadcasts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner        INTEGER NOT NULL,
    ticket       TEXT NOT NULL UNIQUE,
    text         TEXT NOT NULL,
    image_url    TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS deliveries (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    broadcast    INTEGER NOT NULL,
    owner        INTEGER NOT NULL,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    account_name TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    remote_id    TEXT,
    error        TEXT,
    tries        INTEGER NOT NULL DEFAULT 0,
    updated_at   INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id     TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    owner        INTEGER NOT NULL,
    client_id    TEXT NOT NULL,
    client_name  TEXT NOT NULL,
    can_publish  INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash   TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    grant_id     INTEGER,
    expires_at   INTEGER NOT NULL,
    data         TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS attempts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery     INTEGER NOT NULL,
    owner        INTEGER NOT NULL,
    ok           INTEGER NOT NULL,
    detail       TEXT NOT NULL DEFAULT '',
    at           INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    owner        INTEGER NOT NULL,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    remote_id    TEXT NOT NULL,
    text         TEXT NOT NULL DEFAULT '',
    kind         TEXT NOT NULL DEFAULT 'post',
    posted_at    INTEGER,
    numbers      TEXT NOT NULL DEFAULT '{}',
    labels       TEXT NOT NULL DEFAULT '',
    checked_at   INTEGER NOT NULL,
    PRIMARY KEY (owner, provider, account_id, remote_id)
);
CREATE TABLE IF NOT EXISTS result_days (
    owner        INTEGER NOT NULL,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    remote_id    TEXT NOT NULL,
    day          TEXT NOT NULL,
    numbers      TEXT NOT NULL,
    PRIMARY KEY (owner, provider, account_id, remote_id, day)
);
CREATE TABLE IF NOT EXISTS result_checks (
    owner        INTEGER NOT NULL,
    provider     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    checked_at   INTEGER NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (owner, provider, account_id)
)
"""

# A delivery is 'pending' until the hub starts on it, 'sending' while the network is
# being called, then 'sent' or 'failed'. One left at 'sending' means the hub stopped
# mid-call and cannot know whether the network took the post.
PENDING, SENDING, SENT, FAILED = "pending", "sending", "sent", "failed"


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
        for table, column, kind in (("broadcasts", "send_at", "INTEGER"), ("deliveries", "text", "TEXT")):
            if column not in columns(table):
                db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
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
            for table in ("attempts", "deliveries", "broadcasts", "results", "result_days", "result_checks"):
                db.execute(f"DELETE FROM {table} WHERE owner=?", (account,))
            db.execute("DELETE FROM oauth_tokens WHERE grant_id IN (SELECT id FROM grants WHERE owner=?)",
                       (account,))
            db.execute("DELETE FROM grants WHERE owner=?", (account,))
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
            db.execute("DELETE FROM result_checks WHERE owner=? AND provider=? AND account_id=?",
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

    # ---- one post sent to several profiles --------------------------------
    def discard_broadcast(self, owner, broadcast):
        """Delete a post nothing was sent from. False if any profile has it or may have it."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            busy = db.execute("SELECT 1 FROM deliveries WHERE owner=? AND broadcast=?"
                              " AND status IN ('sent', 'sending')", (owner, broadcast)).fetchone()
            if busy:
                return False
            db.execute("DELETE FROM attempts WHERE owner=? AND delivery IN"
                       " (SELECT id FROM deliveries WHERE owner=? AND broadcast=?)", (owner, owner, broadcast))
            db.execute("DELETE FROM deliveries WHERE owner=? AND broadcast=?", (owner, broadcast))
            db.execute("DELETE FROM broadcasts WHERE owner=? AND id=?", (owner, broadcast))
            return True

    def create_broadcast(self, owner, ticket, text, image_url, targets, send_at=None):
        """Store a post and one pending delivery per profile. Returns (id, created).

        The ticket is made when the review page is shown, so pressing Publish twice,
        or reloading, finds the first broadcast instead of sending everything again.
        """
        now = int(time.time())
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT id FROM broadcasts WHERE owner=? AND ticket=?",
                             (owner, ticket)).fetchone()
            if old:
                return old["id"], False
            broadcast = db.execute(
                "INSERT INTO broadcasts (owner, ticket, text, image_url, created_at, send_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (owner, ticket, text, image_url or "", now, send_at)).lastrowid
            for target in targets:
                db.execute(
                    "INSERT INTO deliveries (broadcast, owner, provider, account_id, account_name, updated_at, text)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (broadcast, owner, target["provider"], str(target["account_id"]),
                     target["account_name"], now, target.get("text") or None))
            return broadcast, True

    def get_broadcast(self, owner, broadcast):
        found = self._one("SELECT * FROM broadcasts WHERE owner=? AND id=?", (owner, broadcast))
        if found is None:
            return None
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM deliveries WHERE owner=? AND broadcast=? ORDER BY id",
                              (owner, broadcast)).fetchall()
        found["deliveries"] = [dict(row) for row in rows]
        return found

    def list_broadcasts(self, owner, limit=10):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT b.id, b.text, b.created_at, b.send_at, COUNT(d.id) AS total,"
                " COALESCE(SUM(d.status='sent'), 0) AS sent"
                " FROM broadcasts b LEFT JOIN deliveries d ON d.broadcast=b.id"
                " WHERE b.owner=? GROUP BY b.id ORDER BY b.created_at DESC, b.id DESC LIMIT ?",
                (owner, limit)).fetchall()
        return [dict(row) for row in rows]

    def delivery_counts(self, owner):
        """How many posts reached each profile, and how many did not, for the insights page."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT provider, account_id, MAX(account_name) AS account_name,"
                " COALESCE(SUM(status='sent'), 0) AS sent, COALESCE(SUM(status='failed'), 0) AS failed,"
                " MAX(CASE WHEN status='sent' THEN updated_at END) AS last_sent"
                " FROM deliveries WHERE owner=? GROUP BY provider, account_id ORDER BY sent DESC, provider",
                (owner,)).fetchall()
        return [dict(row) for row in rows]

    # ---- results read back from the networks ------------------------------
    def connections_to_check(self, providers, before):
        """Every connection on these networks whose results were last read before a time, or never."""
        marks = ",".join("?" for _ in providers)
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT c.owner, c.provider, c.account_id FROM connections c"
                " LEFT JOIN result_checks k ON k.owner=c.owner AND k.provider=c.provider"
                " AND k.account_id=c.account_id"
                f" WHERE c.provider IN ({marks}) AND COALESCE(k.checked_at, 0) < ?"
                " ORDER BY c.owner, c.provider", (*providers, before)).fetchall()
        return [dict(row) for row in rows]

    def last_check(self, owner, provider, account_id):
        return self._one("SELECT checked_at, note FROM result_checks WHERE owner=? AND provider=?"
                         " AND account_id=?", (owner, provider, str(account_id)))

    def mark_checked(self, owner, provider, account_id, note="", now=None):
        """Record a look at one profile, whether or not it brought numbers back."""
        with closing(self._connect()) as db, db:
            db.execute("INSERT OR REPLACE INTO result_checks VALUES (?, ?, ?, ?, ?)",
                       (owner, provider, str(account_id), now or int(time.time()), (note or "")[:500]))

    def save_results(self, owner, provider, account_id, posts, note="", now=None):
        """Keep the latest numbers for each post and one copy per day, which the networks drop later."""
        now = now or int(time.time())
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        with closing(self._connect()) as db, db:
            for post in posts:
                key = (owner, provider, str(account_id), str(post["remote_id"]))
                numbers = json.dumps(post.get("numbers") or {}, sort_keys=True)
                db.execute(
                    "INSERT INTO results (owner, provider, account_id, remote_id, text, kind, posted_at,"
                    " numbers, checked_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                    " ON CONFLICT (owner, provider, account_id, remote_id) DO UPDATE SET"
                    " text=excluded.text, kind=excluded.kind, posted_at=excluded.posted_at,"
                    " numbers=excluded.numbers, checked_at=excluded.checked_at",
                    (*key, (post.get("text") or "")[:5000], post.get("kind") or "post",
                     post.get("posted_at"), numbers, now))
                db.execute("INSERT OR REPLACE INTO result_days VALUES (?, ?, ?, ?, ?, ?)", (*key, day, numbers))
            db.execute("INSERT OR REPLACE INTO result_checks VALUES (?, ?, ?, ?, ?)",
                       (owner, provider, str(account_id), now, (note or "")[:500]))

    def list_results(self, owner, limit=60):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT r.*, c.account_name FROM results r LEFT JOIN connections c ON c.owner=r.owner"
                " AND c.provider=r.provider AND c.account_id=r.account_id"
                " WHERE r.owner=? ORDER BY r.posted_at DESC, r.remote_id DESC LIMIT ?",
                (owner, limit)).fetchall()
        found = [dict(row) for row in rows]
        for row in found:
            row["numbers"] = json.loads(row["numbers"])
        return found

    def result_days(self, owner, provider, account_id, remote_id):
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT day, numbers FROM result_days WHERE owner=? AND provider=? AND account_id=?"
                " AND remote_id=? ORDER BY day", (owner, provider, str(account_id), str(remote_id))).fetchall()
        return [{"day": row["day"], "numbers": json.loads(row["numbers"])} for row in rows]

    def list_checks(self, owner):
        with closing(self._connect()) as db:
            rows = db.execute("SELECT provider, account_id, checked_at, note FROM result_checks"
                              " WHERE owner=?", (owner,)).fetchall()
        return {(row["provider"], row["account_id"]): dict(row) for row in rows}

    def set_labels(self, owner, provider, account_id, remote_id, labels):
        """Returns False when the post is not one of this account's."""
        with closing(self._connect()) as db, db:
            done = db.execute(
                "UPDATE results SET labels=? WHERE owner=? AND provider=? AND account_id=? AND remote_id=?",
                (labels, owner, provider, str(account_id), str(remote_id)))
            return done.rowcount == 1

    def set_schedule(self, owner, broadcast, send_at):
        """Set or clear when a post goes out. False once any profile has it or may have it."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            started = db.execute("SELECT 1 FROM deliveries WHERE owner=? AND broadcast=? AND status<>'pending'",
                                 (owner, broadcast)).fetchone()
            if started:
                return False
            return db.execute("UPDATE broadcasts SET send_at=? WHERE owner=? AND id=?",
                              (send_at, owner, broadcast)).rowcount == 1

    def due_deliveries(self, now):
        """Deliveries of scheduled posts whose time has come and that nobody has started on."""
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT d.id, d.owner, d.broadcast, b.send_at FROM deliveries d"
                " JOIN broadcasts b ON b.id=d.broadcast"
                " WHERE d.status='pending' AND b.send_at IS NOT NULL AND b.send_at<=? ORDER BY b.send_at, d.id",
                (now,)).fetchall()
        return [dict(row) for row in rows]

    def count_recent_broadcasts(self, owner, seconds):
        row = self._one("SELECT COUNT(*) AS n FROM broadcasts WHERE owner=? AND created_at>=?",
                        (owner, int(time.time()) - seconds))
        return row["n"]

    def claim_delivery(self, owner, delivery, allow_stuck_before=None):
        """Mark a delivery as being sent, and return it. None if it is not there to take.

        Only one caller can win, so a double click cannot post twice. A delivery
        already sent is never taken. One stuck at 'sending' is taken only when
        allow_stuck_before is given and it has sat untouched since before then.
        """
        now = int(time.time())
        with closing(self._connect()) as db, db:
            row = db.execute(
                "UPDATE deliveries SET status='sending', tries=tries+1, updated_at=?"
                " WHERE id=? AND owner=? AND (status IN ('pending', 'failed')"
                " OR (status='sending' AND updated_at<?)) RETURNING *",
                (now, delivery, owner, allow_stuck_before if allow_stuck_before is not None else -1),
            ).fetchone()
        return dict(row) if row else None

    def finish_delivery(self, owner, delivery, remote_id=None, error=None):
        """Record how one try ended. A remote_id means the network took the post."""
        ok = remote_id is not None
        now = int(time.time())
        with closing(self._connect()) as db, db:
            db.execute(
                "UPDATE deliveries SET status=?, remote_id=?, error=?, updated_at=? WHERE id=? AND owner=?",
                (SENT if ok else FAILED, str(remote_id) if ok else None,
                 None if ok else (error or "")[:500], now, delivery, owner))
            db.execute("INSERT INTO attempts (delivery, owner, ok, detail, at) VALUES (?, ?, ?, ?, ?)",
                       (delivery, owner, int(ok), str(remote_id) if ok else (error or "")[:500], now))

    def list_attempts(self, owner, delivery):
        with closing(self._connect()) as db:
            rows = db.execute("SELECT ok, detail, at FROM attempts WHERE owner=? AND delivery=? ORDER BY id",
                              (owner, delivery)).fetchall()
        return [dict(row) for row in rows]

    # ---- assistants (Claude, ChatGPT) that connect with OAuth ---------------
    MAX_CLIENTS = 500

    def register_client(self, name, redirect_uris):
        """Remember an app that asked to connect. It can do nothing until a person approves it."""
        client_id = random.token_urlsafe(24)
        now = int(time.time())
        with closing(self._connect()) as db, db:
            # Anyone can register, so keep the table bounded: drop the oldest never-approved ones.
            db.execute(
                "DELETE FROM oauth_clients WHERE client_id NOT IN (SELECT client_id FROM grants)"
                " AND client_id NOT IN (SELECT client_id FROM oauth_clients"
                " ORDER BY created_at DESC LIMIT ?)", (self.MAX_CLIENTS - 1,))
            db.execute("INSERT INTO oauth_clients (client_id, name, redirect_uris, created_at) VALUES (?, ?, ?, ?)",
                       (client_id, name[:80], json.dumps(redirect_uris), now))
        return client_id

    def get_client(self, client_id):
        row = self._one("SELECT * FROM oauth_clients WHERE client_id=?", (client_id,))
        if row:
            row["redirect_uris"] = json.loads(row["redirect_uris"])
        return row

    def _issue(self, db, kind, lifetime, grant_id=None, data=None):
        token = random.token_urlsafe(32)
        db.execute("INSERT INTO oauth_tokens (token_hash, kind, grant_id, expires_at, data) VALUES (?, ?, ?, ?, ?)",
                   (_digest(token), kind, grant_id, int(time.time()) + lifetime, json.dumps(data or {})))
        return token

    def create_code(self, lifetime, data):
        """A one-time code handed to the app after the person approves."""
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM oauth_tokens WHERE expires_at<?", (int(time.time()),))
            return self._issue(db, "code", lifetime, data=data)

    def _take(self, db, kind, token):
        row = db.execute("DELETE FROM oauth_tokens WHERE token_hash=? AND kind=? AND expires_at>=? RETURNING *",
                         (_digest(token), kind, int(time.time()))).fetchone()
        return dict(row, data=json.loads(row["data"])) if row else None

    def peek_code(self, code):
        row = self._one("SELECT data FROM oauth_tokens WHERE token_hash=? AND kind='code' AND expires_at>=?",
                        (_digest(code), int(time.time())))
        return json.loads(row["data"]) if row else None

    def redeem_code(self, code, access_ttl, refresh_ttl):
        """Use up a code: create the grant and its first tokens. None if the code is no good."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = self._take(db, "code", code)
            if row is None:
                return None
            data = row["data"]
            grant = db.execute(
                "INSERT INTO grants (owner, client_id, client_name, can_publish, created_at) VALUES (?, ?, ?, ?, ?)",
                (data["owner"], data["client_id"], data["client_name"], int(data["can_publish"]),
                 int(time.time()))).lastrowid
            return (self._issue(db, "access", access_ttl, grant),
                    self._issue(db, "refresh", refresh_ttl, grant, {"client_id": data["client_id"]}))

    def rotate_refresh(self, token, client_id, access_ttl, refresh_ttl):
        """Swap a refresh token for a new pair. The old one stops working."""
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = self._take(db, "refresh", token)
            if row is None or row["data"].get("client_id") != client_id:
                return None
            if db.execute("SELECT 1 FROM grants WHERE id=?", (row["grant_id"],)).fetchone() is None:
                return None
            return (self._issue(db, "access", access_ttl, row["grant_id"]),
                    self._issue(db, "refresh", refresh_ttl, row["grant_id"], {"client_id": client_id}))

    def grant_for_access(self, token):
        """The grant an access token belongs to, or None."""
        now = int(time.time())
        with closing(self._connect()) as db, db:
            row = db.execute(
                "SELECT g.* FROM oauth_tokens t JOIN grants g ON g.id=t.grant_id"
                " WHERE t.token_hash=? AND t.kind='access' AND t.expires_at>=?",
                (_digest(token), now)).fetchone()
            if row:
                db.execute("UPDATE grants SET last_used_at=? WHERE id=?", (now, row["id"]))
        return dict(row) if row else None

    def list_grants(self, owner):
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM grants WHERE owner=? ORDER BY created_at DESC, id DESC",
                              (owner,)).fetchall()
        return [dict(row) for row in rows]

    def revoke_grant(self, owner, grant):
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM oauth_tokens WHERE grant_id IN (SELECT id FROM grants WHERE id=? AND owner=?)",
                       (grant, owner))
            db.execute("DELETE FROM grants WHERE id=? AND owner=?", (grant, owner))
