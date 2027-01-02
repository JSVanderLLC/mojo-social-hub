"""X: OAuth 2.0 with PKCE, post, and read mentions.

Docs: https://docs.x.com/fundamentals/authentication/oauth-2-0/user-access-token
Apps created after 2026-12-01 cannot use OAuth 1.0a, so this is the only route.
"""
import base64
import hashlib
import time
from urllib.parse import urlencode

from .base import ProviderError, call, epoch, whole

NAME = "x"
LABEL = "X"
AUTHORIZE = "https://x.com/i/oauth2/authorize"
TOKEN = "https://api.x.com/2/oauth2/token"
API = "https://api.x.com/2"
SCOPES = "tweet.read tweet.write users.read offline.access"
MAX_CHARS = 280


def configured(cfg):
    return bool(cfg.x_client_id and cfg.x_client_secret)


def challenge(code_verifier):
    digest = hashlib.sha256(code_verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def authorize_url(cfg, state, code_verifier):
    return AUTHORIZE + "?" + urlencode({
        "response_type": "code",
        "client_id": cfg.x_client_id,
        "redirect_uri": cfg.callback_url(NAME),
        "scope": SCOPES,
        "state": state,
        "code_challenge": challenge(code_verifier),
        "code_challenge_method": "S256",
    })


def _secrets_from(token):
    return {
        "access_token": token["access_token"],
        "refresh_token": token.get("refresh_token", ""),
    }


def _expiry(token):
    return int(time.time()) + int(token.get("expires_in", 7200))


def finish(cfg, code, code_verifier, session=None):
    token = call("POST", TOKEN, session=session,
                 auth=(cfg.x_client_id, cfg.x_client_secret),
                 data={
                     "grant_type": "authorization_code",
                     "code": code,
                     "redirect_uri": cfg.callback_url(NAME),
                     "code_verifier": code_verifier,
                 })
    me = call("GET", f"{API}/users/me", session=session,
              headers={"Authorization": f"Bearer {token['access_token']}"})["data"]
    return [{
        "provider": NAME,
        "account_id": me["id"],
        "account_name": "@" + me["username"],
        "secrets": _secrets_from(token),
        "expires_at": _expiry(token),
    }]


def refresh(cfg, conn, session=None):
    """Return (secrets, expires_at) for a fresh token, or None if still valid."""
    if conn.get("expires_at") and conn["expires_at"] - 60 > time.time():
        return None
    token = call("POST", TOKEN, session=session,
                 auth=(cfg.x_client_id, cfg.x_client_secret),
                 data={"grant_type": "refresh_token",
                       "refresh_token": conn["secrets"]["refresh_token"]})
    return _secrets_from(token), _expiry(token)


def _headers(conn):
    return {"Authorization": f"Bearer {conn['secrets']['access_token']}"}


def post_text(cfg, conn, text, image_url=None, session=None):
    data = call("POST", f"{API}/tweets", session=session, headers=_headers(conn), json={"text": text})
    return data["data"]["id"]


RESULT_FIELDS = (("views", "impression_count"), ("likes", "like_count"), ("replies", "reply_count"),
                 ("reposts", "retweet_count"), ("quotes", "quote_count"), ("bookmarks", "bookmark_count"),
                 ("link_clicks", "url_link_clicks"), ("profile_clicks", "user_profile_clicks"))


def read_results(cfg, conn, since, session=None):
    """The account's own posts since a time, with their numbers. Returns (posts, note).

    X bills each post returned ($0.001 when the account owns the developer app), once per
    UTC day, so the hub asks once a day and leaves out replies and reposts. Link and profile
    clicks exist only for 30 days after posting; asking for them on an older post is refused.
    Docs: https://docs.x.com/x-api/fundamentals/metrics
    """
    params = {"max_results": 100, "exclude": "retweets,replies",
              "start_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(since)),
              "tweet.fields": "created_at,public_metrics,non_public_metrics"}
    url, note = f"{API}/users/{conn['account_id']}/tweets", ""
    try:
        data = call("GET", url, session=session, headers=_headers(conn), params=params)
    except ProviderError as exc:
        note = f"X gave the public numbers only. {exc}"
        params["tweet.fields"] = "created_at,public_metrics"
        data = call("GET", url, session=session, headers=_headers(conn), params=params)
    posts = []
    for item in data.get("data", []):
        merged = dict(item.get("public_metrics") or {})
        merged.update(item.get("non_public_metrics") or {})
        numbers = {name: whole(merged.get(field)) for name, field in RESULT_FIELDS}
        posts.append({"remote_id": item["id"], "text": item.get("text", ""), "kind": "post",
                      "posted_at": epoch(item.get("created_at")),
                      "numbers": {k: v for k, v in numbers.items() if v is not None}})
    return posts, note


def list_replies(cfg, conn, remote_id=None, session=None):
    """Recent mentions of the account. X bills each one returned."""
    data = call("GET", f"{API}/users/{conn['account_id']}/mentions", session=session,
                headers=_headers(conn),
                params={"max_results": 10, "tweet.fields": "created_at,author_id",
                        "expansions": "author_id", "user.fields": "username"})
    users = {u["id"]: u["username"] for u in data.get("includes", {}).get("users", [])}
    return [{
        "id": item["id"],
        "author": "@" + users.get(item.get("author_id"), "unknown"),
        "text": item.get("text", ""),
        "when": item.get("created_at", ""),
    } for item in data.get("data", [])]
