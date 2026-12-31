"""Threads: sign-in, two-step publish, and read replies.

Docs: https://developers.facebook.com/docs/threads
"""
import time
from urllib.parse import urlencode

from .base import ProviderError, call

NAME = "threads"
LABEL = "Threads"
AUTHORIZE = "https://threads.com/oauth/authorize"
GRAPH = "https://graph.threads.com"
API = f"{GRAPH}/v1.0"
SCOPES = "threads_basic,threads_content_publish,threads_read_replies,threads_manage_replies"
MAX_CHARS = 500


def configured(cfg):
    return bool(cfg.threads_app_id and cfg.threads_app_secret)


def authorize_url(cfg, state, code_verifier=None):
    return AUTHORIZE + "?" + urlencode({
        "client_id": cfg.threads_app_id,
        "redirect_uri": cfg.callback_url(NAME),
        "scope": SCOPES,
        "response_type": "code",
        "state": state,
    })


def finish(cfg, code, code_verifier=None, session=None):
    short = call("POST", f"{GRAPH}/oauth/access_token", session=session, data={
        "client_id": cfg.threads_app_id,
        "client_secret": cfg.threads_app_secret,
        "code": code,
        "grant_type": "authorization_code",
        "redirect_uri": cfg.callback_url(NAME),
    })
    long = call("GET", f"{GRAPH}/access_token", session=session, params={
        "grant_type": "th_exchange_token",
        "client_secret": cfg.threads_app_secret,
        "access_token": short["access_token"],
    })
    me = call("GET", f"{API}/me", session=session,
              params={"fields": "id,username", "access_token": long["access_token"]})
    return [{
        "provider": NAME,
        "account_id": me["id"],
        "account_name": "@" + me.get("username", str(me["id"])),
        "secrets": {"access_token": long["access_token"]},
        "expires_at": int(time.time()) + int(long.get("expires_in", 5183944)),
    }]


def refresh(cfg, conn, session=None):
    """Long-lived tokens last 60 days. Renew once fewer than 7 days remain."""
    expires_at = conn.get("expires_at") or 0
    if expires_at - 7 * 86400 > time.time():
        return None
    if expires_at <= time.time():
        raise ProviderError("The Threads sign-in expired. Connect Threads again.")
    fresh = call("GET", f"{GRAPH}/refresh_access_token", session=session, params={
        "grant_type": "th_refresh_token",
        "access_token": conn["secrets"]["access_token"],
    })
    return ({"access_token": fresh["access_token"]},
            int(time.time()) + int(fresh.get("expires_in", 5183944)))


def post_text(cfg, conn, text, image_url=None, session=None, wait=time.sleep):
    token = conn["secrets"]["access_token"]
    params = {"media_type": "TEXT", "text": text, "access_token": token}
    if image_url:
        params.update({"media_type": "IMAGE", "image_url": image_url})
    container = call("POST", f"{API}/{conn['account_id']}/threads", session=session, data=params)
    # Meta asks callers to give its servers time to process the container.
    wait(30 if image_url else 3)
    published = call("POST", f"{API}/{conn['account_id']}/threads_publish", session=session,
                     data={"creation_id": container["id"], "access_token": token})
    return published["id"]


def list_replies(cfg, conn, remote_id, session=None):
    data = call("GET", f"{API}/{remote_id}/replies", session=session, params={
        "fields": "id,text,username,timestamp",
        "access_token": conn["secrets"]["access_token"],
    })
    return [{
        "id": item["id"],
        "author": "@" + item.get("username", "unknown"),
        "text": item.get("text", ""),
        "when": item.get("timestamp", ""),
    } for item in data.get("data", [])]
