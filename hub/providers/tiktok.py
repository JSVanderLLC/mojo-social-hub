"""TikTok: sign-in, and send a video to the account's TikTok inbox as a draft.

The person finishes and posts the draft inside TikTok. Posting directly needs
TikTok's app review plus an audit, and both refuse tools built for private use.

Docs: https://developers.tiktok.com/doc/content-posting-api-reference-upload-video
"""
import time
from urllib.parse import urlencode

from .base import ProviderError, call

NAME = "tiktok"
LABEL = "TikTok"
AUTHORIZE = "https://www.tiktok.com/v2/auth/authorize/"
API = "https://open.tiktokapis.com/v2"
TOKEN = f"{API}/oauth/token/"
UPLOAD_SCOPE = "video.upload"
SCOPES = f"user.info.basic,{UPLOAD_SCOPE}"
# TikTok takes files up to 64 MB in one piece; larger ones must be split.
MAX_VIDEO_MB = 64
MAX_VIDEO_BYTES = MAX_VIDEO_MB * 1024 * 1024
VIDEO_TYPES = {".mp4": "video/mp4", ".mov": "video/quicktime", ".webm": "video/webm"}

STATUS_TEXT = {
    "PROCESSING_UPLOAD": "TikTok is still processing the video. Check again in a minute.",
    "SEND_TO_USER_INBOX": "The draft is in your TikTok inbox. Open the notification in TikTok to finish and post it.",
    "PUBLISH_COMPLETE": "You posted this one from TikTok.",
}


def configured(cfg):
    return bool(cfg.tiktok_client_key and cfg.tiktok_client_secret)


def authorize_url(cfg, state, code_verifier=None):
    return AUTHORIZE + "?" + urlencode({
        "client_key": cfg.tiktok_client_key,
        "scope": SCOPES,
        "response_type": "code",
        "redirect_uri": cfg.callback_url(NAME),
        "state": state,
    })


def _token(cfg, session, **fields):
    return call("POST", TOKEN, session=session, data={
        "client_key": cfg.tiktok_client_key,
        "client_secret": cfg.tiktok_client_secret,
        **fields,
    })


def _secrets_from(token):
    return {"access_token": token["access_token"], "refresh_token": token["refresh_token"]}


def _expiry(token):
    return int(time.time()) + int(token.get("expires_in", 7200))


def finish(cfg, code, code_verifier=None, session=None):
    token = _token(cfg, session, grant_type="authorization_code", code=code,
                   redirect_uri=cfg.callback_url(NAME))
    if UPLOAD_SCOPE not in token.get("scope", "").split(","):
        raise ProviderError("TikTok did not allow the hub to upload videos."
                            " Connect again and leave the upload permission on.")
    me = call("GET", f"{API}/user/info/", session=session,
              headers={"Authorization": f"Bearer {token['access_token']}"},
              params={"fields": "open_id,display_name"})["data"]["user"]
    return [{
        "provider": NAME,
        "account_id": me["open_id"],
        "account_name": me.get("display_name") or "TikTok account",
        "secrets": _secrets_from(token),
        "expires_at": _expiry(token),
    }]


def refresh(cfg, conn, session=None):
    """Access tokens last a day or less. Each renewal also replaces the refresh token."""
    if conn.get("expires_at") and conn["expires_at"] - 60 > time.time():
        return None
    token = _token(cfg, session, grant_type="refresh_token",
                   refresh_token=conn["secrets"]["refresh_token"])
    return _secrets_from(token), _expiry(token)


def _headers(conn):
    return {"Authorization": f"Bearer {conn['secrets']['access_token']}"}


def send_draft(cfg, conn, video, size, content_type, session=None):
    """Send one video file to the account's inbox. Returns TikTok's publish id."""
    started = call("POST", f"{API}/post/publish/inbox/video/init/", session=session,
                   headers=_headers(conn), json={"source_info": {
                       "source": "FILE_UPLOAD",
                       "video_size": size,
                       "chunk_size": size,
                       "total_chunk_count": 1,
                   }})["data"]
    # The upload address carries its own permission, so the token is not sent to it.
    call("PUT", started["upload_url"], session=session, data=video, headers={
        "Content-Type": content_type,
        "Content-Length": str(size),
        "Content-Range": f"bytes 0-{size - 1}/{size}",
    })
    return started["publish_id"]


def draft_status(cfg, conn, publish_id, session=None):
    data = call("POST", f"{API}/post/publish/status/fetch/", session=session,
                headers=_headers(conn), json={"publish_id": publish_id})["data"]
    status = data.get("status", "")
    if status == "FAILED":
        return f"TikTok could not use this video: {data.get('fail_reason') or 'no reason given'}."
    return STATUS_TEXT.get(status, f"TikTok says: {status or 'nothing yet'}.")
