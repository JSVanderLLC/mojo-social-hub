"""LinkedIn: sign-in and a text post to the member's own profile.

Uses the two products every developer app may add without review: "Sign In
with LinkedIn using OpenID Connect" and "Share on LinkedIn". Posting to a
company page needs the Community Management API, which LinkedIn grants by
application to a separate app, so it is not here.

Docs: https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/share-on-linkedin
      https://learn.microsoft.com/en-us/linkedin/consumer/integrations/self-serve/sign-in-with-linkedin-v2
"""
import time
from urllib.parse import urlencode

from .base import ProviderError, call

NAME = "linkedin"
LABEL = "LinkedIn"
AUTHORIZE = "https://www.linkedin.com/oauth/v2/authorization"
TOKEN = "https://www.linkedin.com/oauth/v2/accessToken"
API = "https://api.linkedin.com/v2"
POST_SCOPE = "w_member_social"
SCOPES = f"openid profile {POST_SCOPE}"
MAX_CHARS = 3000
HEADERS = {"X-Restli-Protocol-Version": "2.0.0"}


def configured(cfg):
    return bool(cfg.linkedin_client_id and cfg.linkedin_client_secret)


def authorize_url(cfg, state, code_verifier=None):
    return AUTHORIZE + "?" + urlencode({
        "response_type": "code",
        "client_id": cfg.linkedin_client_id,
        "redirect_uri": cfg.callback_url(NAME),
        "scope": SCOPES,
        "state": state,
    })


def finish(cfg, code, code_verifier=None, session=None):
    token = call("POST", TOKEN, session=session, data={
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": cfg.callback_url(NAME),
        "client_id": cfg.linkedin_client_id,
        "client_secret": cfg.linkedin_client_secret,
    })
    # LinkedIn separates scopes with commas in some answers and spaces in others.
    granted = token.get("scope", "").replace(",", " ").split()
    if POST_SCOPE not in granted:
        raise ProviderError("LinkedIn did not allow the hub to post."
                            " Add the \"Share on LinkedIn\" product to the LinkedIn app, then connect again.")
    me = call("GET", f"{API}/userinfo", session=session,
              headers={"Authorization": f"Bearer {token['access_token']}"})
    return [{
        "provider": NAME,
        "account_id": me["sub"],
        "account_name": me.get("name") or "LinkedIn profile",
        "secrets": {"access_token": token["access_token"]},
        "expires_at": int(time.time()) + int(token.get("expires_in", 60 * 86400)),
    }]


def refresh(cfg, conn, session=None):
    """Sign-ins last about 60 days and cannot be renewed without the person."""
    if conn.get("expires_at") and conn["expires_at"] <= time.time():
        raise ProviderError("The LinkedIn sign-in expired. Connect LinkedIn again.")
    return None


def post_text(cfg, conn, text, image_url=None, session=None):
    data = call("POST", f"{API}/ugcPosts", session=session, id_header="X-RestLi-Id",
                headers={"Authorization": f"Bearer {conn['secrets']['access_token']}", **HEADERS},
                json={
                    "author": f"urn:li:person:{conn['account_id']}",
                    "lifecycleState": "PUBLISHED",
                    "specificContent": {"com.linkedin.ugc.ShareContent": {
                        "shareCommentary": {"text": text},
                        "shareMediaCategory": "NONE",
                    }},
                    "visibility": {"com.linkedin.ugc.MemberNetworkVisibility": "PUBLIC"},
                })
    if not data.get("id"):
        raise ProviderError("LinkedIn accepted the post but did not say which post it made."
                            " Check the profile before trying again.")
    return data["id"]
