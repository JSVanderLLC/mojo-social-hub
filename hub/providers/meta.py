"""Meta sign-in, which yields Facebook Page and Instagram connections.

One Facebook sign-in returns every Page the person ticked, each with its own
Page token, plus the Instagram professional account linked to each Page.
Docs: https://developers.facebook.com/docs/pages-api and
      https://developers.facebook.com/docs/instagram-platform/content-publishing
"""
from urllib.parse import urlencode

from .base import ProviderError, call

NAME = "meta"
LABEL = "Facebook and Instagram"
SCOPES = ",".join([
    "pages_show_list", "pages_manage_posts", "pages_read_engagement",
    "pages_read_user_content", "pages_manage_engagement",
    "instagram_basic", "instagram_content_publish", "instagram_manage_comments",
    "business_management",
])


def configured(cfg):
    return bool(cfg.meta_app_id and cfg.meta_app_secret)


def _graph(cfg):
    return f"https://graph.facebook.com/{cfg.meta_graph_version}"


def authorize_url(cfg, state, code_verifier=None):
    return f"https://www.facebook.com/{cfg.meta_graph_version}/dialog/oauth?" + urlencode({
        "client_id": cfg.meta_app_id,
        "redirect_uri": cfg.callback_url(NAME),
        "scope": SCOPES,
        "response_type": "code",
        "state": state,
    })


def finish(cfg, code, code_verifier=None, session=None):
    graph = _graph(cfg)
    short = call("GET", f"{graph}/oauth/access_token", session=session, params={
        "client_id": cfg.meta_app_id,
        "client_secret": cfg.meta_app_secret,
        "redirect_uri": cfg.callback_url(NAME),
        "code": code,
    })
    long = call("GET", f"{graph}/oauth/access_token", session=session, params={
        "grant_type": "fb_exchange_token",
        "client_id": cfg.meta_app_id,
        "client_secret": cfg.meta_app_secret,
        "fb_exchange_token": short["access_token"],
    })
    pages = call("GET", f"{graph}/me/accounts", session=session, params={
        "fields": "id,name,access_token,instagram_business_account{id,username}",
        "access_token": long["access_token"],
    }).get("data", [])
    if not pages:
        raise ProviderError(
            "Meta returned no Facebook Pages. Create a Page, or sign in again and tick the Page"
            " when Facebook asks which Pages to include."
        )
    connections = []
    for page in pages:
        # Page tokens made from a long-lived user token do not expire.
        secrets = {"access_token": page["access_token"]}
        connections.append({
            "provider": "facebook", "account_id": page["id"], "account_name": page["name"],
            "secrets": secrets, "expires_at": None,
        })
        instagram = page.get("instagram_business_account")
        if instagram:
            connections.append({
                "provider": "instagram", "account_id": instagram["id"],
                "account_name": "@" + instagram.get("username", instagram["id"]),
                "secrets": secrets, "expires_at": None,
            })
    return connections


class Facebook:
    NAME = "facebook"
    LABEL = "Facebook Page"
    MAX_CHARS = 5000

    @staticmethod
    def refresh(cfg, conn, session=None):
        return None

    @staticmethod
    def post_text(cfg, conn, text, image_url=None, session=None):
        graph, token = _graph(cfg), conn["secrets"]["access_token"]
        if image_url:
            data = call("POST", f"{graph}/{conn['account_id']}/photos", session=session,
                        data={"url": image_url, "caption": text, "access_token": token})
            return data.get("post_id") or data["id"]
        data = call("POST", f"{graph}/{conn['account_id']}/feed", session=session,
                    data={"message": text, "access_token": token})
        return data["id"]

    @staticmethod
    def list_replies(cfg, conn, remote_id, session=None):
        data = call("GET", f"{_graph(cfg)}/{remote_id}/comments", session=session, params={
            "fields": "id,message,from,created_time",
            "access_token": conn["secrets"]["access_token"],
        })
        return [{
            "id": item["id"],
            "author": (item.get("from") or {}).get("name", "unknown"),
            "text": item.get("message", ""),
            "when": item.get("created_time", ""),
        } for item in data.get("data", [])]


class Instagram:
    NAME = "instagram"
    LABEL = "Instagram"
    MAX_CHARS = 2200

    @staticmethod
    def refresh(cfg, conn, session=None):
        return None

    @staticmethod
    def post_text(cfg, conn, text, image_url=None, session=None):
        if not image_url:
            raise ProviderError(
                "Instagram posts need a picture. Give the public web address of a JPEG image."
            )
        graph, token = _graph(cfg), conn["secrets"]["access_token"]
        container = call("POST", f"{graph}/{conn['account_id']}/media", session=session,
                         data={"image_url": image_url, "caption": text, "access_token": token})
        published = call("POST", f"{graph}/{conn['account_id']}/media_publish", session=session,
                         data={"creation_id": container["id"], "access_token": token})
        return published["id"]

    @staticmethod
    def list_replies(cfg, conn, remote_id, session=None):
        data = call("GET", f"{_graph(cfg)}/{remote_id}/comments", session=session, params={
            "fields": "id,text,username,timestamp",
            "access_token": conn["secrets"]["access_token"],
        })
        return [{
            "id": item["id"],
            "author": "@" + item.get("username", "unknown"),
            "text": item.get("text", ""),
            "when": item.get("timestamp", ""),
        } for item in data.get("data", [])]
