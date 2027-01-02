"""Meta sign-in, which yields Facebook Page and Instagram connections.

One Facebook sign-in returns every Page the person ticked, each with its own
Page token, plus the Instagram professional account linked to each Page.
Docs: https://developers.facebook.com/docs/pages-api and
      https://developers.facebook.com/docs/instagram-platform/content-publishing
"""
from urllib.parse import urlencode

from .base import ProviderError, call, epoch, whole

NAME = "meta"
LABEL = "Facebook and Instagram"
SCOPES = ",".join([
    "pages_show_list", "pages_manage_posts", "pages_read_engagement",
    "pages_read_user_content", "pages_manage_engagement",
    "instagram_basic", "instagram_content_publish", "instagram_manage_comments",
    "business_management",
])


# Reading results needs two more permissions. They must be added to the Meta app before
# the hub asks for them, or Facebook refuses the whole sign-in, so META_INSIGHTS turns it on.
INSIGHT_SCOPES = "instagram_manage_insights,read_insights"
RESULTS_PAGE = 25


def configured(cfg):
    return bool(cfg.meta_app_id and cfg.meta_app_secret)


def _graph(cfg):
    return f"https://graph.facebook.com/{cfg.meta_graph_version}"


def authorize_url(cfg, state, code_verifier=None):
    return f"https://www.facebook.com/{cfg.meta_graph_version}/dialog/oauth?" + urlencode({
        "client_id": cfg.meta_app_id,
        "redirect_uri": cfg.callback_url(NAME),
        "scope": SCOPES + ("," + INSIGHT_SCOPES if cfg.meta_insights else ""),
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

    # Views and unique viewers replaced the impression metrics Meta removed in 2026.
    INSIGHTS = (("views", "post_media_view"), ("viewers", "post_total_media_view_unique"),
                ("clicks", "post_clicks"))

    @classmethod
    def read_results(cls, cfg, conn, since, session=None):
        """The Page's posts since a time, with their numbers. Returns (posts, note).

        Reactions, comments and shares come with the post. Views and clicks need the
        read_insights permission, and Meta gives them only to Pages with 100 or more likes.
        """
        graph, token = _graph(cfg), conn["secrets"]["access_token"]
        data = call("GET", f"{graph}/{conn['account_id']}/posts", session=session, params={
            "fields": "id,message,created_time,shares,reactions.summary(total_count).limit(0),"
                      "comments.summary(total_count).limit(0)",
            "since": since, "limit": RESULTS_PAGE, "access_token": token})
        posts, note = [], ""
        for item in data.get("data", []):
            numbers = {
                "reactions": whole(((item.get("reactions") or {}).get("summary") or {}).get("total_count")),
                "comments": whole(((item.get("comments") or {}).get("summary") or {}).get("total_count")),
                "shares": whole((item.get("shares") or {}).get("count", 0)),
            }
            if not note:
                try:
                    numbers.update(_insights(graph, item["id"], token, cls.INSIGHTS, session))
                except ProviderError as exc:
                    note = f"Facebook gave reactions, comments and shares only. {exc}"
            posts.append({"remote_id": item["id"], "text": item.get("message", ""), "kind": "post",
                          "posted_at": epoch(item.get("created_time")),
                          "numbers": {k: v for k, v in numbers.items() if v is not None}})
        return posts, note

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

    SHARED = (("views", "views"), ("reach", "reach"), ("saves", "saved"), ("shares", "shares"))
    INSIGHTS = {
        "post": SHARED + (("follows", "follows"), ("profile_visits", "profile_visits")),
        "reel": SHARED + (("avg_watch_ms", "ig_reels_avg_watch_time"),),
    }

    @classmethod
    def read_results(cls, cfg, conn, since, session=None):
        """The account's posts and Reels since a time, with their numbers. Returns (posts, note).

        Likes and comments come with the post. The rest needs instagram_manage_insights.
        Albums have no insights, and numbers can lag 48 hours.
        Docs: https://developers.facebook.com/docs/instagram-platform/reference/instagram-media/insights
        """
        graph, token = _graph(cfg), conn["secrets"]["access_token"]
        data = call("GET", f"{graph}/{conn['account_id']}/media", session=session, params={
            "fields": "id,caption,timestamp,media_type,media_product_type,like_count,comments_count",
            "since": since, "limit": RESULTS_PAGE, "access_token": token})
        posts, note = [], ""
        for item in data.get("data", []):
            kind = {"REELS": "reel", "STORY": "story"}.get(item.get("media_product_type"), "post")
            if item.get("media_type") == "CAROUSEL_ALBUM":
                kind = "album"
            numbers = {"likes": whole(item.get("like_count")), "comments": whole(item.get("comments_count"))}
            if not note and kind in cls.INSIGHTS:
                try:
                    numbers.update(_insights(graph, item["id"], token, cls.INSIGHTS[kind], session))
                except ProviderError as exc:
                    note = f"Instagram gave likes and comments only. {exc}"
            posts.append({"remote_id": item["id"], "text": item.get("caption", ""), "kind": kind,
                          "posted_at": epoch(item.get("timestamp")),
                          "numbers": {k: v for k, v in numbers.items() if v is not None}})
        return posts, note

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


def _insights(graph, remote_id, token, wanted, session):
    """Read named insight metrics for one post. Returns our name for each to its number."""
    data = call("GET", f"{graph}/{remote_id}/insights", session=session, params={
        "metric": ",".join(metric for _, metric in wanted), "access_token": token})
    found = {}
    for row in data.get("data", []):
        value = (row.get("total_value") or {}).get("value")
        if value is None and row.get("values"):
            value = row["values"][-1].get("value")
        found[row.get("name")] = whole(value)
    return {name: found[metric] for name, metric in wanted if found.get(metric) is not None}
