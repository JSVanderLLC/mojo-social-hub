"""Reading each post's numbers back from Instagram, Facebook and X."""
import sqlite3
import time

from hub.providers import meta
from hub.store import OWNER_ID
from tests.conftest import csrf_of
from tests.test_accounts import customer  # noqa: F401  (a fixture)
from tests.test_assistant import connect_assistant, tool

NOW = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() - 3600))


def connect(app, provider, account_id, name, owner=OWNER_ID):
    app.extensions["hub_store"].save_connection(
        owner, provider, account_id, name, {"access_token": "t", "refresh_token": "r"},
        int(time.time()) + 30 * 86400)


def x_post(ident, views, text="Hello from X"):
    return {"id": ident, "text": text, "created_at": NOW,
            "public_metrics": {"impression_count": views, "like_count": 3, "reply_count": 1,
                               "retweet_count": 0, "quote_count": 0, "bookmark_count": 2},
            "non_public_metrics": {"impression_count": views, "url_link_clicks": 4, "user_profile_clicks": 1}}


def networks(app, http):
    connect(app, "x", "42", "@jex")
    connect(app, "facebook", "77", "Jex")
    connect(app, "instagram", "900", "@jexgram")
    http.on("GET", "/users/42/tweets", {"data": [x_post("1", 100), x_post("2", 300), x_post("3", 50)]})
    http.on("GET", "/77/posts", {"data": [{
        "id": "77_1", "message": "Hello from the Page", "created_time": "2027-01-01T10:00:00+0000",
        "shares": {"count": 2}, "reactions": {"summary": {"total_count": 5}},
        "comments": {"summary": {"total_count": 1}}}]})
    http.on("GET", "/77_1/insights", {"data": [
        {"name": "post_media_view", "values": [{"value": 40}]},
        {"name": "post_total_media_view_unique", "values": [{"value": 31}]},
        {"name": "post_clicks", "values": [{"value": 6}]}]})
    http.on("GET", "/900/media", {"data": [
        {"id": "ig1", "caption": "A picture", "timestamp": "2027-01-01T10:00:00+0000",
         "media_type": "IMAGE", "media_product_type": "FEED", "like_count": 9, "comments_count": 2},
        {"id": "ig2", "caption": "A reel", "timestamp": "2027-01-01T11:00:00+0000",
         "media_type": "VIDEO", "media_product_type": "REELS", "like_count": 20, "comments_count": 0},
        {"id": "ig3", "caption": "An album", "timestamp": "2027-01-01T12:00:00+0000",
         "media_type": "CAROUSEL_ALBUM", "media_product_type": "FEED", "like_count": 1, "comments_count": 0}]})
    http.on("GET", "/ig1/insights", {"data": [
        {"name": "views", "total_value": {"value": 210}}, {"name": "reach", "total_value": {"value": 150}},
        {"name": "saved", "total_value": {"value": 7}}, {"name": "shares", "total_value": {"value": 3}},
        {"name": "follows", "total_value": {"value": 1}}, {"name": "profile_visits", "total_value": {"value": 12}}]})
    http.on("GET", "/ig2/insights", {"data": [
        {"name": "views", "total_value": {"value": 900}},
        {"name": "ig_reels_avg_watch_time", "total_value": {"value": 4200}}]})


def saved(app):
    return {p["remote_id"]: p for p in app.extensions["hub_store"].list_results(OWNER_ID)}


def test_the_daily_read_saves_every_networks_numbers(app, http, signed_in):
    networks(app, http)
    assert app.extensions["hub_collect_due"]() == 3
    posts = saved(app)
    assert posts["2"]["numbers"] == {"views": 300, "likes": 3, "replies": 1, "reposts": 0, "quotes": 0,
                                     "bookmarks": 2, "link_clicks": 4, "profile_clicks": 1}
    assert posts["77_1"]["numbers"] == {"reactions": 5, "comments": 1, "shares": 2,
                                        "views": 40, "viewers": 31, "clicks": 6}
    assert posts["ig1"]["numbers"]["saves"] == 7 and posts["ig1"]["numbers"]["profile_visits"] == 12
    assert posts["ig2"]["kind"] == "reel" and posts["ig2"]["numbers"]["avg_watch_ms"] == 4200
    assert posts["ig3"]["kind"] == "album" and posts["ig3"]["numbers"] == {"likes": 1, "comments": 0}
    assert http.find("/ig3/insights") == []  # albums have no insights
    html = signed_in.get("/hub/insights").get_data(as_text=True)
    assert "<b>7</b><span>Posts measured" in html and "<strong>300</strong> views" in html
    assert "4.2</strong> seconds watched" in html and "3.0&times; your usual" in html  # 300 against a usual of 100


def test_x_is_asked_once_a_day_and_never_for_replies(app, http, signed_in):
    networks(app, http)
    run = app.extensions["hub_collect_due"]
    assert run() == 3 and run() == 0
    asked = http.find("/users/42/tweets")
    assert len(asked) == 1 and asked[0]["params"]["exclude"] == "retweets,replies"
    # pressing the button does not pay X twice in a day, and leaves fresh profiles alone
    signed_in.post("/hub/insights/check", data={"csrf": csrf_of(signed_in, "/hub")})
    assert len(http.find("/users/42/tweets")) == 1 and len(http.find("/900/media")) == 1


def test_a_days_numbers_are_kept_when_the_next_day_changes_them(app, http):
    networks(app, http)
    store = app.extensions["hub_store"]
    store.save_results(OWNER_ID, "x", "42", [{"remote_id": "1", "text": "t", "numbers": {"views": 5}}],
                       now=int(time.time()) - 90000)
    app.extensions["hub_collect_due"]()
    days = store.result_days(OWNER_ID, "x", "42", "1")
    assert [d["numbers"]["views"] for d in days] == [5, 100]


def test_missing_permission_keeps_the_basic_numbers_and_says_why(app, http, signed_in):
    networks(app, http)
    http.on("GET", "/ig1/insights", {"error": {"message": "(#10) Application does not have permission"}}, status=400)
    http.on("GET", "/77_1/insights", {"error": {"message": "(#100) needs 100 likes"}}, status=400)
    app.extensions["hub_collect_due"]()
    posts = saved(app)
    assert posts["ig1"]["numbers"] == {"likes": 9, "comments": 2}
    assert posts["77_1"]["numbers"] == {"reactions": 5, "comments": 1, "shares": 2}
    assert len(http.find("/insights")) == 2  # one refusal per profile is enough; no retry per post
    html = signed_in.get("/hub/insights").get_data(as_text=True)
    assert "Instagram gave likes and comments only" in html and "needs 100 likes" in html


def test_x_falls_back_to_public_numbers(app, http):
    connect(app, "x", "42", "@jex")
    public = {"data": [{"id": "1", "text": "t", "created_at": NOW, "public_metrics": {"impression_count": 8}}]}

    class Picky:
        calls = []

        def request(self, method, url, timeout=None, **kwargs):
            self.calls.append(kwargs["params"]["tweet.fields"])
            refused = "non_public_metrics" in kwargs["params"]["tweet.fields"]
            return type("R", (), {"status_code": 403 if refused else 200, "headers": {},
                                  "json": lambda self: {"detail": "Not allowed"} if refused else public})()

    from hub.providers import x
    posts, note = x.read_results(None, {"account_id": "42", "secrets": {"access_token": "t"}}, 0, session=Picky())
    assert posts[0]["numbers"] == {"views": 8} and "public numbers only" in note and len(Picky.calls) == 2


def test_a_network_that_fails_is_noted_and_not_retried_until_tomorrow(app, http, signed_in):
    connect(app, "x", "42", "@jex")
    http.on("GET", "/users/42/tweets", {"detail": "Too many requests"}, status=429)
    run = app.extensions["hub_collect_due"]
    assert run() == 1 and run() == 0
    assert "Could not read results" in signed_in.get("/hub/insights").get_data(as_text=True)


def test_labels_are_saved_tidy_and_only_on_your_own_posts(app, http, signed_in, customer):
    networks(app, http)
    app.extensions["hub_collect_due"]()
    token = csrf_of(signed_in, "/hub")
    signed_in.post("/hub/insights/label/x/42/2", data={"csrf": token, "labels": " Tip,  VIDEO , tip,"})
    assert saved(app)["2"]["labels"] == "tip, video"
    assert signed_in.post("/hub/insights/label/x/42/nope", data={"csrf": token, "labels": "a"}).status_code == 404
    other = customer.post("/hub/insights/label/x/42/2", data={"csrf": csrf_of(customer, "/hub"), "labels": "mine"})
    assert other.status_code == 404 and saved(app)["2"]["labels"] == "tip, video"
    assert "Hello from X" not in customer.get("/hub/insights").get_data(as_text=True)


def test_the_assistant_reads_results_and_labels_posts(app, http, signed_in):
    networks(app, http)
    app.extensions["hub_collect_due"]()
    token = connect_assistant(signed_in)["access_token"]
    posts = tool(signed_in, token, "post_results")["structuredContent"]["posts"]
    best = next(p for p in posts if p["post_id"] == "2")
    assert best["profile"] == "x:42" and best["numbers"]["views"] == 300 and best["views_against_usual"] == 3.0
    done = tool(signed_in, token, "label_post", profile="x:42", post_id="2", labels=["Tip", "no music"])
    assert done["structuredContent"]["labels"] == ["tip", "no music"]
    assert tool(signed_in, token, "label_post", profile="x:42", post_id="zz", labels=[])["isError"]
    assert len(http.find("/users/42/tweets")) == 1  # reading results from chat costs nothing at X


def test_removing_a_profile_keeps_its_saved_numbers(app, http, signed_in):
    networks(app, http)
    app.extensions["hub_collect_due"]()
    signed_in.post("/disconnect/x/42", data={"csrf": csrf_of(signed_in, "/hub")})
    assert "2" in saved(app) and app.extensions["hub_collect_due"]() == 0


def test_insight_permissions_are_only_asked_for_when_switched_on(cfg):
    import dataclasses
    assert "read_insights" not in meta.authorize_url(cfg, "s")
    on = meta.authorize_url(dataclasses.replace(cfg, meta_insights=True), "s")
    assert "instagram_manage_insights" in on and "read_insights" in on


def test_deleting_an_account_removes_its_results(app, cfg, http, signed_in, customer):
    store = app.extensions["hub_store"]
    other = [r[0] for r in sqlite3.connect(cfg.db_path).execute("SELECT id FROM accounts WHERE id != 1")][0]
    store.save_results(other, "x", "9", [{"remote_id": "1", "text": "t", "numbers": {"views": 1}}])
    store.delete_account(other)
    db = sqlite3.connect(cfg.db_path)
    assert [db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("results", "result_days", "result_checks")] == [0, 0, 0]
