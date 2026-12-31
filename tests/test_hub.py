import re
import sqlite3
import time
from html import escape, unescape
from urllib.parse import parse_qs, urlparse

import pytest

from hub import create_app
from hub.config import Config
from hub.providers import threads, x
from hub.providers.base import ProviderError, call
from tests.conftest import csrf_of


def start_sign_in(client, name):
    """Press Connect and return the state the hub sent to the network."""
    response = client.post(f"/connect/{name}", data={"csrf": csrf_of(client, "/hub")})
    # A page, not a redirect: form-action 'self' would block a redirect after a form post.
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    location = unescape(re.search(r'id="continue" href="([^"]+)"', html).group(1))
    assert f'content="0;url={escape(location)}"' in html
    return location, parse_qs(urlparse(location).query)


def connect_x(client, http):
    http.on("POST", "/2/oauth2/token", {"access_token": "x-access", "refresh_token": "x-refresh", "expires_in": 7200})
    http.on("GET", "/2/users/me", {"data": {"id": "42", "username": "jex"}})
    _, query = start_sign_in(client, "x")
    return client.get(f"/callback/x?code=abc&state={query['state'][0]}")


# ---- access control ---------------------------------------------------

def test_refuses_to_start_without_secrets(tmp_path):
    with pytest.raises(RuntimeError, match="HUB_TOKEN_KEY"):
        create_app(Config.from_env({"HUB_SECRET_KEY": "a", "HUB_ADMIN_PASSWORD": "b"}))


@pytest.mark.parametrize("path", ["/hub", "/post/x/42", "/replies/x/42", "/callback/x?code=1&state=2"])
def test_pages_need_sign_in(client, path):
    response = client.get(path)
    assert response.status_code == 302 and response.headers["Location"].endswith("/login")


def test_wrong_password_is_refused(client):
    response = client.post("/owner", data={"csrf": csrf_of(client, "/owner"), "password": "nope"})
    assert b"Wrong password" in response.data
    assert client.get("/hub").status_code == 302


def test_five_wrong_passwords_lock_sign_in(client):
    token = csrf_of(client, "/owner")
    for _ in range(5):
        client.post("/owner", data={"csrf": token, "password": "nope"})
    response = client.post("/owner", data={"csrf": token, "password": "correct horse"})
    assert b"Too many wrong passwords" in response.data


def test_post_without_csrf_is_refused(signed_in):
    assert signed_in.post("/connect/x", data={}).status_code == 400
    assert signed_in.post("/connect/x", data={"csrf": "guess"}).status_code == 400


def test_security_headers(client):
    headers = client.get("/login").headers
    assert headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in headers["Content-Security-Policy"]


def test_sign_in_survives_another_apps_session_cookie(client):
    """A sibling site's domain-wide "session" cookie must not break the hub."""
    client.set_cookie("session", "someone-elses-cookie", domain="localhost")
    token = csrf_of(client, "/owner")
    response = client.post("/owner", data={"csrf": token, "password": "correct horse"})
    assert response.status_code == 302
    assert any(h.startswith("hub_session=") for h in response.headers.getlist("Set-Cookie"))


# ---- X ------------------------------------------------------------------

def test_x_sign_in_uses_pkce_and_stores_account(signed_in, http, app):
    location, query = start_sign_in(signed_in, "x")
    assert location.startswith("https://x.com/i/oauth2/authorize?")
    assert query["code_challenge_method"] == ["S256"]
    assert query["redirect_uri"] == ["https://hub.example.test/callback/x"]
    assert "tweet.write" in query["scope"][0] and "offline.access" in query["scope"][0]

    http.on("POST", "/2/oauth2/token", {"access_token": "x-access", "refresh_token": "x-refresh", "expires_in": 7200})
    http.on("GET", "/2/users/me", {"data": {"id": "42", "username": "jex"}})
    signed_in.get(f"/callback/x?code=abc&state={query['state'][0]}")

    token_call = http.find("/2/oauth2/token")[0]
    assert token_call["auth"] == ("xid", "xsecret")
    assert x.challenge(token_call["data"]["code_verifier"]) == query["code_challenge"][0]
    conn = app.extensions["hub_store"].get_connection(1, "x", "42")
    assert conn["account_name"] == "@jex" and conn["secrets"]["access_token"] == "x-access"


def test_callback_with_wrong_state_stores_nothing(signed_in, http, app):
    start_sign_in(signed_in, "x")
    response = signed_in.get("/callback/x?code=abc&state=forged", follow_redirects=True)
    assert b"could not be matched" in response.data
    assert http.calls == [] and app.extensions["hub_store"].list_connections(1) == []


def test_callback_state_cannot_be_replayed(signed_in, http):
    response = connect_x(signed_in, http)
    state = parse_qs(urlparse(response.request.url).query)["state"][0]
    before = len(http.calls)
    signed_in.get(f"/callback/x?code=abc&state={state}")
    assert len(http.calls) == before


def test_tokens_are_encrypted_on_disk(signed_in, http, cfg):
    connect_x(signed_in, http)
    raw = sqlite3.connect(cfg.db_path).execute("SELECT secrets FROM connections").fetchone()[0]
    assert b"x-access" not in raw and b"x-refresh" not in raw
    assert b"x-access" not in open(cfg.db_path, "rb").read()


def test_tokens_never_appear_on_pages(signed_in, http):
    connect_x(signed_in, http)
    for path in ["/hub", "/post/x/42"]:
        html = signed_in.get(path).get_data(as_text=True)
        assert "x-access" not in html and "x-refresh" not in html and "xsecret" not in html


def test_post_is_only_published_after_review(signed_in, http, app):
    connect_x(signed_in, http)
    http.on("POST", "/2/tweets", {"data": {"id": "999"}})
    token = csrf_of(signed_in, "/post/x/42")

    review = signed_in.post("/post/x/42", data={"csrf": token, "step": "review", "text": "Hello from Jex"})
    assert b"Nothing has been sent yet" in review.data and b"Hello from Jex" in review.data
    assert http.find("/2/tweets") == []

    signed_in.post("/post/x/42", data={"csrf": token, "step": "publish", "text": "Hello from Jex"})
    sent = http.find("/2/tweets")
    assert len(sent) == 1 and sent[0]["json"] == {"text": "Hello from Jex"}
    assert sent[0]["headers"]["Authorization"] == "Bearer x-access"
    assert app.extensions["hub_store"].list_posts(1)[0]["remote_id"] == "999"


def test_too_long_post_is_not_sent(signed_in, http):
    connect_x(signed_in, http)
    token = csrf_of(signed_in, "/post/x/42")
    response = signed_in.post("/post/x/42", data={"csrf": token, "step": "publish", "text": "a" * 281})
    assert b"allows 280 characters" in response.data and http.find("/2/tweets") == []


def test_expired_x_token_is_renewed_before_posting(signed_in, http, app):
    connect_x(signed_in, http)
    store = app.extensions["hub_store"]
    old = store.get_connection(1, "x", "42")
    store.save_connection(1, "x", "42", "@jex", old["secrets"], int(time.time()) - 5)
    http.on("POST", "/2/oauth2/token", {"access_token": "x-new", "refresh_token": "x-refresh-2", "expires_in": 7200})
    http.on("POST", "/2/tweets", {"data": {"id": "1"}})
    token = csrf_of(signed_in, "/post/x/42")
    signed_in.post("/post/x/42", data={"csrf": token, "step": "publish", "text": "hi"})
    assert http.find("/2/oauth2/token")[-1]["data"] == {"grant_type": "refresh_token", "refresh_token": "x-refresh"}
    assert http.find("/2/tweets")[0]["headers"]["Authorization"] == "Bearer x-new"
    assert store.get_connection(1, "x", "42")["secrets"]["refresh_token"] == "x-refresh-2"


def test_x_mentions_are_listed_and_escaped(signed_in, http):
    connect_x(signed_in, http)
    http.on("GET", "/2/users/42/mentions", {
        "data": [{"id": "7", "author_id": "8", "text": "<script>alert(1)</script> nice", "created_at": "2026-12-31"}],
        "includes": {"users": [{"id": "8", "username": "fan"}]},
    })
    html = signed_in.get("/replies/x/42").get_data(as_text=True)
    assert "@fan" in html and "<script>alert" not in html and "&lt;script&gt;" in html


def test_network_error_is_shown_without_secrets(signed_in, http):
    connect_x(signed_in, http)
    http.on("POST", "/2/tweets", {"title": "Forbidden", "detail": "You are not permitted"}, status=403)
    token = csrf_of(signed_in, "/post/x/42")
    html = signed_in.post("/post/x/42", data={"csrf": token, "step": "publish", "text": "hi"}).get_data(as_text=True)
    assert "You are not permitted" in html and "x-access" not in html


# ---- Threads ------------------------------------------------------------

def connect_threads(client, http):
    http.on("POST", "graph.threads.com/oauth/access_token", {"access_token": "t-short", "user_id": 77})
    http.on("GET", "graph.threads.com/access_token", {"access_token": "t-long", "expires_in": 5183944})
    http.on("GET", "/v1.0/me", {"id": "77", "username": "jexthreads"})
    location, query = start_sign_in(client, "threads")
    client.get(f"/callback/threads?code=abc&state={query['state'][0]}")
    return location, query


def test_threads_sign_in_swaps_for_long_lived_token(signed_in, http, app):
    location, query = connect_threads(signed_in, http)
    assert location.startswith("https://threads.com/oauth/authorize?")
    assert query["scope"][0].startswith("threads_basic,")
    exchange = http.find("graph.threads.com/access_token")[0]
    assert exchange["params"]["grant_type"] == "th_exchange_token"
    assert exchange["params"]["access_token"] == "t-short"
    conn = app.extensions["hub_store"].get_connection(1, "threads", "77")
    assert conn["secrets"] == {"access_token": "t-long"} and conn["account_name"] == "@jexthreads"


def test_threads_publish_is_two_steps(cfg, http):
    http.on("POST", "/77/threads", {"id": "c1"})
    http.on("POST", "/77/threads_publish", {"id": "p1"})
    waits = []
    conn = {"account_id": "77", "secrets": {"access_token": "t-long"}}
    assert threads.post_text(cfg, conn, "hello", session=http, wait=waits.append) == "p1"
    assert [c["url"].rsplit("/", 1)[1] for c in http.calls] == ["threads", "threads_publish"]
    assert http.calls[0]["data"]["media_type"] == "TEXT"
    assert http.calls[1]["data"]["creation_id"] == "c1" and waits == [3]


def test_threads_token_renews_only_near_expiry(cfg, http):
    http.on("GET", "/refresh_access_token", {"access_token": "t-newer", "expires_in": 5183944})
    conn = {"secrets": {"access_token": "t-long"}, "expires_at": int(time.time()) + 30 * 86400}
    assert threads.refresh(cfg, conn, session=http) is None and http.calls == []
    conn["expires_at"] = int(time.time()) + 2 * 86400
    secrets_, _ = threads.refresh(cfg, conn, session=http)
    assert secrets_ == {"access_token": "t-newer"}
    conn["expires_at"] = int(time.time()) - 1
    with pytest.raises(ProviderError, match="Connect Threads again"):
        threads.refresh(cfg, conn, session=http)


# ---- Meta ---------------------------------------------------------------

def connect_meta(client, http, pages):
    http.on("GET", "/oauth/access_token", {"access_token": "user-token"})
    http.on("GET", "/me/accounts", {"data": pages})
    _, query = start_sign_in(client, "meta")
    return client.get(f"/callback/meta?code=abc&state={query['state'][0]}", follow_redirects=True)


PAGE = {"id": "500", "name": "Jex", "access_token": "page-token",
        "instagram_business_account": {"id": "600", "username": "businesswithjex"}}


def test_meta_sign_in_yields_page_and_instagram(signed_in, http, app):
    connect_meta(signed_in, http, [PAGE])
    found = {(c["provider"], c["account_name"]) for c in app.extensions["hub_store"].list_connections(1)}
    assert found == {("facebook", "Jex"), ("instagram", "@businesswithjex")}
    assert http.find("/oauth/access_token")[1]["params"]["grant_type"] == "fb_exchange_token"


def test_meta_sign_in_with_no_pages_explains(signed_in, http, app):
    response = connect_meta(signed_in, http, [])
    assert b"returned no Facebook Pages" in response.data
    assert app.extensions["hub_store"].list_connections(1) == []


def test_instagram_needs_picture_and_publishes_in_two_steps(signed_in, http):
    connect_meta(signed_in, http, [PAGE])
    http.on("POST", "/600/media", {"id": "c9"})
    http.on("POST", "/600/media_publish", {"id": "m9"})
    token = csrf_of(signed_in, "/post/instagram/600")
    refused = signed_in.post("/post/instagram/600", data={"csrf": token, "step": "publish", "text": "hi"})
    assert b"need a picture" in refused.data and http.find("/600/media") == []
    signed_in.post("/post/instagram/600", data={"csrf": token, "step": "publish", "text": "hi",
                                                "image_url": "https://hub.example.test/a.jpg"})
    assert http.find("/600/media")[0]["data"]["image_url"] == "https://hub.example.test/a.jpg"
    assert http.find("/600/media_publish")[0]["data"]["creation_id"] == "c9"


def test_facebook_post_and_comments(signed_in, http):
    connect_meta(signed_in, http, [PAGE])
    http.on("POST", "/500/feed", {"id": "500_1"})
    http.on("GET", "/500_1/comments", {"data": [{"id": "1", "message": "Love it", "from": {"name": "Ana"}}]})
    token = csrf_of(signed_in, "/post/facebook/500")
    signed_in.post("/post/facebook/500", data={"csrf": token, "step": "publish", "text": "Hello"})
    assert http.find("/500/feed")[0]["data"] == {"message": "Hello", "access_token": "page-token"}
    html = signed_in.get("/replies/facebook/500?post=500_1").get_data(as_text=True)
    assert "Ana" in html and "Love it" in html


def test_disconnect_removes_stored_tokens(signed_in, http, app):
    connect_x(signed_in, http)
    signed_in.post("/disconnect/x/42", data={"csrf": csrf_of(signed_in, "/hub")})
    assert app.extensions["hub_store"].get_connection(1, "x", "42") is None


def test_error_text_comes_from_the_response_not_the_request(http):
    http.on("GET", "example.test", {"error": {"message": "Invalid OAuth access token"}}, status=400)
    with pytest.raises(ProviderError) as info:
        call("GET", "https://example.test/x", session=http, params={"access_token": "super-secret"})
    assert "Invalid OAuth" in str(info.value) and "super-secret" not in str(info.value)
