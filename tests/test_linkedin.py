import time

import pytest

from hub.providers import linkedin
from hub.providers.base import ProviderError
from tests.conftest import csrf_of
from tests.test_hub import start_sign_in

TOKEN = {"access_token": "l-access", "expires_in": 5184000, "scope": "openid,profile,w_member_social"}


def connect(client, http, token=TOKEN, sub="abc123", name="Mojo Example"):
    http.on("POST", "/oauth/v2/accessToken", token)
    http.on("GET", "/v2/userinfo", {"sub": sub, "name": name})
    location, query = start_sign_in(client, "linkedin")
    page = client.get(f"/callback/linkedin?code=abc&state={query['state'][0]}", follow_redirects=True)
    return location, query, page


def publish(client, text="Hello from the hub"):
    path = "/post/linkedin/abc123"
    return client.post(path, data={"csrf": csrf_of(client, path), "text": text, "step": "publish",
                                   "image_url": "https://example.test/a.jpg"}, follow_redirects=True)


def test_sign_in_asks_to_post_and_stores_the_profile(signed_in, http, app):
    location, query, page = connect(signed_in, http)
    assert location.startswith("https://www.linkedin.com/oauth/v2/authorization?")
    assert query["scope"] == ["openid profile w_member_social"]
    assert query["redirect_uri"] == ["https://hub.example.test/callback/linkedin"]
    sent = http.find("/oauth/v2/accessToken")[0]["data"]
    assert sent["client_id"] == "lid" and sent["client_secret"] == "lsecret"
    conn = app.extensions["hub_store"].get_connection(1, "linkedin", "abc123")
    assert conn["account_name"] == "Mojo Example" and conn["secrets"] == {"access_token": "l-access"}
    assert conn["expires_at"] > time.time() + 59 * 86400
    html = page.get_data(as_text=True)
    assert "Connected: Mojo Example." in html and "l-access" not in html


def test_sign_in_without_post_permission_is_refused(signed_in, http, app):
    _, _, page = connect(signed_in, http, token={**TOKEN, "scope": "openid profile"})
    assert "Share on LinkedIn" in page.get_data(as_text=True)
    assert app.extensions["hub_store"].list_connections(1) == []


def test_two_profiles_stay_separate(signed_in, http, app):
    connect(signed_in, http)
    connect(signed_in, http, token={**TOKEN, "access_token": "l-second"}, sub="def456", name="Second Person")
    store = app.extensions["hub_store"]
    assert store.get_connection(1, "linkedin", "abc123")["secrets"]["access_token"] == "l-access"
    assert store.get_connection(1, "linkedin", "def456")["secrets"]["access_token"] == "l-second"


def test_post_goes_to_the_profile_as_public_text(signed_in, http, app):
    connect(signed_in, http)
    http.on("POST", "/v2/ugcPosts", {}, status=201, headers={"X-RestLi-Id": "urn:li:share:77"})
    page = publish(signed_in)
    assert "Published to LinkedIn as Mojo Example." in page.get_data(as_text=True)
    sent = http.find("/v2/ugcPosts")[0]
    assert sent["headers"]["Authorization"] == "Bearer l-access"
    assert sent["headers"]["X-Restli-Protocol-Version"] == "2.0.0"
    body = sent["json"]
    assert body["author"] == "urn:li:person:abc123" and body["lifecycleState"] == "PUBLISHED"
    share = body["specificContent"]["com.linkedin.ugc.ShareContent"]
    # The picture address is dropped: the hub sends LinkedIn text only for now.
    assert share == {"shareCommentary": {"text": "Hello from the hub"}, "shareMediaCategory": "NONE"}
    assert body["visibility"] == {"com.linkedin.ugc.MemberNetworkVisibility": "PUBLIC"}
    posts = app.extensions["hub_store"].list_posts(1)
    assert [p["remote_id"] for p in posts] == ["urn:li:share:77"]


def test_post_id_in_the_answer_body_is_used_too(cfg, http):
    http.on("POST", "/v2/ugcPosts", {"id": "urn:li:share:88"}, status=201)
    conn = {"account_id": "abc123", "secrets": {"access_token": "t"}}
    assert linkedin.post_text(cfg, conn, "hi", session=http) == "urn:li:share:88"


def test_post_without_an_id_is_not_recorded_as_sent(signed_in, http, app):
    connect(signed_in, http)
    http.on("POST", "/v2/ugcPosts", {}, status=201)
    assert "Check the profile before trying again" in publish(signed_in).get_data(as_text=True)
    assert app.extensions["hub_store"].list_posts(1) == []


def test_refusal_is_shown_in_linkedins_words(signed_in, http, app):
    connect(signed_in, http)
    http.on("POST", "/v2/ugcPosts", {"message": "Content is a duplicate", "status": 422}, status=422)
    assert "api.linkedin.com said: Content is a duplicate" in publish(signed_in).get_data(as_text=True)
    assert app.extensions["hub_store"].list_posts(1) == []


def test_expired_sign_in_asks_to_connect_again(cfg, http):
    fresh = {"expires_at": int(time.time()) + 3600, "secrets": {"access_token": "t"}}
    assert linkedin.refresh(cfg, fresh, session=http) is None
    with pytest.raises(ProviderError, match="Connect LinkedIn again"):
        linkedin.refresh(cfg, {**fresh, "expires_at": int(time.time()) - 1}, session=http)
    assert http.calls == []


def test_no_picture_field_and_no_reply_page(signed_in, http):
    connect(signed_in, http)
    assert 'name="image_url"' not in signed_in.get("/post/linkedin/abc123").get_data(as_text=True)
    assert signed_in.get("/replies/linkedin/abc123?post=urn:li:share:77").status_code == 404
    http.on("POST", "/v2/ugcPosts", {"id": "urn:li:share:77"}, status=201)
    assert "Read replies" not in publish(signed_in).get_data(as_text=True)
