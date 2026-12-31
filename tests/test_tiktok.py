import io
import re
import time

import pytest

from hub.providers import tiktok
from hub.providers.base import ProviderError
from tests.conftest import csrf_of
from tests.test_hub import start_sign_in

OK = {"code": "ok", "message": "", "log_id": "1"}
TOKEN = {"access_token": "k-access", "refresh_token": "k-refresh", "expires_in": 86400,
         "open_id": "o1", "scope": "user.info.basic,video.upload"}


def connect(client, http, token=TOKEN):
    http.on("POST", "/v2/oauth/token/", token)
    http.on("GET", "/v2/user/info/", {"data": {"user": {"open_id": "o1", "display_name": "Jex"}}, "error": OK})
    location, query = start_sign_in(client, "tiktok")
    page = client.get(f"/callback/tiktok?code=abc&state={query['state'][0]}", follow_redirects=True)
    return location, query, page


def send(client, name="clip.mp4", body=b"video-bytes"):
    return client.post("/tiktok/o1", data={"csrf": csrf_of(client, "/tiktok/o1"),
                                           "video": (io.BytesIO(body), name)}, follow_redirects=True)


def accept_uploads(http):
    http.on("POST", "/inbox/video/init/", {
        "data": {"publish_id": "v_inbox~1", "upload_url": "https://upload.example.test/u?id=1"}, "error": OK})
    http.on("PUT", "upload.example.test", {}, status=201)


def test_sign_in_asks_only_for_name_and_uploads(signed_in, http, app):
    location, query, _ = connect(signed_in, http)
    assert location.startswith("https://www.tiktok.com/v2/auth/authorize/?")
    assert query["client_key"] == ["kid"] and query["scope"] == ["user.info.basic,video.upload"]
    assert query["redirect_uri"] == ["https://hub.example.test/callback/tiktok"]
    conn = app.extensions["hub_store"].get_connection(1, "tiktok", "o1")
    assert conn["account_name"] == "Jex"
    assert conn["secrets"] == {"access_token": "k-access", "refresh_token": "k-refresh"}


def test_sign_in_without_upload_permission_is_refused(signed_in, http, app):
    _, _, page = connect(signed_in, http, {**TOKEN, "scope": "user.info.basic"})
    assert b"leave the upload permission on" in page.data
    assert app.extensions["hub_store"].list_connections(1) == []


def test_video_goes_to_the_inbox_as_one_piece(signed_in, http, app):
    connect(signed_in, http)
    accept_uploads(http)
    assert b"Sent to TikTok" in send(signed_in).data
    init = http.find("/inbox/video/init/")[0]
    assert init["json"]["source_info"] == {"source": "FILE_UPLOAD", "video_size": 11,
                                           "chunk_size": 11, "total_chunk_count": 1}
    put = http.find("upload.example.test")[0]
    assert put["headers"] == {"Content-Type": "video/mp4", "Content-Length": "11",
                              "Content-Range": "bytes 0-10/11"}
    assert app.extensions["hub_store"].list_posts(1)[0]["remote_id"] == "v_inbox~1"


def test_larger_video_than_the_normal_form_limit_is_accepted(signed_in, http):
    connect(signed_in, http)
    accept_uploads(http)
    assert b"Sent to TikTok" in send(signed_in, body=b"x" * 1_000_000).data


def test_large_body_without_sign_in_is_refused(client):
    response = client.post("/tiktok/o1", data={"csrf": csrf_of(client),
                                               "video": (io.BytesIO(b"x" * 1_000_000), "a.mp4")})
    assert response.status_code == 413


@pytest.mark.parametrize("name,body,message", [
    ("notes.txt", b"hi", b"MP4, MOV or WebM videos"), ("a.mp4", b"", b"file is empty")])
def test_unusable_files_are_not_sent(signed_in, http, name, body, message):
    connect(signed_in, http)
    assert message in send(signed_in, name, body).data
    assert http.find("/inbox/") == []


def test_refusal_is_shown_and_not_recorded(signed_in, http, app):
    connect(signed_in, http)
    http.on("POST", "/inbox/video/init/", {"data": {}, "error": {
        "code": "spam_risk_too_many_pending_share", "message": "Too many pending drafts"}}, status=403)
    assert b"Too many pending drafts" in send(signed_in).data
    assert app.extensions["hub_store"].list_posts(1) == []


@pytest.mark.parametrize("data,words", [
    ({"status": "SEND_TO_USER_INBOX"}, "in your TikTok inbox"),
    ({"status": "FAILED", "fail_reason": "frame_rate_check_failed"}, "frame_rate_check_failed")])
def test_status_from_the_home_page(signed_in, http, data, words):
    connect(signed_in, http)
    accept_uploads(http)
    home = send(signed_in).get_data(as_text=True)
    http.on("POST", "/status/fetch/", {"data": data, "error": OK})
    link = re.search(r'href="(/tiktok/o1/status[^"]+)"', home).group(1)
    assert words in signed_in.get(link, follow_redirects=True).get_data(as_text=True)
    assert http.find("/status/fetch/")[0]["json"] == {"publish_id": "v_inbox~1"}


def test_text_and_reply_pages_do_not_apply(signed_in, http):
    connect(signed_in, http)
    assert signed_in.get("/post/tiktok/o1").headers["Location"].endswith("/tiktok/o1")
    assert signed_in.get("/replies/tiktok/o1?post=1").status_code == 404


def test_renewal_keeps_the_new_refresh_token(cfg, http):
    http.on("POST", "/v2/oauth/token/", {**TOKEN, "access_token": "k2", "refresh_token": "r2"})
    conn = {"secrets": {"access_token": "k-access", "refresh_token": "k-refresh"}, "expires_at": int(time.time()) - 1}
    assert tiktok.refresh(cfg, conn, session=http)[0] == {"access_token": "k2", "refresh_token": "r2"}
    http.on("POST", "/v2/oauth/token/", {"error": "invalid_grant", "error_description": "Refresh token expired"})
    with pytest.raises(ProviderError, match="Refresh token expired"):
        tiktok.refresh(cfg, conn, session=http)
