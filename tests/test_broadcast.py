"""One post sent to several profiles, with a result per profile and retry."""
import re
import sqlite3
import time
from html import unescape

from hub.store import OWNER_ID
from tests.conftest import csrf_of

TEXT = "One place to post everywhere."


def connect(app, provider, account_id, name):
    app.extensions["hub_store"].save_connection(
        OWNER_ID, provider, account_id, name,
        {"access_token": f"{provider}-token", "refresh_token": "r"}, int(time.time()) + 30 * 86400)


def three_profiles(app, http):
    connect(app, "x", "42", "@jex")
    connect(app, "facebook", "77", "Jex")
    connect(app, "linkedin", "abc", "Jo")
    http.on("POST", "/2/tweets", {"data": {"id": "x-1"}})
    http.on("POST", "/77/feed", {"id": "fb-1"})
    http.on("POST", "/v2/ugcPosts", {}, headers={"X-RestLi-Id": "li-1"})


def review(client, to, text=TEXT, image_url=""):
    return client.post("/compose", data={"csrf": csrf_of(client, "/hub"), "step": "review",
                                         "text": text, "image_url": image_url, "to": to})


def publish(client, to, text=TEXT, image_url=""):
    html = review(client, to, text, image_url).get_data(as_text=True)
    ticket = re.search(r'name="ticket" value="([^"]+)"', html).group(1)
    data = {"csrf": csrf_of(client, "/hub"), "step": "publish", "text": text,
            "image_url": image_url, "to": to, "ticket": ticket}
    return client.post("/compose", data=data), data


def rows(cfg, query):
    db = sqlite3.connect(cfg.db_path)
    db.row_factory = sqlite3.Row
    return [dict(r) for r in db.execute(query)]


def test_compose_needs_sign_in(client):
    assert client.get("/compose").status_code == 302
    assert client.get("/sent/1").status_code == 302


def test_review_sends_nothing(app, http, signed_in):
    three_profiles(app, http)
    html = review(signed_in, ["x:42", "facebook:77"]).get_data(as_text=True)
    assert "Nothing has been sent yet" in html and "It goes to 2 profiles" in html
    assert http.calls == []


def test_publish_sends_once_to_each_chosen_profile(app, cfg, http, signed_in):
    three_profiles(app, http)
    response, _ = publish(signed_in, ["x:42", "facebook:77", "linkedin:abc"])
    assert response.status_code == 302
    page = signed_in.get(response.headers["Location"]).get_data(as_text=True)
    assert "3 of 3 sent" in page
    assert len(http.find("/2/tweets")) == len(http.find("/77/feed")) == len(http.find("/v2/ugcPosts")) == 1
    sent = rows(cfg, "SELECT provider, status, remote_id, tries FROM deliveries ORDER BY id")
    assert sorted((d["provider"], d["status"], d["remote_id"], d["tries"]) for d in sent) == [
        ("facebook", "sent", "fb-1", 1), ("linkedin", "sent", "li-1", 1), ("x", "sent", "x-1", 1)]
    assert len(rows(cfg, "SELECT * FROM attempts WHERE ok=1")) == 3
    assert len(rows(cfg, "SELECT * FROM posts")) == 3  # replies and the old list keep working


def test_unchosen_profiles_get_nothing(app, http, signed_in):
    three_profiles(app, http)
    publish(signed_in, ["facebook:77"])
    assert len(http.find("/77/feed")) == 1 and not http.find("/2/tweets") and not http.find("ugcPosts")


def test_pressing_publish_twice_sends_once(app, cfg, http, signed_in):
    three_profiles(app, http)
    first, data = publish(signed_in, ["x:42"])
    again = signed_in.post("/compose", data=data)
    assert again.headers["Location"] == first.headers["Location"]
    assert len(http.find("/2/tweets")) == 1
    assert len(rows(cfg, "SELECT * FROM broadcasts")) == 1


def test_one_failure_does_not_stop_the_others_and_retry_sends_only_it(app, cfg, http, signed_in):
    three_profiles(app, http)
    http.on("POST", "/77/feed", {"error": {"message": "Page token expired"}}, status=400)
    response, _ = publish(signed_in, ["x:42", "facebook:77", "linkedin:abc"])
    where = response.headers["Location"]
    page = unescape(signed_in.get(where).get_data(as_text=True))
    assert "2 of 3 sent" in page and "Page token expired" in page
    failed = rows(cfg, "SELECT id FROM deliveries WHERE status='failed'")
    assert len(failed) == 1

    http.on("POST", "/77/feed", {"id": "fb-2"})
    retry = signed_in.post(f"{where}/retry/{failed[0]['id']}", data={"csrf": csrf_of(signed_in, "/hub")})
    assert retry.status_code == 302
    assert "3 of 3 sent" in signed_in.get(where).get_data(as_text=True)
    assert len(http.find("/2/tweets")) == 1 and len(http.find("/v2/ugcPosts")) == 1
    assert len(http.find("/77/feed")) == 2
    tries = rows(cfg, f"SELECT ok FROM attempts WHERE delivery={failed[0]['id']} ORDER BY id")
    assert [t["ok"] for t in tries] == [0, 1]


def test_retry_of_a_sent_delivery_sends_nothing(app, cfg, http, signed_in):
    three_profiles(app, http)
    response, _ = publish(signed_in, ["x:42"])
    delivery = rows(cfg, "SELECT id FROM deliveries")[0]["id"]
    page = signed_in.post(f"{response.headers['Location']}/retry/{delivery}",
                          data={"csrf": csrf_of(signed_in, "/hub")}, follow_redirects=True)
    assert b"Nothing was sent again" in page.data
    assert len(http.find("/2/tweets")) == 1


def test_delivery_stuck_mid_send_needs_a_tick_before_it_is_sent_again(app, cfg, http, signed_in):
    three_profiles(app, http)
    response, _ = publish(signed_in, ["x:42"])
    where = response.headers["Location"]
    db = sqlite3.connect(cfg.db_path)
    db.execute("UPDATE deliveries SET status='sending', remote_id=NULL, updated_at=updated_at-600")
    db.commit()
    assert "may or may not be on X" in signed_in.get(where).get_data(as_text=True)
    delivery = rows(cfg, "SELECT id FROM deliveries")[0]["id"]
    token = csrf_of(signed_in, "/hub")
    signed_in.post(f"{where}/retry/{delivery}", data={"csrf": token})
    assert len(http.find("/2/tweets")) == 1  # no tick, nothing sent
    signed_in.post(f"{where}/retry/{delivery}", data={"csrf": token, "checked": "yes"})
    assert len(http.find("/2/tweets")) == 2
    assert rows(cfg, "SELECT status FROM deliveries")[0]["status"] == "sent"


def test_text_too_long_for_one_network_is_caught_before_anything_is_sent(app, http, signed_in):
    three_profiles(app, http)
    html = unescape(review(signed_in, ["x:42", "facebook:77"], text="a" * 281).get_data(as_text=True))
    assert "X allows 280 characters" in html and "leave @jex out" in html
    assert http.calls == []


def test_instagram_needs_a_picture_and_text_only_networks_skip_it(app, http, signed_in):
    three_profiles(app, http)
    connect(app, "instagram", "900", "@jexgram")
    html = unescape(review(signed_in, ["instagram:900", "x:42"]).get_data(as_text=True))
    assert "Instagram posts need a picture" in html
    http.on("POST", "/900/media", {"id": "container"})
    http.on("POST", "/900/media_publish", {"id": "ig-1"})
    picture = "https://example.test/a.jpg"
    html = review(signed_in, ["instagram:900", "x:42"], image_url=picture).get_data(as_text=True)
    assert "cannot send a picture to X yet" in html
    publish(signed_in, ["instagram:900", "x:42"], image_url=picture)
    assert http.find("/900/media")[0]["data"]["image_url"] == picture
    assert "image" not in str(http.find("/2/tweets")[0].get("json"))


def test_no_profile_chosen_and_unknown_profile(app, http, signed_in):
    three_profiles(app, http)
    assert b"Choose at least one profile" in review(signed_in, []).data
    assert b"Choose at least one profile" in review(signed_in, ["x:999"]).data


def test_removed_profile_fails_cleanly_on_retry(app, cfg, http, signed_in):
    three_profiles(app, http)
    http.on("POST", "/2/tweets", {"title": "Forbidden"}, status=403)
    response, _ = publish(signed_in, ["x:42"])
    app.extensions["hub_store"].delete_connection(OWNER_ID, "x", "42")
    delivery = rows(cfg, "SELECT id FROM deliveries")[0]["id"]
    page = signed_in.post(f"{response.headers['Location']}/retry/{delivery}",
                          data={"csrf": csrf_of(signed_in, "/hub")}, follow_redirects=True)
    assert b"no longer connected" in page.data


def test_another_business_cannot_see_or_retry(app, cfg, http, signed_in):
    three_profiles(app, http)
    response, _ = publish(signed_in, ["x:42"])
    db = sqlite3.connect(cfg.db_path)
    db.execute("UPDATE broadcasts SET owner=2")
    db.execute("UPDATE deliveries SET owner=2, status='failed'")
    db.commit()
    where = response.headers["Location"]
    assert signed_in.get(where).status_code == 404
    assert signed_in.post(f"{where}/retry/1", data={"csrf": csrf_of(signed_in, "/hub")}).status_code == 404
    assert len(http.find("/2/tweets")) == 1


def test_home_offers_the_composer_and_lists_results(app, http, signed_in):
    assert b'big" href="/compose"' not in signed_in.get("/hub").data  # nothing connected: offer to connect
    three_profiles(app, http)
    publish(signed_in, ["x:42", "facebook:77"])
    html = signed_in.get("/hub").get_data(as_text=True)
    assert 'big" href="/compose"' in html and "Sent to 2" in html
