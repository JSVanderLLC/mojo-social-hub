"""Posts that go out later by themselves, and a different caption per profile."""
import re
import sqlite3
import time
from datetime import datetime, timedelta
from html import unescape
from zoneinfo import ZoneInfo

from hub.store import OWNER_ID
from tests.conftest import csrf_of
from tests.test_assistant import connect_assistant, tool

ZONE = ZoneInfo("America/New_York")


def later(hours=2):
    return (datetime.now(ZONE) + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M")


def profiles(app, http):
    store = app.extensions["hub_store"]
    far = int(time.time()) + 30 * 86400
    store.save_connection(OWNER_ID, "x", "42", "@jex", {"access_token": "t", "refresh_token": "r"}, far)
    store.save_connection(OWNER_ID, "facebook", "77", "Jex", {"access_token": "t"}, None)
    http.on("POST", "/2/tweets", {"data": {"id": "x-1"}})
    http.on("POST", "/77/feed", {"id": "fb-1"})


def submit(client, step, when="", ticket="", **captions):
    data = {"csrf": csrf_of(client, "/hub"), "step": step, "text": "Main words", "image_url": "",
            "to": ["x:42", "facebook:77"], "when": when, "ticket": ticket}
    data.update({f"caption:{key}": value for key, value in captions.items()})
    return client.post("/compose", data=data)


def schedule(client, when, **captions):
    html = submit(client, "review", when, **captions).get_data(as_text=True)
    ticket = re.search(r'name="ticket" value="([^"]+)"', html).group(1)
    return submit(client, "publish", when, ticket, **captions), html


def make_due(cfg, seconds_ago=5):
    db = sqlite3.connect(cfg.db_path)
    db.execute("UPDATE broadcasts SET send_at=?", (int(time.time()) - seconds_ago,))
    db.commit()


def statuses(cfg):
    db = sqlite3.connect(cfg.db_path)
    return [row[0] for row in db.execute("SELECT status FROM deliveries ORDER BY id")]


def test_scheduling_sends_nothing_until_the_time_comes(app, cfg, http, signed_in):
    profiles(app, http)
    response, review = schedule(signed_in, later())
    assert "Schedule</button>" in review and "Eastern" not in review  # the button names what it does
    page = signed_in.get(response.headers["Location"]).get_data(as_text=True)
    assert "Scheduled for" in page and "sends it by itself" in page
    assert app.extensions["hub_send_due"]() == 0
    assert http.calls == [] and statuses(cfg) == ["pending", "pending"]
    assert "Scheduled for" in signed_in.get("/hub").get_data(as_text=True)

    make_due(cfg)
    assert app.extensions["hub_send_due"]() == 2
    assert len(http.find("/2/tweets")) == len(http.find("/77/feed")) == 1
    assert statuses(cfg) == ["sent", "sent"]
    assert app.extensions["hub_send_due"]() == 0  # a second look sends nothing more
    assert len(http.find("/2/tweets")) == 1


def test_time_is_read_in_the_hubs_zone(app, cfg, http, signed_in):
    profiles(app, http)
    when = later(3)
    schedule(signed_in, when)
    stored = sqlite3.connect(cfg.db_path).execute("SELECT send_at FROM broadcasts").fetchone()[0]
    assert stored == int(datetime.fromisoformat(when).replace(tzinfo=ZONE).timestamp())


def test_past_or_unreadable_times_are_refused(app, http, signed_in):
    profiles(app, http)
    past = (datetime.now(ZONE) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M")
    assert b"at least a minute from now" in submit(signed_in, "review", past).data
    assert b"could not be read" in submit(signed_in, "review", "next tuesday").data
    assert b"within the next year" in submit(signed_in, "review", "2099-01-01T09:00").data
    assert http.calls == []


def test_a_scheduled_post_can_be_cancelled_or_sent_early(app, cfg, http, signed_in):
    profiles(app, http)
    response, _ = schedule(signed_in, later())
    where = response.headers["Location"]
    signed_in.post(f"{where}/discard", data={"csrf": csrf_of(signed_in, "/hub")})
    make_due(cfg)
    assert app.extensions["hub_send_due"]() == 0 and http.calls == []

    response, _ = schedule(signed_in, later())
    where = response.headers["Location"]
    signed_in.post(f"{where}/publish", data={"csrf": csrf_of(signed_in, "/hub")})
    assert statuses(cfg) == ["sent", "sent"]
    make_due(cfg)
    assert app.extensions["hub_send_due"]() == 0  # already sent, so the schedule does nothing
    assert len(http.find("/2/tweets")) == 1


def test_a_post_missed_by_more_than_an_hour_is_not_sent_late(app, cfg, http, signed_in):
    profiles(app, http)
    response, _ = schedule(signed_in, later())
    make_due(cfg, seconds_ago=2 * 3600)
    app.extensions["hub_send_due"]()
    assert http.calls == [] and statuses(cfg) == ["failed", "failed"]
    page = unescape(signed_in.get(response.headers["Location"]).get_data(as_text=True))
    assert "was not running at the scheduled time" in page and "Try again" in page


def test_one_failure_at_send_time_leaves_the_other_sent_and_is_not_retried_by_itself(app, cfg, http, signed_in):
    profiles(app, http)
    http.on("POST", "/77/feed", {"error": {"message": "Page token expired"}}, status=400)
    schedule(signed_in, later())
    make_due(cfg)
    app.extensions["hub_send_due"]()
    assert sorted(statuses(cfg)) == ["failed", "sent"]
    app.extensions["hub_send_due"]()
    assert len(http.find("/77/feed")) == 1


def test_each_profile_can_have_its_own_caption(app, cfg, http, signed_in):
    profiles(app, http)
    response, review = schedule(signed_in, "", **{"x:42": "Short for X"})
    assert "With its own caption" in review and "Short for X" in review
    assert http.find("/2/tweets")[0]["json"]["text"] == "Short for X"
    assert http.find("/77/feed")[0]["data"]["message"] == "Main words"
    assert "Short for X" in signed_in.get(response.headers["Location"]).get_data(as_text=True)


def test_a_caption_is_checked_against_its_own_networks_limit(app, http, signed_in):
    profiles(app, http)
    html = unescape(submit(signed_in, "review", "", **{"x:42": "a" * 281}).get_data(as_text=True))
    assert "X allows 280 characters" in html
    assert http.calls == []


def test_older_database_gains_the_new_columns(cfg, http):
    from hub import create_app
    db = sqlite3.connect(cfg.db_path)
    db.executescript("""
        CREATE TABLE broadcasts (id INTEGER PRIMARY KEY AUTOINCREMENT, owner INTEGER NOT NULL,
            ticket TEXT NOT NULL UNIQUE, text TEXT NOT NULL, image_url TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL);
        CREATE TABLE deliveries (id INTEGER PRIMARY KEY AUTOINCREMENT, broadcast INTEGER NOT NULL,
            owner INTEGER NOT NULL, provider TEXT NOT NULL, account_id TEXT NOT NULL,
            account_name TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', remote_id TEXT,
            error TEXT, tries INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
        INSERT INTO broadcasts (owner, ticket, text, created_at) VALUES (1, 't', 'old post', 1);
    """)
    db.commit()
    create_app(cfg, http=http)
    create_app(cfg, http=http)  # starting twice is harmless
    assert "send_at" in [r[1] for r in db.execute("PRAGMA table_info(broadcasts)")]
    assert "text" in [r[1] for r in db.execute("PRAGMA table_info(deliveries)")]
    assert db.execute("SELECT text FROM broadcasts").fetchone()[0] == "old post"


# ---- through the assistant connection ------------------------------------

def test_assistant_schedules_cancels_and_uses_captions(app, cfg, http, signed_in):
    profiles(app, http)
    token = connect_assistant(signed_in, "publish")["access_token"]
    assert tool(signed_in, token, "list_profiles")["structuredContent"]["time_zone"] == "America/New_York"
    draft = tool(signed_in, token, "draft_post", text="Main words", profiles=["x:42", "facebook:77"],
                 captions={"x:42": "Short for X"})["structuredContent"]
    assert "Short for X" in [p.get("text_for_this_profile") for p in draft["profiles"]]
    planned = tool(signed_in, token, "schedule_post", draft_id=draft["draft_id"], send_at=later())
    assert planned["isError"] is False and planned["structuredContent"]["scheduled_for"]
    assert http.calls == []

    cancelled = tool(signed_in, token, "cancel_schedule", draft_id=draft["draft_id"])["structuredContent"]
    assert cancelled["scheduled_for"] is None
    make_due(cfg)  # no effect: cancelling cleared the time
    tool(signed_in, token, "schedule_post", draft_id=draft["draft_id"], send_at=later())
    make_due(cfg)
    app.extensions["hub_send_due"]()
    assert http.find("/2/tweets")[0]["json"]["text"] == "Short for X"
    late = tool(signed_in, token, "cancel_schedule", draft_id=draft["draft_id"])
    assert late["isError"] is True and "too late" in late["content"][0]["text"]
    bad = tool(signed_in, token, "draft_post", text="x", profiles=["x:42"], captions={"facebook:77": "y"})
    assert bad["isError"] is True


def test_drafts_only_assistant_cannot_schedule(app, cfg, http, signed_in):
    profiles(app, http)
    token = connect_assistant(signed_in, "drafts")["access_token"]
    draft = tool(signed_in, token, "draft_post", text="Hi", profiles=["x:42"])["structuredContent"]
    refused = tool(signed_in, token, "schedule_post", draft_id=draft["draft_id"], send_at=later())
    assert refused["isError"] is True and "drafts-only" in refused["content"][0]["text"]
    stored = sqlite3.connect(cfg.db_path).execute("SELECT send_at FROM broadcasts").fetchone()[0]
    assert stored is None
    bad_time = tool(signed_in, token, "schedule_post", draft_id=draft["draft_id"], send_at="soon")
    assert bad_time["isError"] is True


def test_background_sender_runs_by_itself_when_switched_on(cfg, http):
    import dataclasses
    from hub import create_app
    app = create_app(dataclasses.replace(cfg, scheduler=True), http=http)
    profiles(app, http)
    store = app.extensions["hub_store"]
    store.create_broadcast(OWNER_ID, "t" * 24, "Timed", "", [
        {"provider": "x", "account_id": "42", "account_name": "@jex"}], send_at=int(time.time()) - 5)
    make_due(cfg)
    deadline = time.time() + 5
    while time.time() < deadline and statuses(cfg) != ["sent"]:
        time.sleep(0.1)
    assert statuses(cfg) == ["sent"] and len(http.find("/2/tweets")) == 1
