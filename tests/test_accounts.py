import io
import re
import sqlite3

import pytest

from hub import create_app
from tests.conftest import csrf_of
from tests.test_hub import connect_x
from tests.test_tiktok import connect

PASSWORD = "a long password"


def invite_link(owner):
    html = owner.post("/customers/invite", data={"csrf": csrf_of(owner, "/customers")}).get_data(as_text=True)
    return re.search(r"https://hub\.example\.test(/join/[\w-]+)", html).group(1)


def fill(client, link, **changes):
    form = {"csrf": csrf_of(client, link), "business": "Ana's Bakery", "email": "Ana@Example.test",
            "password": PASSWORD, "again": PASSWORD, "agree": "yes", **changes}
    return client.post(link, data=form)


@pytest.fixture
def customer(app, signed_in):
    client = app.test_client()
    assert fill(client, invite_link(signed_in)).status_code == 302
    return client


def log_in(client, email="ana@example.test", password=PASSWORD):
    return client.post("/login", data={"csrf": csrf_of(client), "email": email, "password": password})


@pytest.mark.parametrize("path,words", [("/", "Get access"), ("/privacy", "What we keep"), ("/terms", "Your content")])
def test_public_pages_open_without_sign_in_and_link_the_policies(client, path, words):
    html = client.get(path).get_data(as_text=True)
    assert words in html and 'href="/privacy"' in html and 'href="/terms"' in html and "noindex" not in html


def test_invite_works_once(app, signed_in):
    link = invite_link(signed_in)
    assert fill(app.test_client(), link).status_code == 302
    assert app.test_client().get(link).status_code == 404
    assert app.test_client().get("/join/guess").status_code == 404


@pytest.mark.parametrize("changes,words", [
    ({"password": "short", "again": "short"}, b"at least 10"), ({"again": "different one"}, b"do not match"),
    ({"email": "nope"}, b"valid email"), ({"agree": ""}, b"accept the terms"), ({"business": " "}, b"business name")])
def test_bad_sign_up_does_not_use_the_invite(app, signed_in, changes, words):
    link, client = invite_link(signed_in), app.test_client()
    assert words in fill(client, link, **changes).data
    assert fill(client, link).status_code == 302


def test_taken_email_does_not_use_the_invite(app, signed_in, customer):
    link, client = invite_link(signed_in), app.test_client()
    assert b"already has an account" in fill(client, link).data
    assert fill(client, link, email="bo@example.test").status_code == 302


def test_customers_cannot_see_or_touch_each_other(app, signed_in, customer, http):
    connect_x(signed_in, http)
    connect(customer, http)
    store = app.extensions["hub_store"]
    assert [c["provider"] for c in store.list_connections(1)] == ["x"]
    assert [c["provider"] for c in store.list_connections(2)] == ["tiktok"]
    assert "@jex" not in customer.get("/hub").get_data(as_text=True)
    assert customer.get("/post/x/42").status_code == 404
    assert customer.get("/replies/x/42").status_code == 404
    assert signed_in.get("/tiktok/o1").status_code == 404
    assert signed_in.get("/tiktok/o1/status?post=1").status_code == 404
    customer.post("/disconnect/x/42", data={"csrf": csrf_of(customer, "/hub")})
    assert len(store.list_connections(1)) == 1


def test_customers_only_get_opened_networks(customer, http):
    html = customer.get("/hub/profiles").get_data(as_text=True)
    assert "/connect/tiktok" in html and "/connect/x" not in html
    token = csrf_of(customer, "/hub")
    for name in ["x", "threads", "meta"]:
        assert customer.post(f"/connect/{name}", data={"csrf": token}).status_code == 404
        assert customer.get(f"/callback/{name}?code=a&state=b").status_code == 404


def test_customer_cannot_open_owner_pages(customer):
    assert customer.get("/customers").status_code == 404
    token = csrf_of(customer, "/hub")
    for path in ["/customers/invite", "/customers/1/reset", "/customers/2/reset"]:
        assert customer.post(path, data={"csrf": token}).status_code == 404


def test_sign_in_and_lockout(app, customer):
    client = app.test_client()
    assert log_in(client, email=" ANA@example.test").status_code == 302 and client.get("/hub").status_code == 200
    other = app.test_client()
    for _ in range(5):
        assert b"Wrong email or password" in log_in(other, password="nope").data
    assert b"Too many" in log_in(other).data
    assert b"Wrong email or password" in log_in(other, email="nobody@example.test").data
    assert b"Wrong email or password" in log_in(other, email="").data


def test_reset_link_changes_password_and_signs_out(app, signed_in, customer):
    html = signed_in.post("/customers/2/reset", data={"csrf": csrf_of(signed_in, "/customers")}).get_data(as_text=True)
    link = re.search(r"https://hub\.example\.test(/reset/[\w-]+)", html).group(1)
    client = app.test_client()
    assert client.post(link, data={"csrf": csrf_of(client, link), "password": "brand new one",
                                   "again": "brand new one"}).status_code == 302
    assert customer.get("/hub").status_code == 302
    assert log_in(client).status_code == 200 and log_in(client, password="brand new one").status_code == 302
    assert client.get(link).status_code == 404


def test_delete_account_needs_password_and_removes_everything(app, customer, http, cfg):
    connect(customer, http)
    http.on("POST", "/inbox/video/init/", {"data": {"publish_id": "p", "upload_url": "https://u.example.test/"}})
    http.on("PUT", "u.example.test", {})
    customer.post("/tiktok/o1", data={"csrf": csrf_of(customer, "/tiktok/o1"), "video": (io.BytesIO(b"v"), "a.mp4")})
    token = csrf_of(customer, "/account/delete")
    customer.post("/account/delete", data={"csrf": token, "password": "nope"})
    assert customer.get("/hub").status_code == 200
    customer.post("/account/delete", data={"csrf": token, "password": PASSWORD})
    assert customer.get("/hub").status_code == 302
    db = sqlite3.connect(cfg.db_path)
    assert db.execute("SELECT count(*) FROM accounts").fetchone() == (1,)
    assert db.execute("SELECT (SELECT count(*) FROM connections) + (SELECT count(*) FROM posts)").fetchone() == (0,)


def test_owner_cannot_be_deleted(signed_in):
    assert signed_in.get("/account/delete").status_code == 404


def test_existing_hub_keeps_its_connections_for_the_owner(cfg, http, app):
    store = app.extensions["hub_store"]
    store.save_connection(1, "x", "42", "@jex", {"access_token": "keep"}, 5)
    db = sqlite3.connect(cfg.db_path)
    # Put the file back to the shape the first version made.
    db.executescript("""
        CREATE TABLE c (provider TEXT NOT NULL, account_id TEXT NOT NULL, account_name TEXT NOT NULL,
            secrets BLOB NOT NULL, expires_at INTEGER, updated_at INTEGER NOT NULL, PRIMARY KEY (provider, account_id));
        INSERT INTO c SELECT provider, account_id, account_name, secrets, expires_at, updated_at FROM connections;
        DROP TABLE connections; ALTER TABLE c RENAME TO connections;
        DROP TABLE posts; DROP TABLE accounts; DROP TABLE links;
        CREATE TABLE posts (id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, account_id TEXT NOT NULL,
            remote_id TEXT NOT NULL, text TEXT NOT NULL, created_at INTEGER NOT NULL);
        INSERT INTO posts (provider, account_id, remote_id, text, created_at) VALUES ('x', '42', '9', 'old post', 1);
    """)
    db.close()
    for _ in range(2):  # a second start changes nothing
        store = create_app(cfg, http=http).extensions["hub_store"]
        assert store.get_connection(1, "x", "42")["secrets"] == {"access_token": "keep"}
        assert store.list_posts(1)[0]["text"] == "old post"
