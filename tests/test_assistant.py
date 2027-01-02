"""An assistant connects with OAuth, then prepares and publishes posts through /mcp."""
import base64
import hashlib
import re
import sqlite3
import time
from html import unescape
from urllib.parse import parse_qs, urlencode, urlparse

import pytest

from hub.store import OWNER_ID
from tests.conftest import csrf_of

CALLBACK = "https://claude.ai/api/mcp/auth_callback"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
RESOURCE = "https://hub.example.test/mcp"


def register(client, uris=(CALLBACK,), name="Claude"):
    return client.post("/oauth/register", json={"client_name": name, "redirect_uris": list(uris)})


def authorize_query(client_id, **changes):
    query = {"response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK, "state": "st8",
             "code_challenge": CHALLENGE, "code_challenge_method": "S256", "resource": RESOURCE}
    query.update(changes)
    return "/oauth/authorize?" + urlencode(query)


def approve(client, client_id, level="drafts", decision="allow", **changes):
    """Open the approval page as the signed-in owner and press a button. Returns the return address."""
    page = client.get(authorize_query(client_id, **changes))
    html = page.get_data(as_text=True)
    fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)">', html))
    fields = {k: unescape(v) for k, v in fields.items()}
    fields.update(level=level, decision=decision)
    done = client.post("/oauth/authorize", data=fields).get_data(as_text=True)
    return unescape(re.search(r'id="continue" href="([^"]+)"', done).group(1))


def connect_assistant(client, level="drafts"):
    """The whole sign-in. Returns the token response."""
    client_id = register(client).get_json()["client_id"]
    back = parse_qs(urlparse(approve(client, client_id, level)).query)
    assert back["state"] == ["st8"]
    tokens = client.post("/oauth/token", data={
        "grant_type": "authorization_code", "code": back["code"][0], "client_id": client_id,
        "redirect_uri": CALLBACK, "code_verifier": VERIFIER, "resource": RESOURCE})
    assert tokens.status_code == 200
    return dict(tokens.get_json(), client_id=client_id)


def call(client, token, method, params=None, ident=1):
    return client.post("/mcp", json={"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}},
                       headers={"Authorization": f"Bearer {token}"})


def tool(client, token, name, **args):
    body = call(client, token, "tools/call", {"name": name, "arguments": args}).get_json()
    return body["result"]


def profiles(app, http):
    store = app.extensions["hub_store"]
    far = int(time.time()) + 30 * 86400
    store.save_connection(OWNER_ID, "x", "42", "@jex", {"access_token": "t", "refresh_token": "r"}, far)
    store.save_connection(OWNER_ID, "facebook", "77", "Jex", {"access_token": "t"}, None)
    http.on("POST", "/2/tweets", {"data": {"id": "x-1"}})
    http.on("POST", "/77/feed", {"id": "fb-1"})


# ---- discovery and the 401 that starts sign-in ---------------------------

def test_no_token_gets_401_that_points_at_the_metadata(client):
    response = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == (
        'Bearer resource_metadata="https://hub.example.test/.well-known/oauth-protected-resource", scope="hub"')
    assert client.post("/mcp", json={}, headers={"Authorization": "Bearer nope"}).status_code == 401


def test_metadata_documents(client):
    for path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
        resource = client.get(path).get_json()
        assert resource["resource"] == RESOURCE
        assert resource["authorization_servers"] == ["https://hub.example.test"]
    server = client.get("/.well-known/oauth-authorization-server").get_json()
    assert server["issuer"] == "https://hub.example.test"
    assert server["code_challenge_methods_supported"] == ["S256"]
    assert server["registration_endpoint"].endswith("/oauth/register")
    assert server["token_endpoint_auth_methods_supported"] == ["none"]


# ---- registration ------------------------------------------------------

def test_register_takes_https_and_loopback_only(client):
    assert register(client).status_code == 201
    assert register(client, ["http://localhost:3118/callback"]).status_code == 201
    for bad in (["http://evil.example/cb"], ["javascript:alert(1)"], [], ["https://a.example/cb#frag"]):
        assert register(client, bad).status_code == 400


# ---- approval ------------------------------------------------------------

def test_approval_needs_hub_sign_in_and_resumes_after_it(client):
    client_id = register(client).get_json()["client_id"]
    first = client.get(authorize_query(client_id))
    assert first.status_code == 302 and first.headers["Location"].endswith("/login")
    token = csrf_of(client, "/owner")
    client.post("/owner", data={"csrf": token, "password": "correct horse"})
    resumed = client.get("/hub")
    assert resumed.status_code == 302 and resumed.headers["Location"].startswith("/oauth/authorize?")
    page = client.get(resumed.headers["Location"]).get_data(as_text=True)
    assert "Let Claude use your hub?" in page and "claude.ai" in page
    assert re.search(r'value="drafts" checked', page)  # the safe choice is the default


def test_unknown_app_or_wrong_return_address_is_never_redirected(signed_in):
    assert signed_in.get(authorize_query("nobody")).status_code == 400
    client_id = register(signed_in).get_json()["client_id"]
    wrong = signed_in.get(authorize_query(client_id, redirect_uri="https://evil.example/cb"))
    assert wrong.status_code == 400 and "Location" not in wrong.headers


def test_approval_without_csrf_is_refused(signed_in):
    client_id = register(signed_in).get_json()["client_id"]
    query = parse_qs(urlparse(authorize_query(client_id)).query)
    data = {k: v[0] for k, v in query.items()}
    data.update(decision="allow", level="publish")
    assert signed_in.post("/oauth/authorize", data=data).status_code == 400


def test_saying_no_sends_the_app_away_with_nothing(signed_in, cfg):
    client_id = register(signed_in).get_json()["client_id"]
    back = parse_qs(urlparse(approve(signed_in, client_id, decision="deny")).query)
    assert back["error"] == ["access_denied"] and "code" not in back
    assert sqlite3.connect(cfg.db_path).execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 0


def test_pkce_is_required_and_other_resources_are_refused(signed_in):
    client_id = register(signed_in).get_json()["client_id"]
    plain = signed_in.get(authorize_query(client_id, code_challenge_method="plain")).get_data(as_text=True)
    assert "invalid_request" in plain
    other = signed_in.get(authorize_query(client_id, resource="https://elsewhere.example/mcp"))
    assert "invalid_target" in other.get_data(as_text=True)


def test_loopback_return_address_may_change_port_and_gets_a_warning(signed_in):
    client_id = register(signed_in, ["http://localhost/callback"]).get_json()["client_id"]
    page = signed_in.get(authorize_query(client_id, redirect_uri="http://localhost:5123/callback"))
    assert page.status_code == 200 and b"a program on this computer" in page.data
    assert signed_in.get(authorize_query(client_id, redirect_uri="http://localhost:5123/other")).status_code == 400


# ---- tokens --------------------------------------------------------------

def test_code_works_once_and_needs_the_right_verifier(signed_in):
    client_id = register(signed_in).get_json()["client_id"]
    code = parse_qs(urlparse(approve(signed_in, client_id)).query)["code"][0]
    form = {"grant_type": "authorization_code", "code": code, "client_id": client_id,
            "redirect_uri": CALLBACK, "code_verifier": "w" * 64}
    wrong = signed_in.post("/oauth/token", data=form)
    assert wrong.status_code == 400 and wrong.get_json()["error"] == "invalid_grant"
    form["code_verifier"] = VERIFIER
    assert signed_in.post("/oauth/token", data=dict(form, client_id="someone-else")).status_code == 400
    assert signed_in.post("/oauth/token", data=form).status_code == 200
    assert signed_in.post("/oauth/token", data=form).get_json()["error"] == "invalid_grant"


def test_refresh_rotates_and_the_old_one_stops_working(signed_in):
    tokens = connect_assistant(signed_in)
    form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
            "client_id": tokens["client_id"]}
    fresh = signed_in.post("/oauth/token", data=form)
    assert fresh.status_code == 200
    assert fresh.get_json()["refresh_token"] != tokens["refresh_token"]
    assert call(signed_in, fresh.get_json()["access_token"], "ping").status_code == 200
    assert signed_in.post("/oauth/token", data=form).get_json()["error"] == "invalid_grant"


def test_tokens_are_stored_hashed_and_expire(signed_in, cfg):
    tokens = connect_assistant(signed_in)
    db = sqlite3.connect(cfg.db_path)
    stored = " ".join(row[0] for row in db.execute("SELECT token_hash FROM oauth_tokens"))
    assert tokens["access_token"] not in stored and tokens["refresh_token"] not in stored
    db.execute("UPDATE oauth_tokens SET expires_at=1 WHERE kind='access'")
    db.commit()
    assert call(signed_in, tokens["access_token"], "ping").status_code == 401


def test_removing_the_assistant_in_the_hub_cuts_it_off(signed_in):
    tokens = connect_assistant(signed_in)
    home = signed_in.get("/hub/settings").get_data(as_text=True)
    assert "Claude" in home and "Can prepare posts only" in home
    grant = re.search(r"/assistants/(\d+)/remove", home).group(1)
    signed_in.post(f"/assistants/{grant}/remove", data={"csrf": csrf_of(signed_in, "/hub")})
    assert call(signed_in, tokens["access_token"], "ping").status_code == 401
    refresh = signed_in.post("/oauth/token", data={"grant_type": "refresh_token",
                                                   "refresh_token": tokens["refresh_token"],
                                                   "client_id": tokens["client_id"]})
    assert refresh.get_json()["error"] == "invalid_grant"


# ---- the MCP endpoint ----------------------------------------------------

def test_initialize_and_tool_list(signed_in):
    token = connect_assistant(signed_in)["access_token"]
    hello = call(signed_in, token, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                  "clientInfo": {"name": "t", "version": "1"}}).get_json()
    assert hello["result"]["protocolVersion"] == "2025-06-18"
    assert hello["result"]["capabilities"] == {"tools": {}}
    newer = call(signed_in, token, "initialize", {"protocolVersion": "2099-01-01"}).get_json()
    assert newer["result"]["protocolVersion"] == "2025-11-25"
    note = signed_in.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                          headers={"Authorization": f"Bearer {token}"})
    assert note.status_code == 202
    names = [t["name"] for t in call(signed_in, token, "tools/list").get_json()["result"]["tools"]]
    assert names == ["list_profiles", "draft_post", "publish_post", "schedule_post", "cancel_schedule",
                     "post_status", "recent_posts", "post_results", "label_post"]
    assert call(signed_in, token, "nope").get_json()["error"]["code"] == -32601
    assert signed_in.get("/mcp", headers={"Authorization": f"Bearer {token}"}).status_code == 405


def test_drafts_only_assistant_can_prepare_but_never_publish(app, http, signed_in, cfg):
    profiles(app, http)
    token = connect_assistant(signed_in, "drafts")["access_token"]
    listed = tool(signed_in, token, "list_profiles")["structuredContent"]
    assert [p["profile"] for p in listed["profiles"]] == ["facebook:77", "x:42"]
    assert listed["this_connection_may_publish"] is False

    draft = tool(signed_in, token, "draft_post", text="Hello from Jex", profiles=["x:42", "facebook:77"])
    assert draft["isError"] is False and draft["structuredContent"]["published"] is False
    draft_id = draft["structuredContent"]["draft_id"]
    assert http.calls == []

    refused = tool(signed_in, token, "publish_post", draft_id=draft_id)["structuredContent"]
    assert refused["published"] is False and "drafts-only" in refused["next"]
    assert http.calls == []

    # The person publishes it in the hub.
    page = signed_in.get(f"/sent/{draft_id}").get_data(as_text=True)
    assert "Nothing has been sent yet" in page and "Publish now" in page
    signed_in.post(f"/sent/{draft_id}/publish", data={"csrf": csrf_of(signed_in, "/hub")})
    assert len(http.find("/2/tweets")) == 1 and len(http.find("/77/feed")) == 1
    status = tool(signed_in, token, "post_status", draft_id=draft_id)["structuredContent"]
    assert [p["status"] for p in status["profiles"]] == ["sent", "sent"]


def test_publishing_assistant_publishes_once(app, http, signed_in):
    profiles(app, http)
    token = connect_assistant(signed_in, "publish")["access_token"]
    draft = tool(signed_in, token, "draft_post", text="Hello", profiles=["x:42", "facebook:77"])
    draft_id = draft["structuredContent"]["draft_id"]
    assert http.calls == []  # preparing never sends
    http.on("POST", "/77/feed", {"error": {"message": "Page token expired"}}, status=400)
    first = tool(signed_in, token, "publish_post", draft_id=draft_id)["structuredContent"]
    by_profile = {p["profile"]: p for p in first["profiles"]}
    assert by_profile["x:42"]["status"] == "sent"
    assert by_profile["facebook:77"]["status"] == "failed" and "expired" in by_profile["facebook:77"]["problem"]
    http.on("POST", "/77/feed", {"id": "fb-2"})
    second = tool(signed_in, token, "publish_post", draft_id=draft_id)["structuredContent"]
    assert [p["status"] for p in second["profiles"]] == ["sent", "sent"]
    assert len(http.find("/2/tweets")) == 1  # X was not sent twice
    tool(signed_in, token, "publish_post", draft_id=draft_id)
    assert len(http.find("/2/tweets")) == 1 and len(http.find("/77/feed")) == 2
    recent = tool(signed_in, token, "recent_posts")["structuredContent"]["posts"]
    assert recent[0]["sent"] == "2 of 2 profiles"


def test_bad_drafts_are_refused_with_a_reason(app, http, signed_in):
    profiles(app, http)
    token = connect_assistant(signed_in, "publish")["access_token"]
    for args, reason in (
        ({"text": "a" * 281, "profiles": ["x:42"]}, "280 characters"),
        ({"text": "hi", "profiles": ["instagram:1"]}, "Not connected"),
        ({"text": "", "profiles": ["x:42"]}, "Write something"),
        ({"text": "hi", "profiles": []}, "at least one profile"),
        ({"text": "hi", "profiles": ["x:42"], "image_url": "http://plain.example/a.jpg"}, "https://"),
        ({"text": 5, "profiles": ["x:42"]}, "must be a string"),
    ):
        result = tool(signed_in, token, "draft_post", **args)
        assert result["isError"] is True and reason in result["content"][0]["text"]
    assert tool(signed_in, token, "publish_post", draft_id=999)["isError"] is True
    assert http.calls == []


def test_one_business_cannot_reach_anothers_drafts(app, http, signed_in, cfg):
    profiles(app, http)
    token = connect_assistant(signed_in, "publish")["access_token"]
    draft_id = tool(signed_in, token, "draft_post", text="Hi", profiles=["x:42"])["structuredContent"]["draft_id"]
    db = sqlite3.connect(cfg.db_path)
    db.execute("UPDATE broadcasts SET owner=2")
    db.execute("UPDATE deliveries SET owner=2")
    db.commit()
    assert tool(signed_in, token, "publish_post", draft_id=draft_id)["isError"] is True
    assert tool(signed_in, token, "post_status", draft_id=draft_id)["isError"] is True
    assert http.calls == []


def test_a_draft_can_be_discarded_until_something_is_sent(app, http, signed_in):
    profiles(app, http)
    token = connect_assistant(signed_in, "publish")["access_token"]
    draft_id = tool(signed_in, token, "draft_post", text="Hi", profiles=["x:42"])["structuredContent"]["draft_id"]
    csrf = csrf_of(signed_in, "/hub")
    signed_in.post(f"/sent/{draft_id}/discard", data={"csrf": csrf})
    assert signed_in.get(f"/sent/{draft_id}").status_code == 404
    kept = tool(signed_in, token, "draft_post", text="Hi", profiles=["x:42"])["structuredContent"]["draft_id"]
    tool(signed_in, token, "publish_post", draft_id=kept)
    signed_in.post(f"/sent/{kept}/discard", data={"csrf": csrf})
    assert signed_in.get(f"/sent/{kept}").status_code == 200
