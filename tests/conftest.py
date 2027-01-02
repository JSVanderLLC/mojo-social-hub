import re

import pytest
from cryptography.fernet import Fernet

from hub import create_app
from hub.config import Config


class FakeResponse:
    def __init__(self, payload, status=200, headers=None):
        self.payload, self.status_code, self.headers = payload, status, headers or {}

    def json(self):
        return self.payload


class FakeHTTP:
    """Stands in for the networks. Records every call; answers by URL suffix."""

    def __init__(self):
        self.calls, self.routes = [], []

    def on(self, method, url_part, payload, status=200, headers=None):
        self.routes.append((method, url_part, payload, status, headers))

    def request(self, method, url, timeout=None, **kwargs):
        self.calls.append({"method": method, "url": url, **kwargs})
        for m, part, payload, status, headers in reversed(self.routes):
            if m == method and part in url:
                return FakeResponse(payload, status, headers)
        raise AssertionError(f"Unexpected call: {method} {url}")

    def find(self, url_part):
        return [c for c in self.calls if url_part in c["url"]]


@pytest.fixture
def cfg(tmp_path):
    return Config(
        base_url="https://hub.example.test", secret_key="s" * 32,
        token_key=Fernet.generate_key().decode(), admin_password="correct horse",
        db_path=str(tmp_path / "hub.db"),
        x_client_id="xid", x_client_secret="xsecret",
        threads_app_id="tid", threads_app_secret="tsecret",
        meta_app_id="mid", meta_app_secret="msecret", meta_graph_version="v27.0",
        tiktok_client_key="kid", tiktok_client_secret="ksecret",
        linkedin_client_id="lid", linkedin_client_secret="lsecret",
    )


@pytest.fixture
def http():
    return FakeHTTP()


@pytest.fixture
def app(cfg, http):
    app = create_app(cfg, http=http)
    app.testing = True
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_of(client, path="/login"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


@pytest.fixture
def signed_in(client):
    token = csrf_of(client, "/owner")
    response = client.post("/owner", data={"csrf": token, "password": "correct horse"})
    assert response.status_code == 302
    return client
