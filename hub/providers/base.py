"""Shared pieces for the network modules."""
import requests

TIMEOUT = 20


class ProviderError(Exception):
    """A network refused a request. The message is safe to show to the admin."""


def call(method, url, *, session=None, **kwargs):
    """Make one HTTP call and return its JSON, or raise ProviderError.

    Error text comes from the network's own response body, never from the
    request, so tokens sent in parameters cannot leak into a message.
    """
    http = session or requests
    try:
        response = http.request(method, url, timeout=TIMEOUT, **kwargs)
    except requests.RequestException as exc:
        raise ProviderError(f"Could not reach {_host(url)}: {type(exc).__name__}") from None
    try:
        data = response.json()
    except ValueError:
        data = {}
    error = data.get("error") if isinstance(data, dict) else None
    if isinstance(error, dict) and error.get("code") == "ok":  # TikTok's way of saying it worked
        error = None
    if response.status_code >= 400 or error:
        raise ProviderError(f"{_host(url)} said: {_describe(data, response.status_code)}")
    return data


def _host(url):
    return url.split("/")[2]


def _describe(data, status):
    if isinstance(data, dict):
        error = data.get("error")
        if isinstance(error, dict):
            return str(error.get("message") or error.get("error_user_msg") or error)[:300]
        for key in ("error_description", "error_message", "detail", "title"):
            if data.get(key):
                return str(data[key])[:300]
        if isinstance(error, str):
            return error[:300]
    return f"HTTP {status}"
