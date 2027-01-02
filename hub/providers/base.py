"""Shared pieces for the network modules."""
import datetime

import requests

TIMEOUT = 20


class ProviderError(Exception):
    """A network refused a request. The message is safe to show to the admin."""


def call(method, url, *, session=None, id_header=None, **kwargs):
    """Make one HTTP call and return its JSON, or raise ProviderError.

    Error text comes from the network's own response body, never from the
    request, so tokens sent in parameters cannot leak into a message.

    id_header names a response header that carries the new item's id, for
    networks that answer with it there instead of in the body.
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
    if id_header:
        data = data if isinstance(data, dict) else {}
        data.setdefault("id", (getattr(response, "headers", None) or {}).get(id_header))
    return data


def epoch(stamp):
    """Seconds since 1970 for a network's ISO time, or None if it cannot be read."""
    try:
        text = str(stamp).replace("Z", "+00:00")
        if len(text) > 5 and text[-5] in "+-" and ":" not in text[-5:]:
            text = text[:-2] + ":" + text[-2:]  # Meta writes +0000
        when = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)
    return int(when.timestamp())


def whole(value):
    """A count as a whole number, or None when the network sent something else."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def _host(url):
    return url.split("/")[2]


def _describe(data, status):
    if isinstance(data, dict):
        error = data.get("error")
        if isinstance(error, dict):
            return str(error.get("message") or error.get("error_user_msg") or error)[:300]
        for key in ("error_description", "error_message", "detail", "title", "message"):
            if data.get(key):
                return str(data[key])[:300]
        if isinstance(error, str):
            return error[:300]
    return f"HTTP {status}"
