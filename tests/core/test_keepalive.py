"""Unit tests for cookie rotation (L1 persist + L2 RotateCookies keepalive).

All hermetic — httpx.Client is faked, no network, no real credentials.
"""

import httpx
import pytest

import notebooklm_tools.core.keepalive as ka
from notebooklm_tools.core.client import NotebookLMClient


# --------------------------------------------------------------------------- #
# Fakes for the httpx jar / client
# --------------------------------------------------------------------------- #
class _JarCookie:
    def __init__(self, name, value, domain=".google.com"):
        self.name = name
        self.value = value
        self.domain = domain


class _FakeCookies:
    def __init__(self, jar_cookies):
        self.jar = list(jar_cookies)


class _FakeResponse:
    def __init__(self, status_code=200):
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=None, response=None)  # type: ignore[arg-type]


def _client_factory(*, status, jar):
    """Build a drop-in replacement for httpx.Client used by rotate_cookies."""

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            self.cookies = _FakeCookies(jar)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, content=None):
            return _FakeResponse(status)

    return _FakeClient


# --------------------------------------------------------------------------- #
# rotate_cookies (L2 primitive)
# --------------------------------------------------------------------------- #
def test_rotate_cookies_updates_psidts(monkeypatch):
    monkeypatch.setattr(
        ka.httpx, "Client", _client_factory(status=200, jar=[_JarCookie("__Secure-1PSIDTS", "NEW")])
    )
    out = ka.rotate_cookies({"__Secure-1PSID": "master", "__Secure-1PSIDTS": "OLD"})
    assert out is not None
    assert out["__Secure-1PSIDTS"] == "NEW"
    assert out["__Secure-1PSID"] == "master"  # master preserved


def test_rotate_cookies_returns_none_when_unchanged(monkeypatch):
    monkeypatch.setattr(
        ka.httpx,
        "Client",
        _client_factory(status=200, jar=[_JarCookie("__Secure-1PSIDTS", "SAME")]),
    )
    assert ka.rotate_cookies({"__Secure-1PSID": "m", "__Secure-1PSIDTS": "SAME"}) is None


def test_rotate_cookies_raises_on_401(monkeypatch):
    monkeypatch.setattr(ka.httpx, "Client", _client_factory(status=401, jar=[]))
    with pytest.raises(ka.RotationError):
        ka.rotate_cookies({"__Secure-1PSID": "master"})


def test_rotate_cookies_no_master_returns_none():
    # Without the long-lived master cookie there is nothing to rotate against.
    assert ka.rotate_cookies({"SID": "x"}) is None


def test_rotate_cookies_ignores_googleusercontent_mirror(monkeypatch):
    monkeypatch.setattr(
        ka.httpx,
        "Client",
        _client_factory(
            status=200,
            jar=[_JarCookie("__Secure-1PSIDTS", "MIRROR", domain=".googleusercontent.com")],
        ),
    )
    # The only rotated value is on the mirror domain → treated as no change.
    assert ka.rotate_cookies({"__Secure-1PSID": "m", "__Secure-1PSIDTS": "OLD"}) is None


# --------------------------------------------------------------------------- #
# BaseClient._sync_rotated_cookies (L1 persist hook)
# --------------------------------------------------------------------------- #
class _FakeHttpxClient:
    def __init__(self, jar):
        self.cookies = _FakeCookies(jar)


def test_sync_rotated_cookies_updates_dict():
    # csrf_token provided so __init__ does NOT fetch the homepage (no network).
    client = NotebookLMClient(
        cookies={"__Secure-1PSID": "m", "__Secure-1PSIDTS": "OLD"}, csrf_token="x"
    )
    fake = _FakeHttpxClient([_JarCookie("__Secure-1PSIDTS", "NEW")])
    assert client._sync_rotated_cookies(fake) is True
    assert client.cookies["__Secure-1PSIDTS"] == "NEW"


def test_sync_rotated_cookies_noop_when_unchanged():
    client = NotebookLMClient(
        cookies={"__Secure-1PSID": "m", "__Secure-1PSIDTS": "NEW"}, csrf_token="x"
    )
    fake = _FakeHttpxClient([_JarCookie("__Secure-1PSIDTS", "NEW")])
    assert client._sync_rotated_cookies(fake) is False


def test_sync_rotated_cookies_handles_list_form():
    client = NotebookLMClient(
        cookies=[
            {"name": "__Secure-1PSID", "value": "m", "domain": ".google.com"},
            {"name": "__Secure-1PSIDTS", "value": "OLD", "domain": ".google.com"},
        ],
        csrf_token="x",
    )
    fake = _FakeHttpxClient([_JarCookie("__Secure-1PSIDTS", "NEW")])
    assert client._sync_rotated_cookies(fake) is True
    flat = {c["name"]: c["value"] for c in client.cookies}
    assert flat["__Secure-1PSIDTS"] == "NEW"
