"""Pure-HTTP keepalive for the rotating Google session cookie (``__Secure-1PSIDTS``).

A Google web session is a **self-rotating protocol**: ``__Secure-1PSIDTS``
expires in ~10-15 min unless refreshed via ``accounts.google.com/RotateCookies``.
A static cookie snapshot cannot rotate it, so a captured session dies in ~10-20
min. This module replicates exactly what a live
browser tab does in the background — a single lightweight POST to RotateCookies —
keeping an otherwise-idle session alive for weeks WITHOUT launching a browser.

Ported from ``HanaokaYuzu/Gemini-API`` (``gemini_webapi.utils.rotate_1psidts``),
which uses the modern static-sentinel request body rather than the older
``og_pid``/``RotateCookiesPage`` page-scraping dance.

This is a low-level ``core`` primitive (pure HTTP to Google only). Orchestration
— loading the active profile, persisting the rotated cookies, and the background
daemon — lives in ``services.auth`` so the layering rule is preserved.
"""

from __future__ import annotations

import logging

import httpx

logger = logging.getLogger("notebooklm_mcp.keepalive")

ROTATE_COOKIES_URL = "https://accounts.google.com/RotateCookies"
ROTATE_COOKIES_HEADERS = {
    "Content-Type": "application/json",
    "Origin": "https://accounts.google.com",
    "User-Agent": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ),
}
# Static sentinel body accepted by RotateCookies — no per-session og_pid needed.
ROTATE_COOKIES_BODY = '[000,"-0000000000000000000"]'

# Cookies Google may rotate on a RotateCookies response (read back from the jar).
_REFRESHED_COOKIE_NAMES = (
    "__Secure-1PSIDTS",
    "__Secure-3PSIDTS",
    "__Secure-1PSIDCC",
    "__Secure-3PSIDCC",
    "SIDCC",
)


class RotationError(Exception):
    """Raised when cookie rotation fails for an auth reason (e.g. HTTP 401).

    A 401 from RotateCookies means the long-lived master cookie itself
    (``__Secure-1PSID``) is dead — only a fresh login can recover.
    """


def rotate_cookies(
    cookies: dict[str, str],
    *,
    timeout: float = 15.0,
) -> dict[str, str] | None:
    """Refresh ``__Secure-1PSIDTS`` by poking ``accounts.google.com/RotateCookies``.

    This is the pure-HTTP equivalent of what a browser tab does silently; it
    needs no Chrome and no CDP.

    Args:
        cookies: Current session cookies as a name→value dict. Must include
            ``__Secure-1PSID`` (the long-lived master cookie).
        timeout: Per-request timeout in seconds.

    Returns:
        A NEW cookie dict with the rotated values merged in, or ``None`` if
        nothing changed this cycle (the session is still valid, Google just
        didn't hand back a fresh value). The input dict is never mutated.

    Raises:
        RotationError: RotateCookies returned 401 — the master session is dead.
        httpx.HTTPError: Transport failure or other non-2xx response.
    """
    if not cookies.get("__Secure-1PSID"):
        # Without the master cookie there is nothing to rotate against.
        logger.debug("rotate_cookies: __Secure-1PSID missing; skipping.")
        return None

    jar = httpx.Cookies()
    for name, value in cookies.items():
        jar.set(name, value, domain=".google.com")

    with httpx.Client(cookies=jar, headers=ROTATE_COOKIES_HEADERS, timeout=timeout) as client:
        response = client.post(ROTATE_COOKIES_URL, content=ROTATE_COOKIES_BODY)
        if response.status_code == 401:
            raise RotationError("RotateCookies returned 401 — session is no longer valid.")
        response.raise_for_status()

        updated = dict(cookies)
        changed = False
        for cookie in client.cookies.jar:
            if cookie.domain and "googleusercontent" in cookie.domain:
                continue
            if (
                cookie.name in _REFRESHED_COOKIE_NAMES
                and cookie.value
                and updated.get(cookie.name) != cookie.value
            ):
                updated[cookie.name] = cookie.value
                changed = True

    if changed:
        logger.debug(
            "rotate_cookies: refreshed %d rotating cookie(s).", len(_REFRESHED_COOKIE_NAMES)
        )
        return updated
    return None
