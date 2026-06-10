"""Tests for domain-aware cookie scoping/collapse (core/utils.py).

Regression coverage for the bug where CDP `Network.getAllCookies` returns the
same auth cookie name (SID/SAPISID/...) for several domains (.google.com,
.google.tn, .youtube.com) and a domain-blind last-write-wins collapse could send
a foreign session to NotebookLM (gRPC 16 UNAUTHENTICATED).
"""

from notebooklm_tools.core.utils import (
    collapse_chrome_cookies,
    cookie_domain_matches_host,
    extract_cookies_from_chrome_export,
    scope_cookies_to_host,
)


def _ck(name: str, value: str, domain: str | None = None) -> dict:
    c = {"name": name, "value": value}
    if domain is not None:
        c["domain"] = domain
    return c


# --- cookie_domain_matches_host ---


def test_domain_match_parent_and_exact():
    assert cookie_domain_matches_host(".google.com") is True
    assert cookie_domain_matches_host("notebooklm.google.com") is True
    assert cookie_domain_matches_host("google.com") is True


def test_domain_match_rejects_foreign_and_sibling_hosts():
    assert cookie_domain_matches_host(".google.tn") is False
    assert cookie_domain_matches_host(".youtube.com") is False
    # accounts.google.com is host-only and not a parent of notebooklm.google.com
    assert cookie_domain_matches_host("accounts.google.com") is False
    assert cookie_domain_matches_host("") is False


# --- scope_cookies_to_host ---


def test_scope_drops_foreign_domains_keeps_applicable():
    cookies = [
        _ck("SID", "good", ".google.com"),
        _ck("SID", "tn", ".google.tn"),
        _ck("SID", "yt", ".youtube.com"),
        _ck("OSID", "osid", "notebooklm.google.com"),
        _ck("X", "x", "accounts.google.com"),
    ]
    kept = scope_cookies_to_host(cookies)
    domains = {(c["name"], c["domain"]) for c in kept}
    assert ("SID", ".google.com") in domains
    assert ("OSID", "notebooklm.google.com") in domains
    assert ("SID", ".google.tn") not in domains
    assert ("SID", ".youtube.com") not in domains
    assert ("X", "accounts.google.com") not in domains


def test_scope_orders_least_specific_first():
    cookies = [
        _ck("SID", "nb", "notebooklm.google.com"),
        _ck("SID", "g", ".google.com"),
    ]
    kept = scope_cookies_to_host(cookies)
    # .google.com (10) before notebooklm.google.com (21)
    assert [c["value"] for c in kept] == ["g", "nb"]


def test_scope_keeps_cookies_without_domain():
    cookies = [_ck("SID", "v")]  # no domain key (manual paste)
    assert scope_cookies_to_host(cookies) == cookies


# --- collapse_chrome_cookies (the core fix) ---


def test_collapse_foreign_domain_cannot_shadow_real_value():
    """The exact bug: foreign .google.tn / .youtube.com SID appears LAST but must
    not overwrite the real .google.com value."""
    cookies = [
        _ck("SID", "real", ".google.com"),
        _ck("SID", "tn", ".google.tn"),
        _ck("SID", "yt", ".youtube.com"),
        _ck("SAPISID", "real-sapi", ".google.com"),
        _ck("SAPISID", "yt-sapi", ".youtube.com"),
    ]
    result = collapse_chrome_cookies(cookies)
    assert result["SID"] == "real"
    assert result["SAPISID"] == "real-sapi"
    assert ".google.tn" not in str(result.values())


def test_collapse_most_specific_domain_wins():
    cookies = [
        _ck("OSID", "parent", ".google.com"),
        _ck("OSID", "host", "notebooklm.google.com"),
    ]
    assert collapse_chrome_cookies(cookies)["OSID"] == "host"


def test_collapse_keeps_empty_string_value():
    assert collapse_chrome_cookies([_ck("E", "", ".google.com")]) == {"E": ""}


def test_collapse_skips_missing_name_or_value():
    cookies = [{"value": "v", "domain": ".google.com"}, {"name": "", "value": "v"}]
    assert collapse_chrome_cookies(cookies) == {}


# --- extract_cookies_from_chrome_export routes through the domain-aware collapse ---


def test_export_list_is_domain_scoped():
    cookies = [
        _ck("SID", "real", ".google.com"),
        _ck("SID", "yt", ".youtube.com"),
    ]
    assert extract_cookies_from_chrome_export(cookies)["SID"] == "real"


def test_export_json_string_dict_unchanged():
    assert extract_cookies_from_chrome_export('{"SID": "abc"}') == {"SID": "abc"}


def test_export_json_string_list_is_domain_scoped():
    payload = '[{"name": "SID", "value": "real", "domain": ".google.com"}, ' \
        '{"name": "SID", "value": "yt", "domain": ".youtube.com"}]'
    assert extract_cookies_from_chrome_export(payload)["SID"] == "real"
