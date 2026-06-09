"""Unit tests for the cookie-content fingerprint that drives client reload (L4).

The MCP client singleton must rebuild when on-disk credentials change (external
`nlm login`, profile switch, keepalive daemon) but NOT churn on its own persisted
cookie rotation. The fingerprint compares cookie *content*, independent of
dict-vs-list form and ordering.
"""

from notebooklm_tools.mcp.tools._utils import _auth_fingerprint


def test_fingerprint_dict_and_list_forms_match():
    as_dict = {"__Secure-1PSID": "m", "__Secure-1PSIDTS": "ts"}
    as_list = [
        {"name": "__Secure-1PSIDTS", "value": "ts"},
        {"name": "__Secure-1PSID", "value": "m"},
    ]
    assert _auth_fingerprint(as_dict) == _auth_fingerprint(as_list)


def test_fingerprint_changes_with_value():
    base = {"__Secure-1PSID": "m", "__Secure-1PSIDTS": "OLD"}
    rotated = {"__Secure-1PSID": "m", "__Secure-1PSIDTS": "NEW"}
    assert _auth_fingerprint(base) != _auth_fingerprint(rotated)


def test_fingerprint_order_independent():
    a = {"a": "1", "b": "2"}
    b = {"b": "2", "a": "1"}
    assert _auth_fingerprint(a) == _auth_fingerprint(b)


def test_fingerprint_none_is_empty():
    assert _auth_fingerprint(None) == ""
    assert _auth_fingerprint({}) == _auth_fingerprint([])
