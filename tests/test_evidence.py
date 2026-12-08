"""Payload placement and response comparison."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

from kambo.evidence import place_payload, similarity


def test_query_value_is_replaced_not_duplicated() -> None:
    url, kw = place_payload("https://a.example.com/s?q=old&page=2", "q", "NEW")
    qs = parse_qs(urlsplit(url).query)
    assert qs == {"q": ["NEW"], "page": ["2"]} and kw == {}


def test_missing_query_parameter_is_added() -> None:
    url, _ = place_payload("https://a.example.com/s", "q", "x y")
    assert urlsplit(url).query == "q=x+y"


def test_form_body_parameter_is_set() -> None:
    _, kw = place_payload("https://a.example.com/", "user", "P", body={"user": "u", "x": "1"}, body_type="form")
    assert kw == {"data": {"user": "P", "x": "1"}}


def test_dotted_json_path_reaches_nested_keys_without_mutating_input() -> None:
    body = {"user": {"email": "a@b"}, "n": 1}
    _, kw = place_payload("https://a.example.com/", "user.email", "P", body=body, body_type="json")
    assert kw == {"json_body": {"user": {"email": "P"}, "n": 1}}
    assert body["user"]["email"] == "a@b"


def test_similarity_ignores_volatile_tokens() -> None:
    a = '{"id": 5, "ts": "2026-12-08T10:00:00Z", "csrf": "a3f9c2e1b7d04e5f8a6b9c0d1e2f3a4b5c6d7e8f", "req": 1765190000123}'
    b = '{"id": 5, "ts": "2026-12-08T10:00:07Z", "csrf": "ffffc2e1b7d04e5f8a6b9c0d1e2f3a4b5c6d7e00", "req": 1765190004567}'
    assert similarity(a, b) == 1.0


def test_similarity_separates_different_owners() -> None:
    assert similarity('{"email": "alice@corp.example", "orders": [1,2,3]}', '{"email": "bob@corp.example", "orders": []}') < 0.85
