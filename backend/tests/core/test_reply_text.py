# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``reply_text``: an error's text as an API reply shows it (SORT N6).

A device's or a library's error text can quote a URL with a login or a
credential-named parameter; a reply carried it to the caller as it came. The text
is now hidden whole when it may hold a credential (the url_secrets rule, never
masked in part), kept otherwise, and capped in length.
"""

from __future__ import annotations

from app.core.url_secrets import REPLY_TEXT_HIDDEN, REPLY_TEXT_MAX, reply_text

_LOGIN = "Cannot connect to https://root:hunter2@10.0.0.5:8006/api2/json"


def test_a_text_with_a_url_login_is_hidden_whole() -> None:
    assert reply_text(_LOGIN) == REPLY_TEXT_HIDDEN


def test_a_text_with_a_credential_parameter_is_hidden_whole() -> None:
    assert reply_text("GET /api?user=admin&password=hunter2 answered 401") == REPLY_TEXT_HIDDEN


def test_a_plain_error_is_kept_as_it_is() -> None:
    assert reply_text("Connection refused") == "Connection refused"
    assert reply_text("HTTP 401 from 10.0.0.5:8006") == "HTTP 401 from 10.0.0.5:8006"


def test_a_long_error_is_capped() -> None:
    shown = reply_text("x" * (REPLY_TEXT_MAX + 50))
    assert len(shown) == REPLY_TEXT_MAX and shown.endswith("...")


def test_a_structured_detail_keeps_its_shape() -> None:
    detail = {"code": "UPSTREAM", "message": _LOGIN, "items": ["ok", _LOGIN], "count": 2}

    shown = reply_text(detail)

    assert shown == {
        "code": "UPSTREAM",
        "message": REPLY_TEXT_HIDDEN,
        "items": ["ok", REPLY_TEXT_HIDDEN],
        "count": 2,
    }
    assert "hunter2" not in str(shown)


def test_an_exception_counts_as_its_text() -> None:
    assert reply_text(ConnectionError(_LOGIN)) == REPLY_TEXT_HIDDEN
    assert reply_text(OSError("No route to host")) == "No route to host"


def test_anything_else_is_returned_as_it_is() -> None:
    assert reply_text(None) is None
    assert reply_text(502) == 502
