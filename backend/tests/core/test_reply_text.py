# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""``reply_text``: an error's text as an API reply shows it (SORT N6).

A device's or a library's error text can quote a URL with a login or a
credential-named parameter; a reply carried it to the caller as it came. The text
is now hidden whole when it may hold a credential (the url_secrets rule, never
masked in part), kept otherwise, and capped in length.
"""

from __future__ import annotations

from app.core.url_secrets import REPLY_TEXT_HIDDEN, REPLY_TEXT_MAX, JudgedText, reply_text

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


def test_a_text_judged_where_it_was_made_is_not_judged_again() -> None:
    """E587: FreeSDN's own list of settings was hidden on its way to the reply, as a whole,
    for a "NOPASSWD" and a ":" in it. Text joined to it is judged as any other."""
    from app.core.url_secrets import JudgedText

    said = JudgedText('dialing (was "NOPASSWD"), options (was "Ttr:5"). ' + "x" * REPLY_TEXT_MAX)
    assert reply_text(str(reply_text(said))) == said
    assert reply_text(f"{said} more") == REPLY_TEXT_HIDDEN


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


def test_a_text_judged_in_parts_is_not_judged_again() -> None:
    """The settings to put back by hand were hidden for FreePBX's harmless NOPASSWD."""
    said = 'Set by hand: pinless dialing (was "NOPASSWD"), dial options (was "Ttr:5").'
    assert reply_text(said) == REPLY_TEXT_HIDDEN
    assert reply_text(JudgedText(said)) == said
    # Only as it was put together: a longer text made from it is judged like any other.
    assert "hunter2" not in reply_text(f"{JudgedText(said)} password=hunter2")
