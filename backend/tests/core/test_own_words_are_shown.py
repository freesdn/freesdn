# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN's own words around an error must not hide it.

``reply_text`` hides a text that seems to name a credential before a colon. "TrueNAS auth
failed: ..." is such a text whatever follows, so every refused login read as "The error
text is hidden" (found by the self-signed device test, 2026-12-21). The words here are
taken from the code: each text that shows an exception is put together with a harmless
error in it and must come through.
"""

from __future__ import annotations

import ast
import ssl
from pathlib import Path

import pytest

from app.core.tls_errors import tls_verify_failure, with_tls_reason
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text

APP = Path(__file__).resolve().parents[2] / "app"
SHOWN = {"exception_text", "failure_name"}


def _shows_an_error(value: ast.expr) -> bool:
    return (
        isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in SHOWN
    )


def _own_words() -> list[tuple[str, str]]:
    found = []
    for path in sorted(APP.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if not any(name in source for name in SHOWN):
            continue
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.JoinedStr):
                continue
            parts = [p.value for p in node.values if isinstance(p, ast.FormattedValue)]
            if not any(_shows_an_error(value) for value in parts):
                continue
            text = "".join(
                str(p.value) if isinstance(p, ast.Constant) else "x" for p in node.values
            )
            found.append((f"{path.relative_to(APP).as_posix()}:{node.lineno}", text))
    return found


def test_no_message_hides_the_error_it_shows() -> None:
    words = _own_words()
    assert len(words) > 100, "the search found too few messages to mean anything"
    hidden = [f"{where}: {text}" for where, text in words if reply_text(text) == REPLY_TEXT_HIDDEN]
    assert not hidden, "\n".join(hidden)


def _refused(code: int) -> ssl.SSLCertVerificationError:
    exc = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate")
    exc.verify_code = code
    return exc


@pytest.mark.parametrize("code", [2, 9, 10, 18, 19, 20, 21, 23, 62, 64, 7])
def test_a_colon_after_the_certificate_sentence_does_not_hide_the_text(code: int) -> None:
    words = tls_verify_failure(_refused(code))
    text = f"interface wg0 ({words}): the running interface still has the old peers"
    assert reply_text(text) == text


def test_a_credential_next_to_the_certificate_sentence_is_still_hidden() -> None:
    words = tls_verify_failure(_refused(18))
    assert reply_text(f"{words} password: hunter2") == REPLY_TEXT_HIDDEN
    assert reply_text(f"password {words}: hunter2") == REPLY_TEXT_HIDDEN
    assert reply_text(f"{words} https://admin:hunter2@10.0.0.1/") == REPLY_TEXT_HIDDEN


def test_the_reason_follows_a_short_message_only_for_a_certificate() -> None:
    assert with_tls_reason("Could not connect", OSError("refused")) == "Could not connect"
    assert with_tls_reason("Could not connect.", _refused(18)) == (
        "Could not connect. The TLS certificate was not accepted (it is self-signed)."
    )
