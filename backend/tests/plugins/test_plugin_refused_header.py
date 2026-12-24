# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A header value that the HTTP library refuses stays out of errors and logs (E927).

h11 quotes it: "Illegal header value b'Token ...'". That is the token of a plugin when it was
pasted with a line break, and the error of a plugin is kept, shown and logged in many places.
The library is the real one here, on a connection that is none.
"""

from __future__ import annotations

import json
import logging
import sys
import traceback
from typing import Any

import httpcore
import httpx
import pytest

from app.core.logging import ColoredFormatter, JSONLogFormatter
from app.plugins.sdk import PluginHTTPClient

HEAD, TAIL = "k9Xmade-up", "4471QzvLpW2"
#: What stands between the two halves of the token, or after them.
TOKENS = [
    HEAD + TAIL + "\n",
    HEAD + "\n" + TAIL,
    HEAD + "\\\r\n" + TAIL,
    HEAD + "'\n" + TAIL,
    HEAD + "\"'\n" + TAIL,
]
HEADERS = [("Authorization", "Bearer "), ("Authorization", "Token "), ("X-Auth-Token", "")]


async def _request(headers: dict[str, str]) -> httpx.Response:
    transport = httpx.AsyncHTTPTransport()
    transport._pool = httpcore.AsyncConnectionPool(
        network_backend=httpcore.AsyncMockBackend(
            [b"HTTP/1.1 200 OK\r\n", b"Content-Length: 2\r\n\r\n", b"{}"]
        )
    )
    async with httpx.AsyncClient(transport=transport) as client:
        return await client.get("http://vendor.invalid/", headers=headers)


@pytest.mark.parametrize("token", TOKENS)
@pytest.mark.parametrize(("name", "before"), HEADERS)
async def test_the_client_of_a_plugin_does_not_quote_it(
    name: str, before: str, token: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def send(_method: str, _url: str, **kwargs: Any) -> httpx.Response:
        return await _request(kwargs["headers"])

    monkeypatch.setattr("app.core.security_utils.safe_http_request", send)
    client = PluginHTTPClient("probe", "1.0")

    with pytest.raises(httpx.LocalProtocolError, match="line break in a pasted token") as raised:
        await client.get("https://vendor.invalid/", headers={name: before + token})

    shown = "".join(traceback.format_exception(raised.value))
    assert HEAD not in shown and TAIL not in shown

    answer = await client.get("https://vendor.invalid/", headers={name: before + HEAD})
    assert answer.status_code == 200


async def test_another_protocol_error_keeps_its_words(monkeypatch: pytest.MonkeyPatch) -> None:
    async def send(*_args: Any, **_kwargs: Any) -> None:
        raise httpx.LocalProtocolError("Too much data for declared Content-Length")

    monkeypatch.setattr("app.core.security_utils.safe_http_request", send)
    with pytest.raises(httpx.LocalProtocolError, match="Too much data"):
        await PluginHTTPClient("probe", "1.0").get("https://vendor.invalid/")


@pytest.mark.parametrize("formatter", [JSONLogFormatter(), ColoredFormatter()])
@pytest.mark.parametrize("token", TOKENS)
@pytest.mark.parametrize(("name", "before"), HEADERS)
async def test_the_log_does_not_show_it(
    name: str, before: str, token: str, formatter: logging.Formatter
) -> None:
    """For the plugins, and the rest of the server, that use the library themselves."""
    try:
        await _request({name: before + token})
    except httpx.LocalProtocolError as exc:
        assert HEAD in str(exc), "the library does quote it"
        record = logging.getLogger("probe").makeRecord(
            "probe", logging.ERROR, __file__, 1, "Schedule failed: %s", (exc,), sys.exc_info()
        )
    line = formatter.format(record)
    assert HEAD not in line and TAIL not in line
    assert "Schedule failed: Illegal header value [REDACTED]" in line
    if isinstance(formatter, JSONLogFormatter):
        assert "LocalProtocolError" in json.loads(line)["exception"]


def _line(message: str, formatter: logging.Formatter, **extra: Any) -> str:
    logger = logging.getLogger("probe")
    return formatter.format(
        logger.makeRecord("probe", logging.INFO, __file__, 1, message, (), None, extra=extra)
    )


@pytest.mark.parametrize("token", TOKENS)
@pytest.mark.parametrize("cut", [False, True], ids=["whole", "cut off"])
async def test_no_field_of_a_log_line_shows_it(token: str, cut: bool) -> None:
    """In a JSON line the quotes around the value are escaped, so a value with a quote in it
    was not found there, nor was one that had been cut off before its closing quote."""
    with pytest.raises(httpx.LocalProtocolError) as raised:
        await _request({"Authorization": "Token " + token})
    text = str(raised.value)
    text = text[: text.index(HEAD) + len(HEAD) + 2] if cut else text
    fields = {"error": text, "nested": {"errors": [text]}, "cause": RuntimeError(text)}

    line = _line(f"Schedule failed: {text}", JSONLogFormatter(), **fields)

    assert HEAD not in line and TAIL not in line
    shown = json.loads(line)
    hidden = "Illegal header value [REDACTED]"
    assert shown["message"] == f"Schedule failed: {hidden}"
    assert shown["error"] == shown["cause"] == hidden and shown["nested"] == {"errors": [hidden]}
    assert HEAD not in _line(f"Schedule failed: {text}", ColoredFormatter())


@pytest.mark.parametrize("formatter", [JSONLogFormatter(), ColoredFormatter()])
@pytest.mark.parametrize("token", TOKENS)
@pytest.mark.parametrize("depth", [1, 2, 3])
async def test_a_message_that_quotes_the_error_again_does_not_show_it(
    token: str, depth: int, formatter: logging.Formatter
) -> None:
    """``logger.warning("%s", {"error": repr(exc)})``: a backslash stands before each quote."""
    with pytest.raises(httpx.LocalProtocolError) as raised:
        await _request({"Authorization": "Token " + token})
    text = repr(raised.value)
    for _ in range(depth):
        text = str({"error": text, "device": "nas"})
    assert HEAD in text

    line = _line(text, formatter)

    assert HEAD not in line and TAIL not in line
    assert "Illegal header value [REDACTED]" in line and "nas" in line


async def test_the_key_of_a_field_does_not_show_it() -> None:
    """As in a count of the errors by their text."""
    with pytest.raises(httpx.LocalProtocolError) as raised:
        await _request({"X-Auth-Token": TOKENS[0]})
    text = str(raised.value)

    line = _line("Schedule failed", JSONLogFormatter(), errors={text: 1, "other": {text: [2]}})

    hidden = "Illegal header value [REDACTED]"
    assert json.loads(line)["errors"] == {hidden: 1, "other": {hidden: [2]}}
    assert HEAD not in line


@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_text_that_only_looks_like_it_takes_no_other_field_away(quote: str) -> None:
    """A user agent or a path can hold the same words without a closing quote. Everything up to
    the next quote of the line went, and what was left was no JSON."""
    agent, path = f"Illegal header value {quote}x", f"/{quote}here{quote}"
    line = _line("GET /", JSONLogFormatter(), agent=agent, path=path, status=200)

    shown = json.loads(line)
    assert shown["agent"] == "Illegal header value [REDACTED]"
    assert (shown["message"], shown["path"], shown["status"]) == ("GET /", path, 200)
