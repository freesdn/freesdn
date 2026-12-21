# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Downloading a MikroTik backup: the file's real bytes, or an honest refusal.

Found by the 27.01 API sweep on the lab CHR 7.25.2 (2026-12-10): a 30 KB binary backup
downloaded as an empty file with a 200 (RouterOS's REST API carries no ``contents`` for
a binary file), a missing file the same, and the metadata of a missing file answered
the router's 400 "no such command prefix" (and, had it passed, a made-up row with only
the name). ``/file/read`` hands the bytes over in chunks of at most 32 KiB, raw in the
JSON string (the answer is not valid UTF-8), so it is read as Latin-1.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient
from app.services.adapter_mikrotik_system import GatewayMikrotikSystemService

# Every byte value, so a quote, a backslash, control bytes and high bytes all cross.
DATA = bytes(range(256)) * 200  # 51,200 bytes: two chunks of 32 KiB
NAME = "nightly.backup"


def _routeros_body(chunk: bytes) -> bytes:
    """``/file/read``'s answer the way RouterOS writes it: JSON syntax escaped, control
    bytes as ``\\u00XX``, high bytes partly raw (not UTF-8) and partly escaped."""
    out = bytearray(b'[{"data":"')
    for i, b in enumerate(chunk):
        if b == 0x22:
            out += b'\\"'
        elif b == 0x5C:
            out += b"\\\\"
        elif b < 0x20 or (b >= 0x80 and i % 2):
            out += b"\\u%04x" % b
        else:
            out.append(b)
    out += b'"}]'
    return bytes(out)


def _router(row: dict[str, Any] | None, data: bytes = DATA, *, missing: str | None = None):
    """A client whose router has ``row`` as ``/file/<NAME>`` and ``data`` behind
    ``/file/read``. ``missing``: the detail RouterOS answers an unknown name or a
    missing ``/file/read`` with (400)."""
    c = MikroTikClient(host="192.0.2.1", username="u", password="p", port=80, use_ssl=False)
    seen: list[tuple[str, str, Any]] = []

    async def request(method: str, path: str, **kw: Any) -> Any:
        seen.append((method, path, kw.get("json")))
        resp = MagicMock(status_code=200, text="x", headers={})
        if method == "GET" and path.startswith("/rest/file/"):
            if row is None:
                resp.status_code = 400
                resp.json.return_value = {
                    "error": 400,
                    "message": "Bad Request",
                    "detail": "no such command prefix",
                }
            else:
                resp.json.return_value = [row]
            return resp
        if method == "POST" and path == "/rest/file/read":
            if missing:
                resp.status_code = 400
                resp.json.return_value = {"error": 400, "message": "Bad Request", "detail": missing}
                return resp
            body = kw["json"]
            off, size = int(body["offset"]), int(body["chunk-size"])
            resp.content = _routeros_body(data[off : off + size])
            return resp
        raise AssertionError(f"unexpected {method} {path}")

    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(side_effect=request)
    c._client = http
    return c, seen


async def test_a_binary_backup_comes_back_byte_for_byte_in_chunks() -> None:
    c, seen = _router({"name": NAME, "size": str(len(DATA)), "type": "backup"})
    assert await c.download_backup_file(NAME) == DATA
    reads = [body for method, path, body in seen if path == "/rest/file/read"]
    assert [(r["offset"], r["chunk-size"]) for r in reads] == [("0", "32768"), ("32768", "32768")]
    assert all(r["file"] == NAME for r in reads)


async def test_the_router_s_answer_is_not_utf8() -> None:
    """The reason for Latin-1: the body as RouterOS sends it does not decode as UTF-8."""
    with pytest.raises(UnicodeDecodeError):
        _routeros_body(DATA[:1024]).decode("utf-8")
    assert (
        json.loads(_routeros_body(DATA[:1024]).decode("latin-1"))[0]["data"].encode("latin-1")
        == DATA[:1024]
    )


async def test_a_text_export_comes_from_its_row_without_a_file_read() -> None:
    text = "# 2026-12-10 by RouterOS 7.25.2\n/system identity\nset name=lab\n"
    c, seen = _router({"name": "lab.rsc", "size": str(len(text)), "contents": text})
    assert await c.download_backup_file("lab.rsc") == text.encode()
    assert [p for _m, p, _b in seen] == ["/rest/file/lab.rsc"]


async def test_a_missing_file_is_none_not_an_empty_file() -> None:
    c, _seen = _router(None)
    assert await c.download_backup_file(NAME) is None
    assert await c.get_backup_metadata(NAME) == {}


async def test_a_short_read_raises_instead_of_a_damaged_file() -> None:
    c, _seen = _router({"name": NAME, "size": str(len(DATA) + 10), "type": "backup"})
    with pytest.raises(MikroTikAPIError) as short:
        await c.download_backup_file(NAME)
    assert f"{len(DATA)} of the {len(DATA) + 10} bytes" in str(short.value)


async def test_another_kind_of_file_is_refused_before_any_request() -> None:
    c, seen = _router({"name": "hotspot/login.html", "size": "10"})
    with pytest.raises(ValueError, match="Only backup"):
        await c.download_backup_file("login.html")
    assert seen == []


async def test_a_file_above_the_cap_is_refused() -> None:
    c, seen = _router({"name": NAME, "size": str(65 * 1024 * 1024), "type": "backup"})
    with pytest.raises(ValueError, match="Winbox"):
        await c.download_backup_file(NAME)
    assert not [p for _m, p, _b in seen if p == "/rest/file/read"]


async def test_the_file_read_works_in_read_only_mode(monkeypatch) -> None:
    """``/file/read`` changes nothing: a read, not a write the read-only lock refuses."""
    import app.adapters.mikrotik.client as client_mod

    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)
    c, _seen = _router({"name": NAME, "size": str(len(DATA)), "type": "backup"})
    assert await c.download_backup_file(NAME) == DATA


def _service(client: Any) -> GatewayMikrotikSystemService:
    svc = GatewayMikrotikSystemService.__new__(GatewayMikrotikSystemService)
    svc._resolve_controller_or_gateway = AsyncMock(return_value=SimpleNamespace())
    svc._get_client = AsyncMock(return_value=client)
    return svc


async def test_the_service_answers_the_bytes() -> None:
    c, _seen = _router({"name": NAME, "size": str(len(DATA)), "type": "backup"})
    assert await _service(c).stream_backup_content(uuid4(), uuid4(), NAME) == (NAME, DATA)


@pytest.mark.parametrize(
    ("row", "missing", "name", "status", "words"),
    [
        (None, None, NAME, 404, "no file named nightly.backup"),
        ({"name": NAME, "size": "100"}, "no such command or directory (read)", NAME, 501, "Winbox"),
        ({"name": "x"}, None, "notes.txt", 400, "Only backup"),
    ],
)
async def test_the_service_refuses_honestly(
    row: Any, missing: str | None, name: str, status: int, words: str
) -> None:
    c, _seen = _router(row, missing=missing)
    with pytest.raises(HTTPException) as refused:
        await _service(c).stream_backup_content(uuid4(), uuid4(), name)
    assert refused.value.status_code == status and words in refused.value.detail
