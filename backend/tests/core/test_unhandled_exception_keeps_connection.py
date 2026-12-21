# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An unhandled exception answers 500 without escaping the application (lab, 2026-12-10).

Starlette's catch-all handler sends the 500 and then re-raises; uvicorn closes the
connection on that, and Caddy had often already sent the next request on it. Every
POST straight after a 500 answered 502 on the lab (4 of 4). The ASGI transport
re-raises whatever escapes the application, which is how these tests see it.
"""

from __future__ import annotations

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from httpx import ASGITransport, AsyncClient

from app.core.middleware import setup_exception_handlers, setup_middleware


def _app() -> FastAPI:
    app = FastAPI()

    @app.get("/boom")
    async def boom() -> dict:
        raise RuntimeError("synthetic fault")

    @app.get("/teapot")
    async def teapot() -> dict:
        raise HTTPException(status_code=418, detail="short and stout")

    @app.get("/ok")
    async def ok() -> dict:
        return {"ok": True}

    @app.get("/stream")
    async def stream() -> StreamingResponse:
        async def body():
            yield b"first"
            raise RuntimeError("after the response started")

        return StreamingResponse(body())

    setup_middleware(app, enable_rate_limiting=False)
    setup_exception_handlers(app)
    return app


async def test_an_unhandled_exception_is_a_plain_500_with_the_request_id():
    async with AsyncClient(transport=ASGITransport(app=_app()), base_url="http://t") as client:
        response = await client.get("/boom")
        after = await client.get("/ok")
    assert response.status_code == 500
    body = response.json()["error"]
    assert body["message"] == "Internal server error"
    assert body["request_id"]
    assert response.headers.get("X-Request-ID") == body["request_id"]
    assert after.status_code == 200


async def test_handled_exceptions_are_unchanged():
    async with AsyncClient(transport=ASGITransport(app=_app()), base_url="http://t") as client:
        response = await client.get("/teapot")
    assert response.status_code == 418


async def test_a_fault_after_the_response_started_still_escapes():
    async with AsyncClient(transport=ASGITransport(app=_app()), base_url="http://t") as client:
        with pytest.raises(RuntimeError, match="after the response started"):
            await client.get("/stream")
