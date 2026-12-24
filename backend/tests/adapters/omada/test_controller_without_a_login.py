# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E854: a controller that FreeSDN holds too little of to connect to.

Every live page of it answered 500 "Internal server error", as if FreeSDN had a fault,
where the operator only has to enter the login."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from app.core.middleware import setup_exception_handlers
from app.services.adapter_factory import build_adapter_for_controller


def _controller(**stored: Any) -> SimpleNamespace:
    row = {
        "controller_type": "omada",
        "host": "192.0.2.10",
        "port": 8043,
        "username": "viewer",
        "password": "synthetic",
        "connection_mode": "local",
        "config": {},
    }
    return SimpleNamespace(**(row | stored))


async def _page_of(controller: SimpleNamespace) -> httpx.Response:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/page")
    async def page() -> dict[str, bool]:
        async with build_adapter_for_controller(controller):
            pytest.fail("connected without a login")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get("/page")


@pytest.mark.parametrize(
    ("stored", "says"),
    [
        ({"username": None, "password": None}, "no complete login"),
        ({"password": None}, "no complete login"),
        ({"connection_mode": "cloud", "client_id": "synthetic"}, "client_secret, omada_id"),
        (
            {
                "connection_mode": "cloud",
                "client_id": "synthetic",
                "client_secret": "synthetic",
                "omada_id": "synthetic",
                "cloud_region": "mars",
            },
            "Unknown cloud region 'mars'",
        ),
    ],
    ids=["no login", "no password", "cloud, half entered", "cloud, no such region"],
)
async def test_its_pages_say_what_is_missing(stored: dict[str, Any], says: str) -> None:
    answer = await _page_of(_controller(**stored))

    assert answer.status_code == 409, answer.text
    assert says in answer.json()["error"]["message"]
