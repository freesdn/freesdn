# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The first request to a new API process does not build the routes of all others (E1898).

An address that comes late in the list, /metrics for one, took 1.9 seconds then, in which
the process answered nobody. A process is replaced every 1,000 requests.
"""

from __future__ import annotations

import inspect
from unittest.mock import patch

import httpx
from fastapi import APIRouter, FastAPI
from fastapi.routing import _IncludedRouter
from starlette.routing import Match, Mount
from starlette.types import Scope

from app.core.startup import build_routes


def _an_app() -> FastAPI:
    app, version = FastAPI(), APIRouter()
    for name in ("sites", "devices", "metrics"):
        part = APIRouter()

        async def answer(name: str = name) -> str:
            return name

        part.add_api_route("/", answer)
        part.add_api_route("/{number}", answer)
        version.include_router(part, prefix=f"/{name}")
    app.include_router(version, prefix="/api")
    return app


async def _built_for(app: FastAPI, address: str) -> int:
    with patch.object(
        _IncludedRouter,
        "_build_effective_context",
        autospec=True,
        side_effect=_IncludedRouter._build_effective_context,
    ) as built:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://api"
        ) as client:
            assert (await client.get(address)).status_code == 200
    return built.call_count


async def test_a_request_builds_no_routes_after_the_start() -> None:
    app = _an_app()
    build_routes(app)

    assert await _built_for(app, "/api/metrics/") == 0


async def test_a_plugin_whose_routes_cannot_be_built_does_not_stop_the_others() -> None:
    """Each request passes it on the way to its own route, and failed there (E1920)."""

    class Broken(Mount):
        def matches(self, scope: Scope) -> tuple[Match, Scope]:
            raise RuntimeError("a route of this plugin is wrong")

    app = FastAPI()
    app.router.routes.append(Broken("/plugin", app=FastAPI()))
    app.include_router(_an_app().router)

    build_routes(app)

    built = app.router.routes[-1]
    assert isinstance(built, _IncludedRouter) and built._effective_candidates_version is not None
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api"
    ) as client:
        answers = [
            (await client.get(path)).status_code for path in ("/api/metrics/", "/plugin", "/x")
        ]
    assert answers == [200, 404, 404]


async def test_without_it_the_first_one_builds_them_all() -> None:
    """If FastAPI does not do that any more, ``build_routes`` can go."""
    assert await _built_for(_an_app(), "/api/metrics/") == 6


def test_the_api_builds_them_before_it_serves_and_after_the_plugins() -> None:
    from app import main

    source = inspect.getsource(main.lifespan)

    assert source.index("load_all_plugins(") < source.index("build_routes(app)")
    assert source.index("build_routes(app)") < source.index("\n    yield\n")


def test_all_routes_of_the_real_api_are_built() -> None:
    from app.main import app

    build_routes(app)

    waiting = [route for route in app.router.routes if isinstance(route, _IncludedRouter)]
    built = 0
    while waiting:
        router = waiting.pop()
        assert router._effective_candidates_version is not None
        for candidate in router._effective_candidates:
            if isinstance(candidate, _IncludedRouter):
                waiting.append(candidate)
            else:
                built += 1
    assert built > 1_000
