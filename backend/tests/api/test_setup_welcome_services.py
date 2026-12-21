# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The setup wizard's service list leaves out an optional service a tier does not run.

A fresh lite install (no ``monitoring`` profile, so no Flower) showed "Flower:
unreachable" on the wizard's first page. Flower is listed when it answers and left
out when it does not; a core service that does not answer is still listed as
unreachable.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import pytest

from app.setup import service as setup_service
from app.setup.service import SetupService


class _Writer:
    def close(self) -> None:
        return None

    async def wait_closed(self) -> None:
        return None


def _patch(monkeypatch: pytest.MonkeyPatch, answering: set[str]) -> None:
    async def open_connection(host: str, port: int) -> tuple[None, _Writer]:
        if host in answering:
            return None, _Writer()
        raise OSError("refused")

    async def consuming(timeout: float = 2.0) -> bool:
        return "worker" in answering

    def getaddrinfo(host: str, *args: Any, **kwargs: Any) -> list[Any]:
        if host in answering:
            return []
        raise socket.gaierror("no such host")

    monkeypatch.setattr(asyncio, "open_connection", open_connection)
    monkeypatch.setattr(setup_service, "_a_worker_is_consuming", consuming)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


async def _names(monkeypatch: pytest.MonkeyPatch, answering: set[str]) -> dict[str, bool]:
    _patch(monkeypatch, answering)
    svc = SetupService.__new__(SetupService)
    return {s.name: s.reachable for s in await svc._probe_docker_services()}


LITE = {"postgres", "logdb", "redis", "api", "worker", "scheduler", "edge"}


async def test_lite_install_does_not_list_flower(monkeypatch: pytest.MonkeyPatch) -> None:
    names = await _names(monkeypatch, LITE)
    assert "Flower" not in names
    assert all(names.values()), names


async def test_flower_is_listed_when_it_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    names = await _names(monkeypatch, LITE | {"flower"})
    assert names["Flower"] is True


async def test_a_core_service_that_does_not_answer_is_still_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    names = await _names(monkeypatch, LITE - {"redis"})
    assert names["Redis"] is False
    assert "Flower" not in names
