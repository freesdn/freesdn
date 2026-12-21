# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Leaving ``async with adapter`` keeps what the block did or raised (G10-16).

A disconnect that failed on the way out replaced the block's outcome: a tunnel push
that returned the id the gateway saved lost it to its client's close error, and the
staged change never recorded it. The failure is now logged,
by its type only.
"""

from __future__ import annotations

import logging
from typing import Any

import pytest

from app.adapters.base import BaseAdapter

SECRET = "close-error-with-a-private-detail"


class _Adapter(BaseAdapter):
    async def connect(self) -> bool:
        self._connected = True
        return True

    async def disconnect(self) -> None:
        raise RuntimeError(SECRET)


_Adapter.__abstractmethods__ = frozenset()


def _adapter() -> Any:
    return _Adapter("192.0.2.10", "user", "secret")


async def test_a_push_s_saved_id_survives_a_failed_disconnect(caplog) -> None:
    async def push() -> str:
        async with _adapter():
            return "saved-instance-id"

    with caplog.at_level(logging.WARNING):
        assert await push() == "saved-instance-id"

    assert "closing the connection to the device failed (RuntimeError)" in caplog.text
    assert SECRET not in caplog.text


async def test_the_block_s_own_error_is_the_one_raised() -> None:
    with pytest.raises(ValueError, match="the device refused"):
        async with _adapter():
            raise ValueError("the device refused")


def test_every_adapter_exits_as_the_base_does() -> None:
    """Proxmox exited on its own and let a failed disconnect replace a migration's
    accepted task id."""
    import importlib
    import pkgutil

    import app.adapters as adapters
    from app.adapters.base import BaseAdapter

    for module in pkgutil.walk_packages(adapters.__path__, "app.adapters."):
        if module.name.endswith(".adapter"):
            importlib.import_module(module.name)

    def _all(cls: type) -> list[type]:
        return [cls, *(sub for child in cls.__subclasses__() for sub in _all(child))]

    adapters_found = [cls for cls in _all(BaseAdapter) if cls.__module__.startswith("app.")]
    assert any(cls.__name__ == "ProxmoxAdapter" for cls in adapters_found)
    own = [cls.__name__ for cls in adapters_found if cls.__aexit__ is not BaseAdapter.__aexit__]
    assert own == []
