"""A viewer sees hotspot voucher codes masked.

The voucher read needs only ``controller:read``, which a viewer holds, and returned each
voucher's code, a guest's login to the network. Omada 6.3 serves the read since piece OM.
Only a caller who may create vouchers
(``controller:update``) sees the codes.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import Response

from app.api.v1.endpoints import controllers

ROWS = [
    {"id": "v-1", "code": "8306-1147", "duration": 60},
    {"id": "v-2", "code": "", "duration": 60},
]


class Vouchers:
    async def get_vouchers(self) -> list[dict[str, Any]]:
        return ROWS

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None


def _user(*permissions: str, site_level: str = "write") -> Any:
    user = MagicMock()
    user.has_permission.side_effect = lambda p: p in permissions
    user.site_level_allows.side_effect = lambda _p, _site: site_level in ("write", "admin")
    return user


@pytest.fixture(autouse=True)
def _device(monkeypatch: pytest.MonkeyPatch) -> None:
    controller = MagicMock()
    controller.type = controller.controller_type = "omada"

    async def resolve(*_: Any, **__: Any) -> Any:
        return controller, Vouchers()

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", resolve)


async def _read(user: Any) -> Any:
    return await controllers.get_vouchers(
        controller_id=uuid4(), session=MagicMock(), current_user=user, response=Response()
    )


async def test_a_viewer_sees_voucher_codes_masked() -> None:
    rows = await _read(_user("controller:read"))

    assert [r["code"] for r in rows] == ["***", ""]
    assert "8306-1147" not in str(rows)
    assert rows[0]["duration"] == 60


async def test_a_caller_who_may_create_vouchers_sees_the_codes() -> None:
    rows = await _read(_user("controller:read", "controller:update"))

    assert rows[0]["code"] == "8306-1147"


async def test_a_read_grant_at_the_site_sees_the_codes_masked() -> None:
    """a site admin's role carries
    controller:update, but a read grant at the controller's site lets no voucher be
    made there, so its holder does not see the codes either."""
    rows = await _read(_user("controller:read", "controller:update", site_level="read"))

    assert [r["code"] for r in rows] == ["***", ""]
