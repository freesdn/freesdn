"""The 802.1X and RADIUS reads show a RADIUS server's shared secret as ``***``.

Both reads need only ``controller:read``, which a viewer holds, and returned the
controller's 802.1X configuration as it came, shared secrets included. A write that
sends the mask back is refused: it would become the server's secret.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException, Response

from app.api.v1.endpoints import controllers

SECRET = "radius-shared-synthetic"
CONFIG = {
    "enable": True,
    "authServer": {"ip": "10.0.0.5", "port": 1812, "secret": SECRET},
    "authServerSecondary": {"ip": "10.0.0.6", "port": 1812, "radiusSecret": SECRET},
    "acctServer": {"ip": "10.0.0.5", "port": 1813, "sharedSecret": SECRET},
    "nasId": "lab-nas",
}


class Dot1x:
    """An adapter with its own 802.1X (as Omada's): reads answer CONFIG."""

    def __init__(self) -> None:
        self.writes: list[Any] = []

    async def get_dot1x_config(self) -> dict[str, Any]:
        return CONFIG

    async def update_dot1x_config(self, config: dict[str, Any]) -> Any:
        self.writes.append(config)
        return {"success": True}

    async def __aenter__(self) -> Any:
        return self

    async def __aexit__(self, *_: Any) -> None:
        return None


@pytest.fixture
def device(monkeypatch: pytest.MonkeyPatch) -> Dot1x:
    adapter = Dot1x()
    controller = MagicMock()
    controller.type = controller.controller_type = "omada"

    async def resolve(*_: Any, **__: Any) -> Any:
        return controller, adapter

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", resolve)
    return adapter


def _call() -> dict[str, Any]:
    return {"controller_id": uuid4(), "session": MagicMock(), "current_user": MagicMock()}


async def test_the_dot1x_read_shows_no_secret(device: Dot1x) -> None:
    answer = await controllers.get_dot1x_config(**_call(), response=Response())

    assert SECRET not in str(answer)
    assert answer["authServer"] == {"ip": "10.0.0.5", "port": 1812, "secret": "***"}
    assert answer["nasId"] == "lab-nas"


async def test_the_radius_read_shows_no_secret(device: Dot1x) -> None:
    answer = await controllers.get_radius_servers(**_call(), response=Response())

    assert SECRET not in str(answer)
    assert answer["auth_server"]["secret"] == "***"
    assert answer["auth_server_secondary"]["radiusSecret"] == "***"
    assert answer["acct_server"]["sharedSecret"] == "***"
    assert answer["auth_server"]["ip"] == "10.0.0.5"


async def test_a_write_that_sends_the_mask_back_is_refused(device: Dot1x) -> None:
    with pytest.raises(HTTPException) as dot1x:
        await controllers.update_dot1x_config(
            **_call(), config={"authServer": {"ip": "10.0.0.5", "secret": "***"}}
        )
    radius = controllers.RadiusConfigUpdate(
        auth_server=controllers.RadiusServerIn(ip="10.0.0.5", secret="***")
    )
    with pytest.raises(HTTPException) as servers:
        await controllers.update_radius_servers(**_call(), config=radius)

    assert dot1x.value.status_code == servers.value.status_code == 422
    assert device.writes == []
