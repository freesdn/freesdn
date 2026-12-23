"""The 802.1X controller routes say when a controller type has no 802.1X.

Only Omada's adapter implements 802.1X. The base adapter's reads answer an empty
configuration and no events, so a MikroTik, OpenWrt, OPNsense or Proxmox controller
answered 200 to all four 802.1X reads, the RADIUS read with ports 1812/1813, as if 802.1X
were only not set up (lab sweep 2026-12-10). Now the six routes answer 501 "Operation not
supported" for such a type, as their sibling routes do, before any call to the device.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException, Response

from app.adapters.base import BaseAdapter
from app.adapters.omada.adapter import OmadaAdapter
from app.api.v1.endpoints import controllers

READS = ["get_dot1x_config", "get_dot1x_auth_events", "get_radius_servers", "get_dot1x_stats"]
WRITES = ["update_dot1x_config", "update_radius_servers"]


class Plain:
    """An adapter that keeps the base 802.1X methods (every type but Omada)."""

    get_dot1x_config = BaseAdapter.get_dot1x_config
    get_dot1x_auth_events = BaseAdapter.get_dot1x_auth_events
    update_dot1x_config = BaseAdapter.update_dot1x_config

    async def __aenter__(self) -> Any:
        raise AssertionError("no device call for a type without 802.1X")

    async def __aexit__(self, *_: Any) -> None:
        return None


def _plain() -> Any:
    return Plain()


def _controller(kind: str) -> Any:
    c = MagicMock()
    c.type = kind
    c.controller_type = kind
    return c


@pytest.mark.parametrize("route", READS + WRITES)
async def test_a_type_without_dot1x_is_501_before_the_device(
    route: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def resolve(*_: Any, **__: Any) -> Any:
        return _controller("mikrotik"), _plain()

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", resolve)
    kwargs: dict[str, Any] = {
        "controller_id": uuid4(),
        "session": MagicMock(),
        "current_user": MagicMock(),
    }
    if route == "update_dot1x_config":
        kwargs["config"] = {"enabled": False}
    if route == "update_radius_servers":
        kwargs["config"] = MagicMock()
    if route in ("get_dot1x_config", "get_radius_servers"):
        kwargs["response"] = Response()
    if route in ("get_dot1x_auth_events", "get_dot1x_stats"):
        kwargs["limit"] = 10
    with pytest.raises(HTTPException) as exc:
        await getattr(controllers, route)(**kwargs)
    assert exc.value.status_code == 501
    assert exc.value.detail == "Operation not supported by mikrotik controller"


def test_omada_keeps_its_dot1x() -> None:
    # The check is "the adapter overrides get_dot1x_config": Omada does.
    assert OmadaAdapter.get_dot1x_config is not BaseAdapter.get_dot1x_config
    controllers._require_dot1x(_controller("omada"), OmadaAdapter.__new__(OmadaAdapter))


def test_a_double_without_the_method_is_left_to_the_route() -> None:
    controllers._require_dot1x(_controller("x"), object())


# An Omada 6.3 controller refuses fields its 802.1X does not have before sending anything
# (0c8da6f57). The routes answered that with 502, as if the controller had failed.


def _omada_refusing(monkeypatch: pytest.MonkeyPatch, fields: str) -> list[str]:
    from app.adapters.base import AdapterResult

    sent: list[str] = []

    async def resolve(*_: Any, **__: Any) -> Any:
        return _controller("omada"), OmadaAdapter.__new__(OmadaAdapter)

    async def write(*_: Any, feature: str, **__: Any) -> Any:
        sent.append(feature)
        refused = f"Not settings of this controller's 802.1X: {fields}; nothing was sent"
        return AdapterResult.fail(refused, error_code="DOT1X_UNKNOWN_FIELDS", message=refused)

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", resolve)
    monkeypatch.setattr(controllers, "write_controller_config", write)
    return sent


async def test_a_setting_the_controller_does_not_have_is_the_callers_422(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _omada_refusing(monkeypatch, "radius_host")
    with pytest.raises(HTTPException) as exc:
        await controllers.update_dot1x_config(
            controller_id=uuid4(),
            config={"radius_host": "192.0.2.10"},
            session=MagicMock(),
            current_user=MagicMock(),
        )
    assert sent == ["controller.dot1x"]
    assert exc.value.status_code == 422
    assert "radius_host" in exc.value.detail and "nothing was sent" in exc.value.detail


async def test_the_radius_push_the_controller_cannot_take_is_501(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _omada_refusing(monkeypatch, "acct_port, auth_port")
    with pytest.raises(HTTPException) as exc:
        await controllers.update_radius_servers(
            controller_id=uuid4(),
            config=controllers.RadiusConfigUpdate(),
            session=MagicMock(),
            current_user=MagicMock(),
        )
    assert sent == ["controller.dot1x.radius"]
    assert exc.value.status_code == 501
    assert exc.value.detail.startswith("FreeSDN cannot set RADIUS servers on this controller")
    assert "auth_port" in exc.value.detail


async def test_a_controller_failure_is_still_502(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.adapters.base import AdapterResult

    async def resolve(*_: Any, **__: Any) -> Any:
        return _controller("omada"), OmadaAdapter.__new__(OmadaAdapter)

    async def write(*_: Any, **__: Any) -> Any:
        return AdapterResult.fail("kept nothing", error_code="DOT1X_NOT_KEPT", message="x")

    monkeypatch.setattr(controllers, "_get_controller_and_adapter", resolve)
    monkeypatch.setattr(controllers, "write_controller_config", write)
    with pytest.raises(HTTPException) as exc:
        await controllers.update_dot1x_config(
            controller_id=uuid4(),
            config={"enable": True},
            session=MagicMock(),
            current_user=MagicMock(),
        )
    assert exc.value.status_code == 502
