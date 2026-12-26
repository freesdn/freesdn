# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A standalone camera has its own web port, apart from its RTSP port.

``Camera.port`` is the RTSP port (the stream URL is built from it), but FreeSDN also
calls the camera's web API (Hikvision ISAPI, ONVIF). That port was guessed: 80 for
Hikvision and the RTSP port for every other vendor, so a standalone ONVIF camera with
the default port was called on 554 (PLAN-27.01, the ONVIF web-port item). ``web_port``
holds it; cameras without one keep the old rule.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.modules.cameras.models import Camera
from app.modules.cameras.schemas import (
    CameraCreateRequest,
    CameraResponse,
    CameraUpdateRequest,
)
from app.modules.cameras.service import CameraError, CameraService, camera_web_port


def _camera(vendor: str | None, web_port: Any, port: int = 554) -> SimpleNamespace:
    return SimpleNamespace(vendor=vendor, port=port, web_port=web_port)


@pytest.mark.parametrize("vendor", ["hikvision", "onvif", "dahua", None])
def test_the_camera_s_own_web_port_is_used_for_every_vendor(vendor: str | None) -> None:
    assert camera_web_port(_camera(vendor, 8443), None) == 8443
    assert camera_web_port(_camera(vendor, 8443), None, "onvif") == 8443


def test_a_camera_behind_an_nvr_is_reached_through_the_nvr() -> None:
    assert camera_web_port(_camera("hikvision", 8443), SimpleNamespace(port=8080)) == 8080


@pytest.mark.parametrize("web_port", [None, 0, 65536, True, "8443"])
def test_without_a_usable_web_port_the_old_rule_stays(web_port: Any) -> None:
    assert camera_web_port(_camera("hikvision", web_port), None) == 80
    assert camera_web_port(_camera("onvif", web_port, 8899), None) == 8899


def test_the_model_keeps_it_apart_from_the_rtsp_port() -> None:
    columns = Camera.__table__.c
    assert columns.web_port.nullable is True
    assert columns.port.default.arg == 554
    checks = {c.name for c in Camera.__table__.constraints}
    # The naming convention prefixes the declared name; migration 040 spells this one
    # literally, so both build the same constraint.
    assert "ck_cameras_ck_cameras_web_port" in checks


def test_the_api_takes_and_shows_it() -> None:
    body = {"name": "cam", "site_id": str(uuid4()), "ip_address": "192.0.2.21"}
    assert CameraCreateRequest(**body).web_port is None
    assert CameraCreateRequest(**body, web_port=8080).web_port == 8080
    assert CameraUpdateRequest(web_port=443).web_port == 443
    assert "web_port" in CameraResponse.model_fields


@pytest.mark.parametrize("bad", [0, 65536, -1])
def test_a_web_port_that_is_not_one_is_refused(bad: int) -> None:
    body = {"name": "cam", "site_id": str(uuid4()), "ip_address": "192.0.2.21"}
    with pytest.raises(ValidationError):
        CameraCreateRequest(**body, web_port=bad)
    with pytest.raises(ValidationError):
        CameraUpdateRequest(web_port=bad)


class _Db:
    async def commit(self) -> None:
        pass

    async def refresh(self, _obj: Any) -> None:
        pass


def _service(camera: Any) -> CameraService:
    svc = CameraService.__new__(CameraService)
    svc.db = _Db()  # type: ignore[assignment]

    async def get_camera(*_a: Any, **_k: Any) -> Any:
        return camera

    svc.get_camera = get_camera  # type: ignore[method-assign]
    return svc


def _stored() -> SimpleNamespace:
    return SimpleNamespace(
        ip_address="192.0.2.30",
        port=554,
        web_port=None,
        password_encrypted="sealed",
        nvr_id=None,
        rtsp_main_stream=None,
        rtsp_sub_stream=None,
        snapshot_url=None,
    )


async def test_an_update_sets_and_clears_the_web_port() -> None:
    camera = _stored()
    await _service(camera).update_camera(uuid4(), {"web_port": 8080})
    assert (camera.web_port, camera.port) == (8080, 554)
    await _service(camera).update_camera(uuid4(), {"web_port": None})
    assert camera.web_port is None


async def test_an_update_refuses_a_web_port_out_of_range() -> None:
    camera = _stored()
    with pytest.raises(CameraError):
        await _service(camera).update_camera(uuid4(), {"web_port": 70000})
    assert camera.web_port is None


# ─── Discover's import of a standalone camera ──────────────────────────────────


@pytest.mark.parametrize(
    ("rtsp_main", "rtsp_port"),
    [
        ("rtsp://***:***@192.0.2.9:554/Streaming/channels/101", 554),
        ("rtsp://192.0.2.9:8554/live", 8554),
        ("rtsp://192.0.2.9/live", 554),  # the URL names no port
    ],
)
async def test_an_import_keeps_the_web_port_apart_from_the_rtsp_port(
    rtsp_main: str, rtsp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Discover reaches the camera on its web port; the import stored that as
    ``port``, the RTSP port the stream URL is built from (UI review 2026-12-07)."""
    from unittest.mock import AsyncMock, MagicMock

    from app.modules.cameras.service import NVRDiscoveryService

    db = MagicMock()
    db.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: None))
    db.commit, db.refresh, db.scalar = AsyncMock(), AsyncMock(), AsyncMock()
    service = NVRDiscoveryService(db)
    info = {"success": True, "serial_number": "SN1", "vendor": "Hikvision"}
    monkeypatch.setattr(service, "test_connection", AsyncMock(return_value=info))
    adapter = MagicMock(disconnect=AsyncMock())
    adapter.get_rtsp_url = MagicMock(return_value=rtsp_main)
    monkeypatch.setattr(service, "_connect_autodetect", AsyncMock(return_value=adapter))

    await service.import_standalone_camera(
        organization_id=uuid4(),
        site_id=uuid4(),
        host="192.0.2.9",
        port=8080,
        username="u",
        password="p",
    )

    camera = db.add.call_args.args[0]
    assert (camera.web_port, camera.port) == (8080, rtsp_port)
