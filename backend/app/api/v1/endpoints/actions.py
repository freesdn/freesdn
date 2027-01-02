# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Retired device actions: each route answers 410 Gone and names the route to use.

The area repeated routes that work elsewhere, built clients only for Omada and
Hikvision (every other controller got 400 "No adapter for controller type"), and
looked for camera device rows the cameras module never writes, so no camera added
in FreeSDN was reachable through it. No page used it. Retired in 27.01 (project
decision D2, 2026-12-11); the routes are removed in 27.02.
"""

from typing import Annotated, Any, NoReturn

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.dependencies import CurrentUser, require_permissions

router = APIRouter()

_GONE: dict[int | str, dict[str, Any]] = {
    status.HTTP_410_GONE: {"description": "Retired in 27.01; the detail names the route to use."}
}


def _gone(instead: str) -> NoReturn:
    raise HTTPException(
        status_code=status.HTTP_410_GONE,
        detail=f"This route was retired in 27.01 and is removed in 27.02. Use {instead}.",
    )


@router.post("/poe/cycle", deprecated=True, status_code=status.HTTP_410_GONE, responses=_GONE)
async def cycle_poe_port(
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:action"))],
) -> None:
    """Retired: use POST /api/v1/switches/{switch_id}/ports/{port_index}/poe/cycle."""
    _gone("POST /api/v1/switches/{switch_id}/ports/{port_index}/poe/cycle")


@router.post(
    "/wifi/ssid/toggle", deprecated=True, status_code=status.HTTP_410_GONE, responses=_GONE
)
async def toggle_ssid(
    current_user: Annotated[CurrentUser, Depends(require_permissions("controller:action"))],
) -> None:
    """Retired: use POST /api/v1/network/wifi/{wifi_id}/toggle with {"enabled": true|false}."""
    _gone('POST /api/v1/network/wifi/{wifi_id}/toggle with {"enabled": true|false}')


@router.post("/camera/snapshot", deprecated=True, status_code=status.HTTP_410_GONE, responses=_GONE)
async def get_camera_snapshot(
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:action"))],
) -> None:
    """Retired: use GET /api/v1/cameras/{camera_id}/snapshot."""
    _gone("GET /api/v1/cameras/{camera_id}/snapshot")


@router.get(
    "/camera/{device_id}/rtsp", deprecated=True, status_code=status.HTTP_410_GONE, responses=_GONE
)
async def get_camera_rtsp_url(
    device_id: str,
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:action"))],
) -> None:
    """Retired: use GET /api/v1/cameras/{camera_id}/stream?protocol=rtsp.

    Unlike this route, that one needs cameras.access and its URL carries the camera's login.
    """
    _gone(
        "GET /api/v1/cameras/{camera_id}/stream?protocol=rtsp (it needs cameras.access, "
        "and its URL carries the camera's login)"
    )


@router.post("/reboot", deprecated=True, status_code=status.HTTP_410_GONE, responses=_GONE)
async def reboot_device(
    current_user: Annotated[CurrentUser, Depends(require_permissions("device:admin"))],
) -> None:
    """Retired: use POST /api/v1/devices/{device_id}/reboot?confirm=true."""
    _gone("POST /api/v1/devices/{device_id}/reboot?confirm=true")
