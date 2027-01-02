# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Which PTZ controls a camera offers, as it said itself, and ``has_ptz`` by it (E1811).

The poll stored the answer and nothing used it: the camera page and every PTZ request ask
``has_ptz``, which only a PATCH through the API ever set, so a PTZ camera added in the
dialog or by its import could not be moved.
"""

from __future__ import annotations

from typing import Any

#: The camera type that says a camera can be moved.
PTZ_TYPE = "ptz_camera"


def _settings(camera: Any) -> dict[str, Any]:
    return dict(camera.settings) if isinstance(camera.settings, dict) else {}


def _moves(controls: Any) -> tuple[bool, bool]:
    """What ``has_ptz`` goes by. Not the presets: their list, once unread, is a "no" too."""
    said = controls if isinstance(controls, dict) else {}
    return said.get("pan_tilt") is True, said.get("zoom") is True


def set_by_hand(settings: Any) -> dict[str, Any]:
    """``settings`` of a camera whose ``has_ptz`` somebody set: no answer changes it after
    that, also one that comes for the first time (E1821)."""
    return {**(settings if isinstance(settings, dict) else {}), "ptz_set_by_hand": True}


def keep_ptz_controls(camera: Any, controls: dict[str, bool], firmware: str) -> None:
    """Store what the camera answered, and the firmware that answered."""
    settings = _settings(camera)
    # The same answer from a new firmware was used already.
    before = settings.get("ptz_controls")
    used = bool(settings.get("ptz_controls_used")) and _moves(before) == _moves(controls)
    camera.settings = {
        **settings,
        "ptz_controls": dict(controls),
        "ptz_controls_firmware": firmware,
        "ptz_controls_used": used,
    }


def use_ptz_controls(camera: Any) -> None:
    """Set ``has_ptz`` when the stored answer names a control, once for each answer, and not
    where somebody set it (``set_by_hand``). It is never taken away: a camera set up as a
    PTZ camera stays one."""
    settings = _settings(camera)
    controls = settings.get("ptz_controls")
    if not isinstance(controls, dict) or settings.get("ptz_controls_used"):
        return
    if any(_moves(controls)) and not settings.get("ptz_set_by_hand"):
        camera.has_ptz = True
    camera.settings = {**settings, "ptz_controls_used": True}
