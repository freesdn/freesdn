# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Camera answers that told the operator something that was not so.

E454: a refused change of an NVR's holidays says which holiday and why.
E455, E533: an ONVIF camera's recording timeline was empty and "supported": no footage;
the recorder's recording search answered an empty list.
E457: a refused PTZ stop answered "it did not move" while the camera may still move.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.onvif.adapter import ONVIFAdapter
from app.modules.cameras import api
from app.modules.cameras.schemas import HolidayUpdateRequest

START = datetime(2026, 12, 7, tzinfo=UTC)


@pytest.fixture(autouse=True)
def allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """The caller may do all of this; the audit log and the event go nowhere."""
    monkeypatch.setattr(api, "_enforce_camera_access", AsyncMock())
    # raising=False: the recorder check is newer than the answers tested here.
    monkeypatch.setattr(api, "_enforce_nvr_configure", AsyncMock(), raising=False)
    monkeypatch.setattr(api, "assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr(api, "org_scope_or_platform", lambda _user: None)
    monkeypatch.setattr(api, "AuditService", lambda **_kw: SimpleNamespace(log=AsyncMock()))
    monkeypatch.setattr("app.modules.cameras.events.record_camera_action", AsyncMock())


def _user() -> Any:
    return SimpleNamespace(id=uuid4(), organization_id=uuid4(), role="org_admin")


# ── E454 ─────────────────────────────────────────────────────────────────────


async def test_a_refused_holiday_change_says_why(monkeypatch: pytest.MonkeyPatch) -> None:
    """The adapter's reason reaches the operator, and a row carries only what was sent."""
    why = 'The recorder has no holiday "Boxing Day" (id 9). Nothing was changed.'
    adapter = SimpleNamespace(
        connect=AsyncMock(),
        disconnect=AsyncMock(),
        get_holidays=AsyncMock(return_value={"holidays": []}),
        set_holidays=AsyncMock(return_value={"success": False, "refused": True, "error": why}),
    )

    async def straight(_db: Any, **write: Any) -> Any:
        return await write["perform"]()

    monkeypatch.setattr(api, "write_through_staging", straight)
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))
    monkeypatch.setattr(api, "decrypt_credential", lambda _stored: "p")
    nvr = SimpleNamespace(
        id=uuid4(),
        organization_id=uuid4(),
        site_id=uuid4(),
        ip_address="192.0.2.9",
        port=80,
        username="u",
        password_encrypted="x",
        vendor="hikvision",
    )
    body = HolidayUpdateRequest.model_validate({"holidays": [{"id": 9, "name": "Boxing Day"}]})

    with pytest.raises(HTTPException) as refused:
        await api.set_nvr_holidays(
            nvr.id,
            body,
            _user(),
            SimpleNamespace(_create_adapter=lambda **_kw: adapter),
            SimpleNamespace(get_nvr=AsyncMock(return_value=nvr), db=MagicMock()),
        )

    assert (refused.value.status_code, refused.value.detail) == (400, why)
    # Its type and dates were not in the request, so none are asked for.
    assert adapter.set_holidays.await_args.args[0] == [{"id": 9, "name": "Boxing Day"}]


# ── E455 ─────────────────────────────────────────────────────────────────────


async def test_an_onvif_camera_has_no_timeline_rather_than_an_empty_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fails on the old route: supported, no segments. The ONVIF search ignores the window
    and its rows have no start or end, so the camera is not asked at all now."""
    connect, search = AsyncMock(), AsyncMock(return_value=[{"recording_token": "rec-1"}])
    monkeypatch.setattr(ONVIFAdapter, "connect", connect)
    monkeypatch.setattr(ONVIFAdapter, "search_recordings", search)
    monkeypatch.setattr(api, "_camera_turn", AsyncMock())
    monkeypatch.setattr(
        api, "_resolve_credentials", AsyncMock(return_value=("192.0.2.9", 80, "u", "p"))
    )
    camera = SimpleNamespace(id=uuid4(), channel_id=1, vendor="Dahua")
    service = SimpleNamespace(get_camera=AsyncMock(return_value=camera))

    reply = await api.get_camera_timeline(
        camera.id, _user(), service, MagicMock(), START, START + timedelta(hours=1)
    )

    assert (reply.supported, reply.segments) == (False, [])
    connect.assert_not_awaited()


async def test_an_onvif_recorder_says_it_has_no_search_by_channel_and_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E533. Fails on the old route: an empty list, "no recordings". The ONVIF search knows
    neither the channel nor the window, so what it finds is not shown as the answer."""
    from app.modules.cameras.service import NVRDiscoveryService

    connect = AsyncMock()
    monkeypatch.setattr(ONVIFAdapter, "connect", connect)
    monkeypatch.setattr(ONVIFAdapter, "search_recordings", AsyncMock(return_value=[]))
    monkeypatch.setattr(api, "_pinned_camera_address", AsyncMock(return_value="192.0.2.9"))
    monkeypatch.setattr(api, "decrypt_credential", lambda _stored: "p")
    nvr = SimpleNamespace(
        id=uuid4(),
        site_id=uuid4(),
        ip_address="192.0.2.9",
        port=80,
        username="u",
        password_encrypted="x",
        vendor="Acme",
    )

    with pytest.raises(HTTPException) as refused:
        await api.search_nvr_recordings(
            nvr.id,
            _user(),
            NVRDiscoveryService(MagicMock()),
            SimpleNamespace(
                get_nvr=AsyncMock(return_value=nvr),
                # No camera is stored for this channel.
                db=SimpleNamespace(
                    execute=AsyncMock(
                        return_value=MagicMock(**{"tuples.return_value.all.return_value": []})
                    )
                ),
            ),
            1,
            "2026-12-07T00:00:00Z",
            "2026-12-08T00:00:00Z",
            100,
        )

    assert refused.value.status_code == 501
    assert "does not offer" in refused.value.detail
    connect.assert_not_awaited()


# ── E457 ─────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("action", "says", "does_not_say"),
    [
        ("stop", "did not confirm the stop; it may still be moving", "did not move"),
        ("left", "it did not move", "may still be moving"),
    ],
)
async def test_a_refused_stop_does_not_say_the_camera_stands_still(
    action: str, says: str, does_not_say: str
) -> None:
    """Fails on the old text for a stop."""
    ptz = SimpleNamespace(
        db=MagicMock(), control_ptz=AsyncMock(return_value={"success": False, "adapter": "onvif"})
    )

    with pytest.raises(HTTPException) as refused:
        await api.control_ptz(uuid4(), _user(), ptz, MagicMock(), action, 50, None)

    assert refused.value.status_code == 502
    assert says in refused.value.detail
    assert does_not_say not in refused.value.detail
