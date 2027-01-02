# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A hidden adapter is refused by its id too (project decision 2026-12-19, SORT row 129).

UniFi Protect is hidden for 27.01 (``HIDDEN_ADAPTERS``): no list offers it. A caller that
named it anyway still got it: an adoption by ``driver_id`` made a Protect device, and the
unsaved-controller probes built its adapter by ``adapter_id`` or ``controller_type``.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.registry import adapter_registry
from app.api.v1.endpoints import controllers, discovery
from app.core.dependencies import CurrentUser
from app.models.core import User
from app.schemas.core import ControllerProbe


def _user() -> CurrentUser:
    return CurrentUser(
        user=User(
            id=uuid4(),
            email="admin@example.invalid",
            organization_id=uuid4(),
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )


@pytest.fixture
def built(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []
    monkeypatch.setattr(
        adapter_registry, "create_adapter", lambda **kwargs: seen.append(kwargs) or MagicMock()
    )
    monkeypatch.setattr(controllers, "assert_can_probe_unsaved", lambda _user: None)
    return seen


@pytest.mark.parametrize(
    "fields",
    [{"adapter_id": "unifi_protect"}, {"controller_type": "UniFi_Protect"}],
)
async def test_the_site_probe_refuses_a_hidden_adapter(built, fields) -> None:
    probe = ControllerProbe(host="192.0.2.30", username="u", password="p", **fields)
    with pytest.raises(HTTPException) as caught:
        await controllers.probe_remote_sites(probe, _user(), MagicMock())
    assert caught.value.status_code == 400
    assert caught.value.detail == "Unknown controller type: unifi_protect"
    assert built == []


async def test_the_connection_test_refuses_a_hidden_adapter(built) -> None:
    probe = ControllerProbe(
        controller_type="unifi_protect", host="192.0.2.30", username="u", password="p"
    )
    with pytest.raises(HTTPException) as caught:
        await controllers.test_connection_precreation(probe, _user())
    assert caught.value.status_code == 400
    assert built == []


def _session(*answers: Any) -> MagicMock:
    session = MagicMock()
    session.execute = AsyncMock(
        side_effect=[MagicMock(scalar_one_or_none=lambda a=a: a) for a in answers]
    )
    session.commit = AsyncMock()
    return session


async def test_an_adoption_by_a_hidden_driver_id_is_refused(monkeypatch) -> None:
    monkeypatch.setattr(discovery, "assert_can_access_site", lambda *_a, **_k: None)
    site = SimpleNamespace(id=uuid4())
    request = discovery.AdoptDeviceRequest(
        ip_address="192.0.2.77", name="lobby camera", site_id=site.id, driver_id="unifi_protect"
    )
    with pytest.raises(HTTPException) as caught:
        await discovery.adopt_device(request, _user(), _session(site, None))
    assert caught.value.status_code == 400
    assert caught.value.detail == "Unknown driver: unifi_protect"


async def test_a_bulk_adoption_by_a_hidden_driver_id_is_refused(monkeypatch) -> None:
    async def _yes(*_a: Any, **_k: Any) -> bool:
        return True

    for name in ("_site_in_org", "_credential_in_org", "_controller_in_org"):
        monkeypatch.setattr(discovery, name, _yes)
    monkeypatch.setattr(discovery, "assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr("app.services.organization.OrganizationService._check_quota", AsyncMock())
    request = discovery.BulkAdoptRequest(
        devices=[
            discovery.AdoptDeviceRequest(
                ip_address="192.0.2.78", name="cam", site_id=uuid4(), driver_id="unifi_protect"
            )
        ]
    )

    # The lock of the hosts first, then the host: there is none.
    answer = await discovery.bulk_adopt_devices(request, _user(), _session(None, None))

    assert answer.failed == 1 and answer.succeeded == 0
    assert answer.results[0]["error"] == "Unknown driver: unifi_protect"
