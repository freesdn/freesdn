# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device whose configuration was never compared is not called compliant (E502).

The drift check compares the desired configuration with the one last pushed and the one
last read. Nothing stores either yet, so ``has_drift`` was false for every device, and the
page said "Compliant" of all of them. The reply says ``not_checked`` of its own now.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints import enterprise
from app.core.dependencies import CurrentUser
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.enterprise import DeviceConfig
from app.tasks import reconciliation


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = Organization(name="Drift", slug="drift-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", controller_type="omada", host="192.0.2.1", port=8043, site_id=site.id
    )
    db_session.add(ctrl)
    await db_session.flush()
    device = Device(
        name="sw",
        device_type="switch",
        site_id=site.id,
        controller_id=ctrl.id,
        status="online",
        lifecycle_state="managed",
    )
    db_session.add(device)
    await db_session.commit()

    class _Session:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: object) -> bool:
            return False

    monkeypatch.setattr(reconciliation, "AsyncSessionLocal", _Session)
    user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
        accessible_site_ids=set(),
    )
    return SimpleNamespace(db=db_session, org=org, device_id=device.id, user=user)


async def _checked(w: Any, **config: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """What the drift check answers, and the page's reply after it."""
    w.db.add(DeviceConfig(device_id=w.device_id, organization_id=w.org.id, **config))
    await w.db.commit()
    result = await reconciliation._reconcile_device(str(w.device_id))
    row = await enterprise.get_device_config(w.device_id, db=w.db, user=w.user)
    return result, enterprise.DeviceConfigResponse.model_validate(row).model_dump()


async def test_without_a_pushed_or_running_configuration_nothing_is_said(w: Any) -> None:
    """E502: what every device of an installation has."""
    result, reply = await _checked(w, device_overrides={"vlan": 20})

    assert reply["drift_check"] == "not_checked"
    assert reply["has_drift"] is False
    assert result["skipped"] is True and "Not checked" in result["reason"]


async def test_after_a_comparison_the_reply_says_what_it_found(w: Any) -> None:
    """E502: the pushed configuration is the desired one."""
    result, reply = await _checked(
        w, device_overrides={"vlan": 20}, pushed_config={"vlan": 20}, running_config={"vlan": 20}
    )

    assert (reply["drift_check"], result["has_drift"]) == ("compliant", False)


async def test_a_difference_is_drift(w: Any) -> None:
    """E502: the overrides changed after the push."""
    result, reply = await _checked(w, device_overrides={"vlan": 30}, pushed_config={"vlan": 20})

    assert (reply["drift_check"], reply["has_drift"]) == ("drifted", True)
    assert result["has_drift"] is True
