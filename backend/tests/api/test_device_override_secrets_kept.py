# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An edit of a device's overrides keeps the secrets the reply hid.

E1249: the reply shows a mask in place of a secret. Overrides that were read, edited and
saved stored the mask as the password. Templates had a protection for that already.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Site
from app.models.devices import Device
from app.models.enterprise import DeviceConfig
from tests.account_helpers import account, organization, signed_in, use_session

STORED = {
    "vlan": 20,
    "radius": {"server": "192.0.2.5", "shared_secret": "Radius-Probe-1"},
    "wifi": [
        {"ssid": "Guests", "password": "Guests-Probe-1"},
        {"ssid": "Office", "password": "Office-Probe-1"},
    ],
    "syslog": "https://probe:Url-Probe-1@192.0.2.6/log",
}


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    site = Site(id=uuid4(), organization_id=org.id, name="HQ", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    device = Device(id=uuid4(), name="ap", device_type="access_point", site_id=site.id)
    db_session.add(device)
    await db_session.flush()
    return SimpleNamespace(
        db=db_session,
        org=org,
        admin=admin,
        device=device.id,
        path=f"/api/v1/enterprise/devices/{device.id}/config",
    )


async def _store(w: Any) -> None:
    w.db.add(DeviceConfig(device_id=w.device, organization_id=w.org.id, device_overrides=STORED))
    await w.db.commit()


async def _stored(w: Any) -> Any:
    return await w.db.scalar(
        select(DeviceConfig.device_overrides).where(DeviceConfig.device_id == w.device)
    )


async def _save(w: Any, overrides: dict[str, Any]) -> Any:
    async with signed_in(w.admin) as client:
        return await client.put(f"{w.path}/overrides", json={"device_overrides": overrides})


async def _read(w: Any) -> dict[str, Any]:
    async with signed_in(w.admin) as client:
        answer = await client.get(w.path)
    assert answer.status_code == 200, answer.text
    return answer.json()["device_overrides"]


async def test_an_edit_of_what_was_read_keeps_the_secrets(w: Any) -> None:
    """E1249: changing the VLAN made "***" the RADIUS secret and both WiFi passwords."""
    await _store(w)
    shown = await _read(w)
    shown["vlan"] = 30

    answer = await _save(w, shown)

    assert answer.status_code == 200, answer.text
    assert await _stored(w) == {**STORED, "vlan": 30}
    assert "Probe-1" not in answer.text


async def test_no_secret_is_shown(w: Any) -> None:
    """E1249: the login in the address of the log server was shown as it is; a template
    hides it."""
    await _store(w)
    assert "Probe-1" not in str(await _read(w))


async def test_a_new_secret_and_a_removed_entry_are_saved(w: Any) -> None:
    """E1249: the entry that is left keeps its own password, not the first one's."""
    await _store(w)
    shown = await _read(w)
    shown["radius"]["shared_secret"] = "Entered-Again-2"
    del shown["wifi"][0]

    answer = await _save(w, shown)

    assert answer.status_code == 200, answer.text
    stored = await _stored(w)
    assert stored["radius"]["shared_secret"] == "Entered-Again-2"
    assert stored["wifi"] == [STORED["wifi"][1]]


async def test_the_mark_of_another_reply_is_refused(w: Any) -> None:
    """E1249: "***" is what the resolved configuration shows, and what the overrides showed
    before; nothing says which value it stands for."""
    await _store(w)

    answer = await _save(w, {"radius": {"server": "192.0.2.5", "shared_secret": "***"}})

    assert answer.status_code == 422, answer.text
    assert "enter the value" in answer.text
    assert await _stored(w) == STORED


async def test_the_first_overrides_of_a_device_are_saved(w: Any) -> None:
    """Found with E1249: a device without a stored configuration got an error 500."""
    answer = await _save(w, STORED)
    assert answer.status_code == 200, answer.text
    assert await _stored(w) == STORED
