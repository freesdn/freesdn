# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What the network pages keep and claim after a write (SORT E245, E248, E1520), and that a
count nobody read is none (E1521)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.models.devices import Device, DeviceClient
from app.modules.network.models import Network
from tests.api.test_refused_deletes_keep_the_record import mode, site  # noqa: F401

LAN_FORM: dict[str, Any] = {
    "gateway": "10.0.50.1",
    "subnet_mask": "255.255.255.0",
    "dhcp_enabled": True,
    "dhcp_start": "10.0.50.100",
    "dhcp_end": "10.0.50.200",
}


class _Omada:
    """A controller that takes every write; what each one carried."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []

    async def __aenter__(self) -> _Omada:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def create_vlan(self, vlan_id: int, name: str, **kwargs: Any) -> AdapterResult:
        self.calls.append(("create_vlan", vlan_id, name, kwargs))
        return AdapterResult.ok({"id": f"net-{vlan_id}"})

    async def update_vlan(self, vlan_id: str, config: dict[str, Any]) -> AdapterResult:
        self.calls.append(("update_vlan", vlan_id, config))
        return AdapterResult.ok({"id": vlan_id})

    async def block_client(self, mac: str) -> AdapterResult:
        self.calls.append(("block_client", mac))
        return AdapterResult.ok({})

    async def unblock_client(self, mac: str) -> AdapterResult:
        self.calls.append(("unblock_client", mac))
        return AdapterResult.ok({})


@pytest.fixture
def omada(site, monkeypatch: pytest.MonkeyPatch) -> _Omada:  # noqa: F811
    fake = _Omada()

    async def _adapter(_ctrl: Any) -> _Omada:
        return fake

    monkeypatch.setattr(site.net, "_get_adapter_for_controller", _adapter)
    return fake


async def _create(site, db_session, vlan_id: int, **fields: Any) -> Any:  # noqa: F811
    body = site.net.VlanCreate(vlan_id=vlan_id, name="cameras", site_id=str(site.site.id), **fields)
    return await site.net.create_vlan(body, session=db_session, _user=site.user)


async def _edit(site, db_session, vlan: str, **fields: Any) -> Any:  # noqa: F811
    return await site.net.update_vlan(
        vlan, site.net.VlanUpdate(**fields), session=db_session, _user=site.user
    )


async def test_a_vlan_whose_dhcp_was_not_sent_is_not_called_synced(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
) -> None:
    """E248: the form's gateway and DHCP range never went to the controller, and the
    answer said the controller has it all. The VLAN itself was made there, so it stays
    one that FreeSDN may edit and delete."""
    created = await _create(site, db_session, 50, **LAN_FORM)

    assert ("create_vlan", 50, "cameras", {"description": None}) in omada.calls
    assert created.controller_synced is False
    for name in ("gateway", "subnet mask", "DHCP server", "DHCP range"):
        assert name in created.controller_warning
    assert created.controller_warning_code is None
    row = await db_session.get(Network, UUID(created.id))
    assert row.network_metadata["freesdn_created"] is True

    # The page sends the whole form with every edit: nothing new stayed behind.
    renamed = await _edit(site, db_session, created.id, name="cams", description="", **LAN_FORM)
    assert renamed.controller_synced is True and renamed.controller_warning is None

    moved = await _edit(site, db_session, created.id, name="cams", gateway="10.0.50.254")
    assert moved.controller_synced is False
    assert "gateway" in moved.controller_warning and "DHCP" not in moved.controller_warning


async def test_a_vlan_that_was_sent_whole_is_synced(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
) -> None:
    """The page sends empty fields as "": they are no settings that stayed behind."""
    empty = {"gateway": "", "subnet_mask": "", "dhcp_start": "", "dhcp_end": ""}

    created = await _create(site, db_session, 51, dhcp_enabled=False, **empty)
    renamed = await _edit(site, db_session, created.id, name="c", dhcp_enabled=False, **empty)

    assert created.controller_synced is True and created.controller_warning is None
    assert renamed.controller_synced is True and renamed.controller_warning is None


@pytest.mark.parametrize("form", [{}, {"name": "cameras", **LAN_FORM}], ids=["alone", "old-form"])
async def test_an_edit_of_the_description_leaves_the_controllers_name(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
    form: dict[str, Any],
) -> None:
    """E1217: the VLAN was renamed on the controller since the last sync, and a new
    description in FreeSDN sent the older name along: the VLAN had it back."""
    vlan = (await _create(site, db_session, 52, **LAN_FORM)).id
    omada.calls.clear()

    edited = await _edit(site, db_session, vlan, **form, description="floor 2")

    assert omada.calls == []
    assert edited.controller_synced is True and edited.controller_warning is None
    assert (edited.name, edited.description) == ("cameras", "floor 2")


async def test_a_name_that_was_asked_for_is_sent_alone(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
) -> None:
    """E1217: also the name of FreeSDN's own record, which can be older than the
    controller's. No controller that takes the edit has a description of a VLAN."""
    vlan = (await _create(site, db_session, 54)).id
    omada.calls.clear()

    await _edit(site, db_session, vlan, name="cameras", description="floor 2")

    assert omada.calls == [("update_vlan", "54", {"name": "cameras"})]


async def test_a_name_the_controller_did_not_take_goes_out_with_the_next_edit(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1217: with every edit sending only itself, a name that was refused would never
    have reached the controller."""
    vlan = (await _create(site, db_session, 53)).id

    async def refuse(_vlan: str, _config: dict[str, Any]) -> AdapterResult:
        return AdapterResult.fail("refused")

    with monkeypatch.context() as patched:
        patched.setattr(omada, "update_vlan", refuse)
        assert (await _edit(site, db_session, vlan, name="cams")).controller_synced is False
    omada.calls.clear()

    await _edit(site, db_session, vlan, description="floor 2")
    await _edit(site, db_session, vlan, description="floor 3")

    assert omada.calls == [("update_vlan", "53", {"name": "cams"})]
    row = await db_session.get(Network, UUID(vlan))
    assert row.network_metadata == {"freesdn_created": True}


@pytest_asyncio.fixture
async def client_row(db_session, site) -> DeviceClient:  # noqa: F811
    device = Device(
        name="sw",
        site_id=site.site.id,
        controller_id=site.ctrl.id,
        device_type="switch",
        mac_address="AA:BB:CC:00:00:01",
        status="online",
    )
    db_session.add(device)
    await db_session.flush()
    row = DeviceClient(
        id=uuid4(),
        device_id=device.id,
        mac_address="02:00:00:00:00:09",
        client_metadata={"vendor": "acme"},
    )
    db_session.add(row)
    await db_session.commit()
    return row


async def test_a_blocked_client_is_stored_as_blocked(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
    client_row,
) -> None:
    """E245: the flag was written into the dict the row already held, which is no change
    to the database. The controller blocked the client and the page said it is not."""

    async def _stored() -> Any:
        return (
            await db_session.execute(
                select(DeviceClient.client_metadata).where(DeviceClient.id == client_row.id)
            )
        ).scalar_one()

    # As a request finds it: loaded from the database, not made by this session.
    await db_session.refresh(client_row)
    await site.net.block_client(str(client_row.id), session=db_session, _user=site.user)
    assert await _stored() == {"vendor": "acme", "blocked": True}

    await db_session.refresh(client_row)
    await site.net.unblock_client(str(client_row.id), session=db_session, _user=site.user)
    assert await _stored() == {"vendor": "acme", "blocked": False}
    assert [c[0] for c in omada.calls] == ["block_client", "unblock_client"]


@pytest.mark.parametrize("blocked", [None, True])
@pytest.mark.parametrize("route", ["block_client", "unblock_client"])
async def test_a_client_no_controller_was_told_of_is_not_called_blocked(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    omada,
    client_row,
    route: str,
    blocked: bool | None,
) -> None:
    """E1520: nothing was sent, and the answer was success with the client stored as blocked:
    a client the operator took for shut out went on using the network."""
    (await db_session.get(Device, client_row.device_id)).controller_id = None
    before = {"vendor": "acme"} | ({} if blocked is None else {"blocked": blocked})
    client_row.client_metadata = before
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await getattr(site.net, route)(str(client_row.id), session=db_session, _user=site.user)

    assert refused.value.status_code == 409
    assert "nothing was sent" in refused.value.detail
    stored = await db_session.scalar(
        select(DeviceClient.client_metadata).where(DeviceClient.id == client_row.id)
    )
    assert stored == before and omada.calls == []


async def test_bytes_nobody_counted_are_none(
    db_session,
    site,  # noqa: F811
    client_row,
) -> None:
    """E1521: they were shown as 0 bytes, as those of a client that moved none."""

    async def _shown() -> set[tuple[int | None, int | None]]:
        client_row.is_online, client_row.last_seen = True, datetime.now(UTC)
        await db_session.commit()
        await db_session.refresh(client_row)
        args: dict[str, Any] = {"session": db_session, "_user": site.user}
        one = await site.net.get_client(str(client_row.id), **args)
        page: dict[str, Any] = {"skip": 0, "limit": 50}
        asked = ("site_id", "connection_type", "status", "blocked", "search")
        listed = await site.net.list_clients(**dict.fromkeys(asked), **page, **args)
        return {(row.rx_bytes, row.tx_bytes) for row in (one, *listed.items)}

    assert await _shown() == {(None, None)}
    client_row.rx_bytes, client_row.tx_bytes = 0, 7
    assert await _shown() == {(0, 7)}


async def test_the_pages_of_the_client_list_give_every_client_once(
    db_session,
    site,  # noqa: F811
    client_row: DeviceClient,
) -> None:
    """A poll stamps its clients with one time, and nothing told them apart after that: a
    client could come on two pages, and another one on none."""
    seen = datetime.now(UTC)
    client_row.last_seen = seen
    db_session.add_all(
        DeviceClient(
            device_id=client_row.device_id,
            mac_address=f"02:00:00:01:{number // 256:02x}:{number % 256:02x}",
            last_seen=seen,
        )
        for number in range(399)
    )
    await db_session.commit()

    ids: list[str] = []
    for skip in range(0, 400, 50):
        page = await site.net.list_clients(
            site_id=str(site.site.id),
            connection_type=None,
            status=None,
            blocked=None,
            search=None,
            skip=skip,
            limit=50,
            session=db_session,
            _user=site.user,
        )
        ids += [client.id for client in page.items]

    assert len(ids) == 400
    assert len(set(ids)) == 400
