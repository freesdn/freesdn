# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""VLAN and WiFi records hold what they can mean, and a read says what a write said.

Blank names, a gateway that is no address and a DHCP range that runs backwards were saved,
a WiFi password was dropped without a word at a site without a controller, and a VLAN read
"synced" right after an edit that said it was not sent (E1706). A VLAN distributed twice to
one controller had two records there (E1707).

Real PostgreSQL; the controllers are stand-ins that record what they are sent.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.base import AdapterResult
from app.models.core import Controller, Site
from app.modules.network.models import Network, WifiNetwork
from tests.api.test_refused_deletes_keep_the_record import mode, site  # noqa: F401
from tests.api.test_vlan_and_client_records_say_what_happened import _Omada

LAN = {"gateway": "192.0.2.1", "subnet_mask": "255.255.255.0"}


class _Box(_Omada):
    """Also takes SSIDs; ``has``: the VLANs the controller has already."""

    def __init__(self) -> None:
        super().__init__()
        self.has: set[int] = set()

    async def create_vlan(self, vlan_id: int, name: str, **kwargs: Any) -> AdapterResult:
        self.calls.append(("create_vlan", vlan_id, name, kwargs))
        if vlan_id in self.has:
            return AdapterResult.ok({"existing": True}, message="VLAN already exists")
        self.has.add(vlan_id)
        return AdapterResult.ok({"id": f"net-{vlan_id}-{len(self.calls)}"})

    async def create_ssid(self, config: dict[str, Any]) -> AdapterResult:
        self.calls.append(("create_ssid", config))
        return AdapterResult.ok({"id": "ssid-9"})

    async def update_ssid(self, ssid_id: str, config: dict[str, Any]) -> AdapterResult:
        self.calls.append(("update_ssid", config))
        return AdapterResult.fail("the controller is busy")


@pytest.fixture
def box(site, monkeypatch: pytest.MonkeyPatch) -> _Box:  # noqa: F811
    fake = _Box()

    async def _adapter(_ctrl: Any) -> _Box:
        return fake

    monkeypatch.setattr(site.net, "_get_adapter_for_controller", _adapter)
    return fake


@pytest_asyncio.fixture
async def bare_site(db_session, site) -> str:  # noqa: F811
    """A site without a controller."""
    row = Site(name="bare", slug=uuid4().hex, organization_id=site.org.id)
    db_session.add(row)
    await db_session.commit()
    return str(row.id)


async def _new_vlan(site, db_session, where: Any = None, **fields: Any) -> Any:  # noqa: F811
    body = site.net.VlanCreate(
        **{"vlan_id": 60, "name": "cameras", "site_id": str(where or site.site.id), **fields}
    )
    return await site.net.create_vlan(body, session=db_session, _user=site.user)


async def _edit_vlan(site, db_session, vlan: Any, **fields: Any) -> Any:  # noqa: F811
    return await site.net.update_vlan(
        str(vlan), site.net.VlanUpdate(**fields), session=db_session, _user=site.user
    )


async def _read_vlan(site, db_session, vlan: Any) -> tuple[Any, Any]:  # noqa: F811
    """What the VLAN's own route and the list say of it."""
    one = await site.net.get_vlan(str(vlan), session=db_session, _user=site.user)
    page = await site.net.list_vlans(
        site_id=None, skip=0, limit=1000, session=db_session, _user=site.user
    )
    return one, next((row for row in page.items if row.id == str(vlan)), None)


async def _old_vlan(site, db_session, **fields: Any) -> Network:  # noqa: F811
    """A record as an earlier version saved it."""
    row = Network(
        **{"site_id": site.site.id, "controller_id": site.ctrl.id, "vlan_id": 61, "name": "old"}
        | fields
    )
    db_session.add(row)
    await db_session.commit()
    return row


# -- what a record may hold (E1706)

BAD_VLANS = [
    ({"name": "   "}, "name"),
    ({"gateway": "nonsense"}, "gateway"),
    ({"gateway": "192.0.2.1/24"}, "gateway"),
    ({"subnet_mask": "0.0.0.255"}, "subnet_mask"),
    ({"dhcp_start": "192.0.2.300"}, "dhcp_start"),
    ({"dhcp_start": "192.0.2.200", "dhcp_end": "192.0.2.100"}, "dhcp_end"),
    ({"dhcp_start": "192.0.2.10", "dhcp_end": "2001:db8::20"}, "dhcp_end"),
]


@pytest.mark.parametrize(("wrong", "named"), BAD_VLANS)
async def test_a_vlan_record_takes_no_nonsense(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    wrong: dict[str, Any],
    named: str,
) -> None:
    """E1706: refused before anything is saved or sent, new or edited."""
    vlan = (await _new_vlan(site, db_session, vlan_id=62)).id
    box.calls.clear()

    for write in (
        lambda: _new_vlan(site, db_session, **wrong),
        lambda: _edit_vlan(site, db_session, vlan, description="changed", **wrong),
    ):
        with pytest.raises(HTTPException) as refused:
            await write()
        assert refused.value.status_code == 422
        assert str(refused.value.detail).startswith(f"{named} must")

    assert box.calls == []
    rows = await db_session.execute(select(Network.vlan_id).where(Network.vlan_id == 60))
    assert rows.all() == []
    assert (await db_session.get(Network, UUID(vlan))).description is None


async def test_a_vlan_record_takes_what_is_right(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
) -> None:
    fine = {**LAN, "dhcp_start": "192.0.2.9", "dhcp_end": "192.0.2.10"}
    made = await _new_vlan(site, db_session, **fine)
    v6 = {"gateway": "2001:db8::1", "subnet_mask": "64", "dhcp_start": "", "dhcp_end": ""}
    edited = await _edit_vlan(site, db_session, made.id, **v6)

    assert (made.dhcp_start, made.dhcp_end) == ("192.0.2.9", "192.0.2.10")
    assert (edited.gateway, edited.subnet_mask) == ("2001:db8::1", "64")


async def test_an_old_vlan_that_holds_nonsense_can_be_read_and_edited(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
) -> None:
    """E1706: the form of an earlier version sends every field back with each save."""
    old = {
        "name": " ",
        "gateway": "nonsense",
        "subnet_mask": "x",
        "dhcp_enabled": True,
        "dhcp_start": "192.0.2.200",
        "dhcp_end": "192.0.2.100",
    }
    row = await _old_vlan(site, db_session, **old)

    one, listed = await _read_vlan(site, db_session, row.id)
    assert one.gateway == listed.gateway == "nonsense"
    edited = await _edit_vlan(site, db_session, row.id, **old, description="floor 2")
    assert (edited.gateway, edited.description) == ("nonsense", "floor 2")
    mended = await _edit_vlan(site, db_session, row.id, dhcp_end="192.0.2.210")
    assert mended.dhcp_end == "192.0.2.210"
    with pytest.raises(HTTPException) as refused:
        await _edit_vlan(site, db_session, row.id, dhcp_end="192.0.2.199")
    assert refused.value.status_code == 422


# -- what a read says (E1706)


async def test_a_vlan_whose_edit_was_not_sent_does_not_read_as_synced(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
) -> None:
    """E1706: the edit said "not sent" and the next read said synced. A gateway set back
    to what the controller has is no difference any more."""
    vlan = (await _new_vlan(site, db_session)).id
    for read in await _read_vlan(site, db_session, vlan):
        assert (read.controller_synced, read.controller_warning) == (True, None)

    edited = await _edit_vlan(site, db_session, vlan, gateway="192.0.2.1")

    assert edited.controller_synced is False
    for read in await _read_vlan(site, db_session, vlan):
        assert read.controller_synced is False
        assert read.controller_warning == edited.controller_warning
    renamed = await _edit_vlan(site, db_session, vlan, name="cams")
    assert renamed.controller_synced is True
    assert (await _read_vlan(site, db_session, vlan))[0].controller_synced is False
    await _edit_vlan(site, db_session, vlan, gateway="")
    for read in await _read_vlan(site, db_session, vlan):
        assert (read.controller_synced, read.controller_warning) == (True, None)


async def test_a_new_vlan_with_a_gateway_does_not_read_as_synced(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
) -> None:
    made = await _new_vlan(site, db_session, **LAN)

    for read in await _read_vlan(site, db_session, made.id):
        assert read.controller_synced is made.controller_synced is False
        assert "gateway and subnet mask" in read.controller_warning


async def test_a_name_that_waits_does_not_read_as_synced(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
) -> None:
    vlan = (await _new_vlan(site, db_session)).id
    mode["read_only"] = True

    assert (await _edit_vlan(site, db_session, vlan, name="cams")).controller_synced is False

    for read in await _read_vlan(site, db_session, vlan):
        assert read.controller_synced is False and "name" in read.controller_warning


async def test_a_vlan_freesdn_did_not_create_does_not_read_as_synced(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    bare_site,
) -> None:
    """The code is the one of the write, for which the page offers "manage this VLAN". A
    VLAN of a site without a controller has nothing to send, and one whose controller was
    removed cannot be sent."""
    unproven = await _old_vlan(site, db_session)
    for read in await _read_vlan(site, db_session, unproven.id):
        assert read.controller_synced is False
        assert read.controller_warning_code == "not_created_by_freesdn"

    alone = await _new_vlan(site, db_session, bare_site, **LAN)
    for read in await _read_vlan(site, db_session, alone.id):
        assert (read.controller_synced, read.controller_warning) == (True, None)

    gone = Controller(
        name="gone", site_id=site.site.id, controller_type="omada", host="192.0.2.81", port=443
    )
    db_session.add(gone)
    await db_session.flush()
    gone.deleted_at = gone.created_at
    orphan = await _old_vlan(site, db_session, controller_id=gone.id, external_id="net-1")
    read, _listed = await _read_vlan(site, db_session, orphan.id)
    assert read.controller_synced is False and "was removed" in read.controller_warning


async def test_a_wifi_network_reads_as_its_last_write_was_answered(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
) -> None:
    """E1706, the same of the WiFi routes."""

    async def _read(wifi: str) -> tuple[Any, Any]:
        args = {"session": db_session, "_user": site.user}
        page = await site.net.list_wifi(site_id=None, enabled=None, skip=0, limit=1000, **args)
        return await site.net.get_wifi(wifi, **args), next(w for w in page.items if w.id == wifi)

    async def _new(ssid: str, **fields: Any) -> Any:
        body = site.net.WifiNetworkCreate(
            ssid=ssid, password="test-key-1", site_id=str(site.site.id), **fields
        )
        return await site.net.create_wifi(body, session=db_session, _user=site.user)

    plain, isolated = await _new("plain"), await _new("isolated", client_isolation=True)
    for read in await _read(plain.id):
        assert (read.controller_synced, read.controller_warning) == (True, None)
    for read in await _read(isolated.id):
        assert read.controller_synced is isolated.controller_synced is False
        assert "client isolation" in read.controller_warning

    edited = await site.net.update_wifi(
        plain.id, site.net.WifiNetworkUpdate(hidden=True), session=db_session, _user=site.user
    )
    assert edited.controller_synced is False
    for read in await _read(plain.id):
        assert read.controller_synced is False and "hidden" in read.controller_warning


# -- WiFi (E1706)


@pytest.mark.parametrize("controller", [True, False])
@pytest.mark.parametrize(
    ("wrong", "named"), [({"ssid": "  "}, "ssid"), ({"password": "abc"}, "password")]
)
async def test_a_wifi_record_takes_no_blank_name_and_no_short_password(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    bare_site,
    controller: bool,
    wrong: dict[str, Any],
    named: str,
) -> None:
    where = str(site.site.id) if controller else bare_site
    row = WifiNetwork(site_id=UUID(where), ssid="office", external_id="ssid-5")
    db_session.add(row)
    await db_session.commit()
    body = {"ssid": "new", "password": "test-key-1", "site_id": where}

    for write in (
        lambda: site.net.create_wifi(
            site.net.WifiNetworkCreate(**{**body, **wrong}), session=db_session, _user=site.user
        ),
        lambda: site.net.update_wifi(
            str(row.id), site.net.WifiNetworkUpdate(**wrong), session=db_session, _user=site.user
        ),
    ):
        with pytest.raises(HTTPException) as refused:
            await write()
        assert refused.value.status_code == 422
        assert str(refused.value.detail).startswith(f"{named} must")
    assert box.calls == []


async def test_a_password_that_nothing_keeps_is_said_to_be_gone(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    bare_site,
) -> None:
    """E1706: at a site without a controller for it the password went nowhere, and the
    answer said that all is in step. A WEP key may be short, and a write without a
    password has nothing to say."""
    args = {"session": db_session, "_user": site.user}
    body = {"ssid": "office", "site_id": bare_site}

    made = await site.net.create_wifi(
        site.net.WifiNetworkCreate(**body, password="test-key-1"), **args
    )
    edited = await site.net.update_wifi(
        made.id, site.net.WifiNetworkUpdate(password="test-key-2"), **args
    )
    renamed = await site.net.update_wifi(
        made.id, site.net.WifiNetworkUpdate(ssid="office 2"), **args
    )
    wep = await site.net.create_wifi(
        site.net.WifiNetworkCreate(site_id=bare_site, ssid="old", security="wep", password="abcde"),
        **args,
    )

    for answer in (made, edited, wep):
        assert answer.controller_synced is False
        assert "password was not sent or kept" in answer.controller_warning
        assert "test-key" not in answer.controller_warning
    assert (renamed.controller_synced, renamed.controller_warning) == (True, None)


# -- distribute (E1707)


async def _distribute(site, db_session, source: Any, *targets: Any) -> Any:  # noqa: F811
    return await site.net.distribute_vlan(
        site.net.VlanDistributeIn(
            source_network_id=str(source.id), target_controller_ids=[str(c.id) for c in targets]
        ),
        session=db_session,
        _user=site.user,
    )


async def _records(db_session, controller: Any, tag: int = 30) -> list[Network]:
    rows = await db_session.execute(
        select(Network)
        .where(
            Network.controller_id == controller.id,
            Network.vlan_id == tag,
            Network.deleted_at.is_(None),
        )
        .order_by(Network.created_at)
        .execution_options(populate_existing=True)
    )
    return list(rows.scalars())


@pytest_asyncio.fixture
async def second(db_session, site) -> Controller:  # noqa: F811
    row = Controller(
        name="branch", site_id=site.site.id, controller_type="openwrt", host="192.0.2.82", port=443
    )
    db_session.add(row)
    await db_session.commit()
    return row


async def test_a_vlan_distributed_again_keeps_its_one_record(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    second,
) -> None:
    """E1707: each repeat added a record, and the added one said that FreeSDN did not
    create the VLAN that it had created the time before."""
    first = await _distribute(site, db_session, site.vlan, second)
    (made,) = await _records(db_session, second)
    assert made.network_metadata["freesdn_created"] is True and made.external_id
    kept = (made.id, made.external_id, dict(made.network_metadata))

    again = await _distribute(site, db_session, site.vlan, second)

    assert "already on this controller" in again.results[0].message
    assert again.results[0].network_id == first.results[0].network_id == str(made.id)
    (row,) = await _records(db_session, second)
    assert (row.id, row.external_id, row.network_metadata) == kept


async def test_a_vlan_the_controller_had_is_recorded_once(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    second,
) -> None:
    box.has.add(30)

    await _distribute(site, db_session, site.vlan, second)
    await _distribute(site, db_session, site.vlan, second)

    (row,) = await _records(db_session, second)
    assert row.network_metadata == {"freesdn_did_not_create": True}


async def test_the_record_with_the_proof_is_the_one_that_stays(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    second,
) -> None:
    """E1707: earlier repeats left several. The answer names the one FreeSDN can edit."""
    here = {"controller_id": second.id, "vlan_id": 30}
    await _old_vlan(site, db_session, **here, network_metadata={"freesdn_did_not_create": True})
    proven = await _old_vlan(site, db_session, **here, network_metadata={"freesdn_created": True})
    box.has.add(30)

    answer = await _distribute(site, db_session, site.vlan, second)

    assert answer.results[0].network_id == str(proven.id)
    assert len(await _records(db_session, second)) == 2
    assert proven.network_metadata == {"freesdn_created": True}


async def test_a_vlan_made_anew_has_the_record_it_had(
    db_session,
    site,  # noqa: F811
    mode,  # noqa: F811
    box,
    second,
) -> None:
    """E1707: the controller had refused the VLAN once, or lost it. The record is of the
    one just made: its id, its name, and none of the addresses it has not."""
    stale = await _old_vlan(
        site,
        db_session,
        controller_id=second.id,
        vlan_id=30,
        external_id="gone",
        gateway="192.0.2.1",
        network_metadata={"freesdn_did_not_create": True, "freesdn_name_not_sent": True},
    )

    answer = await _distribute(site, db_session, site.vlan, second)

    (row,) = await _records(db_session, second)
    assert answer.results[0].network_id == str(row.id) == str(stale.id)
    assert row.name == site.vlan.name == "cameras"
    assert row.external_id == f"net-30-{len(box.calls)}"
    assert row.network_metadata["freesdn_created"] is True
    assert not {"freesdn_did_not_create", "freesdn_name_not_sent"} & set(row.network_metadata)
    read, _listed = await _read_vlan(site, db_session, row.id)
    assert "but not its gateway" in read.controller_warning
