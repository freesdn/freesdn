# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
A delete the device refuses keeps FreeSDN's record and says why.

``DELETE /network/vlans/{id}`` and ``DELETE /network/wifi/{id}`` soft-deleted
FreeSDN's record whatever the controller answered, returning
``controller_synced: false`` in a body the UI does not read; ``DELETE
/vpn-orchestration/tunnels/{id}`` deleted the tunnel after trying each gateway
on its own and swallowing any refusal. Each left a VLAN, SSID or tunnel live on
the device with nothing in FreeSDN pointing at it.

Now the device is asked first, and a refusal (read-only mode, an ambiguous
site, a refusing controller or gateway) keeps the record and answers
``success: false, record_kept: true`` with the reason, which is what the UI
reads as "kept". An object the controller no longer has is already gone, so
its record goes too; ``local_only=true`` removes only FreeSDN's record. The
tunnel's two sides are one change group.

Also here: a site with two controllers answered 500 on every VLAN/WiFi write
(the controller lookup was ``scalar_one_or_none()`` outside the ``try``).

Adapters are fakes; nothing is contacted.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.devices import Device
from app.models.staging import AdapterPendingChange
from app.models.vpn import SiteToSiteTunnel
from app.modules.network.models import Network, WifiNetwork


class _Controller:
    """A fake controller adapter; every write answers ``box.answer``."""

    def __init__(self, box: SimpleNamespace) -> None:
        self.box = box

    async def __aenter__(self) -> _Controller:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def delete_vlan(self, vlan: str) -> Any:
        self.box.calls.append(("delete_vlan", vlan))
        return self.box.answer

    async def create_vlan(self, *args: Any, **_kwargs: Any) -> Any:
        self.box.calls.append(("create_vlan", args))
        return self.box.answer

    async def delete_ssid(self, ssid: str, **_kwargs: Any) -> Any:
        self.box.calls.append(("delete_ssid", ssid))
        return self.box.answer

    async def remove_vpn_config(self, mac: str, tunnel_id: str, vpn_type: str | None = None) -> Any:
        self.box.calls.append(("remove_vpn_config", mac))
        vars(self.box).setdefault("scopes", []).append(vpn_type)
        meanwhile = getattr(self.box, "meanwhile", None)
        if meanwhile is not None:
            await meanwhile(mac)
        return self.box.answers.get(mac, self.box.answer)

    async def push_vpn_config(self, mac: str, config: dict[str, Any]) -> Any:
        self.box.calls.append(("push_vpn_config", mac))
        meanwhile = getattr(self.box, "meanwhile", None)
        if meanwhile is not None:
            await meanwhile(mac)
        if isinstance(self.box.answer, BaseException):
            raise self.box.answer
        return self.box.answer


@pytest.fixture
def mode(monkeypatch: pytest.MonkeyPatch) -> dict[str, bool]:
    state = {"read_only": False}
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: state["read_only"])
    return state


@pytest_asyncio.fixture
async def site(db_session, monkeypatch: pytest.MonkeyPatch):
    from app.api.v1.endpoints import network

    org = Organization(name="refused deletes", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", site_id=site.id, controller_type="omada", host="192.0.2.80", port=443
    )
    db_session.add(ctrl)
    await db_session.flush()
    vlan = Network(site_id=site.id, name="cameras", vlan_id=30, external_id="net-30")
    wifi = WifiNetwork(site_id=site.id, ssid="guests", external_id="ssid-1")
    db_session.add_all([vlan, wifi])
    await db_session.commit()
    box = SimpleNamespace(calls=[], answer=AdapterResult.ok({"id": "x"}), answers={})

    async def _adapter(_ctrl: Any) -> _Controller:
        return _Controller(box)

    monkeypatch.setattr(network, "_get_adapter_for_controller", _adapter)
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=org.id,
        is_superuser=True,
        role="super_admin",
        can_access_site=lambda _site_id: True,
    )
    return SimpleNamespace(
        org=org, site=site, ctrl=ctrl, vlan=vlan, wifi=wifi, box=box, user=user, net=network
    )


async def _ledger(db_session) -> list[AdapterPendingChange]:
    return list(
        (
            await db_session.execute(
                select(AdapterPendingChange).where(AdapterPendingChange.feature.like("direct.%"))
            )
        ).scalars()
    )


def _delete(f, kind: str, db_session, **kw: Any) -> Any:
    if kind == "vlan":
        return f.net.delete_vlan(str(f.vlan.id), session=db_session, _user=f.user, **kw)
    return f.net.delete_wifi(str(f.wifi.id), session=db_session, _user=f.user, **kw)


def _row(f, kind: str) -> Any:
    return f.vlan if kind == "vlan" else f.wifi


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_a_delete_the_controller_accepts_removes_the_record(
    db_session, site, mode, kind
) -> None:
    out = await _delete(site, kind, db_session, local_only=False)

    assert out == {"success": True, "controller_synced": True, "controller_warning": None}
    await db_session.refresh(_row(site, kind))
    assert _row(site, kind).deleted_at is not None
    (row,) = await _ledger(db_session)
    assert row.status == "applied" and row.operation == "delete"


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_a_delete_the_controller_refuses_keeps_the_record(
    db_session, site, mode, kind
) -> None:
    site.box.answer = AdapterResult.fail("it is in use by a port profile")

    out = await _delete(site, kind, db_session, local_only=False)

    assert out["success"] is False and out["record_kept"] is True
    assert out["controller_synced"] is False
    assert "in use by a port profile" in out["controller_warning"]
    assert "so FreeSDN kept it" in out["reason"]
    assert "local_only=true" in out["reason"]
    await db_session.refresh(_row(site, kind))
    assert _row(site, kind).deleted_at is None
    (row,) = await _ledger(db_session)
    assert row.status == "failed"


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_read_only_mode_keeps_the_record(db_session, site, mode, kind) -> None:
    mode["read_only"] = True

    out = await _delete(site, kind, db_session, local_only=False)

    assert out["success"] is False and out["record_kept"] is True
    assert "Read-only mode is on" in out["reason"]
    assert site.box.calls == []
    await db_session.refresh(_row(site, kind))
    assert _row(site, kind).deleted_at is None


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_an_object_the_controller_no_longer_has_is_removed(
    db_session, site, mode, kind
) -> None:
    site.box.answer = AdapterResult.fail("not found", error_code="NOT_FOUND")

    out = await _delete(site, kind, db_session, local_only=False)

    assert out["success"] is True and out["controller_synced"] is True
    assert "no longer had" in out["controller_warning"]
    await db_session.refresh(_row(site, kind))
    assert _row(site, kind).deleted_at is not None


@pytest.mark.parametrize("kind", ["vlan", "wifi"])
async def test_local_only_removes_freesdns_record_without_asking_the_controller(
    db_session, site, mode, kind
) -> None:
    out = await _delete(site, kind, db_session, local_only=True)

    assert out["success"] is True and out["controller_synced"] is False
    assert "Removed from FreeSDN only" in out["controller_warning"]
    assert site.box.calls == []
    assert await _ledger(db_session) == []
    await db_session.refresh(_row(site, kind))
    assert _row(site, kind).deleted_at is not None


async def test_a_site_with_two_controllers_no_longer_answers_500(db_session, site, mode) -> None:
    db_session.add(
        Controller(
            name="unifi", site_id=site.site.id, controller_type="unifi", host="192.0.2.81", port=443
        )
    )
    await db_session.commit()

    sync = await site.net._push_vlan_to_controller(db_session, site.vlan, "create")
    assert sync["controller_synced"] is False
    assert "2 controllers" in sync["controller_warning"]

    out = await _delete(site, "wifi", db_session, local_only=False)
    assert out["record_kept"] is True and "2 controllers" in out["reason"]
    assert site.box.calls == []


# ── site-to-site tunnel teardown ──────────────────────────────────────────────


@pytest_asyncio.fixture
async def tunnel(db_session, monkeypatch: pytest.MonkeyPatch):
    from app.services.vpn_orchestration import VPNOrchestrationService

    org = Organization(name="teardown", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=f"s{i}", slug=uuid4().hex, organization_id=org.id) for i in range(2)]
    db_session.add_all(sites)
    await db_session.flush()
    ctrls = [
        Controller(
            name=f"opn{i}",
            site_id=sites[i].id,
            controller_type="opnsense",
            host=f"192.0.2.9{i}",
            port=443,
        )
        for i in range(2)
    ]
    db_session.add_all(ctrls)
    await db_session.flush()
    gws = [
        Device(
            name=f"gw{i}",
            site_id=sites[i].id,
            controller_id=ctrls[i].id,
            device_type="gateway",
            mac_address=f"aa:bb:cc:00:01:0{i}",
            status="online",
        )
        for i in range(2)
    ]
    db_session.add_all(gws)
    await db_session.flush()
    row = SiteToSiteTunnel(
        organization_id=org.id,
        site_a_id=sites[0].id,
        site_b_id=sites[1].id,
        gateway_a_device_id=gws[0].id,
        gateway_b_device_id=gws[1].id,
        status="active",
        config_a={},
        config_b={},
    )
    db_session.add(row)
    await db_session.commit()
    box = SimpleNamespace(calls=[], answer=AdapterResult.ok(), answers={})
    svc = VPNOrchestrationService(db_session)
    svc._gateway_adapter = lambda _device, *_: _Controller(box)  # type: ignore[method-assign]
    return SimpleNamespace(svc=svc, row=row, org=org, gws=gws, box=box)


async def _tunnel_gone(db_session, tunnel) -> bool:
    return (
        await db_session.execute(
            select(SiteToSiteTunnel).where(SiteToSiteTunnel.id == tunnel.row.id)
        )
    ).scalar_one_or_none() is None


async def test_a_teardown_removes_both_sides_as_one_group(db_session, tunnel, mode) -> None:
    assert await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id) is True

    assert [c[0] for c in tunnel.box.calls] == ["remove_vpn_config"] * 2
    # A teardown removes every service of the tunnel (an undo, only the one it wrote).
    assert tunnel.box.scopes == [None, None]
    rows = await _ledger(db_session)
    assert [(r.feature, r.status) for r in rows] == [("direct.vpn.s2s.remove", "applied")] * 2
    assert len({r.group_id for r in rows}) == 1
    # Each removal's record names its own gateway (both named side b's).
    assert {r.payload["side"]: r.payload["gateway_id"] for r in rows} == {
        "a": str(tunnel.gws[0].id),
        "b": str(tunnel.gws[1].id),
    }
    assert await _tunnel_gone(db_session, tunnel)


async def test_a_gateway_that_refuses_keeps_the_tunnel(db_session, tunnel, mode) -> None:
    from app.services.vpn_orchestration import TunnelTeardownError

    tunnel.box.answers["aa:bb:cc:00:01:01"] = AdapterResult.fail("tunnel is busy")

    with pytest.raises(TunnelTeardownError) as refused:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert "Side b" in str(refused.value) and "tunnel is busy" in str(refused.value)
    assert "already removed from Side a" in str(refused.value)
    assert not await _tunnel_gone(db_session, tunnel)
    assert tunnel.row.status == "error"
    assert "tunnel is busy" in tunnel.row.error_message


async def test_read_only_mode_keeps_the_tunnel_and_contacts_nothing(
    db_session, tunnel, mode
) -> None:
    from app.services.vpn_orchestration import TunnelTeardownError

    mode["read_only"] = True
    with pytest.raises(TunnelTeardownError, match="Read-only mode is on"):
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)
    assert tunnel.box.calls == []
    assert not await _tunnel_gone(db_session, tunnel)
    assert tunnel.row.status == "active", "nothing was touched, so the status stays"


async def test_local_only_deletes_the_tunnel_without_asking_the_gateways(
    db_session, tunnel, mode
) -> None:
    assert await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id, local_only=True)
    assert tunnel.box.calls == []
    assert await _tunnel_gone(db_session, tunnel)


async def test_a_soft_deleted_gateway_keeps_the_tunnel_and_nothing_is_written(
    db_session, tunnel, mode
) -> None:
    """Release gate 10, a side whose gateway was deleted may still hold
    the tunnel, and FreeSDN can neither remove it there nor check. The teardown used to
    skip that side, remove the other and delete the record."""
    from datetime import UTC, datetime

    from app.services.vpn_orchestration import TunnelTeardownError

    tunnel.gws[1].deleted_at = datetime.now(UTC)
    await db_session.commit()

    with pytest.raises(TunnelTeardownError) as kept:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert "Side b: its gateway is no longer in FreeSDN" in str(kept.value)
    assert "local_only" in str(kept.value)
    assert tunnel.box.calls == [], "neither gateway is written to"
    assert not await _tunnel_gone(db_session, tunnel)
    assert tunnel.row.status == "active", "nothing was touched, so the status stays"

    # The operator who knows: only FreeSDN's record goes, nothing is contacted.
    assert await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id, local_only=True)
    assert tunnel.box.calls == []
    assert await _tunnel_gone(db_session, tunnel)


async def test_a_gateway_whose_controller_cannot_be_found_keeps_the_tunnel(
    db_session, tunnel, mode, monkeypatch
) -> None:
    from app.services.vpn_orchestration import TunnelTeardownError, VPNOrchestrationService

    real = VPNOrchestrationService.side_controller
    side_a = tunnel.gws[0].id

    async def side_controller(self, device, org_id):
        if device is not None and device.id == side_a:
            return None
        return await real(self, device, org_id)

    monkeypatch.setattr(VPNOrchestrationService, "side_controller", side_controller)

    with pytest.raises(TunnelTeardownError, match="Side a: its gateway's controller cannot be"):
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)
    assert tunnel.box.calls == []
    assert not await _tunnel_gone(db_session, tunnel)


async def test_the_teardown_route_says_the_tunnel_was_kept(
    db_session, tunnel, mode, monkeypatch
) -> None:
    from app.api.v1.endpoints import vpn_orchestration as api

    tunnel.box.answer = AdapterResult.fail("gateway refused")
    monkeypatch.setattr(api, "VPNOrchestrationService", lambda _db: tunnel.svc)
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=tunnel.org.id,
        is_superuser=True,
        role="super_admin",
        can_access_site=lambda _site_id: True,
    )

    import json

    response = await api.teardown_tunnel(tunnel.row.id, local_only=False, db=db_session, user=user)

    assert response.status_code == 200
    body = json.loads(response.body)
    assert body["success"] is False and body["record_kept"] is True
    assert "so FreeSDN kept it" in body["reason"] and "gateway refused" in body["reason"]
    assert not await _tunnel_gone(db_session, tunnel)

    # Once it is gone, the route answers 204 with no body, as before.
    tunnel.box.answer = AdapterResult.ok()
    assert (
        await api.teardown_tunnel(tunnel.row.id, local_only=False, db=db_session, user=user) is None
    )
    assert await _tunnel_gone(db_session, tunnel)


# ---- a VLAN the controller did not take from FreeSDN --------------------------------
# A create the controller refused (OpenWrt refuses a vlan<id> it already has)
# still saved FreeSDN's record, and deleting that record removed the router's own
# vlan<id> by name. Such a record is now edited and deleted only in FreeSDN.


async def _create(f, db_session, vlan_id: int) -> Any:
    body = f.net.VlanCreate(name="lab", vlan_id=vlan_id, site_id=str(f.site.id))
    return await f.net.create_vlan(body, session=db_session, _user=f.user)


@pytest.mark.parametrize(
    "answer",
    [
        AdapterResult.fail("The router already has an interface vlan40; nothing was changed"),
        AdapterResult.ok({"existing": True}, message="VLAN 40 was already there; nothing changed"),
    ],
    ids=["refused", "already-there"],
)
async def test_a_vlan_the_controller_did_not_take_is_deleted_only_in_freesdn(
    db_session, site, mode, answer
) -> None:
    site.box.answer = answer
    created = await _create(site, db_session, 40)
    site.box.answer = AdapterResult.ok({"id": "x"})
    site.box.calls.clear()

    out = await site.net.delete_vlan(
        created.id, session=db_session, _user=site.user, local_only=False
    )

    assert out["success"] is True and out["controller_synced"] is False
    assert "no record of creating this VLAN" in out["controller_warning"]
    assert site.box.calls == []
    from uuid import UUID

    row = await db_session.get(Network, UUID(created.id))
    assert row is not None and row.deleted_at is not None


async def test_read_only_mode_at_create_keeps_the_delete_off_the_controller(
    db_session, site, mode
) -> None:
    mode["read_only"] = True
    created = await _create(site, db_session, 41)
    assert created.controller_synced is False
    mode["read_only"] = False

    out = await site.net.delete_vlan(
        created.id, session=db_session, _user=site.user, local_only=False
    )

    assert out["success"] is True and site.box.calls == []


async def test_an_edit_of_a_vlan_the_controller_did_not_take_is_not_sent(
    db_session, site, mode
) -> None:
    site.box.answer = AdapterResult.fail("refused")
    created = await _create(site, db_session, 42)
    site.box.calls.clear()

    out = await site.net.update_vlan(
        created.id, site.net.VlanUpdate(name="lab 2"), session=db_session, _user=site.user
    )

    assert out.controller_synced is False and "not sent there" in (out.controller_warning or "")
    assert site.box.calls == []


async def test_a_vlan_the_controller_created_is_still_deleted_there(db_session, site, mode) -> None:
    created = await _create(site, db_session, 43)
    assert created.controller_synced is True
    site.box.calls.clear()

    out = await site.net.delete_vlan(
        created.id, session=db_session, _user=site.user, local_only=False
    )

    assert out == {"success": True, "controller_synced": True, "controller_warning": None}
    assert [c[0] for c in site.box.calls] == ["delete_vlan"]


# ---- a VLAN record with no proof that the controller's VLAN is its own --------------
# The mark above was lost on a controller sync, and never set on a record saved
# while the site had no controller, a create cut short, or a record from an
# earlier version. Now only a record with proof (the controller's id for it, or
# the controller's confirmed create) reaches the controller.


async def _plain_record(f, db_session, vlan_id: int) -> Network:
    row = Network(site_id=f.site.id, name="older", vlan_id=vlan_id)
    db_session.add(row)
    await db_session.commit()
    return row


async def test_a_record_without_proof_is_deleted_only_in_freesdn(db_session, site, mode) -> None:
    """A record from an earlier version, or one whose create was cut short."""
    row = await _plain_record(site, db_session, 50)

    out = await site.net.delete_vlan(
        str(row.id), session=db_session, _user=site.user, local_only=False
    )

    assert out["success"] is True and out["controller_synced"] is False
    assert "no record of creating this VLAN" in out["controller_warning"]
    assert site.box.calls == []
    await db_session.refresh(row)
    assert row.deleted_at is not None


async def test_an_edit_of_a_record_without_proof_is_not_sent(db_session, site, mode) -> None:
    row = await _plain_record(site, db_session, 51)

    out = await site.net.update_vlan(
        str(row.id), site.net.VlanUpdate(name="older 2"), session=db_session, _user=site.user
    )

    assert out.controller_synced is False and "not sent there" in (out.controller_warning or "")
    assert site.box.calls == []


async def test_a_vlan_saved_before_its_site_had_a_controller_stays_local(
    db_session, site, mode
) -> None:
    from datetime import UTC, datetime

    site.ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()
    created = await _create(site, db_session, 52)
    assert created.controller_synced is True and site.box.calls == []

    site.ctrl.deleted_at = None
    await db_session.commit()
    out = await site.net.delete_vlan(
        created.id, session=db_session, _user=site.user, local_only=False
    )

    assert out["success"] is True and out["controller_synced"] is False
    assert site.box.calls == []


async def test_a_created_vlan_carries_the_controllers_confirmation(db_session, site, mode) -> None:
    from uuid import UUID

    created = await _create(site, db_session, 53)

    row = await db_session.get(Network, UUID(created.id))
    assert row is not None and row.network_metadata == {"freesdn_created": True}


class _Syncing:
    def __init__(self, vlans: list[dict[str, Any]]) -> None:
        self.vlans = vlans

    async def get_vlans(self) -> AdapterResult:
        return AdapterResult.ok(self.vlans)


@pytest.mark.parametrize(
    "key, reaches",
    [("freesdn_did_not_create", False), ("freesdn_created", True)],
)
async def test_a_controller_sync_keeps_freesdns_marks(
    db_session, site, mode, key: str, reaches: bool
) -> None:
    """A sync replaced the whole metadata: an Omada VLAN that was already there
    lost its mark, and deleting its record removed the controller's VLAN."""
    from app.services import controller_sync

    row = Network(
        site_id=site.site.id,
        controller_id=site.ctrl.id,
        name="nine",
        vlan_id=9,
        external_id="net-9",
        network_metadata={key: True},
    )
    db_session.add(row)
    await db_session.commit()

    vlans = [{"id": "net-9", "vlan_id": 9, "name": "nine", "purpose": "corporate"}]
    await controller_sync._sync_networks(db_session, _Syncing(vlans), site.ctrl, site.site.id)
    await db_session.commit()
    await db_session.refresh(row)
    assert row.network_metadata[key] is True
    assert row.network_metadata["purpose"] == "corporate"

    out = await site.net.delete_vlan(
        str(row.id), session=db_session, _user=site.user, local_only=False
    )
    assert out["success"] is True
    assert [c[0] for c in site.box.calls] == (["delete_vlan"] if reaches else [])


async def test_a_device_uuid_from_the_create_is_what_the_delete_addresses(
    db_session, site, mode
) -> None:
    """OPNsense answers its uuid: a delete by tag could find another VLAN with
    the tag once FreeSDN's was removed on the firewall."""
    uuid = "11111111-1111-4111-8111-111111111111"
    site.box.answer = AdapterResult.ok({"uuid": uuid}, message="Created VLAN 54 on vtnet0")
    created = await _create(site, db_session, 54)
    site.box.answer = AdapterResult.ok({"id": "x"})
    site.box.calls.clear()

    out = await site.net.delete_vlan(
        created.id, session=db_session, _user=site.user, local_only=False
    )

    assert out["controller_synced"] is True
    assert site.box.calls == [("delete_vlan", uuid)]


# ── release gate 10, ───────────────────────────────────────────────


async def _push(tunnel, db_session, how: str, monkeypatch) -> None:
    """Push the tunnel the way ``how`` names: both sides as one group, or side b alone
    through the one-side route's service."""
    from app.services.vpn_key_exchange import VPNKeyExchangeService
    from app.services.vpn_orchestration import VPNOrchestrationService

    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821}
    await db_session.commit()
    if how == "both":
        assert await tunnel.svc._push_to_gateways(tunnel.row) is True
    else:
        box = tunnel.box
        monkeypatch.setattr(
            VPNOrchestrationService, "_gateway_adapter", lambda _s, _d, *_: _Controller(box)
        )
        answer = await VPNKeyExchangeService(db_session).push_config_to_gateway(
            tunnel.row.id, tunnel.org.id, "b"
        )
        assert answer["success"] is True, answer
    await db_session.commit()


@pytest.mark.parametrize("how", ["both", "one side"])
async def test_a_gateway_pointed_at_other_hardware_keeps_the_tunnel(
    db_session, tunnel, mode, monkeypatch, how
) -> None:
    """a teardown trusted the gateway's current address. Pushed to
    gateway b, b is edited to point at other hardware, which truthfully has no such
    tunnel: FreeSDN deleted its record while the first box kept the tunnel."""
    from app.services.vpn_orchestration import TunnelTeardownError

    await _push(tunnel, db_session, how, monkeypatch)
    ctrl = await db_session.get(Controller, tunnel.gws[1].controller_id)
    ctrl.host = "192.0.2.200"
    await db_session.commit()
    pushed = list(tunnel.box.calls)

    with pytest.raises(TunnelTeardownError) as kept:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert "Side b: its gateway now points at other hardware" in str(kept.value)
    assert tunnel.box.calls == pushed, "nothing is removed anywhere"
    assert not await _tunnel_gone(db_session, tunnel)


@pytest.mark.parametrize("how", ["both", "one side"])
async def test_a_gateway_still_on_its_hardware_is_torn_down(
    db_session, tunnel, mode, monkeypatch, how
) -> None:
    from app.api.v1.endpoints.vpn_orchestration import SiteToSiteTunnelResponse

    await _push(tunnel, db_session, how, monkeypatch)
    await db_session.refresh(tunnel.row)
    # Where a side went is FreeSDN's own record: never in the tunnel's reply.
    reply = SiteToSiteTunnelResponse.model_validate(tunnel.row)
    assert "pushed_to" not in reply.config_b and reply.config_b == {"listen_port": 51821}
    assert tunnel.row.config_b["pushed_to"] == ["opnsense|192.0.2.91|443"]

    assert await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id) is True
    assert await _tunnel_gone(db_session, tunnel)


async def test_a_soft_deleted_controller_keeps_the_tunnel(db_session, tunnel, mode) -> None:
    """the side's controller resolver took a deleted controller."""
    from datetime import UTC, datetime

    from app.services.vpn_orchestration import TunnelTeardownError

    ctrl = await db_session.get(Controller, tunnel.gws[1].controller_id)
    ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()

    with pytest.raises(TunnelTeardownError, match="Side b: its gateway's controller cannot be"):
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)
    assert tunnel.box.calls == []
    assert not await _tunnel_gone(db_session, tunnel)


@pytest.mark.parametrize("deleted", ["gateway", "controller"])
async def test_a_one_side_push_never_writes_to_a_deleted_gateway(
    db_session, tunnel, mode, monkeypatch, deleted
) -> None:
    """the one-side push loaded the gateway without its delete mark."""
    from datetime import UTC, datetime

    from app.services.vpn_key_exchange import VPNKeyExchangeService
    from app.services.vpn_orchestration import VPNOrchestrationService

    built: list[Any] = []
    monkeypatch.setattr(
        VPNOrchestrationService,
        "_gateway_adapter",
        lambda _s, d, *_: built.append(d) or _Controller(tunnel.box),
    )
    tunnel.row.config_b = {"listen_port": 51821}
    if deleted == "gateway":
        tunnel.gws[1].deleted_at = datetime.now(UTC)
    else:
        ctrl = await db_session.get(Controller, tunnel.gws[1].controller_id)
        ctrl.deleted_at = datetime.now(UTC)
    await db_session.commit()

    answer = await VPNKeyExchangeService(db_session).push_config_to_gateway(
        tunnel.row.id, tunnel.org.id, "b"
    )

    assert answer["success"] is False
    assert ("not found" if deleted == "gateway" else "no associated controller") in answer[
        "message"
    ]
    assert built == [] and tunnel.box.calls == []


async def test_new_keys_keep_where_a_side_was_pushed(db_session, tunnel, mode, monkeypatch) -> None:
    """New keys do not take the old tunnel off the hardware it was pushed to."""
    from app.services.vpn_key_exchange import VPNKeyExchangeService

    await _push(tunnel, db_session, "both", monkeypatch)
    await VPNKeyExchangeService(db_session).generate_s2s_wireguard_config(
        tunnel.row.id,
        tunnel.org.id,
        site_a_subnets=["10.1.0.0/24"],
        site_b_subnets=["10.2.0.0/24"],
    )

    assert tunnel.row.config_a["pushed_to"] == ["opnsense|192.0.2.90|443"]
    assert tunnel.row.config_b["pushed_to"] == ["opnsense|192.0.2.91|443"]
    assert tunnel.row.config_b["listen_port"] == 51821


async def test_enable_after_new_keys_pushes_them(db_session, tunnel, mode, monkeypatch) -> None:
    """E314: the gateways still ran the old keys, and Enable answered that the tunnel "is
    already on its gateways" and pushed nothing: the new keys never left FreeSDN."""
    from datetime import UTC, datetime

    from app.api.v1.endpoints import vpn_orchestration as api
    from app.services.vpn_key_exchange import VPNKeyExchangeService
    from app.services.vpn_orchestration import VPNOrchestrationService

    await _push(tunnel, db_session, "both", monkeypatch)
    tunnel.row.status, tunnel.row.provisioned_at = "active", datetime.now(UTC)
    await db_session.commit()
    assert await tunnel.svc.provisioned(tunnel.row)
    before = len(tunnel.box.calls)
    await VPNKeyExchangeService(db_session).generate_s2s_wireguard_config(
        tunnel.row.id,
        tunnel.org.id,
        site_a_subnets=["10.1.0.0/24"],
        site_b_subnets=["10.2.0.0/24"],
    )
    box = tunnel.box
    monkeypatch.setattr(
        VPNOrchestrationService, "_gateway_adapter", lambda _s, _d, *_: _Controller(box)
    )
    user = SimpleNamespace(
        id=uuid4(), organization_id=tunnel.org.id, is_superuser=True, role="super_admin",
        can_access_site=lambda _site_id: True,
    )  # fmt: skip

    answer = await api.tunnel_action(
        tunnel.row.id, api.TunnelActionRequest(action="enable"), db=db_session, user=user
    )

    assert (answer.success, answer.new_status) == (True, "active"), answer
    assert [c[0] for c in tunnel.box.calls[before:]] == ["push_vpn_config"] * 2


async def _templated(db_session, tunnel, **template: Any) -> Any:
    """The fixture's two sites, joined by a new tunnel made from ``template``."""
    from app.models.vpn import VPNTunnelTemplate

    row = VPNTunnelTemplate(
        organization_id=tunnel.org.id,
        name=f"t-{uuid4().hex[:6]}",
        topology="point_to_point",
        **template,
    )
    db_session.add(row)
    site_a, site_b = tunnel.row.site_a_id, tunnel.row.site_b_id
    gateways = {f"gateway_{s}_device_id": gw.id for s, gw in zip("ab", tunnel.gws, strict=True)}
    await db_session.delete(tunnel.row)
    await db_session.commit()
    made = await tunnel.svc.create_tunnel(tunnel.org.id, row.id, site_a, site_b, **gateways)
    await db_session.commit()  # as the request does
    return made


@pytest.mark.parametrize("vpn_type", ["openvpn", "ipsec"])
async def test_a_tunnel_is_pushed_as_its_templates_type(
    db_session, tunnel, mode, monkeypatch, vpn_type
) -> None:
    """E313: a side without a type is pushed as WireGuard, and only the template knew it
    was not: OPNsense made a WireGuard server of an OpenVPN tunnel's settings."""
    from app.adapters.wireguard_link import pushed_vpn_type

    pushed: list[Any] = []

    class _Recording(_Controller):
        async def push_vpn_config(self, device_id: str, config: dict[str, Any]) -> Any:
            pushed.append(pushed_vpn_type(config))
            return await super().push_vpn_config(device_id, config)

    tunnel.svc._gateway_adapter = lambda _device, *_: _Recording(tunnel.box)

    made = await _templated(
        db_session, tunnel, vpn_type=vpn_type, config_template={"server": {"port": 1194}}
    )

    assert pushed == [vpn_type] * 2
    assert made.config_a["server"] == made.config_b["server"] == {"port": 1194}


@pytest.mark.parametrize("vpn_type", ["openvpn", "ipsec"])
async def test_a_tunnel_stored_without_its_type_is_pushed_as_its_templates(
    db_session, tunnel, mode, vpn_type
) -> None:
    """E313: those made before a side kept its type were still pushed as WireGuard by
    "enable" and "reprovision"."""
    from app.adapters.wireguard_link import pushed_vpn_type

    pushed: list[Any] = []

    class _Recording(_Controller):
        async def push_vpn_config(self, device_id: str, config: dict[str, Any]) -> Any:
            pushed.append(pushed_vpn_type(config))
            return await super().push_vpn_config(device_id, config)

    made = await _templated(
        db_session, tunnel, vpn_type=vpn_type, config_template={"server": {"port": 1194}}
    )
    made.config_a, made.config_b = (
        {k: v for k, v in config.items() if k != "vpn_type"}
        for config in (made.config_a, made.config_b)
    )
    await db_session.commit()
    tunnel.svc._gateway_adapter = lambda _device, *_: _Recording(tunnel.box)

    assert await tunnel.svc._reprovision_tunnel(made) is True, made.error_message

    assert pushed == [vpn_type] * 2


async def test_an_openvpn_tunnel_gets_no_wireguard_keys(db_session, tunnel, mode) -> None:
    """E313: the keys replaced its settings, and the next push made it WireGuard."""
    from fastapi import HTTPException

    from app.services.vpn_key_exchange import VPNKeyExchangeService

    made = await _templated(
        db_session, tunnel, vpn_type="openvpn", config_template={"server": {"port": 1194}}
    )
    before = dict(made.config_a)

    with pytest.raises(HTTPException) as refused:
        await VPNKeyExchangeService(db_session).generate_s2s_wireguard_config(
            made.id,
            tunnel.org.id,
            site_a_subnets=["10.1.0.0/24"],
            site_b_subnets=["10.2.0.0/24"],
        )

    assert refused.value.status_code == 422 and "openvpn" in refused.value.detail
    assert made.config_a == before


@pytest.mark.parametrize(("asked", "used"), [(None, 1380), (1400, 1400)])
async def test_the_templates_mtu_is_used_when_none_is_given(
    db_session, tunnel, mode, asked, used
) -> None:
    """E326: a template's MTU was stored and never used."""
    from app.services.vpn_key_exchange import VPNKeyExchangeService

    made = await _templated(db_session, tunnel, vpn_type="wireguard", mtu=1380)

    summary = await VPNKeyExchangeService(db_session).generate_s2s_wireguard_config(
        made.id,
        tunnel.org.id,
        site_a_subnets=["10.1.0.0/24"],
        site_b_subnets=["10.2.0.0/24"],
        mtu=asked,
    )

    assert (made.config_a["mtu"], made.config_b["mtu"], summary["mtu"]) == (used, used, used)


# ── release gate 10, ───────────────────────────────────────────────


@pytest.mark.parametrize("how", ["both", "one side"])
async def test_a_side_pushed_before_the_request_stopped_is_not_looked_for_elsewhere(
    db_session, tunnel, mode, monkeypatch, how
) -> None:
    """where a side was pushed was recorded on the tunnel, in the
    request's own transaction, after the group returned. A request that stopped after
    the device took the side kept the ledger row but not the record; with the gateway
    pointed elsewhere, the teardown asked the new box, which truthfully had nothing.
    The ledger row names the hardware, committed before the device was contacted."""
    from app.services.vpn_orchestration import TunnelTeardownError

    await _push(tunnel, db_session, how, monkeypatch)
    # What the stopped request never recorded.
    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821}
    ctrl = await db_session.get(Controller, tunnel.gws[1].controller_id)
    ctrl.host = "192.0.2.200"
    await db_session.commit()
    pushed = list(tunnel.box.calls)

    with pytest.raises(TunnelTeardownError) as kept:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert "Side b: its gateway now points at other hardware" in str(kept.value)
    assert tunnel.box.calls == pushed, "nothing is removed anywhere"
    assert not await _tunnel_gone(db_session, tunnel)


@pytest.mark.parametrize(
    "change",
    [
        "gateway deleted",
        "controller deleted",
        "pointed elsewhere",
        # a side moved to another site of the organization, on the same
        # hardware, was written though the change's site grant was checked for the old.
        "gateway moved",
        "controller moved",
    ],
)
async def test_a_gateway_changed_while_the_other_side_is_written_is_not_written(
    db_session, tunnel, mode, change
) -> None:
    """the group checked both gateways when it was planned and wrote
    side b with the adapter built then, though side b's gateway was deleted or pointed
    elsewhere while side a was written. Side b is checked again right before it is
    written; it is refused, and side a is undone."""
    from datetime import UTC, datetime

    from sqlalchemy import update

    a, b = tunnel.gws
    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821}
    elsewhere = Site(name="s9", slug=uuid4().hex, organization_id=tunnel.org.id)
    db_session.add(elsewhere)
    await db_session.commit()

    async def _meanwhile(mac: str) -> None:
        if mac != a.mac_address:
            return
        if change == "gateway moved":
            await db_session.execute(
                update(Device).where(Device.id == b.id).values(site_id=elsewhere.id)
            )
        elif change == "controller moved":
            await db_session.execute(
                update(Controller)
                .where(Controller.id == b.controller_id)
                .values(site_id=elsewhere.id)
            )
        elif change == "gateway deleted":
            await db_session.execute(
                update(Device).where(Device.id == b.id).values(deleted_at=datetime.now(UTC))
            )
        else:
            values: dict[str, Any] = (
                {"deleted_at": datetime.now(UTC)}
                if change == "controller deleted"
                else {"host": "192.0.2.200"}
            )
            await db_session.execute(
                update(Controller).where(Controller.id == b.controller_id).values(**values)
            )

    tunnel.box.meanwhile = _meanwhile

    assert await tunnel.svc._push_to_gateways(tunnel.row) is False

    assert ("push_vpn_config", b.mac_address) not in tunnel.box.calls
    assert ("remove_vpn_config", a.mac_address) in tunnel.box.calls, "side a is undone"
    assert "pointed at other hardware after the change was planned" in tunnel.row.error_message


async def test_two_sides_on_one_box_are_refused(db_session, tunnel, mode) -> None:
    """two gateway records on one box (type, address and port); both
    sides carry the tunnel's name, so the second replaced the first and both answered
    success. Refused before anything is sent."""
    ctrl = await db_session.get(Controller, tunnel.gws[1].controller_id)
    ctrl.host = "192.0.2.90"  # side a's box
    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821}
    await db_session.commit()

    assert await tunnel.svc._push_to_gateways(tunnel.row) is False

    assert tunnel.box.calls == []
    assert "both sides of the tunnel resolve to the same gateway hardware" in (
        tunnel.row.error_message
    )


async def test_a_template_never_writes_where_a_side_was_pushed(db_session, tunnel, mode) -> None:
    """a template's free-form config was copied into both sides, its
    own ``pushed_to`` (a number) too; the push's bookkeeping then raised after the
    device took the tunnel. The record is FreeSDN's alone."""
    from app.models.vpn import VPNTunnelTemplate
    from app.services.vpn_orchestration import mark_pushed, pushed_identities

    assert pushed_identities({"pushed_to": 7}) == []
    assert pushed_identities({"pushed_to": ["a|b|1", 7]}) == ["a|b|1"]
    assert mark_pushed({"pushed_to": 7}, "opnsense|192.0.2.90|443") == {
        "pushed_to": ["opnsense|192.0.2.90|443"]
    }

    template = VPNTunnelTemplate(
        organization_id=tunnel.org.id,
        name=f"t-{uuid4().hex[:6]}",
        vpn_type="wireguard",
        topology="point_to_point",
        config_template={"listen_port": 51820, "pushed_to": 7},
    )
    db_session.add(template)
    await db_session.commit()
    site_a, site_b = tunnel.row.site_a_id, tunnel.row.site_b_id
    await db_session.delete(tunnel.row)
    await db_session.commit()

    made = await tunnel.svc.create_tunnel(tunnel.org.id, template.id, site_a, site_b)

    assert "pushed_to" not in made.config_a and "pushed_to" not in made.config_b
    assert made.config_a["listen_port"] == 51820


@pytest.mark.parametrize("refusal", ["answer", "raised"])
async def test_a_one_side_push_the_gateway_refused_records_no_hardware(
    db_session, tunnel, mode, monkeypatch, refusal
) -> None:
    """a one-side push the gateway refused (nothing made)
    still recorded the hardware, and after an address change every teardown refused."""
    from app.adapters.exceptions import AdapterRefusedError
    from app.services.vpn_key_exchange import VPNKeyExchangeService
    from app.services.vpn_orchestration import VPNOrchestrationService

    box = tunnel.box
    box.answer = (
        AdapterResult.fail("no such interface")
        if refusal == "answer"
        else AdapterRefusedError("no such interface")
    )
    monkeypatch.setattr(
        VPNOrchestrationService, "_gateway_adapter", lambda _s, _d, *_: _Controller(box)
    )
    tunnel.row.config_b = {"listen_port": 51821}
    await db_session.commit()

    answer = await VPNKeyExchangeService(db_session).push_config_to_gateway(
        tunnel.row.id, tunnel.org.id, "b"
    )

    assert answer["success"] is False
    assert "pushed_to" not in tunnel.row.config_b
    assert await tunnel.svc._ledger_destinations(tunnel.row) == {}


async def test_a_tunnel_from_before_records_its_gateways_hardware_on_upgrade(
    db_session, tunnel, mode
) -> None:
    """a tunnel pushed before 27.01 had no record of its hardware, so a
    teardown after an address change asked the new box. Migration 050 records each
    side's hardware at the upgrade; a side already recorded is left as it is."""
    import importlib.util
    from pathlib import Path

    from sqlalchemy import text

    import app

    path = Path(app.__file__).resolve().parents[1] / "alembic/versions/053_adapter_change_groups.py"
    spec = importlib.util.spec_from_file_location("migration_050", path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821, "pushed_to": ["opnsense|192.0.2.50|443"]}
    await db_session.commit()

    for statement in migration.BACKFILL_PUSHED_TO:
        await db_session.execute(text(statement))
    await db_session.commit()
    await db_session.refresh(tunnel.row)

    assert tunnel.row.config_a == {"listen_port": 51820, "pushed_to": ["opnsense|192.0.2.90|443"]}
    assert tunnel.row.config_b["pushed_to"] == ["opnsense|192.0.2.50|443"]




@pytest.mark.parametrize("how", ["both", "one side"])
@pytest.mark.parametrize(
    "hosts",
    [
        pytest.param(("192.0.2.90", "192.0.2.90"), id="one address"),
        pytest.param(("GW.example.org", "gw.example.org."), id="one name spelled twice"),
        pytest.param(("fd00::10", "FD00:0:0:0:0:0:0:10"), id="one IPv6 address spelled twice"),
        pytest.param(("[fd00::10]", "fd00::10"), id="one IPv6 address bracketed"),
        pytest.param(("192.0.2.90", "::ffff:192.0.2.90"), id="an IPv4 address mapped"),
    ],
)
async def test_two_sides_on_one_box_are_refused_by_either_route(
    db_session, tunnel, mode, monkeypatch, how, hosts
) -> None:
    """The one-side route did not compare the sides at all, and the group compared the
    addresses as typed: two sides on one box, each pushed alone (or spelled in two
    cases), replaced each other and both answered success."""
    from app.services.vpn_key_exchange import VPNKeyExchangeService
    from app.services.vpn_orchestration import VPNOrchestrationService

    for gw, host in zip(tunnel.gws, hosts, strict=True):
        (await db_session.get(Controller, gw.controller_id)).host = host
    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821}
    await db_session.commit()

    if how == "both":
        assert await tunnel.svc._push_to_gateways(tunnel.row) is False
        reason = tunnel.row.error_message
    else:
        box = tunnel.box
        monkeypatch.setattr(
            VPNOrchestrationService, "_gateway_adapter", lambda _s, _d, *_: _Controller(box)
        )
        answer = await VPNKeyExchangeService(db_session).push_config_to_gateway(
            tunnel.row.id, tunnel.org.id, "b"
        )
        assert answer["success"] is False
        reason = answer["message"]

    assert tunnel.box.calls == []
    assert "same gateway hardware" in reason


@pytest.mark.parametrize(
    "unusable",
    [
        pytest.param(7, id="a number"),
        pytest.param(None, id="null"),
        pytest.param([], id="an empty list"),
        pytest.param(["", 7], id="no text"),
        pytest.param(["\t", " \n ", "\r\f\v"], id="blanks only"),
    ],
)
async def test_an_unusable_record_from_before_is_recorded_on_upgrade(
    db_session, tunnel, mode, unusable
) -> None:
    """A template's ``pushed_to`` (a number, null, an empty list) kept the backfill
    away, and a teardown read it as no record: after an address change the new box
    truthfully had nothing and the record went while the old box kept the side. Any
    side without a usable entry gets its gateway's hardware, spelled one way; a side
    with one keeps it."""
    from sqlalchemy import text

    from app.services.vpn_orchestration import TunnelTeardownError, pushed_identities

    assert pushed_identities({"pushed_to": [" ", "\t\n", "opnsense|GW.Example.org.|443"]}) == [
        "opnsense|gw.example.org|443"
    ]
    migration = _migration_050()
    (await db_session.get(Controller, tunnel.gws[0].controller_id)).host = "GW-A.Example.org."
    tunnel.row.config_a = {"listen_port": 51820, "pushed_to": unusable}
    tunnel.row.config_b = {"listen_port": 51821, "pushed_to": [7, "opnsense|192.0.2.50|443"]}
    tunnel.row.provisioned_at = datetime.now(UTC)
    await db_session.commit()

    for statement in migration.BACKFILL_PUSHED_TO:
        await db_session.execute(text(statement))
    await db_session.commit()
    await db_session.refresh(tunnel.row)

    assert tunnel.row.config_a["pushed_to"] == ["opnsense|gw-a.example.org|443"]
    assert tunnel.row.config_b["pushed_to"] == [7, "opnsense|192.0.2.50|443"]

    # Side a's gateway pointed elsewhere after the upgrade: nothing is removed.
    (await db_session.get(Controller, tunnel.gws[0].controller_id)).host = "192.0.2.201"
    await db_session.commit()
    with pytest.raises(TunnelTeardownError) as kept:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)
    assert "Side a: its gateway now points at other hardware" in str(kept.value)
    assert tunnel.box.calls == []


def _migration_050() -> Any:
    import importlib.util
    from pathlib import Path

    import app

    path = Path(app.__file__).resolve().parents[1] / "alembic/versions/053_adapter_change_groups.py"
    spec = importlib.util.spec_from_file_location("migration_050", path)
    assert spec is not None and spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    return migration


async def test_a_teardown_that_stopped_partway_is_not_provisioned(db_session, tunnel, mode) -> None:
    """Side a removed, side b refused: the tunnel is kept as an error, but it still
    counted as provisioned, so disable and enable turned it active with side a gone,
    and a health check reaching the far gateway could too. Not provisioned now: enable
    pushes both sides again."""
    from app.services.vpn_orchestration import TunnelTeardownError

    tunnel.row.provisioned_at = datetime.now(UTC)
    await db_session.commit()
    tunnel.box.answers["aa:bb:cc:00:01:01"] = AdapterResult.fail("tunnel is busy")

    with pytest.raises(TunnelTeardownError):
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert tunnel.row.status == "error"
    assert tunnel.row.provisioned_at is None


async def test_a_removal_since_the_last_push_means_not_provisioned(
    db_session, tunnel, mode
) -> None:
    """the request stopped after side a was removed. The
    tunnel's own changes were lost with it, the ledger's removal row (committed before
    the gateway was contacted) stayed, and the tunnel still said provisioned: enable
    answered that both sides were there. A removal that may have reached a gateway
    since the last push makes it not provisioned; one before that push does not."""
    from datetime import timedelta

    from app.models.staging import AdapterPendingChange
    from app.services.vpn_orchestration import VPNOrchestrationService

    svc = VPNOrchestrationService(db_session)
    pushed = datetime.now(UTC) - timedelta(minutes=5)
    tunnel.row.provisioned_at = pushed
    await db_session.commit()
    assert await svc.provisioned(tunnel.row) is True

    def removal(status: str, at: datetime) -> AdapterPendingChange:
        return AdapterPendingChange(
            organization_id=tunnel.org.id,
            site_id=None,
            controller_id=tunnel.gws[0].controller_id,
            feature="direct.vpn.s2s.remove",
            operation="delete",
            status=status,
            target_id=str(tunnel.row.id),
            payload={"tunnel_id": str(tunnel.row.id), "side": "a"},
            created_at=at,
        )

    db_session.add(removal("applied", pushed - timedelta(minutes=1)))  # before the push
    db_session.add(removal("failed", pushed + timedelta(minutes=1)))  # refused
    await db_session.commit()
    assert await svc.provisioned(tunnel.row) is True

    db_session.add(removal("reconciliation_required", pushed + timedelta(minutes=2)))
    await db_session.commit()
    assert await svc.provisioned(tunnel.row) is False


@pytest.mark.parametrize(
    ("feature", "status", "provisioned"),
    [
        ("direct.vpn.s2s.push", "applied", False),
        ("direct.vpn.s2s.push", "applying", False),
        ("direct.vpn.s2s.push.compensate", "applied", False),
        ("direct.vpn.s2s.wireguard", "reconciliation_required", False),
        ("direct.vpn.s2s.remove.compensate", "discarded", False),
        ("direct.vpn.s2s.push", "pending", True),
        ("direct.vpn.s2s.push", "failed", True),
        ("direct.vpn.s2s.push.compensate", "compensated", True),
        ("direct.gateway.distribution.create_vlan", "applied", True),
    ],
)
async def test_any_write_of_a_side_since_the_last_push_means_not_provisioned(
    db_session, tunnel, mode, feature, status, provisioned
) -> None:
    """a reprovision whose side a was made and side b
    refused, the request stopping after the compensation removed side a, left the old
    ``provisioned_at`` and only push and compensation rows: enable answered that both
    sides were there. A push replaces the side it finds, so any write of a side that
    may have reached a gateway since the last push counts; one never sent does not,
    nor a write of something else."""
    from datetime import timedelta

    from app.models.staging import AdapterPendingChange
    from app.services.vpn_orchestration import VPNOrchestrationService

    pushed = datetime.now(UTC) - timedelta(minutes=5)
    tunnel.row.provisioned_at = pushed
    db_session.add(
        AdapterPendingChange(
            organization_id=tunnel.org.id,
            site_id=None,
            controller_id=tunnel.gws[0].controller_id,
            feature=feature,
            operation="update",
            status=status,
            target_id=str(tunnel.row.id),
            payload={"tunnel_id": str(tunnel.row.id), "side": "a"},
            created_at=pushed + timedelta(minutes=1),
        )
    )
    await db_session.commit()

    assert await VPNOrchestrationService(db_session).provisioned(tunnel.row) is provisioned


@pytest.mark.parametrize("what", ["gateway", "controller"])
async def test_a_side_moved_while_the_other_is_removed_is_not_removed(
    db_session, tunnel, mode, what
) -> None:
    """a teardown wrote side b after its gateway moved to another
    site while side a was removed. Side b is refused and the tunnel is kept."""
    from sqlalchemy import update

    from app.services.vpn_orchestration import TunnelTeardownError

    a, b = tunnel.gws
    elsewhere = Site(name="s9", slug=uuid4().hex, organization_id=tunnel.org.id)
    db_session.add(elsewhere)
    await db_session.commit()

    async def _meanwhile(mac: str) -> None:
        if mac != a.mac_address:
            return
        model, row_id = (Device, b.id) if what == "gateway" else (Controller, b.controller_id)
        await db_session.execute(
            update(model).where(model.id == row_id).values(site_id=elsewhere.id)
        )

    tunnel.box.meanwhile = _meanwhile

    with pytest.raises(TunnelTeardownError):
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert ("remove_vpn_config", b.mac_address) not in tunnel.box.calls
    assert not await _tunnel_gone(db_session, tunnel)


async def test_a_side_whose_lock_is_lost_is_refused_and_the_other_put_back(
    db_session, tunnel, mode, monkeypatch
) -> None:
    """E1804: a restore held the controller of side b and waited for its device. PostgreSQL
    ended the removal in the middle, and nothing put side a back."""
    from sqlalchemy import text

    from app.services.vpn_orchestration import TunnelTeardownError

    b, side_controller = tunnel.gws[1], tunnel.svc.side_controller

    async def _deadlock(device, org_id, *, hold=False):
        if hold and device.id == b.id:
            await db_session.execute(
                text(
                    "DO $$ BEGIN RAISE EXCEPTION 'deadlock detected' "
                    "USING ERRCODE = 'deadlock_detected'; END $$"
                )
            )
        return await side_controller(device, org_id, hold=hold)

    monkeypatch.setattr(tunnel.svc, "side_controller", _deadlock)

    with pytest.raises(TunnelTeardownError, match="another job, such as a restore"):
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert ("remove_vpn_config", b.mac_address) not in tunnel.box.calls
    assert not await _tunnel_gone(db_session, tunnel)


@pytest.mark.parametrize("state", ["paired", "gateway deleted", "no gateway id"])
async def test_a_side_pushed_through_a_gateways_own_device_is_recorded_on_upgrade(
    db_session, tunnel, mode, state
) -> None:
    """the backfill joined through the device's own controller
    only, and a tunnel can use a firewall gateway's own device (``gateway:<id>``, no
    controller), pushed through the controller row paired with the gateway. Such a side
    got no record and a teardown after an address change asked the new box. It is
    recorded through the paired row now; a deleted gateway, or an ``external_id`` that
    names none, records nothing and stops nothing."""
    from sqlalchemy import text

    from app.core.crypto import encrypt_dict
    from app.modules.firewall.models import GatewayConnection
    from app.modules.firewall.paired_controller import paired_controller_fields

    gw = GatewayConnection(
        org_id=tunnel.org.id,
        site_id=tunnel.gws[0].site_id,
        name="fw-a",
        vendor="opnsense",
        host="FW-A.Example.org.",
        port=8443,
        verify_ssl=True,
        credentials=encrypt_dict({"api_key": "k", "api_secret": "s"}),
        settings={},
        sync_enabled=False,
    )
    db_session.add(gw)
    await db_session.flush()
    paired = Controller(id=gw.id, status="unknown", **paired_controller_fields(gw))
    db_session.add(paired)
    device = Device(
        name="fw-a",
        site_id=gw.site_id,
        controller_id=None,
        device_type="firewall",
        external_id="gateway:not-an-id" if state == "no gateway id" else f"gateway:{gw.id}",
        status="online",
    )
    db_session.add(device)
    await db_session.flush()
    if state == "gateway deleted":
        gw.deleted_at = datetime.now(UTC)
    tunnel.row.gateway_a_device_id = device.id
    tunnel.row.config_a = {"listen_port": 51820}
    tunnel.row.config_b = {"listen_port": 51821}
    await db_session.commit()

    migration = _migration_050()
    for statement in [*migration.BACKFILL_PUSHED_TO, *migration.BACKFILL_PUSHED_TO_PAIRED]:
        await db_session.execute(text(statement))
    await db_session.commit()
    await db_session.refresh(tunnel.row)

    if state == "paired":
        assert tunnel.row.config_a["pushed_to"] == [
            f"{paired.controller_type}|fw-a.example.org|8443"
        ]
    else:
        assert "pushed_to" not in tunnel.row.config_a
    assert tunnel.row.config_b["pushed_to"] == ["opnsense|192.0.2.91|443"]


@pytest.mark.parametrize("status", ["reconciliation_required", "applying", "pending"])
async def test_a_teardown_waits_for_an_earlier_push_to_settle(
    db_session, tunnel, mode, status
) -> None:
    """a push the gateway accepted (HTTP 202) without saying it
    was done is recorded with an unknown outcome; a teardown then found nothing on the
    gateway (the add still queued), deleted the tunnel, and the add was made after. A
    teardown contacts nothing until an operator settles that push."""
    from app.services.vpn_orchestration import TunnelTeardownError

    push = AdapterPendingChange(
        organization_id=tunnel.org.id,
        site_id=None,
        controller_id=tunnel.gws[0].controller_id,
        feature="direct.vpn.s2s.push",
        operation="update",
        status=status,
        target_id=str(tunnel.row.id),
        payload={
            "tunnel_id": str(tunnel.row.id),
            "side": "a",
            "destination": "opnsense|192.0.2.90|443",
        },
    )
    db_session.add(push)
    await db_session.commit()

    with pytest.raises(TunnelTeardownError) as held:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert "Side a: an earlier push to its gateway has no settled outcome" in str(held.value)
    assert "Side b" not in str(held.value)
    assert tunnel.box.calls == []
    assert not await _tunnel_gone(db_session, tunnel)
    assert tunnel.row.status == "active"

    push.status = "discarded"  # the operator checked the gateway and settled it
    await db_session.commit()

    assert await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id) is True
    assert [c[0] for c in tunnel.box.calls] == ["remove_vpn_config"] * 2
    assert await _tunnel_gone(db_session, tunnel)


def test_the_upgrade_runs_the_paired_backfill_where_firewall_gateways_exist(monkeypatch) -> None:
    """The paired backfill needs the firewall module's table; where it exists, the
    upgrade runs it after the controller backfill."""
    migration = _migration_050()
    ran: list[str] = []
    monkeypatch.setattr(
        migration,
        "op",
        SimpleNamespace(execute=lambda s: ran.append(str(s)), get_bind=lambda: None),
    )
    monkeypatch.setattr(
        migration.sa, "inspect", lambda _bind: SimpleNamespace(has_table=lambda *_a, **_k: True)
    )

    migration.upgrade()

    assert ran == [*migration.BACKFILL_PUSHED_TO, *migration.BACKFILL_PUSHED_TO_PAIRED]


# ── release gate 10, ───────────────────────────────────────────────

_SIDE_WRITES = [
    "direct.vpn.s2s.push",
    "direct.vpn.s2s.wireguard",
    "direct.vpn.s2s.remove",
    "direct.vpn.s2s.push.compensate",
    "direct.vpn.s2s.remove.compensate",
]


def _side_write(tunnel, feature: str, status: str, side: str | None = "a") -> Any:
    payload: dict[str, Any] = {"tunnel_id": str(tunnel.row.id)}
    if side is not None:
        payload["side"] = side
    return AdapterPendingChange(
        organization_id=tunnel.org.id,
        site_id=None,
        controller_id=tunnel.gws[0].controller_id,
        feature=feature,
        operation="update",
        status=status,
        target_id=str(tunnel.row.id),
        payload=payload,
    )


@pytest.mark.parametrize("status", ["reconciliation_required", "applying", "pending"])
@pytest.mark.parametrize("feature", _SIDE_WRITES)
async def test_a_push_waits_for_an_earlier_write_to_the_side_to_settle(
    db_session, tunnel, mode, feature, status
) -> None:
    """Enable and Reprovision pushed over an earlier write to a
    side with no settled outcome (a push, a removal or the undo of one): the gateway
    could still make it after, and the new push marked the tunnel active (its
    provisioned_at hiding that row). Nothing is pushed until it is settled."""
    earlier = _side_write(tunnel, feature, status)
    db_session.add(earlier)
    await db_session.commit()

    assert await tunnel.svc._reprovision_tunnel(tunnel.row) is False

    assert tunnel.box.calls == []
    assert "Side a: an earlier write to its gateway" in tunnel.row.error_message
    assert "Side b" not in tunnel.row.error_message
    assert tunnel.row.status == "error"
    assert tunnel.row.provisioned_at is None

    earlier.status = "discarded"  # the operator checked the gateway and settled it
    await db_session.commit()

    assert await tunnel.svc._reprovision_tunnel(tunnel.row) is True
    assert [c[0] for c in tunnel.box.calls] == ["push_vpn_config"] * 2
    assert tunnel.row.status == "active"


async def test_a_write_that_names_no_side_holds_both(db_session, tunnel, mode) -> None:
    db_session.add(
        _side_write(tunnel, "direct.vpn.s2s.remove", "reconciliation_required", side=None)
    )
    await db_session.commit()

    assert await tunnel.svc._reprovision_tunnel(tunnel.row) is False

    assert tunnel.box.calls == []
    assert "Side a" in tunnel.row.error_message and "Side b" in tunnel.row.error_message


@pytest.mark.parametrize(
    "feature", ["direct.vpn.s2s.remove", "direct.vpn.s2s.push.compensate", "direct.vpn.s2s.push"]
)
async def test_a_one_side_push_waits_for_an_earlier_write_to_the_side(
    db_session, tunnel, mode, monkeypatch, feature
) -> None:
    from app.services.vpn_key_exchange import VPNKeyExchangeService
    from app.services.vpn_orchestration import VPNOrchestrationService

    box = tunnel.box
    monkeypatch.setattr(
        VPNOrchestrationService, "_gateway_adapter", lambda _s, _d, *_: _Controller(box)
    )
    tunnel.row.config_b = {"listen_port": 51821}
    earlier = _side_write(tunnel, feature, "reconciliation_required", side="b")
    db_session.add(earlier)
    await db_session.commit()

    answer = await VPNKeyExchangeService(db_session).push_config_to_gateway(
        tunnel.row.id, tunnel.org.id, "b"
    )

    assert answer["success"] is False
    assert "Side b: an earlier write to its gateway" in answer["message"]
    assert box.calls == []

    earlier.status = "discarded"
    await db_session.commit()

    answer = await VPNKeyExchangeService(db_session).push_config_to_gateway(
        tunnel.row.id, tunnel.org.id, "b"
    )

    assert answer["success"] is True, answer
    assert [c[0] for c in box.calls] == ["push_vpn_config"]


_CANNOT_TELL = AdapterResult.fail(
    "pfSense's WireGuard runs a tunnel or peer without a name, which may be this side "
    "(its saved entry deleted, not applied) or another's; nothing was applied. Check the "
    "gateway",
    error_code="VPN_RUNNING_STATE_UNCLEAR",
)


@pytest.mark.parametrize(
    ("feature", "status", "side"),
    [
        pytest.param("direct.vpn.s2s.remove", "reconciliation_required", "a", id="removal unknown"),
        pytest.param("direct.vpn.s2s.remove", "discarded", "a", id="removal discarded"),
        pytest.param("direct.vpn.s2s.remove", "applying", "a", id="removal stopped"),
        pytest.param("direct.vpn.s2s.push", "discarded", "a", id="push discarded"),
        pytest.param(
            "direct.vpn.s2s.push.compensate",
            "reconciliation_required",
            None,
            id="undo unknown, no side",
        ),
        pytest.param("direct.vpn.s2s.remove", "applied", "a", id="removal done"),
        pytest.param(None, None, None, id="never written"),
    ],
)
async def test_a_teardown_keeps_the_record_where_the_gateway_cannot_tell_what_runs(
    db_session, tunnel, mode, feature, status, side
) -> None:
    """the change ledger let a removal that found nothing of
    the tunnel saved apply a whole VPN service on a guess (a read that failed, an undo
    naming no side, a discarded or superseded row, the service taken from a config
    changed since), and missed a deletion from the gateway page. Whatever the ledger
    holds, the gateway is asked the same way (the fake takes no evidence): it applies
    only what runs the side by its name, and where it cannot tell the teardown fails,
    FreeSDN keeps the record, and says why."""
    if feature is not None:
        db_session.add(_side_write(tunnel, feature, status, side))
    await db_session.commit()
    from app.services.vpn_orchestration import TunnelTeardownError

    a = tunnel.gws[0].mac_address
    tunnel.box.answers[a] = _CANNOT_TELL

    with pytest.raises(TunnelTeardownError) as kept:
        await tunnel.svc.teardown_tunnel(tunnel.row.id, tunnel.org.id)

    assert ("remove_vpn_config", a) in tunnel.box.calls
    assert "Side a" in str(kept.value) and "Check the gateway" in str(kept.value)
    assert not await _tunnel_gone(db_session, tunnel)


async def test_the_undo_of_a_push_is_not_done_where_the_gateway_cannot_tell(
    db_session, tunnel, mode
) -> None:
    """The undo asks the gateway the same way (no evidence): a running state it cannot
    tell is not counted as undone."""
    from datetime import UTC, datetime

    from sqlalchemy import update

    a, b = tunnel.gws
    tunnel.row.config_a = {"listen_port": 51820, "vpn_type": "WireGuard"}
    tunnel.row.config_b = {"listen_port": 51821}
    await db_session.commit()
    tunnel.box.answers[a.mac_address] = _CANNOT_TELL

    async def _meanwhile(mac: str) -> None:
        if mac == a.mac_address:
            await db_session.execute(
                update(Device).where(Device.id == b.id).values(deleted_at=datetime.now(UTC))
            )

    tunnel.box.meanwhile = _meanwhile

    assert await tunnel.svc._push_to_gateways(tunnel.row) is False

    assert ("remove_vpn_config", a.mac_address) in tunnel.box.calls
    undo = (
        await db_session.execute(
            select(AdapterPendingChange.status).where(
                AdapterPendingChange.feature == "direct.vpn.s2s.push.compensate",
                AdapterPendingChange.target_id == str(tunnel.row.id),
            )
        )
    ).scalar_one()
    assert undo != "applied"
