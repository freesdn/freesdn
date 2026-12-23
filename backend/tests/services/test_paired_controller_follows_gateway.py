# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The controller row a gateway is paired with follows the gateway.

The first staged change on a firewall gateway pairs it with a ``core.controllers`` row
under the gateway's id, and the gateway services, the device sync and the tunnel push
read that row from then on. Found building a site-to-site tunnel on fsdn-lab
(2026-12-09): the lab CHR's gateway was moved to a new site, its paired row stayed at
the old one, so the device synced from it did too and the tunnel refused it for the
new site; the row held the CHR's password in plain text; and the device FreeSDN keeps
for a gateway (``gateway:<id>``, no controller of its own) could never carry a tunnel
("no longer registered"), which left a gateway that had never taken a staged change
(the lab OPNsense) with no device a tunnel could use.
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
from app.core.crypto import decrypt_credential, is_encrypted
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.models.staging import AdapterPendingChange
from app.modules.firewall.gateway_service import GatewayService
from app.services.adapter_base import GatewayServiceBase


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)


@pytest_asyncio.fixture
async def lab(db_session):
    org = Organization(name="paired", slug="paired-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=f"s{i}", slug=uuid4().hex, organization_id=org.id) for i in range(2)]
    db_session.add_all(sites)
    await db_session.flush()
    service = GatewayService(db_session)
    gateways = [
        await service.create_gateway(
            org.id,
            name=f"gw{i}",
            vendor="mikrotik",
            host=f"192.168.77.{14 + i}",
            port=443,
            verify_ssl=False,
            site_id=sites[i].id,
            username="freesdn-test",
            password="first-secret",
            sync_enabled=False,
        )
        for i in range(2)
    ]
    await db_session.flush()
    return SimpleNamespace(org=org, sites=sites, gateways=gateways, service=service)


async def _pair(db_session, lab, i: int = 0) -> Controller:
    gw = lab.gateways[i]
    return await GatewayServiceBase(db_session)._auto_pair_controller_for_gateway(gw.id, lab.org.id)


async def _stored(db_session, controller_id) -> Controller:
    """The row as the database holds it now."""
    return (
        await db_session.execute(
            select(Controller)
            .where(Controller.id == controller_id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


async def test_the_paired_row_holds_the_password_sealed(db_session, lab) -> None:
    paired = await _pair(db_session, lab)
    await db_session.flush()

    stored = (await _stored(db_session, paired.id)).config["password"]
    assert is_encrypted(stored)
    assert decrypt_credential(stored) == "first-secret"
    assert (await _stored(db_session, paired.id)).password == "first-secret"


async def test_a_gateway_moved_to_another_site_takes_its_controller(db_session, lab) -> None:
    gw = lab.gateways[0]
    paired = await _pair(db_session, lab)
    await db_session.flush()

    await lab.service.update_gateway(
        gw.id, lab.org.id, site_id=lab.sites[1].id, host="192.168.77.20", password="second"
    )
    await db_session.flush()

    row = await _stored(db_session, paired.id)
    assert row.site_id == lab.sites[1].id
    assert row.host == "192.168.77.20"
    assert row.password == "second"
    assert is_encrypted(row.config["password"])
    assert row.config["username"] == "freesdn-test"


async def test_a_deleted_gateway_takes_its_controller(db_session, lab) -> None:
    paired = await _pair(db_session, lab)
    await db_session.flush()

    await lab.service.delete_gateway(lab.gateways[0].id, lab.org.id)
    await db_session.flush()

    assert (await _stored(db_session, paired.id)).deleted_at is not None


async def _delete_pair_on_the_controllers_page(db_session, lab) -> Controller:
    """The operator takes the second entry of the gateway for a duplicate."""
    paired = await _pair(db_session, lab)
    paired.deleted_at = datetime.now(UTC)
    paired.is_active = False
    await db_session.commit()
    return paired


async def test_a_gateway_can_be_changed_after_its_paired_entry_was_deleted(db_session, lab) -> None:
    """E240: the insert met the deleted row's id, and every staged change on the gateway
    answered 409 "raced; retry" for good. The same row is used again, with the gateway's
    settings as they are now."""
    paired = await _delete_pair_on_the_controllers_page(db_session, lab)
    await _edited_elsewhere(db_session, paired.id, "192.168.77.30")
    await db_session.refresh(lab.gateways[0])

    again = await _pair(db_session, lab)
    await db_session.flush()

    row = await _stored(db_session, paired.id)
    assert again.id == paired.id
    assert (row.deleted_at, row.is_active, row.host) == (None, True, "192.168.77.30")
    assert row.password == "first-secret"


async def test_a_tunnel_goes_on_after_a_paired_entry_was_deleted(
    db_session, lab, writes_on
) -> None:
    """E240: the tunnel said "no longer registered" for a gateway that still was."""
    await _delete_pair_on_the_controllers_page(db_session, lab)
    devices = await _gateway_devices(db_session, lab)
    log: list[str] = []
    tunnel = _tunnel(lab, devices)

    pushed = await _orchestration(db_session, log)._push_to_gateways(tunnel)

    assert pushed is True, tunnel.error_message
    assert log == ["push gw0", "push gw1"]


async def test_the_pair_of_a_deleted_gateway_stays_deleted(db_session, lab) -> None:
    """E240: only a gateway that is still there takes its row back."""
    from fastapi import HTTPException

    from app.modules.firewall.paired_controller import paired_controller

    paired = await _pair(db_session, lab)
    gw = lab.gateways[0]
    await lab.service.delete_gateway(gw.id, lab.org.id)
    await db_session.commit()

    with pytest.raises(HTTPException) as refused:
        await _pair(db_session, lab)

    assert refused.value.status_code == 404
    assert await paired_controller(db_session, gw) is None
    assert (await _stored(db_session, paired.id)).deleted_at is not None


# ── a tunnel on the devices FreeSDN keeps for gateways ───────────────


class _Gateway:
    """An adapter that can receive a tunnel."""

    def __init__(self, log: list[str], name: str) -> None:
        self.log, self.name = log, name

    async def __aenter__(self) -> _Gateway:
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False

    async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
        self.log.append(f"push {self.name}")
        return AdapterResult.ok({"configured": True})

    async def remove_vpn_config(
        self, mac: str, tunnel_id: str, vpn_type: str | None = None
    ) -> AdapterResult:
        self.log.append(f"remove {self.name}")
        return AdapterResult.ok()


async def _gateway_devices(db_session, lab) -> list[Device]:
    """The devices the device sync makes for gateways: no controller of their own."""
    devices = [
        Device(
            name=gw.name,
            site_id=gw.site_id,
            controller_id=None,
            device_type="firewall",
            external_id=f"gateway:{gw.id}",
            status="online",
        )
        for gw in lab.gateways
    ]
    db_session.add_all(devices)
    await db_session.flush()
    return devices


def _tunnel(lab, devices: list[Device]) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=lab.org.id,
        # Each side at its gateway's site, as the tunnel names them.
        site_a_id=devices[0].site_id,
        site_b_id=devices[1].site_id,
        gateway_a_device_id=devices[0].id,
        gateway_b_device_id=devices[1].id,
        config_a={"peer": "b"},
        config_b={"peer": "a"},
        error_message=None,
    )


def _orchestration(db_session, log: list[str]) -> Any:
    from app.services.vpn_orchestration import VPNOrchestrationService

    svc = VPNOrchestrationService(db_session)
    svc._gateway_adapter = lambda device, *_: _Gateway(log, device.name)  # type: ignore[method-assign]
    return svc


async def test_a_tunnel_goes_through_each_gateways_paired_controller(
    db_session, lab, writes_on
) -> None:
    """One gateway was paired by a staged change, the other never was."""
    await _pair(db_session, lab, 0)
    devices = await _gateway_devices(db_session, lab)
    log: list[str] = []
    svc = _orchestration(db_session, log)
    tunnel = _tunnel(lab, devices)

    assert await svc._push_to_gateways(tunnel) is True, tunnel.error_message
    assert log == ["push gw0", "push gw1"]
    rows = (
        (
            await db_session.execute(
                select(AdapterPendingChange).where(
                    AdapterPendingChange.feature == "direct.vpn.s2s.push"
                )
            )
        )
        .scalars()
        .all()
    )
    assert sorted(r.controller_id for r in rows) == sorted(gw.id for gw in lab.gateways)
    # The gateway no staged change had paired is paired now, password sealed.
    second = await _stored(db_session, lab.gateways[1].id)
    assert second.site_id == lab.sites[1].id and is_encrypted(second.config["password"])

    assert await svc._remove_from_gateways(tunnel) is True, tunnel.error_message
    assert log[2:] == ["remove gw0", "remove gw1"]


async def test_a_gateway_without_a_site_is_refused_with_the_reason(
    db_session, lab, writes_on
) -> None:
    devices = await _gateway_devices(db_session, lab)
    lab.gateways[1].site_id = None
    await db_session.flush()
    log: list[str] = []
    svc = _orchestration(db_session, log)
    tunnel = _tunnel(lab, devices)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []
    assert "Side b" in tunnel.error_message
    assert "belongs to no site" in tunnel.error_message


async def test_a_new_pairing_is_committed_where_the_ledger_sees_it(
    db_session, lab, monkeypatch
) -> None:
    """The staging ledger writes in a transaction of its own, so a controller row only
    the request's session held was invisible to it: the live push answered
    IntegrityError (the ledger row's controller key). A new pairing is committed through
    the ledger's session."""
    import contextlib

    import app.services.device_writes as device_writes
    from app.modules.firewall.paired_controller import paired_controller

    seen: list[str] = []

    class _Own:
        def add(self, row: Any) -> None:
            seen.append(f"add {type(row).__name__}")
            db_session.add(row)

        async def commit(self) -> None:
            seen.append("commit")
            await db_session.flush()

        async def rollback(self) -> None:
            seen.append("rollback")

    monkeypatch.setattr(
        device_writes, "ledger_session_factory", lambda _db: contextlib.nullcontext(_Own())
    )

    paired = await paired_controller(db_session, lab.gateways[1])

    assert seen == ["add Controller", "commit"]
    assert paired is not None and paired.id == lab.gateways[1].id
    # Paired already: read back, nothing written again.
    assert await paired_controller(db_session, lab.gateways[1]) is paired
    assert seen == ["add Controller", "commit"]


async def test_the_create_route_answers_with_the_tunnel_its_push_changed(
    db_session, lab, writes_on, monkeypatch
) -> None:
    """The push sets the tunnel's status after its insert, and the database sets
    updated_at on an update: the route answered 500 for every tunnel created with a
    gateway (fsdn-lab, 2026-12-09), though the tunnel was stored."""
    from app.api.v1.endpoints import vpn_orchestration as api
    from app.models.vpn import VPNTunnelTemplate
    from app.services.vpn_orchestration import VPNOrchestrationService

    devices = await _gateway_devices(db_session, lab)
    # A template with OPNsense's own server section: pushed on create (a WireGuard
    # template without one waits for its keys, the test below).
    template = VPNTunnelTemplate(
        organization_id=lab.org.id,
        name="wg",
        vpn_type="wireguard",
        topology="point_to_point",
        config_template={"server": {"name": "wg"}},
    )
    db_session.add(template)
    await db_session.flush()
    log: list[str] = []
    monkeypatch.setattr(
        VPNOrchestrationService,
        "_gateway_adapter",
        lambda _self, device, *_: _Gateway(log, device.name),
    )
    user = SimpleNamespace(
        id=uuid4(),
        organization_id=lab.org.id,
        is_superuser=True,
        role="super_admin",
        can_access_site=lambda _site_id: True,
    )
    body = api.SiteToSiteTunnelCreate(
        template_id=template.id,
        site_a_id=lab.sites[0].id,
        site_b_id=lab.sites[1].id,
        gateway_a_device_id=devices[0].id,
        gateway_b_device_id=devices[1].id,
    )

    answer = await api.create_tunnel(body, db=db_session, user=user)

    assert log == ["push gw0", "push gw1"]
    assert answer.status == "active"
    assert answer.updated_at is not None


async def test_a_wireguard_tunnel_without_keys_waits_for_them(
    db_session, lab, writes_on, monkeypatch
) -> None:
    """Create, generate-keys, enable is the only order there is, and every gateway
    refuses a WireGuard side without keys: create pushed anyway and every new
    WireGuard tunnel was "error" (fsdn-lab, 2026-12-09). It stays pending with the
    next step and nothing is sent; enable before the keys does the same."""
    from app.models.vpn import VPNTunnelTemplate
    from app.services.vpn_orchestration import AWAITS_KEYS, VPNOrchestrationService

    devices = await _gateway_devices(db_session, lab)
    template = VPNTunnelTemplate(
        organization_id=lab.org.id, name="wg", vpn_type="wireguard", topology="point_to_point"
    )
    db_session.add(template)
    await db_session.flush()
    log: list[str] = []
    monkeypatch.setattr(
        VPNOrchestrationService,
        "_gateway_adapter",
        lambda _self, device, *_: _Gateway(log, device.name),
    )
    svc = VPNOrchestrationService(db_session)

    tunnel = await svc.create_tunnel(
        lab.org.id,
        template.id,
        lab.sites[0].id,
        lab.sites[1].id,
        gateway_a_device_id=devices[0].id,
        gateway_b_device_id=devices[1].id,
    )

    assert (tunnel.status, tunnel.error_message) == ("pending", AWAITS_KEYS)
    assert await svc._reprovision_tunnel(tunnel) is False
    assert (tunnel.status, tunnel.error_message) == ("pending", AWAITS_KEYS)
    assert log == []
    pushes = (
        (
            await db_session.execute(
                select(AdapterPendingChange).where(
                    AdapterPendingChange.feature == "direct.vpn.s2s.push"
                )
            )
        )
        .scalars()
        .all()
    )
    assert list(pushes) == []

    # Keyed (generate-keys gives each side the other's public key): enable pushes.
    tunnel.config_a = {**tunnel.config_a, "peer_public_key": "b"}
    tunnel.config_b = {**tunnel.config_b, "peer_public_key": "a"}
    assert await svc._reprovision_tunnel(tunnel) is True, tunnel.error_message
    assert log == ["push gw0", "push gw1"]
    assert (tunnel.status, tunnel.error_message) == ("active", None)


# ── the other side's lookup, and a first pairing ──


async def _edited_elsewhere(db_session, gateway_id, host: str) -> None:
    """Another session's edit of a gateway: the copy this session holds is not
    touched."""
    from sqlalchemy import update

    from app.modules.firewall.models import GatewayConnection

    await db_session.execute(
        update(GatewayConnection)
        .where(GatewayConnection.id == gateway_id)
        .values(host=host)
        .execution_options(synchronize_session=False)
    )


async def test_the_other_side_is_compared_as_its_gateway_stands_without_pairing_it(
    db_session, lab
) -> None:
    """The one-side push compares the other side's hardware. The lookup paired that
    gateway from this session's copy (a pairing the other services then use, pointing
    at the old box) and missed an edit made since. It reads the gateway as it stands
    and pairs nothing."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    devices = await _gateway_devices(db_session, lab)
    gw_b = lab.gateways[1].id
    await _edited_elsewhere(db_session, gw_b, "FD00:0:0:0:0:0:0:10")

    identity = await VPNOrchestrationService(db_session).other_side_identity(
        _tunnel(lab, devices), "a"
    )

    assert identity == "mikrotik|fd00::10|443"
    paired = await db_session.execute(select(Controller.id).where(Controller.id == gw_b))
    assert paired.scalar_one_or_none() is None


async def test_a_first_pairing_copies_the_gateway_as_it_stands(db_session, lab) -> None:
    """A gateway never paired, edited by another session after this one read it: the
    pairing copied the older read and pointed at the old box. It is made from the
    gateway read again (and held until the request commits)."""
    from app.services.vpn_orchestration import VPNOrchestrationService

    devices = await _gateway_devices(db_session, lab)
    await _edited_elsewhere(db_session, lab.gateways[1].id, "192.168.77.99")

    ctrl = await VPNOrchestrationService(db_session).side_controller(devices[1], lab.org.id)

    assert ctrl is not None
    assert (await _stored(db_session, ctrl.id)).host == "192.168.77.99"


# ── a pairing made from an older read of its gateway ──


async def test_a_pairing_that_does_not_match_its_gateway_is_never_written_to(
    db_session, lab, writes_on
) -> None:
    """The push read an unpaired gateway at one address; another session pointed it
    elsewhere (its refresh found no paired row to bring along); the push then paired it
    from its older copy. The paired row still points at the old box: a side whose
    pairing does not match its gateway is refused, and nothing is sent anywhere."""
    devices = await _gateway_devices(db_session, lab)
    await _pair(db_session, lab, 1)  # the pairing, from the older read
    lab.gateways[1].host = "192.168.77.99"  # the edit that found no row to refresh
    await db_session.flush()
    log: list[str] = []
    svc = _orchestration(db_session, log)
    tunnel = _tunnel(lab, devices)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []
    assert "Side b" in tunnel.error_message


async def test_a_gateway_pointed_elsewhere_while_the_other_side_is_written_is_not_written(
    db_session, lab, writes_on
) -> None:
    """The group is planned against the gateway as read then; it is read again, and
    held, right before its side is written. Pointed elsewhere meanwhile (its pairing not
    brought along), side b is never written and side a is undone."""
    from sqlalchemy import update

    from app.modules.firewall.models import GatewayConnection

    await _pair(db_session, lab, 0)
    await _pair(db_session, lab, 1)
    devices = await _gateway_devices(db_session, lab)
    log: list[str] = []
    svc = _orchestration(db_session, log)
    gw_b = lab.gateways[1].id

    class _MovesB(_Gateway):
        async def push_vpn_config(self, mac: str, config: Any) -> AdapterResult:
            # As another session's edit: the copy this session holds is not touched.
            await db_session.execute(
                update(GatewayConnection)
                .where(GatewayConnection.id == gw_b)
                .values(host="192.168.77.99")
                .execution_options(synchronize_session=False)
            )
            return await super().push_vpn_config(mac, config)

    svc._gateway_adapter = lambda device, *_: (  # type: ignore[method-assign]
        _MovesB(log, device.name) if device.name == "gw0" else _Gateway(log, device.name)
    )
    tunnel = _tunnel(lab, devices)

    assert await svc._push_to_gateways(tunnel) is False
    assert "push gw1" not in log
    assert log[0] == "push gw0" and "remove gw0" in log


@pytest.mark.parametrize("paired_first", [True, False])
async def test_a_gateway_moved_before_its_device_caught_up_is_not_written(
    db_session, lab, writes_on, paired_first
) -> None:
    """a gateway moved to another site takes its paired
    controller at once, and its device with the next device sync. A tunnel planned in
    between had the change's site grant checked for the old site and wrote the gateway
    at the new one. Until the three agree, the side is refused."""
    if paired_first:
        await _pair(db_session, lab, 1)
    devices = await _gateway_devices(db_session, lab)
    elsewhere = Site(name="s9", slug=uuid4().hex, organization_id=lab.org.id)
    db_session.add(elsewhere)
    await db_session.flush()
    await lab.service.update_gateway(lab.gateways[1].id, lab.org.id, site_id=elsewhere.id)
    await db_session.flush()
    log: list[str] = []
    svc = _orchestration(db_session, log)
    tunnel = _tunnel(lab, devices)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []
    assert "Side b" in tunnel.error_message and "device sync" in tunnel.error_message

    devices[1].site_id = elsewhere.id  # the device sync caught up
    await db_session.flush()
    caught_up = _tunnel(lab, devices)

    assert await svc._push_to_gateways(caught_up) is True, caught_up.error_message
    assert log == ["push gw0", "push gw1"]


async def test_a_tunnel_is_committed_before_its_first_gateway_is_written(
    db_session, lab, writes_on, monkeypatch
) -> None:
    """the tunnel was flushed before the push and committed
    after it; a request that stopped after side a took its config lost the tunnel's
    row with its transaction, and nothing could tear side a down. The record is
    committed in a transaction of its own before any gateway is written."""
    import app.services.device_writes as dw
    from app.models.vpn import SiteToSiteTunnel, VPNTunnelTemplate
    from app.services.vpn_orchestration import VPNOrchestrationService

    devices = await _gateway_devices(db_session, lab)
    template = VPNTunnelTemplate(
        organization_id=lab.org.id,
        name="wg",
        vpn_type="wireguard",
        topology="point_to_point",
        config_template={"server": {"name": "wg"}},
    )
    db_session.add(template)
    await db_session.flush()
    log: list[str] = []

    class _Own:
        """The ledger's own session (here the test's): records the tunnels it commits."""

        def __init__(self, db: Any) -> None:
            self.db, self.added = db, []

        async def __aenter__(self) -> _Own:
            return self

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

        def add(self, row: Any) -> None:
            self.added.append(row)
            self.db.add(row)

        async def commit(self) -> None:
            await self.db.commit()
            log.extend(f"committed {r.id}" for r in self.added if isinstance(r, SiteToSiteTunnel))

        def __getattr__(self, name: str) -> Any:
            return getattr(self.db, name)

    monkeypatch.setattr(dw, "ledger_session_factory", _Own)
    monkeypatch.setattr(
        VPNOrchestrationService,
        "_gateway_adapter",
        lambda _self, device, *_: _Gateway(log, device.name),
    )

    tunnel = await VPNOrchestrationService(db_session).create_tunnel(
        lab.org.id,
        template.id,
        lab.sites[0].id,
        lab.sites[1].id,
        gateway_a_device_id=devices[0].id,
        gateway_b_device_id=devices[1].id,
    )

    assert log[0] == f"committed {tunnel.id}"
    assert log[1:] == ["push gw0", "push gw1"]
    assert tunnel.status == "active"


async def test_a_device_under_a_moved_gateways_controller_is_not_written(
    db_session, lab, writes_on
) -> None:
    """the site check was skipped for a device that has a
    controller of its own. The device sync keeps copies discovered under a gateway's
    paired controller (a tunnel may name one); after the gateway moves, the controller
    names the new site at once and the copy the old one until the next sync."""
    ctrl = await _pair(db_session, lab, 1)
    devices = await _gateway_devices(db_session, lab)
    devices[1].controller_id = ctrl.id
    devices[1].external_id = "copy-of-gw1"
    elsewhere = Site(name="s8", slug=uuid4().hex, organization_id=lab.org.id)
    db_session.add(elsewhere)
    await db_session.flush()
    await lab.service.update_gateway(lab.gateways[1].id, lab.org.id, site_id=elsewhere.id)
    await db_session.flush()
    log: list[str] = []
    svc = _orchestration(db_session, log)
    tunnel = _tunnel(lab, devices)

    assert await svc._push_to_gateways(tunnel) is False
    assert log == []

    devices[1].site_id = elsewhere.id  # the device sync caught up
    await db_session.flush()
    caught_up = _tunnel(lab, devices)

    assert await svc._push_to_gateways(caught_up) is True, caught_up.error_message
    assert log == ["push gw0", "push gw1"]
