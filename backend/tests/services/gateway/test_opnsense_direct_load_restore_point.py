# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A change made on the gateway pages while staged OPNsense changes wait (E208, E212,
E503, E532).

A rule, alias, NAT or traffic shaper change on the gateway pages saves and loads at once, and
its load puts every staged change saved before it into effect too. What is put back when
that cuts FreeSDN off must be from before the first of those staged changes. The other
way round, a put-back takes the gateway pages' own changes out as well. It never
takes out a change FreeSDN did not make, and a staged change that runs already (loaded in
OPNsense, or by its restart) does not wait any more.

``_Box`` is an OPNsense 26.7 as the adapter's client sees it: every save adds a history
entry, a load runs what is saved, and a load that cuts FreeSDN off puts one entry back
and looks again. Real PostgreSQL (``db_session``); no device.
"""

from __future__ import annotations

import contextlib
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterConfirmationRequiredError, AdapterError
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import (
    ConfigHistoryEntry,
    ConfigRestorePoint,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallRollbackPending,
    FirewallSavepointError,
    OPNsenseAPIError,
)
from app.core.config import settings
from app.core.crypto import encrypt_dict
from app.models.alert_rules import Alert
from app.models.core import Controller, Organization, Site
from app.models.staging import AdapterPendingChange
from app.modules.firewall import gateway_api, gateway_service
from app.modules.firewall.gateway_service import GatewayService, adapter_registry
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.schemas import OpenVPNInstanceRequest
from app.modules.gateway.api import passthrough_api
from app.services.adapter_opnsense_firewall import (
    RESTORE_POINT_KEY,
    GatewayOpnsenseFirewallService,
)
from app.services.adapter_opnsense_nat import GatewayOpnsenseNatService
from app.services.adapter_opnsense_routing import GatewayOpnsenseRoutingService
from app.services.adapter_opnsense_services import GatewayOpnsenseServicesService
from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService
from app.services.opnsense_waiting_loads import NOT_RUNNING_KEY
from tests.services.gateway._opnsense_left_behind import HELD_RULE, left_behind

RULE = "opnsense.firewall.rule"
ALIAS = "opnsense.firewall.alias"
PIPE = "opnsense.shaper.pipe"
CUTS_OFF = "cuts FreeSDN off"
RULE_IDS = ["0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f", "1b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"]
FREESDN = "freesdn@198.51.100.9"
ADMIN = "admin@198.51.100.20"
RULE_SAVE = "/api/firewall/filter/addRule made changes"


class _Box:
    """What is saved, what runs, and the configuration history (newest last)."""

    def __init__(self) -> None:
        self.saved: list[str] = []
        self.running: list[str] = []
        self.history: dict[str, list[str]] = {}
        self.readable = True
        self.refusal = 403  # what it answers for a history that is not readable
        self.timer = False  # up to 26.1: OPNsense's own timer puts the rules back
        self.restore_points: list[str | None] = []
        self.saved_at = 1796474000.0
        self.made: dict[str, tuple[str, str]] = {}  # an entry's user and description
        # What it says about its time and last start; None: this API key may not read it.
        self.clock: dict[str, str] | None = {}
        self.running_ids: set[str] = set()
        self.dnsmasq = True
        self.items: set[str] = set()  # the ids of the rules it holds
        self.reloads: list[str] = []  # other services' changes that reload the rules
        self.aliases: list[dict[str, Any]] = []  # the saved ones, as its search lists them
        # The addresses pf has in each table now; None: this API key may not read it.
        self.tables: dict[str, list[str] | None] = {}
        self.answers = True  # whether it says what became of a load
        # Its log of the loads, by its own clock: a second goes by with each save and load.
        self.seconds = 0
        self.saved_when: dict[str, datetime] = {}
        self.loaded: dict[str, datetime | None] = {"rules": None, "aliases": None}
        self.assigned = {"vtnet0", "ovpns1"}  # the devices its interfaces are on
        self._keep("(root)", "Factory defaults")

    def _keep(self, by: str = FREESDN, said: str = RULE_SAVE) -> None:
        entry = f"config-{self.saved_at:.0f}.{len(self.history) + 1:04d}.xml"
        self.history[entry] = list(self.saved)
        self.made[entry] = (by, said)
        self.saved_when[entry] = self._tick()

    def _tick(self) -> datetime:
        self.seconds += 1
        return datetime(2026, 11, 2, 8) + timedelta(seconds=self.seconds)

    def runs_what_is_saved(self, *, tables: bool = False) -> None:
        self.running = list(self.saved)
        self.loaded["rules"] = self._tick()
        if tables:
            self.loaded["aliases"] = self._tick()

    async def last_loads(self) -> Any:
        return client_module.LastLoads(**self.loaded)

    @property
    def newest(self) -> str:
        return list(self.history)[-1]

    def save(self, what: str, by: str = FREESDN, said: str = RULE_SAVE) -> str:
        """A save, and the entry from just before it (what a staged write records)."""
        before = self.newest
        self.saved.append(what)
        self._keep(by, said)
        return before

    async def entries(self) -> list[Any]:
        """The history as OPNsense lists it, newest first."""
        await self.history_ids()
        listed = [ConfigHistoryEntry(entry, *self.made[entry]) for entry in reversed(self.history)]
        for entry in listed:
            object.__setattr__(entry, "local", self.saved_when[entry.backup_id])
        return listed

    async def history_ids(self) -> set[str]:
        if not self.readable:
            raise OPNsenseAPIError(f"OPNsense API {self.refusal}", status_code=self.refusal)
        return set(self.history)

    async def restore_point(self) -> ConfigRestorePoint | None:
        await self.history_ids()
        return ConfigRestorePoint.from_backup_id(self.newest)

    async def system_time(self) -> dict[str, str]:
        if self.clock is None:
            raise OPNsenseAPIError("OPNsense API 403", status_code=403)
        return self.clock

    def tells_its_time(self, now: datetime | None = None) -> None:
        """What it says about its time (``now`` by its own clock) and its last save."""
        times = {"datetime": now or datetime.now(UTC)}
        times["config"] = datetime.fromtimestamp(self.saved_at, UTC)
        self.clock = {what: f"{at:%a %b %d %H:%M:%S} UTC {at:%Y}" for what, at in times.items()}

    async def add(self, body: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        self.save(str(body.get("description") or body.get("descr") or body))
        return {"result": "saved", "uuid": RULE_IDS[0]}

    async def toggle(self, uuid: str, *_a: Any, **_kw: Any) -> dict[str, Any]:
        self.save(f"toggled {uuid}")
        return {"result": "saved"}

    async def load(
        self,
        *,
        force: bool = False,
        restore_to: ConfigRestorePoint | None = None,
        aliases: bool = False,
    ) -> dict[str, Any]:
        self.restore_points.append(restore_to.backup_id if restore_to else None)
        if restore_to is None and not self.timer:
            raise FirewallSavepointError("The change is saved but not active")
        self.runs_what_is_saved(tables=aliases)
        if not self.answers:
            raise client_module.FirewallLoadUnclear("It did not say.", adapter_id="opnsense")
        if CUTS_OFF not in self.running:
            return {"status": "ok"}
        guarded = restore_to and (restore_to.saved_since or getattr(restore_to, "own_guard", False))
        if restore_to is None or getattr(restore_to, "by_hand", False):
            # Up to 26.1 too: a savepoint's revision names no entry the timer could restore.
            raise FirewallRestoreFailed(
                f"Restore {restore_to.backup_id if restore_to else ''} by hand.",
                adapter_id="opnsense",
            )
        if self.timer and not guarded:
            raise FirewallRollbackPending("The rules come back.", adapter_id="opnsense")
        self.running = list(self.history[restore_to.backup_id])
        if CUTS_OFF in self.running:
            raise FirewallRestoreFailed("still cannot reach the firewall", adapter_id="opnsense")
        if getattr(restore_to, "saved_since", None):
            raise client_module.FirewallRunsPreviousRules("The previous rules run again.")
        self.saved = list(self.running)
        self._keep()
        raise FirewallLockoutReverted("FreeSDN put it back.", adapter_id="opnsense")

    async def load_aliases(
        self, *, force: bool = False, restore_to: ConfigRestorePoint | None = None
    ) -> dict[str, Any]:
        """OPNsense loads every saved rule with its aliases, asked to or not."""
        if restore_to is not None:
            return await self.load(force=force, restore_to=restore_to, aliases=True)
        self.restore_points.append(None)
        self.runs_what_is_saved(tables=True)
        return {"status": "ok"}

    async def reload(self, *args: Any, **_kw: Any) -> dict[str, Any]:
        """Another service's change: OPNsense reloads its rules with it, unguarded."""
        self.reloads.append(str(args))
        self.runs_what_is_saved()
        return {"status": "ok"}

    def _table(self, name: str) -> list[str]:
        held = self.tables.get(name, [])
        if held is None:
            raise OPNsenseAPIError("OPNsense API 403", status_code=403)
        return held

    def client(self) -> MagicMock:
        api = MagicMock()
        api.config_history_ids = AsyncMock(side_effect=self.history_ids)
        api.config_history = AsyncMock(side_effect=self.entries)
        api.last_loads = AsyncMock(side_effect=self.last_loads)
        # An OpenVPN instance on an interface of its own: OPNsense reloads the rules with it.
        api.assigned_devices = AsyncMock(side_effect=lambda _entry: self.assigned)
        api.get_system_time = AsyncMock(side_effect=self.system_time)
        api.running_rule_ids = AsyncMock(side_effect=lambda: self.running_ids)
        api.has_rollback_timer = AsyncMock(side_effect=lambda: self.timer)
        api.each_load_fills_the_tables = AsyncMock(return_value=False)
        api.alias_entries = AsyncMock(side_effect=self._table)
        api.dhcp_servers_26 = AsyncMock(
            side_effect=lambda: {"kea_on": not self.dnsmasq, "dnsmasq_on": self.dnsmasq}
        )
        for name in (
            "apply_ipsec_changes",
            "add_wireguard_peer",
            "apply_wireguard_changes",
            "add_dhcp_static_mapping",
            "apply_dhcp_changes",
            "add_static_route",
            "update_static_route",
            "delete_static_route",
            "apply_route_changes",
            "add_openvpn_instance",
            "update_openvpn_instance",
            "delete_openvpn_instance",
            "apply_openvpn_changes",
            "restart_service",
        ):
            setattr(api, name, AsyncMock(side_effect=self.reload))
        api.config_restore_point = AsyncMock(side_effect=self.restore_point)
        for name in (
            "add_firewall_rule",
            "add_source_nat_rule",
            "add_port_forward_rule",
            "add_shaper_pipe",
            "add_alias",
        ):
            setattr(api, name, AsyncMock(side_effect=self.add))
        api.get_aliases = AsyncMock(side_effect=lambda *_a: {"rows": self.aliases})
        api.get_firewall_rule = AsyncMock(
            side_effect=lambda uuid: {"rule": {"enabled": "1"}} if uuid in self.items else []
        )
        api.get_alias = AsyncMock(
            side_effect=lambda uuid: {"alias": {"enabled": "1"}} if uuid in self.items else []
        )
        api.toggle_firewall_rule = AsyncMock(side_effect=self.toggle)
        for name in (
            "apply_firewall_changes",
            "apply_source_nat_changes",
            "apply_port_forward_changes",
            "apply_shaper_changes",
        ):
            setattr(api, name, AsyncMock(side_effect=self.load))
        api.apply_alias_changes = AsyncMock(side_effect=self.load_aliases)
        return api


class _Adapter(OPNsenseAdapter):
    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None

    async def create_vlan_interface(self, **_kw: Any) -> AdapterResult:
        return AdapterResult.ok(data={"already_existed": True})


@pytest_asyncio.fixture
async def gw(db_session, monkeypatch: pytest.MonkeyPatch):
    """An OPNsense registered as a gateway, with its paired controller (same id)."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.2)
    org = Organization(name="Lab", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    row = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="edge",
        vendor="opnsense",
        host="192.0.2.1",
        port=443,
        verify_ssl=True,
        credentials=encrypt_dict({"api_key": "k", "api_secret": "s"}),
        settings={},
        sync_enabled=False,
    )
    db_session.add(row)
    await db_session.flush()
    db_session.add(
        Controller(
            id=row.id,
            site_id=site.id,
            name="edge",
            controller_type="opnsense",
            host="192.0.2.1",
            port=443,
        )
    )
    await db_session.commit()
    box = _Box()

    def _create(**_kwargs: Any) -> OPNsenseAdapter:
        adapter = _Adapter(host="192.0.2.1", username="k", password="s")
        adapter._api = box.client()
        return adapter

    monkeypatch.setattr(adapter_registry, "create_adapter", _create)
    return SimpleNamespace(
        db=db_session, svc=GatewayService(db_session), id=row.id, org=org, site=site, box=box
    )


async def _row(
    f: Any,
    feature: str,
    minutes_ago: float,
    *,
    restore_point: str | None = None,
    gateway: UUID | None = None,
) -> AdapterPendingChange:
    """An applied ledger row: a staged change, or one made on the gateway pages."""
    direct = feature.startswith("direct.")
    response: dict[str, Any] = {"result": "saved"}
    if restore_point is not None:
        response[RESTORE_POINT_KEY] = restore_point
    row = AdapterPendingChange(
        id=uuid4(),
        organization_id=f.org.id,
        controller_id=None if direct else f.id,
        site_id=f.site.id,
        feature=feature,
        operation="create",
        payload={"gateway_id": str(gateway or f.id)} if direct else {},
        status="applied",
        applied_at=datetime.now(UTC) - timedelta(minutes=minutes_ago),
        applied_response=response,
    )
    f.db.add(row)
    await f.db.flush()
    return row


async def _staged(f: Any, what: str, feature: str = RULE, minutes_ago: float = 10) -> Any:
    """A staged change applied on the box (saved, not loaded)."""
    return await _row(f, feature, minutes_ago, restore_point=f.box.save(what))


async def _ledger(f: Any) -> dict[UUID, AdapterPendingChange]:
    found = await f.db.execute(
        select(AdapterPendingChange).execution_options(populate_existing=True)
    )
    return {row.id: row for row in found.scalars()}


async def _apply(
    f: Any, service: Any, feature: str, target: str | None = None, *, agreed: bool | None = None
) -> Any:
    """A staged load or action of ``service``, as the operator applies it. ``agreed``: under
    Pending changes, where it can ask first, and whether the operator said yes to that."""
    service._resolve_controller_or_gateway = AsyncMock()
    service._get_client = AsyncMock(return_value=f.box.client())
    change = SimpleNamespace(
        feature=feature,
        operation="create",
        payload={},
        target_id=target,
        controller_id=f.id,
        organization_id=f.org.id,
        status="pending",
    )
    if agreed is not None:
        await service.ask_first(change, agreed)
    return await service.build_applier(change)(change)


def _alias(description: str) -> dict[str, Any]:
    return {"name": "hosts", "content": ["192.0.2.7"], "description": description}


def _rule(description: str) -> dict[str, Any]:
    return {"action": "pass", "interface": "lan", "description": description}


async def test_a_page_rule_puts_back_what_ran_before_the_staged_rules(gw) -> None:
    """E208: the staged rule that cuts FreeSDN off was put back with the page's own (the
    newest history entry holds it), and FreeSDN stayed locked out."""
    await _staged(gw, "ran before")
    await _row(gw, "opnsense.firewall.apply", 9)
    cuts = await _staged(gw, CUTS_OFF, minutes_ago=8)
    later = await _staged(gw, "another staged rule", minutes_ago=7)

    with pytest.raises(AdapterError) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("harmless"))

    assert gw.box.running == ["ran before"] == gw.box.saved
    said = str(caught.value)
    assert said.startswith("FreeSDN put it back.")
    assert "staged rule, alias and NAT changes applied since the last load (2)" in said
    rows = await _ledger(gw)
    for change in (cuts, later):
        assert rows[change.id].status == "failed"
        assert "stage it again" in (rows[change.id].failure_reason or "")
    (page,) = [r for r in rows.values() if r.feature == "direct.gateway.firewall_rule"]
    assert page.status != "applied"


async def test_a_page_alias_puts_back_what_ran_before_the_staged_rules(gw) -> None:
    """E208: OPNsense loads the rules with its aliases, so an alias change on the gateway
    page ran the staged rule that cuts FreeSDN off, with nothing to put it back."""
    cuts = await _staged(gw, CUTS_OFF)

    with pytest.raises(AdapterError) as caught:
        await gw.svc.create_live_alias(gw.id, gw.org.id, _alias("harmless"))

    assert CUTS_OFF not in gw.box.running and gw.box.saved == []
    assert "staged rule, alias and NAT changes applied since the last load (1)" in str(caught.value)
    assert (await _ledger(gw))[cuts.id].status == "failed"


async def test_a_page_alias_that_loads_counts_as_the_staged_load(gw) -> None:
    """E208: the staged rules it loaded are running; a later lockout goes back to them."""
    await _staged(gw, "staged")
    await gw.svc.create_live_alias(gw.id, gw.org.id, _alias("page"))
    assert gw.box.running == ["staged", "page"]
    service = GatewayOpnsenseFirewallService(gw.db)
    assert await service._restore_point_for_load(gw.id) is None


@pytest.mark.parametrize(
    ("method", "payload"),
    [
        ("push_firewall_rule", {"action": "pass", "interface": "lan", "description": "page"}),
        ("create_live_source_nat_rule", {"interface": "wan", "description": "page"}),
    ],
)
async def test_a_page_rule_puts_back_what_ran_before_a_staged_alias(
    gw, method: str, payload: dict[str, Any]
) -> None:
    """E709: a page's rule started a staged change to a port alias that cuts FreeSDN off, and
    put back the newest entry, which holds that change: FreeSDN stayed out."""
    alias = await _staged(gw, CUTS_OFF, ALIAS)
    later = await _staged(gw, "a staged rule", minutes_ago=5)

    with pytest.raises(AdapterError) as caught:
        await getattr(gw.svc, method)(gw.id, gw.org.id, payload)

    assert gw.box.running == [] == gw.box.saved
    assert gw.box.restore_points == [alias.applied_response[RESTORE_POINT_KEY]]
    assert "staged rule, alias and NAT changes applied since the last load (2)" in str(caught.value)
    rows = await _ledger(gw)
    assert rows[alias.id].status == rows[later.id].status == "failed"


@pytest.mark.parametrize("load", ["source_apply", "port_forward_apply"])
@pytest.mark.parametrize("others", [False, True], ids=["put-back", "an-admin-saved-since"])
async def test_a_staged_nat_load_goes_back_to_before_a_staged_alias(
    gw, load: str, others: bool
) -> None:
    """E709: the same for a staged load of the NAT rules. Kept saved, as somebody else saved
    since, the alias is marked as what cuts FreeSDN off."""
    alias = await _staged(gw, CUTS_OFF, ALIAS)
    nat = await _staged(gw, "a staged NAT rule", "opnsense.nat.source_rule", minutes_ago=5)
    if others:
        gw.box.save("an admin's rule", by=ADMIN, said="/firewall_rules_edit.php made changes")

    with pytest.raises(HTTPException) as caught:
        await _apply(gw, GatewayOpnsenseNatService(gw.db), f"opnsense.nat.{load}")

    assert caught.value.status_code == 502
    assert gw.box.running == []
    assert gw.box.restore_points == [alias.applied_response[RESTORE_POINT_KEY]]
    rows = await _ledger(gw)
    for change in (alias, nat):
        assert rows[change.id].status == ("applied" if others else "failed")
        assert (NOT_RUNNING_KEY in rows[change.id].applied_response) is others


async def test_a_page_rule_that_starts_a_resolved_alias_again_says_so(gw) -> None:
    """E709: after an alert a person resolved, a page's rule may load what is saved. It
    started the port alias that cuts FreeSDN off, and only the rule was marked for it."""
    alias = await _left_behind(gw, feature="direct.gateway.alias")
    gw.box.save("an admin's rule", by=ADMIN, said="/firewall_rules_edit.php made changes")

    with pytest.raises(AdapterError):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("harmless"))

    assert gw.box.running == [] and CUTS_OFF in gw.box.saved
    assert "settled" not in (await _ledger(gw))[alias.id].payload["cut_off"]


async def test_no_alias_is_written_when_the_way_back_is_unknown(gw) -> None:
    """E208: as for a rule (below); with nothing waiting the page asks (E802)."""
    gw.box.readable = False
    await gw.svc.create_live_alias(gw.id, gw.org.id, _alias("page"), confirm_cut_off=True)
    assert gw.box.running == ["page"]
    await _staged(gw, "staged", minutes_ago=-1)

    with pytest.raises(HTTPException) as caught:
        await gw.svc.create_live_alias(gw.id, gw.org.id, _alias("page 2"))

    assert caught.value.status_code == 409 and "Nothing was written" in caught.value.detail
    assert gw.box.saved == ["page", "staged"] and gw.box.running == ["page"]


async def test_a_staged_alias_waits_for_a_load_that_fills_its_table(gw) -> None:
    """E208: a page's rule counted a staged alias as loaded, and that load leaves the alias
    tables as they are. With nothing waiting a staged load goes back to the configuration as
    it is now; with a change waiting whose entry is not known there is none."""
    service = GatewayOpnsenseFirewallService(gw.db)
    client = gw.box.client()
    alias = await _staged(gw, "a staged alias", "opnsense.firewall.alias")
    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    waits = await service._restore_point_for_load(gw.id)
    assert waits is not None
    assert waits.backup_id == alias.applied_response[RESTORE_POINT_KEY]

    await gw.svc.create_live_alias(gw.id, gw.org.id, _alias("page"))

    assert await service._restore_point_for_load(gw.id) is None
    point = await service._newest_with_none_waiting(gw.id, client)
    assert point is not None and point.backup_id == gw.box.newest

    await _row(gw, RULE, -5)
    assert await service._newest_with_none_waiting(gw.id, client) is None


async def test_a_page_rule_that_loads_counts_as_the_staged_load(gw) -> None:
    """E208: the staged rules it loaded are running; a later lockout goes back to them."""
    staged = await _staged(gw, "staged")
    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    assert gw.box.running == ["staged", "page"]
    service = GatewayOpnsenseFirewallService(gw.db)
    assert await service._restore_point_for_load(gw.id) is None

    with pytest.raises(AdapterError) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule(CUTS_OFF))

    assert gw.box.running == ["staged", "page"]
    assert "staged" not in str(caught.value)
    assert (await _ledger(gw))[staged.id].status == "applied"


@pytest.mark.parametrize("gone", [False, True], ids=["unreadable", "entry-pruned"])
async def test_nothing_is_written_when_the_way_back_is_unknown(gw, gone) -> None:
    """E208: staged changes wait and the configuration from before them cannot be put back."""
    staged = await _staged(gw, "staged")
    if gone:
        del gw.box.history[staged.applied_response[RESTORE_POINT_KEY]]
    else:
        gw.box.readable = False

    with pytest.raises(HTTPException) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert caught.value.status_code == 409
    assert "waiting to be loaded" in caught.value.detail
    assert "Nothing was written" in caught.value.detail
    assert gw.box.saved == ["staged"] and gw.box.running == []
    assert (await _ledger(gw))[staged.id].status == "applied"


async def test_an_unreadable_history_refuses_only_with_staged_changes_waiting(gw) -> None:
    """E208: with nothing waiting the write goes ahead as before (the load then says why
    it did not run), and so does a change that loads no rules."""
    gw.box.readable = False
    with pytest.raises(AdapterError, match="saved but not active"):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    await _staged(gw, "a staged pipe", PIPE)
    with pytest.raises(AdapterError, match="saved but not active"):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page 2"))
    assert gw.box.saved == ["page", "a staged pipe", "page 2"]


NAT = {"interface": "wan", "description": "page"}
# Every change of the gateway pages that loads the rules at once, but for the port forwards,
# which no version loads without a way back.
WITHOUT_A_WAY_BACK: list[tuple[str, tuple[Any, ...]]] = [
    ("push_firewall_rule", (_rule("page"),)),
    ("update_live_firewall_rule", (RULE_IDS[0], _rule("page"))),
    ("toggle_live_firewall_rule", (RULE_IDS[0],)),
    ("delete_vendor_rule", (RULE_IDS[0],)),
    ("bulk_rule_operation", ("disable", RULE_IDS)),
    ("create_live_source_nat_rule", (NAT,)),
    ("update_live_source_nat_rule", (RULE_IDS[0], NAT)),
    ("delete_live_source_nat_rule", (RULE_IDS[0],)),
    ("create_live_alias", (_alias("page"),)),
    ("update_live_alias", (RULE_IDS[0], _alias("page"))),
    ("delete_live_alias", (RULE_IDS[0],)),
]


@pytest.mark.parametrize("version", ["26.1", "26.7", "not-said"])
@pytest.mark.parametrize(("method", "args"), WITHOUT_A_WAY_BACK)
async def test_a_page_change_nothing_could_put_back_is_asked_about(
    gw, method: str, args: tuple[Any, ...], version: str
) -> None:
    """E802: with an API key that may not read the configuration history a change on the page
    was loaded with nothing to put back, and nobody was asked: an alias on every version, a
    rule or source NAT rule up to 26.1. 26.7 saves such a rule and does not load it."""
    gw.box.readable = False
    gw.box.timer = {"26.1": True, "26.7": False, "not-said": None}[version]
    change = getattr(gw.svc, method)
    if version == "26.7" and not method.endswith("_alias"):
        # Not asked, as nothing of it is loaded.
        with contextlib.suppress(AdapterError):
            await change(gw.id, gw.org.id, *args)
        assert gw.box.running == []
        return

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await change(gw.id, gw.org.id, *args)

    said = str(asked.value)
    assert 'its API key needs the OPNsense right "Diagnostics: Configuration History"' in said
    assert "nothing puts the firewall back if this change cuts FreeSDN off" in said
    assert "With that right FreeSDN has a way back and does not ask this" in said
    assert "Nothing was written" in said
    assert gw.box.saved == [] == gw.box.restore_points


@pytest.mark.parametrize("cuts_off", [False, True])
@pytest.mark.parametrize(
    ("method", "args"),
    [
        ("push_firewall_rule", (_rule("page"),)),
        ("bulk_rule_operation", ("disable", RULE_IDS)),
        ("create_live_source_nat_rule", (NAT,)),
        ("create_live_alias", (_alias("page"),)),
    ],
)
async def test_with_a_yes_freesdn_looks_and_records_a_lockout(
    gw, method: str, args: tuple[Any, ...], cuts_off: bool
) -> None:
    """E802: after a load that cut FreeSDN off with nothing to put back, no record and no
    alert said so; an alias change on the page counted as done. A bulk change asks once."""
    gw.box.readable, gw.box.timer = False, True
    if cuts_off:
        gw.box.save(CUTS_OFF, by=ADMIN)  # somebody's, saved and not applied
    change = getattr(gw.svc, method)

    if cuts_off and method != "bulk_rule_operation":
        with pytest.raises(AdapterError, match="by hand"):
            await change(gw.id, gw.org.id, *args, confirm_cut_off=True)
    else:
        out = await change(gw.id, gw.org.id, *args, confirm_cut_off=True)
        if method == "bulk_rule_operation":
            assert (out["succeeded"], out["applied"]) == ((0, False) if cuts_off else (2, True))

    assert gw.box.running == gw.box.saved
    (row,) = (await _ledger(gw)).values()
    assert row.payload["confirm_cut_off"] is True
    alerts = list((await gw.db.execute(select(Alert))).scalars())
    assert [alert.severity for alert in alerts] == (["critical"] if cuts_off else [])
    assert ("cut_off" in row.payload) is cuts_off


async def test_an_error_of_the_firewall_is_no_question(gw) -> None:
    """E802: with a 500 for the history the change stops before it writes, as before."""
    gw.box.readable, gw.box.refusal, gw.box.timer = False, 500, True
    with pytest.raises(AdapterError) as stopped:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    assert not isinstance(stopped.value, AdapterConfirmationRequiredError)
    assert gw.box.saved == []


@pytest.mark.parametrize(
    ("method", "staged_kind", "payload"),
    [
        (
            "create_live_port_forward",
            RULE,
            {"interface": "wan", "target_ip": "10.0.0.5", "destination_port": "8443"},
        ),
        ("create_live_source_nat_rule", RULE, {"interface": "wan", "description": "nat"}),
        ("create_live_shaper_pipe", PIPE, {"bandwidth": 10, "description": "pipe"}),
        ("push_firewall_rule", "opnsense.nat.port_forward", _rule("page")),
        ("create_live_alias", RULE, _alias("page")),
    ],
)
async def test_every_page_write_that_loads_uses_its_own_history(
    gw, method: str, staged_kind: str, payload: dict[str, Any]
) -> None:
    """E208: rules, aliases, port forwards and source NAT share one load, the shaper has
    its own."""
    staged = await _staged(gw, "staged", staged_kind)
    # The other history's change, saved first: never this load's way back.
    other = PIPE if staged_kind != PIPE else RULE
    await _row(gw, other, 20, restore_point="config-1796470000.0001.xml")

    await getattr(gw.svc, method)(gw.id, gw.org.id, payload)

    assert gw.box.restore_points == [staged.applied_response[RESTORE_POINT_KEY]]


async def test_a_bulk_change_loads_the_staged_rules_with_its_first_rule(gw) -> None:
    """E208: the first rule's load runs the staged ones; the next goes back to the newest
    entry. The last load has a way back too: without one 26.7 loads nothing, and a bulk
    change that worked was reported as not applied."""
    staged = await _staged(gw, "staged")
    out = await gw.svc.bulk_rule_operation(gw.id, gw.org.id, "disable", RULE_IDS)
    assert out["succeeded"] == 2 and out["applied"] is True, out
    first, second, last = gw.box.restore_points
    assert first == staged.applied_response[RESTORE_POINT_KEY]
    assert gw.box.history[second] == ["staged", f"toggled {RULE_IDS[0]}"]
    assert last == gw.box.newest
    service = GatewayOpnsenseFirewallService(gw.db)
    assert await service._restore_point_for_load(gw.id) is None


@pytest.mark.parametrize("feature", [RULE, "opnsense.nat.source_rule"])
async def test_the_firewalls_own_timer_says_what_it_takes_back(gw, feature: str) -> None:
    """E208, up to 26.1: OPNsense puts the rules back itself, the staged ones included."""
    staged = await _staged(gw, CUTS_OFF, feature)
    gw.box.timer = True
    with pytest.raises(AdapterError) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    assert "staged rule and source NAT changes applied since then are undone too" in str(
        caught.value
    )
    assert (await _ledger(gw))[staged.id].status == "applied"


@pytest.mark.parametrize("waits", [ALIAS, "opnsense.nat.port_forward"])
@pytest.mark.parametrize("how", ["page-rule", "page-nat", "staged-rules", "staged-nat"])
async def test_what_the_firewalls_own_timer_leaves_is_put_back_by_freesdn(
    gw, how: str, waits: str
) -> None:
    """E742, up to 26.1: OPNsense's timer restores the filter rules and source NAT only. A
    waiting alias or port forward that cuts FreeSDN off stayed, and FreeSDN with it."""
    staged = await _staged(gw, CUTS_OFF, waits)
    gw.box.timer = True

    with pytest.raises((AdapterError, HTTPException)) as caught:
        if how == "page-rule":
            await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
        elif how == "page-nat":
            nat = {"interface": "wan", "description": "page"}
            await gw.svc.create_live_source_nat_rule(gw.id, gw.org.id, nat)
        elif how == "staged-rules":
            await _apply(gw, GatewayOpnsenseFirewallService(gw.db), "opnsense.firewall.apply")
        else:
            await _apply(gw, GatewayOpnsenseNatService(gw.db), "opnsense.nat.source_apply")

    assert gw.box.running == [] == gw.box.saved
    said = str(getattr(caught.value, "detail", caught.value))
    assert said.startswith("FreeSDN put it back.")
    assert "applied since the last load (1); they are marked failed" in said
    assert (await _ledger(gw))[staged.id].status == "failed"


@pytest.mark.parametrize("waits", [ALIAS, "opnsense.nat.port_forward", RULE])
@pytest.mark.parametrize("load", ["firewall.apply", "nat.source_apply"])
async def test_nothing_the_timer_leaves_is_loaded_with_no_way_back(
    gw, load: str, waits: str
) -> None:
    """E742, up to 26.1: with no entry known to go back to, a staged load of a waiting alias
    or port forward was left to OPNsense's timer. Refused as on 26.7. A rule, which is asked
    about before it comes to this, is not said to come back (E802)."""
    gw.box.save(CUTS_OFF)
    await _row(gw, waits, 5)
    gw.box.readable, gw.box.timer = False, True
    kind = GatewayOpnsenseNatService if load.startswith("nat") else GatewayOpnsenseFirewallService

    with pytest.raises(HTTPException) as caught:
        await _apply(gw, kind(gw.db), f"opnsense.{load}")

    assert caught.value.status_code == 502
    if waits == RULE:
        assert caught.value.detail == "Restore  by hand."
        return
    assert gw.box.running == [] == gw.box.restore_points
    assert "saved but not active; apply them in the OPNsense GUI" in caught.value.detail


async def test_a_load_told_to_run_without_its_entry_is_freesdns_to_guard(gw) -> None:
    """E742: the same when OPNsense dropped the entry from before the waiting alias, and the
    operator loads it all the same."""
    staged = await _staged(gw, "a staged alias", ALIAS)
    del gw.box.history[staged.applied_response[RESTORE_POINT_KEY]]
    service = GatewayOpnsenseFirewallService(gw.db)

    point = await service._restore_point_for_load(gw.id, gw.box.client())

    assert point is not None and point.newest is None
    assert getattr(point, "own_guard", False) is True


async def test_a_staged_put_back_marks_the_changes_made_on_the_pages_since(gw) -> None:
    """E212: 26.7 restores the whole config.xml, so a host override made on the gateway
    page after the first waiting staged change is gone too; its row stayed "applied" and
    the refusal did not count it."""
    before = await _row(gw, "direct.gateway.dns.override", 30)
    first = await _row(gw, RULE, 20, restore_point=gw.box.save(CUTS_OFF))
    taken_out = [
        await _row(gw, "direct.gateway.dns.override", 15),
        await _row(gw, "direct.gateway.route.static", 14),
        await _row(gw, "opnsense.dns.host_override", 13),
    ]
    kept = [
        before,
        # Not in config.xml, and another firewall's.
        await _row(gw, "direct.gateway.firmware", 12),
        await _row(gw, "direct.gateway.backup", 11),
        await _row(gw, "direct.gateway.dns.override", 10, gateway=uuid4()),
    ]
    service = GatewayOpnsenseFirewallService(gw.db)

    with pytest.raises(HTTPException) as caught:
        await service._guarded_load(
            gw.id, lambda restore_to: gw.box.load(force=True, restore_to=restore_to)
        )

    assert "since the last load (1)" in caught.value.detail
    assert "It also took out 3 other OPNsense changes saved since then" in caught.value.detail
    rows = await _ledger(gw)
    assert rows[first.id].status == "failed"
    for change in taken_out:
        assert rows[change.id].status == "failed"
        assert "make it again" in (rows[change.id].failure_reason or "")
    for change in kept:
        assert rows[change.id].status == "applied"


async def test_a_bulk_change_that_changed_nothing_is_no_load(gw) -> None:
    """E208: a bulk change is recorded as applied whatever became of its rules."""
    staged = await _staged(gw, "staged")
    bulk = await _row(gw, "direct.gateway.firewall_rule.bulk", 5)
    bulk.applied_response = {"succeeded": 0, "failed": 2, "applied": False}
    await gw.db.flush()
    service = GatewayOpnsenseFirewallService(gw.db)
    point = await service._restore_point_for_load(gw.id)
    assert point is not None
    assert point.backup_id == staged.applied_response[RESTORE_POINT_KEY]
    bulk.applied_response = {"succeeded": 1, "failed": 1, "applied": True}
    await gw.db.flush()
    assert await service._restore_point_for_load(gw.id) is None


async def test_a_page_rule_never_puts_back_over_another_admins_change(gw) -> None:
    """E208: a staged rule waits, and somebody changed the firewall in OPNsense since. The
    put-back restores the whole configuration from before the staged rule, so it dropped
    their change too: nothing is written, and the reason is said."""
    staged = await _staged(gw, CUTS_OFF)
    gw.box.save("an admin's DNS record", by=ADMIN, said="/services_unbound.php made changes")
    # OPNsense's own note after a VPN service reload is nobody's change.
    gw.box.save("a note", by="(root)", said="Updated plugin interface configuration")

    with pytest.raises(HTTPException) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert caught.value.status_code == 409
    assert "1 changes made outside FreeSDN were saved since" in caught.value.detail
    assert "Nothing was written. Load the staged changes first" in caught.value.detail
    assert gw.box.saved == [CUTS_OFF, "an admin's DNS record", "a note"]
    assert (await _ledger(gw))[staged.id].status == "applied"


@pytest.mark.parametrize("load", ["the-shapers", "the-rules"])
async def test_a_put_back_leaves_what_the_other_load_is_for(gw, load: str) -> None:
    """E880: a put-back restores the whole configuration. That of a traffic shaper load brought
    back a firewall rule FreeSDN had removed since, as it cut FreeSDN off, and the next load of
    the rules started it. That of a rule load took out the shaper changes made since."""
    if load == "the-shapers":
        gw.box.save("a rule")
        gw.box.runs_what_is_saved()
    await _staged(gw, CUTS_OFF, PIPE if load == "the-shapers" else RULE)
    gw.box.saved_at += 300
    if load == "the-shapers":
        gw.box.saved.remove("a rule")
        gw.box._keep(said="/api/firewall/filter/delRule made changes")
        other = await _row(gw, RULE, 5)
        await _row(gw, "opnsense.firewall.apply", 4)
        service, feature = GatewayOpnsenseShaperService(gw.db), "opnsense.shaper.apply"
    else:
        gw.box.save("a pipe", said="/api/trafficshaper/settings/addPipe made changes")
        other = await _row(gw, PIPE, 5)
        service, feature = GatewayOpnsenseFirewallService(gw.db), "opnsense.firewall.apply"

    with pytest.raises(HTTPException) as cut_off:
        await _apply(gw, service, feature)

    assert cut_off.value.status_code == 502 and CUTS_OFF not in gw.box.running
    assert ("a rule" in gw.box.saved, "a pipe" in gw.box.saved) == (False, load == "the-rules")
    assert (await _ledger(gw))[other.id].status == "applied"


async def test_a_staged_load_keeps_another_admins_change(gw) -> None:
    """E208: the load the operator is sent to instead. The firewall runs its previous rules
    again, their change stays saved, and the staged rule still waits (it is saved too)."""
    staged = await _staged(gw, CUTS_OFF)
    gw.box.save("an admin's DNS record", by=ADMIN, said="/services_unbound.php made changes")

    with pytest.raises(HTTPException) as caught:
        await _apply(gw, GatewayOpnsenseFirewallService(gw.db), "opnsense.firewall.apply")

    assert caught.value.status_code == 502
    assert gw.box.running == []
    assert gw.box.saved == [CUTS_OFF, "an admin's DNS record"]
    assert (await _ledger(gw))[staged.id].status == "applied"


@pytest.mark.parametrize("how", ["restarted", "loaded-in-opnsense"])
async def test_a_staged_rule_that_runs_already_waits_no_more(gw, how: str) -> None:
    """E208: a restart of the firewall, or Apply in OPNsense, loaded the staged rule days
    ago. It still counted as waiting, so a later page change that cut FreeSDN off put a
    configuration as old back, and everything made since was gone."""
    staged = await _staged(gw, "staged", minutes_ago=3000)
    gw.box.running = list(gw.box.saved)
    if how == "restarted":
        gw.box.clock = {
            "datetime": "Tue Dec 22 05:00:00 UTC 2026",
            "boottime": "Mon Dec 21 05:00:00 UTC 2026",
        }
    else:
        staged.applied_response = {**staged.applied_response, "uuid": RULE_IDS[1]}
        await gw.db.flush()
        gw.box.running_ids = {RULE_IDS[1], "an-automatic-rule"}
    gw.box.save("an admin's DNS record", by=ADMIN, said="/services_unbound.php made changes")

    with pytest.raises(AdapterError):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule(CUTS_OFF))

    assert gw.box.saved == ["staged", "an admin's DNS record"] == gw.box.running
    row = (await _ledger(gw))[staged.id]
    assert row.status == "applied" and row.applied_response["loaded"] is True


async def test_a_right_the_key_lacks_does_not_hide_what_the_others_show(gw) -> None:
    """E804: the firewall's time, its running rules and its tables were one read. An API key
    without the right for the first saw nothing of the others, and a rule applied in OPNsense
    went on waiting."""
    staged = await _staged(gw, "staged", minutes_ago=3000)
    staged.applied_response = {**staged.applied_response, "uuid": RULE_IDS[1]}
    await gw.db.flush()
    gw.box.running, gw.box.clock = list(gw.box.saved), None
    gw.box.running_ids = {RULE_IDS[1]}
    newest = gw.box.newest

    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert gw.box.restore_points == [newest]
    assert (await _ledger(gw))[staged.id].applied_response["loaded"] is True


async def test_a_staged_rule_saved_after_the_restart_still_waits(gw) -> None:
    """E208, the other way round: up for a day, staged ten minutes ago."""
    staged = await _staged(gw, "staged")
    gw.box.clock = {
        "datetime": "Tue Dec 22 05:00:00 UTC 2026",
        "boottime": "Mon Dec 21 05:00:00 UTC 2026",
    }
    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    assert gw.box.restore_points == [staged.applied_response[RESTORE_POINT_KEY]]


async def _staged_without_an_entry(f: Any, what: str, feature: str = RULE) -> Any:
    """A staged change that noted no history entry, and whose save the history does not show
    at about its time (made before FreeSDN noted them, or with a key that could not read it)."""
    f.box.saved_at = datetime.now(UTC).timestamp() - 7 * 86400
    f.box.save("saved a week ago")
    f.box.runs_what_is_saved(tables=True)
    f.box.saved_at = datetime.now(UTC).timestamp()
    f.box.save(what)
    return await _row(f, feature, 60)


PAGE_CHANGES = [
    ("push_firewall_rule", _rule("page")),
    ("create_live_source_nat_rule", {"interface": "wan", "description": "page"}),
    (
        "create_live_port_forward",
        {"interface": "wan", "target_ip": "10.0.0.5", "destination_port": "8443"},
    ),
    ("create_live_alias", _alias("page")),
]


@pytest.mark.parametrize("readable", [True, False], ids=["not-found", "unreadable"])
@pytest.mark.parametrize("waits", [ALIAS, "opnsense.nat.port_forward", RULE])
@pytest.mark.parametrize(("method", "payload"), PAGE_CHANGES)
async def test_a_page_change_does_not_load_what_has_no_way_back(
    gw, method: str, payload: dict[str, Any], waits: str, readable: bool
) -> None:
    """E758, E759: with no restore point known for what waits, a change on the page loaded it
    and would have put back the newest entry, which holds it: FreeSDN stayed out. It is
    refused, and the load it names under Pending changes asks and then goes on."""
    await _staged_without_an_entry(gw, "staged", waits)
    gw.box.readable = readable
    before = list(gw.box.saved)

    with pytest.raises(HTTPException) as refused:
        await getattr(gw.svc, method)(gw.id, gw.org.id, payload)

    said = str(refused.value.detail)
    assert refused.value.status_code == 409 and "Nothing was written" in said
    assert "Load the staged changes first (opnsense.firewall.apply under Pending changes" in said
    assert ("Diagnostics: Configuration History" in said) is not readable
    assert gw.box.saved == before and gw.box.restore_points == []

    service = GatewayOpnsenseFirewallService(gw.db)
    with pytest.raises(AdapterConfirmationRequiredError):
        await _apply(gw, service, "opnsense.firewall.apply", agreed=False)
    assert gw.box.restore_points == []
    await _apply(gw, service, "opnsense.firewall.apply", agreed=True)
    assert gw.box.running == before


@pytest.mark.parametrize("history", ["not-found", "unreadable", "an-error"])
async def test_a_load_with_no_way_back_says_what_it_does_not_know(gw, history: str) -> None:
    """E758: on 26.7 a staged load without a known restore point was refused for good. It
    asks, and says that it cannot name the entry to restore by hand. E804: the right was
    blamed also after OPNsense's own error, and it was said that nothing guards the load."""
    staged = await _staged_without_an_entry(gw, CUTS_OFF)
    gw.box.readable = history == "not-found"
    gw.box.refusal = 500 if history == "an-error" else 403
    service = GatewayOpnsenseFirewallService(gw.db)

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await _apply(gw, service, "opnsense.firewall.apply", agreed=False)

    said = str(asked.value)
    assert "it could not put the firewall back if they cut FreeSDN off. " in said
    assert "Nothing was loaded" in said and gw.box.restore_points == []
    assert ("Diagnostics: Configuration History" in said) is (history == "unreadable")
    if history == "not-found":
        assert "cannot name an entry of its history from before them" in said
    else:
        assert "only see after the load whether it still gets in" in said
        assert "cannot name the history entry" in said
        assert ("OPNsense answered with an error" in said) is (history == "an-error")

    with pytest.raises(HTTPException) as cut_off:
        await _apply(gw, service, "opnsense.firewall.apply", agreed=True)

    assert cut_off.value.status_code == 502
    assert cut_off.value.detail == "Restore  by hand."
    assert (await _ledger(gw))[staged.id].status == "applied"


@pytest.mark.parametrize("by", ["a-staged-load", "a-page-change"])
async def test_a_way_back_that_was_not_noted_goes_by_the_firewalls_clock(gw, by: str) -> None:
    """E825: OPNsense's clock is ten minutes slow, and FreeSDN made another change ten minutes
    after the one that noted no entry. By FreeSDN's clock the second save was the first
    change's, and the load went back to right before it, which holds what cuts FreeSDN off."""
    now = datetime.now(UTC) - timedelta(minutes=10)
    before = gw.box.newest
    for what, minutes_ago in ((CUTS_OFF, 60), ("harmless", 50)):
        gw.box.saved_at = (now - timedelta(minutes=minutes_ago)).timestamp()
        gw.box.save(what)
        await _row(gw, RULE, minutes_ago)
    gw.box.tells_its_time(now)

    with pytest.raises((HTTPException, AdapterError)):
        if by == "a-staged-load":
            service = GatewayOpnsenseFirewallService(gw.db)
            await _apply(gw, service, "opnsense.firewall.apply", agreed=False)
        else:
            await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert gw.box.restore_points == [before] and gw.box.running == []


async def test_a_firewall_that_does_not_tell_its_time_is_not_guessed_about(gw) -> None:
    """E803, E825: whether a save at about that time by FreeSDN's clock was the change's is
    not known then. The load asks, and names no entry to restore by hand: the one found by
    FreeSDN's clock can hold what cuts FreeSDN off."""
    gw.box.saved_at = datetime.now(UTC).timestamp() - 3600
    gw.box.save(CUTS_OFF)
    await _row(gw, RULE, 60)
    gw.box.clock = None
    service = GatewayOpnsenseFirewallService(gw.db)

    with pytest.raises(AdapterConfirmationRequiredError, match="cannot name an entry"):
        await _apply(gw, service, "opnsense.firewall.apply", agreed=False)
    with pytest.raises(HTTPException) as cut_off:
        await _apply(gw, service, "opnsense.firewall.apply", agreed=True)

    assert cut_off.value.detail == "Restore  by hand."


async def test_an_entry_that_is_gone_is_replaced_by_the_next_older_one(gw) -> None:
    """E803: the entry a change noted says itself, by the firewall's clock, what is older."""
    gw.box.saved_at = datetime.now(UTC).timestamp() - 7 * 86400
    gw.box.save("saved a week ago")
    older = gw.box.newest
    gw.box.saved_at += 86400
    gw.box.save("saved six days ago")
    gw.box.saved_at = datetime.now(UTC).timestamp() - 1200  # ten minutes slow
    staged = await _staged(gw, CUTS_OFF)
    gw.box.history.pop(staged.applied_response[RESTORE_POINT_KEY])

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await _apply(
            gw, GatewayOpnsenseFirewallService(gw.db), "opnsense.firewall.apply", agreed=False
        )

    assert f"restore history entry {older} by hand" in str(asked.value)


@pytest.mark.parametrize("noted", [True, False], ids=["an-entry", "no-entry"])
@pytest.mark.parametrize("load", ["firewall.apply", "nat.source_apply", "nat.port_forward_apply"])
async def test_rules_are_left_to_the_firewalls_own_timer_only_with_an_entry(
    gw, load: str, noted: bool
) -> None:
    """E758: up to 26.1 the timer guards a load of rules, so there is no question, also with a
    history FreeSDN cannot read now; the load of the port forwards never uses it. E802: the
    timer restores nothing when no entry from before them is known, and nobody was asked."""
    if noted:
        await _staged(gw, "staged")
        gw.box.readable = False
    else:
        await _staged_without_an_entry(gw, "staged")
    gw.box.timer = True
    kind = GatewayOpnsenseNatService if load.startswith("nat") else GatewayOpnsenseFirewallService

    if load == "nat.port_forward_apply" or not noted:
        with pytest.raises(AdapterConfirmationRequiredError):
            await _apply(gw, kind(gw.db), f"opnsense.{load}", agreed=False)
        return
    await _apply(gw, kind(gw.db), f"opnsense.{load}", agreed=False)
    assert "staged" in gw.box.running


async def test_a_gateway_without_a_site_is_told_the_way_on_the_firewall(gw) -> None:
    """E758: no staged load can be made for one, so the refusal names what works there: the
    firewall itself, and a restart, which ends it. E850: and not a load first."""
    await _staged_without_an_entry(gw, "staged")
    gateway = await gw.db.get(GatewayConnection, gw.id)
    controller = await gw.db.get(Controller, gw.id)
    gateway.site_id, controller.deleted_at = None, datetime.now(UTC)
    await gw.db.commit()

    with pytest.raises(HTTPException) as refused:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    said = str(refused.value.detail)
    assert "Pending changes" not in said and "staged delete" not in said
    assert "oad the staged changes first" not in said
    assert "First apply the staged changes in the OPNsense GUI" in said
    assert "restart the firewall from the gateway's own page" in said

    gw.box.clock = {
        "datetime": "Tue Dec 22 05:10:00 UTC 2026",
        "boottime": "Tue Dec 22 05:00:00 UTC 2026",
        "config": "Tue Dec 22 04:00:00 UTC 2026",
    }
    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    assert gw.box.running == gw.box.saved


async def _kept_with_a_waiting_alias(f: Any, alias: str = "a staged alias") -> Any:
    """A staged alias that waits for its table, and a page's rule loaded and kept since."""
    row = await _staged(f, alias, ALIAS, minutes_ago=30 * 24 * 60)
    await f.svc.push_firewall_rule(f.id, f.org.id, _rule("a good rule"))
    f.box.restore_points.clear()
    return row


@pytest.mark.parametrize("others", [False, True], ids=["", "an-admin-saved-since"])
async def test_a_bad_page_rule_takes_out_only_itself_while_an_alias_waits(gw, others) -> None:
    """E743: the restore point stayed the one from before an alias that waited for weeks, so
    one bad rule took out every change since, also rules that were loaded and kept."""
    alias = await _kept_with_a_waiting_alias(gw)
    if others:
        gw.box.save("an admin's rule", by=ADMIN, said="/firewall_rules_edit.php made changes")
        gw.box.runs_what_is_saved()
    before, newest = list(gw.box.saved), gw.box.newest

    with pytest.raises(AdapterError) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule(CUTS_OFF))

    assert gw.box.saved == before == gw.box.running
    assert gw.box.restore_points == [newest]
    assert "since the last load" not in str(caught.value)
    rows = await _ledger(gw)
    assert rows[alias.id].status == "applied" and "loaded" not in rows[alias.id].applied_response
    good = [r for r in rows.values() if r.feature == "direct.gateway.firewall_rule"]
    assert sorted(r.status == "applied" for r in good) == [False, True]


async def test_a_new_rule_that_names_a_waiting_alias_goes_back_to_before_that_rule(gw) -> None:
    """E743: the alias's table is still empty after the load that was kept, so a staged rule
    that lets only its addresses in cuts FreeSDN off. Only that rule is put back."""
    alias = await _kept_with_a_waiting_alias(gw)
    before = list(gw.box.saved)
    rule = await _staged(gw, CUTS_OFF, minutes_ago=-0.1)

    with pytest.raises(AdapterError) as caught:
        await gw.svc.create_live_source_nat_rule(
            gw.id, gw.org.id, {"interface": "wan", "description": "nat"}
        )

    assert gw.box.restore_points == [rule.applied_response[RESTORE_POINT_KEY]]
    assert gw.box.saved == before == gw.box.running
    assert "applied since the last load (1)" in str(caught.value)
    rows = await _ledger(gw)
    assert rows[rule.id].status == "failed" and rows[alias.id].status == "applied"


async def test_a_load_that_fills_the_tables_still_goes_back_to_before_the_alias(gw) -> None:
    """E743: what is in the alias was not started by the load that was kept."""
    alias = await _kept_with_a_waiting_alias(gw)

    with pytest.raises(AdapterError):
        await gw.svc.create_live_alias(gw.id, gw.org.id, _alias(CUTS_OFF))

    assert gw.box.restore_points == [alias.applied_response[RESTORE_POINT_KEY]]
    assert (await _ledger(gw))[alias.id].status == "failed"


async def test_the_firewalls_own_timer_is_used_again_once_a_load_was_kept(gw) -> None:
    """E743: the guard of FreeSDN's own is for what waits since the last load that was kept;
    the timer also works when FreeSDN stops in between."""
    await _kept_with_a_waiting_alias(gw)
    gw.box.timer = True

    with pytest.raises(AdapterError, match="The rules come back"):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule(CUTS_OFF))


@pytest.mark.parametrize("kept", ["no-answer", "without-a-way-back", "a-route"])
async def test_only_a_guarded_load_that_was_kept_counts(gw, kept: str) -> None:
    """E743: not one whose answer was lost, nor one the operator made with no way back, nor
    the reload of another service's change, which has no guard."""
    alias = await _staged(gw, "a staged alias", ALIAS, minutes_ago=100)
    if kept == "no-answer":
        gw.box.answers = False
        with pytest.raises(AdapterError):
            await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
        gw.box.answers = True
    elif kept == "a-route":
        with pytest.raises(HTTPException):
            await _reload(gw, "route")
        gw.box.running = list(gw.box.saved)  # somebody made it in OPNsense
    else:
        entry = gw.box.history.pop(alias.applied_response[RESTORE_POINT_KEY])
        service = GatewayOpnsenseNatService(gw.db)
        await _apply(gw, service, "opnsense.nat.source_apply", agreed=True)
        gw.box.history = {alias.applied_response[RESTORE_POINT_KEY]: entry, **gw.box.history}
    gw.box.restore_points.clear()

    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page 2"))

    assert gw.box.restore_points == [alias.applied_response[RESTORE_POINT_KEY]]


@pytest.mark.parametrize("operation", ["create", "update"])
@pytest.mark.parametrize(
    ("table", "runs"),
    [(["192.0.2.7", "198.51.100.0/24"], True), (["192.0.2.7"], False), ([], False)],
    ids=["applied-in-the-GUI", "the-old-table", "no-table"],
)
async def test_an_alias_applied_in_opnsense_waits_no_more(
    gw, operation: str, table: list[str], runs: bool
) -> None:
    """E760: FreeSDN did not see that somebody applied the alias in OPNsense, so it refused
    or guarded each load for it until the firewall restarted."""
    alias = await _staged_without_an_entry(gw, "staged", ALIAS)
    alias.operation, alias.target_id = operation, RULE_IDS[1]
    gw.box.aliases = [
        {"uuid": RULE_IDS[0], "enabled": "1", "name": "other", "content": "192.0.2.9"},
        {
            "uuid": RULE_IDS[1],
            "enabled": "1",
            "name": "hosts",
            "content": "192.0.2.7/32\n198.51.100.0/24",
        },
    ]
    gw.box.tables = {"hosts": table, "other": ["192.0.2.9"]}
    await gw.db.flush()

    if not runs:
        with pytest.raises(HTTPException, match="409"):
            await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
        return
    gw.box.runs_what_is_saved(tables=True)
    await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))
    assert (await _ledger(gw))[alias.id].applied_response["loaded"] is True


@pytest.mark.parametrize(
    ("content", "enabled", "table"),
    [
        ("host.example.com", "1", ["192.0.2.7"]),
        ("8443", "1", []),
        ("", "1", []),
        ("192.0.2.7", "0", ["192.0.2.7"]),
        ("192.0.2.7", "1", None),
    ],
    ids=["host-name", "port", "empty", "switched-off", "no-right"],
)
async def test_an_alias_whose_table_does_not_tell_goes_on_waiting(
    gw, content: str, enabled: str, table: list[str] | None
) -> None:
    """E760: a host name's table changes by itself, a port alias has none, an empty table is
    also what an alias that was never loaded has, and one that was switched off keeps its
    table until the aliases are applied. An API key that may not read the tables (None) gets
    the refusal with its way on, not an error."""
    alias = await _staged_without_an_entry(gw, "staged", ALIAS)
    alias.target_id = RULE_IDS[1]
    gw.box.aliases = [
        {"uuid": RULE_IDS[1], "enabled": enabled, "name": "hosts", "content": content}
    ]
    gw.box.tables = {"hosts": table}
    await gw.db.flush()

    with pytest.raises(HTTPException, match="409"):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))


async def test_a_staged_rule_without_an_entry_is_found_in_the_history(gw) -> None:
    """E532: the first staged rule waiting recorded no entry (made while the history could
    not be read), and the page's put-back went to a configuration that holds it."""
    gw.box.saved_at = datetime.now(UTC).timestamp() - 600
    gw.box.save(CUTS_OFF)
    await _row(gw, RULE, 10)
    gw.box.saved_at += 300
    gw.box.save("a host override", said="/api/unbound/settings/addHostOverride made changes")
    await _row(gw, "opnsense.dns.host_override", 5)
    gw.box.tells_its_time()

    with pytest.raises(AdapterError):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert gw.box.running == [] == gw.box.saved


async def test_two_saves_at_about_that_time_go_back_to_before_both(gw) -> None:
    """E532: two rules saved seconds apart, one of them staged. The nearer one was taken for
    it, then none, and the load had no way out. The entry before the older one holds the
    staged rule whichever it was."""
    before = gw.box.newest
    gw.box.saved_at = datetime.now(UTC).timestamp() - 604
    gw.box.save(CUTS_OFF)
    gw.box.saved_at += 6
    gw.box.save("somebody's rule")
    await _row(gw, RULE, 10)
    gw.box.tells_its_time()

    with pytest.raises(HTTPException) as caught:
        await _apply(gw, GatewayOpnsenseFirewallService(gw.db), "opnsense.firewall.apply")

    assert caught.value.status_code == 502
    assert gw.box.restore_points == [before] and gw.box.running == []


@pytest.mark.parametrize(
    ("said", "minutes_ago"),
    [("/api/firewall/filter/addRule made changes", 5), ("/firewall_nat.php made changes", 10)],
    ids=["through-the-api", "on-the-pages"],
)
async def test_an_admin_with_freesdns_user_is_not_freesdn(gw, said: str, minutes_ago: int) -> None:
    """E208: a save by the API key's user from FreeSDN's address counted as FreeSDN's own,
    and the put-back dropped it. FreeSDN's are those it made itself: through the API, at
    the time of one of its writes."""
    now = datetime.now(UTC).timestamp()
    gw.box.saved_at = now - 600
    await _staged(gw, CUTS_OFF)
    gw.box.saved_at = now - minutes_ago * 60
    gw.box.save("an admin's change", said=said)

    with pytest.raises(HTTPException) as caught:
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert caught.value.status_code == 409
    assert "1 changes made outside FreeSDN were saved since" in caught.value.detail


async def test_a_rule_staged_under_the_boxs_other_entry_waits_too(gw) -> None:
    """E532: the same firewall is in FreeSDN twice, and the rule was staged under the other
    entry (removed since: what it saved is still on the box)."""
    other = Controller(
        id=uuid4(),
        site_id=gw.site.id,
        name="edge again",
        controller_type="opnsense",
        host="192.0.2.1",
        port=443,
        deleted_at=datetime.now(UTC),
    )
    gw.db.add(other)
    await gw.db.flush()
    staged = await _staged(gw, CUTS_OFF)
    staged.controller_id = other.id
    await gw.db.flush()

    with pytest.raises(AdapterError):
        await gw.svc.push_firewall_rule(gw.id, gw.org.id, _rule("page"))

    assert gw.box.running == [] == gw.box.saved
    assert (await _ledger(gw))[staged.id].status == "failed"


_SERVICES = {
    "service": "wireguard",
    "packet filter": "pf",
    "openvpn service": "openvpn",
}


def _reload(f: Any, what: str, **answer: bool) -> Any:
    """A change to another service, on a gateway page (with the operator's ``answer``) or
    staged: OPNsense reloads its firewall rules with each of them."""
    if what == "ipsec":
        return f.svc.apply_live_ipsec_changes(f.id, f.org.id, **answer)
    if what == "wireguard":
        peer = {"name": "laptop", "public_key": "k", "allowed_ips": ["10.9.0.2/32"]}
        return f.svc.create_live_wireguard_peer(f.id, f.org.id, peer, **answer)
    if what == "dhcp":
        mapping = {"mac_address": "00:00:5e:00:53:01", "ip_address": "10.0.0.9"}
        return f.svc.create_live_dhcp_static_mapping(f.id, f.org.id, mapping, **answer)
    route = {"network": "10.8.0.0/24", "gateway": "WAN_GW", "description": "branch"}
    if what == "route":
        return f.svc.create_live_static_route(f.id, f.org.id, route, **answer)
    if what == "route edit":
        return f.svc.update_live_static_route(f.id, f.org.id, RULE_IDS[1], route, **answer)
    if what == "route delete":
        return f.svc.delete_live_static_route(f.id, f.org.id, RULE_IDS[1], **answer)
    if what == "staged route":
        return _apply(f, GatewayOpnsenseRoutingService(f.db), "opnsense.routing.apply")
    user = SimpleNamespace(id=None, organization_id=f.org.id, can_access_site=lambda _site: True)
    vpn = OpenVPNInstanceRequest(description="branch", port=1194, tunnel_network="10.8.0.0/24")
    if what == "openvpn":
        return gateway_api.create_openvpn_instance(f.id, vpn, user, f.svc, **answer)
    if what == "openvpn edit":
        return gateway_api.update_openvpn_instance(
            f.id, RULE_IDS[1], vpn, user, f.svc, **answer
        )
    if what == "openvpn delete":
        return gateway_api.delete_openvpn_instance(f.id, RULE_IDS[1], user, f.svc, **answer)
    if what == "diagnostics openvpn service":
        body = passthrough_api.ServiceRestartRequest(gateway_id=f.id, service_name="openvpn")
        return passthrough_api.restart_service(body, user, f.db, **answer)
    if what in _SERVICES:
        name = _SERVICES[what]
        return f.svc.control_live_service(f.id, f.org.id, name, "restart", **answer)
    if what.removeprefix("staged ") in _SERVICES:
        service = GatewayOpnsenseServicesService(f.db)
        name = _SERVICES[what.removeprefix("staged ")]
        return _apply(f, service, "opnsense.services.restart", name)
    return _apply(f, GatewayOpnsenseVpnService(f.db), f"opnsense.vpn.{what.split()[1]}.apply")


RELOADS = [
    "ipsec",
    "wireguard",
    "dhcp",
    "service",
    "packet filter",
    "route",
    "route edit",
    "route delete",
    "openvpn",
    "openvpn edit",
    "openvpn delete",
    "openvpn service",
    "diagnostics openvpn service",
    "staged service",
    "staged packet filter",
    "staged openvpn service",
    "staged ipsec",
    "staged openvpn",
    "staged wireguard",
    "staged route",
]


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_does_not_load_staged_rules_unguarded(gw, what: str) -> None:
    """E503: OPNsense reloads its firewall rules with IPsec, WireGuard, the static routes
    (E704), OpenVPN (E709) and (where Dnsmasq serves it) DHCP, and with a restart of the
    packet filter itself, so the staged rule that cuts FreeSDN off went live with such a
    change, without the guard that puts it back."""
    staged = await _staged(gw, CUTS_OFF)

    with pytest.raises(HTTPException) as caught:
        await _reload(gw, what)

    assert caught.value.status_code == 409
    assert "are waiting to be loaded" in caught.value.detail
    assert "Load the staged changes first" in caught.value.detail
    assert gw.box.reloads == [] and gw.box.running == []
    assert (await _ledger(gw))[staged.id].status == "applied"


async def _left_behind(f: Any, resolved: bool = True, **said: Any) -> AdapterPendingChange:
    """A page's rule on the box that cut FreeSDN off when it was loaded, and does not run."""
    row = left_behind(f.org.id, f.id, resolved=resolved, **said)
    f.db.add(row)
    await f.db.commit()
    f.box.items.add(row.payload["cut_off"]["uuid"])
    f.box.save(CUTS_OFF)
    return row


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_does_not_start_a_rule_whose_alert_was_resolved(
    gw, what: str
) -> None:
    """E503, E709: once a person had resolved the alert about a rule that cuts FreeSDN off, a
    change to another service started it, still saved, with no question, no guard and no way
    back. A gateway's page asks, as before a restart; a staged change cannot ask."""
    await _left_behind(gw)

    if what.startswith("staged"):
        with pytest.raises(HTTPException) as refused:
            await _reload(gw, what)
        assert refused.value.status_code == 409
        said = str(refused.value.detail)
        assert "on the gateway's own page, where that can be confirmed" in said
    else:
        with pytest.raises(AdapterConfirmationRequiredError) as asked:
            await _reload(gw, what)
        said = str(asked.value)
        assert asked.value.confirm_with == "confirm_cut_off"  # as the yes below

    assert "Nothing was sent" in said and HELD_RULE in said
    assert gw.box.reloads == [] and gw.box.running == []
    if not what.startswith("staged"):
        await _reload(gw, what, confirm_cut_off=True)
        assert gw.box.reloads


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_goes_on_once_the_resolved_rule_is_gone(gw, what: str) -> None:
    """E503: off the firewall there is nothing to start."""
    await _left_behind(gw)
    gw.box.items.clear()

    await _reload(gw, what)

    assert gw.box.reloads


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_does_not_load_a_staged_alias_unguarded(gw, what: str) -> None:
    """E709: a reload that leaves the contents of the alias tables alone still writes port
    aliases and alias names into the rules, so an alias change that waited cut FreeSDN off
    with a static route, an IPsec apply or a DHCP change, and nothing put it back."""
    staged = await _staged(gw, CUTS_OFF, ALIAS)

    with pytest.raises(HTTPException) as refused:
        await _reload(gw, what)

    assert refused.value.status_code == 409
    assert "are waiting to be loaded" in refused.value.detail
    assert "Load the staged changes first" in refused.value.detail
    assert gw.box.reloads == [] and gw.box.running == []
    assert (await _ledger(gw))[staged.id].status == "applied"


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_does_not_start_an_alias_whose_alert_was_resolved(
    gw, what: str
) -> None:
    """E705, E709: the same for a saved alias change that cut FreeSDN off already."""
    await _left_behind(gw, feature="direct.gateway.alias")

    refusal = HTTPException if what.startswith("staged") else AdapterConfirmationRequiredError
    with pytest.raises(refusal) as refused:
        await _reload(gw, what)

    assert "direct.gateway.alias create of " in str(refused.value)
    assert gw.box.reloads == [] and gw.box.running == []
    if not what.startswith("staged"):
        await _reload(gw, what, confirm_cut_off=True)
        assert gw.box.reloads


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_does_not_load_what_has_no_way_back(gw, what: str) -> None:
    """E745: with no restore point known for the staged change that waited, a route, IPsec or
    VPN change went on and started it with no guard at all."""
    await _staged_without_an_entry(gw, CUTS_OFF, ALIAS)

    with pytest.raises(HTTPException) as refused:
        await _reload(gw, what)

    assert refused.value.status_code == 409
    assert "opnsense.firewall.apply under Pending changes" in refused.value.detail
    assert gw.box.reloads == []


@pytest.mark.parametrize("held", ["firewall_rule", "alias"])
@pytest.mark.parametrize("what", ["ipsec", "route", "dhcp"])
async def test_an_open_alert_is_no_question_on_the_page(gw, what: str, held: str) -> None:
    """E503, E709: while nobody has dealt with it, the change is refused whatever is
    confirmed."""
    await _left_behind(gw, resolved=False, feature=f"direct.gateway.{held}")

    with pytest.raises(HTTPException) as refused:
        await _reload(gw, what, confirm_cut_off=True)

    assert refused.value.status_code == 409
    assert "Load the staged changes first" in refused.value.detail
    assert gw.box.reloads == []


async def test_a_rule_with_no_way_back_known_is_asked_about_too(gw) -> None:
    """E503: without a history entry from before it no staged load can clear it, so the
    change was let through, and it started the rule that cuts FreeSDN off."""
    gw.box.saved_at = 1796000000.0
    await _left_behind(gw, resolved=False, restore_point=None)

    with pytest.raises(AdapterConfirmationRequiredError):
        await _reload(gw, "ipsec")

    assert gw.box.reloads == []


@pytest.mark.parametrize("resolved", [True, False], ids=["alert-resolved", "alert-open"])
@pytest.mark.parametrize(
    ("method", "payload"),
    [
        ("push_firewall_rule", _rule("page")),
        ("create_live_source_nat_rule", {"interface": "wan", "description": "nat"}),
        ("create_live_alias", _alias("page")),
    ],
)
async def test_a_page_change_does_not_load_a_rule_that_cut_off_with_no_way_back(
    gw, method: str, payload: dict[str, Any], resolved: bool
) -> None:
    """E715: the history no longer had the configuration from before a rule that cuts FreeSDN
    off, so a change on the page loaded that rule again, and what it put back held it."""
    gw.box.saved_at = 1796000000.0
    await _left_behind(gw, resolved=resolved, restore_point=None)
    change = getattr(gw.svc, method)

    with pytest.raises(HTTPException) as refused:
        await change(gw.id, gw.org.id, payload)

    assert refused.value.status_code == 409
    assert HELD_RULE in refused.value.detail and "Nothing was written" in refused.value.detail
    assert "on the firewall itself or with a staged delete" in refused.value.detail
    # E763: correcting it does not end this, so what does is named with it.
    assert "once corrected, load them under Pending changes, then" in refused.value.detail
    assert gw.box.saved == [CUTS_OFF] and gw.box.running == [] == gw.box.restore_points

    gw.box.items.clear()
    gw.box.saved.remove(CUTS_OFF)
    gw.box.runs_what_is_saved()
    await change(gw.id, gw.org.id, payload)
    assert gw.box.running == gw.box.saved != []


@pytest.mark.parametrize("what", RELOADS)
async def test_a_service_change_goes_on_with_nothing_freesdn_staged(gw, what: str) -> None:
    """E503: no refusal for a rule that is loaded already, FreeSDN's or somebody else's."""
    await _staged(gw, "loaded", minutes_ago=20)
    await _row(gw, "opnsense.firewall.apply", 15)
    gw.box.save("an admin's rule", by=ADMIN)
    gw.box.runs_what_is_saved()
    await _reload(gw, what)
    assert gw.box.reloads


async def test_a_dhcp_change_goes_on_where_dnsmasq_serves_no_dhcp(gw) -> None:
    """E503: Kea does not reload the rules."""
    await _staged(gw, "staged")
    gw.box.dnsmasq = False
    await _reload(gw, "dhcp")
    assert gw.box.reloads


async def _distribute(gw: Any) -> Any:
    """A VLAN's distribution to this gateway: its interface, then its alias."""
    from app.modules.gateway.models import CanonicalVLAN, NetworkRole
    from app.modules.gateway.services.distribution_service import DistributionService

    vlan = CanonicalVLAN(
        organization_id=gw.org.id,
        site_id=gw.site.id,
        vlan_id=40,
        name="iot",
        subnet="10.40.0.0/24",
        gateway_ip="10.40.0.1",
        dhcp_enabled=False,
    )
    gw.db.add(vlan)
    await gw.db.commit()
    brain = SimpleNamespace(
        role=NetworkRole.BRAIN,
        device_type="gateway",
        controller_id=None,
        gateway_id=gw.id,
        device_id=gw.id,
        suppress_dhcp=False,
    )
    role_map = SimpleNamespace(site_id=gw.site.id, assignments=[brain], last_reconciled_at=None)

    return await DistributionService(gw.db).distribute_vlan(vlan, role_map, triggered_by=None)


async def test_a_distributed_alias_with_no_way_back_is_refused_before_the_first_step(gw) -> None:
    """E802: its alias step was loaded with nothing to put back, with an API key that may not
    read the configuration history. Nobody can be asked in a distribution, so it is refused
    before anything is written, and says which right is missing."""
    gw.box.readable = False

    record = await _distribute(gw)

    assert record.status == "failed", record.step_results
    said = str(record.step_results) + str(record.error_message)
    assert "Diagnostics: Configuration History" in said
    assert "A distribution cannot ask about that" in said and "does not ask this" not in said
    assert gw.box.saved == [] == gw.box.restore_points
    assert not [step for step in record.step_results if step["status"] == "completed"]


async def test_a_distributed_alias_loads_the_staged_rules_with_a_way_back(gw) -> None:
    """E208: a distribution's alias step is saved and loaded like the gateway page's, and
    took the newest entry, which holds the staged rule that cuts FreeSDN off."""
    cuts = await _staged(gw, CUTS_OFF)

    record = await _distribute(gw)

    alias = next(step for step in record.step_results if step["action"] == "create_alias")
    assert alias["status"] == "failed", record.step_results
    assert CUTS_OFF not in gw.box.running and CUTS_OFF not in gw.box.saved, alias
    assert "since the last load (1)" in str(alias)
    assert (await _ledger(gw))[cuts.id].status == "failed"


# What OPNsense 26.1 and 26.7 do on each request of the client that loads or starts something:
# the changes with which it reloads the firewall rules unguarded, or why that is no question.
_GUARDED = "loaded with FreeSDN's own guard, or OPNsense's"
_NO_RELOAD = "does not reload the rules"
LOADING_REQUESTS: dict[str, set[str] | str] = {
    "/api/firewall/filter/apply": _GUARDED,
    "/api/firewall/d_nat/apply": _GUARDED,
    "/api/firewall/alias/reconfigure": _GUARDED,
    "/api/trafficshaper/service/reconfigure": _GUARDED,
    "/api/routes/routes/reconfigure": {"route.static", "opnsense.routing.apply"},
    "/api/ipsec/service/reconfigure": {"ipsec.apply", "opnsense.vpn.ipsec.apply"},
    "/api/wireguard/service/reconfigure": {
        "wireguard.peer",
        "wireguard.server",
        "wireguard.tunnel",
        "opnsense.vpn.wireguard.apply",
    },
    "/api/dnsmasq/service/reconfigure": {
        "dhcp.static_mapping",
        "distribution.create_dhcp_scope",
        "distribution.delete_dhcp_scope",
        "distribution.suppress_dhcp",
        "opnsense.dhcp.apply",
    },
    "/api/openvpn/service/reconfigure": {
        "openvpn.instance",
        "openvpn.tunnel",
        "opnsense.vpn.openvpn.apply",
    },
    "/api/core/service/start": {"openvpn.start", "pf.start", "wireguard.start"},
    "/api/core/service/restart": {"openvpn.start", "pf.start", "wireguard.start"},
    "/api/interfaces/vlan_settings/reconfigure": _NO_RELOAD,
    "/api/kea/service/reconfigure": _NO_RELOAD,
    "/api/unbound/service/reconfigure": _NO_RELOAD,
    "/api/cron/service/reconfigure": _NO_RELOAD,
    "/api/ids/service/reconfigure": _NO_RELOAD,
    "/api/ids/service/reloadRules": _NO_RELOAD,
    "/api/ids/service/start": _NO_RELOAD,
    "/api/ids/service/restart": _NO_RELOAD,
    "/api/diagnostics/ping/start": _NO_RELOAD,
}


def test_every_request_that_reloads_the_rules_is_asked_about() -> None:
    """E704, E706, E709: the routes, a distribution's DHCP suppression and OpenVPN were in no
    list, so they started a rule that cuts FreeSDN off. A new load or reload is looked up in
    OPNsense's source and named here."""
    import app.services.adapter_opnsense_firewall as named_in

    source = Path(client_module.__file__).read_text(encoding="utf-8")
    verbs = "reconfigure|apply|reloadRules|start|restart"
    sent = set(re.findall(rf'"(/api/[a-z_/]+/(?:{verbs}))["/]', source))
    assert sent == set(LOADING_REQUESTS)
    asked = set().union(*(on for on in LOADING_REQUESTS.values() if isinstance(on, set)))
    assert asked == named_in._RELOADS_THE_RULES | named_in._RELOADS_THE_RULES_WITH_DNSMASQ
    # Those with the alias tables (E1033): a change to WireGuard, the start of pf, and that of
    # OpenVPN, which can be one of its older servers.
    wireguard = {feature for feature in asked if "wireguard" in feature}
    assert {*wireguard, "pf.start", "openvpn.start"} == named_in._FILLS_THE_TABLES


def test_the_page_features_named_here_are_the_ones_recorded() -> None:
    """E208, E212, E503: a renamed gateway write must not drop out of these lists unseen."""
    import app.services.adapter_opnsense_firewall as named_in
    from app.modules.gateway.services.distribution_service import _ALLOWED_ACTIONS

    source = Path(gateway_service.__file__).read_text(encoding="utf-8")
    recorded = {f"direct.gateway.{name}" for name in re.findall(r'feature="([a-z_.]+)"', source)}
    recorded |= {f"direct.gateway.distribution.{action}" for action in _ALLOWED_ACTIONS}
    named = {
        *named_in.FILTER_HISTORY.direct,
        *named_in.SHAPER_HISTORY.direct,
        *named_in.DIRECT_NOT_IN_CONFIG,
    }
    assert named <= recorded, named - recorded
    reloads = named_in._RELOADS_THE_RULES | named_in._RELOADS_THE_RULES_WITH_DNSMASQ
    pages = {
        f"direct.gateway.{name}"
        for name in reloads
        # A service's start and a tunnel are recorded in their own way.
        if not name.startswith("opnsense.") and not name.endswith((".start", ".tunnel"))
    }
    assert pages <= recorded, pages - recorded
