# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The way on for OPNsense changes that are saved and wait for their load (E208, E503).

No page stages the load of a staged firewall change, and while one waits, changes that would
load it without a way back are refused: FreeSDN stages the load itself, and says so. After a
load that cut FreeSDN off, the change it was about reads saved and not running, with the
guard's own text, and an alert stays until that is over.

``_Firewall`` is an OPNsense 26.7 as FreeSDN's connections see it, behind the real client and
its count of the writes a device took: every save adds a history entry, pf keeps an open
connection when it loads rules and refuses a new one that a rule blocks. Real PostgreSQL
(``db_session``); synthetic HTTP transport, no device.
"""

from __future__ import annotations

import contextlib
import copy
import json
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select, update

import app.core.runtime_flags as rf
from app.adapters.base import AdapterResult
from app.adapters.exceptions import (
    AdapterConfirmationRequiredError,
    AdapterError,
    AdapterOutcomeUnknownError,
)
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import OPNsenseClient
from app.api.v1.endpoints import adapter_omada_vpn as changes_api
from app.api.v1.endpoints import alert_rules as alerts_api
from app.api.v1.endpoints import devices as devices_api
from app.core.config import settings
from app.core.crypto import encrypt_dict
from app.core.dependencies import CurrentUser
from app.core.device_slot import device_slots, host_slot_key
from app.models.alert_rules import Alert
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.security_audit import AuditLogRecord
from app.models.staging import AdapterChangeGroup, AdapterPendingChange
from app.modules.firewall.gateway_service import GatewayService, adapter_registry
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway import adapter_helpers
from app.modules.gateway.models import DistributionRecord, DistributionStatus
from app.modules.gateway.services.distribution_service import DistributionService
from app.modules.network.api import _action_error_status
from app.schemas.alert_rules import AlertResponse
from app.schemas.gateway_vpn import ApplyPendingChangeRequest
from app.services import adapter_opnsense_firewall as firewall_service
from app.services import device_control
from app.services.adapter_opnsense_firewall import GatewayOpnsenseFirewallService
from app.services.adapter_opnsense_nat import GatewayOpnsenseNatService
from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService
from app.services.adapter_opnsense_system import GatewayOpnsenseSystemService
from app.services.adapter_opnsense_vpn import GatewayOpnsenseVpnService
from app.services.adapter_staging import AdapterStagingService, GroupMember
from app.services.alert_rules import AlertRuleService
from app.services.device_control import DeviceControlService
from app.services.opnsense_waiting_loads import load_cut_off, settle_from_poll
from app.services.vpn_orchestration import VPNOrchestrationService
from app.tasks import bulk_operations, firewall_monitor
from tests.services.gateway._opnsense_left_behind import left_behind

RULE = "opnsense.firewall.rule"
ALIAS = "opnsense.firewall.alias"
LOAD = "opnsense.firewall.apply"
NAT_LOAD = "opnsense.nat.source_apply"
REBOOT = "opnsense.system.reboot"
IPSEC = "opnsense.vpn.ipsec.apply"
FREESDN = "freesdn@198.51.100.9"
ADMIN = "admin@198.51.100.20"
ADMINS_SAVE = "/firewall_rules_edit.php made changes"
BLOCKS = {"action": "block", "source_net": "any", "description": "blocks all"}
HARMLESS = {"action": "pass", "source_net": "192.0.2.7", "description": "harmless"}


class _Firewall:
    """What is saved and what runs, by rule id, and the configuration history."""

    def __init__(self) -> None:
        self.saved: dict[str, dict[str, Any]] = {}
        self.running: dict[str, dict[str, Any]] = {}
        self.history: list[tuple[str, str, str, dict[str, Any]]] = []
        self.saves = 0
        self.while_loading: Callable[[], None] | None = None
        self.after_saving: Callable[[], None] | None = None
        self.aliases: list[str] = []  # saved, by name
        self.tables: list[str] = []  # filled
        self.refuses_entry: str | None = None  # a history entry it does not put back
        self.history_readable = True
        self.clock: dict[str, str] = {}  # what it says about its time and last start
        self.calls: list[str] = []
        # The packet filter. ``pfctl -d`` at the console switches it off: its rules stay in its
        # list, nothing is blocked, and the next reload of the rules switches it on again.
        self.filter_on = True
        # OPNsense up to 26.1: a load with its own timer, which puts an entry's rules back
        # unless it is cancelled.
        self.has_timer = False
        self.refuses_cancel = False
        # What such a load that ran is answered with, when not with its own answer.
        self.answers_the_load: httpx.Response | None = None
        self.loses_the_answer = False
        self.goes_back_to: str | None = None
        self.keep("(root)", "Factory defaults")

    def keep(self, by: str = FREESDN, said: str = "/api/firewall/filter/addRule") -> None:
        """A save, as OPNsense's history lists it (``said``: where it was sent)."""
        self.saves += 1
        entry = f"config-{time.time():.0f}.{self.saves:04d}.xml"
        self.history.append((entry, by, said, copy.deepcopy(self.saved)))

    @property
    def newest(self) -> str:
        return self.history[-1][0]

    def load_rules(self, *, tables: bool = True) -> None:
        """What is saved runs now. An item with a ``table`` (an alias that a rule blocks by)
        does what it holds once its table is filled: a load of the rules alone leaves that."""
        filled = self.saved if tables else self.running
        rules = {item: rule for item, rule in self.saved.items() if not rule.get("table")}
        rules |= {item: rule for item, rule in filled.items() if rule.get("table")}
        self.running, self.filter_on = copy.deepcopy(rules), True

    def timer_ends(self) -> None:
        entry = f"config-{self.goes_back_to}.xml"
        self.saved = next(copy.deepcopy(e[3]) for e in self.history if e[0] == entry)
        self.load_rules(tables=False)

    def lets_freesdn_in(self) -> bool:
        return not self.filter_on or not any(
            rule["action"] == "block" and rule.get("enabled") != "0"
            for rule in self.running.values()
        )

    def answer(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        body: Any = {"status": "ok"}
        made, _, item = path.removeprefix("/api/firewall/filter/").partition("/")
        if made == "savepoint" and self.has_timer:
            body = {"status": "ok", "revision": self.newest[len("config-") : -len(".xml")]}
        elif made == "savepoint":
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        elif made == "apply" and item:
            self.goes_back_to = item
            self.load_rules(tables=False)
            if self.loses_the_answer:
                raise httpx.ReadTimeout("no answer", request=request)
            if self.answers_the_load is not None:
                return self.answers_the_load
        elif made == "cancelRollback" and self.refuses_cancel:
            body = {"status": "failed"}
        elif made in ("addRule", "setRule"):
            item = item or str(uuid4())
            self.saved[item] = {**self.saved.get(item, {}), **json.loads(request.content)["rule"]}
            self.keep(said=f"{path} made changes")
            body = {"result": "saved", "uuid": item}
            if self.after_saving is not None:
                hook, self.after_saving = self.after_saving, None
                hook()
        elif made == "toggleRule":
            item, enabled = item.split("/")
            self.saved[item] = {**self.saved[item], "enabled": enabled}
            self.keep(said=f"{path} made changes")
            body = {"result": "Enabled" if enabled == "1" else "Disabled", "changed": True}
        elif path.startswith("/api/trafficshaper/settings/add"):
            self.keep(said=f"{path} made changes")
            body = {"result": "saved", "uuid": str(uuid4())}
        elif path == "/api/firewall/alias/addItem":
            self.aliases.append(json.loads(request.content)["alias"]["name"])
            self.keep(said=f"{path} made changes")
            body = {"result": "saved", "uuid": str(uuid4())}
            if self.after_saving is not None:
                hook, self.after_saving = self.after_saving, None
                hook()
        elif made == "delRule":
            self.saved.pop(item, None)
            self.keep(said=f"{path} made changes")
            body = {"result": "deleted"}
        elif made == "getRule":
            body = {"rule": self.saved[item]} if item in self.saved else []
        elif path.startswith("/api/firewall/alias/getItem/"):
            alias = self.saved.get(path.rsplit("/", 1)[1])
            body = {"alias": alias or {"content": {}}}
        elif path in (
            "/api/firewall/filter/apply",
            "/api/firewall/alias/reconfigure",
            "/api/ipsec/service/reconfigure",
        ):
            self.load_rules(tables=path == "/api/firewall/alias/reconfigure")
            if path == "/api/firewall/alias/reconfigure":
                self.tables = list(self.aliases)
            if self.while_loading is not None:
                hook, self.while_loading = self.while_loading, None
                hook()
        elif path == "/api/core/backup/backups/this":
            if not self.history_readable:
                return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
            body = {
                "items": [
                    {"id": entry, "username": by, "description": said}
                    for entry, by, said, _ in reversed(self.history)
                ]
            }
        elif path.startswith("/api/core/backup/revert_backup/"):
            wanted = path.rsplit("/", 1)[1]
            if wanted == self.refuses_entry:
                return httpx.Response(200, json={"status": "not_found"})
            self.saved = next(copy.deepcopy(e[3]) for e in self.history if e[0] == wanted)
            self.keep(said=f"{path} made changes")
            body = {"status": "reverted"}
        elif path == "/api/diagnostics/system/system_time":
            body = self.clock
        elif path == "/api/firewall/filter_util/ruleStats":
            body = {"stats": {rule: {} for rule in self.running}}
        return httpx.Response(200, json=body)

    def connect(self, client: OPNsenseClient) -> OPNsenseClient:
        """``client`` over one connection, opened with its first request."""
        connection = SimpleNamespace(open=False)

        def peer(request: httpx.Request) -> httpx.Response:
            if not connection.open and not self.lets_freesdn_in():
                raise httpx.ConnectTimeout("no answer", request=request)
            connection.open = True
            return self.answer(request)

        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1", transport=httpx.MockTransport(peer)
        )
        return client

    def client(self) -> OPNsenseClient:
        return self.connect(OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True))


class _Adapter(OPNsenseAdapter):
    async def connect(self) -> bool:
        return True

    async def disconnect(self) -> None:
        return None


@pytest_asyncio.fixture
async def box(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    """An OPNsense registered as a gateway, with its paired controller (same id)."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    monkeypatch.setattr(client_module, "_PROBE_PAUSE_SECONDS", 0)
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
    firewall = _Firewall()
    real = OPNsenseClient._sibling

    def _sibling(self: OPNsenseClient, **kwargs: Any) -> OPNsenseClient:
        return firewall.connect(real(self, **kwargs))

    def _create(**_kwargs: Any) -> OPNsenseAdapter:
        adapter = _Adapter(host="192.0.2.1", username="k", password="s")
        adapter._api = firewall.client()
        return adapter

    async def _get_client(self: Any, _controller: Any) -> OPNsenseClient:
        return firewall.client()

    monkeypatch.setattr(OPNsenseClient, "_sibling", _sibling)
    monkeypatch.setattr(adapter_registry, "create_adapter", _create)
    for service in (
        GatewayOpnsenseFirewallService,
        GatewayOpnsenseNatService,
        GatewayOpnsenseSystemService,
        GatewayOpnsenseVpnService,
    ):
        monkeypatch.setattr(service, "_get_client", _get_client)
    return SimpleNamespace(
        db=db_session,
        pages=GatewayService(db_session),
        id=row.id,
        org=org,
        site=site,
        firewall=firewall,
    )


async def _rows(f: Any, *features: str, status: str | None = None) -> list[Any]:
    found = await f.db.execute(
        select(AdapterPendingChange)
        .where(AdapterPendingChange.feature.in_(features))
        .order_by(AdapterPendingChange.created_at)
        .execution_options(populate_existing=True)
    )
    return [row for row in found.scalars() if status in (None, row.status)]


async def _alerts(f: Any) -> list[Alert]:
    found = await f.db.execute(
        select(Alert)
        .where(Alert.organization_id == f.org.id)
        .execution_options(populate_existing=True)
    )
    return list(found.scalars())


async def _person(f: Any, permissions: tuple[str, ...] = ("*",), **grants: Any) -> CurrentUser:
    user = User(
        id=uuid4(),
        email=f"{uuid4().hex}@example.com",
        username=uuid4().hex,
        organization_id=f.org.id,
        role="super_admin" if "*" in permissions else "operator",
        hashed_password="x",
        is_active=True,
    )
    f.db.add(user)
    await f.db.flush()
    grants = {"accessible_site_ids": set(), **grants}
    return CurrentUser(user=user, permissions=list(permissions), **grants)


async def _press_apply(f: Any, change_id: UUID, *, confirmed: bool = False) -> Any:
    """Apply under Pending changes as the page sends it: through the endpoint."""
    return await changes_api.apply_change(
        change_id,
        ApplyPendingChangeRequest(force=True, confirmed=confirmed),
        await _person(f),
        f.db,
    )


async def _apply(f: Any, change_id: UUID, service: Any = GatewayOpnsenseFirewallService) -> Any:
    """What Apply under Pending changes does, through the staging chokepoint."""
    change = await f.db.get(AdapterPendingChange, change_id)
    return await AdapterStagingService(f.db).apply_change(
        change_id, force=True, confirmed=True, applier=service(f.db).build_applier(change)
    )


async def _stage(
    f: Any,
    feature: str,
    payload: dict[str, Any],
    operation: str = "create",
    target_id: str | None = None,
) -> UUID:
    staged = await AdapterStagingService(f.db).stage_change(
        organization_id=f.org.id,
        controller_id=f.id,
        site_id=f.site.id,
        feature=feature,
        operation=operation,
        payload=payload,
        target_id=target_id,
        actor_id=None,
    )
    return staged.id


async def _staged_rule(f: Any, rule: dict[str, Any]) -> Any:
    """A staged rule, applied: saved on the firewall, not loaded."""
    change_id = await _stage(f, RULE, rule)
    await _apply(f, change_id)
    return next(row for row in await _rows(f, RULE) if row.id == change_id)


def _page_rule(action: str) -> dict[str, Any]:
    return {"action": action, "interface": "lan", "description": "from the page"}


async def _the_load(f: Any) -> Any:
    """The one load pending for this firewall."""
    (pending,) = await _rows(f, LOAD, status="pending")
    return pending


# ── the load FreeSDN stages itself ───────────────────────────────────────────


async def test_an_applied_rule_puts_its_load_under_pending_changes(box) -> None:
    """An applied rule is saved and does not run, and no page could stage its load. One is
    enough for the firewall, whatever is applied after it, and none is left once it ran."""
    await _staged_rule(box, HARMLESS)
    assert box.firewall.running == {}
    first = await _the_load(box)
    await _staged_rule(box, HARMLESS)
    load = await _the_load(box)
    assert load.id == first.id
    assert load.controller_id == box.id and load.site_id == box.site.id
    assert load.notes.startswith("Staged by FreeSDN: loads the rule, alias and NAT changes")

    done = await _apply(box, load.id)

    assert done.status == "applied"
    assert len(box.firewall.running) == 2
    assert await _rows(box, LOAD, status="pending") == []


async def test_an_operators_own_load_is_left_as_it_is(box) -> None:
    own = await _stage(box, LOAD, {})

    await _staged_rule(box, HARMLESS)

    load = await _the_load(box)
    assert load.id == own and load.notes is None


async def test_a_refused_page_rule_names_the_load_and_whose_save_it_holds(box) -> None:
    """The way out of the refusal: the load is under Pending changes even when the operator
    discarded it before, says whose newer save goes live with it, and clears the way."""
    await _staged_rule(box, HARMLESS)
    discarded = (await _the_load(box)).id
    await AdapterStagingService(box.db).discard(discarded, organization_id=box.org.id)
    box.firewall.keep(ADMIN, ADMINS_SAVE)

    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert refused.value.status_code == 409
    assert "Load the staged changes first (opnsense.firewall.apply under Pending changes)" in str(
        refused.value.detail
    )
    load = await _the_load(box)
    assert load.id != discarded
    assert f"{ADMIN}: {ADMINS_SAVE}" in load.notes
    assert (await _apply(box, load.id)).status == "applied"
    assert await _rows(box, LOAD, status="pending") == []
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 2


async def test_a_refused_ipsec_apply_names_the_load_and_goes_on_after_it(box) -> None:
    """E503: somebody's save blocked every IPsec, WireGuard and Dnsmasq change until the
    firewall restarted."""
    await _staged_rule(box, HARMLESS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    ipsec = await _stage(box, IPSEC, {})

    with pytest.raises(HTTPException) as refused:
        await _apply(box, ipsec, GatewayOpnsenseVpnService)

    assert refused.value.status_code == 409
    assert "opnsense.firewall.apply under Pending changes" in str(refused.value.detail)
    assert box.firewall.running == {}
    load = await _the_load(box)
    assert f"{ADMIN}: {ADMINS_SAVE}" in load.notes
    await _apply(box, load.id)
    again = await _stage(box, IPSEC, {})
    assert (await _apply(box, again, GatewayOpnsenseVpnService)).status == "applied"


# ── a load that cut FreeSDN off ──────────────────────────────────────────────


async def _cut_off(f: Any) -> tuple[Any, Any]:
    """A staged rule that blocks FreeSDN, an admin's save after it, and the load: FreeSDN
    runs the previous rules again and keeps the saved configuration."""
    before = f.firewall.newest
    rule = await _staged_rule(f, BLOCKS)
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    load = await _the_load(f)
    with pytest.raises(HTTPException) as failed:
        await _apply(f, load.id)
    assert f.firewall.lets_freesdn_in()
    assert len(f.firewall.saved) == 1  # the block rule is still saved
    assert failed.value.status_code == 502
    assert "FreeSDN loaded the previous rules" in str(failed.value.detail)
    assert before in str(failed.value.detail)
    (load,) = [row for row in await _rows(f, LOAD) if row.id == load.id]
    return rule, load


async def test_a_load_that_ran_the_previous_rules_again_is_recorded_as_that(box) -> None:
    """The change's record said "did not verify the outcome", without the history entry, and
    the rule read applied: the firewall's next restart locks FreeSDN out."""
    before = box.firewall.newest

    rule, load = await _cut_off(box)

    assert load.status == "failed"
    assert "FreeSDN loaded the previous rules" in load.failure_reason
    assert before in load.failure_reason
    (rule,) = await _rows(box, RULE)
    assert rule.status == "applied"
    assert "Saved, not running" in rule.notes
    (alert,) = await _alerts(box)
    assert (alert.severity, alert.status) == ("critical", "firing")
    assert alert.site_id == box.site.id and "edge" in alert.title
    assert "FreeSDN loaded the previous rules" in alert.message
    # Its load is there again, and warns.
    assert "The last load cut FreeSDN off" in (await _the_load(box)).notes


async def test_the_same_again_is_one_alert(box) -> None:
    await _cut_off(box)

    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)

    (alert,) = await _alerts(box)
    assert alert.status == "firing" and alert.occurrence_count == 2
    (rule,) = await _rows(box, RULE)
    assert rule.notes.count("Saved, not running") == 1


async def test_the_mark_ends_when_the_rule_is_removed_and_its_alert_with_a_kept_load(box) -> None:
    """The alert ended with the rule: an admin's change, saved as well then, could be what
    does it, and nobody was asked about that any more (E873)."""
    rule, _load = await _cut_off(box)
    uuid = rule.applied_response["uuid"]

    await _apply(box, await _stage(box, RULE, {}, "delete", uuid))

    (alert,) = await _alerts(box)
    assert alert.status == "firing"
    assert not any("not running" in (row.notes or "") for row in await _rows(box, RULE))
    await _apply(box, (await _the_load(box)).id)
    (alert,) = await _alerts(box)
    assert alert.status == "resolved"


async def test_the_alert_ends_when_the_rule_loads_safely(box) -> None:
    rule, _load = await _cut_off(box)
    uuid = rule.applied_response["uuid"]
    await _apply(box, await _stage(box, RULE, dict(HARMLESS), "update", uuid))
    (alert,) = await _alerts(box)
    assert alert.status == "firing"  # changed, and not loaded yet

    await _apply(box, (await _the_load(box)).id)

    (alert,) = await _alerts(box)
    assert alert.status == "resolved"
    assert not any("not running" in (row.notes or "") for row in await _rows(box, RULE))


async def test_others_changes_that_could_not_be_saved_again_stay_an_alert(box) -> None:
    """No load brings the admin's changes back, so no load ends this alert."""
    await _staged_rule(box, BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.refuses_entry = newest = box.firewall.newest

    with pytest.raises(HTTPException) as failed:
        await _apply(box, (await _the_load(box)).id)

    assert newest in str(failed.value.detail)
    failures = [row.failure_reason for row in await _rows(box, LOAD, status="failed")]
    assert failures and newest in failures[0]
    box.firewall.saved.clear()
    await _staged_rule(box, HARMLESS)
    await _apply(box, (await _the_load(box)).id)
    (alert,) = await _alerts(box)
    assert (alert.severity, alert.status) == ("critical", "firing")
    assert newest in alert.message


async def test_a_change_saved_while_a_staged_load_runs_is_kept(box) -> None:
    """The newest configuration was read before the load, and made the saved one again after
    it: what somebody saved in between was dropped."""
    await _staged_rule(box, BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)

    def _admin_saves() -> None:
        box.firewall.saved["theirs"] = dict(HARMLESS)
        box.firewall.keep(ADMIN, ADMINS_SAVE)

    box.firewall.while_loading = _admin_saves

    with pytest.raises(HTTPException) as failed:
        await _apply(box, (await _the_load(box)).id)

    assert "FreeSDN loaded the previous rules" in str(failed.value.detail)
    assert box.firewall.lets_freesdn_in()
    assert "theirs" in box.firewall.saved and len(box.firewall.saved) == 2


async def test_a_change_saved_while_a_page_rule_loads_is_kept(box) -> None:
    """Whether somebody saved a change was read before the load, minutes before it was used:
    their save was dropped by the put-back. The page's rule stays saved then, so the next
    load must not go back to an entry that holds it."""

    def _admin_saves() -> None:
        box.firewall.saved["theirs"] = dict(HARMLESS)
        box.firewall.keep(ADMIN, ADMINS_SAVE)

    before = box.firewall.newest
    box.firewall.while_loading = _admin_saves

    with pytest.raises(AdapterError) as failed:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))

    assert "theirs" in box.firewall.saved
    assert box.firewall.lets_freesdn_in()
    assert "FreeSDN loaded the previous rules" in str(failed.value)
    (alert,) = await _alerts(box)
    assert alert.severity == "critical" and before in alert.message
    (written,) = await _rows(box, "direct.gateway.firewall_rule")
    assert "FreeSDN loaded the previous rules" in written.failure_reason
    # The next load knows what runs, and nothing loads that rule without a way back.
    with pytest.raises(HTTPException) as refused:
        await _apply(box, await _stage(box, IPSEC, {}), GatewayOpnsenseVpnService)
    assert refused.value.status_code == 409
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)
    assert box.firewall.lets_freesdn_in() and "theirs" in box.firewall.saved


# ── what the firewall holds and does not run, whoever closed the alert ───────


def _admin_saves(f: Any) -> Callable[[], None]:
    def _saves() -> None:
        f.firewall.saved["theirs"] = dict(HARMLESS)
        f.firewall.keep(ADMIN, ADMINS_SAVE)

    return _saves


async def _page_cut_off(f: Any) -> None:
    """A rule from the page that blocks FreeSDN, and an admin's save while it loads: the
    previous rules run again, and that rule stays saved."""
    f.firewall.while_loading = _admin_saves(f)
    with pytest.raises(AdapterError):
        await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("block"))
    assert f.firewall.lets_freesdn_in() and len(f.firewall.saved) == 2


def _blocking(f: Any) -> str:
    return next(item for item, rule in f.firewall.saved.items() if rule["action"] == "block")


async def test_a_batch_stops_at_the_rule_that_cuts_freesdn_off(box) -> None:
    """E208: the batch went on, and the next rule (or its closing load) took the newest
    entry, which holds the rule that cuts off, as what to put back. The reply said
    "Operation failed" for every reason."""
    ids = [str(uuid4()) for _ in range(3)]
    box.firewall.saved = {
        item: {**rule, "enabled": "0"}
        for item, rule in zip(ids, (HARMLESS, BLOCKS, HARMLESS), strict=True)
    }
    box.firewall.running = copy.deepcopy(box.firewall.saved)
    box.firewall.keep(ADMIN, ADMINS_SAVE)

    def _with_the_first() -> None:
        box.firewall.while_loading = _admin_saves(box)  # while the second one loads

    box.firewall.while_loading = _with_the_first

    out = await box.pages.bulk_rule_operation(box.id, box.org.id, "enable", ids)

    assert box.firewall.lets_freesdn_in()
    assert out["details"]["success"] == [ids[0]] and out["applied"] is False
    cut_off, not_tried = out["details"]["failed"]
    assert cut_off["uuid"] == ids[1] and "FreeSDN loaded the previous rules" in cut_off["error"]
    assert not_tried["uuid"] == ids[2] and not_tried["error"].startswith("Not tried")
    assert ids[1] in not_tried["error"]
    assert box.firewall.saved[ids[2]]["enabled"] == "0"


async def test_the_way_back_does_not_depend_on_the_alert(box) -> None:
    """E208: the open alert was the only record of a page's rule that cut FreeSDN off.
    Somebody resolved it, and the next change went back to the entry that holds that rule:
    FreeSDN stayed out."""
    await _page_cut_off(box)
    (alert,) = await _alerts(box)
    alert.status = "resolved"
    await box.db.commit()

    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert refused.value.status_code == 409
    # The pages cannot take it out: each of their changes loads what waits.
    assert "on the firewall itself or with a staged delete" in str(refused.value.detail)
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)
    assert box.firewall.lets_freesdn_in()

    # The staged delete is a way out, and the last word on it.
    await _apply(box, await _stage(box, RULE, {}, "delete", _blocking(box)))
    await _apply(box, (await _the_load(box)).id)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 2


async def test_the_poll_ends_the_record_of_a_rule_removed_on_the_firewall(box, monkeypatch) -> None:
    """E208: the record of a rule ended with FreeSDN's next change only, however long the rule
    had been gone. The alert stays: an admin saved changes too, which can be what does it, and
    so does the load that can end it (E873)."""
    await _page_cut_off(box)
    gateway = await box.db.get(GatewayConnection, box.id)
    gateway.sync_enabled = True
    await box.db.commit()

    @contextlib.asynccontextmanager
    async def _session() -> AsyncIterator[Any]:
        yield box.db

    async def _read(*_args: Any) -> dict[str, Any]:
        return {"gateways": {}, "critical_sids": []}

    monkeypatch.setattr(firewall_monitor, "CelerySessionLocal", _session)
    monkeypatch.setattr(firewall_monitor, "_read_current", _read)
    await firewall_monitor._poll_firewall_health()
    (alert,) = await _alerts(box)
    assert alert.status == "firing"  # it is still saved there

    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await firewall_monitor._poll_firewall_health()

    (alert,) = await _alerts(box)
    assert alert.status == "firing"
    (rule,) = await _rows(box, "direct.gateway.firewall_rule")
    assert rule.payload["cut_off"]["settled"] == "gone"
    await _the_load(box)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))


async def test_a_removed_rule_leaves_where_to_go_back_to(box) -> None:
    """E208: deleting the page's rule that cut FreeSDN off dropped its record, and with it
    the only configuration known to let FreeSDN in. The staged delete's own is from right
    before it and still holds that rule: somebody else's rule cut FreeSDN off in the next
    load, and the put-back ran the deleted one again."""
    before = box.firewall.newest
    await _page_cut_off(box)
    await _apply(box, await _stage(box, RULE, {}, "delete", _blocking(box)))
    assert [alert.status for alert in await _alerts(box)] == ["firing"]  # an admin saved too
    box.firewall.saved["theirs"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)

    with pytest.raises(HTTPException) as failed:
        await _apply(box, (await _the_load(box)).id)

    assert box.firewall.lets_freesdn_in()
    assert before in str(failed.value.detail)
    # That the deleted rule is gone does not end the alert about this load.
    await settle_from_poll(box.db, box.id, box.firewall.client())
    assert [alert.status for alert in await _alerts(box)] == ["firing"]


async def test_a_page_change_after_the_rule_is_gone_goes_back_to_before_it(box) -> None:
    """E208: the same when somebody removed it on the firewall. FreeSDN's next change went
    back to the newest configuration, which held their own rule that cuts FreeSDN off."""
    await _page_cut_off(box)
    del box.firewall.saved[_blocking(box)]
    box.firewall.saved["theirs"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await settle_from_poll(box.db, box.id, box.firewall.client())
    assert [alert.status for alert in await _alerts(box)] == ["firing"]  # theirs may do it

    with pytest.raises(AdapterError):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert box.firewall.lets_freesdn_in()
    assert box.firewall.saved["theirs"] == BLOCKS  # theirs to take out


async def _without_a_controller(f: Any) -> None:
    await f.db.delete(await f.db.get(Controller, f.id))
    await f.db.commit()


async def _without_a_site(f: Any) -> None:
    await _without_a_controller(f)
    (await f.db.get(GatewayConnection, f.id)).site_id = None
    await f.db.commit()


async def test_a_gateway_that_no_controller_is_paired_with_gets_its_load(box) -> None:
    """E208: only a staged change paired a controller with a gateway, and a staged load needs
    one: a page's rule that cut FreeSDN off had every later change refused, and no load was
    there to clear it."""
    await _without_a_controller(box)
    await _page_cut_off(box)

    load = await _the_load(box)

    assert load.controller_id == box.id and load.site_id == box.site.id
    del box.firewall.saved[_blocking(box)]
    box.firewall.saved["theirs"] = dict(HARMLESS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    assert (await _apply(box, load.id)).status == "applied"
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 2


async def _resolve(
    f: Any, person: CurrentUser | None = None, *, not_saved: bool = False
) -> tuple[Alert, CurrentUser]:
    """A person resolves the one open alert of its kind on the alerts page."""
    (alert,) = [
        alert
        for alert in await _alerts(f)
        if alert.status == "firing" and alert.fingerprint.endswith(":not_saved") == not_saved
    ]
    person = person or await _person(f)
    await alerts_api.resolve_alert(alert.id, None, f.db, person)
    return alert, person


async def _said_on_resolving(f: Any, alert: Alert) -> dict[str, Any]:
    """What the audit entry of a resolved alert says was settled with it."""
    found = await f.db.execute(
        select(AuditLogRecord).where(AuditLogRecord.resource_id == str(alert.id))
    )
    (entry,) = found.scalars()
    return entry.extra_metadata


async def _is_refused(f: Any) -> str:
    """Why a rule from the page is refused; nothing is written then."""
    saved = copy.deepcopy(f.firewall.saved)
    with pytest.raises(HTTPException) as refused:
        await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("pass"))
    assert refused.value.status_code == 409
    assert f.firewall.saved == saved
    return str(refused.value.detail)


@pytest.mark.parametrize("removed", [True, False], ids=["dealt-with", "still-there"])
async def test_a_person_who_resolves_the_alert_settles_what_was_left(box, removed: bool) -> None:
    """E208: a gateway without a site can have no staged load, so what a page's rule left
    behind refused every change of its for good. A person who resolves the alert says it is
    dealt with. When it is not, FreeSDN still goes back to the configuration that let it in."""
    await _without_a_controller(box)
    gateway = await box.db.get(GatewayConnection, box.id)
    gateway.site_id = None
    await box.db.commit()
    await _page_cut_off(box)
    (left_behind,) = await _rows(box, "direct.gateway.firewall_rule")
    assert await _rows(box, LOAD) == []
    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert refused.value.status_code == 409
    if removed:
        box.firewall.saved[_blocking(box)]["enabled"] = "0"
        box.firewall.keep(ADMIN, ADMINS_SAVE)

    alert, person = await _resolve(box)

    if removed:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        assert len(box.firewall.running) == 3
        # That load was kept, with what cut FreeSDN off in it: a restart brings nothing new.
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    else:
        with pytest.raises(AdapterError):
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        assert box.firewall.lets_freesdn_in()
    found = await box.db.execute(
        select(AuditLogRecord).where(AuditLogRecord.resource_id == str(alert.id))
    )
    (entry,) = found.scalars()
    assert str(entry.actor_id) == str(person.id)
    assert str(entry.organization_id) == str(box.org.id)
    assert entry.extra_metadata["changes"] == [str(left_behind.id)]


async def test_a_restart_is_asked_about_after_its_alert_was_resolved(box) -> None:
    """E208: the rule was still saved, and with the alert resolved a restart put it into
    effect unasked. Only the refusals of other changes go with the alert."""
    await _page_cut_off(box)
    await _resolve(box)

    with pytest.raises(AdapterConfirmationRequiredError):
        await box.pages.reboot_live_gateway(box.id, box.org.id)

    assert "/api/core/system/reboot" not in box.firewall.calls
    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert "/api/core/system/reboot" in box.firewall.calls


async def test_an_ipsec_apply_is_asked_about_after_its_alert_was_resolved(box) -> None:
    """E503: refused while the alert was open, an IPsec apply went on once a person had
    resolved it. OPNsense reloads its rules with it, so the rule that cuts FreeSDN off, still
    saved, went live: no question, no guard, and nothing put it back."""
    await _page_cut_off(box)
    await _resolve(box)
    staged = await _stage(box, IPSEC, {})

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    with pytest.raises(HTTPException) as refused:
        await _apply(box, staged, GatewayOpnsenseVpnService)

    assert "direct.gateway.firewall_rule create of " in str(asked.value)
    assert refused.value.status_code == 409
    assert "on the gateway's own page" in str(refused.value.detail)
    assert "/api/ipsec/service/reconfigure" not in box.firewall.calls
    assert box.firewall.lets_freesdn_in()
    await box.pages.apply_live_ipsec_changes(box.id, box.org.id, confirm_cut_off=True)
    assert "/api/ipsec/service/reconfigure" in box.firewall.calls


async def _page_not_put_back(f: Any) -> str:
    """A rule that blocks FreeSDN is switched on on the page, and OPNsense does not put the
    configuration from before that back; somebody then switches its packet filter off."""
    rule = str(uuid4())
    f.firewall.saved[rule] = {**_page_rule("block"), "enabled": "0"}
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    f.firewall.refuses_entry = f.firewall.newest
    with pytest.raises(AdapterError, match="did not put the previous configuration back"):
        await f.pages.toggle_live_firewall_rule(f.id, f.org.id, rule, True)
    assert not f.firewall.lets_freesdn_in()
    f.firewall.filter_on = False
    f.firewall.refuses_entry = None
    return rule


@pytest.mark.parametrize("how", ["ipsec", "staged-ipsec", "restart"])
async def test_what_was_not_put_back_is_asked_about_after_its_alert_was_resolved(
    box, how: str
) -> None:
    """E822: a page's rule that FreeSDN could not put back had no mark. With its alert
    resolved, and FreeSDN let in at the console with the packet filter off, an IPsec apply
    reloaded the rules unasked and cut it off again, and so did a restart."""
    await _page_not_put_back(box)
    await _resolve(box)
    staged = await _stage(box, IPSEC, {})
    held = "direct.gateway.firewall_rule update of "

    if how == "staged-ipsec":
        with pytest.raises(HTTPException) as refused:
            await _apply(box, staged, GatewayOpnsenseVpnService)
        assert refused.value.status_code == 409 and held in str(refused.value.detail)
    else:
        page = box.pages
        send = page.reboot_live_gateway if how == "restart" else page.apply_live_ipsec_changes
        with pytest.raises(AdapterConfirmationRequiredError) as asked:
            await send(box.id, box.org.id)
        assert held in str(asked.value)

    assert box.firewall.lets_freesdn_in()
    assert not {"/api/ipsec/service/reconfigure", "/api/core/system/reboot"}.intersection(
        box.firewall.calls
    )


@pytest.mark.parametrize("kind", ["page", "staged"])
async def test_a_put_back_that_leaves_freesdn_out_stays_a_question(box, kind: str) -> None:
    """The entry from before FreeSDN's change can hold somebody else's saved rule that cuts
    FreeSDN off. FreeSDN's own is off the firewall then, which counted as dealt with: with
    the packet filter off, an IPsec apply and a restart went out unasked."""
    box.firewall.saved["theirs"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    if kind == "page":
        with pytest.raises(AdapterError, match="still cannot reach"):
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    else:
        await _staged_rule(box, HARMLESS)
        with pytest.raises(HTTPException, match="still cannot reach"):
            await _apply(box, (await _the_load(box)).id)
    box.firewall.filter_on = False

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert [alert.status for alert in await _alerts(box)] == ["firing"]
    with pytest.raises(HTTPException):
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    with pytest.raises(AdapterConfirmationRequiredError):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert box.firewall.lets_freesdn_in()

    # Dealt with, and said so.
    del box.firewall.saved["theirs"]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.filter_on = True
    box.firewall.load_rules()
    await _resolve(box)
    if kind == "staged":
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)


@pytest.mark.parametrize("kind", ["page", "staged"])
async def test_a_rule_made_again_and_still_wrong_stays_a_question(box, kind: str) -> None:
    """After a rule that was not put back, a person deletes it on the firewall and makes it
    again, still wrong, under a new id, and resolves the alert. The next load finds that out
    and puts the previous rules back. The record named the old rule, which is gone, and ended
    by itself. Until the alert is resolved no load is made (E876)."""
    box.firewall.refuses_entry = box.firewall.newest
    if kind == "page":
        with pytest.raises(AdapterError):
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    else:
        await _staged_rule(box, BLOCKS)
        with pytest.raises(HTTPException):
            await _apply(box, (await _the_load(box)).id)
    box.firewall.refuses_entry, box.firewall.filter_on = None, False
    del box.firewall.saved[_blocking(box)]
    box.firewall.saved["again"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    with pytest.raises(HTTPException):
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    with pytest.raises(HTTPException, match="Nothing was written or loaded"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    assert box.firewall.lets_freesdn_in() and not box.firewall.filter_on
    await _resolve(box)
    with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    assert box.firewall.lets_freesdn_in() and "again" in box.firewall.saved

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert len(await _firing(box)) == 1
    with pytest.raises(HTTPException):
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    with pytest.raises(AdapterConfirmationRequiredError):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert box.firewall.lets_freesdn_in()


async def _unknown_cuts_off(f: Any, load_of: str = "the-api") -> None:
    """An admin saves a rule that blocks FreeSDN and does not apply it, and a load runs that
    no change of FreeSDN's waits for: one staged through the API, or FreeSDN's own for a rule
    that runs already, as somebody pressed Apply on the firewall. The configuration it goes
    back to holds that rule too. Somebody then switches the packet filter off."""
    if load_of == "the-api":
        load = await _stage(f, LOAD, {})
    else:
        await _staged_rule(f, HARMLESS)
        load = (await _the_load(f)).id
        f.firewall.load_rules()
    _admin_blocks(f)()
    if load_of == "freesdn":
        with pytest.raises(AdapterConfirmationRequiredError):  # what somebody saved since
            await _press_apply(f, load)
    with pytest.raises(HTTPException, match="still cannot reach"):
        await _press_apply(f, load, confirmed=True)
    assert not f.firewall.lets_freesdn_in()
    f.firewall.filter_on = False


async def _own_change_cuts_off_too(f: Any, removed: str) -> None:
    """A harmless rule of FreeSDN's, an admin's saved rule that blocks FreeSDN, and the load of
    both: the previous rules run again, and FreeSDN's is the one it names. That is removed."""
    if removed == "a-page-rule":
        f.firewall.after_saving = _admin_blocks(f)
        with pytest.raises(AdapterError):
            await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("pass"))
    else:
        await _staged_rule(f, HARMLESS)
        _admin_blocks(f)()
        load = (await _the_load(f)).id
        with pytest.raises(AdapterConfirmationRequiredError):
            await _press_apply(f, load)
        with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
            await _press_apply(f, load)
    assert f.firewall.lets_freesdn_in()
    (own,) = [item for item in f.firewall.saved if item != _THEIRS]
    if removed == "by-a-staged-delete":
        await _apply(f, await _stage(f, RULE, {}, "delete", own))
    else:
        del f.firewall.saved[own]
        f.firewall.keep(ADMIN, ADMINS_SAVE)
    assert list(f.firewall.saved) == [_THEIRS]


_THEIRS = "0f6e3a52-8d8a-4a8e-9a0e-5d2f0a7c1b11"


def _admin_blocks(f: Any) -> Callable[[], None]:
    def _saves() -> None:
        f.firewall.saved[_THEIRS] = dict(BLOCKS)
        f.firewall.keep(ADMIN, ADMINS_SAVE)

    return _saves


async def _admin_corrects_it(f: Any) -> None:
    f.firewall.saved[_THEIRS]["action"] = "pass"
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    f.firewall.load_rules()


_RESTARTS = ["restart", "halt", "update", "staged-restart", "the-network-page", "a-bulk-job"]
_SERVICES = ["ipsec", "staged-ipsec", "a-tunnel", "a-distribution"]


async def _asked(f: Any, door: str, monkeypatch: pytest.MonkeyPatch) -> str | None:
    """Why something that starts what is saved is not done from there; None when it is."""
    pages, sent = f.pages, len(f.firewall.calls)

    def _adapter(*_args: Any, **_kwargs: Any) -> Any:
        return adapter_registry.create_adapter()

    async def _dnsmasq(_client: Any) -> dict[str, bool]:
        return {"kea_on": False, "dnsmasq_on": True}

    why: str | None = None
    try:
        if door in ("the-network-page", "a-bulk-job"):
            monkeypatch.setattr(device_control, "build_adapter_for_controller", _adapter)
            monkeypatch.setattr(bulk_operations, "_adapter_for_device", _adapter)
            why = await _restart_from(f, door)
        elif door == "a-tunnel":
            side = await f.db.get(Controller, f.id)
            tunnel: Any = SimpleNamespace(config_a={"vpn_type": "wireguard"})
            orchestration = VPNOrchestrationService(f.db)
            why = await orchestration._rules_wait_there(tunnel, None, side, _adapter())
        elif door == "a-distribution":
            monkeypatch.setattr(OPNsenseClient, "dhcp_servers_26", _dnsmasq)
            gateway = await f.db.get(GatewayConnection, f.id)
            step = DistributionService(f.db)._rules_wait(gateway, "create_dhcp_scope", True)
            why = await step
        elif door == "staged-restart":
            await _press_apply(f, await _stage(f, REBOOT, {}), confirmed=True)
        elif door == "staged-ipsec":
            await _apply(f, await _stage(f, IPSEC, {}), GatewayOpnsenseVpnService)
        else:
            send = {
                "restart": pages.reboot_live_gateway,
                "halt": pages.halt_live_gateway,
                "update": pages.firmware_update,
                "ipsec": pages.apply_live_ipsec_changes,
            }
            await send[door](f.id, f.org.id)
    except AdapterConfirmationRequiredError as asked:
        why = str(asked)
    except HTTPException as refused:
        assert refused.status_code == 409
        why = str(refused.detail)
    started = {
        "/api/ipsec/service/reconfigure",
        "/api/core/system/reboot",
        "/api/core/system/halt",
        "/api/core/firmware/update",
    }.intersection(f.firewall.calls[sent:])
    assert why is None or not started
    return why


async def _firing(f: Any) -> list[Alert]:
    return [alert for alert in await _alerts(f) if alert.status == "firing"]


@pytest.mark.parametrize("door", [*_RESTARTS, *_SERVICES])
@pytest.mark.parametrize("load_of", ["the-api", "freesdn"])
async def test_a_change_freesdn_does_not_know_is_asked_about(
    box, monkeypatch, load_of: str, door: str
) -> None:
    """E869: somebody else's saved rule cut FreeSDN off with a load that none of FreeSDN's
    changes waited for, so none was marked. The next health poll closed the alert, and a
    restart or another service's apply started that rule unasked, from every page."""
    await _unknown_cuts_off(box, load_of)

    await settle_from_poll(box.db, box.id, box.firewall.client())

    (alert,) = await _firing(box)
    ends = (
        "nce that is gone, which FreeSDN cannot see, a person who may change the firewall resolves"
    )
    assert ends in alert.message
    # Bookkeeping of the server: the reply is as it was.
    assert not any(
        key.startswith("_") for key in AlertResponse.model_validate(alert).extra_metadata
    )
    why = await _asked(box, door, monkeypatch)
    assert why is not None and box.firewall.lets_freesdn_in()
    assert "a saved change FreeSDN does not know, found by the load of " in why
    assert ends in why
    # Still so in what a tunnel keeps of an error.
    assert "resolves the alert" in why[:500] or door != "a-tunnel"


@pytest.mark.parametrize(
    ("removed", "door"),
    [
        *[("on-the-firewall", door) for door in ("restart", "halt", "update", "staged-restart")],
        *[("by-a-staged-delete", door) for door in ("restart", "halt", "update", "a-bulk-job")],
        *[("a-page-rule", door) for door in ("restart", "halt", "update", *_SERVICES)],
    ],
)
async def test_that_freesdns_own_change_is_gone_ends_no_question_about_others(
    box, monkeypatch, removed: str, door: str
) -> None:
    """E873: with somebody else's changes saved too, a load that cut FreeSDN off marked its
    own change, the only one it knows. The operator removed that, the next poll closed the
    alert, and a restart started the rule that did it, still saved, unasked."""
    await _own_change_cuts_off_too(box, removed)

    await settle_from_poll(box.db, box.id, box.firewall.client())

    (alert,) = await _firing(box)
    assert "removing FreeSDN's own does not have to be enough" in alert.message
    why = await _asked(box, door, monkeypatch)
    assert why is not None and box.firewall.lets_freesdn_in()
    assert "perhaps a saved change FreeSDN does not know, found by the load of " in why
    assert "removing FreeSDN's own does not have to be enough" in why


@pytest.mark.parametrize(
    ("whose", "by"),
    [
        ("unknown", "a-person"),
        ("with-freesdns-own", "a-person"),
        ("with-freesdns-own", "the-staged-load"),
        ("with-freesdns-own", "an-alias-change"),
    ],
)
async def test_what_ends_the_question_about_a_change_freesdn_does_not_know(
    box, monkeypatch, whose: str, by: str
) -> None:
    """E869, E873: corrected on the firewall and applied there, that change is asked about
    until a person who may says so, or, where FreeSDN got in again by itself, a load of all
    that is saved was kept. FreeSDN's own staged load is one, so the poll leaves it under
    Pending changes."""
    if whose == "unknown":
        await _unknown_cuts_off(box)
    else:
        await _own_change_cuts_off_too(box, "a-page-rule")
    await _admin_corrects_it(box)
    await settle_from_poll(box.db, box.id, box.firewall.client())
    assert await _asked(box, "restart", monkeypatch) is not None

    if by == "a-person":
        await _resolve(box)
    elif by == "an-alias-change":
        hosts = {"name": "hosts", "type": "host", "content": ["192.0.2.9"]}
        await box.pages.create_live_alias(box.id, box.org.id, hosts)
    else:
        load = await _the_load(box)
        assert "The last load cut FreeSDN off" in load.notes
        await _press_apply(box, load.id, confirmed=True)

    assert await _firing(box) == []
    await settle_from_poll(box.db, box.id, box.firewall.client())
    if by != "a-person":
        assert await _rows(box, LOAD, status="pending") == []
    for door in ("restart", "ipsec", "staged-ipsec"):
        assert await _asked(box, door, monkeypatch) is None, door
    assert await _firing(box) == []


async def test_a_kept_load_of_the_rules_alone_ends_no_question_about_an_unknown_change(
    box, monkeypatch
) -> None:
    """E873: that change can be an alias. A rule from the page loads without the alias tables,
    and a restart fills them."""
    await _own_change_cuts_off_too(box, "a-page-rule")
    await _admin_corrects_it(box)

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert len(await _firing(box)) == 1
    assert await _asked(box, "restart", monkeypatch) is not None


@pytest.mark.parametrize(
    ("who", "site"),
    [
        ("a-rule-or-plugin", True),
        ("without-the-permission", True),
        ("read-only-at-the-site", True),
        ("a-rule-or-plugin", False),
        ("without-the-permission", False),
    ],
)
async def test_who_may_not_settle_it_does_not_end_that_question(
    box, monkeypatch, who: str, site: bool
) -> None:
    """E869: for this one the alert is the only record. Resolved by an automation, a plugin or
    somebody who may change nothing on the firewall, it goes on being asked about, and the
    alert is opened again: a person who may ends it there, without a site as well."""
    await load_cut_off(
        box.db, box.id, firewall_service.FILTER_HISTORY, "LOAD_NOT_PUT_BACK", "It cut off.", []
    )
    if not site:
        await _without_a_controller(box)
        (await box.db.get(GatewayConnection, box.id)).site_id = None
        await box.db.commit()
    (alert,) = await _firing(box)
    if who == "a-rule-or-plugin":
        await AlertRuleService(box.db).resolve_alert(alert.id, None, note="by a rule")
        await box.db.commit()
    elif who == "without-the-permission":
        await _resolve(box, await _person(box, ("alert:update",)))
    else:
        reads = {"accessible_site_ids": {box.site.id}, "site_access_levels": {box.site.id: "read"}}
        await _resolve(box, await _person(box, ("alert:update", "firewall:write"), **reads))
    assert await _firing(box) == []

    assert await _asked(box, "restart", monkeypatch) is not None
    assert await _asked(box, "ipsec", monkeypatch) is not None

    (again,) = await _firing(box)
    assert (again.message, again.severity) == (alert.message, "critical")
    assert again.occurrence_count == 1
    await _resolve(box)
    for door in ("restart", "ipsec"):
        assert await _asked(box, door, monkeypatch) is None
    assert await _firing(box) == []


async def test_a_staged_restart_is_asked_about_once_with_its_alert_opened_again(
    box, monkeypatch
) -> None:
    """E869: an automation that resolves alerts must not make each Apply of a restart a first
    one: what its note named is still what it starts."""
    await _unknown_cuts_off(box)
    restart = await _stage(box, REBOOT, {})
    for alert in await _firing(box):
        await AlertRuleService(box.db).resolve_alert(alert.id, None, note="by a rule")
    await box.db.commit()

    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, restart, confirmed=True)

    for alert in await _firing(box):
        await AlertRuleService(box.db).resolve_alert(alert.id, None, note="by a rule")
    await box.db.commit()
    assert (await _press_apply(box, restart, confirmed=True)).status == "applied"


@pytest.mark.parametrize("how", ["saved-after-the-look", "the-pages-row-was-not-written"])
async def test_the_other_ways_to_an_alert_without_a_record(box, monkeypatch, how: str) -> None:
    """E869: the same alert with nothing marked, by two other ways. An admin's save falls
    between FreeSDN's look at what waits and the load, and the previous rules run again; or
    the page's change has no row to keep the record in."""
    if how == "saved-after-the-look":
        look = GatewayOpnsenseFirewallService._newest_with_none_waiting

        async def _then_saved(self: Any, controller_id: UUID, client: Any) -> Any:
            found = await look(self, controller_id, client)
            _admin_blocks(box)()
            return found

        monkeypatch.setattr(
            GatewayOpnsenseFirewallService, "_newest_with_none_waiting", _then_saved
        )
        load = await _stage(box, LOAD, {})
        with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
            await _press_apply(box, load, confirmed=True)
    else:
        monkeypatch.setattr(firewall_service, "_page_change", lambda *_args: None)
        await _page_not_put_back(box)

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert len(await _firing(box)) == 1
    for door in ("restart", "ipsec", "staged-ipsec"):
        assert await _asked(box, door, monkeypatch) is not None, door
    assert box.firewall.lets_freesdn_in()


async def _out_until_the_timer(f: Any, by: str) -> None:
    """OPNsense up to 26.1: a harmless rule after an admin's saved one that blocks FreeSDN.
    FreeSDN is out, and what the timer puts back holds the admin's rule too. Somebody then
    switches the packet filter off."""
    f.firewall.has_timer = True
    f.firewall.loses_the_answer = by.endswith("-without-an-answer")
    if by.endswith("-a-server-error"):
        f.firewall.answers_the_load = httpx.Response(500, json={"status": "error"})
    unclear = by.endswith(("-without-an-answer", "-a-server-error"))
    said = "does not know whether they run" if unclear else "would lock it out"
    _admin_blocks(f)()
    if by.startswith("the-page"):
        with pytest.raises(AdapterError, match=said) as refused:
            await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("pass"))
        assert isinstance(refused.value, AdapterOutcomeUnknownError) == unclear
    else:
        await _staged_rule(f, HARMLESS)
        with pytest.raises(HTTPException, match=said):
            await _press_apply(f, (await _the_load(f)).id, confirmed=True)
    f.firewall.loses_the_answer, f.firewall.answers_the_load = False, None
    f.firewall.timer_ends()
    assert list(f.firewall.saved) == [_THEIRS] and not f.firewall.lets_freesdn_in()
    f.firewall.filter_on = False


@pytest.mark.parametrize(
    ("by", "door"),
    [
        *[("the-page", door) for door in ("restart", *_SERVICES)],
        *[("the-page-without-an-answer", door) for door in ("restart", "ipsec", "staged-ipsec")],
        ("a-staged-rule-without-an-answer", "restart"),
        *[("the-page-a-server-error", door) for door in ("restart", "ipsec")],
        ("a-staged-rule-a-server-error", "restart"),
        ("a-staged-rule", "restart"),
        ("a-staged-rule", "a-bulk-job"),
    ],
)
async def test_what_opnsenses_timer_puts_back_is_asked_about(
    box, monkeypatch, by: str, door: str
) -> None:
    """E875: OPNsense up to 26.1 takes FreeSDN's rules out by itself after a load that cut it
    off, and leaves an admin's saved rule in. FreeSDN stayed out, no alert said so, and once
    it was let in a restart or another service's apply started that rule unasked."""
    await _out_until_the_timer(box, by)

    await settle_from_poll(box.db, box.id, box.firewall.client())

    (alert,) = await _firing(box)
    assert "when FreeSDN is in again without anybody's help, nothing else is wrong" in alert.message
    why = await _asked(box, door, monkeypatch)
    assert why is not None and box.firewall.lets_freesdn_in()
    assert "a person who may change the firewall resolves the alert about it" in why


@pytest.mark.parametrize("by", ["the-page", "a-staged-rule", "the-page-without-an-answer"])
async def test_a_person_ends_the_question_after_opnsenses_timer(box, monkeypatch, by: str) -> None:
    """E875: FreeSDN cannot see whether what the timer put back lets it in."""
    await _out_until_the_timer(box, by)
    await _admin_corrects_it(box)
    assert await _asked(box, "restart", monkeypatch) is not None

    await _resolve(box)

    assert await _asked(box, "restart", monkeypatch) is None
    await _press_apply(box, await _stage(box, LOAD, {}), confirmed=True)
    assert await _firing(box) == []


# Changes that go through the guard, and that FreeSDN made none of its own before.
_LOADS = ["a-page-rule", "an-alias", "a-nat-rule", "a-bulk-change", "a-staged-load"]


async def _load_from(f: Any, door: str) -> Any:
    """Make a change that loads what is saved, from there."""
    pages = f.pages
    if door == "a-page-rule":
        return await pages.push_firewall_rule(f.id, f.org.id, _page_rule("pass"))
    if door == "an-alias":
        hosts = {"name": "hosts", "type": "host", "content": ["192.0.2.9"]}
        return await pages.create_live_alias(f.id, f.org.id, hosts)
    if door == "a-nat-rule":
        nat = {"interface": "wan", "source_net": "192.0.2.0/24", "target": "wanip"}
        return await pages.create_live_source_nat_rule(f.id, f.org.id, nat)
    if door == "a-bulk-change":
        return await pages.bulk_rule_operation(f.id, f.org.id, "enable", [_THEIRS])
    return await _press_apply(f, await _stage(f, LOAD, {}), confirmed=True)


@pytest.mark.parametrize("door", _LOADS)
@pytest.mark.parametrize(
    "out",
    [
        "a-bare-load",
        "a-page-rule",
        "the-page",
        "the-page-without-an-answer",
        "a-staged-rule-without-an-answer",
        "the-page-a-server-error",
        "a-staged-rule-a-server-error",
    ],
)
async def test_no_load_goes_out_after_one_that_freesdn_did_not_get_in_again_from(
    box, out: str, door: str
) -> None:
    """E876: these go through the guard, which puts back the same configuration with the same
    saved rule in it. Let in at the console, FreeSDN put itself out again with the next rule
    or load, unasked. It is refused with nothing written, until a person resolves the alert."""
    if out == "a-bare-load":
        await _unknown_cuts_off(box)
    elif out == "a-page-rule":
        _admin_blocks(box)()
        with pytest.raises(AdapterError, match="still cannot reach"):
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        box.firewall.filter_on = False
    else:
        await _out_until_the_timer(box, out)
    await settle_from_poll(box.db, box.id, box.firewall.client())
    saves = len(box.firewall.history)

    with pytest.raises(HTTPException) as refused:
        await _load_from(box, door)

    assert refused.value.status_code == 409
    said = str(refused.value.detail)
    assert said.index("in the OPNsense GUI") < said.index("resolves the alert about it")
    by_itself = "If FreeSDN was in again without anybody's help, nothing else is wrong"
    assert (by_itself in said) == out.startswith(("the-page", "a-staged-rule"))
    after = (
        "apply the load under Pending changes" if door == "a-staged-load" else "make this change"
    )
    assert said.index("resolves the alert about it") < said.index(f"After that, {after} again.")
    assert box.firewall.lets_freesdn_in() and len(box.firewall.history) == saves
    assert len(await _rows(box, LOAD, status="pending")) == (door == "a-staged-load")
    # Removed there, and said so by a person.
    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await _resolve(box)
    if door == "a-staged-load":
        (load,) = await _rows(box, LOAD, status="pending")
        await _press_apply(box, load.id, confirmed=True)
    else:
        if out.startswith("a-staged-rule"):
            # The staged rule still waits, and the admin saved since: its load goes first.
            with pytest.raises(HTTPException, match="waiting to be loaded"):
                await _load_from(box, door)
            await _press_apply(box, (await _the_load(box)).id, confirmed=True)
        await _load_from(box, door)
    assert box.firewall.filter_on and box.firewall.lets_freesdn_in()
    assert await _firing(box) == []


async def test_a_gateway_without_a_site_gets_its_own_blocking_rule_deleted(box) -> None:
    """E876, E850: no staged load and no site, so the alert is the one way on. A person
    resolves it, and the page deletes FreeSDN's own rule that cut it off."""
    await _without_a_controller(box)
    (await box.db.get(GatewayConnection, box.id)).site_id = None
    await box.db.commit()
    box.firewall.refuses_entry = box.firewall.newest
    with pytest.raises(AdapterError, match="did not put the previous configuration back"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    box.firewall.refuses_entry, box.firewall.filter_on = None, False
    rule = _blocking(box)
    with pytest.raises(HTTPException) as refused:
        await box.pages.delete_vendor_rule(box.id, box.org.id, rule)
    assert refused.value.status_code == 409 and rule in box.firewall.saved

    await _resolve(box)

    await box.pages.delete_vendor_rule(box.id, box.org.id, rule)
    assert rule not in box.firewall.saved
    assert box.firewall.filter_on and box.firewall.lets_freesdn_in()
    assert await _firing(box) == []


async def test_freesdns_own_staged_load_works_again_once_a_person_resolved_the_alert(box) -> None:
    """E876: refused, also when it is confirmed, it stays under Pending changes for then."""
    await _staged_rule(box, HARMLESS)
    _admin_blocks(box)()
    with pytest.raises(HTTPException, match="did not put the previous configuration back"):
        box.firewall.refuses_entry = box.firewall.history[0][0]
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    box.firewall.refuses_entry, box.firewall.filter_on = None, False
    await _staged_rule(box, {**HARMLESS, "description": "another"})
    load = await _the_load(box)

    with pytest.raises(HTTPException) as refused:
        await _press_apply(box, load.id, confirmed=True)

    assert refused.value.status_code == 409 and box.firewall.lets_freesdn_in()
    assert (await _the_load(box)).id == load.id
    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await _resolve(box)
    assert (await _press_apply(box, load.id, confirmed=True)).status == "applied"
    assert len(box.firewall.running) == 3 and box.firewall.filter_on
    await box.pages.reboot_live_gateway(box.id, box.org.id)


@pytest.mark.parametrize("who", ["a-person-who-may", "without-the-permission"])
async def test_a_person_settles_an_alert_that_a_rule_resolved_first(box, who: str) -> None:
    """E876: a rule that resolves each alert at once left a person none to resolve, and the
    gateway's rule pages were refused for good."""
    await _unknown_cuts_off(box)
    await _admin_corrects_it(box)
    (alert,) = await _firing(box)
    await AlertRuleService(box.db).resolve_alert(alert.id, None, note="by a rule")
    await box.db.commit()
    may = who == "a-person-who-may"
    person = await _person(box, ("alert:update", *(("firewall:write",) if may else ())))

    answer = await alerts_api.resolve_alert(alert.id, None, box.db, person)

    assert answer.status == "resolved"
    assert ("firewall:write" in (await _said_on_resolving(box, alert))["settled"]) != may
    if may:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        with pytest.raises(HTTPException) as over:
            await alerts_api.resolve_alert(alert.id, None, box.db, person)
        assert over.value.status_code == 400
    else:
        with pytest.raises(HTTPException) as refused:
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        assert refused.value.status_code == 409


async def test_what_the_alert_records_outlives_its_announcements(box, monkeypatch) -> None:
    """E869: the alert engine keeps its own notes beside it, and rewrites them when it
    announces an alert and when one is resolved."""
    history = firewall_service.FILTER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_NOT_PUT_BACK", "It cut off.", [])
    alerts = AlertRuleService(box.db)

    async def _publish(*_args: Any, **_kwargs: Any) -> bool:
        return True

    bus = SimpleNamespace(publish=_publish)
    monkeypatch.setattr("app.services.alert_rules.get_event_bus", lambda: bus)

    await alerts.deliver_pending_announcements()

    await box.db.refresh(box.org)
    (alert,) = await _firing(box)
    assert "_fired_announce_after" not in alert.extra_metadata
    alert_id = alert.id
    assert await _asked(box, "restart", monkeypatch) is not None
    await alerts.resolve_alert(alert_id, None, note="by a rule")
    await box.db.commit()
    await alerts.deliver_resolutions()
    await alerts.deliver_pending_announcements()
    await box.db.refresh(box.org)
    assert await _firing(box) == []
    assert await _asked(box, "restart", monkeypatch) is not None


async def test_a_clean_put_back_ends_no_question_about_an_unknown_change(box, monkeypatch) -> None:
    """E873: FreeSDN's next rule cut it off by itself and was put back. That says nothing
    about the change somebody else saved before."""
    history = firewall_service.FILTER_HISTORY
    rule = await _staged_rule(box, BLOCKS)
    await load_cut_off(box.db, box.id, history, "LOAD_RUNS_PREVIOUS", "It cut off.", [rule])

    with pytest.raises(HTTPException, match="put the configuration from before the change back"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    assert len(await _firing(box)) == 1 and box.firewall.lets_freesdn_in()
    assert await _asked(box, "restart", monkeypatch) is not None


async def test_a_change_that_failed_before_its_load_raises_no_alert_again(box) -> None:
    """E875: that the timer decides was said on the connection until its next load. A change
    that OPNsense refused to save counted as another lockout."""
    client = SimpleNamespace(left_to_the_timer=True)
    adapter = SimpleNamespace(client=client, staged_restore_to=None)
    out = AdapterResult.fail("would lock it out", error_code="LOAD_ROLLS_BACK")
    refused = AdapterResult.fail("not saved", error_code="VALIDATION")

    for result in (out, refused):
        await firewall_service.settle_direct_load(box.db, box.id, "firewall_rule", adapter, result)

    (alert,) = await _firing(box)
    assert alert.occurrence_count == 1 and alert.details["outcome"] == "LOAD_ROLLS_BACK"


async def test_any_of_a_boxes_records_says_that_freesdn_stayed_out(box) -> None:
    """E876: the box is there under two records, and the alert fired last is not the one from
    which FreeSDN did not get in again."""
    history = firewall_service.FILTER_HISTORY
    other = GatewayConnection(
        org_id=box.org.id,
        site_id=box.site.id,
        name="edge again",
        vendor="opnsense",
        host="192.0.2.1",
        port=443,
        verify_ssl=True,
        credentials=encrypt_dict({"api_key": "k", "api_secret": "s"}),
        settings={},
        sync_enabled=False,
    )
    box.db.add(other)
    await box.db.commit()
    await load_cut_off(box.db, box.id, history, "LOAD_NOT_PUT_BACK", "It cut off.", [])
    (first,) = await _firing(box)
    later = Alert(
        organization_id=first.organization_id,
        rule_id=first.rule_id,
        severity="critical",
        title="the other record's",
        message="It ran the previous rules again.",
        details={**first.details, "outcome": "LOAD_RUNS_PREVIOUS"},
        fingerprint=first.fingerprint.replace(str(box.id), str(other.id)),
        source=first.source,
        fired_at=first.fired_at + timedelta(minutes=1),
        last_occurrence_at=first.fired_at + timedelta(minutes=1),
        extra_metadata=dict(first.extra_metadata),
    )
    box.db.add(later)
    await box.db.commit()

    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert "Remove what cuts FreeSDN off in the OPNsense GUI" in str(refused.value.detail)


@pytest.mark.parametrize("resolved", [False, True], ids=["open", "resolved-by-a-rule"])
async def test_a_load_that_ran_the_previous_rules_again_stops_no_other(box, resolved: bool) -> None:
    """E876: the way back is known to let FreeSDN in then."""
    await _own_change_cuts_off_too(box, "a-page-rule")
    if resolved:
        (alert,) = await _firing(box)
        await AlertRuleService(box.db).resolve_alert(alert.id, None, note="by a rule")
        await box.db.commit()

    with pytest.raises(AdapterError, match="FreeSDN loaded the previous rules"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert box.firewall.lets_freesdn_in()


# Every way from FreeSDN to a load with a way back; those of a gateway without a site first.
_WITHOUT_A_SITE = ["a-page-rule", "an-alias"]
_GUARDED = [
    *_WITHOUT_A_SITE,
    "a-staged-load",
    "a-staged-nat-load",
    "freesdns-own-load",
    "a-distribution",
]


async def _distributed_alias(f: Any) -> None:
    """The alias step of a distribution to this gateway."""
    params = {"name": "vlan_20", "type": "network", "members": ["192.0.2.0/28"]}
    step = {"tier": 1, "device_id": str(f.id), "action": "create_alias", "params": params}
    run = DistributionRecord(
        organization_id=f.org.id,
        site_id=f.site.id,
        resource_type="vlan",
        resource_id=uuid4(),
        action="create",
        plan={"steps": [step]},
    )
    f.db.add(run)
    await f.db.flush()
    await DistributionService(f.db)._execute_plan(run, None, [], None)
    if run.status != DistributionStatus.COMPLETED:
        raise HTTPException(409, detail=run.error_message)


async def _ready(f: Any, door: str) -> Callable[[], Awaitable[Any]]:
    """What makes the load from there, each time it is called."""
    if door == "a-distribution":
        return lambda: _distributed_alias(f)
    if door in _WITHOUT_A_SITE:
        return lambda: _load_from(f, door)
    if door != "a-staged-load":  # 26.7 runs a source NAT load only with a write that waits
        await _staged_rule(f, {**HARMLESS, "description": "the next"})
    if door == "freesdns-own-load":
        load = (await _the_load(f)).id
    else:
        load = await _stage(f, LOAD if door == "a-staged-load" else NAT_LOAD, {})
    return lambda: _press_apply(f, load, confirmed=True)


def _loads(f: Any, since: int) -> list[str]:
    paths = ("/filter/apply", "/alias/reconfigure", "/d_nat/apply")
    return [call for call in f.firewall.calls[since:] if any(path in call for path in paths)]


async def _refused_until_a_person_resolves(f: Any, door: str, *, not_saved: bool) -> None:
    """From there nothing is written or loaded now. It is once what cuts FreeSDN off is undone
    on the firewall and a person said so on the alert, as the refusal says."""
    make = await _ready(f, door)
    saves, sent = len(f.firewall.history), len(f.firewall.calls)

    with pytest.raises(HTTPException) as refused:
        await make()

    assert refused.value.status_code == 409 and f.firewall.lets_freesdn_in()
    assert len(f.firewall.history) == saves
    assert not _loads(f, sent)
    said = str(refused.value.detail)
    assert "what FreeSDN would put back now can hold what did that" in said
    assert said.index("in the OPNsense GUI") < said.index("resolves the alert about it")
    f.firewall.saved[_THEIRS]["action"] = "pass"
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    await _resolve(f, not_saved=not_saved)
    await make()
    assert _loads(f, sent) and f.firewall.lets_freesdn_in()
    assert await _firing(f) == []


async def _the_entry_is_restored(f: Any, how: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """An admin's saved rule cuts FreeSDN off with a load, and OPNsense does not save the newest
    configuration again. What FreeSDN could go back to is used up: its next load is kept, or
    nothing of its own was part of that one. The operator restores the entry the alert names,
    and has not undone that rule in it yet."""

    def _saves() -> None:
        _admin_blocks(f)()
        f.firewall.refuses_entry = f.firewall.newest

    lost = pytest.raises((HTTPException, AdapterError), match="FreeSDN could not put them back")
    if how == "the-page-kept-no-record":
        f.firewall.after_saving = _saves
        with monkeypatch.context() as patched, lost:
            patched.setattr(firewall_service, "_page_change", lambda *_args: None)
            await _load_from(f, "an-alias")
    elif how == "its-own-load-is-kept":
        await _staged_rule(f, HARMLESS)
        _saves()
        with lost:
            await _press_apply(f, (await _the_load(f)).id, confirmed=True)
    else:
        look = GatewayOpnsenseFirewallService._newest_with_none_waiting

        async def _then_saved(self: Any, controller_id: UUID, client: Any) -> Any:
            found = await look(self, controller_id, client)
            _saves()
            return found

        with monkeypatch.context() as patched, lost:
            patched.setattr(
                GatewayOpnsenseFirewallService, "_newest_with_none_waiting", _then_saved
            )
            await _press_apply(f, await _stage(f, LOAD, {}), confirmed=True)
    entry, f.firewall.refuses_entry = f.firewall.refuses_entry, None
    if how == "its-own-load-is-kept":
        await _press_apply(f, (await _the_load(f)).id, confirmed=True)
    assert _THEIRS not in f.firewall.running and f.firewall.lets_freesdn_in()
    f.firewall.saved = next(copy.deepcopy(e[3]) for e in f.firewall.history if e[0] == entry)
    assert _THEIRS in f.firewall.saved
    f.firewall.keep(ADMIN, f"/api/core/backup/revert_backup/{entry} made changes")


@pytest.mark.parametrize(
    ("how", "has_timer", "door"),
    [
        *[("its-own-load-is-kept", timer, door) for timer in (True, False) for door in _GUARDED],
        # Up to 26.1 the timer takes such a load back: another outcome (E875).
        *[("nothing-of-its-own", False, door) for door in _GUARDED],
        *[
            ("the-page-kept-no-record", timer, door)
            for timer in (True, False)
            for door in _WITHOUT_A_SITE
        ],
    ],
)
async def test_no_load_goes_out_with_the_entry_to_restore_back(
    box, monkeypatch, how: str, has_timer: bool, door: str
) -> None:
    """E935: that entry holds the change that cut FreeSDN off, and the next load would go back
    to it: FreeSDN put itself out for good, unasked. No alert said that this was still open
    once the change of its own had been loaded."""
    box.firewall.has_timer = has_timer
    if how == "the-page-kept-no-record":
        await _without_a_site(box)
    await _the_entry_is_restored(box, how, monkeypatch)

    await _refused_until_a_person_resolves(box, door, not_saved=True)


async def _an_alias_cuts_off(f: Any) -> None:
    """An admin's saved alias cuts FreeSDN off with FreeSDN's own load for a rule of its own,
    and the previous rules run again."""
    await _staged_rule(f, HARMLESS)
    f.firewall.saved[_THEIRS] = {**BLOCKS, "table": True}
    f.firewall.keep(ADMIN, "/firewall_aliases_edit.php made changes")
    with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
        await _press_apply(f, (await _the_load(f)).id, confirmed=True)
    assert f.firewall.lets_freesdn_in()


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize("door", _GUARDED)
async def test_no_load_goes_out_once_the_way_back_was_loaded(
    box, has_timer: bool, door: str
) -> None:
    """E935: a source NAT load fills no table, so it is kept after that, and FreeSDN's rule
    waits no more: the entry from before it was the way back. The load that the question named
    as a way to end it then went back to the configuration with that alias in it, and FreeSDN
    stayed out."""
    box.firewall.has_timer = has_timer
    await _an_alias_cuts_off(box)
    await _press_apply(box, await _stage(box, NAT_LOAD, {}), confirmed=True)

    await _refused_until_a_person_resolves(box, door, not_saved=False)


async def test_a_load_is_a_way_out_only_while_it_has_a_way_back(box, monkeypatch) -> None:
    """E935: the question named a load of all that is saved also where that is refused. The
    alert stays as it was written, so it names what a person can do in either case."""
    load = "a load of all that is saved ends it too"
    await _an_alias_cuts_off(box)
    assert load in str(await _asked(box, "ipsec", monkeypatch))
    await _press_apply(box, await _stage(box, NAT_LOAD, {}), confirmed=True)

    why = str(await _asked(box, "ipsec", monkeypatch))

    assert "resolves the alert about it" in why and load not in why
    (alert,) = await _firing(box)
    assert "resolves the alert about it" in alert.message and load not in alert.message


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize("door", _WITHOUT_A_SITE)
async def test_no_load_goes_out_once_opnsense_dropped_the_way_back(
    box, has_timer: bool, door: str
) -> None:
    """E935: the same for a gateway without a site. FreeSDN's own alias is gone again, and
    OPNsense keeps so many history entries: with the one from before it dropped, the newest is
    what a load goes back to."""
    box.firewall.has_timer = has_timer
    await _without_a_site(box)
    before, box.firewall.after_saving = box.firewall.newest, _admin_blocks(box)
    with pytest.raises(AdapterError, match="FreeSDN loaded the previous rules"):
        await _load_from(box, "an-alias")
    box.firewall.history = [entry for entry in box.firewall.history if entry[0] != before]

    await _refused_until_a_person_resolves(box, door, not_saved=False)


async def test_a_refused_cancel_of_the_timer_is_no_lockout(box, monkeypatch) -> None:
    """E875: FreeSDN got in after that load, so nothing on the firewall cuts it off."""
    box.firewall.has_timer = box.firewall.refuses_cancel = True

    with pytest.raises(AdapterError, match="could not keep the new rules"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert await _alerts(box) == []
    assert await _asked(box, "restart", monkeypatch) is None


async def test_an_unknown_change_goes_on_with_the_entry_to_restore(box, monkeypatch) -> None:
    """E869: a later load that could not save the newest configuration again closes the first
    alert for its own. The unknown change is in the entry that one says to restore, so no
    load ends the question then, and a person does."""
    await _unknown_cuts_off(box)
    await _admin_corrects_it(box)
    rule = await _staged_rule(box, HARMLESS)
    history = firewall_service.FILTER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_NEWER_NOT_SAVED", "Restore it.", [rule])
    (alert,) = await _firing(box)
    assert alert.fingerprint.endswith(":not_saved")

    await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    assert len(await _firing(box)) == 1
    assert await _asked(box, "restart", monkeypatch) is not None
    await _resolve(box, not_saved=True)
    assert await _asked(box, "restart", monkeypatch) is None


async def test_an_unknown_traffic_shaper_change_is_asked_about_before_a_restart(
    box, monkeypatch
) -> None:
    """E873: the traffic shaper has a load and a guard of its own, and comes to the same with
    somebody else's changes saved too. Another service's apply does not start those."""

    async def _get_client(self: Any, _controller: Any) -> OPNsenseClient:
        return box.firewall.client()

    monkeypatch.setattr(GatewayOpnsenseShaperService, "_get_client", _get_client)
    history = firewall_service.SHAPER_HISTORY
    pipe = await _stage(box, "opnsense.shaper.pipe", {"bandwidth": "10"})
    await _apply(box, pipe, GatewayOpnsenseShaperService)
    waiting = await _rows(box, "opnsense.shaper.pipe")
    await load_cut_off(box.db, box.id, history, "LOAD_RUNS_PREVIOUS", "It cut off.", waiting)

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert len(await _firing(box)) == 1
    why = await _asked(box, "restart", monkeypatch)
    assert why is not None and "a traffic shaper change on the gateway's own page" in why
    assert await _asked(box, "ipsec", monkeypatch) is None
    (load,) = await _rows(box, "opnsense.shaper.apply", status="pending")
    await _apply(box, load.id, GatewayOpnsenseShaperService)
    assert await _firing(box) == []
    assert await _asked(box, "restart", monkeypatch) is None


@pytest.mark.parametrize("cut_off_by", ["a-page-rule", "a-staged-rule", "a-rule-and-a-start"])
async def test_a_rule_that_cut_off_is_not_safe_with_the_packet_filter_off(
    box, cut_off_by: str
) -> None:
    """E823: pf goes on listing its rules when somebody switches it off at the console to let
    FreeSDN in, and a firewall that was restarted has loaded them. Either counted as "it
    runs, and FreeSDN gets in": the alert ended by itself, and the next reload, which
    switches the filter on again, was not asked about."""
    if cut_off_by == "a-rule-and-a-start":
        await _page_not_put_back(box)
        (row,) = await _rows(box, "direct.gateway.firewall_rule")
        earlier = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
        row.payload = {**row.payload, "cut_off": {**row.payload["cut_off"], "saved_at": earlier}}
        await box.db.commit()
        box.firewall.clock = {
            "datetime": "Tue Dec 22 05:00:40 UTC 2026",
            "boottime": "Tue Dec 22 05:00:00 UTC 2026",
        }
    else:
        box.firewall.refuses_entry = box.firewall.newest
        if cut_off_by == "a-page-rule":
            with pytest.raises(AdapterError):
                await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
        else:
            await _staged_rule(box, BLOCKS)
            with pytest.raises(HTTPException):
                await _apply(box, (await _the_load(box)).id)
        assert not box.firewall.lets_freesdn_in()
        box.firewall.filter_on = False
        assert _blocking(box) in await box.firewall.client().running_rule_ids()

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert [alert.status for alert in await _alerts(box)] == ["firing"]
    with pytest.raises(HTTPException) as refused:
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    assert "load the staged changes first" in str(refused.value.detail).lower()
    with pytest.raises(AdapterConfirmationRequiredError):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert box.firewall.lets_freesdn_in()


@pytest.mark.parametrize("by", ["the-staged-load", "a-rule-from-the-page"])
async def test_a_corrected_rule_is_over_once_a_load_of_it_is_kept(box, by: str) -> None:
    """E823: what ends it then. Corrected on the firewall and applied there, the rule is asked
    about until FreeSDN has loaded it and still got in, and not after that. The question
    names both ways, and the load it names is there: FreeSDN stages none after a lockout
    that it could not put back."""
    rule = await _page_not_put_back(box)
    box.firewall.saved[rule]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _resolve(box)
    assert await _rows(box, LOAD) == []
    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    ends = "a staged load that is kept, or a change of a rule on the gateway's own page that is"
    assert f"once they are corrected instead, {ends} kept ends this" in str(asked.value)

    if by == "the-staged-load":
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    else:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)


async def test_a_restart_ends_the_record_of_a_traffic_shaper_change(box) -> None:
    """E823: the traffic shaper is not in the packet filter, so a firewall that started with
    such a change and answers FreeSDN goes on ending its record."""
    record = left_behind(
        box.org.id,
        box.id,
        resolved=True,
        feature="direct.gateway.shaper.pipe",
        operation="delete",
        minutes_ago=10,
    )
    cut_off = {**record.payload["cut_off"], "load": "opnsense.shaper.apply"}
    record.payload = {**record.payload, "cut_off": cut_off}
    box.db.add(record)
    await box.db.commit()

    with pytest.raises(AdapterConfirmationRequiredError):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    box.firewall.clock = {
        "datetime": "Tue Dec 22 05:00:40 UTC 2026",
        "boottime": "Tue Dec 22 05:00:00 UTC 2026",
    }

    await box.pages.reboot_live_gateway(box.id, box.org.id)


@pytest.mark.parametrize("history", ["entry-gone", "unreadable"])
async def test_a_resolved_alert_does_not_make_the_newest_entry_a_way_back(
    box, history: str
) -> None:
    """E208: once OPNsense had dropped the entry from before the rule, the next change took
    the newest one as what to put back. That holds the rule: FreeSDN stayed out."""
    await _page_cut_off(box)
    await _resolve(box)
    if history == "entry-gone":
        box.firewall.history = box.firewall.history[-1:]
    else:
        box.firewall.history_readable = False

    await _is_refused(box)

    assert box.firewall.lets_freesdn_in()
    # Off the firewall it holds nothing up.
    box.firewall.history_readable = True
    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 2


async def test_a_refusal_names_what_ends_the_record_of_a_deletion(box) -> None:
    """E208: no read shows that a deletion was undone. Once OPNsense had dropped the entry
    from before it, a page's change was refused, resolving the alert again did nothing, and
    the refusal sent the operator to a load that a gateway without a site does not have.
    E823: a restart does not show it either, with the packet filter switched off after it. The
    refusal says that a load needs a site, and with one the load is there and ends it."""
    await _without_a_controller(box)
    gateway = await box.db.get(GatewayConnection, box.id)
    gateway.site_id = None
    box.db.add(left_behind(box.org.id, box.id, resolved=True, operation="delete", minutes_ago=10))
    await box.db.commit()

    why = await _is_refused(box)

    assert "is undone: a staged load that is kept (a gateway needs a site for one), or" in why
    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    assert "is undone: a staged load that is kept (a gateway needs a" in str(asked.value)
    await box.pages.reboot_live_gateway(box.id, box.org.id, confirm_cut_off=True)
    box.firewall.clock = {
        "datetime": "Tue Dec 22 05:00:40 UTC 2026",
        "boottime": "Tue Dec 22 05:00:00 UTC 2026",
    }
    await _is_refused(box)
    gateway.site_id = box.site.id
    await box.db.commit()
    assert f"{LOAD} under Pending changes" in await _is_refused(box)

    await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert len(box.firewall.running) == 1


async def test_a_staged_load_without_its_way_back_runs_only_when_told_to(box) -> None:
    """E208: OPNsense keeps a limited history. A staged load whose entry from before the
    first change was dropped ran all the same: it cut FreeSDN off, and what FreeSDN then
    asked for was not there."""
    await _staged_rule(box, BLOCKS)
    load = await _the_load(box)
    box.firewall.history = box.firewall.history[-1:]

    with pytest.raises(AdapterConfirmationRequiredError, match="does not find") as asked:
        await _press_apply(box, load.id)

    assert "at its console" in str(asked.value)
    assert box.firewall.running == {} and box.firewall.lets_freesdn_in()
    assert (await _the_load(box)).id == load.id
    # The way out: without the rule that cuts it off, and told to.
    del box.firewall.saved[_blocking(box)]
    box.firewall.saved["harmless"] = dict(HARMLESS)
    await _press_apply(box, load.id, confirmed=True)
    assert list(box.firewall.running) == ["harmless"]


@pytest.mark.parametrize("who", ["without-the-permission", "read-only-at-the-site"])
async def test_who_may_not_apply_the_load_only_resolves_the_alert(box, who: str) -> None:
    """E208: ``alert:update`` was enough to let every change to the firewall through again,
    for somebody who may change nothing on it."""
    await _page_cut_off(box)
    needed = changes_api._required_apply_permission(LOAD)
    if who == "without-the-permission":
        person = await _person(box, ("alert:update",))
    else:
        person = await _person(
            box,
            ("alert:update", needed),
            accessible_site_ids={box.site.id},
            site_access_levels={box.site.id: "read"},
        )

    alert, _person_ = await _resolve(box, person)

    assert [alert.status for alert in await _alerts(box)] == ["resolved"]
    said = await _said_on_resolving(box, alert)
    assert said["changes"] == [] and needed in said["settled"]
    await _is_refused(box)


async def test_a_refused_change_opens_an_alert_no_person_settled_again(box) -> None:
    """E208: a rule or a plugin that resolved the alert left what it was about: every change
    was refused, and there was no alert left for a person to resolve."""
    await _page_cut_off(box)
    (alert,) = await _alerts(box)
    await AlertRuleService(box.db).resolve_alert(alert.id, None, note="by a rule")
    await box.db.commit()

    await _is_refused(box)
    await _is_refused(box)

    (again,) = [alert for alert in await _alerts(box) if alert.status == "firing"]
    assert again.id != alert.id and again.occurrence_count == 1
    assert (again.message, again.severity) == (alert.message, "critical")
    await _resolve(box)
    with pytest.raises(AdapterError):  # through again, to the rule that cuts off
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert box.firewall.lets_freesdn_in()


async def test_resolving_the_other_alert_settles_nothing_of_this_one(box) -> None:
    """E208: a firewall can have two alerts: others' changes that could not be saved again,
    and what it holds and does not run. A person who had restored the first settled the
    second with it, and the poll closed that as "the changes run, or are gone"."""
    await _page_cut_off(box)
    box.firewall.refuses_entry = box.firewall.newest
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)
    box.firewall.refuses_entry = None
    box.firewall.saved["blocks"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)

    alert, _by = await _resolve(box, not_saved=True)

    assert (await _said_on_resolving(box, alert))["changes"] == []
    await settle_from_poll(box.db, box.id, box.firewall.client())
    (left,) = [alert for alert in await _alerts(box) if alert.status == "firing"]
    assert not left.fingerprint.endswith(":not_saved")
    await _is_refused(box)


async def test_a_kept_load_ends_what_was_settled_before_it(box) -> None:
    """E208: a rule loads without the alias tables, so what an alias left behind waited past
    it, also once that alias was gone. The next alias change that cut FreeSDN off went back
    to before the first one, and took out a rule that was loaded and ran."""
    alias = AdapterPendingChange(
        organization_id=box.org.id,
        feature="direct.gateway.alias",
        operation="create",
        payload={
            "gateway_id": str(box.id),
            "cut_off": {
                "gateway_id": str(box.id),
                "load": LOAD,
                "feature": "direct.gateway.alias",
                "saved_at": datetime.now(UTC).isoformat(),
                "restore_point": box.firewall.newest,
                "uuid": str(uuid4()),
                "outcome": client_module.LOAD_RUNS_PREVIOUS,
            },
        },
        status="failed",
    )
    box.db.add(alias)
    await box.db.commit()
    box.firewall.keep(FREESDN, "/api/firewall/alias/addItem made changes")
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    kept = copy.deepcopy(box.firewall.running)
    assert len(kept) == 1

    def _cuts_off() -> None:
        box.firewall.running["its table"] = dict(BLOCKS)

    def _with_the_rules() -> None:
        box.firewall.while_loading = _cuts_off  # while the tables load, after them

    box.firewall.while_loading = _with_the_rules
    with pytest.raises(AdapterError):
        await box.pages.create_live_alias(
            box.id, box.org.id, {"name": "hosts", "type": "host", "content": ["192.0.2.9"]}
        )

    assert box.firewall.lets_freesdn_in()
    assert box.firewall.saved == kept


async def test_a_kept_load_of_the_rules_does_not_end_a_resolved_alias(box) -> None:
    """E208: a rule loads without the alias tables, and once it was kept, FreeSDN forgot the
    alias that cuts it off, whose alert a person had resolved. A restart was not asked about
    any more, and the next alias change went back to a configuration that holds it."""
    alias, before = str(uuid4()), box.firewall.newest
    box.firewall.saved[alias] = {"action": "pass", "name": "cuts off, once in its table"}
    box.firewall.keep(FREESDN, "/api/firewall/alias/addItem made changes")
    box.db.add(
        left_behind(
            box.org.id,
            box.id,
            resolved=True,
            feature="direct.gateway.alias",
            restore_point=before,
            item=alias,
        )
    )
    await box.db.commit()

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert "direct.gateway.alias create of " in str(asked.value)

    def _cuts_off() -> None:
        box.firewall.running["its table"] = dict(BLOCKS)

    def _with_the_rules() -> None:
        box.firewall.while_loading = _cuts_off  # while the tables load, after them

    box.firewall.while_loading = _with_the_rules
    with pytest.raises(AdapterError):
        await box.pages.create_live_alias(
            box.id, box.org.id, {"name": "hosts", "type": "host", "content": ["192.0.2.9"]}
        )
    assert box.firewall.lets_freesdn_in()
    assert alias not in box.firewall.saved


async def test_what_freesdn_notes_in_a_payload_is_not_a_callers_to_give(box) -> None:
    """E208: a staged change's payload is stored as sent. With FreeSDN's own keys in it, it
    made up a load that cut FreeSDN off (every page change answered 500, for want of its
    time), and a restart that was asked about already."""
    forged = {
        "gateway_id": str(box.id),
        "cut_off": {"gateway_id": str(box.id), "load": LOAD},
        "staged_by_freesdn": True,
        "newest_save_noted": box.firewall.newest,
        "told_what_starts": datetime.now(UTC).isoformat(),
    }
    restart = await _stage(box, REBOOT, forged)
    await _stage(box, LOAD, {"staged_by_freesdn": True})

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    (row,) = await _rows(box, REBOOT)
    assert row.payload == {"gateway_id": str(box.id)}
    # The operator's own load is not FreeSDN's to discard.
    assert (await _the_load(box)).payload == {}
    box.firewall.saved.clear()
    await _page_cut_off(box)
    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, restart, confirmed=True)


@pytest.mark.parametrize("whose", ["of-this-gateway", "of-another-organization", "staged"])
async def test_only_the_gateways_own_rows_say_what_a_load_left(box, whose: str) -> None:
    """E208: any row that named the gateway counted, whoever's it was. One without its time
    is taken as saved when it was recorded."""
    other = Organization(name="Other", slug=uuid4().hex)
    box.db.add(other)
    await box.db.flush()
    box.db.add(
        AdapterPendingChange(
            organization_id=other.id if whose == "of-another-organization" else box.org.id,
            controller_id=box.id if whose == "staged" else None,
            feature=REBOOT if whose == "staged" else "direct.gateway.firewall_rule",
            operation="create",
            payload={
                "gateway_id": str(box.id),
                "cut_off": {
                    "gateway_id": str(box.id),
                    "load": LOAD,
                    "outcome": client_module.LOAD_RUNS_PREVIOUS,
                    "restore_point": "config-1796474000.0001.xml",
                },
            },
            status="failed",
        )
    )
    await box.db.commit()

    if whose == "of-this-gateway":
        with pytest.raises(HTTPException) as refused:
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        assert refused.value.status_code == 409
    else:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        assert len(box.firewall.running) == 1


async def test_a_staged_payloads_gateway_makes_no_save_freesdns(box) -> None:
    """E208: a staged change on another firewall that names this gateway in its payload made
    the saves of that time on this one FreeSDN's own, and a put-back dropped them."""
    now = datetime.now(UTC)
    box.db.add(
        AdapterPendingChange(
            organization_id=box.org.id,
            controller_id=None,
            feature="overlay.network",
            operation="create",
            payload={"gateway_id": str(box.id)},
            status="applied",
            applied_at=now,
        )
    )
    await box.db.commit()

    wrote = await firewall_service._freesdn_wrote(box.db, [box.id], now - timedelta(hours=1))

    assert wrote == []


@pytest.mark.parametrize("whose", ["freesdns", "somebody-elses", "from-before-paths-were-kept"])
async def test_a_save_through_the_api_is_freesdns_as_often_as_it_sent_one(box, whose: str) -> None:
    """E208: an admin can use the API key's user. Any save of its through the API around a
    staged write counted as FreeSDN's, and a put-back dropped the admin's without a word. A
    write says now where it went, and how often. One recorded before that does not."""
    first = await _staged_rule(box, HARMLESS)
    second = await _staged_rule(box, HARMLESS)
    if whose != "freesdns":
        box.firewall.saved["theirs"] = dict(HARMLESS)
        box.firewall.keep(FREESDN, "/api/firewall/filter/addRule made changes")
    if whose == "from-before-paths-were-kept":
        for row in (first, second):
            row.payload = {key: value for key, value in row.payload.items() if key != "sent_to"}
        await box.db.commit()

    if whose == "somebody-elses":
        assert "1 change" in await _is_refused(box)
    else:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        assert box.firewall.running == box.firewall.saved


@pytest.mark.parametrize("refused", ["at-its-turn", "before-the-first-step"])
async def test_a_change_that_sent_nothing_made_no_save(box, refused: str) -> None:
    """E208: a refused change kept no note of where it was sent, so it read like one from
    before FreeSDN kept that, and every save of its time counted as its own. The second try
    went on, over the save the first one was refused for, and a put-back would drop that."""
    await _staged_rule(box, HARMLESS)
    box.firewall.saved["theirs"] = dict(HARMLESS)
    box.firewall.keep(FREESDN, "/api/firewall/filter/addRule made changes")
    if refused == "at-its-turn":
        assert "1 change" in await _is_refused(box)
    else:

        async def _why() -> str:
            return "the gateway did not answer"

        step = GroupMember(
            key="1",
            organization_id=box.org.id,
            controller_id=None,
            site_id=box.site.id,
            feature="gateway.distribution.create_dhcp_scope",
            operation="create",
            target_id=str(box.id),
            payload={"gateway_id": str(box.id)},
            perform=AsyncMock(),
            preflight=_why,
        )
        done = await AdapterStagingService(box.db).apply_group_now(
            [step], force=True, actor_id=None
        )
        assert done.preflight_refused
    # The database's clock stands still in this test's one transaction.
    await box.db.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.status == "failed")
        .values(updated_at=datetime.now(UTC))
    )

    assert "1 change" in await _is_refused(box)
    assert "theirs" not in box.firewall.running


@pytest.mark.parametrize("listed", ["oldest-first", "newest-first"])
async def test_each_save_goes_to_a_write_that_can_have_made_it(monkeypatch, listed: str) -> None:
    """E208: two writes some minutes apart. The time in which the later one may have saved
    begins before the first: with its count spent on the first save, its own save counted as
    somebody else's, and the next change was refused."""
    began = datetime(2026, 12, 22, 10, tzinfo=UTC)
    path = "/api/firewall/filter/addRule"
    at = [began.timestamp(), began.timestamp() + 180]
    wrote = [(end - 300, end, Counter({path: 1})) for end in at]
    entries = [
        client_module.ConfigHistoryEntry(
            backup_id=f"config-{saved:.4f}.xml",
            username=FREESDN,
            description=f"{path} made changes",
        )
        for saved in (*at[::-1], at[0] - 60)
    ]

    async def _wrote(*_args: Any) -> list[Any]:
        return wrote if listed == "oldest-first" else wrote[::-1]

    monkeypatch.setattr(firewall_service, "_freesdn_wrote", _wrote)

    others = await firewall_service._others_changes_since(
        None, [], SimpleNamespace(applied_at=began), entries[-1], entries
    )

    assert others == []


async def test_a_write_without_an_answer_may_have_saved(box) -> None:
    """E208: its save is in the history all the same, and it is FreeSDN's own."""
    await _staged_rule(box, HARMLESS)
    lost = await _stage(box, RULE, HARMLESS)

    def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    box.firewall.after_saving = _no_answer
    with pytest.raises(HTTPException):
        await _apply(box, lost)
    (row,) = [row for row in await _rows(box, RULE) if row.id == lost]
    assert row.status == "reconciliation_required"

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert len(box.firewall.running) == 3


async def test_a_later_outcome_takes_the_place_of_the_one_before(box) -> None:
    """E208: the alert's details were merged. After a load that could not save the newest
    configuration again, the older outcome in them kept the gateway blocked for good."""
    await _page_cut_off(box)
    box.firewall.refuses_entry = newest = box.firewall.newest

    with pytest.raises(HTTPException) as failed:
        await _apply(box, (await _the_load(box)).id)

    assert newest in str(failed.value.detail)
    assert "That entry also holds the change that cuts FreeSDN off" in str(failed.value.detail)
    open_alerts = [alert for alert in await _alerts(box) if alert.status == "firing"]
    assert len(open_alerts) == 1 and newest in open_alerts[0].message
    await _apply(box, (await _the_load(box)).id)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 1


async def test_which_entry_to_restore_by_hand_is_not_written_over(box) -> None:
    """E208: the other order. The next load that ran the previous rules again replaced the
    alert's text, and with it the only word on where the admin's changes are."""
    await _staged_rule(box, BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.refuses_entry = lost = box.firewall.newest
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)
    box.firewall.refuses_entry = None
    box.firewall.saved["blocks"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)

    with pytest.raises(HTTPException) as failed:
        await _apply(box, (await _the_load(box)).id)

    assert "FreeSDN loaded the previous rules" in str(failed.value.detail)
    said = [alert.message for alert in await _alerts(box) if alert.status == "firing"]
    assert any(lost in text for text in said)
    assert any("left the saved configuration as it is" in text for text in said)


async def test_a_load_of_the_rules_leaves_a_staged_alias_waiting(box) -> None:
    """E208: a rule from the page loads the rules and no alias table. It counted as the
    alias's load, and FreeSDN took back the one that fills it."""
    await _apply(box, await _stage(box, ALIAS, {"name": "hosts", "type": "host", "content": "x"}))

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert box.firewall.tables == []
    await _apply(box, (await _the_load(box)).id)
    assert box.firewall.tables == ["hosts"]
    assert await _rows(box, LOAD, status="pending") == []


async def test_a_change_saved_right_before_a_page_rule_loads_is_kept(box) -> None:
    """E208: saved after FreeSDN read where to go back to and before it read the history
    again for the load, it was in neither read, and the put-back dropped it."""
    box.firewall.after_saving = _admin_saves(box)

    with pytest.raises(AdapterError):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))

    assert box.firewall.lets_freesdn_in()
    assert "theirs" in box.firewall.saved


# ── asked first ──────────────────────────────────────────────────────────────


async def test_a_load_asks_first_about_a_save_its_note_does_not_name(box) -> None:
    """E208: the note of the load FreeSDN staged is as old as its staging, and what somebody
    saved since went live with it unsaid."""
    await _staged_rule(box, HARMLESS)
    load = await _the_load(box)
    box.firewall.keep(ADMIN, ADMINS_SAVE)

    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, load.id)

    assert box.firewall.running == {}
    load = await _the_load(box)
    assert f"{ADMIN}: {ADMINS_SAVE}" in load.notes
    assert (await _press_apply(box, load.id)).status == "applied"
    assert len(box.firewall.running) == 1


async def test_a_load_whose_note_names_every_save_does_not_ask(box) -> None:
    """E208: staging another rule wrote the note again, with the admin's save in it."""
    await _staged_rule(box, HARMLESS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await _staged_rule(box, HARMLESS)

    assert (await _press_apply(box, (await _the_load(box)).id)).status == "applied"


async def test_a_restart_from_the_page_is_refused_while_a_rule_would_cut_off(box) -> None:
    """E208: the firewall starts with the saved rules, so a restart from FreeSDN put the
    rule into effect that FreeSDN had just kept from running."""
    await _page_cut_off(box)

    with pytest.raises(AdapterConfirmationRequiredError) as refused:
        await box.pages.reboot_live_gateway(box.id, box.org.id)

    assert "A restart starts them" in str(refused.value)
    assert "/api/core/system/reboot" not in box.firewall.calls
    await box.pages.reboot_live_gateway(box.id, box.org.id, confirm_cut_off=True)
    assert "/api/core/system/reboot" in box.firewall.calls


async def test_a_staged_restart_asks_once_while_a_rule_would_cut_off(box) -> None:
    """E208: the same for a restart under Pending changes. Every one of those is applied
    with ``confirmed``, which says nothing about the rule."""
    await _cut_off(box)
    restart = await _stage(box, REBOOT, {})

    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, restart, confirmed=True)

    assert "/api/core/system/reboot" not in box.firewall.calls
    (row,) = await _rows(box, REBOOT, status="pending")
    assert "A restart starts them" in row.notes
    assert (await _press_apply(box, restart, confirmed=True)).status == "applied"
    assert "/api/core/system/reboot" in box.firewall.calls


async def test_a_restart_applied_much_later_is_asked_about_again(box) -> None:
    """E208: once its note said what the restart would start, it was never asked about
    again: applied weeks later, for another reason, it cut FreeSDN off unsaid."""
    await _cut_off(box)
    restart = await _stage(box, REBOOT, {})
    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, restart, confirmed=True)
    (row,) = await _rows(box, REBOOT)
    told = {
        **row.payload["told_what_starts"],
        "at": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
    }
    row.payload = {**row.payload, "told_what_starts": told}
    await box.db.commit()

    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, restart, confirmed=True)

    assert "/api/core/system/reboot" not in box.firewall.calls
    (row,) = await _rows(box, REBOOT, status="pending")
    assert row.notes.count("A restart starts them") == 1
    assert (await _press_apply(box, restart, confirmed=True)).status == "applied"


@pytest.mark.parametrize(
    ("page", "staged", "path"),
    [
        ("halt_live_gateway", "opnsense.system.halt", "/api/core/system/halt"),
        ("firmware_update", "opnsense.system.firmware_update", "/api/core/firmware/update"),
    ],
)
async def test_a_halt_and_an_update_are_asked_about_too(
    box, page: str, staged: str, path: str
) -> None:
    """E208: a firewall starts with its saved rules after a halt, and an update can restart
    it: both put the rule into effect that cuts FreeSDN off, and neither said so."""
    await _page_cut_off(box)
    call = getattr(box.pages, page)
    change = await _stage(box, staged, {})

    with pytest.raises(AdapterConfirmationRequiredError):
        await call(box.id, box.org.id)
    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, change, confirmed=True)

    assert path not in box.firewall.calls
    await call(box.id, box.org.id, confirm_cut_off=True)
    assert (await _press_apply(box, change, confirmed=True)).status == "applied"
    assert box.firewall.calls.count(path) == 2


async def test_a_restart_that_would_start_more_than_was_said_is_asked_about_again(box) -> None:
    """E208: within the minutes in which the same Apply is the answer, another change was
    found to cut FreeSDN off, and the restart started that one too, unsaid."""
    await _cut_off(box)
    restart = await _stage(box, REBOOT, {})
    with pytest.raises(AdapterConfirmationRequiredError):
        await _press_apply(box, restart, confirmed=True)
    await _staged_rule(box, HARMLESS)
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await _press_apply(box, restart, confirmed=True)

    assert str(asked.value).count(f"{RULE} create of ") == 2
    assert "/api/core/system/reboot" not in box.firewall.calls
    assert (await _press_apply(box, restart, confirmed=True)).status == "applied"


async def _restart_from(f: Any, where: str) -> str | None:
    """Restart the firewall from a page other than the gateway's: the reason when that is
    refused, None when it was sent."""
    row = Device(
        name="edge",
        device_type="firewall",
        site_id=f.site.id,
        status="online",
        ip_address="192.0.2.1",
        controller_id=None if where == "a-bulk-job-on-the-gateways-row" else f.id,
        external_id=f"gateway:{f.id}" if where == "a-bulk-job-on-the-gateways-row" else None,
        deleted_at=None,
    )
    f.db.add(row)
    await f.db.commit()
    try:
        person = await _person(f)
        if where == "the-devices-page":
            try:
                await devices_api.reboot_device(row.id, person, f.db, confirm=True)
            except HTTPException as exc:
                assert exc.status_code == 409
                return str(exc.detail)
            return None
        if where == "the-devices-of-a-list":
            chosen = devices_api.BatchActionIn(device_ids=[row.id])
            out = await devices_api.batch_reboot_devices(chosen, person, f.db, confirm=True)
            (said,) = out["results"]
            return None if said["success"] else str(said["message"])
        if where == "the-network-page":
            answer = await DeviceControlService(f.db).reboot_device(row.id)
            assert answer.success or _action_error_status(answer.error) == 409
            return None if answer.success else answer.message
        svc = SimpleNamespace(record_device_result=AsyncMock())
        job = SimpleNamespace(
            id=uuid4(), organization_id=f.org.id, operation="reboot", config=None, triggered_by=None
        )
        await bulk_operations._execute_on_device(f.db, svc, job, row.id)
        done = svc.record_device_result.await_args
        return None if done.args[2] == "success" else str(done.kwargs["error"])
    finally:
        await f.db.delete(row)
        await f.db.commit()


@pytest.mark.parametrize(
    "where",
    [
        "the-devices-page",
        "the-devices-of-a-list",
        "the-network-page",
        "a-bulk-job",
        "a-bulk-job-on-the-gateways-row",
    ],
)
async def test_a_restart_from_elsewhere_does_not_start_what_cuts_off(
    box, monkeypatch, where: str
) -> None:
    """E208: only the gateway's page and Pending changes asked. From the Devices page, the
    network page and a bulk job the firewall was restarted unasked, and it came up with the
    rule that cuts FreeSDN off. Nobody can be asked there: refused, and where it can be."""

    def _adapter(*_args: Any, **_kwargs: Any) -> Any:
        return adapter_registry.create_adapter()

    async def _for_device(_device: Any) -> Any:
        return _adapter()

    monkeypatch.setattr(devices_api, "_get_adapter_for_device", _for_device)
    monkeypatch.setattr(device_control, "build_adapter_for_controller", _adapter)
    monkeypatch.setattr(bulk_operations, "_adapter_for_device", _adapter)
    monkeypatch.setattr(adapter_helpers, "build_adapter", _adapter)
    await _page_cut_off(box)

    why = await _restart_from(box, where)

    assert why is not None and "/api/core/system/reboot" not in box.firewall.calls
    assert "direct.gateway.firewall_rule create of " in why
    assert "restart it from the gateway's own page" in why
    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await _resolve(box)
    assert await _restart_from(box, where) is None
    assert "/api/core/system/reboot" in box.firewall.calls


async def test_a_restart_with_nothing_held_back_is_not_asked_about(box) -> None:
    """E208: a rule that only waits for its load is no reason to ask."""
    await _staged_rule(box, HARMLESS)

    await box.pages.reboot_live_gateway(box.id, box.org.id)

    assert "/api/core/system/reboot" in box.firewall.calls


# ── a change that takes long ─────────────────────────────────────────────────


@pytest.mark.parametrize("kind", ["staged", "from-a-page", "a-distributions-step"])
async def test_a_change_that_holds_its_devices_turn_is_not_taken_over(box, kind: str) -> None:
    """E208: the sweep took a load over after five minutes that was still being put back,
    and what became of it was lost; a distribution's step, a member of its change group,
    still was."""
    from_a_page = kind != "staged"
    feature = {
        "staged": LOAD,
        "from-a-page": "direct.gateway.firewall_rule",
        "a-distributions-step": "direct.gateway.distribution.create_alias",
    }[kind]
    group = None
    if kind == "a-distributions-step":
        group = AdapterChangeGroup(
            id=uuid4(), organization_id=box.org.id, phase="applying", member_count=1
        )
        box.db.add(group)
        await box.db.flush()
    row = AdapterPendingChange(
        group_id=group.id if group else None,
        id=uuid4(),
        organization_id=box.org.id,
        controller_id=None if from_a_page else box.id,
        site_id=box.site.id,
        feature=feature,
        operation="create",
        payload={"gateway_id": str(box.id)} if from_a_page else {},
        status="applying",
        updated_at=datetime.now(UTC) - timedelta(minutes=6),
    )
    box.db.add(row)
    await box.db.commit()
    staging = AdapterStagingService(box.db)
    lease = await device_slots.acquire(
        host_slot_key("192.0.2.1", fallback=""), f"a change ({feature})", wait=5
    )
    assert lease is not None
    try:
        await staging._recover_stale_applying(box.org.id)
        (row,) = await _rows(box, feature)
        assert row.status == "applying"
    finally:
        await device_slots.arelease(lease)

    await staging._recover_stale_applying(box.org.id)

    (row,) = await _rows(box, feature)
    assert row.status == "reconciliation_required"


async def test_a_callers_gateway_does_not_stop_the_look_at_who_holds_a_turn(box) -> None:
    """E208: a staged change whose payload names no gateway by its id ended that look for
    every change, and the sweep took over the ones still under way."""
    old = datetime.now(UTC) - timedelta(minutes=6)
    for feature, controller_id, payload in (
        ("overlay.network", None, {"gateway_id": "mine"}),
        (LOAD, box.id, {}),
    ):
        box.db.add(
            AdapterPendingChange(
                organization_id=box.org.id,
                controller_id=controller_id,
                site_id=box.site.id,
                feature=feature,
                operation="create",
                payload=payload,
                status="applying",
                updated_at=old,
            )
        )
    await box.db.commit()
    key = host_slot_key("192.0.2.1", fallback="")
    lease = await device_slots.acquire(key, f"a change ({LOAD})", wait=5)
    assert lease is not None
    try:
        await AdapterStagingService(box.db)._recover_stale_applying(box.org.id)
    finally:
        await device_slots.arelease(lease)

    (load,), (other,) = await _rows(box, LOAD), await _rows(box, "overlay.network")
    assert (load.status, other.status) == ("applying", "reconciliation_required")
