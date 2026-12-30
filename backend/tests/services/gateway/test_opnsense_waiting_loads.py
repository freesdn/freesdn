# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The way on for OPNsense changes that are saved and wait for their load (E208, E503).

No page stages the load of a staged firewall change, and while one waits, changes that would
load it without a way back are refused: FreeSDN stages the load itself, and says so. After a
load that cut FreeSDN off, the change it was about reads saved and not running, with the
guard's own text, and an alert stays until that is over.

``_Firewall`` is an OPNsense 26.7 (or 26.1, ``has_timer``) as FreeSDN's connections see it,
behind the real client and its count of the writes a device took: every save adds a history
entry, pf keeps an open connection when it loads rules and refuses a new one that a rule
blocks. Real PostgreSQL (``db_session``); synthetic HTTP transport, no device.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import copy
import json
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID, uuid4
from xml.etree.ElementTree import Element, SubElement, tostring

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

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
from app.core import device_slot
from app.core.config import settings
from app.core.crypto import encrypt_dict
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.device_slot import device_slots, host_slot_key
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.models.alert_rules import Alert, AlertRule
from app.models.core import Controller, Organization, Site, User
from app.models.devices import Device
from app.models.security_audit import AuditLogRecord
from app.models.staging import AdapterChangeGroup, AdapterPendingChange
from app.modules.firewall import gateway_api
from app.modules.firewall.gateway_service import GatewayService, adapter_registry
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.schemas import WireGuardPeerRequest
from app.modules.gateway import adapter_helpers
from app.modules.gateway.models import DistributionRecord, DistributionStatus
from app.modules.gateway.services.distribution_service import DistributionService
from app.modules.network.api import _action_error_status
from app.schemas.alert_rules import AlertResponse
from app.schemas.gateway_vpn import ApplyPendingChangeRequest
from app.services import adapter_opnsense_firewall as firewall_service
from app.services import device_control, device_writes, opnsense_waiting_loads
from app.services.adapter_opnsense_firewall import (
    FILTER_HISTORY,
    GatewayOpnsenseFirewallService,
    held_back,
)
from app.services.adapter_opnsense_nat import GatewayOpnsenseNatService
from app.services.adapter_opnsense_services import GatewayOpnsenseServicesService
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
SOURCE_NAT_LOAD = "opnsense.nat.source_apply"
REBOOT = "opnsense.system.reboot"
IPSEC = "opnsense.vpn.ipsec.apply"
FREESDN = "freesdn@198.51.100.9"
ADMIN = "admin@198.51.100.20"
ADMINS_SAVE = "/firewall_rules_edit.php made changes"
# A change to WireGuard, and its start: OPNsense loads its rules and its aliases with them.
_WIREGUARD_LOADS = (
    "/api/wireguard/service/reconfigure",
    "/api/core/service/start/wireguard",
)
# The start of an older OpenVPN server does so too, and that of the packet filter.
_OPENVPN_START = "/api/core/service/start/openvpn"
_PF_START = "/api/core/service/start/pf"
BLOCKS = {"action": "block", "source_net": "any", "description": "blocks all"}
HARMLESS = {"action": "pass", "source_net": "192.0.2.7", "description": "harmless"}


class _Firewall:
    """What is saved and what runs, by rule id, and the configuration history."""

    def __init__(self) -> None:
        self.saved: dict[str, dict[str, Any]] = {}
        self.running: dict[str, dict[str, Any]] = {}
        self.history: list[tuple[str, str, str, dict[str, Any]]] = []
        self.saves = 0
        # Its log of the loads, by its own clock: a second goes by with each save and load.
        self.seconds = 0
        self.saved_when: dict[str, str] = {}
        self.loaded: dict[str, str] = {}
        self.log_readable = True
        self.openvpn_on = "ovpns1"  # the device of an OpenVPN instance an interface is on
        self.while_loading: Callable[[], None] | None = None
        self.after_saving: Callable[[], None] | None = None
        self.aliases: list[str] = []  # saved, by name
        self.tables: list[str] = []  # filled
        self.tables_readable = True
        self.refuses_entry: str | None = None  # a history entry it does not put back
        self.history_readable, self.refuses_history = True, 403
        self.clock: dict[str, str] = {}  # what it says about its time and last start
        self.calls: list[str] = []
        self.has_timer = False  # up to 26.1: a savepoint and OPNsense's own timer
        self.before_26_1 = False  # with that timer, and each load fills the alias tables
        self.armed: dict[str, dict[str, Any]] | None = None
        # The packet filter. ``pfctl -d`` at the console switches it off: its rules stay in its
        # list, nothing is blocked, and the next reload of the rules switches it on again.
        self.filter_on = True
        self.refuses_cancel = False
        # What a load with that timer is answered with, when not with its own answer.
        self.answers_the_load: httpx.Response | None = None
        self.loses_the_answer = False
        self.keep("(root)", "Factory defaults")

    def keep(self, by: str = FREESDN, said: str = "/api/firewall/filter/addRule") -> None:
        """A save, as OPNsense's history lists it (``said``: where it was sent)."""
        self.saves += 1
        entry = f"config-{time.time():.0f}.{self.saves:04d}.xml"
        self.history.append((entry, by, said, copy.deepcopy(self.saved)))
        self.saved_when[entry] = self._tick()

    def _tick(self) -> str:
        self.seconds += 1
        return (datetime(2026, 11, 2, 8) + timedelta(seconds=self.seconds)).isoformat()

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
        self.loaded["Reloading filter"] = self._tick()
        if tables:
            made = "OPNsense/Filter generated //usr/local/etc/filter_tables.conf"
            self.loaded[made] = self._tick()

    def _in_table(self, name: str) -> list[str]:
        """What the table of the alias ``name`` holds: its entries when it was last filled."""
        made = (item for item in self.running.values() if item.get("name") == name)
        made = (item for item in made if item.get("enabled") != "0")
        return [ip for item in made for ip in item.get("content", "").split("\n") if ip]

    def _listed(self, item: str) -> dict[str, Any]:
        """An alias as its list shows it: from 26.7 with how many entries were loaded last."""
        kept = ("name", "type", "enabled", "content")
        row = {"uuid": item, **{key: self.saved[item].get(key) for key in kept}}
        size = {} if self.has_timer else {"current_items": str(len(self._in_table(row["name"])))}
        return {**row, **size}

    def _config_xml(self, entry: str) -> str:
        """The aliases and the interfaces in the config.xml of a history entry."""
        root = Element("opnsense")
        on = SubElement(SubElement(root, "interfaces"), "lan")
        SubElement(on, "if").text, SubElement(on, "enable").text = "vtnet0", "1"
        if self.openvpn_on:
            on = SubElement(root.find("interfaces"), "opt1")
            SubElement(on, "if").text, SubElement(on, "enable").text = self.openvpn_on, "1"
        above = SubElement(SubElement(SubElement(root, "OPNsense"), "Firewall"), "Alias")
        listed = SubElement(above, "aliases")
        held = next(saved for name, _, _, saved in self.history if name == entry)
        for item, made in held.items():
            if "content" in made:
                alias = SubElement(listed, "alias", {"uuid": item})
                for key in ("name", "type", "enabled", "content"):
                    SubElement(alias, key).text = made.get(key, "")
        return tostring(root, encoding="unicode")

    def lets_freesdn_in(self) -> bool:
        return not self.filter_on or not any(
            rule.get("action") == "block" and rule.get("enabled") != "0"
            for rule in self.running.values()
        )

    def timer_runs_out(self) -> None:
        """OPNsense's own timer: the rules of the entry it was given, not the aliases, and
        nothing when its history has no entry of that name (``rollback_timer.php``)."""
        if self.armed is not None:
            rules = {item: made for item, made in self.armed.items() if "name" not in made}
            aliases = {item: made for item, made in self.saved.items() if "name" in made}
            self.saved, self.armed = {**rules, **aliases}, None
            self.load_rules(tables=False)
            by = "/usr/local/opnsense/scripts/filter/rollback_timer.php"
            self.keep("(root)", f"{by} made changes")

    def answer(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        body: Any = {"status": "ok"}
        # (Source NAT rules are in the same model as the filter rules.)
        made, _, item = (
            path.replace("/source_nat/", "/filter/")
            .removeprefix("/api/firewall/filter/")
            .partition("/")
        )
        if made == "savepoint":
            if not self.has_timer:
                return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
            self.keep(said=f"{path} made changes")
            # The time in config.xml, with two decimals; the file is named after another.
            body = {"status": "ok", "revision": f"{time.time():.2f}"}
        elif made == "apply" and item:
            entries = {entry: held for entry, _, _, held in self.history}
            self.armed = copy.deepcopy(entries.get(f"config-{item}.xml"))
            self.load_rules(tables=self.before_26_1)
            if self.loses_the_answer:
                raise httpx.ReadTimeout("no answer", request=request)
            if self.answers_the_load is not None:
                return self.answers_the_load
        elif made == "cancelRollback" and self.refuses_cancel:
            body = {"status": "failed"}
        elif made == "cancelRollback":
            self.armed = None
        elif path == "/api/core/firmware/status":
            version = "26.1.9" if self.has_timer else "26.7.11"
            version = "25.7.11" if self.before_26_1 else version
            body = {"product": {"product_version": version}}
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
        elif path.startswith(("/api/trafficshaper/settings/add", "/api/routes/routes/add")):
            self.keep(said=f"{path} made changes")
            body = {"result": "saved", "uuid": str(uuid4())}
        elif path == "/api/firewall/alias/addItem":
            item, name = str(uuid4()), json.loads(request.content)["alias"]["name"]
            self.aliases.append(name)
            self.saved[item] = {"action": "pass", "name": name}
            self.keep(said=f"{path} made changes")
            body = {"result": "saved", "uuid": item}
            if self.after_saving is not None:
                hook, self.after_saving = self.after_saving, None
                hook()
        elif path.startswith("/api/firewall/alias/delItem/"):
            self.aliases.remove(self.saved.pop(path.rsplit("/", 1)[1])["name"])
            self.keep(said=f"{path} made changes")
            body = {"result": "deleted"}
        elif made == "delRule":
            self.saved.pop(item, None)
            self.keep(said=f"{path} made changes")
            body = {"result": "deleted"}
        elif made == "getRule":
            body = {"rule": self.saved[item]} if item in self.saved else []
        elif path == "/api/firewall/alias/searchItem":
            aliases = [item for item, made in self.saved.items() if "content" in made]
            body = {"rows": [self._listed(item) for item in aliases]}
        elif path.startswith("/api/firewall/alias_util/list/"):
            if not self.tables_readable:
                return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
            body = {"rows": [{"ip": ip} for ip in self._in_table(path.rsplit("/", 1)[1])]}
        elif path.startswith("/api/firewall/alias/getItem/"):
            alias = self.saved.get(path.rsplit("/", 1)[1])
            body = {"alias": alias or {"content": {}}}
        elif path.startswith("/api/wireguard/") and path.rsplit("/", 1)[1].startswith("add"):
            self.keep(said=f"{path} made changes")
            body = {"result": "saved", "uuid": str(uuid4())}
        elif path in (
            "/api/firewall/filter/apply",
            "/api/firewall/alias/reconfigure",
            "/api/ipsec/service/reconfigure",
            "/api/routes/routes/reconfigure",
            _OPENVPN_START,
            _PF_START,
            *_WIREGUARD_LOADS,
        ):
            fills = path not in (
                "/api/firewall/filter/apply",
                "/api/ipsec/service/reconfigure",
                "/api/routes/routes/reconfigure",
            )
            self.load_rules(tables=fills or self.before_26_1)
            if path == "/api/firewall/alias/reconfigure":
                self.tables = list(self.aliases)
            if self.while_loading is not None:
                hook, self.while_loading = self.while_loading, None
                hook()
        elif path == "/api/core/backup/backups/this":
            if not self.history_readable:
                refused = self.refuses_history
                return httpx.Response(refused, json={"status": refused, "message": "No"})
            body = {
                "items": [
                    {
                        "id": entry,
                        "username": by,
                        "description": said,
                        "time_iso": f"{self.saved_when[entry]}+01:00",
                    }
                    for entry, by, said, _ in reversed(self.history)
                ]
            }
        elif path.startswith(("/api/core/backup/revert_backup/", "/api/core/backup/revertBackup/")):
            wanted = path.rsplit("/", 1)[1]
            if wanted == self.refuses_entry:
                return httpx.Response(200, json={"status": "not_found"})
            self.saved = next(copy.deepcopy(e[3]) for e in self.history if e[0] == wanted)
            self.keep(said=f"{path} made changes")
            body = {"status": "reverted"}
        elif path.startswith("/api/core/backup/download/this/"):
            entry = path.rsplit("/", 1)[1]
            return httpx.Response(200, text=self._config_xml(entry))
        elif path == "/api/core/service/search":
            names = ("ipfw", "openvpn", "pf", "unbound", "wireguard")
            body = {"rows": [{"id": name, "name": name} for name in names]}
        elif path == "/api/diagnostics/log/core/configd":
            if not self.log_readable:
                return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
            words = json.loads(request.content)["searchPhrase"].split()
            found = [(at, line) for line, at in self.loaded.items() if words[0] in line]
            body = {"rows": [{"timestamp": at, "line": f" [an-id] {line}"} for at, line in found]}
        elif path == "/api/diagnostics/system/system_time":
            body = self.clock
        elif path == "/api/firewall/filter_util/ruleStats":
            body = {"stats": {rule: {} for rule, is_ in self.running.items() if "name" not in is_}}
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
    monkeypatch.setattr(client_module, "_TIMER_ENDS_SECONDS", 0, raising=False)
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
        GatewayOpnsenseServicesService,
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


async def test_that_freesdn_discarded_its_own_load_is_in_the_audit_log(
    box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The discard commits first and writes its audit entry then. Nothing committed after the
    last one, so the load was gone from Pending changes with no word of who discarded it."""
    await _staged_rule(box, HARMLESS)
    session, record_id, load_id = box.db, box.id, (await _the_load(box)).id

    @contextlib.asynccontextmanager
    async def _its_own(_db: Any) -> AsyncIterator[AsyncSession]:
        yield session
        await session.rollback()  # as a session of its own ends: only what it committed stays

    monkeypatch.setattr(device_writes, "ledger_session_factory", _its_own)

    await opnsense_waiting_loads.settle(session, record_id, FILTER_HISTORY, left=[])

    load = select(AdapterPendingChange.status).where(AdapterPendingChange.id == load_id)
    assert await session.scalar(load) == "discarded"
    said = await session.execute(
        select(AuditLogRecord.action).where(
            AuditLogRecord.resource_id == str(record_id), AuditLogRecord.action.like("discard:%")
        )
    )
    assert [action.split(":")[1] for action in said.scalars()] == [LOAD]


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
    assert f"{ADMINS_SAVE} by {ADMIN}" in load.notes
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
    assert f"{ADMINS_SAVE} by {ADMIN}" in load.notes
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
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()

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


async def _with_a_yes(f: Any) -> Any:
    """A harmless rule from the page, by somebody who was asked and said yes."""
    rule = _page_rule("pass")
    return await f.pages.push_firewall_rule(f.id, f.org.id, rule, confirm_cut_off=True)


async def _kept_with_an_alias(f: Any) -> str:
    """A staged alias that waits for its table, a rule from the page that was loaded and kept
    since, and an admin's rule that blocks FreeSDN, saved after that and not applied."""
    await _apply(f, await _stage(f, ALIAS, {"name": "hosts", "type": "host", "content": "x"}))
    await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("pass"))
    f.firewall.saved["theirs"] = dict(BLOCKS)
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    (alias,) = await _rows(f, ALIAS)
    return alias.applied_response["uuid"]


@pytest.mark.parametrize("then", ["a-page-rule", "a-staged-nat-load"])
@pytest.mark.parametrize("removed", ["on-the-firewall", "staged-delete"])
async def test_an_alias_kept_with_a_load_before_is_where_to_go_back_to_after_a_lockout(
    box, removed: str, then: str
) -> None:
    """E801: a rule was loaded and kept while a staged alias waited. The alias's own load then
    cut FreeSDN off, by an admin's rule saved since. With the alias removed, as the alert
    says, it still counted as kept: the next load went back to the newest entry, which holds
    the admin's rule, and FreeSDN stayed out."""
    alias = await _kept_with_an_alias(box)
    with pytest.raises(HTTPException):
        await _apply(box, (await _the_load(box)).id)
    assert box.firewall.lets_freesdn_in()
    if removed == "staged-delete":
        await _apply(box, await _stage(box, ALIAS, {}, "delete", alias))
    else:
        del box.firewall.saved[alias]
        box.firewall.keep(ADMIN, ADMINS_SAVE)
        await settle_from_poll(box.db, box.id, box.firewall.client())

    with pytest.raises(HTTPException) as failed:
        if then == "a-page-rule":
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
        else:
            await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}))

    assert box.firewall.lets_freesdn_in()
    assert failed.value.status_code == (409 if then == "a-page-rule" else 502)
    assert box.firewall.saved["theirs"] == BLOCKS  # theirs to take out


async def test_a_kept_alias_a_page_rules_load_left_out_is_where_to_go_back_to(box) -> None:
    """E801: the load of a page's rule goes back to right before that rule while a kept alias
    waits, and an admin's rule saved before it cut FreeSDN off with either configuration. Let
    in again at the console, FreeSDN's next change did the same once more. E804: the error
    named the entry to restore, which holds that rule too, and no older one."""
    await _kept_with_an_alias(box)
    with pytest.raises(AdapterError, match="still cannot reach the firewall") as cut_off:
        # With a yes: that this rule waits is asked about (E1277).
        await _with_a_yes(box)
    assert "a change saved earlier cuts it off: restore an older entry" in str(cut_off.value)
    assert not box.firewall.lets_freesdn_in()
    box.firewall.filter_on = False  # by somebody, at the console

    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert refused.value.status_code == 409
    # Not before a person resolved the alert (E876), here with that rule still there.
    await _resolve(box)
    with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    assert box.firewall.lets_freesdn_in()
    assert box.firewall.saved["theirs"] == BLOCKS


@pytest.mark.parametrize("by", ["a-page-rule", "a-staged-nat-load"])
async def test_a_lockout_on_the_firewalls_own_timer_ends_what_was_kept(box, by: str) -> None:
    """E802: up to 26.1 a page's rule, and a staged source NAT load, leave a kept alias out and
    are given the newest entry, which holds an admin's rule saved and not applied. OPNsense's
    timer loads that again. The alias went on counting as kept, so with FreeSDN let in at the
    console the next change did the same once more."""
    box.firewall.has_timer = True
    await _kept_with_an_alias(box)
    with pytest.raises((AdapterError, HTTPException), match="within 60 seconds"):
        if by == "a-page-rule":
            await _with_a_yes(box)
        else:
            await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}), confirmed=True)
    box.firewall.timer_runs_out()
    assert not box.firewall.lets_freesdn_in()
    box.firewall.filter_on = False  # by somebody, at the console

    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert refused.value.status_code == 409
    # Not before a person resolved the alert (E876), here with that rule still there.
    await _resolve(box)
    with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    assert box.firewall.lets_freesdn_in()


async def test_what_no_longer_runs_is_counted(box) -> None:
    """E802: after a load that ran the rules from before the first staged change again, a rule
    from the page that was loaded and kept since did not run any more. It went on reading
    "applied", and neither the error nor the alert said so."""
    await _kept_with_an_alias(box)

    with pytest.raises(HTTPException) as cut_off:
        await _apply(box, (await _the_load(box)).id)

    assert box.firewall.running == {}
    (kept,) = await _rows(box, "direct.gateway.firewall_rule")
    assert kept.status == "applied" and len(box.firewall.saved) == 3
    said = "Other changes FreeSDN made and loaded since that entry do not run now either (1)."
    assert said in str(cut_off.value.detail)
    (alert,) = await _alerts(box)
    assert said in alert.message


async def test_an_alias_a_load_left_out_goes_on_counting_as_kept(box) -> None:
    """E804: a page's rule that cut FreeSDN off was put back to right before it, with a kept
    alias left out. The alias lost that it was kept too: with the bad rule gone, the pages
    were refused until the alias was loaded."""
    await _apply(box, await _stage(box, ALIAS, {"name": "hosts", "type": "host", "content": "x"}))
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    box.firewall.while_loading = _admin_saves(box)
    with pytest.raises(AdapterError, match="FreeSDN loaded the previous rules"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await settle_from_poll(box.db, box.id, box.firewall.client())

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert box.firewall.running == box.firewall.saved


async def test_a_put_back_leaves_no_load_for_the_alias_it_took_out(box) -> None:
    """E804: an alias kept with a load, newer than a change that cut FreeSDN off, is gone with
    the put-back that goes back to before that change. It still counted as waiting, and the
    load FreeSDN had staged for it stayed under Pending changes."""
    for name in ("cuts-off", "kept"):
        await _apply(box, await _stage(box, ALIAS, {"name": name, "type": "host", "content": "x"}))
    # (Made in one transaction, so created at the same time.)
    first, kept = sorted(await _rows(box, ALIAS), key=lambda row: row.payload["name"])
    first.applied_response = {**first.applied_response, "not_running": "Saved, not running."}
    kept.applied_response = {**kept.applied_response, "kept_in_the_rules": True}
    await box.db.commit()

    with pytest.raises(AdapterError, match="put the configuration from before the change back"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))

    assert box.firewall.saved == {} == box.firewall.running
    assert {row.status for row in await _rows(box, ALIAS)} == {"failed"}
    assert await _rows(box, LOAD, status="pending") == []


@pytest.mark.parametrize("has_timer", [True, False], ids=["26.1", "26.7"])
async def test_a_lockout_undone_by_hand_ends_its_alert(box, has_timer: bool) -> None:
    """E802: up to 26.1 a staged rule with no entry known was loaded unasked, as OPNsense's
    timer was said to guard it, and nothing came back. It is asked about, and the lockout
    recorded. E846: that the staged rule is off the firewall does not say that FreeSDN gets
    in without it, so the alert stays until a person resolves it (E876), and the rule's note
    until a load of what is there now is kept."""
    box.firewall.has_timer = has_timer
    box.firewall.history_readable = False
    await _staged_rule(box, BLOCKS)
    load = await _the_load(box)
    with pytest.raises(AdapterConfirmationRequiredError, match="Configuration History"):
        await _press_apply(box, load.id)
    assert box.firewall.running == {}
    with pytest.raises(HTTPException) as cut_off:
        await _press_apply(box, load.id, confirmed=True)
    box.firewall.timer_runs_out()
    assert not box.firewall.lets_freesdn_in() and "60 seconds" not in str(cut_off.value.detail)
    assert [alert.status for alert in await _alerts(box)] == ["firing"]
    assert "could not put that back" in (await _rows(box, RULE))[0].notes

    box.firewall.saved, box.firewall.running = {}, {}
    box.firewall.keep("root@198.51.100.20", "/diag_confbak.php made changes")
    await settle_from_poll(box.db, box.id, box.firewall.client())
    assert [alert.status for alert in await _alerts(box)] == ["firing"]

    assert "resolves the alert about it" in await _is_refused(box)
    await _resolve(box)
    assert "a staged load that is kept ends that" in await _is_refused(box)
    load = await _the_load(box)
    assert "that no load was kept with yet" in load.notes and "not running" not in load.notes
    await _press_apply(box, load.id, confirmed=True)

    assert [alert.status for alert in await _alerts(box)] == ["resolved"]
    assert "could not put that back" not in ((await _rows(box, RULE))[0].notes or "")


#: Every change of the gateway pages that loads the rules at once and could not be put back
#: with an API key that may not read the configuration history (E802).
ASKED_ABOUT: list[tuple[str, str, dict[str, Any] | None]] = [
    ("POST", "/firewall-rules", _page_rule("pass")),
    ("PUT", "/firewall-rules/{rule}", {"description": "corrected"}),
    ("DELETE", "/firewall-rules/{rule}", None),
    ("POST", "/firewall-rules/{rule}/toggle?enabled=false", None),
    ("POST", "/rules/bulk", {"action": "disable", "rule_uuids": ["{rule}"]}),
    ("POST", "/source-nat", {"interface": "wan", "target": "192.0.2.9"}),
    ("PUT", "/source-nat/{rule}", {"description": "corrected"}),
    ("DELETE", "/source-nat/{rule}", None),
    ("POST", "/aliases", {"name": "more", "content": ["192.0.2.9"]}),
    ("PUT", "/aliases/{alias}", {"name": "hosts", "content": ["192.0.2.9"]}),
    ("DELETE", "/aliases/{alias}", None),
]


@pytest.mark.parametrize(("method", "path", "body"), ASKED_ABOUT)
async def test_the_page_answers_with_its_own_flag(box, method: str, path: str, body: Any) -> None:
    """E802: each of the routes takes ``confirm_cut_off``, and MikroTik's ``confirmed`` is no
    yes to this question: nothing is written then, and the same question comes again."""
    names = {"rule": str(uuid4()), "alias": str(uuid4())}
    box.firewall.saved[names["rule"]] = {**_page_rule("pass"), "enabled": "1"}
    box.firewall.saved[names["alias"]] = {"action": "pass", "name": "hosts"}
    box.firewall.aliases.append("hosts")
    box.firewall.has_timer, box.firewall.history_readable = True, False
    saved = copy.deepcopy(box.firewall.saved)
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(gateway_api.router)
    person = await _person(box)
    app.dependency_overrides[get_session] = lambda: box.db
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: person
    url = httpx.URL(f"http://test/gateways/{box.id}{path.format(**names)}")
    sent = json.loads(json.dumps(body).replace("{rule}", names["rule"]))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False)
    ) as page:
        for said in ({}, {"confirmed": "true"}):
            asked = await page.request(method, url.copy_merge_params(said), json=sent)
            assert asked.status_code == 409, asked.text
            assert asked.json()["error"]["type"] == "confirmation_required"
            assert "Diagnostics: Configuration History" in asked.json()["error"]["message"]
            assert box.firewall.saved == saved and box.firewall.running == {}
        said = {"confirm_cut_off": "true"}
        done = await page.request(method, url.copy_merge_params(said), json=sent)

    assert done.is_success, done.text
    assert box.firewall.running == box.firewall.saved != {}
    (row,) = [r for r in await _rows(box, *FILTER_HISTORY.direct) if r.status == "applied"]
    assert row.payload["confirm_cut_off"] is True and "confirmed" not in row.payload


@pytest.mark.parametrize("what", ["a-rule", "an-alias"])
async def test_a_page_change_that_cuts_off_with_nothing_to_put_back_is_recorded(
    box, what: str
) -> None:
    """E802: an alias change on the page loads every saved rule. With an admin's rule that
    blocks FreeSDN among them it was reported as done, and nobody looked; a rule up to 26.1
    was said to be taken back within 60 seconds."""
    box.firewall.has_timer, box.firewall.history_readable = True, False
    box.firewall.saved["theirs"] = dict(BLOCKS)

    with pytest.raises(AdapterError) as cut_off:
        if what == "a-rule":
            await box.pages.push_firewall_rule(
                box.id, box.org.id, _page_rule("pass"), confirm_cut_off=True
            )
        else:
            alias = {"name": "hosts", "content": ["192.0.2.7"]}
            await box.pages.create_live_alias(box.id, box.org.id, alias, confirm_cut_off=True)

    box.firewall.timer_runs_out()
    assert not box.firewall.lets_freesdn_in()
    assert "60 seconds" not in str(cut_off.value)
    (alert,) = await _alerts(box)
    assert (alert.severity, alert.status) == ("critical", "firing")
    assert alert.details["outcome"] == client_module.LOAD_NOT_PUT_BACK


@pytest.mark.parametrize("noted", [True, False], ids=["an-entry", "no-entry"])
async def test_a_page_change_after_one_that_is_gone_is_asked_about_too(box, noted: bool) -> None:
    """E824: with a change that cut FreeSDN off and is off the firewall again on record, and a
    key that may not read the history, the next alias from the page went out with no question
    and no look: E802's applied only while nothing was on record."""
    record = left_behind(box.org.id, box.id, resolved=False, feature="direct.gateway.alias")
    cut_off = {**record.payload["cut_off"], "settled": "gone"}
    if not noted:
        cut_off["restore_point"] = None
    record.payload = {**record.payload, "cut_off": cut_off}
    box.db.add(record)
    await box.db.commit()
    box.firewall.has_timer, box.firewall.history_readable = True, False
    box.firewall.saved["theirs"] = dict(BLOCKS)
    alias = {"name": "hosts", "content": ["192.0.2.7"]}

    with pytest.raises(AdapterConfirmationRequiredError, match="Configuration History"):
        await box.pages.create_live_alias(box.id, box.org.id, alias)
    assert list(box.firewall.saved) == ["theirs"] and box.firewall.running == {}
    with pytest.raises(AdapterError):
        await box.pages.create_live_alias(box.id, box.org.id, alias, confirm_cut_off=True)

    assert not box.firewall.lets_freesdn_in()
    (alert,) = await _alerts(box)
    assert alert.details["outcome"] == client_module.LOAD_NOT_PUT_BACK


async def test_a_corrected_rule_waits_for_what_the_refusal_names(box) -> None:
    """E763: "remove or change them first" sent the operator in a circle: with the rule
    corrected on the firewall and applied there, the same refusal came again. FreeSDN sees
    only its removal, so it says what ends this after a correction, and that does."""
    rule = str(uuid4())
    box.firewall.saved[rule] = {**_page_rule("block"), "enabled": "0"}
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    box.firewall.while_loading = _admin_saves(box)
    await box.pages.bulk_rule_operation(box.id, box.org.id, "enable", [rule])
    assert box.firewall.saved[rule]["enabled"] == "1" and box.firewall.lets_freesdn_in()
    assert "delete or correct what did that before you load" in await _is_refused(box)

    box.firewall.saved[rule]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.running = copy.deepcopy(box.firewall.saved)
    assert "Load the staged changes first" in await _is_refused(box)

    await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 3


async def test_what_is_not_saved_any_more_is_not_to_be_removed(box) -> None:
    """E763: for changes FreeSDN could not save again there is nothing on the firewall to
    remove, which is what the refusal asked for. The load it names now ends it."""
    left = left_behind(box.org.id, box.id, resolved=False, restore_point=None)
    left.payload["cut_off"]["outcome"] = client_module.LOAD_NEWER_NOT_SAVED
    box.db.add(left)
    await box.db.commit()

    why = await _is_refused(box)

    assert "emove them first" not in why and "Deal with them first" in why
    assert "that is no longer saved is dealt with: a staged load that is kept" in why
    load = await _the_load(box)
    with pytest.raises(AdapterConfirmationRequiredError, match="off, as the last load did"):
        await _press_apply(box, load.id)
    await _press_apply(box, load.id, confirmed=True)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 1


@pytest.mark.parametrize("readable", [True, False])
async def test_the_loads_note_promises_no_way_back_that_is_not_there(box, readable: bool) -> None:
    """E761: the note of the load FreeSDN staged said the changes are taken back if they cut
    FreeSDN off, also with an API key that may not read the configuration history."""
    box.firewall.history_readable = readable

    await _staged_rule(box, HARMLESS)

    note = (await _the_load(box)).notes
    assert ("They are taken back if they cut FreeSDN off." in note) is readable
    assert ("it cannot take them back if they cut FreeSDN off" in note) is not readable


async def test_a_load_with_an_unreadable_history_that_cuts_off_says_nothing_was_put_back(
    box,
) -> None:
    """E758, E759: with an API key that may not read the history, from the button to the
    firewall: asked first, and after a yes FreeSDN restores nothing, says so, and an alert
    stays."""
    box.firewall.history_readable = False
    await _staged_rule(box, BLOCKS)
    load = await _the_load(box)

    with pytest.raises(AdapterConfirmationRequiredError, match="only see after the load"):
        await _press_apply(box, load.id)
    assert box.firewall.running == {}
    with pytest.raises(HTTPException) as cut_off:
        await _press_apply(box, load.id, confirmed=True)

    assert cut_off.value.status_code == 502
    assert "FreeSDN put nothing back" in str(cut_off.value.detail)
    assert not box.firewall.lets_freesdn_in()
    assert not [path for path in box.firewall.calls if "revert_backup" in path]
    (alert,) = await _alerts(box)
    assert (alert.severity, alert.status) == ("critical", "firing")


@pytest.mark.parametrize("status", [200, 403, 404, 500])
async def test_the_connection_test_says_when_the_key_may_not_read_the_history(
    box, monkeypatch, status: int
) -> None:
    """E759: without that right no change has a way back, and nothing in FreeSDN said so. Only
    a 403 means the right is missing; the connection works all the same."""
    real = box.firewall.answer

    def _answer(request: httpx.Request) -> httpx.Response:
        if status != 200 and request.url.path == "/api/core/backup/backups/this":
            return httpx.Response(status, json={"status": status, "message": "no"})
        return real(request)

    monkeypatch.setattr(box.firewall, "answer", _answer)

    said = await box.pages.test_existing_gateway(box.id, box.org.id)

    assert said["success"] is True
    if status == 403:
        assert "Diagnostics: Configuration History" in said["message"]
        assert said["message"].startswith("Connection successful, but this API key lacks")
    else:
        assert said["message"] == "Connection successful"


@pytest.mark.parametrize("log", [200, 403, 404])
@pytest.mark.parametrize("history", [200, 403])
@pytest.mark.parametrize("tables", [200, 403, 404, 500])
async def test_the_connection_test_says_when_the_key_may_not_read_the_tables(
    box, monkeypatch, tables: int, history: int, log: int
) -> None:
    """E1035, E1277: with such a key FreeSDN cannot tell an alias, or without the right to the
    log a rule, that was saved in OPNsense and never applied, and nothing said so. Each right
    that is missing is named."""
    real = box.firewall.answer
    refused = {
        "/api/firewall/alias_util/list/virusprot": tables,
        "/api/core/backup/backups/this": history,
        "/api/diagnostics/log/core/configd": log,
    }

    def _answer(request: httpx.Request) -> httpx.Response:
        status = refused.get(request.url.path, 200)
        if status != 200:
            return httpx.Response(status, json={"status": status, "message": "no"})
        return real(request)

    monkeypatch.setattr(box.firewall, "answer", _answer)

    said = await box.pages.test_existing_gateway(box.id, box.org.id)

    assert said["success"] is True and said["message"].startswith("Connection successful")
    assert ("Diagnostics: PF Table IP addresses" in said["message"]) is (tables == 403)
    assert ("Diagnostics: Configuration History" in said["message"]) is (history == 403)
    assert ("Diagnostics: Logs: System" in said["message"]) is (log == 403)
    assert (said["message"] == "Connection successful") is (403 not in (tables, history, log))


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
    box.firewall.load_rules()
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
    # Confirmed, it is applied, and that FreeSDN is out after it is said (E1375).
    with pytest.raises(AdapterError, match="since an IPsec change"):
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id, confirm_cut_off=True)
    assert "/api/ipsec/service/reconfigure" in box.firewall.calls


async def _page_not_put_back(f: Any) -> str:
    """A rule that blocks FreeSDN is switched on on the page, and OPNsense does not put the
    configuration from before that back; somebody then switches its packet filter off."""
    rule = str(uuid4())
    f.firewall.saved[rule] = {**_page_rule("block"), "enabled": "0"}
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    f.firewall.load_rules()
    f.firewall.refuses_entry = f.firewall.newest
    with pytest.raises(AdapterError, match="did not put the previous configuration back"):
        await f.pages.toggle_live_firewall_rule(f.id, f.org.id, rule, True)
    assert not f.firewall.lets_freesdn_in()
    f.firewall.filter_on = False
    f.firewall.refuses_entry = None
    return rule


@pytest.mark.parametrize("how", ["ipsec", "staged-ipsec", "alias-step", "restart"])
async def test_what_was_not_put_back_is_asked_about_after_its_alert_was_resolved(
    box, how: str
) -> None:
    """E822: a page's rule that FreeSDN could not put back had no mark. With its alert
    resolved, and FreeSDN let in at the console with the packet filter off, an IPsec apply
    reloaded the rules unasked and cut it off again, and so did an alias or a restart."""
    await _page_not_put_back(box)
    await _resolve(box)
    staged = await _stage(box, IPSEC, {})
    held = "direct.gateway.firewall_rule update of "

    if how == "alias-step":
        waits = await firewall_service.why_no_alias_step(box.db, box.id, box.firewall.client())
        assert waits is not None and waits.cut_off and held in waits.reason
    elif how == "staged-ipsec":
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


async def test_a_page_change_does_not_go_back_to_what_was_not_put_back(box) -> None:
    """E822: with no entry known from before such a rule, and its alert resolved, the next
    change of the page took the newest one as the way back. It holds that rule."""
    box.firewall.saved["cuts-off"] = _page_rule("block")
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    box.firewall.filter_on = False
    box.db.add(
        left_behind(
            box.org.id,
            box.id,
            resolved=True,
            operation="update",
            restore_point=None,
            item="cuts-off",
            outcome=client_module.LOAD_NOT_PUT_BACK,
        )
    )
    await box.db.commit()

    assert "direct.gateway.firewall_rule update of " in await _is_refused(box)

    assert box.firewall.lets_freesdn_in()


async def test_a_restart_names_a_load_that_is_there(box) -> None:
    """E822: a restart is asked about after a rule that FreeSDN could not put back too, and
    named a load under Pending changes. FreeSDN stages none after such a lockout, and none is
    made before a person resolved the alert (E876)."""
    await _page_not_put_back(box)
    await _resolve(box)
    assert await _rows(box, LOAD) == []

    with pytest.raises(AdapterConfirmationRequiredError, match="load them under Pending changes"):
        await box.pages.reboot_live_gateway(box.id, box.org.id)

    assert (await _the_load(box)).controller_id == box.id


@pytest.mark.parametrize("kind", ["page", "staged"])
async def test_a_put_back_that_leaves_freesdn_out_stays_a_question(box, kind: str) -> None:
    """E846: the entry from before FreeSDN's change can hold somebody else's saved rule that
    cuts FreeSDN off. FreeSDN's own is off the firewall then, which counted as dealt with:
    with the packet filter off, an IPsec apply and a restart went out unasked."""
    box.firewall.saved["theirs"] = dict(BLOCKS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    if kind == "page":
        with pytest.raises(AdapterError, match="still cannot reach"):
            await _with_a_yes(box)
    else:
        await _staged_rule(box, HARMLESS)
        with pytest.raises(HTTPException, match="still cannot reach"):
            await _apply(box, (await _the_load(box)).id)
    box.firewall.filter_on = False

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert [alert.status for alert in await _alerts(box)] == ["firing"]
    with pytest.raises(HTTPException):
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert box.firewall.lets_freesdn_in()
    # E848: "remove them first" was not all of it, and FreeSDN's own may be off already.
    says = "and resolve the alert about it" if kind == "page" else "a staged load that is kept"
    assert says in str(asked.value) and "emove them first" not in str(asked.value)

    # Dealt with, and said so.
    del box.firewall.saved["theirs"]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _resolve(box)
    if kind == "staged":
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)


@pytest.mark.parametrize("kind", ["page", "staged"])
async def test_a_rule_made_again_and_still_wrong_stays_a_question(box, kind: str) -> None:
    """E846: after a rule that was not put back, a person deletes it on the firewall and makes
    it again, still wrong, under a new id, and resolves the alert. The next load finds that out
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
            step = DistributionService(f.db)._rules_wait(gateway, "create_dhcp_scope", {}, ())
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
            await _with_a_yes(f)
        assert isinstance(refused.value, AdapterOutcomeUnknownError) == unclear
    else:
        await _staged_rule(f, HARMLESS)
        with pytest.raises(HTTPException, match=said):
            await _press_apply(f, (await _the_load(f)).id, confirmed=True)
    f.firewall.loses_the_answer, f.firewall.answers_the_load = False, None
    f.firewall.timer_runs_out()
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
            await _with_a_yes(box)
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
        else:
            box.firewall.load_rules()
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


async def _on_the_page(f: Any, alert_id: UUID) -> tuple[str, bool]:
    """An alert's status and ``still_to_settle``, as the alert pages get them: the list and
    the single alert say the same, and neither says why."""
    app = FastAPI()
    app.include_router(alerts_api.router)
    person = await _person(f)
    app.dependency_overrides[get_session] = lambda: f.db
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: person
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as page:
        listed, single = await page.get("/alerts"), await page.get(f"/alerts/{alert_id}")
    assert (listed.status_code, single.status_code) == (200, 200)
    assert "_unrecorded_change" not in listed.text + single.text
    (row,) = [row for row in listed.json()["alerts"] if row["id"] == str(alert_id)]
    assert row == single.json()
    return row["status"], row["still_to_settle"]


@pytest.mark.parametrize("who", ["a-rule-or-plugin", "without-the-permission"])
async def test_the_page_is_told_which_resolved_alert_takes_a_persons_resolve(
    box, who: str
) -> None:
    """E889: the route took it for an alert that an automation had resolved (E876), and the
    alert pages had no button for it: nothing in the reply said so."""
    await _unknown_cuts_off(box)
    (alert,) = await _firing(box)
    alert_id = alert.id
    assert await _on_the_page(box, alert_id) == ("firing", False)
    if who == "a-rule-or-plugin":
        await AlertRuleService(box.db).resolve_alert(alert_id, None, note="by a rule")
        await box.db.commit()
    else:
        await _resolve(box, await _person(box, ("alert:update",)))
    assert await _on_the_page(box, alert_id) == ("resolved", True)

    answer = await alerts_api.resolve_alert(alert_id, None, box.db, await _person(box))

    assert AlertResponse.model_validate(answer).still_to_settle is False
    assert await _on_the_page(box, alert_id) == ("resolved", False)


async def test_an_alert_a_person_settled_takes_no_second_resolve(box) -> None:
    """E889: no button there, as the route refuses it."""
    await _unknown_cuts_off(box)

    alert, person = await _resolve(box)

    assert await _on_the_page(box, alert.id) == ("resolved", False)
    with pytest.raises(HTTPException) as over:
        await alerts_api.resolve_alert(alert.id, None, box.db, person)
    assert over.value.status_code == 400


@pytest.mark.parametrize("acknowledged", [False, True])
async def test_refused_tries_do_not_announce_a_lockout_again(
    box, monkeypatch, acknowledged: bool
) -> None:
    """E889: with an automation that resolves each alert, every refused try made a new alert,
    with an event and a notification of its own."""
    events, notified = await _announced(box, monkeypatch)
    alerts = AlertRuleService(box.db)
    await _unknown_cuts_off(box)
    (alert,) = await _firing(box)
    alert_id, said = alert.id, alert.message
    # The operator turned a channel on for these alerts.
    rule = await box.db.get(AlertRule, alert.rule_id)
    rule.notification_channels = {"webhook": {"enabled": True}}
    alert.extra_metadata = {
        key: held for key, held in alert.extra_metadata.items() if key != "_fired_announced"
    }
    await box.db.commit()
    await alerts.deliver_pending_announcements()
    if acknowledged:
        await alerts.acknowledge_alert(alert_id, (await _person(box)).id)
        await box.db.commit()
    before = "acknowledged" if acknowledged else "firing"

    for _try in range(3):
        await alerts.resolve_alert(alert_id, None, note="by a rule")
        await box.db.commit()
        await box.db.refresh(box.org)
        assert await _asked(box, "restart", monkeypatch) is not None
        await alerts.deliver_pending_announcements()
        await box.db.refresh(box.org)
        (again,) = await _alerts(box)
        assert (again.id, again.status, again.message) == (alert_id, before, said)
        assert (again.resolved_at, again.resolved_by) == (None, None)
        assert not {"resolution_note", "_resolution_announce_after"} & set(again.extra_metadata)

    # Nor is a resolution announced that did not hold.
    assert [event.event_type for event in events] == ["alert.fired"]
    assert len(notified) == 1


@pytest.mark.parametrize("how", ["RUNS_PREVIOUS", "NOT_PUT_BACK", "NEWER_NOT_SAVED"])
async def test_an_older_lockouts_alert_takes_no_resolve_beside_a_newer_one(box, how: str) -> None:
    """E889: a person's resolve of the older one ended what the newer, still open alert was
    the record of. One alert at a time is it: the newest."""
    history, code = firewall_service.FILTER_HISTORY, f"LOAD_{how}"
    await load_cut_off(box.db, box.id, history, code, "It cut off.", [])
    (older,) = await _firing(box)
    older_id = older.id
    await AlertRuleService(box.db).resolve_alert(older_id, None, note="by a rule")
    await box.db.commit()
    assert await _on_the_page(box, older_id) == ("resolved", True)

    await load_cut_off(box.db, box.id, history, code, "It cut off again.", [])

    (newer,) = await _firing(box)
    newer_id = newer.id
    assert newer_id != older_id
    assert await _on_the_page(box, older_id) == ("resolved", False)
    # Seen again while it is open, that one stays the record.
    await load_cut_off(box.db, box.id, history, code, "It cut off a third time.", [])
    await AlertRuleService(box.db).resolve_alert(newer_id, None, note="by a rule")
    await box.db.commit()
    assert await _on_the_page(box, newer_id) == ("resolved", True)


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


async def _announced(f: Any, monkeypatch: pytest.MonkeyPatch) -> tuple[list[Any], list[str]]:
    """The events and the notifications of alerts, as the alert sweep makes them."""
    events: list[Any] = []
    notified: list[str] = []

    async def _publish(event: Any, **_kwargs: Any) -> bool:
        events.append(event)
        return True

    async def _dispatch(*, title: str, **_kwargs: Any) -> list[Any]:
        notified.append(title)
        return []

    bus = SimpleNamespace(publish=_publish)
    monkeypatch.setattr("app.services.alert_rules.get_event_bus", lambda: bus)
    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    return events, notified


async def test_a_lockout_after_one_that_freesdn_got_in_from_is_announced(box, monkeypatch) -> None:
    """E887: the alert of a load that ran the previous rules again was still open when a later
    one left FreeSDN out. That one was counted on it, and no event and no notification said
    so. The same event is dropped by who had it, and nothing is announced a day after an alert
    fired, so it has an alert of its own."""
    events, notified = await _announced(box, monkeypatch)
    await _page_cut_off(box)
    (first,) = await _firing(box)
    first_id = first.id
    first.fired_at -= timedelta(days=2)
    await box.db.commit()
    # The operator turned a channel on for these alerts.
    rule = await box.db.get(AlertRule, first.rule_id)
    rule.notification_channels = {"webhook": {"enabled": True}}
    first.extra_metadata = {
        key: held for key, held in first.extra_metadata.items() if not key.startswith("_fired")
    }
    await box.db.commit()
    box.firewall.refuses_entry = box.firewall.history[0][0]
    with pytest.raises(HTTPException, match="did not put the previous configuration back"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    assert not box.firewall.lets_freesdn_in()

    await AlertRuleService(box.db).deliver_pending_announcements()

    fired = [event for event in events if event.event_type == "alert.fired"]
    assert [event.payload["alert_id"] for event in fired] != [str(first_id)]
    assert len(fired) == 1 and "did not put the previous" in fired[0].payload["message"]
    assert [title for title in notified if "RESOLVED" not in title] == [fired[0].payload["title"]]
    await box.db.refresh(box.org)
    (now,) = await _firing(box)
    assert str(now.id) == fired[0].payload["alert_id"]
    # That one settles both.
    box.firewall.refuses_entry = None
    box.firewall.saved[_blocking(box)]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _resolve(box)
    with pytest.raises(AdapterConfirmationRequiredError, match="under Pending changes"):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    assert await _firing(box) == []
    assert await _asked(box, "restart", monkeypatch) is None


async def test_the_same_lockout_twice_is_announced_once(box, monkeypatch) -> None:
    """E887: FreeSDN was out before and is out still."""
    events, _notified = await _announced(box, monkeypatch)
    history = firewall_service.FILTER_HISTORY
    for code in ("LOAD_NOT_PUT_BACK", "LOAD_NOT_PUT_BACK", "LOAD_ROLLS_BACK"):
        await load_cut_off(box.db, box.id, history, code, "It cut off.", [])
        await AlertRuleService(box.db).deliver_pending_announcements()
        await box.db.refresh(box.org)

    assert [event.event_type for event in events] == ["alert.fired"]
    (alert,) = await _alerts(box)
    assert (alert.status, alert.occurrence_count) == ("firing", 3)
    assert await _asked(box, "restart", monkeypatch) is not None


async def test_an_alert_does_not_say_to_undo_a_change_that_is_gone(box) -> None:
    """E890: FreeSDN's own rule was removed, and its alert went on with "Undo that change
    first". What it says holds for a change somebody else saved as well."""
    await _own_change_cuts_off_too(box, "a-page-rule")
    await settle_from_poll(box.db, box.id, box.firewall.client())

    (alert,) = await _firing(box)
    assert "Undo that change first" not in alert.message
    assert "load again only once it is gone or corrected" in alert.message


async def test_a_nat_load_beside_an_alias_that_a_load_was_kept_with(box, monkeypatch) -> None:
    """E869: nothing is there for a bare load of the NAT rules to start, as it leaves out the
    alias, which waits for its table. It goes back to the newest entry, with the admin's rule
    in it. Nothing was marked, and a restart started that rule unasked."""
    await _kept_with_an_alias(box)
    with pytest.raises(HTTPException, match="still cannot reach"):
        await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}), confirmed=True)
    assert not box.firewall.lets_freesdn_in()
    box.firewall.filter_on = False

    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert len(await _firing(box)) == 1
    for door in ("restart", "ipsec", "staged-ipsec", "a-tunnel", "a-distribution"):
        assert await _asked(box, door, monkeypatch) is not None, door
    with pytest.raises(HTTPException, match="Remove what cuts FreeSDN off in the OPNsense GUI"):
        await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}), confirmed=True)
    assert box.firewall.lets_freesdn_in()


async def test_the_named_entry_restored_after_a_kept_load_is_asked_about(box, monkeypatch) -> None:
    """E853: FreeSDN could not save the newest configuration again and named its entry. A load
    that was kept ended the mark of its own rule, and with the entry restored after that a
    restart started the rule again unasked. A person says when that is dealt with."""

    def _saves() -> None:
        _admin_saves(box)()
        box.firewall.refuses_entry = box.firewall.newest

    box.firewall.while_loading = _saves
    with pytest.raises(AdapterError, match="restore configuration history entry"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    named, box.firewall.refuses_entry = box.firewall.refuses_entry, None
    await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    box.firewall.saved = next(copy.deepcopy(e[3]) for e in box.firewall.history if e[0] == named)
    box.firewall.keep(ADMIN, "/diag_confbak.php made changes")
    await settle_from_poll(box.db, box.id, box.firewall.client())

    assert _blocking(box)
    for door in ("restart", "ipsec", "staged-ipsec"):
        assert await _asked(box, door, monkeypatch) is not None, door
    assert box.firewall.lets_freesdn_in()
    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _resolve(box, not_saved=True)
    for door in ("restart", "ipsec"):
        assert await _asked(box, door, monkeypatch) is None, door


@pytest.mark.parametrize("saves", [2, 3, 5])
async def test_the_note_of_a_load_names_each_save_and_can_be_read(box, saves: int) -> None:
    """E891: "admin@host: page" twice reads as a login in a URL, so the whole note was replaced
    by "it may contain a credential": what the load would start, and that the last one cut
    FreeSDN off. The answer to an Apply sends the operator to that note."""
    await _cut_off(box)
    for number in range(1, saves):
        box.firewall.keep(ADMIN, f"/page{number}.php made changes")
    with pytest.raises(AdapterConfirmationRequiredError, match="read it, then apply the load"):
        await _press_apply(box, (await _the_load(box)).id)

    note = (await _the_load(box)).notes

    named = [f"/page{number}.php made changes by {ADMIN}" for number in range(saves - 1, 0, -1)]
    named = [*named, f"{ADMINS_SAVE} by {ADMIN}"][:3]
    more = " and 2 more" if saves > 3 else ""
    assert f"outside FreeSDN since ({'; '.join(named)}{more})." in note
    assert "The last load cut FreeSDN off: change or remove what does that" in note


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
        load = await _stage(f, LOAD if door == "a-staged-load" else SOURCE_NAT_LOAD, {})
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
    assert "resolves the alert about it" in said
    if door != "a-distribution":  # its run is refused before the first step (E714)
        assert "what FreeSDN would put back now can hold what did that" in said
        assert said.index("in the OPNsense GUI") < said.index("resolves the alert about it")
    f.firewall.saved[_THEIRS]["action"] = "pass"
    f.firewall.keep(ADMIN, ADMINS_SAVE)
    if door in (*_WITHOUT_A_SITE, "a-distribution"):  # the others are confirmed
        f.firewall.load_rules()
    await _resolve(f, not_saved=not_saved)
    await make()
    assert _loads(f, sent) and f.firewall.lets_freesdn_in()
    assert await _firing(f) == []


async def _the_newest_is_lost(f: Any, how: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """An admin's saved rule cuts FreeSDN off with a load, and OPNsense does not save the newest
    configuration again: the entry with it. What FreeSDN could go back to is used up: its next
    load is kept, or nothing of its own was part of that one."""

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
    assert entry is not None
    return entry


def _an_admin_restores(f: Any, entry: str) -> None:
    f.firewall.saved = next(copy.deepcopy(e[3]) for e in f.firewall.history if e[0] == entry)
    assert _THEIRS in f.firewall.saved
    f.firewall.keep(ADMIN, f"/api/core/backup/revert_backup/{entry} made changes")


async def _the_entry_is_restored(f: Any, how: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """``_the_newest_is_lost``, and the operator restores the entry the alert names, and has
    not undone that rule in it yet."""
    _an_admin_restores(f, await _the_newest_is_lost(f, how, monkeypatch))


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
    await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}), confirmed=True)

    await _refused_until_a_person_resolves(box, door, not_saved=False)


async def test_a_load_is_a_way_out_only_while_it_has_a_way_back(box, monkeypatch) -> None:
    """E935: the question named a load of all that is saved also where that is refused. The
    alert stays as it was written, so it names what a person can do in either case."""
    load = "a load of all that is saved ends it too"
    await _an_alias_cuts_off(box)
    assert load in str(await _asked(box, "ipsec", monkeypatch))
    await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}), confirmed=True)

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
    (own,) = [item for item, made in box.firewall.saved.items() if made.get("name") == "hosts"]
    del box.firewall.saved[own]
    box.firewall.aliases.clear()
    box.firewall.keep(ADMIN, "/firewall_aliases_edit.php made changes")
    await settle_from_poll(box.db, box.id, box.firewall.client())

    await _refused_until_a_person_resolves(box, door, not_saved=False)


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize("door", _WITHOUT_A_SITE)
async def test_the_change_that_still_goes_out_goes_back_to_what_let_freesdn_in(
    box, has_timer: bool, door: str
) -> None:
    """E935: with the entry the alert names not restored, a change from a page goes out: what is
    saved is the configuration FreeSDN got in with. One that cuts FreeSDN off is taken back."""
    box.firewall.has_timer = has_timer
    await _staged_rule(box, HARMLESS)
    _admin_blocks(box)()
    box.firewall.refuses_entry = box.firewall.newest
    with pytest.raises(HTTPException, match="FreeSDN could not put them back"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    def _blocks() -> None:
        for made in box.firewall.saved.values():
            made |= BLOCKS

    box.firewall.after_saving = _blocks
    with pytest.raises(AdapterError):
        await _load_from(box, door)

    box.firewall.timer_runs_out()
    assert box.firewall.lets_freesdn_in() and _THEIRS not in box.firewall.saved


@pytest.mark.parametrize(
    "how", ["its-own-load-is-kept", "nothing-of-its-own", "the-way-back-was-loaded"]
)
async def test_no_load_is_staged_that_would_be_refused(box, monkeypatch, how: str) -> None:
    """E936: with nothing of FreeSDN's own waiting, a question before a restart or another
    service's apply staged a load. Its note said that what it loads is taken back if it cuts
    FreeSDN off, and nothing is taken back then. A person resolves the alert first."""
    if how == "the-way-back-was-loaded":
        await _an_alias_cuts_off(box)
        await _press_apply(box, await _stage(box, SOURCE_NAT_LOAD, {}), confirmed=True)
    else:
        await _the_entry_is_restored(box, how, monkeypatch)

    for door in ("restart", "ipsec", "staged-ipsec"):
        why = await _asked(box, door, monkeypatch)
        assert why is not None and "resolves the alert about it" in why, door
        assert f"{LOAD} under Pending changes" not in why, door

    assert await _rows(box, LOAD, status="pending") == []
    # A rule that waits needs one, and its note says what comes first.
    await _staged_rule(box, HARMLESS)
    note = (await _the_load(box)).notes
    assert "taken back" not in note and "back if they cut FreeSDN off" not in note
    assert "resolve the alert about it on the Alerts page, before you apply this." in note
    why = await _asked(box, "ipsec", monkeypatch)
    assert why is not None
    assert why.index("resolves the alert about it") < why.index(f"{LOAD} under Pending changes")


async def test_a_new_lockout_is_announced_before_the_older_alert_is_over(box, monkeypatch) -> None:
    """E938: a load closed the open alert for its own, and "resolved" went out at once, minutes
    before the new lockout: until then nothing seemed wrong with the firewall."""
    history, said = firewall_service.FILTER_HISTORY, []

    async def _event(self: Any, alert: Alert) -> None:
        said.append((alert.fingerprint.endswith(":not_saved"), alert.status))

    monkeypatch.setattr(AlertRuleService, "_publish_fired", _event)
    monkeypatch.setattr(AlertRuleService, "_publish_resolved", _event)
    await load_cut_off(box.db, box.id, history, "LOAD_RUNS_PREVIOUS", "It cut off.", [])
    await AlertRuleService(box.db).deliver_pending_announcements()
    assert said == [(False, "firing")]
    said.clear()

    await load_cut_off(box.db, box.id, history, "LOAD_NEWER_NOT_SAVED", "Restore it.", [])

    assert said == []
    await AlertRuleService(box.db).deliver_pending_announcements()
    assert said == [(True, "firing"), (False, "resolved")]


def test_no_question_or_refusal_about_opnsense_reads_like_mikrotiks() -> None:
    """The gateway pages know MikroTik's question by its words "confirmed=true". (Those of a
    staged restart or deletion are asked under Pending changes: ``adapter_opnsense_preflight``.)"""
    services = Path(firewall_service.__file__).parent.glob("*opnsense*.py")
    files = [*services, *Path(client_module.__file__).parent.glob("*.py")]
    texts = [
        node.value
        for file in files
        if file.name != "adapter_opnsense_preflight.py"
        for node in ast.walk(ast.parse(file.read_text(encoding="utf-8")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    assert any("or confirm that this change may start them" in text for text in texts)
    assert [text for text in texts if "confirmed=true" in text.lower()] == []


async def test_a_refused_cancel_of_the_timer_is_no_lockout(box, monkeypatch) -> None:
    """E875: FreeSDN got in after that load, so nothing on the firewall cuts it off."""
    box.firewall.has_timer = box.firewall.refuses_cancel = True

    with pytest.raises(AdapterError, match="could not keep the new rules"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert await _alerts(box) == []
    assert await _asked(box, "restart", monkeypatch) is None


async def test_no_answer_to_a_load_that_freesdn_got_in_after_is_no_lockout(
    box, monkeypatch
) -> None:
    """E875: without a known way back OPNsense up to 26.1 takes nothing out again, and FreeSDN
    looked whether it still gets in."""
    box.firewall.has_timer, box.firewall.history_readable = True, False
    await _staged_rule(box, HARMLESS)

    def _no_answer() -> None:
        raise httpx.ReadTimeout("no answer")

    box.firewall.while_loading = _no_answer
    with pytest.raises(HTTPException, match="does not know whether they run"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    assert await _alerts(box) == []
    assert await _asked(box, "restart", monkeypatch) is None


async def test_a_load_without_a_guard_ends_no_question_about_an_unknown_change(
    box, monkeypatch
) -> None:
    """E873: a load staged through the API went out without a configuration to put back when
    the history cannot be read. What fills the alias tables then is not looked at after. While
    the question is open that load is refused now: nothing could be put back (E935)."""
    history = firewall_service.FILTER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_RUNS_PREVIOUS", "It cut off.", [])
    box.firewall.has_timer, box.firewall.history_readable = True, False
    load = await _stage(box, LOAD, {})
    sent = len(box.firewall.calls)

    with pytest.raises(HTTPException, match="resolves the alert about it"):
        await _press_apply(box, load, confirmed=True)

    assert not _loads(box, sent)
    assert len(await _firing(box)) == 1
    assert await _asked(box, "restart", monkeypatch) is not None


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
    assert why is not None and "opnsense.shaper.apply under Pending changes, or on a" in why
    assert "which has none, a traffic shaper change on its own page" in why
    assert await _asked(box, "ipsec", monkeypatch) is None
    (load,) = await _rows(box, "opnsense.shaper.apply", status="pending")
    await _apply(box, load.id, GatewayOpnsenseShaperService)
    assert await _firing(box) == []
    assert await _asked(box, "restart", monkeypatch) is None


async def test_an_unknown_traffic_shaper_change_alone_is_asked_about_before_a_restart(
    box, monkeypatch
) -> None:
    """E873: the same with nothing of FreeSDN's own in that load, so that only the alert says
    it. FreeSDN has nothing to go back to then, and no load is named or staged (E936)."""
    history = firewall_service.SHAPER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_RUNS_PREVIOUS", "It cut off.", [])

    await settle_from_poll(box.db, box.id, box.firewall.client())

    why = await _asked(box, "restart", monkeypatch)
    assert why is not None and "resolves the alert about it" in why
    assert "opnsense.shaper.apply under Pending changes" not in why
    assert await _rows(box, "opnsense.shaper.apply", status="pending") == []
    assert await _asked(box, "ipsec", monkeypatch) is None
    await _resolve(box)
    assert await _asked(box, "restart", monkeypatch) is None


@pytest.mark.parametrize("verb", ["start", "restart"])
async def test_a_start_of_the_shaper_service_is_asked_about(box, monkeypatch, verb: str) -> None:
    """E880: a traffic shaper load cut FreeSDN off and nothing could be put back. Emptied at the
    console to let FreeSDN in, the shaper started with the same rules again from the Services
    page, unasked."""
    history = firewall_service.SHAPER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_NOT_PUT_BACK", "It cut off.", [])
    about, sent = (box.id, box.org.id), f"/api/core/service/{verb}"

    def _sent(service: str) -> bool:
        return f"{sent}/{service}" in box.firewall.calls

    with pytest.raises(AdapterConfirmationRequiredError, match="cut FreeSDN off"):
        await box.pages.control_live_service(*about, "ipfw", verb)
    await box.pages.control_live_service(*about, "unbound", verb)

    assert _sent("unbound") and not _sent("ipfw")
    await box.pages.control_live_service(*about, "ipfw", verb, confirm_cut_off=True)
    assert _sent("ipfw")
    box.firewall.calls.clear()
    await _resolve(box)
    await box.pages.control_live_service(*about, "ipfw", verb)
    assert _sent("ipfw")


@pytest.mark.parametrize("looked", ["the-poll", "a-question"])
async def test_the_named_entry_restored_after_a_look_brings_the_question_back(
    box, looked: str
) -> None:
    """E847: FreeSDN could not save the newest configuration again and named its entry, and
    the alert was resolved before anybody restored that. FreeSDN looked, saw its rule off the
    firewall, and the entry then brought the rule back."""

    def _saves() -> None:
        _admin_saves(box)()
        box.firewall.refuses_entry = box.firewall.newest

    box.firewall.while_loading = _saves
    with pytest.raises(AdapterError, match="restore configuration history entry"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    named, box.firewall.refuses_entry = box.firewall.refuses_entry, None
    assert box.firewall.saved == {}
    await _resolve(box, not_saved=True)
    if looked == "the-poll":
        await settle_from_poll(box.db, box.id, box.firewall.client())
    else:
        assert await firewall_service.held_back(box.db, box.id, box.firewall.client()) == []

    box.firewall.saved = next(copy.deepcopy(e[3]) for e in box.firewall.history if e[0] == named)
    box.firewall.keep(ADMIN, "/diag_confbak.php made changes")

    assert _blocking(box)
    with pytest.raises((AdapterConfirmationRequiredError, HTTPException)):
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    with pytest.raises(AdapterConfirmationRequiredError):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert box.firewall.lets_freesdn_in()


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
    box.firewall.load_rules()
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert len(box.firewall.running) == 2


@pytest.mark.parametrize(
    ("what", "entry"), [("a rule", "not-known"), ("a rule", "gone"), ("an alias", "gone")]
)
async def test_a_refusal_names_what_ends_the_record_of_a_deletion(
    box, what: str, entry: str
) -> None:
    """E208: no read shows that a deletion was undone. Once OPNsense had dropped the entry
    from before it, a page's change was refused, resolving the alert again did nothing, and
    the refusal sent the operator to a load that a gateway without a site does not have.
    E823: a restart does not show it either, with the packet filter switched off after it. A
    person who resolved the alert is asked, and with a yes the load that is kept ends it."""
    await _without_a_controller(box)
    gateway = await box.db.get(GatewayConnection, box.id)
    gateway.site_id = None
    record = left_behind(
        box.org.id,
        box.id,
        resolved=False,
        feature=f"direct.gateway.{'alias' if what == 'an alias' else 'firewall_rule'}",
        operation="delete",
        minutes_ago=10,
    )
    if entry == "not-known":
        cut_off = {**record.payload["cut_off"], "restore_point": None}
        record.payload = {**record.payload, "cut_off": cut_off}
    box.db.add(record)
    await box.db.commit()

    async def _change(name: str, **said: Any) -> None:
        if what == "a rule":
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"), **said)
        else:
            alias = {"name": name, "content": ["192.0.2.7"]}
            await box.pages.create_live_alias(box.id, box.org.id, alias, **said)

    why = await _is_refused(box)

    # E850: there is no load to send anybody to.
    assert "oad the staged changes first" not in why
    ends = f"or a change of {what} on the gateway's own page that is kept (resolve the alert"
    # E848: refused itself, a change of a rule was named as the way on, as if another one.
    itself = "or this change, once the alert about them is resolved and it is kept, ends that"
    assert (itself if what == "a rule" else ends) in why
    with pytest.raises((AdapterConfirmationRequiredError, HTTPException)) as asked:
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    assert ends in str(asked.value)
    await box.pages.reboot_live_gateway(box.id, box.org.id, confirm_cut_off=True)
    box.firewall.clock = {
        "datetime": "Tue Dec 22 05:00:40 UTC 2026",
        "boottime": "Tue Dec 22 05:00:00 UTC 2026",
    }
    await _is_refused(box)
    await _resolve(box)
    with pytest.raises(AdapterConfirmationRequiredError, match="confirm that this change may"):
        await _change("first")
    assert box.firewall.saved == {}

    await _change("first", confirm_cut_off=True)

    await _change("second")
    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert len(box.firewall.running) == 2


async def test_a_page_that_cannot_ask_names_what_ends_a_resolved_record(box) -> None:
    """E848: with no site, the history entry gone and the alert resolved, a port forward was
    refused with "resolve the alert about it, which lets this change through"."""
    await _without_a_controller(box)
    gateway = await box.db.get(GatewayConnection, box.id)
    gateway.site_id = None
    rule = str(uuid4())
    box.firewall.saved[rule] = _page_rule("pass")  # corrected
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.db.add(left_behind(box.org.id, box.id, resolved=True, item=rule, minutes_ago=10))
    await box.db.commit()

    with pytest.raises(HTTPException) as refused:
        await box.pages.create_live_port_forward(box.id, box.org.id, {"interface": "wan"})

    said = str(refused.value.detail)
    assert "resolve the alert about it, which lets" not in said
    assert "oad the staged changes first" not in said
    assert "a change of a rule on the gateway's own page that is kept" in said
    await box.pages.push_firewall_rule(
        box.id, box.org.id, _page_rule("pass"), confirm_cut_off=True
    )
    assert await firewall_service.held_back(box.db, box.id, box.firewall.client()) == []


@pytest.mark.parametrize("asked_by", ["restart", "ipsec"])
async def test_a_site_for_the_gateway_ends_the_record_of_a_deletion_too(
    box, asked_by: str
) -> None:
    """E823: with no site and the history entry gone, the refusals left out one of the two
    ways on: a gateway that gets a site gets a staged load, and one that is kept ends it."""
    await _without_a_controller(box)
    gateway = await box.db.get(GatewayConnection, box.id)
    gateway.site_id = None
    box.db.add(
        left_behind(box.org.id, box.id, resolved=True, operation="delete", minutes_ago=10)
    )
    await box.db.commit()

    async def _why() -> str:
        page = box.pages
        send = page.reboot_live_gateway if asked_by == "restart" else page.apply_live_ipsec_changes
        with pytest.raises(AdapterConfirmationRequiredError) as asked:
            await send(box.id, box.org.id)
        return str(asked.value)

    assert "a staged load that is kept (a gateway needs a site for one)" in await _why()
    assert await _rows(box, LOAD) == []
    gateway.site_id = box.site.id
    await box.db.commit()

    assert "a staged load that is kept" in await _why()
    await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)


async def test_a_restart_ends_the_record_of_a_traffic_shaper_change(box) -> None:
    """E823: the traffic shaper is not in the packet filter, so a firewall that started with
    such a change and answers FreeSDN goes on ending its record, as the question says."""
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

    with pytest.raises(AdapterConfirmationRequiredError, match="a restart from the gateway's own"):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    box.firewall.clock = {
        "datetime": "Tue Dec 22 05:00:40 UTC 2026",
        "boottime": "Tue Dec 22 05:00:00 UTC 2026",
    }

    await box.pages.reboot_live_gateway(box.id, box.org.id)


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
    # What lets a load through comes first (E876).
    said = str(refused.value.detail)
    assert said.index("resolves the alert about it") < said.index("Then load the staged changes")
    assert box.firewall.lets_freesdn_in()


async def test_a_corrected_rule_is_over_once_its_load_is_kept(box) -> None:
    """E823: what ends it then. Corrected on the firewall and applied there, the rule is asked
    about until FreeSDN has loaded it and still got in, and not after that. E876: that load is
    not made before a person resolved the alert, and none is named before."""
    rule = await _page_not_put_back(box)
    box.firewall.saved[rule]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    with pytest.raises(AdapterConfirmationRequiredError, match="resolves the alert about it"):
        await box.pages.reboot_live_gateway(box.id, box.org.id)
    await _resolve(box)
    with pytest.raises(AdapterConfirmationRequiredError, match="load them under Pending changes"):
        await box.pages.reboot_live_gateway(box.id, box.org.id)

    await _press_apply(box, (await _the_load(box)).id, confirmed=True)

    assert [alert.status for alert in await _alerts(box)] == ["resolved"]
    await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    await box.pages.reboot_live_gateway(box.id, box.org.id)


async def test_a_staged_load_without_its_way_back_runs_only_when_told_to(box) -> None:
    """E208: OPNsense keeps a limited history. A staged load whose entry from before the
    first change was dropped ran all the same: it cut FreeSDN off, and what FreeSDN then
    asked for was not there."""
    await _staged_rule(box, BLOCKS)
    load = await _the_load(box)
    box.firewall.history = box.firewall.history[-1:]

    with pytest.raises(AdapterConfirmationRequiredError, match="no longer finds") as asked:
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

    # The same one: another for each refused try was announced each time (E889).
    (again,) = await _alerts(box)
    assert (again.id, again.status, again.occurrence_count) == (alert.id, "firing", 1)
    assert (again.resolved_at, again.severity) == (None, "critical")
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
        None, [], SimpleNamespace(applied_at=began, sent_to={path: 1}), entries[-1], entries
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


async def test_a_write_stopped_while_the_firewall_had_it_may_have_saved(box) -> None:
    """E708: a request stopped then said that it had sent nothing, so its save counted as
    somebody else's, and the next change on the page was refused for it."""
    await _staged_rule(box, HARMLESS)
    stopped = await _stage(box, RULE, HARMLESS)

    def _stopped() -> None:
        raise asyncio.CancelledError

    box.firewall.after_saving = _stopped
    with pytest.raises(asyncio.CancelledError):
        await _apply(box, stopped)
    # As the sweep leaves it.
    await box.db.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.id == stopped)
        .values(status="reconciliation_required", updated_at=datetime.now(UTC))
    )
    await box.db.commit()

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert len(box.firewall.running) == 3


@pytest.mark.parametrize("made", ["on-the-page", "staged"])
@pytest.mark.parametrize("readable", [True, False], ids=["read", "read-fails"])
async def test_a_restored_entry_brings_back_what_cut_freesdn_off(
    box, monkeypatch, made: str, readable: bool
) -> None:
    """E716: a rule that cut FreeSDN off was removed on the firewall, and FreeSDN never looked
    at it again. Somebody restored a history entry that holds it, and a restart started it
    with nobody asked. Not known whether it is back: as before."""
    await (_page_cut_off(box) if made == "on-the-page" else _cut_off(box))
    blocking = _blocking(box)
    rule = box.firewall.saved.pop(blocking)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await settle_from_poll(box.db, box.id, box.firewall.client())
    # It can have been the admin's save as well, until a person says that is dealt with (E873).
    await _resolve(box)
    assert await firewall_service.held_back(box.db, box.id, box.firewall.client()) == []

    box.firewall.saved[blocking] = rule
    box.firewall.keep(ADMIN, "/diag_confbak.php made changes")
    if not readable:
        monkeypatch.setattr(
            OPNsenseClient, "get_firewall_rule", AsyncMock(side_effect=RuntimeError("unreadable"))
        )
        assert await firewall_service.held_back(box.db, box.id, box.firewall.client()) == []
        return
    box.firewall.calls.clear()

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await box.pages.reboot_live_gateway(box.id, box.org.id)

    assert "A restart starts them" in str(asked.value)
    # One read more, and no other.
    reads = [path for path in box.firewall.calls if path.endswith(f"/getRule/{blocking}")]
    assert len(reads) == 1
    with pytest.raises(HTTPException) as refused:
        await box.pages.apply_live_ipsec_changes(box.id, box.org.id)
    assert refused.value.status_code == 409
    assert "/api/ipsec/service/reconfigure" not in box.firewall.calls
    assert box.firewall.lets_freesdn_in()
    # What clears it is there again: the alert about a page's change, a staged one's load.
    if made == "on-the-page":
        assert "firing" in [alert.status for alert in await _alerts(box)]
    else:
        assert await _the_load(box)
        assert "Saved, not running" in (await _rows(box, RULE))[0].notes

    del box.firewall.saved[blocking]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await box.pages.reboot_live_gateway(box.id, box.org.id)
    assert "/api/core/system/reboot" in box.firewall.calls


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
    assert f"{ADMINS_SAVE} by {ADMIN}" in load.notes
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
    rule into effect that FreeSDN had just kept from running. E804: "remove or change them
    first" was half true, as FreeSDN does not see that a change was corrected (E763). E873:
    nor does it see whether it was that rule, so removing it is not all it takes."""
    await _page_cut_off(box)

    with pytest.raises(AdapterConfirmationRequiredError) as refused:
        await box.pages.reboot_live_gateway(box.id, box.org.id)

    assert "A restart starts them" in str(refused.value)
    assert "removing FreeSDN's own does not have to be enough" in str(refused.value)
    assert "once it is kept: opnsense.firewall.apply under Pending changes" in str(refused.value)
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
    box.firewall.load_rules()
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


# ── a load whose end is on no record (E877) ──────────────────────────────────


class _Stopped(BaseException):
    """FreeSDN's process ends here."""


def _no_database(*_args: Any, **_kwargs: Any) -> Any:
    raise OperationalError("INSERT", {}, ConnectionResetError())


async def _stopped_while_it_loads(f: Any, door: str) -> None:
    """A rule that blocks FreeSDN is loaded from there, and FreeSDN ends before it looks whether
    it still gets in. Let in at the console, where the packet filter is switched off."""

    def _stop() -> None:
        raise _Stopped

    f.firewall.while_loading = _stop
    if door == "a-staged-load":
        await _staged_rule(f, BLOCKS)
        with pytest.raises(_Stopped):
            await _press_apply(f, (await _the_load(f)).id, confirmed=True)
    else:
        with pytest.raises(_Stopped):
            await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("block"))
    await f.db.rollback()
    assert not f.firewall.lets_freesdn_in() and await _alerts(f) == []
    f.firewall.filter_on = False


async def _nobody_at_work(f: Any) -> None:
    """The change FreeSDN was at when it ended is found by the sweep."""
    for row in await _rows(f, LOAD, "direct.gateway.firewall_rule", status="applying"):
        row.updated_at = datetime.now(UTC) - timedelta(minutes=6)
    await f.db.commit()
    await AdapterStagingService(f.db)._recover_stale_applying(f.org.id)


async def _lockout_not_recorded(f: Any, monkeypatch: pytest.MonkeyPatch, door: str) -> None:
    """A load from there cuts FreeSDN off, which runs the previous rules again and cannot
    write that to its database."""
    if door == "a-staged-load":
        await _staged_rule(f, BLOCKS)
        f.firewall.keep(ADMIN, ADMINS_SAVE)
    else:
        f.firewall.while_loading = _admin_saves(f)
    with monkeypatch.context() as patched:
        # The first write of the record.
        patched.setattr(opnsense_waiting_loads, "_settle_unrecorded", _no_database)
        with pytest.raises((HTTPException, AdapterError), match="loaded the previous rules"):
            if door == "a-staged-load":
                await _press_apply(f, (await _the_load(f)).id, confirmed=True)
            else:
                await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("block"))
    assert await _alerts(f) == [] and _blocking(f)


@pytest.mark.parametrize("door", [*_RESTARTS, *_SERVICES])
@pytest.mark.parametrize("load", ["a-staged-load", "a-page-rule"])
async def test_a_load_freesdn_did_not_see_the_end_of_is_asked_about(
    box, monkeypatch, load: str, door: str
) -> None:
    """E877: FreeSDN ended between a load that cut it off and the record of that. Nothing was
    recorded, and the firewall's next restart started that rule unasked."""
    await _stopped_while_it_loads(box, load)
    if door in ("a-tunnel", "a-distribution"):
        # Asked before the firewall's turn, where a load under way is no news. (Each of their
        # writes is asked about again in the turn.)
        await _nobody_at_work(box)

    why = await _asked(box, door, monkeypatch)

    assert why is not None and "may have cut FreeSDN off" in why
    (alert,) = await _firing(box)
    assert alert.severity == "critical" and "how its last load ended is not known" in alert.title
    box.firewall.saved.clear()
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _resolve(box)
    assert await _asked(box, door, monkeypatch) is None
    assert await _firing(box) == []


async def test_a_kept_load_ends_the_record_of_one_not_seen(box, monkeypatch) -> None:
    """E877: with the rule corrected, a load of all that is saved that FreeSDN gets in after
    says that nothing saved there cuts it off."""
    await _lockout_not_recorded(box, monkeypatch, "a-staged-load")
    assert "may have cut FreeSDN off" in str(await _asked(box, "restart", monkeypatch))
    assert "The last load may have cut FreeSDN off" in (await _the_load(box)).notes

    await _apply(box, await _stage(box, RULE, {}, "delete", _blocking(box)))
    await _apply(box, (await _the_load(box)).id)

    assert [alert.status for alert in await _alerts(box)] == ["resolved"]
    assert await _asked(box, "restart", monkeypatch) is None


@pytest.mark.parametrize("door", ["a-staged-load", "a-page-rule"])
async def test_a_lockout_that_could_not_be_recorded_is_asked_about(
    box, monkeypatch, door: str
) -> None:
    """E877: FreeSDN saw that the load cut it off, ran the previous rules again and could not
    write that to its database. It went to the log only."""
    await _lockout_not_recorded(box, monkeypatch, door)

    assert "may have cut FreeSDN off" in str(await _asked(box, "restart", monkeypatch))
    assert len(await _firing(box)) == 1


async def test_a_load_that_ends_as_it_should_leaves_nothing(box) -> None:
    """E877: no alert goes out about an ordinary load, not even for a moment: people and
    services are told of each."""
    await _staged_rule(box, HARMLESS)
    await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    box.firewall.after_saving = _admin_blocks(box)
    with pytest.raises(AdapterError, match="loaded the previous rules"):
        await _load_from(box, "a-page-rule")

    made = await _rows(box, RULE, LOAD, "direct.gateway.firewall_rule")
    assert not any("load_sent" in row.payload for row in made)
    assert ["not known" in alert.title for alert in await _alerts(box)] == [False]


async def test_a_kept_load_is_no_news_when_its_note_stays(box, monkeypatch) -> None:
    """E877: what FreeSDN notes before a load is taken back without waiting for the row, so it
    can stay. A load that was kept is still no reason to ask."""
    await _staged_rule(box, HARMLESS)
    with monkeypatch.context() as patched:
        patched.setattr(AdapterStagingService, "_note_sent_to", AsyncMock())
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    (load,) = await _rows(box, LOAD)
    assert load.payload["load_sent"]["load"] == LOAD

    assert await _asked(box, "restart", monkeypatch) is None
    assert await _alerts(box) == []


async def test_the_poll_says_that_a_load_was_not_seen(box, monkeypatch) -> None:
    """E877: also when FreeSDN does not reach the firewall any more, and only once the change is
    known to be over: one that is under way is no news."""
    await _stopped_while_it_loads(box, "a-page-rule")
    box.firewall.filter_on = True

    @contextlib.asynccontextmanager
    async def _session() -> AsyncIterator[Any]:
        yield box.db

    monkeypatch.setattr(firewall_monitor, "CelerySessionLocal", _session)
    await firewall_monitor._poll_firewall_health()
    (row,) = await _rows(box, "direct.gateway.firewall_rule")
    assert row.status == "applying" and await _alerts(box) == []

    await _nobody_at_work(box)
    await firewall_monitor._poll_firewall_health()
    await firewall_monitor._poll_firewall_health()

    (alert,) = await _alerts(box)
    assert alert.status == "firing" and alert.occurrence_count == 1
    assert "was stopped meanwhile" in alert.message


@pytest.mark.parametrize("door", ["a-staged-load", "a-page-rule"])
async def test_a_load_that_cannot_be_noted_is_not_made(box, monkeypatch, door: str) -> None:
    """E877: with its database gone right before the load, FreeSDN could not write down either
    that it cut FreeSDN off."""
    if door == "a-staged-load":
        await _staged_rule(box, BLOCKS)
    goes_out = getattr(opnsense_waiting_loads, "load_goes_out", None)

    async def _not_noted(*args: Any) -> None:
        with monkeypatch.context() as patched:
            patched.setattr(device_writes, "ledger_session", _no_database)
            await goes_out(*args)

    monkeypatch.setattr(firewall_service, "load_goes_out", _not_noted, raising=False)
    saves, sent = len(box.firewall.history), len(box.firewall.calls)

    with pytest.raises(HTTPException) as refused:
        if door == "a-staged-load":
            await _press_apply(box, (await _the_load(box)).id, confirmed=True)
        else:
            await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))

    assert refused.value.status_code == 503 and "Nothing was loaded" in str(refused.value.detail)
    assert _loads(box, sent) == [] and len(box.firewall.history) == saves


@pytest.mark.parametrize("load", [1, 4], ids=["the-first-rule", "the-load-of-all-at-the-end"])
async def test_a_batch_stops_where_the_end_of_a_load_was_not_recorded(
    box, monkeypatch, load: int
) -> None:
    """E877: the database failed after the first rule of a batch was loaded, and the batch went
    on with the next load. After its last one the batch read as done, and nobody was asked
    about that load."""
    ids = [str(uuid4()) for _ in range(3)]
    box.firewall.saved = {item: {**HARMLESS, "enabled": "0"} for item in ids}
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    settle, ended = firewall_service.settle_direct_load, []

    async def _settles(*args: Any) -> Any:
        ended.append(args)
        return _no_database() if len(ended) == load else await settle(*args)

    monkeypatch.setattr(firewall_service, "settle_direct_load", _settles)

    with pytest.raises(OperationalError):
        await box.pages.bulk_rule_operation(box.id, box.org.id, "enable", ids)

    enabled = [box.firewall.saved[item]["enabled"] for item in ids]
    assert enabled == (["1", "0", "0"] if load == 1 else ["1", "1", "1"])
    (row,) = await _rows(box, "direct.gateway.firewall_rule.bulk")
    assert "load_sent" in row.payload


# ── a load that ends while something else is asked (E878) ─────────────────────


@pytest.mark.parametrize(
    ("staged", "path"),
    [
        (REBOOT, "/api/core/system/reboot"),
        ("opnsense.system.halt", "/api/core/system/halt"),
        ("opnsense.system.firmware_update", "/api/core/firmware/update"),
    ],
)
async def test_a_staged_restart_is_asked_about_when_its_turn_comes(
    box, monkeypatch, staged: str, path: str
) -> None:
    """E878: it was asked about before its turn. The load it waited for then cut FreeSDN off,
    and the restart started that rule unasked."""
    change = await _stage(box, staged, {})
    take, loads = device_slot.acquire_write_turn, [_page_cut_off]

    async def _after_a_load(*args: Any, **kwargs: Any) -> Any:
        while loads:
            await loads.pop()(box)
        return await take(*args, **kwargs)

    monkeypatch.setattr(device_slot, "acquire_write_turn", _after_a_load)

    with pytest.raises(AdapterConfirmationRequiredError, match="cut FreeSDN off"):
        await _press_apply(box, change, confirmed=True)

    assert path not in box.firewall.calls
    (row,) = await _rows(box, staged)
    assert row.status == "pending" and "cut FreeSDN off" in row.notes
    assert (await _press_apply(box, change, confirmed=True)).status == "applied"
    assert path in box.firewall.calls


@pytest.mark.parametrize("load", ["a-page-rule", "the-staged-load"])
async def test_a_question_does_not_end_the_record_of_a_lockout_meanwhile(
    box, monkeypatch, load: str
) -> None:
    """E878: what waits was read, then the firewall, which takes seconds, then what is marked.
    A load that cut FreeSDN off in between was marked and unknown to the first read, so its
    record was taken for one that is over."""
    rule = await _staged_rule(box, HARMLESS if load == "a-page-rule" else BLOCKS)
    runs = {rule.applied_response["uuid"]: {}}
    if load == "a-page-rule":
        box.firewall.load_rules()  # Apply in OPNsense
    else:
        box.firewall.keep(ADMIN, ADMINS_SAVE)
    answer, reads = box.firewall.answer, ["/api/firewall/filter_util/ruleStats"]

    async def _while_it_loads() -> httpx.Response:
        # (Its own session: what the question has read stays as it was.)
        same = {"expire_on_commit": False, "join_transaction_mode": "create_savepoint"}
        async with AsyncSession(bind=box.db.bind, autoflush=False, **same) as own:
            f = SimpleNamespace(**{**vars(box), "db": own, "pages": GatewayService(own)})
            with pytest.raises((AdapterError, HTTPException), match="loaded the previous rules"):
                if load == "a-page-rule":
                    f.firewall.while_loading = _admin_saves(f)
                    await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("block"))
                else:
                    await _press_apply(f, (await _the_load(f)).id, confirmed=True)
        return httpx.Response(200, json={"stats": runs})

    def _answer(request: httpx.Request) -> Any:
        if request.url.path in reads:
            reads.clear()
            return _while_it_loads()
        return answer(request)

    monkeypatch.setattr(box.firewall, "answer", _answer)

    await held_back(box.db, box.id, box.firewall.client())

    assert reads == [] and _blocking(box)
    assert len(await _firing(box)) == 1
    # By its name, and with where to go back to: not as a change FreeSDN does not know.
    named = "direct.gateway.firewall_rule" if load == "a-page-rule" else RULE
    assert f"cut FreeSDN off: {named} create of" in str(await _asked(box, "restart", monkeypatch))


# ── aliases somebody saved in OPNsense and nobody loaded (E990) ──────────────

#: What the table of an admin's alias holds, and what they saved in it since: each cuts
#: FreeSDN off once it is loaded. (Its rule blocks the alias, or lets only the alias in.)
_NOT_LOADED = {
    "added-to-a-block-list": ("192.0.2.50", "192.0.2.50\n198.51.100.9"),
    "removed-from-an-allow-list": ("192.0.2.50\n198.51.100.9", "192.0.2.50"),
    "one-in-the-place-of-another": ("192.0.2.50", "198.51.100.9"),
}
_FILLS = ["an-alias", "a-staged-load", "a-distribution"]


def _an_admins_alias(f: Any, runs: str, saved: str, action: str = "block", **more: Any) -> None:
    """An alias of an admin's: loaded with ``runs`` and saved with ``saved`` since, with which
    its rule does ``action``."""
    alias = {"name": "office", "type": "host", "enabled": "1", "table": True, **more}
    f.firewall.running[_THEIRS] = {**alias, "action": "pass", "content": runs}
    f.firewall.saved[_THEIRS] = {**alias, "action": action, "content": saved}
    f.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{_THEIRS} made changes")


async def _filling(f: Any, door: str) -> Callable[..., Awaitable[Any]]:
    """A load that fills the alias tables from there, each time it is called."""
    if door == "a-distribution":
        return lambda **_: _distributed_alias(f)
    if door == "a-staged-load":
        await _staged_rule(f, HARMLESS)
        load = (await _the_load(f)).id
        return lambda confirmed=False: _press_apply(f, load, confirmed=confirmed)
    hosts = {"name": "hosts", "type": "host", "content": ["192.0.2.9"]}
    return lambda confirmed=False: f.pages.create_live_alias(
        f.id, f.org.id, hosts, confirm_cut_off=confirmed
    )


async def _why_not(fill: Callable[..., Awaitable[Any]]) -> str:
    """Why that load is not made: a question, or a refusal where nobody can be asked."""
    with pytest.raises((AdapterConfirmationRequiredError, HTTPException)) as why:
        await fill()
    if isinstance(why.value, HTTPException):
        assert why.value.status_code == 409
        return str(why.value.detail)
    return str(why.value)


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize("door", _FILLS)
@pytest.mark.parametrize("how", _NOT_LOADED)
async def test_an_alias_nobody_loaded_is_named_before_a_load_fills_it(
    box, has_timer: bool, door: str, how: str
) -> None:
    """E990: an admin saved an alias that cuts FreeSDN off and never pressed Apply. The next
    load of the aliases by FreeSDN filled its table, and what FreeSDN went back to held the
    alias too: FreeSDN stayed out, unasked. After Apply in OPNsense, which starts what waits
    as well, nothing is asked."""
    box.firewall.has_timer = has_timer
    _an_admins_alias(box, *_NOT_LOADED[how])
    fill = await _filling(box, door)
    saves, sent = len(box.firewall.history), len(box.firewall.calls)

    why = await _why_not(fill)

    assert "not loaded yet: alias office." in why and "press Apply there or undo it" in why
    assert ("A distribution cannot ask" in why) is (door == "a-distribution")
    assert _loads(box, sent) == [] and len(box.firewall.history) == saves
    assert box.firewall.lets_freesdn_in() and await _alerts(box) == []

    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.load_rules()
    await (await _filling(box, door))()
    assert _loads(box, sent) and box.firewall.lets_freesdn_in()


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize("kind", ["host", "urltable"])
async def test_an_alias_switched_off_and_not_loaded_is_named(
    box, has_timer: bool, kind: str
) -> None:
    """E1031: an admin switched the alias of allowed addresses off and did not apply that. A
    load empties its table, and FreeSDN is in it."""
    box.firewall.has_timer = has_timer
    _an_admins_alias(box, "198.51.100.9", "198.51.100.9", type=kind)
    box.firewall.saved[_THEIRS]["enabled"] = "0"
    box.firewall.history[-1] = (
        box.firewall.newest,
        ADMIN,
        f"/api/firewall/alias/toggle_item/{_THEIRS} made changes",
        copy.deepcopy(box.firewall.saved),
    )
    fill = await _filling(box, "an-alias")

    assert "not loaded yet: alias office." in await _why_not(fill)

    box.firewall.load_rules()  # Apply in OPNsense
    await fill()


@pytest.mark.parametrize("door", ["an-alias", "a-staged-load"])
async def test_a_load_that_fills_an_alias_nobody_loaded_goes_out_with_a_yes(box, door) -> None:
    """E990: the person who was asked knows the alias, and says so."""
    _an_admins_alias(box, "192.0.2.50", "192.0.2.51", action="pass")
    fill = await _filling(box, door)
    assert "alias office" in await _why_not(fill)

    await fill(confirmed=True)

    assert box.firewall.running[_THEIRS]["content"] == "192.0.2.51"


@pytest.mark.parametrize("door", _FILLS)
@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
async def test_a_firewall_with_every_alias_loaded_is_not_asked_about(
    box, door: str, has_timer: bool
) -> None:
    """E990: saved and loaded are written differently (a range is loaded as networks, IPv6 in
    its short form), and what FreeSDN cannot compare is no reason to ask."""
    box.firewall.has_timer = has_timer
    for name, kind, saved, runs in (
        ("ranges", "host", "192.0.2.1-192.0.2.5", "192.0.2.1\n192.0.2.2/31\n192.0.2.4/31"),
        ("twice", "network", "192.0.2.7\n192.0.2.7/32", "192.0.2.7"),
        ("long", "host", "2001:DB8:0::7", "2001:db8::7"),
        ("networks", "network", "192.0.2.9/24\n192.0.2.128/25", "192.0.2.0/24"),
        ("names", "host", "host.example.com", "203.0.113.4"),
        ("nested", "networkgroup", "ranges\nnetworks", "192.0.2.0/24"),
        ("excepted", "network", "192.0.2.0/24\n!192.0.2.9", "192.0.2.0/24\n!192.0.2.9"),
        ("lists", "urltable", "https://example.com/list", "203.0.113.0/24"),
        ("seen", "external", "", "203.0.113.9"),
        ("ports", "port", "443\n8443", ""),
    ):
        alias = {"name": name, "type": kind, "enabled": "1", "table": True, "action": "pass"}
        item = str(uuid4())
        box.firewall.running[item] = {**alias, "content": runs}
        box.firewall.saved[item] = {**alias, "content": saved}
        box.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{item} made changes")
    switched_off = {"name": "off", "type": "host", "enabled": "0", "content": "192.0.2.8"}
    box.firewall.saved[str(uuid4())] = {**switched_off, "table": True, "action": "pass"}
    fill = await _filling(box, door)
    sent = len(box.firewall.calls)

    await fill()

    assert _loads(box, sent)


@pytest.mark.parametrize("door", ["a-page-rule", "a-nat-rule", "a-staged-nat-load"])
async def test_a_load_that_fills_no_table_does_not_ask_about_aliases(box, door: str) -> None:
    """E990: those tables stay as they are with a load of the rules alone, and one that goes
    out reads nothing for it."""
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    if door == "a-staged-nat-load":
        load = await (await _ready(box, door))()
        assert load.status == "applied"
    else:
        await _load_from(box, door)

    assert box.firewall.lets_freesdn_in()
    assert not [call for call in box.firewall.calls if "/alias" in call]


@pytest.mark.parametrize("door", ["an-alias", "a-staged-load"])
async def test_both_reasons_to_ask_come_in_one_question(box, door: str) -> None:
    """E990: with a key that may not read the history the same load was asked about already,
    and the person answers once."""
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    fill = await _filling(box, door)
    box.firewall.history_readable = False

    why = await _why_not(fill)

    assert "Diagnostics: Configuration History" in why and "alias office" in why


@pytest.mark.parametrize("door", ["an-alias", "a-staged-load"])
async def test_an_alias_whose_table_cannot_be_read_is_asked_about(box, door: str) -> None:
    """E1037: that takes a right of its own. Without it the alias counted as one that is loaded,
    and a load that filled it with what an admin had saved went out unasked. FreeSDN says that
    it cannot tell, and which right it lacks."""
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    box.firewall.tables_readable = False
    fill = await _filling(box, door)

    why = await _why_not(fill)

    assert "FreeSDN cannot tell whether this was loaded" in why and "alias office" in why
    assert 'lacks the OPNsense right "Diagnostics: PF Table IP addresses"' in why
    assert box.firewall.lets_freesdn_in()

    box.firewall.saved[_THEIRS]["action"] = "pass"
    await fill(confirmed=True)

    assert box.firewall.running[_THEIRS]["content"] == _NOT_LOADED["added-to-a-block-list"][1]


async def test_freesdns_own_waiting_alias_is_not_asked_about(box) -> None:
    """E990: the load goes back to before the alias changes FreeSDN saved itself."""
    alias = {"name": "hosts", "type": "host", "content": "192.0.2.9"}
    await _apply(box, await _stage(box, ALIAS, alias))
    (own,) = box.firewall.saved
    box.firewall.saved[own] |= {**alias, "enabled": "1", "table": True}

    await _press_apply(box, (await _the_load(box)).id)

    assert box.firewall.running[own]["content"] == "192.0.2.9"


@pytest.mark.parametrize(
    ("since", "door"),
    [("nobody", "an-alias"), ("nobody", "a-staged-load"), ("somebody", "a-staged-load")],
)
async def test_an_alias_in_what_let_freesdn_in_is_asked_about(box, since: str, door: str) -> None:
    """E1010: a page's rule cut FreeSDN off, and FreeSDN got in again with the configuration
    from before it. That holds an alias an admin saved and never applied, and the next load of
    the aliases counted it as known to be safe. ``since``: who saved while that rule loaded."""
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    box.firewall.while_loading = _admin_saves(box) if since == "somebody" else None
    with pytest.raises(AdapterError):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    if since == "somebody":
        blocks = {i for i, made in box.firewall.saved.items() if made["action"] == "block"}
        (own,) = blocks - {_THEIRS}
        del box.firewall.saved[own]
        box.firewall.keep(ADMIN, ADMINS_SAVE)
    assert box.firewall.lets_freesdn_in() and _THEIRS in box.firewall.saved
    fill = await _filling(box, door)
    sent = len(box.firewall.calls)

    assert "not loaded yet: alias office." in await _why_not(fill)
    assert _loads(box, sent) == [] and box.firewall.lets_freesdn_in()


# ── loads that fill the alias tables besides FreeSDN's own of them (E1032, E1033) ──


@pytest.mark.parametrize("door", ["a-page-rule", "a-nat-rule", "a-staged-nat-load", "ipsec"])
async def test_before_26_1_each_load_of_the_rules_asks_about_an_alias(box, door: str) -> None:
    """E1032: up to 25.7 OPNsense fills the alias tables with every reload of its rules. FreeSDN
    asked before a load of the aliases only, so a rule from the page (or an IPsec apply) loaded
    the alias somebody had saved, and FreeSDN was out."""
    box.firewall.has_timer = box.firewall.before_26_1 = True
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    if door == "ipsec":

        async def make() -> Any:
            return await box.pages.apply_live_ipsec_changes(box.id, box.org.id)

    elif door == "a-staged-nat-load":
        await _staged_rule(box, HARMLESS)
        load = await _stage(box, SOURCE_NAT_LOAD, {})

        async def make() -> Any:
            return await _press_apply(box, load)

    else:

        async def make() -> Any:
            return await _load_from(box, door)

    saves = len(box.firewall.history)

    why = await _why_not(make)

    assert "not loaded yet: alias office." in why and "press Apply there or undo it" in why
    assert box.firewall.lets_freesdn_in() and len(box.firewall.history) == saves
    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.load_rules()
    await make()
    assert box.firewall.lets_freesdn_in()


_PEER = WireGuardPeerRequest(
    name="laptop",
    public_key="cGVlcnB1YmxpY2tleWZvcnRlc3RzMDAwMDAwMDAwMDA=",
    tunnel_address="198.51.100.130/32",
).model_dump()
_WIREGUARD = ["a-peer", "a-staged-apply", "a-start", "a-staged-start"]


async def _wireguard(f: Any, door: str) -> Callable[..., Awaitable[Any]]:
    """A change to WireGuard from there, each time it is called."""
    pages, about = f.pages, (f.id, f.org.id)
    if door == "a-peer":
        return lambda confirmed=False: pages.create_live_wireguard_peer(
            *about, _PEER, confirm_cut_off=confirmed
        )
    if door == "a-start":
        return lambda confirmed=False: pages.control_live_service(
            *about, "wireguard", "start", confirm_cut_off=confirmed
        )
    if door == "a-staged-start":
        change = await _stage(f, "opnsense.services.start", {}, target_id="wireguard")
    else:
        change = await _stage(f, "opnsense.vpn.wireguard.apply", {})
    return lambda confirmed=False: _press_apply(f, change, confirmed=confirmed)


def _wireguard_loads(f: Any) -> list[str]:
    return [call for call in f.firewall.calls if call in _WIREGUARD_LOADS]


@pytest.mark.parametrize("has_timer", [True, False], ids=["26.1", "from-26.7"])
@pytest.mark.parametrize("door", _WIREGUARD)
async def test_a_wireguard_change_asks_before_it_fills_an_alias(
    box, door: str, has_timer: bool
) -> None:
    """E1033: OPNsense follows a change to WireGuard with a full reload of its rules and
    aliases. A peer made on the page loaded the alias an admin had saved and not applied, and
    FreeSDN was out, with nothing to put back. A staged one stays under Pending changes."""
    box.firewall.has_timer = has_timer
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    change = await _wireguard(box, door)
    saves = len(box.firewall.history)

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await change()

    why = str(asked.value)
    assert "not loaded yet: alias office." in why and "press Apply there or undo it" in why
    assert _wireguard_loads(box) == [] and len(box.firewall.history) == saves
    assert box.firewall.lets_freesdn_in() and await _alerts(box) == []
    if "staged" in door:
        staged = await _rows(box, "opnsense.vpn.wireguard.apply", "opnsense.services.start")
        assert [row.status for row in staged] == ["pending"]
    box.firewall.saved[_THEIRS]["action"] = "pass"

    await change(confirmed=True)

    assert box.firewall.running[_THEIRS]["content"] == _NOT_LOADED["added-to-a-block-list"][1]
    assert await _alerts(box) == []


@pytest.mark.parametrize("door", ["on-the-page", "staged"])
async def test_a_start_of_openvpn_asks_before_it_fills_an_alias(box, door: str) -> None:
    """OPNsense follows the start of an older OpenVPN server with a full reload, aliases and
    all. The alias an admin had saved and not applied was loaded, and nobody was asked."""
    box.firewall.has_timer = False
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    if door == "staged":
        change = await _stage(box, "opnsense.services.start", {}, target_id="openvpn")

    async def start(confirmed: bool = False) -> Any:
        if door == "staged":
            return await _press_apply(box, change, confirmed=confirmed)
        return await box.pages.control_live_service(
            box.id, box.org.id, "openvpn", "start", confirm_cut_off=confirmed
        )

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await start()

    assert "not loaded yet: alias office." in str(asked.value)
    assert _OPENVPN_START not in box.firewall.calls and box.firewall.lets_freesdn_in()
    box.firewall.saved[_THEIRS]["action"] = "pass"

    await start(confirmed=True)

    assert box.firewall.calls.count(_OPENVPN_START) == 1
    assert box.firewall.running[_THEIRS]["content"] == _NOT_LOADED["added-to-a-block-list"][1]


async def test_a_change_with_two_reasons_to_ask_names_both(box) -> None:
    """E1033: one yes goes for the rule that cut FreeSDN off and for the alias."""
    await _page_cut_off(box)
    await _resolve(box)
    box.firewall.saved["office"] = {
        **{"name": "office", "type": "host", "enabled": "1", "table": True, "action": "pass"},
        "content": "192.0.2.50",
    }

    with pytest.raises(AdapterConfirmationRequiredError) as asked:
        await (await _wireguard(box, "a-peer"))()

    assert "direct.gateway.firewall_rule create of " in str(asked.value)
    assert "not loaded yet: alias office." in str(asked.value)


@pytest.mark.parametrize("door", _WIREGUARD)
async def test_a_wireguard_change_that_cuts_freesdn_off_is_said(box, door: str) -> None:
    """E1033: an admin's saved rule went live with a change to WireGuard. That was reported as
    done, with no alert, and FreeSDN could not reach the firewall any more. Nothing is put
    back, and the text does not say so."""
    _admin_blocks(box)()
    change = await _wireguard(box, door)

    with pytest.raises((AdapterError, HTTPException)) as failed:
        await change(confirmed=True)

    said = str(getattr(failed.value, "detail", failed.value))
    assert "cannot reach the firewall over a new connection since a WireGuard change" in said
    assert "Nothing was put back" in said and not box.firewall.lets_freesdn_in()
    (alert,) = await _firing(box)
    assert alert.severity == "critical" and "Nothing was put back" in alert.message
    assert "a person who may change the firewall resolves the alert" in alert.message
    if door == "a-peer":
        (row,) = await _rows(box, "direct.gateway.wireguard.peer")
        assert row.status == "reconciliation_required"
    if "staged" in door:
        (row,) = await _rows(box, "opnsense.vpn.wireguard.apply", "opnsense.services.start")
        assert row.status == "failed" and "Nothing was put back" in row.failure_reason
    # Let in at the console, the firewall holds that rule still: the next one asks.
    box.firewall.filter_on = False
    assert "a saved change FreeSDN does not know" in await _why_not(
        await _wireguard(box, "a-peer")
    )


@pytest.mark.parametrize("staged", [False, True], ids=["on-the-page", "staged"])
@pytest.mark.parametrize(
    ("service", "said"), [("pf", "the packet filter"), ("openvpn", "OpenVPN")]
)
async def test_a_start_that_cuts_freesdn_off_is_said(
    box, service: str, said: str, staged: bool
) -> None:
    """The start of the packet filter, or of OpenVPN, loads what an admin saved as well. It was
    reported as done, with no alert, and FreeSDN could not reach the firewall any more."""
    _admin_blocks(box)()

    with pytest.raises((AdapterError, HTTPException)) as failed:
        if staged:
            change = await _stage(box, "opnsense.services.start", {}, target_id=service)
            await _press_apply(box, change, confirmed=True)
        else:
            await box.pages.control_live_service(
                box.id, box.org.id, service, "start", confirm_cut_off=True
            )

    text = str(getattr(failed.value, "detail", failed.value))
    assert f"over a new connection since a start of {said}. OPNsense loads" in text
    assert "Nothing was put back" in text and "WireGuard" not in text
    (alert,) = await _firing(box)
    assert alert.severity == "critical" and f"since a start of {said}" in alert.message


@pytest.mark.parametrize("staged", [False, True], ids=["on-the-page", "staged"])
async def test_an_ipsec_apply_that_cuts_freesdn_off_is_said(box, staged: bool) -> None:
    """E1375: as with WireGuard, whose apply alone was looked after."""
    _admin_blocks(box)()

    with pytest.raises((AdapterError, HTTPException)) as failed:
        if staged:
            await _press_apply(box, await _stage(box, IPSEC, {}), confirmed=True)
        else:
            await box.pages.apply_live_ipsec_changes(box.id, box.org.id, confirm_cut_off=True)

    text = str(getattr(failed.value, "detail", failed.value))
    assert "over a new connection since an IPsec change. OPNsense loads" in text
    assert "or the tunnel of this change itself" in text and "Nothing was put back" in text
    (alert,) = await _firing(box)
    assert alert.severity == "critical" and "since an IPsec change" in alert.message


@pytest.mark.parametrize("service", ["pf", "openvpn"])
async def test_a_start_that_leaves_freesdn_in_is_done(box, service: str) -> None:
    await box.pages.control_live_service(box.id, box.org.id, service, "start")

    assert await _alerts(box) == []


async def test_a_lost_answer_of_a_wireguard_change_is_looked_after_too(box, monkeypatch) -> None:
    """E1033: OPNsense loads the rules before it answers."""
    _admin_blocks(box)()
    answer = box.firewall.answer

    def _loses_it(request: httpx.Request) -> httpx.Response:
        answered = answer(request)
        if request.url.path in _WIREGUARD_LOADS:
            raise httpx.ReadTimeout("no answer", request=request)
        return answered

    monkeypatch.setattr(box.firewall, "answer", _loses_it)
    change = await _wireguard(box, "a-staged-apply")

    with pytest.raises(HTTPException, match="since a WireGuard change"):
        await change(confirmed=True)

    assert len(await _firing(box)) == 1


class _OtherSide:
    """The gateway at the other end of a tunnel: it takes everything."""

    async def __aenter__(self) -> _OtherSide:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None

    async def push_vpn_config(self, _mac: str, _config: Any) -> AdapterResult:
        return AdapterResult.ok({"configured": True})

    async def remove_vpn_config(self, *_args: Any, **_kwargs: Any) -> AdapterResult:
        return AdapterResult.ok()


async def _a_tunnel(f: Any, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Any]:
    """A WireGuard tunnel between this firewall and another gateway, and what writes it."""
    other = Controller(
        site_id=f.site.id,
        name="branch",
        controller_type="opnsense",
        host="192.0.2.2",
        port=443,
    )
    f.db.add(other)
    await f.db.flush()
    sides = [
        Device(
            name=name,
            site_id=f.site.id,
            controller_id=controller_id,
            device_type="gateway",
            mac_address=mac,
            status="online",
        )
        for name, controller_id, mac in (
            ("edge", f.id, "00:00:5e:00:53:01"),
            ("branch", other.id, "00:00:5e:00:53:02"),
        )
    ]
    f.db.add_all(sides)
    await f.db.commit()

    def _adapter(_self: Any, device: Any, *_args: Any) -> Any:
        if device.id != sides[0].id:
            return _OtherSide()
        adapter: Any = adapter_registry.create_adapter()

        async def _opens() -> None:
            f.firewall.connect(adapter.client)

        monkeypatch.setattr(adapter.client, "connect", _opens)
        return adapter

    async def _removes(self: Any, *_args: Any, **_kwargs: Any) -> AdapterResult:
        await self.client.apply_wireguard_changes(force=True)
        return AdapterResult.ok()

    monkeypatch.setattr(VPNOrchestrationService, "_gateway_adapter", _adapter)
    monkeypatch.setattr(_Adapter, "remove_vpn_config", _removes)
    monkeypatch.setattr(_Adapter, "side_renamed", AsyncMock(return_value=None))
    tunnel = SimpleNamespace(
        id=uuid4(),
        organization_id=f.org.id,
        site_a_id=f.site.id,
        site_b_id=f.site.id,
        gateway_a_device_id=sides[0].id,
        gateway_b_device_id=sides[1].id,
        config_a={"vpn_type": "wireguard", "server": {"name": "hq"}, "peer": {"name": "branch"}},
        config_b={"vpn_type": "wireguard"},
        error_message=None,
    )
    return VPNOrchestrationService(f.db), tunnel


@pytest.mark.parametrize("what", ["push", "removal"])
async def test_a_tunnel_is_refused_on_both_sides_while_an_alias_waits(
    box, monkeypatch, what: str
) -> None:
    """E1033: a tunnel's push or removal reloads the firewall as well, and nobody can be asked
    there: refused before the first side is written, with what waits and what to do."""
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    tunnels, tunnel = await _a_tunnel(box, monkeypatch)
    saves = len(box.firewall.history)

    write = tunnels._push_to_gateways if what == "push" else tunnels._remove_from_gateways
    assert await write(tunnel) is False

    said = tunnel.error_message
    assert "not loaded yet: alias office." in said and "press Apply there or undo it" in said
    assert "on the gateway's own page, where that can be confirmed" in said
    assert _wireguard_loads(box) == [] and len(box.firewall.history) == saves
    rows = await _rows(box, f"direct.vpn.s2s.{what}")
    assert not [row for row in rows if row.status == "applied"]
    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.load_rules()
    assert await write(tunnel) is True, tunnel.error_message


@pytest.mark.parametrize("what", ["push", "removal"])
async def test_a_tunnel_keeps_its_result_when_freesdn_is_out_and_an_alert_says_so(
    box, monkeypatch, what: str
) -> None:
    """E1033: an admin's saved rule went live with a tunnel's push, and nothing said that
    FreeSDN was out. The tunnel stands: its other side has it too."""
    _admin_blocks(box)()
    tunnels, tunnel = await _a_tunnel(box, monkeypatch)

    write = tunnels._push_to_gateways if what == "push" else tunnels._remove_from_gateways
    assert await write(tunnel) is True, tunnel.error_message

    assert not box.firewall.lets_freesdn_in()
    (alert,) = await _firing(box)
    assert "since a WireGuard change" in alert.message and "Nothing was put back" in alert.message


async def test_an_alias_saved_meanwhile_does_not_stop_the_undo_of_a_push(box, monkeypatch) -> None:
    """E1033: the push filled the tables already, and half a tunnel would be left."""
    tunnels, tunnel = await _a_tunnel(box, monkeypatch)
    _an_admins_alias(box, *_NOT_LOADED["added-to-a-block-list"])
    side = await box.db.get(Controller, box.id)

    async def _why(**how: Any) -> str | None:
        adapter = adapter_registry.create_adapter()
        return await tunnels._rules_wait_there(tunnel, None, side, adapter, **how)

    assert "alias office" in str(await _why())
    assert await _why(undoes=True) is None


# ── what is known after a lockout (E991 to E993, E1012 to E1014) ─────────────


@pytest.mark.parametrize("door", ["a-page-rule", "a-staged-load"])
async def test_a_load_goes_back_to_the_entry_that_was_looked_at(box, monkeypatch, door) -> None:
    """E991: FreeSDN found that the newest entry is the one it got in with, and read the newest
    again for the change itself. An admin who restored the entry with the blocking rule in
    between was gone back to, and FreeSDN stayed out."""
    lost = await _the_newest_is_lost(box, "its-own-load-is-kept", monkeypatch)
    owner, name = firewall_service, "_ask_without_a_way_back"
    if door == "a-staged-load":
        owner, name = GatewayOpnsenseFirewallService, "_newest_with_none_waiting"
    look = getattr(owner, name)

    async def _restored_meanwhile(*args: Any, **kwargs: Any) -> Any:
        if door == "a-page-rule":
            await look(*args, **kwargs)
        _an_admin_restores(box, lost)
        return None if door == "a-page-rule" else await look(*args, **kwargs)

    monkeypatch.setattr(owner, name, _restored_meanwhile)

    with pytest.raises((HTTPException, AdapterError), match="loaded the previous rules"):
        await _load_from(box, door)

    assert box.firewall.lets_freesdn_in() and _THEIRS in box.firewall.saved


async def test_the_entry_a_load_went_back_to_is_known_without_a_change(box, monkeypatch) -> None:
    """E992: a load that started nothing of FreeSDN's own went back to the newest entry, and
    that was not noted: every later load was refused although FreeSDN got in with that one and
    it is what is saved."""
    await _the_newest_is_lost(box, "nothing-of-its-own", monkeypatch)

    await _load_from(box, "a-page-rule")

    assert len(box.firewall.running) == 1
    assert [alert.status for alert in await _alerts(box)] == ["firing"]


@pytest.mark.parametrize("answer", [403, 500])
async def test_a_history_that_is_not_readable_is_named_as_the_reason(
    box, monkeypatch, answer: int
) -> None:
    """E993: with a known entry to go back to and no history to find it in, the refusal said
    that what FreeSDN would put back can cut it off again. It does not know."""
    await _the_newest_is_lost(box, "its-own-load-is-kept", monkeypatch)
    box.firewall.history_readable, box.firewall.refuses_history = False, answer
    sent = len(box.firewall.calls)

    why = await _why_not(lambda: _load_from(box, "a-page-rule"))

    assert "configuration history" in why and "can hold what did that" not in why
    assert ("Diagnostics: Configuration History" in why) is (answer == 403)
    assert _loads(box, sent) == []
    box.firewall.history_readable = True
    await _load_from(box, "a-page-rule")


async def test_a_refusal_does_not_send_to_a_load_that_is_gone(box, monkeypatch) -> None:
    """E1014: FreeSDN found that its rule runs already, and discarded the load that waited for
    it. The refusal of that same load said to apply it again."""
    await _the_newest_is_lost(box, "its-own-load-is-kept", monkeypatch)
    await _staged_rule(box, HARMLESS)
    load = (await _the_load(box)).id
    box.firewall.load_rules()  # Apply in OPNsense

    why = await _why_not(lambda: _press_apply(box, load))

    assert "resolves the alert about it" in why
    assert await _rows(box, LOAD, status="pending") == []
    assert "under Pending changes again" not in why and "gone from Pending changes" in why


@pytest.mark.parametrize("where", ["on-the-firewall", "on-the-gateways-page"])
async def test_the_way_back_can_be_restored_by_hand(box, monkeypatch, where: str) -> None:
    """E1038: once the entry FreeSDN got in with is the saved configuration again, a change goes
    out. FreeSDN's own page restores it as ``revertBackup``, and only OPNsense's
    ``revert_backup`` was known."""
    before = box.firewall.newest
    _an_admin_restores(box, await _the_newest_is_lost(box, "its-own-load-is-kept", monkeypatch))
    why = await _why_not(lambda: _load_from(box, "a-page-rule"))
    assert "can hold what did that" in why
    if where == "on-the-firewall":
        box.firewall.saved = {}
        box.firewall.keep(ADMIN, f"/api/core/backup/revert_backup/{before} made changes")
    else:
        await box.pages.revert_live_backup(box.id, box.org.id, before)
        assert f"/revertBackup/{before}" in box.firewall.history[-1][2]
    assert box.firewall.saved == {}
    # It was not loaded since, whoever restored it (E1277).
    assert "an earlier configuration, restored" in await _why_not(
        lambda: _load_from(box, "a-page-rule")
    )

    await _with_a_yes(box)

    assert box.firewall.lets_freesdn_in()


async def test_the_load_of_port_forwards_is_not_called_gone(box, monkeypatch) -> None:
    """E1036: refused after a lockout and still under Pending changes, it was said to be gone:
    FreeSDN looked for the load of the source NAT rules."""
    _an_admin_restores(box, await _the_newest_is_lost(box, "its-own-load-is-kept", monkeypatch))
    load = await _stage(box, "opnsense.nat.port_forward_apply", {})

    why = await _why_not(lambda: _press_apply(box, load, confirmed=True))

    assert "apply the load under Pending changes again" in why and "gone from" not in why
    (row,) = await _rows(box, "opnsense.nat.port_forward_apply")
    assert row.status == "pending"


async def test_a_record_a_person_settled_meanwhile_opens_no_new_alert(box, monkeypatch) -> None:
    """E1013: the firewall is read between the look at what is recorded and the look whether
    its alert is open. A person who resolved it then got a new critical alert, about nothing."""
    history = firewall_service.FILTER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_NOT_PUT_BACK", "It cut off.", [])
    look = firewall_service.load_or_alert

    async def _resolved_meanwhile(*args: Any) -> bool:
        await _resolve(box)
        return await look(*args)

    monkeypatch.setattr(firewall_service, "load_or_alert", _resolved_meanwhile)

    await _asked(box, "ipsec", monkeypatch)

    assert [alert.status for alert in await _alerts(box)] == ["resolved"]


async def test_time_does_not_resolve_the_record_of_a_lockout(box) -> None:
    """E1012: with Auto-resolve on for their rule, each pass resolved such an alert and
    announced that, and the next refused change opened it again."""
    history = firewall_service.FILTER_HISTORY
    await load_cut_off(box.db, box.id, history, "LOAD_NOT_PUT_BACK", "It cut off.", [])
    (alert,) = await _firing(box)
    rule = await box.db.get(AlertRule, alert.rule_id)
    rule.auto_resolve, rule.auto_resolve_after_seconds = True, 60
    alert.last_occurrence_at = datetime.now(UTC) - timedelta(hours=1)
    await box.db.commit()

    resolved = await AlertRuleService(box.db).auto_resolve_alerts(box.org.id)

    assert resolved == 0 and len(await _firing(box)) == 1
