# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense through the generic gateway routes, and how its refusals answer.

* Reboot, halt and service start / stop / restart from the generic gateway
  routes reach the pfSense client (they used to fall through to the base
  adapter's NOT_SUPPORTED stub).
* The client's read-only refusal is ``AdapterReadOnlyError`` (403), the type
  every other adapter's refusal maps to, not a plain ``AdapterError`` (502).
* Something pfSense REST API v2 cannot do answers 501, not 502.
* The adapter no longer claims DEVICE_BACKUP; maturity stays EXPERIMENTAL.

The firewall is the in-memory REST API v2 fake from the contract tests;
nothing is contacted.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient

import app.core.runtime_flags as rf
from app.adapters.base import AdapterMaturity, WriteMaturity
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterError,
    AdapterReadOnlyError,
    CapabilityNotSupportedError,
)
from app.adapters.maturity import get_maturity
from app.adapters.pfsense import client as client_mod
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.core.adapter_result import raise_for_adapter_result
from app.core.config import settings
from app.core.crypto import encrypt_dict
from app.core.middleware import setup_exception_handlers
from app.models.core import Organization, Site
from app.modules.firewall.gateway_service import GatewayService, adapter_registry
from app.modules.firewall.models import GatewayConnection
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _service,
    make_adapter,
    make_client,
    wire,
)

VERSION = {"/system/version": {"version": "2.8.1-RELEASE", "base": "15.0", "patch": "0"}}


@pytest.fixture
def writes_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)


@pytest.fixture
def read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)


# ── adapter: actions reach the client ─────────────────────────────────


async def test_reboot_and_halt_reach_the_client(writes_on) -> None:
    box = FakePfSense()
    adapter = make_adapter(box)
    assert (await adapter.reboot_device()).success
    assert (await adapter.halt_device("gw-1")).success
    assert box.writes() == [("POST", "/diagnostics/reboot"), ("POST", "/diagnostics/halt_system")]


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
async def test_service_actions_reach_the_client(writes_on, action) -> None:
    box = FakePfSense(services=[_service("dpinger"), _service("unbound")])
    result = await getattr(make_adapter(box), f"{action}_service")("unbound")
    assert result.success
    assert box.last("POST", "/status/service").body == {"id": 1, "action": action}


async def test_an_unknown_service_is_a_not_found_failure(writes_on) -> None:
    box = FakePfSense(services=[_service("unbound")])
    result = await make_adapter(box).restart_service("dhcpd")
    assert not result.success
    assert box.writes() == []


# ── read-only: the canonical type, 403 ─────────────────────────────────


async def test_the_client_refuses_with_the_read_only_type(read_only) -> None:
    box = FakePfSense()
    with pytest.raises(AdapterReadOnlyError, match="ADAPTER_READ_ONLY"):
        await make_client(box).reboot(force=True)
    assert box.calls == []


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.reboot_device(),
        lambda a: a.halt_device(),
        lambda a: a.restart_service("unbound"),
        lambda a: a.delete_firewall_rule(1700000101),
        lambda a: a.create_alias({"name": "web", "type": "host", "address": ["10.0.0.1"]}),
    ],
)
async def test_an_adapter_refusal_maps_to_403(read_only, call) -> None:
    box = FakePfSense(services=[_service("unbound")])
    result = await call(make_adapter(box))
    assert not result.success and result.error_code == "READ_ONLY"
    assert box.calls == []
    with pytest.raises(AdapterReadOnlyError):
        raise_for_adapter_result(result)


# ── not supported: 501 ─────────────────────────────────────────────────


@pytest.mark.parametrize(
    "call",
    [
        lambda a: a.get_firmware_info(),
        lambda a: a.run_traceroute("192.0.2.9"),
        lambda a: a.create_backup(),
    ],
)
async def test_what_v2_cannot_do_maps_to_501(call) -> None:
    box = FakePfSense()
    result = await call(make_adapter(box))
    assert not result.success and result.error_code == "NOT_SUPPORTED"
    assert box.writes() == []
    with pytest.raises(HTTPException) as exc:
        raise_for_adapter_result(result)
    assert exc.value.status_code == 501


@pytest.mark.parametrize(
    ("status", "error_code"),
    [
        (400, None),
        # A server error to the reboot: it may have started.
        (500, "OUTCOME_UNKNOWN"),
    ],
)
async def test_an_other_failure_stays_a_502_adapter_error(writes_on, status, error_code) -> None:
    box = FakePfSense(errors={("POST", "/diagnostics/reboot"): (status, "boom")})
    result = await make_adapter(box).reboot_device()
    assert not result.success and result.error_code == error_code
    with pytest.raises(AdapterError) as exc:
        raise_for_adapter_result(result)
    assert not isinstance(exc.value, (AdapterReadOnlyError, CapabilityNotSupportedError))


async def test_the_api_answers_501_403_and_502() -> None:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/unsupported")
    async def unsupported() -> None:
        raise CapabilityNotSupportedError("REST API v2 has no traceroute", adapter_id="pfsense")

    @app.get("/read-only")
    async def refused() -> None:
        raise AdapterReadOnlyError("ADAPTER_READ_ONLY is set", adapter_id="pfsense")

    @app.get("/upstream")
    async def upstream() -> None:
        raise AdapterError("device said no", adapter_id="pfsense")

    @app.get("/device-4xx")
    async def device_4xx() -> None:
        raise client_mod.PfSenseAPIError("tag in use", status_code=409)

    @app.get("/device-5xx")
    async def device_5xx() -> None:
        raise client_mod.PfSenseAPIError("php fault", status_code=500)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://owned") as client:
        unsupported_response = await client.get("/unsupported")
        assert unsupported_response.status_code == 501
        assert unsupported_response.json()["error"]["type"] == "capability_not_supported"
        assert (await client.get("/read-only")).status_code == 403
        assert (await client.get("/upstream")).status_code == 502
        # PfSenseAPIError was a bare Exception: both used to be a 500.
        assert (await client.get("/device-4xx")).status_code == 409
        assert (await client.get("/device-5xx")).status_code == 502


# ── honesty: no backup claim, maturity unchanged ───────────────────────


def test_no_device_backup_claim() -> None:
    caps = {
        cap
        for device_type in PfSenseAdapter.manifest.device_types.values()
        for cap in device_type.capabilities
    }
    assert Capability.DEVICE_BACKUP not in caps
    assert Capability.DEVICE_REBOOT in caps


def test_maturity_says_what_the_real_box_proved() -> None:
    # Reads VERIFIED since 2026-12-06: every read recorded on the lab box, WireGuard
    # last; writes LIVE_VALIDATED since 2026-12-08: every write is recorded on it, the
    # reboot and the halt last.
    entry = get_maturity("pfsense")
    assert entry.maturity == AdapterMaturity.VERIFIED
    assert "WireGuard tunnel and peer" in entry.notes
    assert entry.write_maturity == WriteMaturity.LIVE_VALIDATED
    assert "v2.11.1" in entry.notes and "real pfSense CE 2.8.1" in entry.notes
    assert "2.8.1" in entry.notes and "2.9" in entry.notes
    assert "assumed" not in (entry.notes + entry.write_note).lower()
    assert entry.write_note.startswith("Every write FreeSDN offers on pfSense is recorded")
    assert "a reboot and a halt" in entry.write_note
    assert "not recorded" not in entry.write_note
    assert "—" not in entry.notes + entry.write_note  # no em dash in shown copy


# ── generic gateway routes, end to end through GatewayService ──────────


@pytest_asyncio.fixture
async def pf_gateway(db_session, monkeypatch: pytest.MonkeyPatch, writes_on):
    org = Organization(name="pfSense actions", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    row = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="pf-edge",
        vendor="pfsense",
        host="192.0.2.1",
        port=443,
        verify_ssl=True,
        credentials=encrypt_dict({"api_key": "fixture-key"}),
        settings={},
        sync_enabled=False,
    )
    db_session.add(row)
    await db_session.commit()
    box = FakePfSense(reads=dict(VERSION), services=[_service("dpinger"), _service("unbound")])
    built: list[dict[str, Any]] = []

    def _create(**kwargs: Any) -> PfSenseAdapter:
        built.append(kwargs)
        adapter = PfSenseAdapter(
            host=kwargs["host"], username=kwargs["username"], password=kwargs["password"]
        )
        wire(box, adapter._api)
        return adapter

    monkeypatch.setattr(adapter_registry, "create_adapter", _create)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(settings, "DEVICE_WRITE_SLOT_WAIT_SECONDS", 0.2)
    monkeypatch.setattr("app.services.device_writes.request_actor_id", lambda: uuid4())
    return SimpleNamespace(svc=GatewayService(db_session), row=row, org=org, box=box, built=built)


@pytest.mark.parametrize(
    ("method", "args", "write"),
    [
        ("reboot_live_gateway", (), ("POST", "/diagnostics/reboot")),
        ("halt_live_gateway", (), ("POST", "/diagnostics/halt_system")),
        ("control_live_service", ("unbound", "start"), ("POST", "/status/service")),
        ("control_live_service", ("unbound", "stop"), ("POST", "/status/service")),
        ("control_live_service", ("unbound", "restart"), ("POST", "/status/service")),
    ],
)
async def test_generic_routes_reach_pfsense_with_the_key(pf_gateway, method, args, write) -> None:
    out = await getattr(pf_gateway.svc, method)(pf_gateway.row.id, pf_gateway.org.id, *args)
    assert out["success"] is True
    assert pf_gateway.box.writes() == [write]
    # A key alone is stored for this gateway, so it is sent as X-API-Key.
    assert pf_gateway.built[0]["username"] == "fixture-key"
    assert pf_gateway.built[0]["password"] == ""
    sent = pf_gateway.box.last(*write)
    assert sent.headers.get("x-api-key") == "fixture-key"
    assert "authorization" not in sent.headers
    if args:
        assert sent.body == {"id": 1, "action": args[1]}


async def test_a_refused_action_on_the_box_is_403_not_502(pf_gateway, monkeypatch) -> None:
    """Read-only mode switched on at the client layer only (the service's own
    check passed): the refusal still surfaces as the read-only type."""
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: True)
    with pytest.raises(AdapterReadOnlyError):
        await pf_gateway.svc.reboot_live_gateway(pf_gateway.row.id, pf_gateway.org.id)
    assert pf_gateway.box.writes() == []
