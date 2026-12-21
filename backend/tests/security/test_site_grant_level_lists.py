# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""S3-1: every per-request site list follows the level the request needs.

Access control, camera locks, event acknowledgements, camera grants, gateways and the
firewall filtered by the bare grant set, so a read grant changed what it could see.
``reachable_site_ids`` gives each service the sites the
grant allows at the request's level; a ratchet keeps new code on it. Pure unit tests:
no database.
"""

from __future__ import annotations

import contextlib
import re
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.core.site_access import reachable_site_ids, request_need_var, site_ids_for_request

READ, WRITE, ADMIN = uuid4(), uuid4(), uuid4()
GRANTS = {READ: "read", WRITE: "write", ADMIN: "admin"}


def _limited_user(levels: dict[UUID, str | None], *, role: str = "site_admin"):
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role=role,
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(
        user=user,
        permissions=["device:read", "device:write", "device:delete", "site:read"],
        accessible_site_ids=set(levels),
        site_access_levels=dict(levels),
    )


@pytest.fixture
def needs():
    tokens = []

    def _set(level: str) -> None:
        tokens.append(request_need_var.set(level))

    yield _set
    for token in reversed(tokens):
        with contextlib.suppress(ValueError):
            request_need_var.reset(token)


@pytest.mark.parametrize(
    ("level", "reached"),
    [("read", {READ, WRITE, ADMIN}), ("write", {WRITE, ADMIN}), ("admin", {ADMIN})],
)
def test_a_request_reaches_the_sites_its_level_allows(needs, level, reached):
    needs(level)
    user = _limited_user(GRANTS)
    assert reachable_site_ids(user) == reached
    assert site_ids_for_request(user) == reached


def test_an_unlimited_caller_has_no_site_list(needs):
    needs("write")
    assert reachable_site_ids(_limited_user({}, role="org_admin")) is None
    assert reachable_site_ids(None) is None


def test_outside_a_request_every_grant_is_reached():
    assert reachable_site_ids(_limited_user(GRANTS)) == set(GRANTS)


def test_the_services_take_the_list_at_the_requests_level(needs):
    from app.modules.access_control.api import _get_service as access_control
    from app.modules.firewall.api import _get_service as firewall
    from app.modules.firewall.gateway_api import get_gateway_service

    needs("write")
    user = _limited_user(GRANTS)
    session = MagicMock()
    assert access_control(session, user).accessible_site_ids == {WRITE, ADMIN}
    assert firewall(session, user).accessible_site_ids == {WRITE, ADMIN}
    assert get_gateway_service(session, user).accessible_site_ids == {WRITE, ADMIN}


_INLINE = re.compile(
    r"\.accessible_site_ids\)?\s+if\s+(?:getattr\(\s*)?\w+(?:\.|,\s*\")is_site_limited"
)
#: Lists that stay the bare grant set, each reviewed: the gateway log stream only reads;
#: an SLA report schedule records what it may read later (its read ceiling).
_REVIEWED = {
    "app/modules/firewall/gateway_log_stream.py",
    "app/services/sla_schedule_authorization.py",
}


def test_every_request_site_list_comes_from_the_level_aware_helper():
    app = Path(__file__).resolve().parents[2] / "app"
    found = sorted(
        path.relative_to(app.parent).as_posix()
        for path in app.rglob("*.py")
        if _INLINE.search(path.read_text(encoding="utf-8"))
    )
    assert set(found) <= _REVIEWED, (
        "A site list built from the bare grant set: use reachable_site_ids(), which "
        f"holds the grant to the request's level: {sorted(set(found) - _REVIEWED)}"
    )


def test_removing_a_gateway_needs_an_admin_grant():
    from app.core.dependencies import removes_a_record
    from app.modules.firewall.gateway_api import router

    (found,) = [
        r
        for r in router.routes
        if getattr(r, "path", "").endswith("/{gateway_id}")
        and "DELETE" in getattr(r, "methods", set())
    ]
    assert any(d.dependency is removes_a_record for d in found.dependencies)


async def test_a_gateway_out_of_reach_keeps_its_devices(monkeypatch):
    """Its synced devices were removed before the gateway's scope was checked."""
    from app.modules.firewall.gateway_api import delete_gateway
    from app.modules.firewall.gateway_service import GatewayNotFoundError
    from app.services.device_sync import DeviceSyncService

    removed = AsyncMock()
    monkeypatch.setattr(DeviceSyncService, "remove_device", removed)
    svc = MagicMock()
    gateway_id = uuid4()
    svc.get_gateway = AsyncMock(side_effect=GatewayNotFoundError(gateway_id))
    svc.delete_gateway = AsyncMock()
    user = MagicMock(organization_id=uuid4())

    with pytest.raises(HTTPException) as refused:
        await delete_gateway(gateway_id, user, svc)

    assert refused.value.status_code == 404
    removed.assert_not_awaited()
    svc.delete_gateway.assert_not_awaited()


# ── S3-1 a POST that only reads keeps a read grant ─────────


def test_a_caller_may_name_the_level_a_list_needs(needs):
    needs("write")
    user = _limited_user(GRANTS)
    assert reachable_site_ids(user, need="read") == set(GRANTS)
    assert reachable_site_ids(user, need="admin") == {ADMIN}


@pytest.mark.parametrize(
    ("flags", "level", "reached"),
    [
        ({}, "read", {READ, WRITE, ADMIN}),
        ({"write": True}, "write", {WRITE, ADMIN}),
        ({"live_action": True}, "write", {WRITE, ADMIN}),
    ],
)
async def test_a_fabric_operation_reaches_the_sites_its_kind_allows(
    needs, monkeypatch, flags, level, reached
):
    """every invocation is a POST, so a read
    operation (a PBX's extensions) needed a write grant, in its site list and in the
    checks its handler makes (a camera snapshot); a staged write and a live action
    still do."""
    from types import SimpleNamespace

    from app.api.v1.endpoints import fabric
    from app.core.fabric.executor import operation_executor
    from app.core.fabric.operations import OperationTier
    from app.core.fabric.registry import fabric_registry

    needs("write")  # a POST
    op = SimpleNamespace(
        **{
            "tier": OperationTier.NATIVE,
            "permission": "device:read",
            "write": False,
            "live_action": False,
            **flags,
        }
    )
    monkeypatch.setattr(fabric_registry, "get_operation", lambda _id: op)
    seen = {}

    async def execute(_op, ctx):
        seen["sites"] = ctx.accessible_site_ids
        seen["level"] = request_need_var.get()  # what a handler's own check asks for
        return SimpleNamespace(success=True, to_dict=lambda: {})

    monkeypatch.setattr(operation_executor, "execute", execute)
    db = MagicMock()
    db.commit = AsyncMock()
    user = _limited_user(GRANTS)
    with contextlib.suppress(Exception):
        await fabric.invoke_operation("op", fabric.InvokeIn(), user, db)
    assert (seen["sites"], seen["level"]) == (reached, level)
    assert request_need_var.get() == "write"  # the request's own, after the run


def _marked(module: str, router: str, path: str) -> bool:
    import importlib

    from app.core.dependencies import changes_nothing

    routes = getattr(importlib.import_module(module), router).routes
    (found,) = [r for r in routes if r.path == path and "POST" in r.methods]
    return any(d.dependency is changes_nothing for d in found.dependencies)


@pytest.mark.parametrize(
    ("module", "router", "path"),
    [
        ("app.modules.firewall.gateway_api", "router", "/gateways/{gateway_id}/preflight"),
        ("app.api.v1.endpoints.firmware", "router", "/compatibility/check"),
    ],
)
def test_the_posts_that_only_read_need_only_a_read_grant(module, router, path):
    """the gateway preflight and the firmware compatibility
    check read stored settings only, yet took a write grant once the site lists
    followed the request's level."""
    assert _marked(module, router, path)


@pytest.mark.parametrize(
    ("module", "router", "path"),
    [
        ("app.modules.firewall.gateway_api", "router", "/gateways/test"),
        ("app.modules.voip.api", "phones_router", "/phones/test-connection"),
        ("app.modules.voip.api", "pbx_router", "/pbx/test-connection"),
        ("app.modules.firewall.gateway_api", "router", "/gateways/{gateway_id}/test"),
        ("app.modules.firewall.gateway_api", "router", "/gateways/{gateway_id}/diagnostics/ping"),
        (
            "app.modules.firewall.gateway_api",
            "router",
            "/gateways/{gateway_id}/diagnostics/traceroute",
        ),
        (
            "app.modules.firewall.gateway_api",
            "router",
            "/gateways/{gateway_id}/diagnostics/dns-lookup",
        ),
        ("app.modules.firewall.gateway_api", "router", "/gateways/{gateway_id}/firmware/check"),
        ("app.modules.voip.api", "phones_router", "/phones/{phone_id}/test-connection"),
    ],
)
def test_the_posts_that_act_or_record_keep_a_write_grant(module, router, path):
    """a saved gateway's test records what it
    found, the diagnostics probe the network from the gateway, the firmware check is an
    audited device action, and a saved phone's test records what it found: none is a
    read."""
    assert not _marked(module, router, path)


@pytest.mark.parametrize("outcome", ["failed", "raised"])
async def test_a_fabric_run_that_fails_restores_the_requests_level(needs, monkeypatch, outcome):
    """the operation's level is the request's again after a
    run that failed or raised, not only after one that succeeded."""
    from types import SimpleNamespace

    from app.api.v1.endpoints import fabric
    from app.core.fabric.executor import operation_executor
    from app.core.fabric.operations import OperationTier
    from app.core.fabric.registry import fabric_registry

    needs("write")
    op = SimpleNamespace(
        tier=OperationTier.NATIVE, permission="device:read", write=False, live_action=False
    )
    monkeypatch.setattr(fabric_registry, "get_operation", lambda _id: op)
    seen = {}

    async def execute(_op, _ctx):
        seen["level"] = request_need_var.get()
        if outcome == "raised":
            raise RuntimeError("the handler failed")
        return SimpleNamespace(success=False, to_dict=lambda: {}, error="no")

    monkeypatch.setattr(operation_executor, "execute", execute)
    db = MagicMock()
    db.commit, db.rollback = AsyncMock(), AsyncMock()
    from app.adapters.exceptions import AdapterError

    with pytest.raises(RuntimeError if outcome == "raised" else AdapterError):
        await fabric.invoke_operation("op", fabric.InvokeIn(), _limited_user(GRANTS), db)
    assert seen["level"] == "read"
    assert request_need_var.get() == "write"


def test_testing_an_unsaved_address_needs_a_write_grant_on_a_site():
    """a test of an address no saved record names has
    no site to check; a caller whose grants only read made the appliance contact an
    address of its choosing. A write grant on any site may add a record there at any
    address; an unrestricted caller is not held."""
    from app.core.site_access import UNSAVED_PROBE_READ_ONLY, assert_can_probe_unsaved

    with pytest.raises(HTTPException) as refused:
        assert_can_probe_unsaved(_limited_user({READ: "read"}))
    assert (refused.value.status_code, refused.value.detail) == (403, UNSAVED_PROBE_READ_ONLY)
    assert_can_probe_unsaved(_limited_user({READ: "read", WRITE: "write"}))
    assert_can_probe_unsaved(_limited_user({}, role="org_admin"))


def test_changing_the_appliances_own_vpn_needs_a_write_grant_on_a_site():
    """the appliance's VPN connections and Tailscale
    login belong to no site, so no site check tested the request's level, and a caller
    whose grants only read could point the appliance at a server of its choosing. The
    bar is the unsaved-address one, with its own message."""
    from app.core.site_access import ORG_WIDE_CHANGE_READ_ONLY, assert_can_change_org_wide

    with pytest.raises(HTTPException) as refused:
        assert_can_change_org_wide(_limited_user({READ: "read"}))
    assert (refused.value.status_code, refused.value.detail) == (403, ORG_WIDE_CHANGE_READ_ONLY)
    assert_can_change_org_wide(_limited_user({READ: "read", WRITE: "write"}))
    assert_can_change_org_wide(_limited_user({}, role="org_admin"))


async def test_every_change_to_the_appliances_own_vpn_refuses_a_read_only_caller(monkeypatch):
    """Each route that changes the appliance's own VPN refuses a caller whose grants
    only read before it reads a record or touches the VPN."""
    from app.api.v1.endpoints import vpn
    from app.core.site_access import ORG_WIDE_CHANGE_READ_ONLY

    user = _limited_user({READ: "read"})
    session = MagicMock()
    manager = MagicMock()
    monkeypatch.setattr(vpn, "get_vpn_manager", manager)
    monkeypatch.setattr(vpn, "TailscaleService", manager)
    monkeypatch.setattr(vpn, "get_tailscale_setup", manager)
    import app.services.vpn_integration as vpn_integration

    for name in ("get_vpn_manager", "get_tailscale_setup", "TailscaleService"):
        monkeypatch.setattr(vpn_integration, name, manager)
    cid = uuid4()
    calls = {
        "create": lambda: vpn.create_connection(data=MagicMock(), session=session, user=user),
        "update": lambda: vpn.update_connection(
            connection_id=cid, data=MagicMock(), session=session, user=user
        ),
        "delete": lambda: vpn.delete_connection(
            connection_id=cid, session=session, logdb=session, user=user
        ),
        "action": lambda: vpn.connection_action(
            connection_id=cid, data=MagicMock(), session=session, user=user
        ),
        "reconnect reset": lambda: vpn.reset_reconnect_state(
            connection_id=cid, session=session, current_user=user
        ),
        "tailscale start": lambda: vpn.start_tailscale_daemon(user=user),
        "tailscale auth key": lambda: vpn.tailscale_login_authkey(
            data=MagicMock(), session=session, user=user
        ),
        "tailscale interactive": lambda: vpn.tailscale_login_interactive(
            data=MagicMock(), session=session, user=user
        ),
        "tailscale configure": lambda: vpn.configure_tailscale(data=MagicMock(), user=user),
        "tailscale disconnect": lambda: vpn.disconnect_tailscale(user=user),
        "tailscale reconnect": lambda: vpn.reconnect_tailscale(session=session, user=user),
        "tailscale logout": lambda: vpn.logout_tailscale(user=user),
    }
    refused = {}
    for name, call in calls.items():
        with contextlib.suppress(Exception):
            try:
                await call()
            except HTTPException as exc:
                refused[name] = exc.detail
    assert refused == dict.fromkeys(calls, ORG_WIDE_CHANGE_READ_ONLY)
    assert (session.mock_calls, manager.mock_calls) == ([], [])


async def test_every_test_of_an_unsaved_address_refuses_a_read_only_caller(monkeypatch):
    """Each route that tests or probes an address no saved record names refuses a
    caller whose grants only read, before it contacts anything.
    """
    from app.api.v1.endpoints import controllers, discovery, vpn
    from app.core.site_access import UNSAVED_PROBE_READ_ONLY
    from app.modules.cameras import api as cameras_api
    from app.modules.firewall import gateway_api
    from app.modules.voip import api as voip_api
    from app.modules.voip import discovery as voip_discovery

    user = _limited_user({READ: "read"})
    probe = AsyncMock()
    monkeypatch.setattr(voip_discovery, "test_phone_connection", probe)
    service = MagicMock(
        test_connection=probe,
        test_pbx_connection=probe,
        execute=probe,
        discover_channels=probe,
    )
    import app.adapters.onvif.discovery as onvif_discovery

    monkeypatch.setattr(onvif_discovery, "discover_onvif_devices", probe)
    vpn_side = MagicMock()
    for name in ("get_vpn_manager", "TailscaleService", "icmp_ping"):
        monkeypatch.setattr(vpn, name, vpn_side)
    calls = {
        "gateway": lambda: gateway_api.test_gateway_connection(MagicMock(), user, service),
        "phone": lambda: voip_api.test_phone_connection_adhoc(MagicMock(), user),
        "pbx": lambda: voip_api.test_pbx_connection(MagicMock(), user, service),
        "nvr": lambda: cameras_api.test_nvr_connection(MagicMock(), user, service),
        "controller": lambda: controllers.test_connection_precreation(MagicMock(), user),
        "controller sites": lambda: controllers.probe_remote_sites(MagicMock(), user, service),
        "nvr channels": lambda: cameras_api.discover_nvr_channels(MagicMock(), user, service),
        "camera scan": lambda: cameras_api.scan_for_cameras(user, 0.5),
        "discovery scan": lambda: discovery.start_scan(MagicMock(), user, MagicMock()),
        "fingerprint": lambda: discovery.fingerprint_device(MagicMock(), user),
        "vpn connectivity": lambda: vpn.check_connectivity(MagicMock(), user),
        "tailscale ping": lambda: vpn.ping_tailscale_target("10.0.0.1", user),
        "netbird ping": lambda: vpn.ping_netbird_target("10.0.0.1", user),
        "discovery": lambda: discovery.test_credentials(
            MagicMock(credential_id=None), user, service
        ),
    }
    refused = {}
    for name, call in calls.items():
        try:
            await call()
        except HTTPException as exc:
            refused[name] = exc.detail
    assert refused == dict.fromkeys(calls, UNSAVED_PROBE_READ_ONLY)
    probe.assert_not_called()
    assert vpn_side.mock_calls == []
