# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Read-path boundaries and real service result contracts for Fabric operations."""

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.dialects import postgresql

from app.core.fabric.execution import OperationContext
from app.core.fabric.executor import OperationExecutor
from app.core.fabric.operations import Operation, OperationTier
from app.modules.firewall.module import _fabric_search_alerts_handler
from app.modules.network.module import _fabric_client_list_handler
from app.modules.network.service import NetworkClientService
from app.modules.storage.module import _fabric_storage_health_handler


@pytest.fixture(autouse=True)
def _module_is_on(monkeypatch):
    """These cases have no database behind them, and the executor asks it whether the
    operation's module is switched off (E415). That question is pinned in
    test_fabric_module_disabled.py."""
    monkeypatch.setattr(
        "app.modules.enablement.is_module_explicitly_disabled", AsyncMock(return_value=False)
    )


def sql(statement):
    return str(statement.compile(dialect=postgresql.dialect()))


def context(grants=None):
    return OperationContext(uuid4(), {}, db=MagicMock(), accessible_site_ids=grants)


@pytest.mark.parametrize("scope", ["unrestricted", "limited", "empty"])
async def test_network_handler_preserves_explicit_invocation_scope(monkeypatch, scope):
    grants = None if scope == "unrestricted" else {uuid4()} if scope == "limited" else set()
    ctx = context(grants)
    ctx.params = {"site_id": str(uuid4()), "limit": 4}
    listing = AsyncMock(return_value=([], 0))
    monkeypatch.setattr(NetworkClientService, "list", listing)
    result = await _fabric_client_list_handler(ctx)
    assert result.success and result.output == {"total": 0, "clients": []}
    assert listing.await_args.kwargs.get("site_ids") == grants
    assert str(listing.await_args.kwargs["site_id"]) == ctx.params["site_id"]


@pytest.mark.parametrize("method", ["list", "get_stats"])
@pytest.mark.parametrize("filters", ["none", "site", "grants", "both"])
async def test_client_page_and_total_always_intersect_tenant_and_optional_site_filters(
    filters,
    method,
):
    org, site = uuid4(), uuid4()
    grants = {uuid4()} if filters in ["grants", "both"] else None
    requested = site if filters in ["site", "both"] else None
    db = MagicMock()
    db.scalar = AsyncMock(return_value=0)
    db.execute = AsyncMock(
        return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
    )
    service = NetworkClientService(db)
    result = await getattr(service, method)(org, site_id=requested, site_ids=grants)
    if method == "list":
        assert result == ([], 0)
        statements = [db.scalar.await_args.args[0], db.execute.await_args.args[0]]
    else:
        assert result["total_clients"] == 0
        statements = [call.args[0] for call in db.scalar.await_args_list]
        assert len(statements) == 4
    for statement in statements:
        compiled = statement.compile(dialect=postgresql.dialect())
        values = list(compiled.params.values())
        assert "sites.organization_id =" in str(compiled) and org in values
        assert "sites.deleted_at IS NULL" in str(compiled)
        if requested is not None:
            assert "devices.site_id =" in str(compiled) and requested in values
        if grants is not None:
            assert any(
                isinstance(value, (list, set, tuple)) and set(value) == grants for value in values
            )


def _firewalls(monkeypatch, alerts: dict[str, Any]) -> MagicMock:
    """Firewalls by name: the alerts each one answers with, or the error it raises."""
    known = {name: uuid4() for name in alerts}
    by_id = {gateway_id: alerts[name] for name, gateway_id in known.items()}

    async def read(gateway_id, _org, limit):
        if isinstance(by_id[gateway_id], Exception):
            raise by_id[gateway_id]
        return {"alerts": by_id[gateway_id][:limit]}

    rows = [SimpleNamespace(id=gateway_id, name=name) for name, gateway_id in known.items()]
    factory = MagicMock(
        return_value=SimpleNamespace(
            list_gateways=AsyncMock(return_value=(rows, len(rows))),
            get_live_ids_alerts=AsyncMock(side_effect=read),
        )
    )
    monkeypatch.setattr("app.modules.firewall.gateway_service.GatewayService", factory)
    return factory


def _alert(name: str, at: str, severity: str = "high") -> dict[str, Any]:
    return {
        "timestamp": at,
        "severity": severity,
        "alert_sid": "2010935",
        "alert_msg": name,
        "alert_category": "Potentially Bad Traffic",
        "source_ip": "192.0.2.1",
        "destination_ip": "198.51.100.2",
        "action": "blocked",
    }


@pytest.mark.parametrize("scope", ["unrestricted", "limited", "empty"])
async def test_the_alert_step_reads_the_firewalls_and_passes_scope(monkeypatch, scope):
    """It searched a table that nothing fills, and said "no alerts" (E1763)."""
    grants = None if scope == "unrestricted" else {uuid4()} if scope == "limited" else set()
    ctx = context(grants)
    factory = _firewalls(
        monkeypatch,
        {
            "Head office": [_alert("older", "2026-12-30T01:00:00.000001+0000")],
            "Branch": [
                _alert("newest", "2026-12-30T04:00:00.000001+0100", "low"),
                _alert("no time", ""),
            ],
        },
    )
    result = await _fabric_search_alerts_handler(ctx)
    assert result.success and (result.output["count"], result.output["not_read"]) == (3, [])
    assert [a["signature"] for a in result.output["alerts"]] == ["newest", "older", "no time"]
    first = result.output["alerts"][0]
    assert (first["gateway"], first["severity"], first["source_ip"], first["dest_ip"]) == (
        *("Branch", "low"),
        *("192.0.2.1", "198.51.100.2"),
    )
    assert factory.call_args.kwargs.get("accessible_site_ids") == grants
    listed = factory.return_value.list_gateways.await_args
    assert listed.args == (ctx.organization_id,) and listed.kwargs["vendor"] == "opnsense"


async def test_the_alert_step_looks_for_a_severity_in_more_than_it_returns(monkeypatch):
    many = [_alert(f"low {i}", f"2026-12-30T02:00:{i:02d}+0000", "low") for i in range(60)]
    _firewalls(monkeypatch, {"A": [*many, _alert("found", "2026-12-30T01:00:00+0000", "critical")]})
    ctx = context()
    ctx.params = {"severity": "critical", "limit": 1}
    result = await _fabric_search_alerts_handler(ctx)
    assert [a["signature"] for a in result.output["alerts"]] == ["found"]


async def test_a_firewall_that_does_not_answer_is_named_and_none_is_no_empty_answer(monkeypatch):
    down = ConnectionError("PRIVATE_ADDRESS")
    _firewalls(monkeypatch, {"A": [], "B": down})
    result = await _fabric_search_alerts_handler(context())
    assert result.success and result.output["count"] == 0
    assert [g["gateway"] for g in result.output["not_read"]] == ["B"]

    for firewalls, code in (({"B": down}, "READ_ERROR"), ({}, "NOT_SUPPORTED")):
        _firewalls(monkeypatch, firewalls)
        result = await _fabric_search_alerts_handler(context())
        assert (result.success, result.error_code) == (False, code)
        assert "PRIVATE_ADDRESS" not in str(result.to_dict())


@pytest.mark.parametrize("params", [{"severity": "urgent"}, {"is_acknowledged": True}])
async def test_the_alert_step_refuses_what_a_firewall_cannot_answer(monkeypatch, params):
    factory = _firewalls(monkeypatch, {"A": [_alert("one", "")]})
    ctx = context()
    ctx.params = params
    result = await _fabric_search_alerts_handler(ctx)
    assert (result.success, result.error_code) == (False, "BAD_PARAMS")
    factory.return_value.get_live_ids_alerts.assert_not_awaited()


@pytest.mark.parametrize("scope", ["unrestricted", "limited", "empty"])
async def test_storage_query_excludes_deleted_sites_and_preserves_invocation_scope(
    scope,
):
    grants = None if scope == "unrestricted" else {uuid4()} if scope == "limited" else set()
    ctx = context(grants)
    ctx.db.execute = AsyncMock(
        return_value=SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: []))
    )
    result = await _fabric_storage_health_handler(ctx)
    assert result.success and result.output["count"] == 0
    statement = ctx.db.execute.await_args.args[0]
    assert "sites.deleted_at IS NULL" in sql(statement)
    if grants is not None:
        assert "controllers.site_id IN" in sql(statement)
        assert any(
            isinstance(value, (list, tuple, set)) and set(value) == grants
            for value in statement.compile().params.values()
        )


@pytest.mark.parametrize(
    "handler",
    [
        _fabric_client_list_handler,
        _fabric_search_alerts_handler,
        _fabric_storage_health_handler,
    ],
)
async def test_database_read_error_does_not_leak_connection_details(handler, monkeypatch):
    ctx = context()
    failure = RuntimeError("PRIVATE_DATABASE_URL_AND_PASSWORD")
    ctx.db.execute = AsyncMock(side_effect=failure)
    if handler is _fabric_client_list_handler:
        monkeypatch.setattr(NetworkClientService, "list", AsyncMock(side_effect=failure))
    elif handler is _fabric_search_alerts_handler:
        factory = MagicMock(
            return_value=SimpleNamespace(list_gateways=AsyncMock(side_effect=failure))
        )
        monkeypatch.setattr("app.modules.firewall.gateway_service.GatewayService", factory)
    op = Operation(
        id="owned.read",
        title="Owned",
        provider_id="owned",
        tier=OperationTier.NATIVE,
        handler=handler,
    )
    result = await OperationExecutor().execute(op, ctx)
    assert not result.success and result.error_code == "READ_ERROR"
    assert "PRIVATE_DATABASE_URL_AND_PASSWORD" not in result.error
