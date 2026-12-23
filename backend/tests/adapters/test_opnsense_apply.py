# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Apply-path tests for OPNsense staged-write services.

These cover the OPNsense firewall apply path, which had safety tests
but no dispatch tests. Mirrors ``test_pfsense_apply.py`` shape since
the OPNsense + pfSense services are sibling implementations of the
same vendor-write contract.

Coverage:
- ``_APPLY`` table completeness for firewall rule + alias + apply
- Applier dispatches each (feature, op) to the right client method
  with ``force=True`` (dual-gate)
- Aliases addressed by name (string), rules by UUID
- ``firewall.apply`` only accepts ``operation=create`` (one-shot
  commit) AND invalidates the rule/alias listing cache so the next
  read picks up the freshly-applied ruleset
- target_id required for update/delete
- Unknown feature → 400
- the shared client left open, after a failure too (E220)
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.opnsense.client import (
    ConfigRestorePoint,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallRollbackPending,
    FirewallSavepointError,
    OPNsenseAPIError,
    SourceNatModeError,
)
from app.services.adapter_opnsense_firewall import (
    _APPLY as FW_APPLY,
)
from app.services.adapter_opnsense_firewall import (
    RESTORE_POINT_KEY,
    GatewayOpnsenseFirewallService,
)
from app.services.adapter_opnsense_nat import _APPLY as NAT_APPLY
from app.services.adapter_opnsense_nat import (
    GatewayOpnsenseNatService,
    refuse_unknown_nat_fields,
)

POINT = ConfigRestorePoint(backup_id="config-1764835100.5306.xml", revision="1764835100.5306")


def _make_change(
    feature: str, operation: str, **kw: Any,
) -> SimpleNamespace:
    return SimpleNamespace(
        feature=feature,
        operation=operation,
        payload=kw.get("payload", {}),
        target_id=kw.get("target_id"),
        controller_id=kw.get("controller_id", uuid4()),
        organization_id=kw.get("organization_id", uuid4()),
    )


def _make_service() -> tuple[GatewayOpnsenseFirewallService, MagicMock]:
    svc = GatewayOpnsenseFirewallService(MagicMock())
    mock_client = MagicMock()
    for name in (
        "add_firewall_rule", "update_firewall_rule", "delete_firewall_rule",
        "add_alias", "update_alias", "delete_alias",
        "apply_firewall_changes", "apply_alias_changes",
    ):
        setattr(mock_client, name, AsyncMock(return_value={"ok": True}))
    # The configuration history entry each staged rule/alias write records.
    mock_client.config_restore_point = AsyncMock(return_value=POINT)
    # Never called: the client is shared with other requests (E220).
    mock_client.close = AsyncMock(return_value=None)

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_client(*_a: Any, **_kw: Any) -> Any:
        return mock_client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[assignment]
    svc._get_client = _get_client  # type: ignore[assignment]
    # The load looks up the first unloaded write in the database.
    svc._restore_point_for_load = AsyncMock(return_value=None)  # type: ignore[method-assign]
    svc._newest_with_none_waiting = AsyncMock(return_value=None)  # type: ignore[method-assign]
    return svc, mock_client


# ─── _APPLY completeness ────────────────────────────────────────────


class TestApplyTableCompleteness:
    @pytest.mark.parametrize(
        "feature,op",
        [
            ("opnsense.firewall.rule", "create"),
            ("opnsense.firewall.rule", "update"),
            ("opnsense.firewall.rule", "delete"),
            ("opnsense.firewall.alias", "create"),
            ("opnsense.firewall.alias", "update"),
            ("opnsense.firewall.alias", "delete"),
            ("opnsense.firewall.apply", "create"),
        ],
    )
    def test_apply_table_has_pair(self, feature: str, op: str) -> None:
        assert (feature, op) in FW_APPLY


# ─── Rule dispatch ──────────────────────────────────────────────────


class TestRuleDispatch:
    @pytest.mark.asyncio
    async def test_create_dispatches(self) -> None:
        svc, client = _make_service()
        change = _make_change(
            "opnsense.firewall.rule", "create",
            payload={"action": "pass", "interface": "wan"},
        )
        applier = svc.build_applier(change)
        await applier(change)
        client.add_firewall_rule.assert_awaited_once_with(
            {"action": "pass", "interface": "wan"}, force=True,
        )
        # The pooled client other requests are using (E220).
        client.close.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_update_dispatches(self) -> None:
        svc, client = _make_service()
        rule_uuid = "abc-1234-def-5678"
        change = _make_change(
            "opnsense.firewall.rule", "update",
            target_id=rule_uuid,
            payload={"description": "renamed"},
        )
        applier = svc.build_applier(change)
        await applier(change)
        client.update_firewall_rule.assert_awaited_once_with(
            rule_uuid, {"description": "renamed"}, force=True,
        )

    @pytest.mark.asyncio
    async def test_delete_dispatches(self) -> None:
        svc, client = _make_service()
        rule_uuid = "abc-1234-def-5678"
        change = _make_change(
            "opnsense.firewall.rule", "delete",
            target_id=rule_uuid,
        )
        applier = svc.build_applier(change)
        await applier(change)
        client.delete_firewall_rule.assert_awaited_once_with(
            rule_uuid, force=True,
        )


# ─── Alias dispatch ─────────────────────────────────────────────────


class TestAliasDispatch:
    @pytest.mark.asyncio
    async def test_create_alias_dispatches(self) -> None:
        svc, client = _make_service()
        change = _make_change(
            "opnsense.firewall.alias", "create",
            payload={"name": "blocked", "type": "host", "content": "1.2.3.4"},
        )
        applier = svc.build_applier(change)
        await applier(change)
        client.add_alias.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_update_alias_by_name(self) -> None:
        svc, client = _make_service()
        change = _make_change(
            "opnsense.firewall.alias", "update",
            target_id="blocked",  # alias addressed by name
            payload={"content": "5.6.7.8"},
        )
        applier = svc.build_applier(change)
        await applier(change)
        client.update_alias.assert_awaited_once_with(
            "blocked", {"content": "5.6.7.8"}, force=True,
        )

    @pytest.mark.asyncio
    async def test_delete_alias_dispatches(self) -> None:
        svc, client = _make_service()
        change = _make_change(
            "opnsense.firewall.alias", "delete",
            target_id="blocked",
        )
        applier = svc.build_applier(change)
        await applier(change)
        client.delete_alias.assert_awaited_once_with("blocked", force=True)


# ─── Apply feature (one-shot commit) ────────────────────────────────


class TestApplyFeature:
    @pytest.mark.asyncio
    async def test_apply_create_dispatches_commit(self) -> None:
        svc, client = _make_service()
        change = _make_change("opnsense.firewall.apply", "create")
        applier = svc.build_applier(change)
        await applier(change)
        # The alias tables too (E208): filter/apply does not load them, and a staged
        # alias edit never reached pf (test_opnsense_alias_load_guard).
        client.apply_firewall_changes.assert_awaited_once_with(
            force=True, restore_to=None, aliases=True
        )

    async def test_rules_that_are_not_loaded_are_not_loaded_with_the_aliases(self) -> None:
        """E208: 26.7 without a configuration to put back. FreeSDN said "saved but not
        active", and the alias reconfigure before it had loaded the rules."""
        svc, client = _make_service()
        client.apply_firewall_changes.side_effect = FirewallSavepointError("not active")
        change = _make_change("opnsense.firewall.apply", "create")
        with pytest.raises(HTTPException, match="not active"):
            await svc.build_applier(change)(change)
        client.apply_alias_changes.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_apply_invalidates_cache(self) -> None:
        """After apply, the cache should be cleared so the next read
        sees the freshly-applied ruleset (not the 10s-stale snapshot
        the cache would otherwise serve)."""
        from app.services import adapter_opnsense_firewall as mod
        svc, client = _make_service()
        change = _make_change("opnsense.firewall.apply", "create")
        # Pre-seed cache with a fake entry under THIS change's
        # controller_id so we can verify invalidation removes it.
        ctrl_id = change.controller_id
        mod._LIST_CACHE[f"{ctrl_id}:list_rules"] = (
            10**12,  # far-future expiry; only removable via invalidate
            {"items": ["stale"]},
        )
        applier = svc.build_applier(change)
        await applier(change)
        assert f"{ctrl_id}:list_rules" not in mod._LIST_CACHE


# ─── restore point for a lockout (OPNsense 26.7 has no savepoint) ───


class TestStagedRestorePoint:
    """A staged write records the configuration from just before it; the load
    puts back the one of the first write since the last load."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("feature", "operation", "method", "target"),
        [
            ("opnsense.firewall.rule", "create", "add_firewall_rule", None),
            ("opnsense.firewall.rule", "update", "update_firewall_rule", "r-1"),
            ("opnsense.firewall.rule", "delete", "delete_firewall_rule", "r-1"),
            ("opnsense.firewall.alias", "create", "add_alias", None),
            ("opnsense.firewall.alias", "update", "update_alias", "blocked"),
            ("opnsense.firewall.alias", "delete", "delete_alias", "blocked"),
        ],
    )
    async def test_each_write_records_the_entry_from_before_it(
        self, feature: str, operation: str, method: str, target: str | None
    ) -> None:
        svc, client = _make_service()
        order: list[str] = []
        client.config_restore_point.side_effect = lambda: order.append("history") or POINT
        getattr(client, method).side_effect = lambda *_a, **_k: (
            order.append("write") or {"result": "saved"}
        )
        payload = {"action": "pass"} if feature.endswith("rule") else {"content": "192.0.2.1"}
        change = _make_change(feature, operation, payload=payload, target_id=target)

        out = await svc.build_applier(change)(change)

        assert order == ["history", "write"]
        assert out == {"result": "saved", RESTORE_POINT_KEY: POINT.backup_id}

    @pytest.mark.asyncio
    async def test_no_readable_history_still_writes(self) -> None:
        svc, client = _make_service()
        client.config_restore_point.side_effect = FirewallSavepointError("no entry")
        change = _make_change("opnsense.firewall.rule", "create", payload={"action": "pass"})

        out = await svc.build_applier(change)(change)

        assert out == {"ok": True}
        client.add_firewall_rule.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_history_error_stops_the_write_before_it_is_made(self) -> None:
        svc, client = _make_service()
        client.config_restore_point.side_effect = OPNsenseAPIError("boom", status_code=500)
        change = _make_change("opnsense.firewall.rule", "create", payload={"action": "pass"})

        with pytest.raises(OPNsenseAPIError):
            await svc.build_applier(change)(change)

        client.add_firewall_rule.assert_not_awaited()
        client.close.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_the_load_puts_back_the_first_unloaded_write(self) -> None:
        svc, client = _make_service()
        svc._restore_point_for_load = AsyncMock(return_value=POINT)  # type: ignore[method-assign]
        change = _make_change("opnsense.firewall.apply", "create")

        await svc.build_applier(change)(change)

        svc._restore_point_for_load.assert_awaited_once_with(change.controller_id, client)
        # The rules and the alias tables under one guard (E208).
        client.apply_firewall_changes.assert_awaited_once_with(
            force=True, restore_to=POINT, aliases=True
        )
        client.apply_alias_changes.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_lockout_put_back_marks_the_undone_writes(self) -> None:
        """26.7: FreeSDN restored config.xml from before the first staged write,
        so every rule and alias write since the last load is gone from the box."""
        svc, client = _make_service()
        svc._restore_point_for_load = AsyncMock(return_value=POINT)  # type: ignore[method-assign]
        svc._mark_undone = AsyncMock(return_value=2)  # type: ignore[method-assign]
        # config.xml went back whole: other kinds of staged writes saved since too.
        svc._mark_also_undone = AsyncMock(return_value=3)  # type: ignore[method-assign]
        client.apply_firewall_changes.side_effect = FirewallLockoutReverted(
            "put back", adapter_id="opnsense"
        )
        change = _make_change("opnsense.firewall.apply", "create")

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        # The guard's own text, not only the class name.
        assert caught.value.status_code == 502
        assert caught.value.detail.startswith("put back ")
        assert "applied since the last load (2); they are marked failed" in caught.value.detail
        assert "It also took out 3 other OPNsense changes" in caught.value.detail
        svc._mark_undone.assert_awaited_once_with(change.controller_id, POINT)
        svc._mark_also_undone.assert_awaited_once_with(change.controller_id, POINT)

    @pytest.mark.asyncio
    async def test_the_26_1_timer_says_what_it_undoes(self) -> None:
        """Up to 26.1 OPNsense's timer restores the Filter section by itself, so
        nothing is marked. It is not used with an alias or a port forward waiting
        (E742), so nothing is said about those."""
        svc, _client = _make_service()
        svc._restore_point_for_load = AsyncMock(return_value=POINT)  # type: ignore[method-assign]
        svc._mark_undone = AsyncMock(return_value=0)  # type: ignore[method-assign]
        load = AsyncMock(
            side_effect=FirewallRollbackPending(
                "restores within 60 seconds", adapter_id="opnsense"
            )
        )

        with pytest.raises(HTTPException) as caught:
            await svc._guarded_load(uuid4(), load)

        # The Filter model holds the rules and source NAT.
        assert (
            "staged rule and source NAT changes applied since then are undone"
            in caught.value.detail
        )
        assert "stay saved" not in caught.value.detail
        svc._mark_undone.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_lockout_without_a_restore_point_marks_nothing(self) -> None:
        svc, client = _make_service()
        svc._mark_undone = AsyncMock(return_value=0)  # type: ignore[method-assign]
        client.apply_firewall_changes.side_effect = FirewallRollbackPending(
            "restores within 60 seconds", adapter_id="opnsense"
        )
        change = _make_change("opnsense.firewall.apply", "create")

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        assert caught.value.detail == "restores within 60 seconds"
        svc._mark_undone.assert_not_awaited()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "error",
        [
            FirewallSavepointError("no savepoint; nothing loaded"),
            FirewallRestoreFailed("restore it by hand", adapter_id="opnsense"),
        ],
    )
    async def test_other_guard_errors_show_their_own_text(self, error: Exception) -> None:
        svc, client = _make_service()
        client.apply_firewall_changes.side_effect = error
        change = _make_change("opnsense.firewall.apply", "create")

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        assert caught.value.detail == str(error)

    @pytest.mark.asyncio
    async def test_a_device_error_is_not_shown_as_text(self) -> None:
        svc, client = _make_service()
        client.apply_firewall_changes.side_effect = OPNsenseAPIError("device text")
        change = _make_change("opnsense.firewall.apply", "create")

        with pytest.raises(OPNsenseAPIError):
            await svc.build_applier(change)(change)


# ─── target_id validation ───────────────────────────────────────────


class TestRequiredArgs:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("feature", [
        "opnsense.firewall.rule",
        "opnsense.firewall.alias",
    ])
    @pytest.mark.parametrize("op", ["update", "delete"])
    async def test_update_delete_require_target_id(
        self, feature: str, op: str,
    ) -> None:
        svc, _ = _make_service()
        change = _make_change(feature, op, target_id=None, payload={"x": 1})
        applier = svc.build_applier(change)
        with pytest.raises(HTTPException) as exc:
            await applier(change)
        assert exc.value.status_code == 400
        assert "target_id" in exc.value.detail.lower()


# ─── Unknown features ───────────────────────────────────────────────


class TestUnknownFeatures:
    @pytest.mark.asyncio
    async def test_unknown_feature_raises_400(self) -> None:
        svc, _ = _make_service()
        change = _make_change("opnsense.firewall.not_real", "create")
        applier = svc.build_applier(change)
        with pytest.raises(HTTPException) as exc:
            await applier(change)
        assert exc.value.status_code == 400
        assert "no applier" in exc.value.detail.lower()


# ─── NAT (lab finding, 27.01) ───────────────────────────────────────
# A NAT load is the same ``filter reload`` as a rule load: NAT writes record
# the entry from before them and NAT loads go through the same guard.


def _make_nat_service() -> tuple[GatewayOpnsenseNatService, MagicMock]:
    svc = GatewayOpnsenseNatService(MagicMock())
    client = MagicMock()
    for name in set(NAT_APPLY.values()):
        setattr(client, name, AsyncMock(return_value={"result": "saved"}))
    client.config_restore_point = AsyncMock(return_value=POINT)
    client.close = AsyncMock(return_value=None)

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[assignment]
    svc._get_client = _get_client  # type: ignore[assignment]
    svc._restore_point_for_load = AsyncMock(return_value=POINT)  # type: ignore[method-assign]
    svc._mark_undone = AsyncMock(return_value=2)  # type: ignore[method-assign]
    svc._mark_also_undone = AsyncMock(return_value=0)  # type: ignore[method-assign]
    return svc, client


NAT_ID = "0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"


class TestNatStagedWrites:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("feature", "operation", "method", "target"),
        [
            ("opnsense.nat.source_rule", "create", "add_source_nat_rule", None),
            ("opnsense.nat.source_rule", "update", "update_source_nat_rule", NAT_ID),
            ("opnsense.nat.source_rule", "delete", "delete_source_nat_rule", NAT_ID),
            ("opnsense.nat.port_forward", "create", "add_port_forward_rule", None),
            ("opnsense.nat.port_forward", "update", "update_port_forward_rule", NAT_ID),
            ("opnsense.nat.port_forward", "delete", "delete_port_forward_rule", NAT_ID),
        ],
    )
    async def test_each_nat_write_records_the_entry_from_before_it(
        self, feature: str, operation: str, method: str, target: str | None
    ) -> None:
        svc, client = _make_nat_service()
        order: list[str] = []
        client.config_restore_point.side_effect = lambda: order.append("history") or POINT
        getattr(client, method).side_effect = lambda *_a, **_k: (
            order.append("write") or {"result": "saved"}
        )
        # Source NAT names its text ``description``, a port forward ``descr``.
        label = "descr" if feature == "opnsense.nat.port_forward" else "description"
        change = _make_change(feature, operation, payload={label: "t"}, target_id=target)

        out = await svc.build_applier(change)(change)

        assert order == ["history", "write"]
        assert out == {"result": "saved", RESTORE_POINT_KEY: POINT.backup_id}
        assert getattr(client, method).await_args.kwargs == {"force": True}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("feature", "method"),
        [
            ("opnsense.nat.source_apply", "apply_source_nat_changes"),
            ("opnsense.nat.port_forward_apply", "apply_port_forward_changes"),
        ],
    )
    async def test_a_nat_load_takes_the_way_back(self, feature: str, method: str) -> None:
        svc, client = _make_nat_service()
        change = _make_change(feature, "create")

        await svc.build_applier(change)(change)

        getattr(client, method).assert_awaited_once_with(force=True, restore_to=POINT)
        svc._restore_point_for_load.assert_awaited_once_with(change.controller_id, client)

    @pytest.mark.asyncio
    async def test_a_port_forward_that_cut_freesdn_off_fails_with_the_guards_text(self) -> None:
        svc, client = _make_nat_service()
        client.apply_port_forward_changes.side_effect = FirewallLockoutReverted(
            "put the configuration from before the change back", adapter_id="opnsense"
        )
        change = _make_change("opnsense.nat.port_forward_apply", "create")

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        assert caught.value.status_code == 502
        assert caught.value.detail.startswith("put the configuration from before")
        assert "rule, alias and NAT changes" in caught.value.detail
        assert "since the last load (2)" in caught.value.detail
        svc._mark_undone.assert_awaited_once_with(change.controller_id, POINT)
        client.close.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_no_port_forward_load_without_a_way_back(self) -> None:
        svc, client = _make_nat_service()
        svc._restore_point_for_load = AsyncMock(return_value=None)  # type: ignore[method-assign]
        client.apply_port_forward_changes.side_effect = FirewallSavepointError(
            "The change is saved but not active"
        )
        change = _make_change("opnsense.nat.port_forward_apply", "create")

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        assert caught.value.status_code == 502
        assert caught.value.detail == "The change is saved but not active"
        svc._mark_undone.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_source_nat_rule_opnsense_would_not_use_is_refused_with_why(self) -> None:
        svc, client = _make_nat_service()
        client.add_source_nat_rule.side_effect = SourceNatModeError(
            "This OPNsense's source NAT is automatic", status_code=409
        )
        change = _make_change("opnsense.nat.source_rule", "create", payload={"description": "t"})

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        assert caught.value.status_code == 409
        assert caught.value.detail == "This OPNsense's source NAT is automatic"
        client.close.assert_not_awaited()


class TestNatFieldAllowList:
    """OPNsense drops a name its NAT models lack without an error: refused, unwritten."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("feature", "operation", "method", "target", "payload", "named"),
        [
            # FreeSDN's own name for a source restriction: OPNsense would drop it
            # and the rule would translate every source.
            (
                "opnsense.nat.source_rule",
                "create",
                "add_source_nat_rule",
                None,
                {"source_address": "192.0.2.10", "target": "wanip"},
                "source_address",
            ),
            ("opnsense.nat.source_rule", "update", "update_source_nat_rule", NAT_ID,
             {"descr": "t"}, "descr"),
            (
                "opnsense.nat.port_forward",
                "create",
                "add_port_forward_rule",
                None,
                {"destination": {"network": "wanip", "ports": "8443"}, "target": "10.0.0.5"},
                "destination.ports",
            ),
            # A port forward is switched off with ``disabled``, not ``enabled``.
            ("opnsense.nat.port_forward", "update", "update_port_forward_rule", NAT_ID,
             {"enabled": "0"}, "enabled"),
        ],
    )
    async def test_an_unknown_field_is_refused_before_anything_is_written(
        self,
        feature: str,
        operation: str,
        method: str,
        target: str | None,
        payload: dict[str, Any],
        named: str,
    ) -> None:
        svc, client = _make_nat_service()
        change = _make_change(feature, operation, payload=payload, target_id=target)

        with pytest.raises(HTTPException) as caught:
            await svc.build_applier(change)(change)

        assert caught.value.status_code == 400
        assert f"have no field {named}; nothing was written" in caught.value.detail
        getattr(client, method).assert_not_called()
        client.config_restore_point.assert_not_called()

    @pytest.mark.asyncio
    async def test_the_names_the_lab_box_took_pass(self) -> None:
        # The names write_port_forward_lifecycle sent to the lab OPNsense 26.7.
        svc, client = _make_nat_service()
        payload = {
            "descr": "t",
            "destination": {"network": "wanip", "port": "8443"},
            "disabled": "0",
            "interface": "wan",
            "ipprotocol": "inet",
            "local-port": "443",
            "log": "0",
            "pass": "",
            "protocol": "tcp",
            "source": {"network": "any", "not": "0"},
            "target": "10.0.0.5",
        }
        change = _make_change("opnsense.nat.port_forward", "create", payload=payload)

        await svc.build_applier(change)(change)

        client.add_port_forward_rule.assert_awaited_once_with(payload, force=True)

    def test_a_refusal_at_stage_time_says_nothing_was_staged(self) -> None:
        with pytest.raises(HTTPException) as caught:
            refuse_unknown_nat_fields(
                "opnsense.nat.source_rule", {"source_address": "192.0.2.10"}, staged=True
            )
        assert caught.value.detail == (
            "OPNsense source NAT rules have no field source_address; nothing was staged"
        )
        # The staging layer's own confirmation flag is not a rule field.
        refuse_unknown_nat_fields(
            "opnsense.nat.source_rule", {"description": "t", "confirmed": True}, staged=True
        )
