# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Rules and aliases OPNsense makes itself are listed as such, and FreeSDN does not
try to change them.

On the lab OPNsense 26.7 (2026-12-07) the rule search lists 30 rows for 4 rules of
the box's own: it always adds the automatic rules ("Default deny / state violation
rule", the IPv6 ICMP rules...) and old-page rules, marked ``is_automatic`` and
``legacy`` with 32-hex ids. The port forward search lists the three anti-lockout
rules (``lockout_0``...). FreeSDN listed all of them as ordinary rules; an edit
failed with a bare "ValueError" (direct) or OPNsense's "not found" (staged). Rows
now say ``automatic`` and ``editable``, and a write to such a rule is refused,
with the reason, before anything is sent.

The alias search likewise lists the box's built-in aliases (bogons, bogonsv6,
sshlockout, virusprot, ``__lan_network``...), whose id is their name and which live
only in OPNsense's memory; "internal" and "networkgroup" aliases were read as "host".
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.rule_refs import (
    alias_marks,
    builtin_alias_reason,
    marks,
    unchangeable_reason,
)
from app.services.adapter_opnsense_firewall import GatewayOpnsenseFirewallService

AUTO = "02f4bab031b57d1e30553ce08e0ec131"
OWN = "663db1bc-6cce-415a-9a72-8d55c26e14de"

# Rows as the lab box answered (cut to the fields read; addresses left out).
_AUTO_RULE = {
    "uuid": AUTO,
    "is_automatic": True,
    "legacy": True,
    "ref": "",
    "#priority": 1,
    "sort_order": "000001.1000001",
    "description": "Default deny / state violation rule",
    "enabled": "1",
    "action": "block",
    # No ``interface``: 13 of the lab box's 26 automatic rows are floating.
}
_OWN_RULE = {
    "uuid": OWN,
    "sort_order": "400000.0000111",
    "prio_group": "400000",
    "categories": "",
    "description": "lab: allow 443 from labwan",
    "enabled": "1",
    "action": "pass",
    "interface": "wan",
}
_LOCKOUT = {
    "uuid": "lockout_0",
    "is_automatic": True,
    "nordr": "1",
    "descr": "Anti-Lockout Rule",
    "interface": "lan",
    "sort_order": "100000.0000000",
}


def test_an_automatic_rule_is_marked_and_not_editable() -> None:
    assert marks(_AUTO_RULE) == {"automatic": True, "editable": False}
    assert marks(_LOCKOUT) == {"automatic": True, "editable": False}


def test_a_rule_of_the_box_own_is_editable() -> None:
    assert marks(_OWN_RULE) == {"automatic": False, "editable": True}


def test_an_old_page_rule_is_not_automatic_but_not_editable_either() -> None:
    legacy = {**_OWN_RULE, "uuid": "9f86d081884c7d659a2feaa0c55ad015", "legacy": "1"}
    assert marks(legacy) == {"automatic": False, "editable": False}


@pytest.mark.parametrize("ref", [AUTO, "lockout_2", "legacy-3", AUTO.upper()])
def test_the_api_cannot_change_these_and_says_why(ref: str) -> None:
    reason = unchangeable_reason(ref, "Rule")
    assert reason is not None
    assert reason.startswith(f"Rule {ref} is one OPNsense makes itself")
    assert "nothing was written" in reason


@pytest.mark.parametrize("ref", [OWN, "abc-1234-def-5678", "", None, "../x"])
def test_other_ids_are_left_to_the_callers_own_check(ref: Any) -> None:
    assert unchangeable_reason(ref, "Rule") is None


# ── the reads ───────────────────────────────────────────────────────────────


class _Api:
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.config_restore_point = AsyncMock(return_value=None)

    async def get_firewall_rules(self, search: str = "") -> dict[str, Any]:
        return {"rows": [_AUTO_RULE, _OWN_RULE], "total": 2}

    async def get_port_forward_rules(self) -> dict[str, Any]:
        return {"rows": [_LOCKOUT], "total": 1}

    def __getattr__(self, name: str) -> Any:
        if name.startswith(("update_", "delete_", "toggle_", "apply_")):

            async def _write(*_a: Any, **_kw: Any) -> dict[str, Any]:
                self.calls.append(name)
                return {"result": "saved"}

            return _write
        raise AttributeError(name)


def _adapter() -> tuple[OPNsenseAdapter, _Api]:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    api = _Api()
    adapter._api = api  # type: ignore[assignment]
    return adapter, api


async def test_the_rule_list_says_which_rules_are_automatic() -> None:
    adapter, _api = _adapter()
    result = await adapter.get_firewall_rules()
    assert result.success, result.error
    rows = {r["uuid"]: r for r in result.data["rules"]}
    assert (rows[AUTO]["automatic"], rows[AUTO]["editable"]) == (True, False)
    assert (rows[OWN]["automatic"], rows[OWN]["editable"]) == (False, True)


async def test_the_anti_lockout_port_forward_is_automatic() -> None:
    adapter, _api = _adapter()
    result = await adapter.get_port_forwards()
    assert result.success, result.error
    [row] = result.data["port_forwards"]
    assert (row["uuid"], row["automatic"], row["editable"]) == ("lockout_0", True, False)


# ── the writes ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("method", "args", "ref"),
    [
        ("update_firewall_rule", ({"description": "x"},), AUTO),
        ("delete_firewall_rule", (), AUTO),
        ("toggle_firewall_rule", (False,), AUTO),
        ("update_port_forward", ({"descr": "x"},), "lockout_0"),
        ("delete_port_forward", (), "lockout_1"),
    ],
)
async def test_a_write_to_an_automatic_rule_is_refused_before_anything_is_sent(
    method: str, args: tuple[Any, ...], ref: str
) -> None:
    adapter, api = _adapter()
    result = await getattr(adapter, method)(ref, *args)
    assert not result.success
    assert result.error_code == "CONFLICT"
    assert "OPNsense makes itself" in (result.error or "")
    assert api.calls == []
    api.config_restore_point.assert_not_awaited()


async def test_a_rule_of_the_box_own_is_still_written() -> None:
    adapter, api = _adapter()
    result = await adapter.delete_firewall_rule(OWN)
    assert result.success, result.error
    assert api.calls == ["delete_firewall_rule", "apply_firewall_changes"]


@pytest.mark.parametrize("operation", ["update", "delete"])
async def test_a_staged_change_to_an_automatic_rule_is_refused(operation: str) -> None:
    svc = GatewayOpnsenseFirewallService(MagicMock())
    client = MagicMock()
    client.update_firewall_rule = AsyncMock(return_value={"result": "saved"})
    client.delete_firewall_rule = AsyncMock(return_value={"result": "deleted"})
    client.config_restore_point = AsyncMock(return_value=None)
    client.close = AsyncMock(return_value=None)

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[assignment]
    svc._get_client = _get_client  # type: ignore[assignment]
    change = SimpleNamespace(
        feature="opnsense.firewall.rule",
        operation=operation,
        payload={"description": "x"} if operation == "update" else {},
        target_id=AUTO,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 409
    assert "OPNsense makes itself" in refused.value.detail
    client.update_firewall_rule.assert_not_awaited()
    client.delete_firewall_rule.assert_not_awaited()
    client.config_restore_point.assert_not_awaited()
    client.close.assert_not_awaited()  # shared with other requests (E220)


# ── built-in aliases ────────────────────────────────────────────────────────

# Alias search rows as the lab box answered (content left out), plus one of the
# box's own (a UUID) of a type FreeSDN read as "host".
_BOGONS = {
    "uuid": "bogons",
    "name": "bogons",
    "type": "external",
    "%type": "External (advanced)",
    "enabled": "1",
    "description": "bogon networks (internal)",
}
_LAN_NET = {
    "uuid": "__lan_network",
    "name": "__lan_network",
    "type": "internal",
    "%type": "Internal (automatic)",
    "enabled": "1",
    "description": "lan net",
}
_OWN_ALIAS = {
    "uuid": "5b0c7a3e-2d1f-4c6b-9e8a-1f2e3d4c5b6a",
    "name": "lab_nets",
    "type": "networkgroup",
    "enabled": "1",
    "description": "",
    "content": "__lan_network\n__wan_network",
}


def test_a_builtin_alias_is_marked_and_not_editable() -> None:
    assert alias_marks(_BOGONS) == {"automatic": True, "editable": False}
    assert alias_marks(_LAN_NET) == {"automatic": True, "editable": False}
    assert alias_marks(_OWN_ALIAS) == {"automatic": False, "editable": True}


@pytest.mark.parametrize(
    "ref",
    ["bogons", "bogonsv6", "sshlockout", "virusprot", "__lan_network", "__captiveportal_zone_0"],
)
def test_a_write_to_a_builtin_alias_says_why_it_cannot_be(ref: str) -> None:
    reason = builtin_alias_reason(ref)
    assert reason is not None
    assert reason.startswith(f"Alias {ref} is one OPNsense makes itself")


@pytest.mark.parametrize("ref", ["blocked", "lab_nets", "_one", _OWN_ALIAS["uuid"], "", None])
def test_the_box_own_aliases_are_not_builtin(ref: Any) -> None:
    assert builtin_alias_reason(ref) is None


class _AliasApi(_Api):
    async def get_aliases(self, search: str = "") -> dict[str, Any]:
        return {"rows": [_BOGONS, _LAN_NET, _OWN_ALIAS], "total": 3}


async def test_the_alias_list_names_every_26_type_and_marks_the_builtins() -> None:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    adapter._api = _AliasApi()  # type: ignore[assignment]
    result = await adapter.get_aliases()
    assert result.success, result.error
    rows = {r["name"]: r for r in result.data["aliases"]}
    # "internal" and "networkgroup" were read as "host".
    assert {n: r["alias_type"] for n, r in rows.items()} == {
        "bogons": "external",
        "__lan_network": "internal",
        "lab_nets": "networkgroup",
    }
    assert {n: (r["automatic"], r["editable"]) for n, r in rows.items()} == {
        "bogons": (True, False),
        "__lan_network": (True, False),
        "lab_nets": (False, True),
    }


@pytest.mark.parametrize(
    ("method", "args", "kwargs"),
    [
        ("update_alias", ("bogons", {"content": "192.0.2.0/24"}), {}),
        ("delete_alias", ("__lan_network",), {}),
        ("delete_alias", (), {"name": "sshlockout"}),
    ],
)
async def test_a_write_to_a_builtin_alias_is_refused_before_anything_is_sent(
    method: str, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> None:
    adapter = OPNsenseAdapter(host="192.0.2.1", username="key", password="secret")
    api = _AliasApi()
    adapter._api = api  # type: ignore[assignment]
    result = await getattr(adapter, method)(*args, **kwargs)
    assert not result.success
    assert result.error_code == "CONFLICT"
    assert "OPNsense makes itself" in (result.error or "")
    assert api.calls == []


@pytest.mark.parametrize("operation", ["update", "delete"])
async def test_a_staged_change_to_a_builtin_alias_is_refused(operation: str) -> None:
    svc = GatewayOpnsenseFirewallService(MagicMock())
    client = MagicMock()
    client.update_alias = AsyncMock(return_value={"result": "saved"})
    client.delete_alias = AsyncMock(return_value={"result": "deleted"})
    client.config_restore_point = AsyncMock(return_value=None)
    client.close = AsyncMock(return_value=None)

    async def _resolve(*_a: Any, **_kw: Any) -> Any:
        return MagicMock()

    async def _get_client(*_a: Any, **_kw: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve  # type: ignore[assignment]
    svc._get_client = _get_client  # type: ignore[assignment]
    change = SimpleNamespace(
        feature="opnsense.firewall.alias",
        operation=operation,
        payload={"content": "192.0.2.0/24"} if operation == "update" else {},
        target_id="bogons",
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    with pytest.raises(HTTPException) as refused:
        await svc.build_applier(change)(change)
    assert refused.value.status_code == 409
    client.update_alias.assert_not_awaited()
    client.delete_alias.assert_not_awaited()
