# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The undo of a MikroTik's or an OPNsense's DHCP scope takes only what FreeSDN left there.

Review of 12-29, as L5 on OpenWrt: the undo named the VLAN's interface alone. On a MikroTik
it removed whatever DHCP server was on it, one made by hand too, and the address pool of
that server. On an OPNsense it removed the range or subnet with FreeSDN's mark, also with
other addresses than FreeSDN gave it. It takes FreeSDN's own, while that hands out the range
FreeSDN set last; anything else stays, and the step says so.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.modules.gateway.services import distribution_service as ds
from tests.adapters.test_mikrotik_dhcp_scope_leftovers import NETWORK, POOL
from tests.adapters.test_mikrotik_dhcp_scope_leftovers import _adapter as _mikrotik
from tests.adapters.test_opnsense_kea_scope import OTHER_UUID, SUBNET_UUID
from tests.adapters.test_opnsense_routed_vlan import RANGE_UUID, _adapter
from tests.adapters.test_opnsense_scope_of_freesdn_changed import VLAN_MARKER, _Api, _range

SERVER = {
    ".id": "*S",
    "name": "FreeSdn_vlan3992",
    "interface": "fsdn-e2e-chr",
    "address-pool": "FreeSdn_vlan3992_pool",
}
OFFICE = {".id": "*O", "name": "office", "ranges": POOL["ranges"]}
SET = {"range_start": "10.239.92.100", "range_end": "10.239.92.150"}


async def _undo(
    monkeypatch: pytest.MonkeyPatch, vendor: str, adapter: Any, asked: Any, **recorded: Any
) -> Any:
    """The undo of a run that made this scope, as the distribution plans and sends it."""
    gw = SimpleNamespace(id=uuid4(), vendor=vendor, host="192.0.2.7", port=443)
    step = {
        "tier": 2,
        "device_id": str(gw.id),
        "action": "create_dhcp_scope",
        "params": asked,
        "status": "success",
        "created": True,
        "device_identity": f"{vendor}|192.0.2.7|443",
        **recorded,
    }
    monkeypatch.setattr(ds, "build_adapter", lambda _gw: adapter)
    plan = ds.DistributionService._build_undo_plan([step], {gw.id: gw})
    assert plan["kept"] == []
    [undo] = [s for s in plan["steps"] if s["action"] == "delete_dhcp_scope"]
    # A retry knows by this key what an undo of before already took.
    assert undo["undo_key"] == f"{gw.id}:delete_dhcp_scope:{asked['interface']}"
    return await adapter.delete_dhcp_scope(**undo["params"])


# ── MikroTik ────────────────────────────────────────────────────────────────


def _router(server: dict[str, Any] | None, *pools: dict[str, Any]) -> tuple[Any, Any]:
    adapter, api = _mikrotik(pools=list(pools), networks=[NETWORK])
    api.get_dhcp_servers = AsyncMock(return_value=[server] if server else [])
    return adapter, api


def _deleted(api: Any) -> list[str]:
    calls = (api.delete_dhcp_server, api.delete_ip_pool, api.delete_dhcp_network)
    return [call.args[0] for method in calls for call in method.await_args_list]


@pytest.mark.parametrize("asked", [SET, {}], ids=["a range", "a record without one"])
@pytest.mark.parametrize("pool", ["office", "FreeSdn_vlan3992_pool"])
async def test_a_mikrotik_server_made_by_hand_stays(
    monkeypatch: pytest.MonkeyPatch, pool: str, asked: dict[str, str]
) -> None:
    by_hand = {**SERVER, "name": "office", "address-pool": pool}
    adapter, api = _router(by_hand, POOL, OFFICE)

    result = await _undo(monkeypatch, "mikrotik", adapter, {"interface": "vlan3992", **asked})

    assert _deleted(api) == []
    said = ds._left_in_place(result) or result.error
    assert "DHCP server office on fsdn-e2e-chr is not FreeSDN's" in said
    assert "FreeSdn_vlan3992_pool" in said
    if pool == "office":
        # With the VLAN interface to be deleted too the undo never gets here
        # (``vlan_removal_problem``). Without, that server goes on, and has its gateway from
        # FreeSDN's network: a refusal asked to remove a server that works (review of 12-29).
        assert result.success and "it was left, with what FreeSDN made" in said
        assert "not_its_own" not in result.data
    else:
        assert not result.success and result.error_code == "CONFLICT", result
        assert "nothing was changed" in said and "then retry this removal" in said


async def test_a_mikrotik_server_made_by_hand_alone_is_left(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing of FreeSDN's DHCP is there any more: this run has nothing left to undo."""
    adapter, api = _router({**SERVER, "name": "office", "address-pool": "office"}, OFFICE)
    api.get_dhcp_networks = AsyncMock(return_value=[])
    result = await _undo(monkeypatch, "mikrotik", adapter, {"interface": "vlan3992", **SET})
    assert result.success and _deleted(api) == [], result.error
    said = ds._left_in_place(result)  # what the step shows as its reason
    assert said and "DHCP server office on fsdn-e2e-chr" in said and "not FreeSDN's" in said
    assert result.data["not_its_own"] is True


@pytest.mark.parametrize(
    ("server", "ranges", "now"),
    [
        (SERVER, "10.239.92.100-10.239.92.120", "10.239.92.100-10.239.92.120"),
        (
            SERVER,
            f"{POOL['ranges']},10.239.92.200-10.239.92.210",
            "10.239.92.100-10.239.92.150, 10.239.92.200-10.239.92.210",
        ),
        (SERVER, "", "a range that could not be read"),
        ({**SERVER, "address-pool": "static-only"}, POOL["ranges"], "its static hosts only"),
        ({**SERVER, "address-pool": "office"}, POOL["ranges"], "the address pool office"),
    ],
    ids=["another range", "a second range", "no range", "static hosts only", "another pool"],
)
async def test_a_mikrotik_scope_changed_by_hand_stays(
    monkeypatch: pytest.MonkeyPatch, server: dict[str, Any], ranges: str, now: str
) -> None:
    adapter, api = _router(server, {**POOL, "ranges": ranges}, OFFICE)

    result = await _undo(monkeypatch, "mikrotik", adapter, {"interface": "vlan3992", **SET})

    assert not result.success and result.error_code == "CONFLICT", result
    assert now in result.error and "10.239.92.100-10.239.92.150 which FreeSDN set" in result.error
    assert _deleted(api) == []


@pytest.mark.parametrize(
    ("server", "pools", "gone"),
    [
        (SERVER, [POOL, OFFICE], ["*S", "*P", "*N"]),
        # Its pool was removed on the router: it hands out nothing, and is FreeSDN's.
        ({**SERVER, "address-pool": "*5"}, [OFFICE], ["*S", "*N"]),
        # The server was removed on the router.
        (None, [POOL, OFFICE], ["*P", "*N"]),
    ],
    ids=["as set", "its pool is gone", "its server is gone"],
)
async def test_a_mikrotik_scope_as_freesdn_left_it_goes(
    monkeypatch: pytest.MonkeyPatch, server: Any, pools: list[dict[str, Any]], gone: list[str]
) -> None:
    adapter, api = _router(server, *pools)
    result = await _undo(monkeypatch, "mikrotik", adapter, {"interface": "vlan3992", **SET})
    assert result.success, result.error
    assert _deleted(api) == gone and ds._left_in_place(result) is None


async def test_a_mikrotik_scope_with_one_of_two_ranges_freesdn_set_goes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review of 12-29: a later run that failed half way had set its range already. The undo
    of the first run then refused FreeSDN's own range as one changed by hand."""
    asked = {"interface": "vlan3992", **SET}
    later = {"or_ranges": ["10.239.92.100-10.239.92.120"]}
    for ranges, gone in (
        ("10.239.92.100-10.239.92.120", True),
        (POOL["ranges"], True),
        ("10.239.92.100-10.239.92.130", False),
    ):
        adapter, api = _router(SERVER, {**POOL, "ranges": ranges}, OFFICE)
        result = await _undo(monkeypatch, "mikrotik", adapter, asked, **later)
        assert result.success is gone, result
        assert _deleted(api) == (["*S", "*P", "*N"] if gone else [])


async def test_a_mikrotik_pool_changed_after_its_server_went_stays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing serves it: the rest of the undo goes on, and the step names the pool."""
    adapter, api = _router(None, {**POOL, "ranges": "10.239.92.7"})
    result = await _undo(monkeypatch, "mikrotik", adapter, {"interface": "vlan3992", **SET})
    assert result.success, result.error
    assert _deleted(api) == ["*N"]
    said = ds._left_in_place(result)
    assert said and "FreeSdn_vlan3992_pool" in said and "10.239.92.7-10.239.92.7" in said


async def test_a_mikrotik_pool_of_somebody_else_stays_without_a_range() -> None:
    """A caller that names no range: FreeSDN's server goes by its name, the pool somebody
    gave it does not."""
    adapter, api = _router({**SERVER, "address-pool": "office"}, OFFICE)
    result = await adapter.delete_dhcp_scope("vlan3992")
    assert result.success, result.error
    assert _deleted(api) == ["*S", "*N"]
    assert "address pool office" in (ds._left_in_place(result) or "")


# ── OPNsense ────────────────────────────────────────────────────────────────

ON_OPNSENSE = {
    "interface": "vlan3998",
    "range_start": "198.18.98.100",
    "range_end": "198.18.98.200",
}
AS_SET = "198.18.98.100-198.18.98.200"


def _subnet(pools: str) -> dict[str, Any]:
    return {
        "uuid": SUBNET_UUID,
        "description": VLAN_MARKER,
        "subnet": "198.18.98.0/24",
        "pools": pools,
    }


@pytest.mark.parametrize(
    ("scopes", "now"),
    [
        (
            {"ranges": [_range(RANGE_UUID, VLAN_MARKER, "198.18.98.100", "198.18.98.120")]},
            "Dnsmasq now hands out 198.18.98.100-198.18.98.120",
        ),
        ({"ranges": [_range(RANGE_UUID, VLAN_MARKER, "", "")]}, "could not be read"),
        (
            {"subnets": [_subnet("198.18.98.50-198.18.98.60")]},
            "Kea now hands out 198.18.98.50-198.18.98.60",
        ),
        (
            {"subnets": [_subnet(f"{AS_SET}\n198.18.98.210-198.18.98.220")]},
            f"{AS_SET}, 198.18.98.210-198.18.98.220",
        ),
        ({"subnets": [_subnet("")]}, "Kea now hands out no range"),
        # Kea is asked first: its subnet went before Dnsmasq's range was looked at.
        (
            {
                "subnets": [_subnet(AS_SET)],
                "ranges": [_range(RANGE_UUID, VLAN_MARKER, "198.18.98.7", "198.18.98.9")],
            },
            "Dnsmasq now hands out 198.18.98.7-198.18.98.9",
        ),
    ],
    ids=["dnsmasq", "dnsmasq unread", "kea", "a second pool", "no pool", "one of both"],
)
async def test_an_opnsense_scope_changed_by_hand_stays(
    monkeypatch: pytest.MonkeyPatch, scopes: dict[str, Any], now: str
) -> None:
    api = _Api(kea_on=True, dnsmasq_on=True, **scopes)
    result = await _undo(monkeypatch, "opnsense", _adapter(api), ON_OPNSENSE)
    assert not result.success and result.error_code == "CONFLICT", result
    assert now in result.error and f"not {AS_SET} which FreeSDN set" in result.error
    assert api.writes == []


async def test_an_opnsense_scope_as_freesdn_left_it_goes(monkeypatch: pytest.MonkeyPatch) -> None:
    by_hand = _range(OTHER_UUID, "office", "198.18.98.10", "198.18.98.20")
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.100", "198.18.98.200")
    api = _Api(
        kea_on=True, dnsmasq_on=True, ranges=[by_hand, ours], subnets=[_subnet(AS_SET)]
    )
    result = await _undo(monkeypatch, "opnsense", _adapter(api), ON_OPNSENSE)
    assert result.success, result.error
    assert [w for w in api.writes if w[0].startswith("del_")] == [
        ("del_subnet", SUBNET_UUID),
        ("del_range", RANGE_UUID),
    ]


async def test_an_opnsense_scope_with_one_of_two_ranges_freesdn_set_goes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The same where the later run saved its range and the reload was not confirmed."""
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.100", "198.18.98.150")
    for later, gone in (("198.18.98.100-198.18.98.150", True), ("198.18.98.7-198.18.98.9", False)):
        api = _Api(kea_on=False, dnsmasq_on=True, ranges=[ours])
        result = await _undo(
            monkeypatch, "opnsense", _adapter(api), ON_OPNSENSE, or_ranges=[later]
        )
        assert result.success is gone, result
        assert (("del_range", RANGE_UUID) in api.writes) is gone


async def test_an_opnsense_record_without_a_range_takes_only_the_marked_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.7", "198.18.98.9")
    by_hand = _range(OTHER_UUID, "office", "198.18.98.10", "198.18.98.20")
    api = _Api(kea_on=False, dnsmasq_on=True, ranges=[by_hand, ours])
    result = await _undo(monkeypatch, "opnsense", _adapter(api), {"interface": "vlan3998"})
    assert result.success, result.error
    assert api.writes == [("del_range", RANGE_UUID), ("reconfigure", None)]
