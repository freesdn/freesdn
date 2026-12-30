# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
"Distribute VLAN" calls each controller's create_vlan in the shape it takes.

The endpoint handed every adapter one Omada-shaped dict as the VLAN id. Only
Omada's create_vlan accepts that; MikroTik, OPNsense and OpenWrt take
``(vlan_id, name)`` and would have used the dict's text as the tag. It also
read ``AdapterResult.value`` (the field is ``data``), so the controller's id was
never stored, and copied subnet, gateway and DHCP into the record of a
controller that had only been sent a layer-2 VLAN. The UI then said
"distributed successfully" whatever the per-controller results were.

Omada kept the dict until SORT E249: the names in it for the subnet, gateway and DHCP
are FreeSDN's, not the controller's, so Omada was sent a layer-2 VLAN as well while the
record and the message claimed the rest.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import network as ep


@pytest.fixture(autouse=True)
def _no_other_record_holds_the_vlan(monkeypatch: pytest.MonkeyPatch) -> None:
    """This file's session is a stand-in: whether another record already changes a VLAN
    a create made (and the lock it is checked under) is tested on PostgreSQL in
    ``tests/api/test_vlan_manage_step.py``."""

    async def _none(*_args: Any, **_kwargs: Any) -> bool:
        return False

    async def _no_lock(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(ep.vlan_records, "writer_elsewhere", _none)
    monkeypatch.setattr(ep.vlan_records, "lock_controller", _no_lock)
    # Nor an earlier record of the VLAN: test_vlan_and_wifi_records_are_checked.py.
    monkeypatch.setattr(ep.vlan_records, "record_on", _no_lock)


class _Adapter:
    def __init__(self, result: AdapterResult) -> None:
        self.result = result
        self.calls: list[tuple[Any, ...]] = []

    async def __aenter__(self) -> _Adapter:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def create_vlan(self, *args: Any, **kwargs: Any) -> AdapterResult:
        self.calls.append(args)
        return self.result


def _ctrl(kind: str, site: Any = None, mappings: dict[str, str] | None = None) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        name=f"{kind}-ctrl",
        controller_type=kind,
        site_id=site,
        site_mappings=mappings,
    )


async def _distribute(
    monkeypatch: pytest.MonkeyPatch,
    adapters: dict[str, _Adapter],
    *,
    site: Any = None,
    mappings: dict[str, str] | None = None,
) -> Any:
    source = SimpleNamespace(
        id=uuid4(),
        site_id=site or uuid4(),
        name="cameras",
        vlan_id=30,
        description="",
        purpose="Interface",
        gateway="10.0.30.1",
        subnet="10.0.30.0",
        subnet_mask="255.255.255.0",
        cidr="10.0.30.0/24",
        dhcp_enabled=True,
        dhcp_start="10.0.30.100",
        dhcp_end="10.0.30.200",
    )
    ctrls = [_ctrl(kind, source.site_id, mappings) for kind in adapters]
    by_id = {c.id: adapters[c.controller_type] for c in ctrls}
    session = MagicMock()
    session.execute = AsyncMock(
        side_effect=[
            SimpleNamespace(scalar_one_or_none=lambda: source),
            SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: ctrls)),
        ]
    )
    session.scalars = AsyncMock(return_value=[])  # no VLAN was read from a controller yet
    session.flush = AsyncMock()
    session.commit = AsyncMock()
    added: list[Any] = []
    session.add = added.append

    async def _adapter_for(ctrl: Any) -> _Adapter:
        return by_id[ctrl.id]

    monkeypatch.setattr(ep, "_org_id", lambda _user: uuid4())
    monkeypatch.setattr(ep, "_verify_site_grant", lambda *_a, **_k: None)
    monkeypatch.setattr(ep, "_get_adapter_for_controller", _adapter_for)
    # The change group needs a real session (test_change_groups.py covers it);
    # these tests are about the call shape and the per-controller report.
    import app.services.device_writes as device_writes
    from tests.fixtures_harness.change_groups import run_group

    monkeypatch.setattr(device_writes, "apply_group_through_staging", run_group)
    body = ep.VlanDistributeIn(
        source_network_id=str(source.id), target_controller_ids=[str(c.id) for c in ctrls]
    )
    resp = await ep.distribute_vlan(body, session=session, _user=SimpleNamespace(id=uuid4()))
    return resp, added


async def test_each_adapter_gets_the_call_shape_it_takes(monkeypatch: pytest.MonkeyPatch) -> None:
    omada = _Adapter(AdapterResult.ok({"id": "net-1"}, message="VLAN created"))
    mikrotik = _Adapter(AdapterResult.ok({"vlan_id": 30}, message="Bridge VLAN 30 created"))
    resp, added = await _distribute(monkeypatch, {"omada": omada, "mikrotik": mikrotik})

    assert omada.calls == mikrotik.calls == [(30, "cameras")]
    assert resp.succeeded == 2 and resp.failed == 0

    omada_row, mikrotik_row = added  # targets are processed in order
    assert omada_row.external_id == "net-1"  # read from .data, not .value
    assert mikrotik_row.gateway is None and mikrotik_row.dhcp_enabled is False
    l2 = next(r for r in resp.results if r.controller_name == "mikrotik-ctrl")
    assert "layer 2 only" in l2.message


async def test_an_omada_vlan_claims_no_subnet_or_dhcp(monkeypatch: pytest.MonkeyPatch) -> None:
    """E249: the record said the target had the source's gateway and DHCP range, and the
    message only "VLAN created". Clients in that VLAN got no address."""
    omada = _Adapter(AdapterResult.ok({"id": "net-1"}, message="VLAN created"))

    resp, (row,) = await _distribute(monkeypatch, {"omada": omada})

    assert (row.gateway, row.subnet, row.subnet_mask, row.cidr) == (None, None, None, None)
    assert (row.dhcp_enabled, row.dhcp_start, row.dhcp_end) == (False, None, None)
    assert row.vlan_id == 30 and row.name == "cameras"
    message = resp.results[0].message
    assert "layer 2 only" in message and "DHCP were not configured" in message


async def test_a_refusing_controller_is_reported_with_its_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unifi = _Adapter(
        AdapterResult.fail(
            "UniFiAdapter does not support VLAN creation", error_code="NOT_SUPPORTED"
        )
    )
    resp, added = await _distribute(monkeypatch, {"unifi": unifi})
    assert resp.succeeded == 0 and resp.failed == 1
    assert resp.results[0].message == "UniFiAdapter does not support VLAN creation"
    assert added == []


class _Deleting(_Adapter):
    def __init__(self, result: AdapterResult) -> None:
        super().__init__(result)
        self.deleted: list[str] = []

    async def delete_vlan(self, vlan_id: str) -> AdapterResult:
        self.deleted.append(vlan_id)
        return AdapterResult.ok(message="deleted")


@pytest.mark.parametrize("message", ["VLAN already exists", "Created VLAN 30", "VLAN created"])
async def test_a_later_refusal_deletes_nothing(
    monkeypatch: pytest.MonkeyPatch, message: str
) -> None:
    """A later controller refuses, so the distribution stops. The VLAN already
    applied stays and is recorded, whatever the controller answered: FreeSDN
    cannot tell one it created from one the controller already had (Omada's
    "already exists", OpenWrt's "Created" for an interface it updated), and
    deleting it could take the controller's own VLAN."""
    omada = _Deleting(AdapterResult.ok({"id": "net-1"}, message=message))
    mikrotik = _Deleting(AdapterResult.fail("bridge refused", error_code="DEVICE_ERROR"))
    resp, added = await _distribute(monkeypatch, {"omada": omada, "mikrotik": mikrotik})
    assert omada.deleted == [] and mikrotik.deleted == []
    assert resp.succeeded == 1 and resp.failed == 1
    (row,) = added
    assert row.external_id == "net-1"
    kept = next(r for r in resp.results if r.controller_name == "omada-ctrl")
    expected = "already on this controller" if "already" in message else "stays here"
    assert kept.success and expected in kept.message
    refused = next(r for r in resp.results if r.controller_name == "mikrotik-ctrl")
    assert not refused.success and refused.message == "bridge refused"


async def test_a_full_distribution_says_nothing_about_stopping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    omada = _Deleting(AdapterResult.ok({"id": "net-1"}, message="VLAN created"))
    resp, added = await _distribute(monkeypatch, {"omada": omada})
    assert resp.succeeded == 1 and "stopped" not in resp.results[0].message
    (row,) = added
    assert row.network_metadata == {"freesdn_created": True}


async def test_a_vlan_the_controller_already_had_is_said_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """OpenWrt answers success for a vlan<id> it already had with the same
    settings: the result says so, does not ask to remove it, and the record is
    marked so that deleting it never reaches the controller."""
    openwrt = _Deleting(
        AdapterResult.ok({"existing": True}, message="VLAN 30 was already there; nothing changed")
    )
    mikrotik = _Deleting(AdapterResult.fail("bridge refused", error_code="DEVICE_ERROR"))
    resp, added = await _distribute(monkeypatch, {"openwrt": openwrt, "mikrotik": mikrotik})
    kept = next(r for r in resp.results if r.controller_name == "openwrt-ctrl")
    assert kept.success and "already on this controller" in kept.message
    assert "remove it" not in kept.message
    (row,) = added
    assert row.network_metadata["freesdn_did_not_create"] is True


class _TwoSites(_Adapter):
    """An Omada controller with two of its sites mapped to the VLAN's site."""

    async def get_sites(self) -> list[dict[str, str]]:
        return [{"id": "o1"}, {"id": "o2"}]

    def set_active_site(self, _site_id: str) -> None:
        raise AssertionError("no site can be told")


async def test_a_controller_whose_site_cannot_be_told_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review, point 8: the refusal of one controller, before anything was sent, left the
    VLAN out of every other one, and its reason did not say what to do."""

    created = AdapterResult.ok({"id": "net-1"}, message="VLAN created")
    omada, mikrotik, opnsense = _TwoSites(created), _Adapter(created), _Adapter(created)

    resp, added = await _distribute(
        monkeypatch,
        {"omada": omada, "mikrotik": mikrotik, "opnsense": opnsense},
        site="here",
        mappings={"o1": "here", "o2": "here"},
    )

    assert (omada.calls, mikrotik.calls, opnsense.calls) == (
        [],
        [(30, "cameras")],
        [(30, "cameras")],
    )
    assert (resp.succeeded, resp.failed, len(added)) == (2, 1, 2)
    refused = next(r for r in resp.results if r.controller_name == "omada-ctrl")
    assert "keep only that one in the controller's site mapping" in refused.message


async def test_a_controller_that_refuses_the_vlan_does_not_stop_the_others(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review, point 8: those after it read "not applied: ... failed first"."""
    created = AdapterResult.ok({"id": "net-1"}, message="VLAN created")
    mikrotik = _Adapter(AdapterResult.fail("bridge refused", error_code="DEVICE_ERROR"))
    opnsense, openwrt = _Adapter(created), _Adapter(created)

    resp, _added = await _distribute(
        monkeypatch, {"mikrotik": mikrotik, "opnsense": opnsense, "openwrt": openwrt}
    )

    assert [len(a.calls) for a in (mikrotik, opnsense, openwrt)] == [1, 1, 1]
    assert [r.success for r in resp.results] == [False, True, True]
    assert resp.results[0].message == "bridge refused"


async def test_a_lost_answer_still_stops_the_distribution(monkeypatch: pytest.MonkeyPatch) -> None:
    """As before: the controller may have made the VLAN, so the operator looks first."""
    created = AdapterResult.ok({"id": "net-1"}, message="VLAN created")
    mikrotik = _Adapter(AdapterResult.fail("no answer", error_code="OUTCOME_UNKNOWN"))
    opnsense = _Adapter(created)

    resp, _added = await _distribute(monkeypatch, {"mikrotik": mikrotik, "opnsense": opnsense})

    assert opnsense.calls == []
    assert (resp.succeeded, resp.failed) == (0, 2)
