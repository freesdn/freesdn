# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a VLAN's distribution does about its DHCP (E115, E121 and their review).

* E115: a template turns DHCP on and has no address range, so its VLAN's distribution
  made the VLAN interface on the brain and failed at the DHCP step after it.
* E121: the VLAN's own DNS servers, domain and lease time never left FreeSDN.
* Review: only a brain that needs a range refuses a VLAN without one (OpenWrt has a usual
  one), a range in the VLAN's DHCP scope record counts, and what no gateway takes as a
  DNS server or domain is refused on save, and left out where it is stored already. What
  the VLAN does not set is not sent as empty (the engine's side:
  test_gateway_distribution_groups).
* E605, E606: an edit that puts the DHCP range outside the subnet, and a message that names
  an edit the page does not have.
* E634, E635, E636: an edit took any text as an address and left the VLAN's scope and address
  group on the old values, and a template's DHCP options never reached its VLAN.
* E1241: a VLAN that was distributed was deleted without a word that it stays on the devices.
"""

from __future__ import annotations

import contextlib
import inspect
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import canonical_api, template_api
from app.modules.gateway.models import (
    CanonicalAddressGroup,
    CanonicalDHCPScope,
    CanonicalVLAN,
    DistributionRecord,
    NetworkRole,
)
from app.modules.gateway.schemas import (
    TEMPLATE_DHCP_OPTIONS,
    CanonicalVLANCreate,
    CanonicalVLANUpdate,
    DHCPScopeCreate,
    VLANTemplateCreate,
    VLANTemplateUpdate,
)
from app.modules.gateway.services.canonical_service import CanonicalService, VLANRangeError
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionService,
)
from app.modules.gateway.services.template_service import TemplateService
from tests.modules.test_gateway_sync_vendor_values import _gateway


def _brain() -> Any:
    return SimpleNamespace(
        role=NetworkRole.BRAIN, device_id=uuid4(), gateway_id=uuid4(), device_type="gateway"
    )


def _limb() -> Any:
    return SimpleNamespace(
        role=NetworkRole.LIMB,
        device_id=uuid4(),
        gateway_id=uuid4(),
        device_type="gateway",
        suppress_dhcp=False,
    )


def _vlan(**fields: Any) -> CanonicalVLAN:
    return CanonicalVLAN(
        organization_id=uuid4(),
        site_id=uuid4(),
        vlan_id=78,
        name="cams",
        subnet="10.252.78.0/24",
        gateway_ip="10.252.78.1",
        **fields,
    )


def _db(*, scope: CanonicalDHCPScope | None = None, vendor: str = "pfsense") -> Any:
    """Answers the VLAN's DHCP scope record and the brain; no distribution before."""
    gateway = SimpleNamespace(id=uuid4(), vendor=vendor, host="192.0.2.1", port=443)
    rows = {CanonicalDHCPScope: scope, GatewayConnection: gateway, DistributionRecord: None}
    db = MagicMock()
    db.scalar = AsyncMock(side_effect=lambda stmt: rows[stmt.column_descriptions[0]["entity"]])
    db.scalars = AsyncMock(return_value=[])
    db.execute = AsyncMock(return_value=MagicMock())  # when the VLAN and roles were changed
    return db


def _templates(options: dict[str, Any], *, dhcp_enabled: bool = True) -> TemplateService:
    """The service with one stored template, "cams"."""
    db = MagicMock()
    db.execute = AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: None))
    db.scalar = AsyncMock(return_value=uuid4())  # the site it is applied to is there (E1714)
    db.flush, db.refresh = AsyncMock(), AsyncMock()
    service = TemplateService(db)
    service.get_template = AsyncMock(  # type: ignore[method-assign]
        return_value=SimpleNamespace(
            id=uuid4(),
            name="cams",
            description=None,
            vlan_id=78,
            subnet_template="10.252.78.0/24",
            gateway_ip_template="",
            purpose="general",
            dhcp_enabled=dhcp_enabled,
            dhcp_options=options,
        )
    )
    return service


async def _from_template(**options: Any) -> CanonicalVLAN:
    return await _templates(options).apply_template(uuid4(), uuid4(), uuid4())


async def test_a_templates_vlan_without_a_dhcp_range_is_refused_before_any_write() -> None:
    """E115."""
    vlan = await _from_template()
    db = _db()

    with pytest.raises(DistributionError, match="no address range.*Nothing was written") as said:
        await DistributionService(db).distribute_vlan(vlan, SimpleNamespace(assignments=[_brain()]))

    # The page has no VLAN edit: the message names what there is.
    assert "delete the VLAN and create it again" in str(said.value)
    assert "PATCH /api/v1/firewall/vlans/" in str(said.value)

    db.add.assert_not_called()


@pytest.mark.parametrize(
    ("start", "end"), [("10.252.78.100", None), (None, "10.252.78.200"), ("", "")]
)
async def test_half_a_range_is_no_range(start: str | None, end: str | None) -> None:
    """E115."""
    vlan = _vlan(dhcp_enabled=True, dhcp_range_start=start, dhcp_range_end=end)

    with pytest.raises(DistributionError, match="no address range"):
        await DistributionService(_db()).distribute_vlan(
            vlan, SimpleNamespace(assignments=[_brain()])
        )


@pytest.mark.parametrize(
    ("vlan", "assignments"),
    [
        (_vlan(dhcp_enabled=False), [_brain()]),
        (_vlan(dhcp_enabled=True), [_limb()]),  # limbs get no DHCP scope
        (
            _vlan(
                dhcp_enabled=True,
                dhcp_range_start="10.252.78.100",
                dhcp_range_end="10.252.78.200",
            ),
            [_brain()],
        ),
    ],
    ids=["dhcp-off", "no-brain", "range"],
)
async def test_other_vlans_are_not_refused(vlan: CanonicalVLAN, assignments: list[Any]) -> None:
    """E115: only DHCP on, on a brain, with no range."""
    await DistributionService(_db()).refuse_unpushable(
        vlan, SimpleNamespace(assignments=assignments)
    )


class _PlannedError(Exception):
    """Ends a distribution once its plan is made."""


async def _planned(vlan: CanonicalVLAN, db: Any = None) -> dict[str, Any]:
    """The DHCP step of the plan ``distribute_vlan`` stores."""
    service = DistributionService(db or _db())
    stored: list[dict[str, Any]] = []

    async def _store(_id: Any, **fields: Any) -> Any:
        stored.append(fields["plan"])
        raise _PlannedError

    service._committed_record = _store  # type: ignore[method-assign]
    service._site_lock = lambda *_a: contextlib.nullcontext()  # type: ignore[method-assign]
    with pytest.raises(_PlannedError):
        await service.distribute_vlan(vlan, SimpleNamespace(assignments=[_brain()]))
    [step] = [s for s in stored[0]["steps"] if s["action"] == "create_dhcp_scope"]
    return step


async def _scope_params(vlan: CanonicalVLAN, db: Any = None) -> dict[str, Any]:
    return (await _planned(vlan, db))["params"]


async def test_openwrt_still_takes_a_vlan_without_a_range() -> None:
    """Review of E115: it was refused, where OpenWrt had always handed out its usual
    range, and the page has no VLAN edit to set one. The step says which range."""
    step = await _planned(await _from_template(), _db(vendor="openwrt"))

    offset, limit = OpenWRTAdapter._ip_range_to_offset(
        step["params"]["range_start"], step["params"]["range_end"], "10.252.78.0/24"
    )
    assert (offset, limit) == (100, 150)
    assert "10.252.78.100 to 10.252.78.249" in step["reason"]


@pytest.mark.parametrize("vendor", ["pfsense", "openwrt"])
async def test_a_range_in_the_vlans_dhcp_scope_counts(vendor: str) -> None:
    """Review of E115: a range given as a DHCP scope of the VLAN (its own API) did not."""
    scope = CanonicalDHCPScope(
        range_start="10.252.78.50",
        range_end="10.252.78.60",
        lease_time=5400,
        dns_servers=["10.252.78.53"],
        domain_name="cams.example",
    )
    step = await _planned(_vlan(dhcp_enabled=True, dhcp_dns_servers=[]), _db(scope=scope))

    params = step["params"]
    assert (params["range_start"], params["range_end"]) == ("10.252.78.50", "10.252.78.60")
    assert (params["dns_servers"], params["domain_name"]) == (["10.252.78.53"], "cams.example")
    assert params["lease_time"] == 5400
    assert "reason" not in step


@pytest.mark.parametrize("vendor", ["pfsense", "openwrt"])
@pytest.mark.parametrize("of_the_vlan", [True, False])
async def test_a_range_outside_the_subnet_is_refused_before_any_write(
    vendor: str, of_the_vlan: bool
) -> None:
    """Review of E635: the range of a scope record, or one an older version stored, went to
    the gateway after the VLAN's interface was made."""
    ends = ("10.9.9.10", "10.9.9.20")
    if of_the_vlan:
        db = _db(vendor=vendor)
        vlan = _vlan(dhcp_enabled=True, dhcp_range_start=ends[0], dhcp_range_end=ends[1])
    else:
        db = _db(scope=CanonicalDHCPScope(range_start=ends[0], range_end=ends[1]), vendor=vendor)
        vlan = _vlan(dhcp_enabled=True)

    with pytest.raises(DistributionError) as refused:
        await DistributionService(db).distribute_vlan(vlan, SimpleNamespace(assignments=[_brain()]))

    said = str(refused.value)
    assert "10.9.9.10 to 10.9.9.20, which is not in its subnet 10.252.78.0/24" in said
    assert "Nothing was written" in said
    db.add.assert_not_called()


@pytest.mark.parametrize(
    ("bad", "sent", "said"),
    [
        ({"dhcp_domain": "cams example;"}, (None, None), "domain 'cams example;' not sent"),
        ({"dhcp_domain": "a.example b.example"}, (None, None), "domain 'a.example b.example'"),
        (
            {"dhcp_dns_servers": ["ns1.example", "192.0.2.53"], "dhcp_domain": "cams.example"},
            (["192.0.2.53"], "cams.example"),
            "DNS server 'ns1.example' not sent",
        ),
    ],
    ids=["domain", "search-list", "server"],
)
async def test_a_stored_answer_no_gateway_takes_is_left_out_and_said(
    bad: dict[str, Any], sent: tuple[Any, Any], said: str
) -> None:
    """Review of E121: these are sent now. One stored by an older version stopped the whole
    distribution, and it had never been sent. A new save is still refused."""
    step = await _planned(
        _vlan(
            dhcp_enabled=True, dhcp_range_start="10.252.78.9", dhcp_range_end="10.252.78.20", **bad
        )
    )
    assert (step["params"]["dns_servers"], step["params"]["domain_name"]) == sent
    assert said in step["reason"] and "PATCH /api/v1/firewall/vlans/" in step["reason"]

    base = {"site_id": uuid4(), "vlan_id": 78, "name": "cams", "subnet": "10.252.78.0/24"}
    for save in (
        lambda: CanonicalVLANUpdate(**bad),
        lambda: CanonicalVLANCreate(**base, gateway_ip="10.252.78.1", **bad),
    ):
        with pytest.raises(ValueError, match="Invalid (domain name|DNS server IP)"):
            save()


async def test_a_domain_with_its_root_dot_is_the_domain() -> None:
    """Review of E121: "cams.example." was refused, on save and in what was stored."""
    assert CanonicalVLANUpdate(dhcp_domain="cams.example.").dhcp_domain == "cams.example"
    step = await _planned(
        _vlan(
            dhcp_enabled=True,
            dhcp_range_start="10.252.78.9",
            dhcp_range_end="10.252.78.20",
            dhcp_domain="cams.example.",
        )
    )
    assert step["params"]["domain_name"] == "cams.example" and "reason" not in step


def test_a_domain_a_scope_can_hand_out_is_taken() -> None:
    """Review of E121. "" takes the domain away again."""
    for name in ("lan", "cams.example", "a_b.example", "xn--bcher-kva.example", "", None):
        assert CanonicalVLANUpdate(dhcp_domain=name).dhcp_domain == name
    scope = {"vlan_id": uuid4(), "subnet_mask": "255.255.255.0", "gateway": "10.0.0.1"}
    with pytest.raises(ValueError, match="Invalid domain name"):
        DHCPScopeCreate(**scope, range_start="10.0.0.9", range_end="10.0.0.20", domain_name="-bad-")


async def test_the_vlans_own_dhcp_answers_reach_the_brain() -> None:
    """E121. A DHCPv4 scope has no place for an IPv6 DNS server, and the step says so."""
    step = await _planned(
        _vlan(
            dhcp_enabled=True,
            dhcp_range_start="10.252.78.100",
            dhcp_range_end="10.252.78.200",
            dhcp_dns_servers=["10.252.78.53", "2001:db8::53", "192.0.2.53"],
            dhcp_domain="cams.example",
            dhcp_lease_time=3600,
        )
    )

    params = step["params"]
    assert params["dns_servers"] == ["10.252.78.53", "192.0.2.53"]
    assert step["reason"].startswith("2001:db8::53 not sent: ")
    assert (params["domain_name"], params["lease_time"]) == ("cams.example", 3600)
    assert (params["range_start"], params["range_end"]) == ("10.252.78.100", "10.252.78.200")


@pytest.mark.parametrize(
    "adapter", [MikroTikAdapter, OpenWRTAdapter, OPNsenseAdapter, PfSenseAdapter]
)
async def test_every_brains_adapter_takes_the_scope_as_planned(adapter: type) -> None:
    """E121: the engine calls ``create_dhcp_scope(**params)``. Its review: DNS servers, a
    domain and a lease time the VLAN does not set are not asked for."""
    params = await _scope_params(
        _vlan(dhcp_enabled=True, dhcp_range_start="10.252.78.9", dhcp_range_end="10.252.78.20")
    )

    call = inspect.signature(adapter.create_dhcp_scope).bind(None, **params)
    call.apply_defaults()
    # None: a scope that is there keeps its own, and a new one gets a day
    # (tests/adapters/test_new_dhcp_scope_lease.py).
    asked = [call.arguments[name] for name in ("dns_servers", "domain_name", "lease_time")]
    assert asked == [None, None, None] and "lease_time" in params


async def test_a_vlan_the_brain_cannot_route_is_told_a_way_that_exists() -> None:
    """E606: the refusal said "edit the VLAN", and the page has no VLAN edit."""
    vlan = _vlan(dhcp_enabled=False)
    vlan.gateway_ip = "10.252.99.1"

    with pytest.raises(DistributionError, match="Nothing was written") as said:
        await DistributionService(_db()).distribute_vlan(
            vlan, SimpleNamespace(assignments=[_brain()])
        )

    assert "edit the VLAN" not in str(said.value)
    assert "delete the VLAN and create it again" in str(said.value)
    assert "PATCH /api/v1/firewall/vlans/" in str(said.value)


async def _edit(monkeypatch: pytest.MonkeyPatch, vlan: CanonicalVLAN, **edit: Any) -> None:
    """``PATCH /vlans/<id>`` of a stored VLAN."""
    db = MagicMock()
    db.flush, db.refresh, db.execute = AsyncMock(), AsyncMock(), AsyncMock()
    db.scalars = AsyncMock(return_value=[])
    service = CanonicalService(db)
    service.get_vlan = AsyncMock(return_value=vlan)  # type: ignore[method-assign]
    monkeypatch.setattr(canonical_api, "_assert_can_access_site", lambda *_a: None)
    monkeypatch.setattr(
        canonical_api, "CanonicalVLANResponse", SimpleNamespace(model_validate=lambda row: row)
    )
    await canonical_api.update_vlan(
        uuid4(), CanonicalVLANUpdate(**edit), SimpleNamespace(organization_id=uuid4()), service
    )


_RANGE = {"dhcp_range_start": "10.252.78.100", "dhcp_range_end": "10.252.78.200"}
_GATEWAY = {"gateway_ip": "10.252.79.1"}


@pytest.mark.parametrize(
    ("stored", "edit"),
    [
        ({"dhcp_enabled": True, **_RANGE}, {"subnet": "10.252.79.0/24", **_GATEWAY}),
        ({"dhcp_enabled": True, **_RANGE}, {"subnet": "10.252.78.0/25"}),
        ({"dhcp_enabled": True, **_RANGE}, {"dhcp_range_end": "10.252.79.200"}),
        (
            {"dhcp_enabled": True},
            {"subnet": "10.252.79.0/24", **_GATEWAY, **_RANGE},
        ),
        (
            {
                "dhcp_enabled": False,
                "dhcp_range_start": "10.9.9.10",
                "dhcp_range_end": "10.9.9.20",
            },
            {"dhcp_enabled": True},
        ),
    ],
    ids=["subnet", "half-out", "range", "both", "dhcp-on"],
)
async def test_an_edit_that_puts_the_range_outside_the_subnet_is_refused(
    monkeypatch: pytest.MonkeyPatch, stored: dict[str, Any], edit: dict[str, Any]
) -> None:
    """E605: it was saved, and the gateway refused the range after it had the subnet."""
    vlan = _vlan(**stored)
    before = {key: getattr(vlan, key) for key in ("subnet", "dhcp_enabled", *_RANGE)}

    with pytest.raises(HTTPException) as refused:
        await _edit(monkeypatch, vlan, name="renamed", **edit)

    assert refused.value.status_code == 422
    assert "Not in the subnet" in refused.value.detail and "DHCP range" in refused.value.detail
    assert {key: getattr(vlan, key) for key in before} == before and vlan.name == "cams"


@pytest.mark.parametrize(
    ("stored", "edit"),
    [
        (
            {"dhcp_enabled": True, **_RANGE},
            {
                "subnet": "10.252.79.0/24",
                **_GATEWAY,
                "dhcp_range_start": "10.252.79.100",
                "dhcp_range_end": "10.252.79.200",
            },
        ),
        ({"dhcp_enabled": True, **_RANGE}, {"subnet": "10.252.0.0/16"}),
        ({"dhcp_enabled": False, **_RANGE}, {"subnet": "10.252.79.0/24", **_GATEWAY}),
        ({"dhcp_enabled": True}, {"subnet": "10.252.79.0/24", **_GATEWAY}),
        # Saved so before: an edit of something else is not held up by it.
        ({"dhcp_enabled": True, "dhcp_range_start": "10.9.9.10"}, {"name": "renamed"}),
    ],
    ids=["both-moved", "wider", "dhcp-off", "no-range", "name-only"],
)
async def test_other_edits_are_saved(
    monkeypatch: pytest.MonkeyPatch, stored: dict[str, Any], edit: dict[str, Any]
) -> None:
    """E605."""
    vlan = _vlan(**stored)
    await _edit(monkeypatch, vlan, **edit)
    assert {key: getattr(vlan, key) for key in edit} == edit


@pytest.mark.parametrize("bad", ["", "ten.one", "10.252.78", "10.252.78.1/24", "10.252.78.1; x"])
def test_an_edit_takes_only_what_a_new_vlan_takes(bad: str) -> None:
    """E635: any text was stored as a subnet, gateway or range end."""
    for field in ("subnet", "gateway_ip", "dhcp_range_start", "dhcp_range_end"):
        if (field, bad) == ("subnet", "10.252.78.1/24"):
            continue
        if not bad and field.startswith("dhcp_range"):
            continue  # no range (``test_a_range_is_cleared``)
        with pytest.raises(ValueError, match="Invalid (CIDR subnet|IP address)"):
            CanonicalVLANUpdate(**{field: bad})
    # Longer than its column: the save was a 500.
    with pytest.raises(ValueError, match="at most 18"):
        CanonicalVLANUpdate(subnet="10.252.78.0/255.255.255.0")


@pytest.mark.parametrize(
    "edit", [{"subnet": "10.252.79.0/24"}, {"gateway_ip": "10.252.79.1"}], ids=["subnet", "gateway"]
)
async def test_an_edit_that_leaves_the_gateway_outside_the_subnet_is_refused(
    monkeypatch: pytest.MonkeyPatch, edit: dict[str, Any]
) -> None:
    """E635: it was saved, and the VLAN could not be distributed any more."""
    vlan = _vlan(dhcp_enabled=False)

    with pytest.raises(HTTPException) as refused:
        await _edit(monkeypatch, vlan, name="renamed", **edit)

    assert refused.value.status_code == 422
    assert "Not in the subnet" in refused.value.detail and "gateway address" in refused.value.detail
    assert (vlan.subnet, vlan.gateway_ip, vlan.name) == ("10.252.78.0/24", "10.252.78.1", "cams")


async def test_a_gateway_stored_outside_the_subnet_holds_up_no_other_edit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E635: only an edit of the subnet or the gateway is held to it."""
    vlan = _vlan(dhcp_enabled=True, **_RANGE)
    vlan.gateway_ip = "10.9.9.1"
    await _edit(monkeypatch, vlan, name="renamed", dhcp_range_end="10.252.78.210")
    assert (vlan.name, vlan.dhcp_range_end) == ("renamed", "10.252.78.210")


async def test_a_vlan_sent_back_whole_can_be_renamed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review of E635: what was sent was checked, not what changed, so a client that sends
    the whole VLAN could not rename one whose stored gateway or range is outside."""
    vlan = _vlan(dhcp_enabled=True, dhcp_range_start="10.9.9.10", dhcp_range_end=None)
    vlan.gateway_ip = "10.9.9.1"
    whole = {key: getattr(vlan, key) for key in ("subnet", "gateway_ip", "dhcp_enabled", *_RANGE)}

    await _edit(monkeypatch, vlan, **whole, name="renamed")

    assert vlan.name == "renamed"
    assert {key: getattr(vlan, key) for key in whole} == whole


async def _made(db: Any, **fields: Any) -> tuple[CanonicalService, CanonicalVLAN]:
    gw = await _gateway(db, "pfsense")
    service = CanonicalService(db)
    vlan = await service.create_vlan(
        gw.org_id,
        site_id=gw.site_id,
        vlan_id=78,
        name="cams",
        subnet="10.252.78.0/24",
        gateway_ip="10.252.78.1",
        **_RANGE,
        **fields,
    )
    return service, vlan


@pytest.mark.parametrize(
    ("fields", "said"),
    [
        ({"gateway_ip": "10.252.79.1"}, ["gateway address (10.252.79.1)"]),
        ({"dhcp_range_end": "10.252.79.200"}, ["DHCP range (10.252.78.100 to 10.252.79.200)"]),
        ({"subnet": "10.9.9.0/24"}, ["gateway address (", "DHCP range ("]),
    ],
    ids=["gateway", "range", "both"],
)
async def test_a_new_vlan_outside_its_subnet_is_refused(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, fields: dict[str, Any], said: list[str]
) -> None:
    """E648: only an edit was held to it; a new one was saved and failed on the gateway."""
    gw = await _gateway(db_session, "pfsense")
    monkeypatch.setattr(canonical_api, "_assert_can_access_site", lambda *_a: None)
    user, service = SimpleNamespace(organization_id=gw.org_id), CanonicalService(db_session)
    fitting = {
        "site_id": gw.site_id,
        "vlan_id": 78,
        "name": "cams",
        "subnet": "10.252.78.0/24",
        "gateway_ip": "10.252.78.1",
        **_RANGE,
    }

    with pytest.raises(HTTPException) as refused:
        await canonical_api.create_vlan(CanonicalVLANCreate(**{**fitting, **fields}), user, service)

    assert refused.value.status_code == 422
    assert all(part in refused.value.detail for part in ["Nothing was saved", *said])
    assert (await db_session.scalars(select(CanonicalVLAN))).all() == []

    # With DHCP off the range is not used, as in an edit.
    if "gateway_ip" not in fields and "subnet" not in fields:
        fitting |= {**fields, "dhcp_enabled": False}
    made = await canonical_api.create_vlan(CanonicalVLANCreate(**fitting), user, service)
    assert made.vlan_id == 78


async def _records(db: Any, vlan: CanonicalVLAN) -> tuple[CanonicalDHCPScope, Any]:
    """The VLAN's scope and address group, as they are stored."""
    await db.commit()
    db.expire_all()
    await db.refresh(vlan)
    scopes = select(CanonicalDHCPScope).where(CanonicalDHCPScope.vlan_id == vlan.id)
    groups = select(CanonicalAddressGroup).where(CanonicalAddressGroup.source_vlan_id == vlan.id)
    return (await db.scalars(scopes)).one(), (await db.scalars(groups)).one()


def _step(gw: Any, action: str = "create_vlan", **result: Any) -> dict[str, Any]:
    return {"device_id": str(gw.id), "action": action, "status": "success", **result}


@pytest.mark.parametrize(
    ("status", "result", "asks"),
    [
        ("completed", {"created": True}, True),
        ("completed", {}, True),
        ("failed", {"status": "failed", "error": "outcome unknown: no answer"}, True),
        ("executing", None, True),
        ("rolled_back", {"created": True}, False),
        ("completed", {"created": False}, False),
        ("failed", {"status": "failed", "error": "refused"}, False),
    ],
    ids=[
        "made",
        "made before 27.01",
        "not known",
        "still running",
        "rolled back",
        "was there before",
        "refused",
    ],
)
async def test_a_distributed_vlan_is_not_deleted_without_a_word(
    db_session: Any,
    monkeypatch: pytest.MonkeyPatch,
    status: str,
    result: dict[str, Any] | None,
    asks: bool,
) -> None:
    """E1241: the VLAN, its address and its DHCP scope stayed on every device it had been
    distributed to, and the answer was the one of a VLAN that was on none."""
    service, vlan = await _made(db_session)
    [gw] = (await db_session.scalars(select(GatewayConnection))).all()
    gw.name = "brain-1"
    db_session.add(
        DistributionRecord(
            organization_id=vlan.organization_id,
            site_id=vlan.site_id,
            resource_type="vlan",
            resource_id=vlan.id,
            action="create",
            plan={"steps": [_step(gw, "verify_reachable"), _step(gw)]},
            step_results=[] if result is None else [_step(gw, **result)],
            status=status,
        )
    )
    await db_session.commit()
    monkeypatch.setattr(canonical_api, "_assert_can_access_site", lambda *_a: None)
    user = SimpleNamespace(organization_id=vlan.organization_id)

    if asks:
        with pytest.raises(HTTPException) as asked:
            await canonical_api.delete_vlan(vlan.id, user, service)
        assert (asked.value.status_code, asked.value.confirm_with) == (409, "confirmed")
        assert "distributed to brain-1" in asked.value.detail
        assert "roll back its distribution" in asked.value.detail
        assert vlan.deleted_at is None

    await canonical_api.delete_vlan(vlan.id, user, service, **({"confirmed": True} if asks else {}))
    assert vlan.deleted_at is not None


_MOVE = {
    "name": "cameras",
    "subnet": "10.252.79.0/25",
    "gateway_ip": "10.252.79.1",
    "dhcp_range_start": "10.252.79.20",
    "dhcp_range_end": "10.252.79.90",
    "dhcp_lease_time": 3600,
    "dhcp_dns_servers": ["10.252.79.53"],
    "dhcp_domain": "cams.example",
}


async def test_a_vlans_scope_and_address_group_go_along_with_an_edit(db_session: Any) -> None:
    """E634: they kept the VLAN's old subnet, range and answers."""
    service, vlan = await _made(db_session)

    await service.update_vlan(vlan.id, **_MOVE)
    scope, group = await _records(db_session, vlan)

    assert (scope.range_start, scope.range_end) == ("10.252.79.20", "10.252.79.90")
    assert (scope.subnet_mask, scope.gateway) == ("255.255.255.128", "10.252.79.1")
    assert (scope.dns_servers, scope.domain_name) == (["10.252.79.53"], "cams.example")
    assert scope.lease_time == 3600
    assert group.members == ["10.252.79.0/25"]
    assert group.description == "[FreeSdn:managed] cameras subnet"


@pytest.mark.parametrize(
    "edit",
    [
        {"dhcp_range_start": None, "dhcp_range_end": None},
        {"dhcp_range_start": "", "dhcp_range_end": ""},
    ],
    ids=["null", "blank"],
)
@pytest.mark.parametrize("by_hand", [False, True])
async def test_a_range_is_cleared(db_session: Any, edit: dict[str, Any], by_hand: bool) -> None:
    """Review of E635: null was dropped without a word, and a blank was no IP address. The
    VLAN's scope record goes too, also one changed by hand: the next distribution went on
    with that one's range."""
    service, vlan = await _made(db_session)
    if by_hand:
        [scope] = (await db_session.scalars(select(CanonicalDHCPScope))).all()
        scope.range_end = "10.252.78.150"
        await db_session.flush()
    sent = CanonicalVLANUpdate(**edit).model_dump(exclude_unset=True)

    await service.update_vlan(vlan.id, **sent)
    await db_session.commit()
    await db_session.refresh(vlan)

    assert (vlan.dhcp_range_start, vlan.dhcp_range_end) == (None, None)
    assert (await db_session.scalars(select(CanonicalDHCPScope))).all() == []
    assert len((await db_session.scalars(select(CanonicalAddressGroup))).all()) == 1
    blank = CanonicalVLANCreate(
        site_id=vlan.site_id,
        vlan_id=79,
        name="new",
        subnet="10.252.79.0/24",
        gateway_ip="10.252.79.1",
        dhcp_range_start="",
        dhcp_range_end="",
    )
    assert (blank.dhcp_range_start, blank.dhcp_range_end) == (None, None)


async def test_a_clear_that_is_refused_keeps_the_scope(db_session: Any) -> None:
    """Review of E635: the scope record goes only when the edit is saved."""
    service, vlan = await _made(db_session)
    with pytest.raises(VLANRangeError):
        await service.update_vlan(vlan.id, gateway_ip="10.9.9.1", **dict.fromkeys(_RANGE))
    assert len((await db_session.scalars(select(CanonicalDHCPScope))).all()) == 1


async def test_a_vlan_sent_back_whole_keeps_its_scope_record(db_session: Any) -> None:
    """Review of E635: a VLAN whose range is in its scope record alone has none itself. To
    send that back is no clear."""
    service, vlan = await _made(db_session)
    vlan.dhcp_range_start, vlan.dhcp_range_end = "", None
    await db_session.flush()
    await service.update_vlan(vlan.id, name="renamed", **dict.fromkeys(_RANGE))
    assert vlan.name == "renamed"
    assert len((await db_session.scalars(select(CanonicalDHCPScope))).all()) == 1


async def test_half_a_range_is_refused_on_a_vlan_without_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Review of E635: half a range was saved where there was none before. Review of
    dc4d29284: also when the other end was not sent at all."""
    vlan = _vlan(dhcp_enabled=True)
    for half in (
        {"dhcp_range_start": "10.252.78.110", "dhcp_range_end": None},
        {"dhcp_range_start": "", "dhcp_range_end": "10.252.78.110"},
        {"dhcp_range_start": "10.252.78.110"},
        {"dhcp_range_end": "10.252.78.110"},
    ):
        with pytest.raises(HTTPException) as refused:
            await _edit(monkeypatch, vlan, **half)
        assert refused.value.status_code == 422
        assert "null for both" in refused.value.detail
    assert (vlan.dhcp_range_start, vlan.dhcp_range_end) == (None, None)


async def test_half_a_range_is_not_cleared(monkeypatch: pytest.MonkeyPatch) -> None:
    """Review of E635: an address for one end and none for the other says neither."""
    vlan = _vlan(dhcp_enabled=True, **_RANGE)
    for start in ("10.252.78.110", _RANGE["dhcp_range_start"]):
        with pytest.raises(HTTPException) as refused:
            await _edit(monkeypatch, vlan, dhcp_range_start=start, dhcp_range_end=None)
        assert refused.value.status_code == 422
        assert "null for both" in refused.value.detail
        assert {key: getattr(vlan, key) for key in _RANGE} == _RANGE


@pytest.mark.parametrize("end", _RANGE)
async def test_the_range_is_judged_as_it_will_be_stored(
    monkeypatch: pytest.MonkeyPatch, end: str
) -> None:
    """Review of dc4d29284: what is sent over what is there, whichever end was sent. One
    end moved is a whole range, null for one end alone is half a range, and the end an
    older version left out can be added, or the other one taken away."""
    vlan = _vlan(dhcp_enabled=True, **_RANGE)
    await _edit(monkeypatch, vlan, **{end: "10.252.78.150"})
    assert {key: getattr(vlan, key) for key in _RANGE} == {**_RANGE, end: "10.252.78.150"}
    with pytest.raises(HTTPException) as refused:
        await _edit(monkeypatch, vlan, **{end: None})
    assert refused.value.status_code == 422
    assert getattr(vlan, end) == "10.252.78.150"

    [other] = _RANGE.keys() - {end}
    half = _vlan(dhcp_enabled=True, **{other: _RANGE[other]})
    await _edit(monkeypatch, half, **{end: _RANGE[end]})
    assert {key: getattr(half, key) for key in _RANGE} == _RANGE
    setattr(half, end, None)
    await _edit(monkeypatch, half, **{other: None})
    assert {key: getattr(half, key) for key in _RANGE} == dict.fromkeys(_RANGE)


async def test_a_new_vlan_with_half_a_range_is_refused(db_session: Any) -> None:
    """Review of dc4d29284: a new VLAN stored half a range too."""
    gw = await _gateway(db_session, "pfsense")
    with pytest.raises(VLANRangeError, match="a start and an end"):
        await CanonicalService(db_session).create_vlan(
            gw.org_id,
            site_id=gw.site_id,
            vlan_id=78,
            name="cams",
            subnet="10.252.78.0/24",
            gateway_ip="10.252.78.1",
            dhcp_range_start="10.252.78.100",
        )
    assert (await db_session.scalars(select(CanonicalVLAN))).all() == []


async def test_a_scope_or_group_changed_by_hand_stays(db_session: Any) -> None:
    """E634: each by itself; the group here is still the VLAN's."""
    service, vlan = await _made(db_session)
    scope, _group = await _records(db_session, vlan)
    scope.range_end = "10.252.78.150"
    await db_session.flush()

    await service.update_vlan(vlan.id, **_MOVE)
    scope, group = await _records(db_session, vlan)

    assert (scope.range_start, scope.range_end) == ("10.252.78.100", "10.252.78.150")
    assert (scope.gateway, scope.lease_time) == ("10.252.78.1", 86400)
    assert group.members == ["10.252.79.0/25"]

    # An older import renamed the VLAN alone: the members are still its subnet.
    vlan.name = "from the brain"
    await db_session.flush()
    await service.update_vlan(vlan.id, subnet="10.252.79.0/24")
    _scope, group = await _records(db_session, vlan)
    assert group.members == ["10.252.79.0/24"]

    group.members = ["10.252.79.0/24", "192.0.2.7"]
    await db_session.flush()
    await service.update_vlan(vlan.id, subnet="10.252.79.0/25")
    _scope, group = await _records(db_session, vlan)
    assert group.members == ["10.252.79.0/24", "192.0.2.7"]


async def test_a_vlan_stored_with_a_text_as_its_subnet_can_be_put_right(db_session: Any) -> None:
    """E634, E635: an older edit stored it; its scope is not the VLAN's then, and stays."""
    service, vlan = await _made(db_session)
    vlan.subnet = "ten.one"
    await db_session.flush()

    await service.update_vlan(vlan.id, **_MOVE)
    scope, _group = await _records(db_session, vlan)
    assert scope.range_start == "10.252.78.100"


_OPTIONS = {
    "range_start": "10.252.78.100",
    "range_end": "10.252.78.200",
    "dns_servers": ["10.252.78.53"],
    "domain_name": "cams.example.",
    "lease_time": 3600,
}


async def test_a_templates_dhcp_options_reach_its_vlan() -> None:
    """E636: they were saved and dropped, so the VLAN had no range to hand out."""
    params = await _scope_params(await _from_template(**_OPTIONS))

    assert (params["range_start"], params["range_end"]) == ("10.252.78.100", "10.252.78.200")
    assert (params["dns_servers"], params["domain_name"]) == (["10.252.78.53"], "cams.example")
    assert params["lease_time"] == 3600


_ENDS = ("range_start", "range_end")


@pytest.mark.parametrize(
    ("bad", "said", "lost"),
    [
        ({"range_end": "10.252.79.200"}, "to 10.252.79.200): not two addresses in", _ENDS),
        ({"range_start": "10.9.9.10"}, "DHCP range (10.9.9.10 to", _ENDS),
        ({"range_start": "ten.one"}, "range_start: Invalid IP address: ten.one", _ENDS),
        ({"lease_time": 5}, "lease_time: ", ("lease_time",)),
        ({"domain_name": "no domain"}, "domain_name: Invalid domain name", ("domain_name",)),
        (
            {"dns_servers": ["ns1.example", "10.252.78.53"]},
            "dns_servers: Invalid DNS server IP: ns1.example",
            (),
        ),
    ],
    ids=["range-end", "range-start", "no-address", "lease", "domain", "server"],
)
async def test_a_stored_templates_bad_dhcp_option_is_left_out(
    monkeypatch: pytest.MonkeyPatch, bad: dict[str, Any], said: str, lost: tuple[str, ...]
) -> None:
    """Review of E636: older versions saved any value and applied the template. It was
    refused then, and no page can edit a template. The reply says what is left out."""
    made: list[CanonicalVLAN] = []
    service = _templates({**_OPTIONS, **bad})
    service.db.add = made.append  # type: ignore[method-assign]
    monkeypatch.setattr(template_api, "assert_can_access_site", lambda *_a: None)
    user = SimpleNamespace(id=uuid4(), organization_id=uuid4())

    reply = await template_api.apply_template_to_site(uuid4(), uuid4(), user, service)

    [vlan] = made
    fields = {key: getattr(vlan, field) for key, field in TEMPLATE_DHCP_OPTIONS.items()}
    kept = {**_OPTIONS, "domain_name": "cams.example"}
    assert fields == {**kept, **dict.fromkeys(lost)}
    assert reply["message"].startswith("Created canonical VLAN 78 from template, without these")
    assert said in reply["message"]


async def test_a_templates_dhcp_options_are_not_looked_at_with_dhcp_off() -> None:
    """Review of E636."""
    service = _templates({"range_start": "ten.one", "lease_time": 5}, dhcp_enabled=False)
    vlan = await service.apply_template(uuid4(), uuid4(), uuid4())
    assert (vlan.dhcp_enabled, vlan.dhcp_range_start, service.left_out) == (False, None, [])


async def test_a_template_takes_only_dhcp_options_a_vlan_has() -> None:
    """E636: refused when it is saved. One stored before is left out, as it always was."""
    new = {"name": "cams", "vlan_id": 78, "subnet_template": "10.252.78.0/24"}
    assert VLANTemplateCreate(**new, dhcp_options=_OPTIONS).dhcp_options == _OPTIONS
    assert VLANTemplateUpdate(dhcp_options={}).dhcp_options == {}
    for bad, said in (
        ({"ntp_servers": ["192.0.2.1"]}, "Unknown DHCP options: ntp_servers.*range_start"),
        ({"lease_time": 5}, "lease_time: "),
    ):
        with pytest.raises(ValueError, match=said):
            VLANTemplateCreate(**new, dhcp_options=bad)
        with pytest.raises(ValueError, match=said):
            VLANTemplateUpdate(dhcp_options=bad)

    vlan = await _from_template(ntp_servers=["192.0.2.1"], lease_time=3600)
    assert vlan.dhcp_lease_time == 3600
