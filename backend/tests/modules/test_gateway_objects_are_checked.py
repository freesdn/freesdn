# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1714, E1721, E1722, E1725, E1726: the objects FreeSDN keeps for a site (VLANs, DHCP
scopes, reservations, DNS records, templates, suppressions, role maps, import sessions).

An unknown id was an error 500 or was answered as done, and any text was stored as a name or
an address. What a new value is held to is asked of a changed one only: a row stored before
can still be read, and the rest of it edited.

The routes and the services are the real ones, on the database.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from sqlalchemy import func, select

from app.api.v1.endpoints import (
    adapter_freepbx_queues,
    adapter_mikrotik_firewall,
    adapter_omada_vpn,
)
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.db.models import Controller
from app.models.core import Organization, Site, User, UserRole
from app.models.staging import AdapterPendingChange
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import (
    canonical_api,
    drift_api,
    import_api,
    role_map_api,
    template_api,
)
from app.modules.gateway.models import (
    CanonicalDHCPReservation,
    CanonicalDHCPScope,
    CanonicalDNSRecord,
    CanonicalVLAN,
    ImportSession,
    SiteRoleMap,
    SuppressionRule,
    VLANTemplate,
    default_authority_map,
)
from app.modules.voip.models import PBX

NOWHERE = "00000000-0000-4000-8000-000000000000"


@pytest_asyncio.fixture
async def lab(db_session: Any) -> AsyncIterator[SimpleNamespace]:
    """An organization with a site, its gateway and a VLAN; and one of somebody else."""

    async def organization(name: str) -> tuple[Any, Any, Any]:
        org = Organization(name=name, slug=uuid4().hex)
        db_session.add(org)
        await db_session.flush()
        site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
        db_session.add(site)
        await db_session.flush()
        gw = GatewayConnection(
            org_id=org.id,
            site_id=site.id,
            name="edge",
            vendor="opnsense",
            host="192.0.2.1",
            port=443,
            verify_ssl=True,
            settings={},
            sync_enabled=False,
        )
        db_session.add(gw)
        await db_session.flush()
        return org, site, gw

    org, site, gw = await organization("ours")
    _other_org, other_site, other_gw = await organization("theirs")
    vlan = CanonicalVLAN(
        organization_id=org.id,
        site_id=site.id,
        vlan_id=40,
        name="iot",
        subnet="192.0.2.0/25",
        gateway_ip="192.0.2.1",
        dhcp_enabled=False,
        purpose="iot",
    )
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role=UserRole.ORG_ADMIN,
        is_active=True,
    )
    db_session.add_all([vlan, user])
    await db_session.commit()
    # The caller of each request, whatever that request's session goes through.
    await db_session.refresh(user)
    db_session.expunge(user)

    app = FastAPI()
    setup_exception_handlers(app)
    for api in (canonical_api, drift_api, import_api, role_map_api, template_api):
        app.include_router(api.router)
    for staged in (adapter_freepbx_queues, adapter_mikrotik_firewall, adapter_omada_vpn):
        app.include_router(staged.router)

    async def session() -> AsyncIterator[Any]:
        # As the request's session: what failed is rolled back, the rest is stored.
        try:
            yield db_session
            await db_session.commit()
        except BaseException:
            await db_session.rollback()
            raise

    app.dependency_overrides[get_session] = session
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: CurrentUser(user, ["*"])
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    ids = SimpleNamespace(
        org=org.id, site=str(site.id), gw=str(gw.id), vlan=str(vlan.id),
        other_site=str(other_site.id), other_gw=str(other_gw.id),
    )  # fmt: skip
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(client=client, db=db_session, id=ids)


async def _count(lab: SimpleNamespace, model: Any) -> int:
    return int(await lab.db.scalar(select(func.count()).select_from(model)) or 0)


async def _store(lab: SimpleNamespace, row: Any) -> str:
    """A row as an older version could store it, unchecked."""
    lab.db.add(row)
    await lab.db.commit()
    await lab.db.refresh(row)
    return str(row.id)


def _is(reply: httpx.Response, status: int, *words: str) -> None:
    assert reply.status_code == status, reply.text
    for word in words:
        assert word in reply.json()["error"]["message"] or word in reply.text, reply.text


def _record(lab: SimpleNamespace, **fields: Any) -> dict[str, Any]:
    return {
        "site_id": lab.id.site,
        "record_type": "A",
        "hostname": "nas.lab.example",
        "value": "192.0.2.9",
        **fields,
    }


def _suppression(lab: SimpleNamespace, **fields: Any) -> dict[str, Any]:
    return {
        "site_id": lab.id.site,
        "device_id": lab.id.gw,
        "resource_type": "dhcp",
        "scope": "vlan40",
        "reason": "the brain answers there",
        **fields,
    }


def _scope(lab: SimpleNamespace, **fields: Any) -> dict[str, Any]:
    return {
        "vlan_id": lab.id.vlan,
        "range_start": "192.0.2.50",
        "range_end": "192.0.2.99",
        "subnet_mask": "255.255.255.128",
        "gateway": "192.0.2.1",
        **fields,
    }


def _new_vlan(lab: SimpleNamespace, **fields: Any) -> dict[str, Any]:
    return {
        "site_id": lab.id.site,
        "vlan_id": 41,
        "name": "cams",
        "subnet": "198.51.100.0/24",
        "gateway_ip": "198.51.100.1",
        **fields,
    }


async def _template(lab: SimpleNamespace, name: str, **fields: Any) -> str:
    return await _store(
        lab,
        VLANTemplate(
            organization_id=lab.id.org,
            name=name,
            vlan_id=50,
            subnet_template="203.0.113.0/24",
            gateway_ip_template="",
            **{"purpose": "guest", **fields},
        ),
    )


# ── E1714: ids that are nobody's ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("wrong", "said"),
    [
        ({"site_id": NOWHERE}, "Site not found"),
        ({"site_id": "other_site"}, "Site not found"),
        ({"device_id": NOWHERE}, "Gateway not found at this site"),
        ({"device_id": "other_gw"}, "Gateway not found at this site"),
    ],
)
async def test_a_suppression_for_an_unknown_site_or_gateway_is_a_404(
    lab: SimpleNamespace, wrong: dict[str, str], said: str
) -> None:
    """E1714: the unknown ones were an error 500, those of another organization were taken."""
    fields = {key: getattr(lab.id, value, value) for key, value in wrong.items()}
    _is(await lab.client.post("/drift/suppressions", json=_suppression(lab, **fields)), 404, said)
    assert await _count(lab, SuppressionRule) == 0


async def test_a_suppression_as_the_api_says_is_made(lab: SimpleNamespace) -> None:
    _is(await lab.client.post("/drift/suppressions", json=_suppression(lab)), 201)
    _is(await lab.client.post("/drift/suppressions", json=_suppression(lab, scope="*")), 201)


@pytest.mark.parametrize("site", [NOWHERE, "other_site"])
async def test_a_template_for_an_unknown_site_is_a_404(lab: SimpleNamespace, site: str) -> None:
    """E1714: an error 500, and a VLAN at another organization's site."""
    template = await _template(lab, "Guests")
    site_id = getattr(lab.id, site, site)
    _is(await lab.client.post(f"/templates/{template}/apply/{site_id}"), 404, "Site not found")
    assert await _count(lab, CanonicalVLAN) == 1

    _is(await lab.client.post(f"/templates/{template}/apply/{lab.id.site}"), 201)


async def test_a_vlan_of_an_unknown_template_is_a_404(lab: SimpleNamespace) -> None:
    """E1714: an error 500."""
    refused = await lab.client.post("/vlans", json=_new_vlan(lab, template_id=NOWHERE))
    _is(refused, 404, "Template not found")
    template = await _template(lab, "Cameras")
    _is(await lab.client.post("/vlans", json=_new_vlan(lab, template_id=template)), 201)


@pytest.mark.parametrize("site", [NOWHERE, "other_site"])
async def test_an_import_for_an_unknown_site_is_a_404(lab: SimpleNamespace, site: str) -> None:
    """E1714: an error 500."""
    body = {"site_id": getattr(lab.id, site, site)}
    _is(await lab.client.post("/import/start", json=body), 404, "Site not found")
    assert await _count(lab, ImportSession) == 0


@pytest.mark.parametrize("role", [{"role": "brain"}, ["brain"], None, 7])
async def test_a_role_that_is_no_word_is_a_400(lab: SimpleNamespace, role: Any) -> None:
    """E1714: an object for a role was an error 500."""
    started = await lab.client.post("/import/start", json={"site_id": lab.id.site})
    _is(started, 201)
    step = {"payload": {"roles": {lab.id.gw: role}}}
    refused = await lab.client.post(f"/import/{started.json()['id']}/step", json=step)
    _is(refused, 400, "Role must be brain or limb")


@pytest.mark.parametrize("decision", [["adopt"], {"a": 1}, None])
async def test_a_decision_that_is_no_word_is_a_400(lab: SimpleNamespace, decision: Any) -> None:
    """E1714: a list for a decision was an error 500."""
    session = ImportSession(
        organization_id=lab.id.org, site_id=lab.id.site, current_step=4, status="in_progress"
    )
    session_id = await _store(lab, session)
    step = {"payload": {"decisions": {"vlan-1": decision}}}
    _is(await lab.client.post(f"/import/{session_id}/step", json=step), 400, "Invalid decision")


# ── E1721: the lists ───────────────────────────────────────────────────────────────────────


async def test_the_scopes_of_a_deleted_vlan_are_not_listed(lab: SimpleNamespace) -> None:
    """E1721: they stayed in the list for good, and no route deletes them."""
    _is(await lab.client.post("/dhcp/scopes", json=_scope(lab)), 201)
    assert len((await lab.client.get("/dhcp/scopes")).json()) == 1

    _is(await lab.client.delete(f"/vlans/{lab.id.vlan}"), 204)
    assert (await lab.client.get("/dhcp/scopes")).json() == []


async def test_a_list_does_not_stop_at_fifty(lab: SimpleNamespace) -> None:
    """E1721: 50 rows, and no word that there were more. The reply is the same plain list."""
    owner = {"organization_id": lab.id.org, "site_id": lab.id.site}
    for number in range(60):
        lab.db.add_all(
            [
                CanonicalDNSRecord(
                    **owner, record_type="A", hostname=f"h{number:02}", value="192.0.2.9"
                ),
                CanonicalDHCPScope(
                    **owner,
                    vlan_id=lab.id.vlan,
                    range_start="192.0.2.50",
                    range_end="192.0.2.99",
                    subnet_mask="255.255.255.128",
                    gateway="192.0.2.1",
                ),
                SuppressionRule(
                    **owner,
                    device_id=lab.id.gw,
                    resource_type="dhcp",
                    scope=f"vlan{number}",
                    reason="r",
                    suppression_action="suppress",
                    is_active=True,
                ),
            ]
        )
    await lab.db.commit()

    for path in ("/dns/records", "/dhcp/scopes", "/drift/suppressions"):
        whole = (await lab.client.get(path)).json()
        parts = [
            (await lab.client.get(path, params={"limit": 25, "offset": at})).json()
            for at in (0, 25, 50)
        ]
        assert [len(whole), *map(len, parts)] == [60, 25, 25, 10], path
        assert [row["id"] for part in parts for row in part] == [row["id"] for row in whole], path


# ── E1722: what is not there ───────────────────────────────────────────────────────────────


async def test_what_is_not_there_is_not_deleted(lab: SimpleNamespace) -> None:
    """E1722: 204, as if it had been."""
    _is(
        await lab.client.delete(f"/dhcp/reservations/{NOWHERE}"), 404, "DHCP reservation not found"
    )
    _is(await lab.client.delete(f"/dns/records/{NOWHERE}"), 404, "DNS record not found")

    made = await lab.client.post("/dns/records", json=_record(lab))
    record = f"/dns/records/{made.json()['id']}"
    assert [(await lab.client.delete(record)).status_code for _ in range(2)] == [204, 404]


@pytest.mark.parametrize("site", [NOWHERE, "other_site"])
async def test_a_drift_check_of_an_unknown_site_is_a_404(lab: SimpleNamespace, site: str) -> None:
    """E1722: 200, and "this site has no role map"."""
    site_id = getattr(lab.id, site, site)
    _is(await lab.client.post(f"/drift/check/{site_id}"), 404, "Site not found")
    _is(await lab.client.post(f"/drift/check/{lab.id.site}"), 200)


async def test_the_changes_of_an_unknown_gateway_are_a_404(lab: SimpleNamespace) -> None:
    """E1722: an empty list, as if the gateway were there and nothing waited for it."""
    for device in (NOWHERE, lab.id.other_gw):
        _is(await lab.client.get(f"/gateway-mikrotik-firewall/{device}/changes"), 404)
    ours = await lab.client.get(f"/gateway-mikrotik-firewall/{lab.id.gw}/changes")
    assert (ours.status_code, ours.json()) == (200, [])

    # What was staged for a gateway that was deleted can still be looked up.
    removed = Controller(
        site_id=lab.id.site,
        name="old edge",
        controller_type="mikrotik",
        host="192.0.2.3",
        port=443,
        deleted_at=datetime.now(UTC),
    )
    device = await _store(lab, removed)
    _is(await lab.client.get(f"/gateway-mikrotik-firewall/{device}/changes"), 404)
    gone = AdapterPendingChange(
        organization_id=lab.id.org,
        controller_id=device,
        feature="mikrotik.firewall.filter_rule",
        operation="create",
        payload={},
        status="pending",
    )
    await _store(lab, gone)
    left = await lab.client.get(f"/gateway-mikrotik-firewall/{device}/changes")
    assert (left.status_code, len(left.json())) == (200, 1), left.text


async def test_the_changes_of_a_phone_system_are_listed_before_there_is_one(
    lab: SimpleNamespace,
) -> None:
    """E1722: it has a controller row of its own only once a change was staged for it."""
    pbx = await _store(
        lab, PBX(site_id=lab.id.site, name="pbx", pbx_type="freepbx", ip_address="192.0.2.5")
    )
    own = f"/gateway-freepbx-queues/{pbx}/changes"
    shared = f"/gateway-vpn/changes/by-gateway/{pbx}"
    for reply in (
        await lab.client.get(own),
        await lab.client.get(shared, params={"vendor": "freepbx"}),
    ):
        assert (reply.status_code, reply.json()) == (200, []), reply.text
    _is(await lab.client.get(f"/gateway-freepbx-queues/{NOWHERE}/changes"), 404)


# ── E1725: what an object can hold ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("fields", "said"),
    [
        ({"value": "not an address"}, "an IPv4 address"),
        ({"value": "2001:db8::9"}, "an IPv4 address"),
        ({"record_type": "AAAA"}, "an IPv6 address"),
        ({"record_type": "CNAME", "value": "two words"}, "the name of a host"),
        ({"record_type": "TXT", "value": "  "}, "a value"),
        ({"hostname": "   "}, "blank"),
    ],
)
async def test_a_dns_record_points_somewhere(
    lab: SimpleNamespace, fields: dict[str, str], said: str
) -> None:
    """E1725: any text was an address, and a name could be blank."""
    _is(await lab.client.post("/dns/records", json=_record(lab, **fields)), 422, said)
    assert await _count(lab, CanonicalDNSRecord) == 0


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"record_type": "AAAA", "value": "2001:db8::9"},
        {"record_type": "CNAME", "value": "nas-2.lab.example."},
        {"record_type": "PTR", "hostname": "9.2.0.192.in-addr.arpa", "value": "nas.lab.example"},
        {"record_type": "MX", "value": "mail.lab.example", "priority": 10},
        {"record_type": "TXT", "value": "v=spf1 -all"},
        {"record_type": "SRV", "hostname": "_sip._udp", "value": "0 5 5060 pbx.lab.example"},
    ],
)
async def test_a_good_dns_record_of_each_type_is_kept(lab: SimpleNamespace, fields: Any) -> None:
    _is(await lab.client.post("/dns/records", json=_record(lab, **fields)), 201)


async def test_a_dns_record_is_there_once(lab: SimpleNamespace) -> None:
    """E1725: the same record twice. Two addresses for one name are two records."""
    _is(await lab.client.post("/dns/records", json=_record(lab)), 201)
    twin = await lab.client.post("/dns/records", json=_record(lab, hostname="NAS.lab.example"))
    _is(twin, 409, "already. Nothing was saved")
    second = await lab.client.post("/dns/records", json=_record(lab, value="192.0.2.10"))
    _is(second, 201)
    at = f"/dns/records/{second.json()['id']}"
    _is(await lab.client.patch(at, json={"value": "192.0.2.9"}), 409)
    _is(await lab.client.patch(at, json={"value": "192.0.2.10", "ttl": 60}), 200)


async def test_a_dns_record_from_before_can_be_edited(lab: SimpleNamespace) -> None:
    row = CanonicalDNSRecord(
        organization_id=lab.id.org,
        site_id=lab.id.site,
        record_type="A",
        hostname=" ",
        value="nonsense",
    )
    at = f"/dns/records/{await _store(lab, row)}"

    assert [r["value"] for r in (await lab.client.get("/dns/records")).json()] == ["nonsense"]
    _is(await lab.client.patch(at, json={"value": "nonsense", "ttl": 120}), 200)
    _is(await lab.client.patch(at, json={"value": "other nonsense"}), 422, "an IPv4 address")
    _is(await lab.client.patch(at, json={"value": "192.0.2.12"}), 200)


@pytest.mark.parametrize("address", ["nonsense", "198.51.100.7", "192.0.2.200", ""])
async def test_a_reservation_is_in_the_vlans_subnet(lab: SimpleNamespace, address: str) -> None:
    """E1725: any text was an address, and one of another subnet was taken."""
    body = {"vlan_id": lab.id.vlan, "mac_address": "02:00:00:00:00:09", "ip_address": address}
    refused = await lab.client.post("/dhcp/reservations", json=body)
    _is(refused, 422, "is no address in the VLAN's subnet 192.0.2.0/25")
    assert await _count(lab, CanonicalDHCPReservation) == 0

    good = await lab.client.post("/dhcp/reservations", json={**body, "ip_address": "192.0.2.9"})
    _is(good, 201)


async def test_an_address_and_a_device_are_reserved_once(lab: SimpleNamespace) -> None:
    """E1742: a second reservation was kept beside the first, and which one counts is
    nowhere said."""
    at = "/dhcp/reservations"
    old = CanonicalDHCPReservation(
        organization_id=lab.id.org,
        vlan_id=lab.id.vlan,
        mac_address="02:00:00:00:00:01",
        ip_address="nonsense",
    )
    await _store(lab, old)
    body = {"vlan_id": lab.id.vlan, "mac_address": "02:00:00:00:00:0a", "ip_address": "192.0.2.9"}
    _is(await lab.client.post(at, json=body), 201)
    said = "reserves 192.0.2.9 for 02:00:00:00:00:0a already"
    for again in ({"mac_address": "02:00:00:00:00:0b"}, {"ip_address": "192.0.2.10"}, {}):
        _is(await lab.client.post(at, json={**body, **again}), 409, said)
    capitals = {"mac_address": "02:00:00:00:00:0A", "ip_address": "192.0.2.10"}
    _is(await lab.client.post(at, json={**body, **capitals}), 409, said)
    other = {"mac_address": "02:00:00:00:00:0b", "ip_address": "192.0.2.10"}
    _is(await lab.client.post(at, json={**body, **other}), 201)
    assert await _count(lab, CanonicalDHCPReservation) == 3


@pytest.mark.parametrize(
    ("fields", "said"),
    [
        ({"range_start": "192.0.2.99", "range_end": "192.0.2.50"}, "ends (192.0.2.50) before it"),
        ({"range_end": "192.0.2.200"}, "end of the range (192.0.2.200)"),
        ({"range_start": "198.51.100.5"}, "start of the range (198.51.100.5)"),
        ({"gateway": "198.51.100.1"}, "gateway address (198.51.100.1)"),
        ({"subnet_mask": "255.255.255.0"}, "is 255.255.255.128, not 255.255.255.0"),  # E1741
        ({"subnet_mask": "192.0.2.1"}, "is 255.255.255.128, not 192.0.2.1"),
    ],
)
async def test_a_scope_is_a_range_in_the_vlans_subnet(
    lab: SimpleNamespace, fields: dict[str, str], said: str
) -> None:
    """E1725: a range that ends before it starts, and one of another subnet."""
    _is(await lab.client.post("/dhcp/scopes", json=_scope(lab, **fields)), 422, said)
    assert await _count(lab, CanonicalDHCPScope) == 0


async def test_a_vlan_has_a_name_a_purpose_and_a_range(lab: SimpleNamespace) -> None:
    """E1725: a blank name, a purpose only a new VLAN is refused, a range backwards."""
    at = f"/vlans/{lab.id.vlan}"
    _is(await lab.client.post("/vlans", json=_new_vlan(lab, name="  ")), 422, "blank")
    _is(await lab.client.patch(at, json={"name": "  "}), 422, "name cannot be blank")
    _is(await lab.client.patch(at, json={"purpose": "nonsense"}), 422, "purpose is one of general")
    backwards = {"dhcp_range_start": "192.0.2.99", "dhcp_range_end": "192.0.2.50"}
    _is(await lab.client.patch(at, json=backwards), 422, "before it starts (192.0.2.99)")

    good = {"name": "things", "purpose": "guest", "dhcp_range_start": "192.0.2.50"}
    changed = await lab.client.patch(at, json={**good, "dhcp_range_end": "192.0.2.99"})
    _is(changed, 200)
    assert (changed.json()["name"], changed.json()["purpose"]) == ("things", "guest")


async def test_the_number_and_the_site_of_a_vlan_stay(lab: SimpleNamespace) -> None:
    """E1726: ``vlan_id`` in an edit was left out without a word. The VLAN sent back whole is
    no change of it."""
    at = f"/vlans/{lab.id.vlan}"
    _is(await lab.client.patch(at, json={"vlan_id": 77}), 422, "The VLAN ID of a VLAN cannot be")
    moved = await lab.client.patch(at, json={"site_id": lab.id.other_site})
    _is(moved, 422, "The site of a VLAN cannot be changed")

    whole = (await lab.client.get(at)).json()
    _is(await lab.client.patch(at, json={**whole, "name": "things"}), 200)


async def test_a_vlan_from_before_can_be_edited(lab: SimpleNamespace) -> None:
    row = CanonicalVLAN(
        organization_id=lab.id.org,
        site_id=lab.id.site,
        vlan_id=60,
        name=" ",
        subnet="198.51.100.0/24",
        gateway_ip="198.51.100.1",
        dhcp_enabled=False,
        dhcp_range_start="198.51.100.99",
        dhcp_range_end="198.51.100.50",
        purpose="nonsense",
    )
    at = f"/vlans/{await _store(lab, row)}"
    whole = (await lab.client.get(at)).json()

    edited = await lab.client.patch(at, json={**whole, "description": "old"})
    _is(edited, 200)
    assert (edited.json()["purpose"], edited.json()["description"]) == ("nonsense", "old")


async def test_a_template_has_a_name_of_its_own(lab: SimpleNamespace) -> None:
    """E1725: an edit gave it a name in use, which a new one is refused (409)."""
    await _template(lab, "Guests")
    at = f"/templates/{await _template(lab, 'Cameras')}"
    _is(await lab.client.patch(at, json={"name": "Guests"}), 409, "'Guests' already exists")
    _is(await lab.client.patch(at, json={"name": " "}), 422, "name cannot be blank")
    _is(await lab.client.patch(at, json={"purpose": "nonsense"}), 422, "purpose is one of")
    _is(await lab.client.patch(at, json={"name": "Cameras", "description": "d"}), 200)

    # Two that an older version gave one name: each can still be edited.
    twin = f"/templates/{await _template(lab, 'Cameras', purpose='nonsense')}"
    _is(await lab.client.patch(twin, json={"name": "Cameras", "purpose": "nonsense"}), 200)


@pytest.mark.parametrize("scope", ["", "   ", "x" * 101])
async def test_a_suppression_names_its_scope(lab: SimpleNamespace, scope: str) -> None:
    """E1725: a blank scope matches no DHCP server; one of more than the column's 100
    characters was an error 500."""
    refused = await lab.client.post("/drift/suppressions", json=_suppression(lab, scope=scope))
    _is(refused, 422)
    assert await _count(lab, SuppressionRule) == 0


# ── E1726: who owns what ───────────────────────────────────────────────────────────────────


async def test_an_authority_map_names_what_there_is(lab: SimpleNamespace) -> None:
    """E1726: any key and any owner was stored."""
    at, brain = f"/topology/{lab.id.site}", [{"gateway_id": lab.id.gw, "role": "brain"}]

    def body(**authority: str) -> dict[str, Any]:
        return {"assignments": brain, "authority_map": authority}

    _is(await lab.client.put(at, json=body(nonsense="brain")), 422, "No resource kind 'nonsense'")
    _is(await lab.client.put(at, json=body(ssid="nobody")), 422, "'ssid' cannot be owned by")
    tried = (await lab.client.post(f"{at}/validate", json=body(nonsense="brain"))).json()
    assert (tried["is_valid"], len(tried["errors"])) == (False, 1)

    good = await lab.client.put(at, json=body(ssid="freesdn"))
    _is(good, 200)
    assert good.json()["authority_map"] == {"ssid": "freesdn"}


async def test_an_authority_map_from_before_can_be_sent_back(lab: SimpleNamespace) -> None:
    stored = {**default_authority_map(), "nonsense": "nobody"}
    await _store(
        lab, SiteRoleMap(organization_id=lab.id.org, site_id=lab.id.site, authority_map=stored)
    )
    brain = [{"gateway_id": lab.id.gw, "role": "brain"}]
    reply = await lab.client.put(
        f"/topology/{lab.id.site}", json={"assignments": brain, "authority_map": stored}
    )
    _is(reply, 200)
    assert reply.json()["authority_map"] == stored


# ── E1720: what FreeSDN only keeps ─────────────────────────────────────────────────────────


def test_the_api_says_what_is_sent_to_no_gateway() -> None:
    """E1720: a reservation and a DNS record are "managed", and nothing ever sent one."""
    app = FastAPI()
    app.include_router(canonical_api.router)
    said = app.openapi()
    for path in ("/dhcp/reservations", "/dns/records"):
        text = " ".join(said["paths"][path]["post"]["description"].split())
        assert "it is not sent to a gateway" in text, path
    for reply in ("DHCPReservationResponse", "DNSRecordResponse"):
        state = said["components"]["schemas"][reply]["properties"]["management_state"]
        assert "sent to a gateway" in state["description"], reply
