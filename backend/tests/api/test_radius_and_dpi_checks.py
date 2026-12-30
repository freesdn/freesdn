# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""RADIUS, 802.1X and traffic rules: what cannot work is refused, and a failure says why.

E1689 and E1690.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Controller, Site
from app.models.devices import Device
from app.models.radius import Dot1xPortConfig, RadiusServerProfile
from app.modules.collector.models import ApplicationClassificationRule
from app.services.radius import RadiusProfileService
from tests.account_helpers import account, organization, signed_in, use_session

RADIUS, DPI = "/api/v1/radius", "/api/v1/dpi"


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="HQ", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    controller = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.9", port=443, config={}
    )
    profile = RadiusServerProfile(
        organization_id=org.id, name="radius", host="192.0.2.5", shared_secret_encrypted="x"
    )
    db_session.add_all([controller, profile])
    admin = await account(db_session, org, "org_admin")
    await db_session.commit()
    return SimpleNamespace(
        db=db_session, org=org, site=site.id, admin=admin, controller=controller, profile=profile
    )


# -- E1689 ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "odd", ["nonsense host!", "http://192.0.2.5", "192.0.2.5:1812", "192.0.2.300", "a..b"]
)
async def test_a_host_that_is_no_host_is_refused(w: Any, odd: str) -> None:
    """E1689: it was stored, and every check and push with it failed."""
    body = {"name": "r", "host": odd, "shared_secret": "s"}
    async with signed_in(w.admin) as client:
        made = await client.post(f"{RADIUS}/profiles", json=body)
        edited = await client.put(f"{RADIUS}/profiles/{w.profile.id}", json={"host": odd})
        names = [
            (await client.put(f"{RADIUS}/profiles/{w.profile.id}", json={"host": good})).status_code
            for good in ("radius.example.com", "nas_1.lan.", "2001:db8::5", "radius")
        ]
    assert (made.status_code, edited.status_code) == (422, 422), made.text + edited.text
    assert "host must be an IP address or a host name" in made.text
    assert "host must be an IP address or a host name" in edited.text
    assert names == [200] * 4


async def test_a_blank_name_is_refused_and_an_old_profile_stays_editable(w: Any) -> None:
    """E1689: a profile from before may hold both, and sends them back as they are."""
    old = RadiusServerProfile(
        organization_id=w.org.id, name=" ", host="odd host", shared_secret_encrypted="x"
    )
    w.db.add(old)
    await w.db.commit()
    key = old.id
    async with signed_in(w.admin) as client:
        body = {"name": " ", "host": "192.0.2.6", "shared_secret": "s"}
        assert (await client.post(f"{RADIUS}/profiles", json=body)).status_code == 422
        path = f"{RADIUS}/profiles/{w.profile.id}"
        assert (await client.put(path, json={"name": ""})).status_code == 422
        kept = {"name": " ", "host": "odd host", "port": 1645}
        same = await client.put(f"{RADIUS}/profiles/{key}", json=kept)
    assert same.status_code == 200, same.text
    assert {name: same.json()[name] for name in kept} == kept


@pytest.mark.parametrize("vlan", [0, 4095, 99999])
async def test_a_guest_vlan_that_does_not_exist_is_refused(w: Any, vlan: int) -> None:
    """E1689."""
    body = {
        "controller_id": str(w.controller.id),
        "radius_profile_id": str(w.profile.id),
        "guest_vlan_id": vlan,
    }
    async with signed_in(w.admin) as client:
        answer = await client.post(f"{RADIUS}/dot1x-configs", json=body)
    assert answer.status_code == 422, answer.text
    assert "4094" in answer.text or "greater than or equal to 1" in answer.text


async def test_a_push_that_failed_says_why(w: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """E1689: the reason was in the log alone. One that may hold a login is hidden whole."""
    reasons = ["The controller has no such VLAN", "no answer from https://a:b@192.0.2.9/x"]

    async def refused(service: Any, config_id: Any, *_: Any) -> dict[str, Any]:
        row = await service.db.get(Dot1xPortConfig, config_id)
        row.push_status = "failed"
        return {"success": False, "error": reasons.pop(0)}

    monkeypatch.setattr(RadiusProfileService, "push_dot1x_config", refused)
    body = {"controller_id": str(w.controller.id), "radius_profile_id": str(w.profile.id)}
    async with signed_in(w.admin) as client:
        plain = await client.post(f"{RADIUS}/dot1x-configs", json=body)
        login = await client.post(f"{RADIUS}/dot1x-configs", json=body)
    assert (plain.status_code, plain.json()["push_status"]) == (201, "failed"), plain.text
    assert plain.json()["push_error"] == "The controller has no such VLAN"
    assert "hidden" in login.json()["push_error"]
    assert "a:b" not in login.text


async def _setting(w: Any, status: str) -> Any:
    row = Dot1xPortConfig(
        controller_id=w.controller.id, radius_profile_id=w.profile.id, push_status=status
    )
    w.db.add(row)
    await w.db.commit()
    return row


async def test_a_profile_that_a_controller_uses_is_not_deleted(w: Any) -> None:
    """E1689: it went, and the 802.1X setting stayed with a profile that no list showed."""
    await _setting(w, "pushed")
    await _setting(w, "failed")
    path = f"{RADIUS}/profiles/{w.profile.id}"
    async with signed_in(w.admin) as client:
        refused = await client.delete(path)
        assert refused.status_code == 409, refused.text
        assert "in use: 1 802.1X setting" in refused.text
        assert "confirmation_required" in refused.text
        assert len((await client.get(f"{RADIUS}/dot1x-configs")).json()) == 2
        assert len((await client.get(f"{RADIUS}/profiles")).json()) == 1
        # A controller that is gone uses nothing.
        w.controller.deleted_at = w.controller.created_at
        await w.db.commit()
        assert (await client.delete(path)).status_code == 204


async def test_a_profile_in_use_goes_once_that_is_confirmed(w: Any) -> None:
    """No route takes an 802.1X setting off a controller: a refusal alone kept the profile
    for good."""
    await _setting(w, "pushed")
    async with signed_in(w.admin) as client:
        done = await client.delete(f"{RADIUS}/profiles/{w.profile.id}?confirmed=true")
        assert done.status_code == 204, done.text
        assert (await client.get(f"{RADIUS}/dot1x-configs")).json() == []
        assert (await client.get(f"{RADIUS}/profiles")).json() == []


async def test_a_setting_that_no_controller_has_goes_with_its_profile(w: Any) -> None:
    """E1689: no route deletes such a setting, so it must not hold the profile either."""
    setting = await _setting(w, "failed")
    async with signed_in(w.admin) as client:
        answer = await client.delete(f"{RADIUS}/profiles/{w.profile.id}")
        assert answer.status_code == 204, answer.text
        assert (await client.get(f"{RADIUS}/dot1x-configs")).json() == []
    await w.db.refresh(setting)
    assert setting.deleted_at is not None


# -- E1690 ---------------------------------------------------------------------------------

RULE = {"name": "Intranet", "app_category": "web"}


@pytest.mark.parametrize(
    "nothing", [{}, {"protocol": 6}, {"port_range_start": 80}, {"port_range_end": 90}]
)
async def test_a_rule_that_matches_nothing_is_refused(w: Any, nothing: dict[str, Any]) -> None:
    """E1690: the list showed it as switched on. A protocol, or one end of a range, says
    nothing to the classifier."""
    async with signed_in(w.admin) as client:
        refused = await client.post(f"{DPI}/rules", json={**RULE, **nothing})
        made = [
            (await client.post(f"{DPI}/rules", json={**RULE, **something})).status_code
            for something in (
                {"port": 80},
                {"port_range_start": 80, "port_range_end": 90},
                {"dest_ip_pattern": "192.0.2.0/24"},
            )
        ]
    assert refused.status_code == 422, refused.text
    assert "would match nothing" in refused.text
    assert made == [201] * 3


async def test_an_edit_that_leaves_a_rule_without_a_match_is_refused(w: Any) -> None:
    """E1690: and an old rule that matches nothing can still be renamed and switched off."""
    good, old, turned = (
        ApplicationClassificationRule(organization_id=w.org.id, **RULE, **match)
        for match in (
            {"protocol": 6, "port": 443},
            {"protocol": 6},
            {"port_range_start": 90, "port_range_end": 80},
        )
    )
    w.db.add_all([good, old, turned])
    await w.db.commit()
    good_id, old_id, turned_id = good.id, old.id, turned.id
    async with signed_in(w.admin) as client:

        async def edit(key: Any, body: dict[str, Any]) -> Any:
            return await client.put(f"{DPI}/rules/{key}", json=body)

        for refused in ({"port": None}, {"name": " "}):
            answer = await edit(good_id, refused)
            assert answer.status_code == 422, answer.text
        port = select(ApplicationClassificationRule.port).where(
            ApplicationClassificationRule.id == good_id
        )
        await w.db.rollback()  # as the request's own session ends
        assert await w.db.scalar(port) == 443
        moved = await edit(good_id, {"port": None, "dest_ip_pattern": "192.0.2.7"})
        assert moved.status_code == 200, moved.text
        off = {"name": "Old", "enabled": False}
        for key, sent in ((old_id, {**off, "protocol": 6, "port": None}), (turned_id, off)):
            kept = await edit(key, sent)
            assert kept.status_code == 200, kept.text
        assert (await edit(old_id, {"protocol": 17})).status_code == 422
        assert (await edit(turned_id, {"port_range_end": 85})).status_code == 422


async def test_the_traffic_of_an_unknown_device_is_no_empty_answer(w: Any) -> None:
    """E1690: 200 and an empty list read as "this device sent nothing"."""
    device = Device(id=uuid4(), name="ap", device_type="access_point", site_id=w.site)
    w.db.add(device)
    await w.db.commit()
    known = device.id
    async with signed_in(w.admin) as client:
        unknown = await client.get(f"{DPI}/client/{uuid4()}")
        found = await client.get(f"{DPI}/client/{known}")
    assert (unknown.status_code, "Device not found" in unknown.text) == (404, True)
    assert (found.status_code, found.json()["items"]) == (200, [])
