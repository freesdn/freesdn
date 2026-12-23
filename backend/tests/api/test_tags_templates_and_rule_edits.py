# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Device tags (E426), configuration templates (E427) and an automation rule's edit
(E425). Real PostgreSQL; the routes are called directly.
"""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

from app.api.v1.endpoints import automation, enterprise
from app.core.dependencies import CurrentUser
from app.models.core import Organization, Site, User
from app.models.devices import Device
from app.models.enterprise import ConfigTemplate, DeviceTag
from app.schemas.enterprise import ConfigTemplateUpdate, DeviceTagsUpdate
from app.services.automation import IMPLEMENTED_TRIGGER_TYPES, ActionType, TriggerType

HIDDEN = "***REDACTED***"


@pytest_asyncio.fixture
async def world(db_session):
    org = Organization(name="templates", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    mine, other = (Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("m", "o"))
    db_session.add_all([mine, other])
    await db_session.flush()

    async def _user(role: str, grants=()) -> CurrentUser:
        user = User(
            email=f"{uuid4().hex[:8]}@example.com",
            username=uuid4().hex,
            organization_id=org.id,
            role=role,
            hashed_password="x",
            is_active=True,
        )
        db_session.add(user)
        await db_session.flush()
        return CurrentUser(user=user, permissions=["*"], accessible_site_ids=set(grants))

    return SimpleNamespace(
        db=db_session,
        org=org,
        mine=mine,
        other=other,
        admin=await _user("super_admin"),
        limited=await _user("site_admin", [mine.id]),
    )


# ── E426 ─────────────────────────────────────────────────────────────────────


async def test_tags_that_differ_in_case_or_blanks_are_one_tag(world) -> None:
    """E426: two rows of one tag, which the table refuses: the save answered 500."""
    w = world
    device = Device(name="d", site_id=w.mine.id, device_type="switch", status="online")
    w.db.add(device)
    await w.db.flush()
    answer = await enterprise.set_device_tags(
        device.id, DeviceTagsUpdate(tags=["Core", "core ", " EDGE", "  "]), db=w.db, user=w.admin
    )
    assert answer.tags == ["core", "edge"]
    stored = await w.db.execute(select(DeviceTag.tag).where(DeviceTag.device_id == device.id))
    assert sorted(stored.scalars()) == ["core", "edge"]


# ── E427 ─────────────────────────────────────────────────────────────────────


async def _template(w, scope="organization", scope_id=None, config=None) -> ConfigTemplate:
    row = ConfigTemplate(
        organization_id=w.org.id,
        name="t",
        scope=scope,
        scope_id=scope_id,
        config=config or {},
        priority=100,
        is_active=True,
    )
    w.db.add(row)
    await w.db.commit()
    return row


async def _act(w, action: str, row: ConfigTemplate, user: CurrentUser) -> object:
    if action == "update":
        return await enterprise.update_config_template(
            row.id, ConfigTemplateUpdate(name="new"), db=w.db, user=user
        )
    route = {"delete": "delete_config_template", "duplicate": "duplicate_config_template"}
    return await getattr(enterprise, route[action])(row.id, db=w.db, user=user)


@pytest.mark.parametrize("action", ["update", "delete", "duplicate"])
@pytest.mark.parametrize("scope", ["other", "organization"])
async def test_a_site_limited_caller_cannot_change_a_template_of_other_sites(
    world, action, scope
) -> None:
    """E427: a create was refused for these scopes; an edit, a delete and a copy were not."""
    w = world
    row = await _template(w, *(("site", w.other.id) if scope == "other" else ()))
    with pytest.raises(HTTPException) as exc:
        await _act(w, action, row, w.limited)
    assert exc.value.status_code in (403, 404)
    names = (
        await w.db.execute(
            select(ConfigTemplate.name).where(
                ConfigTemplate.organization_id == w.org.id, ConfigTemplate.deleted_at.is_(None)
            )
        )
    ).scalars()
    assert list(names) == ["t"]


@pytest.mark.parametrize("action", ["update", "delete", "duplicate"])
async def test_a_site_limited_caller_still_changes_its_own_sites_template(world, action) -> None:
    w = world
    await _act(w, action, await _template(w, "site", w.mine.id), w.limited)


async def test_an_administrator_deletes_a_template_whose_site_is_gone(world) -> None:
    w = world
    await _act(w, "delete", await _template(w, "site", uuid4()), w.admin)


SSIDS = [
    {"ssid": "Office", "password": "office-key"},
    {"ssid": "Guest", "password": "guest-key"},
]


async def _save_ssids(w, stored: list, sent: list) -> list:
    row = await _template(w, config={"wifi": stored})
    await enterprise.update_config_template(
        row.id, ConfigTemplateUpdate(config={"wifi": sent}), db=w.db, user=w.admin
    )
    return (
        await w.db.execute(
            select(ConfigTemplate.config)
            .where(ConfigTemplate.id == row.id)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()["wifi"]


async def test_removing_an_entry_leaves_the_others_their_own_password(world) -> None:
    """E427: the hidden values were put back by place, so with the first of two SSIDs
    removed the guest network got the office password."""
    saved = await _save_ssids(world, SSIDS, [{"ssid": "Guest", "password": HIDDEN}])
    assert saved == [{"ssid": "Guest", "password": "guest-key"}]


async def test_entries_in_another_order_keep_their_own_password(world) -> None:
    sent = [{"ssid": s["ssid"], "password": HIDDEN} for s in reversed(SSIDS)]
    assert await _save_ssids(world, SSIDS, sent) == list(reversed(SSIDS))


SERVERS = [
    {"host": "192.0.2.1", "port": 1812, "secret": "one"},
    {"host": "192.0.2.2", "port": 1812, "secret": "two"},
]
ONE, TWO = ({**s, "secret": HIDDEN} for s in SERVERS)
THREE = {"host": "192.0.2.3", "port": 1812}


async def test_another_server_in_the_same_place_does_not_get_the_secret(world) -> None:
    """Server 1 removed and server 3 added in one save: the list is as long as before, and
    by place server 3 took the secret of server 2, or a renamed network another's."""
    for stored, sent, name in (
        (SERVERS, [TWO, {**THREE, "secret": HIDDEN}], "192.0.2.3"),
        (SERVERS, [{**THREE, "secret": HIDDEN}, TWO], "192.0.2.3"),
        (SSIDS, [{"ssid": "Staff", "password": HIDDEN}, SSIDS[1]], "Staff"),
    ):
        with pytest.raises(HTTPException) as exc:
            await _save_ssids(world, stored, sent)
        assert exc.value.status_code == 422
        assert exc.value.detail == f"Enter the secret of {name} again"


async def test_a_server_that_moved_or_changed_keeps_its_own_secret(world) -> None:
    new = {**THREE, "secret": "three"}
    assert await _save_ssids(world, SERVERS, [TWO, new]) == [SERVERS[1], new]
    assert await _save_ssids(world, SERVERS, [TWO]) == [SERVERS[1]]
    edited = {**TWO, "port": 1645}
    assert await _save_ssids(world, SERVERS, [edited, new]) == [
        {**SERVERS[1], "port": 1645},
        new,
    ]


async def test_a_list_numbered_again_gives_no_server_the_secret_of_another(world) -> None:
    """Server 1 removed and the rest numbered from 1 again: by its number, server 2 took
    the secret of server 1."""
    stored = [{"id": n, **server} for n, server in enumerate(SERVERS, start=1)]
    with pytest.raises(HTTPException) as exc:
        await _save_ssids(world, stored, [{"id": 1, **TWO}])
    assert exc.value.status_code == 422
    # Its number and its address say the same, or one of them only was changed.
    for change in ({"port": 1645}, {"host": "192.0.2.9"}, {"id": 5}):
        saved = await _save_ssids(world, stored, [{"id": 2, **TWO, **change}])
        assert saved == [{**stored[1], **change}]


CORP = [
    {"ssid": "Corp", "band": "2.4", "vlan": 1, "password": "a"},
    {"ssid": "Corp", "band": "5", "vlan": 1, "password": "b"},
]


@pytest.mark.parametrize(
    ("sent", "kept"),
    [
        ([{"vlan": 7}, {}], [0, 1]),
        ([{}, {"vlan": 7}], [0, 1]),
        ([{"vlan": 7}, {"vlan": 7}], [0, 1]),
        # Its band is what was changed: the other one is there as it was, or its place says it.
        ([{"band": "6"}, {}], [0, 1]),
        ([{"band": "6"}, {"band": "6e"}], [0, 1]),
    ],
)
async def test_one_network_on_two_bands_can_be_edited(world, sent, kept) -> None:
    """Both have the same name, so every edit of one asked for its password again."""
    shown = [{**c, "password": HIDDEN} for c in CORP]
    saved = await _save_ssids(world, CORP, [{**s, **c} for s, c in zip(shown, sent, strict=True)])
    assert saved == [{**CORP[i], **c} for i, c in zip(kept, sent, strict=True)]
    # In another order as well, as long as something says which one it is.
    moved = [{**shown[1], "vlan": 7}, shown[0]]
    assert await _save_ssids(world, CORP, moved) == [{**CORP[1], "vlan": 7}, CORP[0]]


async def test_of_two_servers_of_one_name_a_third_gets_no_secret(world) -> None:
    pool = [{"name": "radius", **server} for server in SERVERS]
    for sent in ({"name": "radius", **THREE}, {"name": "radius", "port": 1645}):
        with pytest.raises(HTTPException) as exc:
            await _save_ssids(world, pool, [{**sent, "secret": HIDDEN}])
        assert exc.value.detail == "Enter the secret of radius again"


async def test_entries_without_a_name_are_told_apart(world) -> None:
    keys = [{"vlan": 1, "secret": "a"}, {"vlan": 2, "secret": "b"}]
    one, two = ({**k, "secret": HIDDEN} for k in keys)
    assert await _save_ssids(world, keys, [two, one]) == [keys[1], keys[0]]
    # One edited in its place is still that one.
    saved = await _save_ssids(world, keys, [{**one, "vlan": 5}, two])
    assert saved == [{"vlan": 5, "secret": "a"}, keys[1]]
    # Two that read alike, one of them removed: nothing says which.
    urls = ["https://u:p@192.0.2.7", "https://u:q@192.0.2.8"]
    assert await _save_ssids(world, urls, [HIDDEN, HIDDEN]) == urls
    with pytest.raises(HTTPException) as exc:
        await _save_ssids(world, urls, [HIDDEN, "https://192.0.2.9"])
    assert exc.value.detail == "Enter the secret of entry 1 again"


# ── E425 ─────────────────────────────────────────────────────────────────────


async def test_an_edit_to_an_unsupported_trigger_or_action_is_refused(world) -> None:
    """E425: a create refused it; an edit turned a working rule into one that never ran."""
    w = world
    triggers = [t for t in TriggerType if t not in IMPLEMENTED_TRIGGER_TYPES]
    supported = automation.automation_engine.implemented_action_types()
    actions = [a for a in ActionType if a not in supported]
    assert triggers or actions
    edits = [automation.AutomationRuleUpdate(trigger_type=t) for t in triggers]
    edits += [
        automation.AutomationRuleUpdate(actions=[{"action_type": a, "params": {}}]) for a in actions
    ]
    for edit in edits:
        with pytest.raises(HTTPException) as exc:
            await automation.update_automation_rule(uuid4(), edit, w.db, w.admin)
        assert exc.value.status_code == 422
        assert "not supported" in exc.value.detail
    # A supported one goes on: here to a rule that is not there.
    with pytest.raises(HTTPException) as exc:
        await automation.update_automation_rule(
            uuid4(), automation.AutomationRuleUpdate(name="x"), w.db, w.admin
        )
    assert exc.value.status_code == 404
