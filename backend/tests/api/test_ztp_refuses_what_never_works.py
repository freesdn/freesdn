# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Zero-touch provisioning refuses what could never work, and leaves old rows editable.

E1688: a blank name, a kind of device that does not exist and the address of everybody were
stored: a rule for "nonsense" matches nothing, and nobody hears why.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import func, select

from app.api.v1.endpoints import ztp
from app.models.ztp import AutoAdoptionRule, MACPreRegistration, ProvisioningProfile
from tests.account_helpers import account, organization, signed_in, use_session

ZTP = "/api/v1/ztp"
PROFILE = {"name": "ap", "device_type": "access_point"}


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    admin = await account(db_session, org, "org_admin")
    await db_session.commit()
    return SimpleNamespace(db=db_session, org=org, admin=admin)


@pytest.mark.parametrize(
    ("route", "body", "said"),
    [
        ("profiles", {**PROFILE, "name": "  "}, "cannot be blank"),
        ("profiles", {**PROFILE, "device_type": "nonsense"}, "unknown device type"),
        ("profiles", {**PROFILE, "target_firmware_version": "9" * 51}, "50"),
        ("rules", {"name": ""}, "cannot be blank"),
        ("rules", {"name": "all", "match_device_type": "nonsense"}, "unknown device type"),
        ("pre-registrations", {"mac_address": "ff:ff:ff:ff:ff:ff"}, "no device"),
        ("pre-registrations", {"mac_address": "01:00:5E:00:00:01"}, "no device"),
        ("pre-registrations", {"mac_address": "00:00:00:00:00:00"}, "no device"),
        (
            "pre-registrations/bulk",
            {
                "registrations": [
                    {"mac_address": "02:00:00:00:00:01"},
                    {"mac_address": "FF:FF:FF:FF:FF:FF"},
                ]
            },
            "no device",
        ),
    ],
)
async def test_a_new_one_that_never_works_is_refused(
    w: Any, route: str, body: dict[str, Any], said: str
) -> None:
    """E1688: each was stored, the over-long text ended in an error 500."""
    async with signed_in(w.admin) as client:
        answer = await client.post(f"{ZTP}/{route}", json=body)
    assert answer.status_code == 422, answer.text
    assert said in answer.text
    for model in (ProvisioningProfile, AutoAdoptionRule, MACPreRegistration):
        rows = select(func.count()).select_from(model).where(model.organization_id == w.org.id)
        assert await w.db.scalar(rows) == 0


@pytest.mark.parametrize(
    ("route", "row", "kind"),
    [
        ("profiles", ProvisioningProfile, "device_type"),
        ("rules", AutoAdoptionRule, "match_device_type"),
    ],
)
async def test_an_edit_refuses_them_and_an_old_row_stays_editable(
    w: Any, route: str, row: Any, kind: str
) -> None:
    """E1688: a row from before may hold a blank name and an unknown kind. Its other fields
    are still changed, also when the edit sends the two along as they are."""
    good = row(organization_id=w.org.id, name="good", **{kind: "switch"})
    old = row(organization_id=w.org.id, name=" ", **{kind: "nonsense"})
    w.db.add_all([good, old])
    await w.db.commit()
    good_id, old_id = good.id, old.id
    async with signed_in(w.admin) as client:

        async def edit(key: Any, body: dict[str, Any]) -> Any:
            return await client.put(f"{ZTP}/{route}/{key}", json=body)

        assert (await edit(good_id, {"name": "  "})).status_code == 422
        refused = await edit(good_id, {kind: "nonsense"})
        assert (refused.status_code, "access_point" in refused.text) == (422, True)
        assert (await edit(good_id, {"name": "better", kind: "router"})).status_code == 200
        kept = {"description": "still editable", "name": " ", kind: "nonsense"}
        same = await edit(old_id, kept)
        assert same.status_code == 200, same.text
        assert {name: same.json()[name] for name in kept} == kept
        assert (await edit(old_id, {"name": "", kind: "nonsense"})).status_code == 422
        assert (await edit(old_id, {"name": "named", kind: "camera"})).status_code == 200


def test_the_api_says_that_nothing_acts_on_the_default_mark() -> None:
    """E1688: two profiles can carry it, and no code reads it."""
    for schema in (ztp.ProfileCreate, ztp.ProfileUpdate):
        assert "Nothing in FreeSDN acts on it" in str(schema.model_fields["is_default"].description)
