# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What Fabric (E1682) and the sample data of the setup (E1683) answer to a wrong request."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.dependencies import CurrentUser, get_current_user, get_current_user_optional
from app.main import app
from app.models.core import Site
from app.setup.schemas import SampleDataResponse
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    sign_in_as,
    use_session,
)


@pytest.fixture
async def world(db_session, monkeypatch: pytest.MonkeyPatch) -> Any:
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="Main", slug="main")
    db_session.add(site)
    user = await account(db_session, org, "super_admin")
    await db_session.commit()
    use_session(db_session, monkeypatch)
    sign_in_as(user, monkeypatch, "*")
    for who in (get_current_user, get_current_user_optional):
        monkeypatch.setitem(app.dependency_overrides, who, lambda: CurrentUser(user, ["*"]))
    async with client_from(fresh_address()) as client:
        # Past the token check, as a script with a key of its own.
        client.headers["X-API-Key"] = "none"
        yield SimpleNamespace(db=db_session, org=org, site=site, client=client)


# --- Fabric ---


async def test_an_action_without_what_it_needs_is_the_callers_mistake(world) -> None:
    """E1682: 502 said that the other end had failed; nothing had been sent."""
    for operation, params, word in (
        ("fabric.webhook", {}, "url"),
        ("fabric.webhook", {"url": "https://hooks.example.com/x", "method": "DROP"}, "method"),
        ("fabric.notify", {"channels": "slack"}, "channels"),
        ("fabric.notify", {"title": "to nobody"}, "channel"),
    ):
        answer = await world.client.post(
            f"/api/v1/fabric/operations/{operation}/invoke", json={"params": params}
        )
        assert answer.status_code == 422 and word in answer.text, (operation, answer.text)


async def test_a_connection_has_a_name(world) -> None:
    """E1682."""
    url = "/api/v1/fabric/connections"
    body = {
        "name": "   ",
        "source_event": "alert.fired",
        "steps": [{"operation_id": "fabric.log", "params": {"message": "x"}}],
    }
    answer = await world.client.post(url, json=body)
    assert answer.status_code == 422 and "needs a name" in answer.text, answer.text
    made = await world.client.post(url, json={**body, "name": "Told"})
    assert made.status_code == 201, made.text
    one = f"{url}/{made.json()['id']}"
    answer = await world.client.patch(one, json={"name": " "})
    assert answer.status_code == 422 and "needs a name" in answer.text, answer.text
    answer = await world.client.patch(one, json={"description": "later"})
    assert (answer.status_code, answer.json()["name"]) == (200, "Told")


# --- sample data ---


async def _install(world: Any, organization_id: Any, site_id: Any) -> Any:
    return await world.client.post(
        "/api/v1/setup/sample-data",
        json={"organization_id": str(organization_id), "site_id": str(site_id)},
    )


async def test_sample_data_needs_a_site_of_the_organization(world) -> None:
    """E1683: 200 with success: false and a hidden reason."""
    other = await organization(world.db)
    foreign = Site(id=uuid4(), organization_id=other.id, name="Else", slug="else")
    world.db.add(foreign)
    await world.db.commit()
    for org_id, site_id in (
        (uuid4(), uuid4()),
        (world.org.id, uuid4()),
        (world.org.id, foreign.id),
    ):
        answer = await _install(world, org_id, site_id)
        assert answer.status_code == 404 and "no such site" in answer.text, answer.text


async def test_sample_data_is_installed_once(world, monkeypatch: pytest.MonkeyPatch) -> None:
    """E1683: the second time failed on the sites of the first, and answered 200."""
    from app.setup import sample_data

    async def only_the_sites(db: Any, organization_id: Any, _site_id: Any) -> SampleDataResponse:
        await sample_data._create_extra_sites(db, organization_id)
        return SampleDataResponse(success=True, devices_created=1)

    with monkeypatch.context() as patched:
        patched.setattr(sample_data, "install_sample_data", only_the_sites)
        first = await _install(world, world.org.id, world.site.id)
        assert (first.status_code, first.json()["success"]) == (200, True), first.text
    second = await _install(world, world.org.id, world.site.id)
    assert second.status_code == 409 and "dc1" in second.text, second.text


async def test_sample_data_that_failed_is_no_success(
    world, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1683: whatever else goes wrong is not answered with 200 either."""
    failed = AsyncMock(return_value=SampleDataResponse(success=False, error="hidden"))
    monkeypatch.setattr("app.setup.sample_data.install_sample_data", failed)
    answer = await _install(world, world.org.id, world.site.id)
    assert answer.status_code == 500 and "Sample data installation failed" in answer.text
