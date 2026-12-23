# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The collector's settings through its API, on real PostgreSQL.

E473: the SNMP community was sent back in clear. E474: an allowed network with a typing
error was stored, and nothing from it was ever received.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import User
from app.modules.collector.api import router
from app.modules.collector.models import CollectorConfig

COMMUNITY = "owned-trap-community"


@pytest.fixture
async def api(db_session):
    """(client, stored row) of an organization administrator."""
    org_id = uuid4()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org_id, role="org_admin"),
        permissions=["collector.config"],
    )
    app = FastAPI()
    app.include_router(router, prefix="/collector")
    app.dependency_overrides[get_current_active_user] = lambda: user

    async def _session():
        yield db_session

    app.dependency_overrides[get_session] = _session

    async def stored() -> CollectorConfig:
        return (
            await db_session.execute(
                select(CollectorConfig)
                .where(CollectorConfig.organization_id == org_id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as client:
        yield client, stored


async def test_the_community_is_never_sent_back(api) -> None:
    """E473: neither reading nor saving shows it, and the reply says that one is set."""
    client, stored = api

    saved = await client.put("/collector/config", json={"snmp_community": COMMUNITY})
    read = await client.get("/collector/config")

    assert (await stored()).snmp_community == COMMUNITY
    assert COMMUNITY not in saved.text + read.text
    assert read.json() == saved.json()["config"]
    assert (read.json()["snmp_community"], read.json()["snmp_community_set"]) == ("***", True)


async def test_the_mask_sent_back_keeps_the_community(api) -> None:
    """E473: a client that saves what it read changes only what it meant to change."""
    client, stored = api
    await client.put("/collector/config", json={"snmp_community": COMMUNITY})
    settings = (await client.get("/collector/config")).json()

    reply = await client.put("/collector/config", json={**settings, "syslog_port": 5514})

    assert reply.status_code == 200
    row = await stored()
    assert (row.snmp_community, row.syslog_port) == (COMMUNITY, 5514)


async def test_an_empty_community_still_means_any(api) -> None:
    """E473: the receiver takes a trap with any community then, and the reply shows it."""
    client, stored = api
    await client.put("/collector/config", json={"snmp_community": COMMUNITY})

    reply = await client.put("/collector/config", json={"snmp_community": ""})

    assert (await stored()).snmp_community == ""
    config = reply.json()["config"]
    assert (config["snmp_community"], config["snmp_community_set"]) == ("", False)


@pytest.mark.parametrize("wrong", ["192.168.1.0/244", "10.0.0/8", "switch-1", ""])
async def test_a_network_with_a_typing_error_is_refused(api, wrong) -> None:
    """E474: the reply names the entry, and the list that works stays."""
    client, stored = api
    await client.put("/collector/config", json={"allowed_source_ips": ["10.0.0.0/8"]})

    reply = await client.put(
        "/collector/config", json={"allowed_source_ips": ["10.0.0.0/8", wrong]}
    )

    assert reply.status_code == 422
    assert f"'{wrong}' is not an IP address or a network" in reply.text
    assert (await stored()).allowed_source_ips == ["10.0.0.0/8"]


async def test_addresses_and_networks_are_stored(api) -> None:
    """E474: what the receivers read is accepted, a host address inside its network too."""
    client, stored = api
    networks = ["192.0.2.7", "192.168.1.5/24", "2001:db8::/32"]

    reply = await client.put(
        "/collector/config", json={"allowed_source_ips": [f" {n} " for n in networks]}
    )

    assert reply.status_code == 200
    assert (await stored()).allowed_source_ips == networks


async def test_a_wrong_network_stored_earlier_does_not_break_the_page(api, db_session) -> None:
    """E474: such a row can be read and its other settings can be changed."""
    client, stored = api
    await client.put("/collector/config", json={"syslog_enabled": False})
    row = await stored()
    await db_session.execute(
        update(CollectorConfig)
        .where(CollectorConfig.id == row.id)
        .values(allowed_source_ips=["10.0.0/8"])
    )

    read = await client.get("/collector/config")
    saved = await client.put("/collector/config", json={"syslog_port": 5514})

    assert read.json()["allowed_source_ips"] == ["10.0.0/8"]
    assert saved.status_code == 200 and (await stored()).syslog_port == 5514
