# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1575: a secret kept by its mask does not follow a changed address.

An editor sees a stored secret as a mask and keeps it by sending the mask back, or by
leaving it out. An automation rule's webhook operation, a plugin's settings and a NetBird
connection took a new address in the same request, so somebody who cannot read the secret
could have it sent to a server of their own. Each asks for the secret again now, with
the words the notification and sign-in providers use (S4). The automation rule's own
tests are in test_automation_fabric_params_hidden.py."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.endpoints import plugins as plugin_routes
from app.api.v1.endpoints import vpn as vpn_routes
from app.core.crypto import decrypt_credential, encrypt_credential
from app.core.dependencies import CurrentUser
from app.core.security_utils import decrypt_webhook_secret, encrypt_webhook_secret
from app.db.session import create_test_engine
from app.models.core import Organization, User
from app.models.plugins import InstalledPlugin, PluginSetting
from app.models.vpn import VPNConnectionRecord
from app.plugins.public_auth import PLUGIN_PUBLIC_SECRET_SETTING_KEY
from app.schemas.vpn import VPNConnectionUpdate

HERE = "https://netbox.example.test"
ELSEWHERE = "https://collect.example.test"
TOKEN = "kept-token-1575"
COMMUNITY = "kept-community-1575"
SCHEMA = {
    "properties": {
        "netbox_url": {"type": "string", "default": ""},
        "events_url": {"type": "string", "default": "https://events.example.test/v2"},
        "target": {"type": "string", "format": "uri"},
        "dry_run": {"type": "boolean"},
        "snmp_port": {"type": "string", "default": "161"},
        "netbox_token": {"type": "string", "secret": True},
        "community": {"type": "string", "format": "password"},
    }
}


@pytest.fixture
async def org(db_session: Any) -> Organization:
    row = Organization(name="Kept", slug=f"kept-{uuid4().hex[:8]}")
    db_session.add(row)
    await db_session.flush()
    return row


def _admin(org: Organization) -> CurrentUser:
    return CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"), permissions=["*"]
    )


def _installed(name: str) -> InstalledPlugin:
    return InstalledPlugin(
        plugin_id=name,
        name="Kept",
        version="1.0.0",
        plugin_dir="/not-run",
        is_active=False,
        status="disabled",
        manifest_cache={"settings_schema": SCHEMA},
    )


@pytest.fixture
async def plugin(db_session: Any, org: Organization, monkeypatch: pytest.MonkeyPatch) -> Any:
    """An installed plugin; ``has`` stores its settings, ``save`` is the page's save."""
    monkeypatch.setattr(
        plugin_routes, "capture_plugin_mutation_authority", lambda *_a: AsyncMock()
    )
    monkeypatch.setattr(plugin_routes, "_validate_plugin_config", AsyncMock(return_value=None))
    name = f"kept-{uuid4().hex[:8]}"
    db_session.add(_installed(name))
    await db_session.flush()

    async def has(**values: Any) -> None:
        for key, value in values.items():
            db_session.add(
                PluginSetting(
                    plugin_id=name,
                    organization_id=org.id,
                    key=key.replace("__encrypted", ":encrypted"),
                    value=value,
                )
            )
        await db_session.flush()

    async def save(**settings: Any) -> dict[str, Any]:
        return await plugin_routes.update_plugin_settings(
            name,
            plugin_routes.PluginSettingsUpdate(settings=settings),
            request=SimpleNamespace(),
            current_user=_admin(org),
            session=db_session,
        )

    async def stored() -> dict[str, Any]:
        rows = await db_session.execute(
            select(PluginSetting.key, PluginSetting.value).where(PluginSetting.plugin_id == name)
        )
        return dict(rows.tuples().all())

    return SimpleNamespace(has=has, save=save, stored=stored)


@pytest.mark.parametrize(
    "sent",
    [
        {"netbox_url": ELSEWHERE},
        {"netbox_url": ELSEWHERE, "netbox_token": "***", "dry_run": False},
        {"netbox_url": "http://netbox.example.test", "netbox_token": "***"},
        {"events_url": ELSEWHERE},
        {"target": "collect.example.test"},
        {"base": ELSEWHERE},
    ],
    ids=["left out", "masked", "without TLS", "over a default", "by its format", "undeclared"],
)
async def test_a_plugin_moved_to_another_address_needs_its_token_again(plugin, sent) -> None:
    """E1575: its next run sent the stored token to the new address."""
    await plugin.has(netbox_url=HERE, netbox_token__encrypted=encrypt_webhook_secret(TOKEN))
    before = await plugin.stored()

    with pytest.raises(HTTPException) as refused:
        await plugin.save(**sent)

    assert refused.value.status_code == 409
    moved = next(iter(sent))
    assert refused.value.detail == (
        f"Changing this plugin's {moved} needs its netbox_token again in the same request; "
        "a stored secret is never sent to a new address."
    )
    assert await plugin.stored() == before, "nothing was stored"


async def test_every_stored_secret_of_the_plugin_is_asked_for(plugin) -> None:
    """E1575: one stored before secrets were sealed counts as well."""
    await plugin.has(
        netbox_url=HERE,
        netbox_token__encrypted=encrypt_webhook_secret(TOKEN),
        community=COMMUNITY,
    )

    with pytest.raises(HTTPException) as refused:
        await plugin.save(netbox_url=ELSEWHERE, netbox_token="typed-again")

    assert refused.value.status_code == 409
    assert "needs its community again" in refused.value.detail
    assert COMMUNITY not in refused.value.detail


async def test_an_address_taken_away_first_does_not_free_the_token(plugin) -> None:
    """E1575: two saves, one that clears the address and one that gives the new one."""
    await plugin.has(netbox_url=HERE, netbox_token__encrypted=encrypt_webhook_secret(TOKEN))
    await plugin.save(netbox_url="", netbox_token="***")

    with pytest.raises(HTTPException) as refused:
        await plugin.save(netbox_url=ELSEWHERE, netbox_token="***")

    assert refused.value.status_code == 409


@pytest.mark.parametrize(
    ("sent", "token"),
    [
        ({"netbox_url": HERE, "netbox_token": "***", "dry_run": False}, TOKEN),
        ({"netbox_url": "HTTPS://NetBox.example.test/", "netbox_token": "***"}, TOKEN),
        ({"netbox_url": ELSEWHERE, "netbox_token": "typed-again"}, "typed-again"),
        ({"netbox_url": ELSEWHERE, "netbox_token": ""}, None),
        ({"snmp_port": "1161", "netbox_token": "***"}, TOKEN),
        ({"events_url": "https://events.example.test/v2", "netbox_token": "***"}, TOKEN),
    ],
    ids=["unchanged", "another spelling", "token again", "token cleared", "a port", "the default"],
)
async def test_a_save_that_sends_no_kept_token_elsewhere_goes(plugin, sent, token) -> None:
    """E1575: the form sends every setting on each save; that is no move."""
    await plugin.has(netbox_url=HERE, netbox_token__encrypted=encrypt_webhook_secret(TOKEN))

    await plugin.save(**sent)

    stored = await plugin.stored()
    kept = stored.get("netbox_token:encrypted")
    assert (decrypt_webhook_secret(kept) if kept else None) == token
    for key, value in sent.items():
        if key != "netbox_token":
            assert stored[key] == value


async def test_a_plugin_without_a_stored_secret_takes_any_address(plugin) -> None:
    """E1575: a webhook secret the platform made is not one the form could type again."""
    await plugin.has(netbox_url=HERE, **{PLUGIN_PUBLIC_SECRET_SETTING_KEY: "platform"})

    await plugin.save(netbox_url=ELSEWHERE)

    assert (await plugin.stored())["netbox_url"] == ELSEWHERE


async def test_a_move_waits_for_the_save_that_stores_the_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1575: two saves at once, on real connections. The move saw no token while the save
    that stored it was still open, and the token was then sent to the new address."""
    name, org = f"kept-{uuid4().hex[:8]}", Organization(id=uuid4())
    stored_token, finish = asyncio.Event(), asyncio.Event()

    def _authority(request: Any, *_a: Any) -> Any:
        async def _check() -> None:
            if request.waits:
                stored_token.set()
                await finish.wait()

        return _check

    monkeypatch.setattr(plugin_routes, "capture_plugin_mutation_authority", _authority)
    monkeypatch.setattr(plugin_routes, "_validate_plugin_config", AsyncMock(return_value=None))
    engine = create_test_engine()

    async def save(waits: bool, **settings: Any) -> None:
        async with AsyncSession(engine) as session:
            await plugin_routes.update_plugin_settings(
                name,
                plugin_routes.PluginSettingsUpdate(settings=settings),
                request=SimpleNamespace(waits=waits),
                current_user=_admin(org),
                session=session,
            )

    try:
        async with AsyncSession(engine) as session:
            session.add(_installed(name))
            await session.commit()
        first = asyncio.create_task(save(True, netbox_url=HERE, netbox_token=TOKEN))
        await asyncio.wait_for(stored_token.wait(), 10)
        move = asyncio.create_task(save(False, netbox_url=ELSEWHERE))
        _done, waiting = await asyncio.wait({move}, timeout=1)
        assert waiting == {move}
        finish.set()
        await asyncio.wait_for(first, 10)
        with pytest.raises(HTTPException) as refused:
            await asyncio.wait_for(move, 10)
        assert refused.value.status_code == 409
        async with AsyncSession(engine) as session:
            url = await session.scalar(
                select(PluginSetting.value).where(
                    PluginSetting.plugin_id == name, PluginSetting.key == "netbox_url"
                )
            )
        assert url == HERE
    finally:
        finish.set()
        async with AsyncSession(engine) as session:
            await session.execute(delete(PluginSetting).where(PluginSetting.plugin_id == name))
            await session.execute(delete(InstalledPlugin).where(InstalledPlugin.plugin_id == name))
            await session.commit()
        await engine.dispose()


async def _netbird(db: Any, org: Organization) -> VPNConnectionRecord:
    row = VPNConnectionRecord(
        name="Mesh",
        vpn_type="netbird",
        status="disconnected",
        organization_id=org.id,
        netbird_setup_key=encrypt_credential(TOKEN),
        netbird_management_url=HERE,
    )
    db.add(row)
    await db.flush()
    return row


@pytest.mark.parametrize("url", [ELSEWHERE, "", None])
async def test_a_netbird_connection_moved_needs_its_setup_key_again(db_session, org, url) -> None:
    """E1575: the next connect sent the stored key to the new management server; without a
    server it goes to NetBird's own."""
    row = await _netbird(db_session, org)

    with pytest.raises(HTTPException) as refused:
        await vpn_routes.update_connection(
            row.id,
            VPNConnectionUpdate(name="Mesh 2", netbird_management_url=url),
            session=db_session,
            user=_admin(org),
        )

    assert refused.value.status_code == 409
    assert "needs its netbird_setup_key again in the same request" in refused.value.detail
    assert (row.name, row.netbird_management_url) == ("Mesh", HERE)


@pytest.mark.parametrize(
    ("sent", "key"),
    [
        ({"name": "Mesh 2", "netbird_management_url": f"{HERE}/"}, TOKEN),
        ({"netbird_management_url": ELSEWHERE, "netbird_setup_key": "typed-again"}, "typed-again"),
        ({"netbird_management_url": ELSEWHERE, "netbird_setup_key": None}, None),
    ],
    ids=["unchanged", "key again", "key cleared"],
)
async def test_a_netbird_edit_that_sends_no_kept_key_elsewhere_goes(
    db_session, org, sent, key
) -> None:
    """E1575."""
    row = await _netbird(db_session, org)

    await vpn_routes.update_connection(
        row.id, VPNConnectionUpdate(**sent), session=db_session, user=_admin(org)
    )

    kept = row.netbird_setup_key
    assert (decrypt_credential(kept) if kept else None) == key
    assert row.netbird_management_url == sent["netbird_management_url"]
