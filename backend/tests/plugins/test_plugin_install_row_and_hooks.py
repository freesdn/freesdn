# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What an install, an upgrade and a failed upgrade leave behind (E403, E404, E422, E424).

The real loader, archives and files in a temporary folder, and PostgreSQL.
"""

from __future__ import annotations

import json
import zipfile
from io import BytesIO
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select, text

from app.api.v1.endpoints import marketplace
from app.api.v1.endpoints import plugins as endpoints
from app.models.core import Organization, User
from app.models.plugins import InstalledPlugin
from app.modules.ai.tools import TOOL_REGISTRY
from app.plugins import loader as loader_module
from app.plugins.bridges import ai_bridge
from app.plugins.loader import PluginLoader, PluginLoadError

PLUGIN = "install-probe"
TOOL = f"plugin_{PLUGIN}_ask"

CODE = """
from sqlalchemy import text

from app.plugins.sdk import FreeSDNPlugin


class InstallProbe(FreeSDNPlugin):
    async def on_install(self, db):
        await db.execute(text("INSERT INTO install_calls VALUES ('{version}')"))
        {hook}

    async def on_start(self, organization_id, db=None):
        await super().on_start(organization_id, db)

        async def ask(**_kwargs):
            return {{"version": "{version}"}}

        self.register_ai_tool("ask", "d", {{}}, ask, permission="device:read")

{after}
"""


def _archive(version: str, *, hook: str = "pass", after: str = "", **manifest: Any) -> bytes:
    described = {
        "id": PLUGIN,
        "name": PLUGIN,
        "version": version,
        "class_name": "InstallProbe",
        **manifest,
    }
    out = BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        zf.writestr("plugin.yaml", json.dumps(described))
        zf.writestr("plugin.py", CODE.format(version=version, hook=hook, after=after))
    return out.getvalue()


@pytest_asyncio.fixture
async def world(db_session, tmp_path, monkeypatch: pytest.MonkeyPatch):
    loader = PluginLoader()
    monkeypatch.setattr(loader_module, "PLUGIN_DIR", tmp_path / "plugins")
    monkeypatch.setattr(loader_module, "plugin_loader", loader)
    monkeypatch.setattr(endpoints, "plugin_loader", loader)
    org = Organization(name="plugins", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    person = User(
        email=f"{uuid4().hex[:8]}@example.com",
        username=uuid4().hex,
        organization_id=org.id,
        role="super_admin",
        hashed_password="x",
        is_active=True,
    )
    db_session.add(person)
    await db_session.commit()
    await db_session.execute(text("CREATE TEMP TABLE install_calls (v text)"))
    await db_session.commit()
    try:
        yield SimpleNamespace(db=db_session, loader=loader, org=org, person=person)
    finally:
        ai_bridge.unregister_plugin_tools(PLUGIN)
        for key in [k for k in loader.get_active() if k[0] == PLUGIN]:
            loader.detach_for_org(*key)


async def _installed_calls(w) -> list[str]:
    return list((await w.db.execute(text("SELECT v FROM install_calls"))).scalars())


async def _row(w) -> InstalledPlugin:
    return (
        await w.db.execute(
            select(InstalledPlugin)
            .where(InstalledPlugin.plugin_id == PLUGIN)
            .execution_options(populate_existing=True)
        )
    ).scalar_one()


# ── E404 ─────────────────────────────────────────────────────────────────────


async def test_a_database_error_in_on_install_does_not_stop_the_install(world) -> None:
    """E404: the error was logged and the install went on, on a transaction the error
    had ended: 500, at every attempt."""
    w = world
    hook = 'await db.execute(text("SELECT * FROM no_such_table"))'
    await w.loader.install_plugin(_archive("1.0.0", hook=hook), w.db, w.person.id)
    row = await _row(w)
    assert (row.status, row.version) == ("installed", "1.0.0")
    # What the hook wrote before it failed is taken back with it.
    assert await _installed_calls(w) == []


async def test_on_install_runs_on_a_first_install_only(world) -> None:
    """E404: it ran at every upgrade too, and seeded its rows again."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert await _installed_calls(w) == ["1.0.0"]
    # After an uninstall, whose hook may have dropped what it made, it is one again.
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    await w.loader.install_plugin(_archive("1.2.0"), w.db, w.person.id)
    assert await _installed_calls(w) == ["1.0.0", "1.2.0"]


# ── E422 ─────────────────────────────────────────────────────────────────────


async def test_an_install_over_an_uninstalled_plugin_shows_what_it_is_now(world) -> None:
    """E422: the row kept the marketplace as its source, and the first plugin's name and
    author, for whatever was installed over it."""
    w = world
    await w.loader.install_plugin(
        _archive("1.0.0", name="Official", author="FreeSDN", license="Apache-2.0"),
        w.db,
        None,
        f"marketplace:{PLUGIN}",
    )
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    await w.loader.install_plugin(
        _archive("9.0.0", name="Mine", author="Somebody", description="other"), w.db, w.person.id
    )
    row = await _row(w)
    assert (row.name, row.author, row.license, row.description) == (
        "Mine",
        "Somebody",
        "MIT",
        "other",
    )
    assert row.installed_from is None
    assert row.installed_by == w.person.id


# ── E424 ─────────────────────────────────────────────────────────────────────


async def test_an_upgrade_leaves_a_disabled_plugin_off(world) -> None:
    """E424: the upgrade turned it on for everyone."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    record = await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    assert (record.version, record.status, record.is_active) == ("1.1.0", "disabled", False)
    await endpoints._start_unless_disabled(PLUGIN, w.db, None, record, replace_routes=True)
    assert [k for k in w.loader.get_active() if k[0] == PLUGIN] == []


async def test_an_install_over_a_disabled_plugin_leaves_it_off(world) -> None:
    """A ZIP over one whose files are gone, as an upgrade (E424)."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    record = await w.loader.install_plugin(_archive("1.1.0"), w.db, w.person.id)
    assert (record.version, record.status, record.is_active) == ("1.1.0", "disabled", False)


async def _from_the_marketplace(w, monkeypatch, version: str) -> dict[str, Any]:
    async def _yes(*_args: Any) -> None:
        return None

    async def _offer(*_args: Any) -> Any:
        return SimpleNamespace(
            plugin_id=PLUGIN, latest_version=version, checksum_sha256="0", download_count=0
        )

    async def _bytes(_plugin: Any) -> bytes:
        return _archive(version)

    monkeypatch.setattr(marketplace, "is_unscoped_superuser", lambda _user: True)
    monkeypatch.setattr(marketplace, "capture_plugin_mutation_authority", lambda *_a: _yes)
    monkeypatch.setattr(marketplace, "_marketplace_mutation_check", lambda *_a: _yes)
    monkeypatch.setattr(marketplace, "_require_current_catalog", _yes)
    monkeypatch.setattr(marketplace, "_resolve_published", _offer)
    monkeypatch.setattr(marketplace, "_download_and_verify", _bytes)
    user = SimpleNamespace(id=w.person.id, organization_id=w.org.id)
    return await marketplace.install_from_marketplace(PLUGIN, SimpleNamespace(app=None), user, w.db)


def _runs_for(w) -> list[Any]:
    return [org for plugin, org in w.loader.get_active() if plugin == PLUGIN]


async def test_a_marketplace_install_runs_the_plugin(world, monkeypatch) -> None:
    """It wrote the files and the row and stopped there: nothing ran until a restart."""
    w = world
    answer = await _from_the_marketplace(w, monkeypatch, "1.0.0")
    assert (answer["status"], answer["version"]) == ("installed", "1.0.0")
    assert w.org.id in _runs_for(w)


async def test_a_marketplace_install_whose_start_fails_is_no_success(world, monkeypatch) -> None:
    async def _fails(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("on_start")

    monkeypatch.setattr(endpoints, "_start_plugin_everywhere", _fails)
    with pytest.raises(HTTPException) as failed:
        await _from_the_marketplace(world, monkeypatch, "1.0.0")
    assert failed.value.status_code == 500


async def test_a_marketplace_install_over_a_disabled_plugin_leaves_it_off(
    world, monkeypatch
) -> None:
    """Its files were gone. The row stayed disabled, and the plugin ran for everyone while
    the reply said installed."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    row = await _row(w)
    row.status, row.is_active = "disabled", False
    await w.db.commit()
    answer = await _from_the_marketplace(w, monkeypatch, "1.1.0")
    assert (answer["status"], answer["version"]) == ("disabled", "1.1.0")
    assert _runs_for(w) == []
    assert (await _row(w)).status == "disabled"


async def test_an_upgrade_of_an_uninstalled_plugin_is_refused(world) -> None:
    """Its row was enough for one: it read "installed" again, and its on_install, which
    makes again what its on_uninstall dropped, did not run."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.uninstall_plugin(PLUGIN, w.db)
    with pytest.raises(PluginLoadError, match="Install it again first"):
        await w.loader.upgrade_plugin(PLUGIN, _archive("1.1.0"), w.db, w.person.id)
    row = await _row(w)
    assert (row.version, row.status) == ("1.0.0", "uninstalled")
    await w.loader.install_plugin(_archive("1.1.0"), w.db, w.person.id)
    assert (await _row(w)).status == "installed"


@pytest.mark.parametrize("action", ["enable_plugin", "disable_plugin"])
async def test_an_uninstalled_plugin_is_not_found(world, monkeypatch, action) -> None:
    """E424: enabled, it read "installed" with no files: it did not start, and the next
    install of it was refused as already installed."""
    w = world
    await w.loader.install_plugin(_archive("1.0.0"), w.db, w.person.id)
    await w.loader.uninstall_plugin(PLUGIN, w.db)

    async def _allowed() -> None:
        return None

    monkeypatch.setattr(endpoints, "capture_plugin_mutation_authority", lambda *_a: _allowed)
    monkeypatch.setattr(endpoints, "_is_global_scope", lambda _user: True)
    user = SimpleNamespace(id=w.person.id, organization_id=w.org.id)
    with pytest.raises(HTTPException) as exc:
        await getattr(endpoints, action)(PLUGIN, SimpleNamespace(app=None), user, w.db)
    assert exc.value.status_code == 404
    assert (await _row(w)).status == "uninstalled"


# ── E403 ─────────────────────────────────────────────────────────────────────


async def test_a_failed_upgrade_brings_the_ai_tools_back(world) -> None:
    """E403: the old version ran again, but what its on_start had registered stayed
    hidden: no AI tools, triggers or actions until a restart."""
    w = world
    org, person = w.org.id, w.person.id  # the failed upgrade's rollback expires the rows
    await w.loader.install_plugin(_archive("1.0.0"), w.db, person)
    await w.loader.start_for_org(PLUGIN, org, w.db)
    assert TOOL in TOOL_REGISTRY

    broken = _archive("2.0.0", after='raise RuntimeError("broken build")')
    with pytest.raises(Exception, match="broken build"):
        await w.loader.upgrade_plugin(PLUGIN, broken, w.db, person)

    assert w.loader.is_active_for_org(PLUGIN, org)
    assert (await _row(w)).version == "1.0.0"
    assert TOOL in TOOL_REGISTRY
    assert await ai_bridge_answer() == {"version": "1.0.0"}


async def ai_bridge_answer() -> Any:
    return await TOOL_REGISTRY[TOOL].handler(user=None, db=None)
