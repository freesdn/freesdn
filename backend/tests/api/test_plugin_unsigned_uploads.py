# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Plugin ZIP uploads stay allowed, with a warning, and can be turned off (decided
2026-12-17 night, SORT row 82).

An unscoped super admin can install a plugin from an uploaded ZIP (or, when enabled, a
URL) that no publisher signed. The docs call the upload the standard path for private
plugins, so it stays: such an install answers with an unsigned warning in its ``note``
and is audited ``signed: false``, and ``PLUGIN_ENABLE_UPLOADS=false`` leaves only the
signed marketplace."""

from __future__ import annotations

import asyncio
import pathlib
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import plugins as plugins_endpoint
from app.core.dependencies import CurrentUser
from app.models.core import User

ROOT = pathlib.Path(__file__).resolve().parents[3]


def _super_admin(role: str = "super_admin") -> CurrentUser:
    user = User(
        id=uuid4(),
        email="admin@example.com",
        full_name="Plugin Admin",
        role=role,
        organization_id=None,
        token_version=1,
        hashed_password="!fixture-context-only",
        is_active=True,
        is_verified=True,
        deleted_at=None,
    )
    return CurrentUser(
        user,
        permissions=[],
        token_claims={"tv": 1, "exp": (datetime.now(UTC) + timedelta(minutes=5)).timestamp()},
    )


def _session() -> MagicMock:
    session = MagicMock()
    session.commit = AsyncMock()
    session.execute = AsyncMock(return_value=MagicMock(scalar_one_or_none=lambda: _record()))
    return session


def _record() -> SimpleNamespace:
    return SimpleNamespace(plugin_id="demo-plugin", name="Demo", version="1.0.0")


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """The loader, the start and the audit faked: what the routes do around them."""
    lock = asyncio.Lock()
    loader = SimpleNamespace(
        install_plugin=AsyncMock(return_value=_record()),
        upgrade_plugin=AsyncMock(return_value=_record()),
        restart_required=lambda _plugin_id: False,
        start_until=lambda _plugin_id: None,
        lifecycle_lock=lambda _plugin_id: lock,
        detach_everywhere=MagicMock(return_value=[]),
    )
    monkeypatch.setattr(plugins_endpoint, "plugin_loader", loader)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", AsyncMock())
    monkeypatch.setattr(
        plugins_endpoint, "_plugin_state", AsyncMock(return_value=(True, "installed"))
    )
    audit = AsyncMock()
    lifecycle = AsyncMock()
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_install", audit)
    monkeypatch.setattr(plugins_endpoint, "_audit_plugin_lifecycle", lifecycle)
    monkeypatch.setattr(
        plugins_endpoint, "capture_plugin_mutation_authority", lambda *_a: AsyncMock()
    )
    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_UPLOADS", True)
    return SimpleNamespace(loader=loader, audit=audit, lifecycle=lifecycle)


async def test_an_upload_installs_with_an_unsigned_warning(installed) -> None:
    record = await plugins_endpoint.install_plugin(
        SimpleNamespace(app=None), _super_admin(), _session(), file=MagicMock()
    )

    assert record.note == plugins_endpoint.UNSIGNED_PLUGIN_WARNING
    assert record.restart_required is False
    installed.loader.install_plugin.assert_awaited_once()
    assert installed.audit.await_args.kwargs == {"source": "upload", "signed": False}


async def test_an_upgrade_upload_says_unsigned_too(installed) -> None:
    session = _session()

    record = await plugins_endpoint.upgrade_plugin(
        "demo-plugin", SimpleNamespace(app=None), _super_admin(), session, file=MagicMock()
    )

    assert record.note == plugins_endpoint.UNSIGNED_PLUGIN_WARNING
    assert installed.lifecycle.await_args.kwargs["extra"]["signed"] is False


async def test_a_url_install_says_unsigned_too(installed, monkeypatch) -> None:
    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_DIRECT_URL_INSTALLS", True)
    monkeypatch.setattr(plugins_endpoint, "PLUGIN_ALLOWED_DOMAINS", ["plugins.example.com"])
    monkeypatch.setattr(plugins_endpoint, "_download_plugin_archive", AsyncMock(return_value=b"z"))

    record = await plugins_endpoint.install_plugin_from_url(
        plugins_endpoint.PluginInstallFromUrl(url="https://plugins.example.com/demo.zip"),
        SimpleNamespace(app=None),
        _super_admin(),
        _session(),
    )

    assert record.note == plugins_endpoint.UNSIGNED_PLUGIN_WARNING
    assert installed.audit.await_args.kwargs["signed"] is False


async def test_the_warning_comes_before_a_restart_note(installed) -> None:
    installed.loader.restart_required = lambda _plugin_id: True

    record = await plugins_endpoint.install_plugin(
        SimpleNamespace(app=None), _super_admin(), _session(), file=MagicMock()
    )

    assert record.restart_required is True
    assert record.note.startswith(plugins_endpoint.UNSIGNED_PLUGIN_WARNING + " ")
    assert "until the API restarts" in record.note


@pytest.mark.parametrize("route", ["install", "upgrade"])
async def test_uploads_turned_off_are_refused_before_the_archive_is_read(
    installed, monkeypatch, route
) -> None:
    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_UPLOADS", False)
    session = MagicMock()
    session.execute = AsyncMock()
    upload = MagicMock()
    upload.read = AsyncMock()

    with pytest.raises(HTTPException) as refused:
        if route == "install":
            await plugins_endpoint.install_plugin(
                SimpleNamespace(app=None), _super_admin(), session, file=upload
            )
        else:
            await plugins_endpoint.upgrade_plugin(
                "demo-plugin", SimpleNamespace(app=None), _super_admin(), session, file=upload
            )

    assert refused.value.status_code == 403
    assert "PLUGIN_ENABLE_UPLOADS=false" in str(refused.value.detail)
    installed.loader.install_plugin.assert_not_awaited()
    installed.loader.upgrade_plugin.assert_not_awaited()
    session.execute.assert_not_awaited()
    upload.read.assert_not_awaited()


async def test_a_non_super_admin_is_still_refused_first(installed, monkeypatch) -> None:
    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_UPLOADS", False)
    scoped = _super_admin(role="org_admin")

    with pytest.raises(HTTPException) as refused:
        await plugins_endpoint.install_plugin(
            SimpleNamespace(app=None), scoped, MagicMock(), file=MagicMock()
        )

    assert refused.value.detail == "Requires super admin role"


def test_uploads_are_on_by_default_and_compose_passes_the_switch() -> None:
    from app.core.config import Settings

    assert Settings.model_fields["PLUGIN_ENABLE_UPLOADS"].default is True
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(
        r"^  PLUGIN_ENABLE_UPLOADS: \$\{PLUGIN_ENABLE_UPLOADS:-true\}$", compose, re.MULTILINE
    )


def test_the_warning_says_what_it_means() -> None:
    warning: Any = plugins_endpoint.UNSIGNED_PLUGIN_WARNING
    assert warning.startswith("Unsigned plugin:")
    assert "signature" in warning and "trust" in warning


@pytest.mark.parametrize(
    ("name", "default"),
    [
        ("PLUGIN_ENABLE_DIRECT_URL_INSTALLS", "false"),
        ("PLUGIN_ALLOWED_DOMAINS", ""),
        ("PLUGIN_ALLOW_RUNTIME_PYTHON_DEPS", "false"),
    ],
)
def test_compose_passes_the_other_plugin_install_settings(name: str, default: str) -> None:
    """SORT row 173: the docs name them as settings, but the shipped compose file never
    passed them to the containers, so setting them in the env file did nothing. Passed
    with the code's own defaults (off, none, off)."""
    from app.core.config import Settings

    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(rf"^  {name}: \$\{{{name}:-{default}\}}$", compose, re.MULTILINE), name
    if name in Settings.model_fields:
        assert str(Settings.model_fields[name].default).lower() == default


# ── 12-18 review (Medium, blocker) ──


def _from_url(url: str = "https://plugins.example.com/demo.zip") -> Any:
    return plugins_endpoint.PluginInstallFromUrl(url=url)


@pytest.fixture
def url_installs_on(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_DIRECT_URL_INSTALLS", True)
    monkeypatch.setattr(plugins_endpoint, "PLUGIN_ALLOWED_DOMAINS", ["plugins.example.com"])
    monkeypatch.setattr(plugins_endpoint, "_download_plugin_archive", AsyncMock(return_value=b"z"))


async def test_uploads_turned_off_refuse_a_url_install_too(installed, url_installs_on, monkeypatch):
    """With uploads off and URL installs on, an unsigned URL install still went in."""
    monkeypatch.setattr(plugins_endpoint.settings, "PLUGIN_ENABLE_UPLOADS", False)

    with pytest.raises(HTTPException) as refused:
        await plugins_endpoint.install_plugin_from_url(
            _from_url(), SimpleNamespace(app=None), _super_admin(), _session()
        )

    assert refused.value.status_code == 403
    assert "PLUGIN_ENABLE_UPLOADS=false" in str(refused.value.detail)
    plugins_endpoint._download_plugin_archive.assert_not_awaited()
    installed.loader.install_plugin.assert_not_awaited()


@pytest.mark.parametrize("route", ["upload", "url", "upgrade"])
async def test_an_install_whose_start_fails_is_still_recorded_unsigned(
    installed, url_installs_on, caplog, monkeypatch, route
) -> None:
    """The loader commits the install before the start; an on_start that raised left
    the unsigned plugin installed with no audit row and no warning."""
    order: list[str] = []
    session = _session()
    session.commit = AsyncMock(side_effect=lambda: order.append("commit"))
    installed.audit.side_effect = lambda *_a, **_k: order.append("audit")
    installed.lifecycle.side_effect = lambda *_a, **_k: order.append("audit")

    async def _start_fails(*_a: Any, **_k: Any) -> None:
        order.append("start")
        raise RuntimeError("on_start failed")

    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", _start_fails)

    caplog.set_level("WARNING", logger=plugins_endpoint.logger.name)
    with pytest.raises(HTTPException) as failed:
        if route == "upload":
            await plugins_endpoint.install_plugin(
                SimpleNamespace(app=None), _super_admin(), session, file=MagicMock()
            )
        elif route == "url":
            await plugins_endpoint.install_plugin_from_url(
                _from_url(), SimpleNamespace(app=None), _super_admin(), session
            )
        else:
            await plugins_endpoint.upgrade_plugin(
                "demo-plugin", SimpleNamespace(app=None), _super_admin(), session, file=MagicMock()
            )

    assert failed.value.status_code == 500
    assert order == ["audit", "commit", "start"]
    assert "installed unsigned" in caplog.text


async def test_a_url_install_audits_its_address_without_its_login_or_query(
    installed, url_installs_on
) -> None:
    await plugins_endpoint.install_plugin_from_url(
        _from_url("https://user:pw@plugins.example.com/demo.zip?token=abc&sig=xyz"),
        SimpleNamespace(app=None),
        _super_admin(),
        _session(),
    )

    source = installed.audit.await_args.kwargs["source"]
    assert source == "url:https://plugins.example.com/demo.zip"


@pytest.mark.parametrize("route", ["upload", "url", "upgrade"])
async def test_an_install_disabled_before_its_start_is_left_stopped(
    installed, url_installs_on, caplog, monkeypatch, route
) -> None:
    """12-18 recheck (Medium): a global disable made while the install waited on its
    audit row stopped the plugin, which the install then started anyway."""
    start = AsyncMock()
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", start)
    monkeypatch.setattr(
        plugins_endpoint, "_plugin_state", AsyncMock(return_value=(False, "disabled"))
    )

    caplog.set_level("WARNING", logger=plugins_endpoint.logger.name)
    reply = await _install_by(route)

    start.assert_not_awaited()
    assert "disabled before it started" in caplog.text
    # (Low): the reply said installed and active.
    assert (reply.is_active, reply.status) == (False, "disabled")


async def _install_by(route: str) -> Any:
    if route == "upload":
        return await plugins_endpoint.install_plugin(
            SimpleNamespace(app=None), _super_admin(), _session(), file=MagicMock()
        )
    if route == "url":
        return await plugins_endpoint.install_plugin_from_url(
            _from_url(), SimpleNamespace(app=None), _super_admin(), _session()
        )
    return await plugins_endpoint.upgrade_plugin(
        "demo-plugin", SimpleNamespace(app=None), _super_admin(), _session(), file=MagicMock()
    )


@pytest.mark.parametrize("route", ["upload", "url", "upgrade"])
async def test_a_disable_committed_while_the_plugin_started_stops_it_again(
    installed, url_installs_on, caplog, monkeypatch, route
) -> None:
    """(High)the start held the plugin's lifecycle lock, which the loader
    takes again while it loads and which an on_start hook held while it ran. It runs
    outside the lock; a disable that came while it ran is read after it."""
    lock = installed.loader.lifecycle_lock("demo-plugin")
    held: list[bool] = []

    async def _start(*_a: Any, **_k: Any) -> None:
        held.append(lock.locked())

    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", _start)
    monkeypatch.setattr(
        plugins_endpoint,
        "_plugin_state",
        AsyncMock(side_effect=[(True, "installed"), (False, "disabled")]),
    )

    caplog.set_level("WARNING", logger=plugins_endpoint.logger.name)
    reply = await _install_by(route)

    assert held == [False]
    installed.loader.detach_everywhere.assert_called_once_with("demo-plugin")
    assert "disabled while it started" in caplog.text
    assert (reply.is_active, reply.status) == (False, "disabled")


async def test_a_plugin_still_installed_after_its_start_keeps_running(installed) -> None:
    reply = await _install_by("upload")

    installed.loader.detach_everywhere.assert_not_called()
    assert not hasattr(reply, "status")


async def test_the_read_after_the_start_waits_for_an_enable_under_way(
    installed, monkeypatch
) -> None:
    """(security, Medium)read and stopped apart from the lifecycle lock, an
    enable committed between the read and the stop was stopped while its reply said
    active. The read now waits for the enable, which commits under the lock."""
    lock = installed.loader.lifecycle_lock("demo-plugin")
    current = {"state": (True, "installed")}
    started = asyncio.Event()

    async def _state(*_a: Any) -> tuple[bool, str]:
        return current["state"]

    async def _start(*_a: Any, **_k: Any) -> None:
        current["state"] = (False, "disabled")  # a disable committed while it started
        started.set()

    monkeypatch.setattr(plugins_endpoint, "_plugin_state", _state)
    monkeypatch.setattr(plugins_endpoint, "_start_plugin_everywhere", _start)
    await lock.acquire()  # an enable under way
    install = asyncio.create_task(_install_by("upload"))
    await started.wait()
    await asyncio.sleep(0)
    current["state"] = (True, "installed")  # the enable commits under its lock
    lock.release()

    await install
    installed.loader.detach_everywhere.assert_not_called()


async def test_a_start_a_disable_overtook_is_left_stopped(monkeypatch, caplog) -> None:
    from app.plugins.loader import PluginStartSuperseded

    loader = SimpleNamespace(
        get_loaded=lambda: {"demo-plugin": object()},
        start_for_org=AsyncMock(side_effect=PluginStartSuperseded("stopped while it started")),
    )
    monkeypatch.setattr(plugins_endpoint, "plugin_loader", loader)
    caplog.set_level("INFO", logger=plugins_endpoint.logger.name)

    await plugins_endpoint._start_plugin_for_org("demo-plugin", uuid4(), MagicMock())

    assert "while it started; left stopped" in caplog.text


@pytest.mark.parametrize("route", ["upload", "url", "upgrade"])
async def test_the_stop_after_an_overtaken_start_runs_after_the_lock_and_the_read(
    installed, url_installs_on, monkeypatch, route
) -> None:
    """SORT F5 and F37: the stop of a plugin a disable overtook while it started ran its
    on_stop hooks under the plugin's lifecycle lock (one that hung held every change of
    the plugin) and with the request's read still open (a pooled connection held for
    as long as the hooks ran). The runtimes are taken out under the lock; their on_stop
    runs after it, with the read's transaction ended."""
    lock = installed.loader.lifecycle_lock("demo-plugin")
    org_id, runtime = uuid4(), object()
    session = _session()
    commits_at_read: list[int] = []
    seen: list[tuple[bool, int]] = []

    async def _state(*_a: Any) -> tuple[bool, str]:
        commits_at_read.append(session.commit.await_count)
        return (True, "installed") if len(commits_at_read) == 1 else (False, "disabled")

    async def _stop_everywhere(*_a: Any, **_k: Any) -> None:
        seen.append((lock.locked(), session.commit.await_count))

    async def _finish(_plugin_id: str, organization_id: Any, stopped: Any) -> None:
        assert (organization_id, stopped) == (org_id, runtime)
        seen.append((lock.locked(), session.commit.await_count))

    installed.loader.stop_plugin_everywhere = _stop_everywhere
    installed.loader.detach_everywhere = MagicMock(return_value=[(org_id, runtime)])
    monkeypatch.setattr(plugins_endpoint, "_plugin_state", _state)
    monkeypatch.setattr(plugins_endpoint, "_finish_stop_apart", _finish, raising=False)

    if route == "upload":
        reply = await plugins_endpoint.install_plugin(
            SimpleNamespace(app=None), _super_admin(), session, file=MagicMock()
        )
    elif route == "url":
        reply = await plugins_endpoint.install_plugin_from_url(
            _from_url(), SimpleNamespace(app=None), _super_admin(), session
        )
    else:
        reply = await plugins_endpoint.upgrade_plugin(
            "demo-plugin", SimpleNamespace(app=None), _super_admin(), session, file=MagicMock()
        )

    assert (reply.is_active, reply.status) == (False, "disabled")
    assert len(seen) == 1
    held, commits_at_stop = seen[0]
    assert held is False
    assert commits_at_stop > commits_at_read[-1]
