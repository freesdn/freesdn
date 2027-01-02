# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Discovery failure bookkeeping must not commit a partly failed inventory batch."""

import json
from unittest.mock import AsyncMock

import httpx
import pytest
from sqlalchemy import select, text, update

from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import UniFiAPIError, UniFiRateLimitError
from app.core.login_backoff import LOGIN_LIMIT_WORDS
from app.db.session import CelerySessionLocal
from app.models.core import Controller
from app.models.devices import Device
from app.tasks import discovery
from tests.tasks.test_discovery_tenant_device_authority import inventory as inventory
from tests.tasks.test_discovery_tenant_device_authority import seed_device, snapshot

MARKER = "owned-private-adapter-credential-diagnostic"


@pytest.mark.asyncio
async def test_failure_history_never_commits_partial_existing_device_update(inventory, monkeypatch):
    f = inventory
    await seed_device(f, f.controller, f.site)
    before = await snapshot(f)
    # After the devices, in the same transaction.
    monkeypatch.setattr(discovery, "_note_unlisted", AsyncMock(side_effect=RuntimeError(MARKER)))
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    assert await snapshot(f) == before
    f.events.assert_not_awaited()


@pytest.mark.asyncio
async def test_failure_history_never_commits_partial_new_device_insert(inventory, monkeypatch):
    f = inventory
    # After the devices, in the same transaction.
    monkeypatch.setattr(discovery, "_note_unlisted", AsyncMock(side_effect=RuntimeError(MARKER)))
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        assert await db.scalar(select(Device.id).where(Device.mac_address == f.mac)) is None
    f.events.assert_not_awaited()  # nobody is told of a device that is not there


@pytest.mark.asyncio
@pytest.mark.parametrize("boundary", ["return", "last_error", "history", "event", "log"])
async def test_failed_discovery_never_exposes_raw_adapter_diagnostic(
    inventory, monkeypatch, caplog, boundary
):
    f = inventory
    monkeypatch.setattr(
        discovery,
        "build_adapter_for_controller",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError(MARKER)),
    )
    event = AsyncMock()
    monkeypatch.setattr(discovery, "publish_controller_event", event)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        exposed = {
            "return": outcome,
            "last_error": controller.last_error,
            "history": controller.config.get("error_history"),
            "event": str(event.call_args_list),
            "log": caplog.text,
        }[boundary]
        assert MARKER not in json.dumps(exposed, default=str)


async def test_a_console_that_takes_no_more_logins_is_named(inventory, monkeypatch):
    """E1535: the page said to check the configuration, when the console only counts logins.
    None of the error's own text goes along."""
    f = inventory
    client = UniFiClient(
        host="192.0.2.35",
        username="admin",
        password="x",
        port=443,
        site="default",
        verify_ssl=False,
        is_unifi_os=True,
    )
    await client._client.aclose()
    client._client = httpx.AsyncClient(
        base_url=client.base_url,
        transport=httpx.MockTransport(lambda _request: httpx.Response(429, json={})),
    )
    with pytest.raises(UniFiAPIError) as limited:
        await client.login()

    def failed_adapter(*_args, **_kwargs):
        raise limited.value

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)
    event = AsyncMock()
    monkeypatch.setattr(discovery, "publish_controller_event", event)
    async with CelerySessionLocal() as db:
        before = (await db.get(Controller, f.controller)).status
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        shown = controller.last_error
        assert controller.status == before  # it says nothing about the connection (E1880)
    assert "sync.failed" not in str(event.call_args_list).lower().replace("_", ".")
    assert "allows only a few logins per minute" in shown
    assert "The credentials are not the cause" in shown
    assert "192.0.2.35" not in shown


@pytest.mark.parametrize("known", ["error", "unreachable"])
async def test_a_login_limit_leaves_a_known_error_in_place(inventory, monkeypatch, known):
    """The limit's words were stored over the reason, the next good check took them away,
    and "Error" stood there without one (E1885)."""
    f = inventory

    def failed_adapter(*_args, **_kwargs):
        raise UniFiRateLimitError(LOGIN_LIMIT_WORDS)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)
    async with CelerySessionLocal() as db:
        await db.execute(
            update(Controller)
            .where(Controller.id == f.controller)
            .values(status=known, last_error="The reason")
        )
        await db.commit()
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert LOGIN_LIMIT_WORDS in outcome["error"]
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        assert (controller.status, controller.last_error) == (known, "The reason")


@pytest.mark.asyncio
async def test_adapter_failure_after_reassignment_cannot_mark_new_tenant_controller(inventory):
    f = inventory

    async def change_authority_then_fail():
        async with CelerySessionLocal() as writer:
            await writer.execute(
                update(Controller)
                .where(Controller.id == f.controller)
                .values(site_id=f.foreign, last_error="Preserve new owner status")
            )
            await writer.commit()
        raise RuntimeError(MARKER)

    f.before_return = change_authority_then_fail
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        assert controller.last_error == "Preserve new owner status"


@pytest.mark.asyncio
async def test_successful_discovery_still_commits_inventory(inventory):
    f = inventory
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is True
    async with CelerySessionLocal() as db:
        row = await db.scalar(select(Device).where(Device.mac_address == f.mac))
        assert row is not None and row.name == f.devices[0].name


@pytest.mark.asyncio
async def test_failure_does_not_delete_previously_committed_inventory(inventory, monkeypatch):
    f = inventory
    await seed_device(f, f.controller, f.site)
    before = await snapshot(f)

    def failed_adapter(*_args, **_kwargs):
        raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    assert await snapshot(f) == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changed",
    [
        "controller-disabled",
        "controller-deleted",
        "site-disabled",
        "site-moved",
        "org-disabled",
        "org-deleted",
    ],
)
async def test_failed_adapter_rechecks_live_authority_before_recording_error(inventory, changed):
    from datetime import UTC, datetime

    from app.models.core import Organization, Site

    f = inventory
    async with CelerySessionLocal() as writer:
        await writer.execute(
            update(Controller)
            .where(Controller.id == f.controller)
            .values(last_error="Preserve current authority")
        )
        await writer.commit()

    async def change_authority_then_fail():
        async with CelerySessionLocal() as writer:
            model, identity, fields = {
                "controller-disabled": (Controller, f.controller, {"is_active": False}),
                "controller-deleted": (Controller, f.controller, {"deleted_at": datetime.now(UTC)}),
                "site-disabled": (Site, f.site, {"is_active": False}),
                "site-moved": (Site, f.site, {"organization_id": f.other}),
                "org-disabled": (Organization, f.org, {"is_active": False}),
                "org-deleted": (Organization, f.org, {"deleted_at": datetime.now(UTC)}),
            }[changed]
            await writer.execute(update(model).where(model.id == identity).values(**fields))
            await writer.commit()
        raise RuntimeError(MARKER)

    f.before_return = change_authority_then_fail
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        # Include a deliberately soft-deleted controller in this independent assertion.
        error = await db.scalar(
            select(Controller.last_error)
            .where(Controller.id == f.controller)
            .execution_options(include_deleted=True)
        )
        assert error == "Preserve current authority"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "history",
    [
        "invalid",
        {"error": MARKER},
        [None, MARKER],
        [{"timestamp": MARKER, "error": MARKER}],
        [{"timestamp": "2026-09-24T00:00:00+00:00", "error": MARKER, "extra": MARKER}],
    ],
)
async def test_failure_history_is_bounded_safe_and_tolerates_legacy_shapes(
    inventory, monkeypatch, history
):
    f = inventory
    async with CelerySessionLocal() as writer:
        await writer.execute(
            update(Controller)
            .where(Controller.id == f.controller)
            .values(config={"error_history": history, "preserve_setting": "owned"})
        )
        await writer.commit()

    def failed_adapter(*_args, **_kwargs):
        raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        assert controller.config["preserve_setting"] == "owned"
        assert MARKER not in json.dumps(controller.config)
        assert 1 <= len(controller.config["error_history"]) <= 10


@pytest.mark.asyncio
async def test_failure_event_outage_preserves_failed_outcome_without_raw_error(
    inventory, monkeypatch, caplog
):
    f = inventory

    def failed_adapter(*_args, **_kwargs):
        raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)

    async def event(kind, **_kwargs):
        if kind == discovery.EventType.CONTROLLER_SYNC_FAILED:
            raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "publish_controller_event", event)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    assert MARKER not in json.dumps(outcome) + caplog.text
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        assert controller.last_error and MARKER not in controller.last_error


@pytest.mark.asyncio
@pytest.mark.parametrize("existing", [False, True])
async def test_failed_database_statement_rolls_back_before_status_bookkeeping(
    inventory, monkeypatch, existing
):
    f = inventory

    # What a device of its own causes is left out alone. This statement is the run's.
    async def _refused(session, _controller):
        await session.execute(text("SELECT 1/0"))  # Real PostgreSQL rejection.

    monkeypatch.setattr(discovery, "_gateway_box_host", _refused)
    if existing:
        await seed_device(f, f.controller, f.site)
        before = await snapshot(f)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        assert controller.last_error and controller.status == "error"
        if not existing:
            assert await db.scalar(select(Device.id).where(Device.mac_address == f.mac)) is None
    if existing:
        assert await snapshot(f) == before


@pytest.mark.asyncio
async def test_late_event_failure_does_not_undo_already_committed_inventory(inventory, monkeypatch):
    f = inventory

    async def event(kind, **_kwargs):
        if kind == discovery.EventType.CONTROLLER_SYNC_COMPLETED:
            raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "publish_controller_event", event)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        row = await db.scalar(select(Device).where(Device.mac_address == f.mac))
        assert row is not None and row.name == f.devices[0].name


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ["controller", "site", "organization"])
async def test_error_record_holds_current_authority_until_commit(inventory, monkeypatch, target):
    from contextlib import asynccontextmanager

    from sqlalchemy.exc import DBAPIError

    from app.models.core import Organization, Site

    f = inventory
    observed = []

    def failed_adapter(*_args, **_kwargs):
        raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)

    @asynccontextmanager
    async def session():
        async with CelerySessionLocal() as db:
            commit = db.commit

            async def check_then_commit():
                model, identity = {
                    "controller": (Controller, f.controller),
                    "site": (Site, f.site),
                    "organization": (Organization, f.org),
                }[target]
                async with CelerySessionLocal() as writer:
                    await writer.execute(text("SET LOCAL lock_timeout = '100ms'"))
                    try:
                        await writer.execute(
                            update(model).where(model.id == identity).values(is_active=False)
                        )
                    except DBAPIError as exc:
                        observed.append(getattr(exc.orig, "sqlstate", None) == "55P03")
                    else:
                        observed.append(False)
                    await writer.rollback()
                await commit()

            db.commit = check_then_commit
            yield db

    monkeypatch.setattr(discovery, "AsyncSessionLocal", session)
    outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
    assert outcome["success"] is False
    assert observed == [True]


@pytest.mark.asyncio
async def test_a_failed_sync_is_recorded_while_devices_are_being_added(inventory, monkeypatch):
    """An import adds devices under an offline controller: the failing sync asked for the
    controller, its site and its organization alone, so it waited for the import, the
    import's next device for it, and the database ended them (review of 7f1e26290)."""
    import asyncio

    from app.services.site_contents import hold_live_site

    f = inventory

    def failed_adapter(*_args, **_kwargs):
        raise RuntimeError(MARKER)

    monkeypatch.setattr(discovery, "build_adapter_for_controller", failed_adapter)
    async with CelerySessionLocal() as adding:
        await hold_live_site(adding, f.site)
        adding.add(
            Device(name="New", device_type="switch", site_id=f.site, controller_id=f.controller)
        )
        await adding.flush()
        async with asyncio.timeout(10):
            outcome = await discovery._discover_devices_for_controller_impl(str(f.controller))
        await adding.rollback()
    assert outcome["success"] is False
    async with CelerySessionLocal() as db:
        controller = await db.get(Controller, f.controller)
        assert controller.status == "error" and controller.last_error == outcome["error"]
