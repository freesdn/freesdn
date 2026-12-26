"""
The setup wizard's "Start device discovery after setup" (on by default).

Found on a fresh install (2026-12-10): ``/setup/complete`` accepted
``start_discovery`` and nothing read it, so a controller added in the wizard
showed no devices until its first scheduled sync. It now queues what the
controller page's Sync button queues.

And what the last step says of the sample data and the devices (E1529).
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.setup.schemas import SampleDataResponse, SetupCompleteRequest
from app.setup.service import SetupService


async def _controllers(db_session) -> dict[str, Controller]:
    org = Organization(
        id=uuid4(), name="First discovery", slug="first-discovery-" + uuid4().hex[:8]
    )
    db_session.add(org)
    await db_session.flush()
    site = Site(
        id=uuid4(),
        organization_id=org.id,
        name="Wizard site",
        slug="wizard-site-" + uuid4().hex[:8],
    )
    db_session.add(site)
    await db_session.flush()
    rows = {
        "opnsense": Controller(
            id=uuid4(),
            site_id=site.id,
            name="fw",
            controller_type="opnsense",
            host="10.250.0.11",
            port=443,
        ),
        "proxmox": Controller(
            id=uuid4(),
            site_id=site.id,
            name="pve",
            controller_type="proxmox",
            host="10.250.0.21",
            port=8006,
        ),
        "removed": Controller(
            id=uuid4(),
            site_id=site.id,
            name="gone",
            controller_type="opnsense",
            host="10.250.0.12",
            port=443,
            deleted_at=datetime.now(UTC),
        ),
        "no_sync": Controller(
            id=uuid4(),
            site_id=site.id,
            name="quiet",
            controller_type="opnsense",
            host="10.250.0.13",
            port=443,
            sync_enabled=False,
        ),
    }
    db_session.add_all(rows.values())
    await db_session.flush()
    return rows


def _record(monkeypatch) -> tuple[list[str], list[str]]:
    import app.tasks.discovery as discovery
    import app.tasks.sync as sync

    synced: list[str] = []
    modules: list[str] = []
    monkeypatch.setattr(discovery.discover_devices_for_controller, "delay", synced.append)
    monkeypatch.setattr(sync.sync_module_incremental, "delay", modules.append)
    return synced, modules


async def test_each_controller_the_wizard_added_gets_a_sync_now(db_session, monkeypatch):
    rows = await _controllers(db_session)
    synced, modules = _record(monkeypatch)

    queued = await SetupService(db_session)._start_first_discovery()

    assert str(rows["opnsense"].id) in synced
    assert str(rows["proxmox"].id) in synced
    assert str(rows["removed"].id) not in synced
    assert str(rows["no_sync"].id) not in synced
    assert queued == len(synced)
    assert modules == ["hypervisor"], "a Proxmox controller's nodes come from the hypervisor module"


async def test_a_broker_that_is_down_does_not_fail_setup(db_session, monkeypatch):
    await _controllers(db_session)
    import app.tasks.discovery as discovery

    def _down(*_a):
        raise ConnectionError("broker down")

    monkeypatch.setattr(discovery.discover_devices_for_controller, "delay", _down)

    assert await SetupService(db_session)._start_first_discovery() == 0


async def test_complete_setup_starts_discovery_only_when_asked(db_session, monkeypatch):
    calls: list[bool] = []

    async def _first_discovery(self) -> int:
        calls.append(True)
        return 0

    monkeypatch.setattr(SetupService, "_start_first_discovery", _first_discovery)

    off = await SetupService(db_session).complete_setup(SetupCompleteRequest(start_discovery=False))
    assert off.success and calls == []

    on = await SetupService(db_session).complete_setup(SetupCompleteRequest(start_discovery=True))
    assert on.success and calls == [True]


async def test_the_last_step_counts_the_devices(db_session):
    """E1529: always 0, also with the sample data's devices there."""

    async def _total() -> int:
        done = await SetupService(db_session).complete_setup(
            SetupCompleteRequest(start_discovery=False)
        )
        return done.summary.total_devices

    before = await _total()
    site_id = (await _controllers(db_session))["opnsense"].site_id
    db_session.add_all(
        Device(
            name=f"d{n}",
            site_id=site_id,
            device_type="switch",
            mac_address=f"02:00:5E:00:15:0{n}",
            deleted_at=datetime.now(UTC) if n == 3 else None,
        )
        for n in (1, 2, 3)
    )
    await db_session.commit()

    assert await _total() == before + 2


@pytest.mark.parametrize("installed", [True, False])
async def test_sample_data_that_failed_is_not_logged_as_installed(
    db_session, monkeypatch, caplog, installed: bool
):
    """E1529: the log said "installed" after a failure too. The reply has the error."""
    answer = SampleDataResponse(success=installed, error=None if installed else "no space left")

    async def _install(*_args) -> SampleDataResponse:
        return answer

    monkeypatch.setattr("app.setup.sample_data.install_sample_data", _install)
    asked = SetupCompleteRequest(
        install_sample_data=True, organization_id=uuid4(), site_id=uuid4(), start_discovery=False
    )
    with caplog.at_level("INFO", logger="app.setup.service"):
        done = await SetupService(db_session).complete_setup(asked)

    said = [r.getMessage() for r in caplog.records if "sample data" in r.getMessage()]
    assert said == [f"Setup wizard: sample data {'installed' if installed else 'not installed'}"]
    assert done.success and done.sample_data == answer
