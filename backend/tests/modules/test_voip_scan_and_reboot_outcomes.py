# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Scans and reboots do what was asked, and say what happened.

* Cancelling a queued scan revoked a task id no task had, and the scan ran (E196).
* The ARP scan used Windows' ``ping`` options and ``arp -a`` layout in a Linux image, so
  it always ended with no phones (E198).
* A bulk reboot was recorded as done when it was only queued, and a phone named twice was
  refused as another organization's (E206).
* An internal extension 1900 was refused as a premium-rate number (E200), and switching
  an extension off answered "updated" though the PBX was told nothing (E204).
* A scan told to onboard what it finds skipped every phone it could not onboard, or all of
  them without a template, and read completed (E444).
* A new ring group could get a queue's strategy and not three of its own (E442).
"""

from __future__ import annotations

import contextlib
import ipaddress
import sys
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.adapters.base import AdapterResult
from app.adapters.freepbx.adapter import FreePBXAdapter
from app.adapters.freepbx.exceptions import FreePBXError
from app.modules.voip import api as voip_api
from app.modules.voip import discovery, tasks
from app.modules.voip.models import DiscoveryScan
from app.modules.voip.provisioning import ProvisioningService
from app.modules.voip.schemas import (
    BulkOperationRequest,
    DiscoveryScanRequest,
    ExtensionUpdate,
    RingGroupCreate,
)
from app.modules.voip.service import VoIPError, VoIPService

ORG = uuid4()


def _user() -> Any:
    return SimpleNamespace(
        id=uuid4(),
        organization_id=ORG,
        is_site_limited=False,
        accessible_site_ids=None,
        has_permission=lambda _name: True,
    )


# ── E196: cancelling a scan that waits in the queue ──────────────────────────


async def test_a_scan_is_queued_under_the_id_cancelling_revokes(monkeypatch) -> None:
    scan = SimpleNamespace(id=uuid4(), site_id=uuid4())
    queued: list[dict[str, Any]] = []
    revoked: list[str] = []

    async def _create(_data: dict[str, Any]) -> Any:
        return scan

    async def _cancel(_scan_id: UUID) -> str:
        return "Scan cancelled successfully"

    def _send(args: Any = None, kwargs: Any = None, task_id: str | None = None, **_o: Any) -> None:
        # ``delay`` ends here too, without a task id: Celery then makes one up.
        queued.append({"args": args, "kwargs": kwargs, "task_id": task_id or str(uuid4())})

    service = SimpleNamespace(create_discovery_scan=_create, cancel_discovery_scan=_cancel)
    monkeypatch.setattr(voip_api, "_set_org", lambda svc, _user: svc)
    monkeypatch.setattr("app.core.site_access.assert_can_access_site", lambda *_a, **_k: None)
    monkeypatch.setattr("app.core.site_access.assert_site_write_for_request", lambda _s: None)
    monkeypatch.setattr(tasks.run_discovery_scan_task, "apply_async", _send)
    monkeypatch.setattr(
        "app.core.celery_app.celery_app.control.revoke",
        lambda task_id, **_k: revoked.append(task_id),
    )

    await voip_api.trigger_discovery_scan(
        DiscoveryScanRequest(site_id=scan.site_id, subnet="192.0.2.0/28"),
        _user(),
        service,  # type: ignore[arg-type]
        SimpleNamespace(),  # type: ignore[arg-type]
    )
    await voip_api.cancel_discovery_scan(scan.id, _user(), service)  # type: ignore[arg-type]

    ((sent),) = queued
    assert revoked == [sent["task_id"]] and sent["args"][0] == str(scan.id)


def _task_session(monkeypatch: pytest.MonkeyPatch, session: Any) -> None:
    @contextlib.asynccontextmanager
    async def _factory() -> Any:
        yield session

    monkeypatch.setattr("app.db.session.celery_session_factory", _factory)


def test_a_scan_cancelled_in_the_queue_does_not_run(monkeypatch) -> None:
    """E196: a worker that missed the revoke (it was restarted) still sees the scan's state."""
    scan = SimpleNamespace(
        status="cancelled", metadata_json={}, subnet="192.0.2.0/28", scan_type="full"
    )
    probed: list[str] = []

    async def _commit() -> None:
        return None

    async def _scan(_self: Any, _scan_id: UUID) -> Any:
        return scan

    async def _probe(**kwargs: Any) -> list[Any]:
        probed.append(kwargs["subnet"])
        return []

    _task_session(monkeypatch, SimpleNamespace(commit=_commit))
    monkeypatch.setattr(VoIPService, "get_discovery_scan", _scan)
    monkeypatch.setattr(discovery, "run_discovery_scan", _probe)

    result = tasks.run_discovery_scan_task.run(str(uuid4()))

    assert probed == [] and scan.status == "cancelled"
    assert result["status"] == "cancelled"


# ── E444: phones a scan was told to onboard ──────────────────────────────────


async def test_onboarding_what_a_scan_finds_needs_a_template(monkeypatch) -> None:
    monkeypatch.setattr(voip_api, "_set_org", lambda svc, _user: svc)
    with pytest.raises(HTTPException) as refused:
        await voip_api.trigger_discovery_scan(
            DiscoveryScanRequest(site_id=uuid4(), subnet="192.0.2.0/28", auto_onboard=True),
            _user(),
            SimpleNamespace(),  # type: ignore[arg-type]
            SimpleNamespace(),  # type: ignore[arg-type]
        )
    assert refused.value.status_code == 422 and "template" in refused.value.detail


@pytest.mark.parametrize(
    ("template", "onboarded", "failed", "said"),
    [
        (str(uuid4()), 1, 1, "1 phone(s) could not be onboarded"),
        (None, 0, 0, "No phone was onboarded: auto-onboarding needs a configuration template"),
    ],
)
def test_a_scan_says_which_phones_it_did_not_onboard(
    monkeypatch, template, onboarded, failed, said
) -> None:
    scan = DiscoveryScan(
        id=uuid4(),
        site_id=uuid4(),
        status="pending",
        scan_type="full",
        subnet="192.0.2.0/28",
        metadata_json={"auto_onboard": True, "config_template_id": template},
    )
    phones = [
        SimpleNamespace(id=uuid4(), lifecycle_state=state)
        for state in ("discovered", "discovered", "managed")
    ]
    found = [
        SimpleNamespace(
            ip_address=f"192.0.2.{n}",
            mac_address=None,
            vendor=None,
            model=None,
            firmware_version=None,
            discovery_methods=["arp"],
            sip_registered=False,
            sip_account=None,
            sip_registrar=None,
            authenticated=False,
            raw_data={},
        )
        for n in (5, 6, 7)
    ]
    waiting = iter(phones)

    async def _nothing(*_a: Any, **_k: Any) -> None:
        return None

    async def _scan(_self: Any, _scan_id: UUID) -> Any:
        return scan

    async def _found(**_kwargs: Any) -> list[Any]:
        return found

    async def _upsert(_self: Any, **_kwargs: Any) -> tuple[Any, bool]:
        return next(waiting), True

    async def _onboard(_self: Any, phone_id: UUID, config_template_id: UUID) -> None:
        if phone_id != phones[0].id:
            raise VoIPError("the template belongs to another site")

    _task_session(monkeypatch, SimpleNamespace(commit=_nothing, refresh=_nothing))
    monkeypatch.setattr(VoIPService, "get_discovery_scan", _scan)
    monkeypatch.setattr(VoIPService, "upsert_discovered_phone", _upsert)
    monkeypatch.setattr(VoIPService, "onboard_phone", _onboard)
    monkeypatch.setattr(discovery, "run_discovery_scan", _found)

    result = tasks.run_discovery_scan_task.run(str(scan.id))

    assert (result["status"], scan.status) == ("success", "completed")
    assert (result["onboarded"], result["onboard_failed"]) == (onboarded, failed)
    progress = scan.metadata_json["progress"]
    assert (progress["onboarded"], progress["onboard_failed"]) == (onboarded, failed)
    assert said in progress["message"] and scan.error_message == said


# ── E442: a ring group's strategies ──────────────────────────────────────────


@pytest.mark.parametrize("name", ["firstavailable", "hunt-prim", "memoryhunt-prim", "ringall"])
def test_a_ring_group_takes_freepbx_own_strategies(name: str) -> None:
    group = RingGroupCreate(pbx_id=uuid4(), group_number="600", name="x", ring_strategy=name)
    assert group.ring_strategy == name


def test_the_short_name_the_page_sends_is_freepbx_own() -> None:
    """E442: the page's form still sends ``firstavail``, and was refused."""
    group = RingGroupCreate(
        pbx_id=uuid4(), group_number="600", name="x", ring_strategy="firstavail"
    )
    assert group.ring_strategy == "firstavailable"


@pytest.mark.parametrize("name", ["rrmemory", "rrordered"])
def test_a_ring_group_refuses_a_strategy_freepbx_does_not_have(name: str) -> None:
    with pytest.raises(ValidationError):
        RingGroupCreate(pbx_id=uuid4(), group_number="600", name="x", ring_strategy=name)


# ── E198: the ARP scan ───────────────────────────────────────────────────────

LINUX_TABLE = """\
IP address       HW type     Flags       HW address            Mask     Device
192.0.2.5        0x1         0x2         00:0b:82:11:22:33     *        eth0
192.0.2.6        0x1         0x0         00:00:00:00:00:00     *        eth0
192.0.2.7        0x1         0x2         52:54:00:11:22:33     *        eth0
198.51.100.5     0x1         0x2         00:0b:82:44:55:66     *        eth0
"""
WINDOWS_TABLE = b"  192.0.2.5             00-0b-82-11-22-33     dynamic\r\n"


@pytest.mark.parametrize(
    ("windows", "options"),
    [(False, ("-c", "1", "-W", "1")), (True, ("-n", "1", "-w", "500"))],
)
async def test_the_arp_scan_speaks_the_systems_own_language(
    monkeypatch, tmp_path, windows, options
) -> None:
    table = tmp_path / "arp"
    table.write_text(LINUX_TABLE, encoding="utf-8")
    pings: list[tuple[str, ...]] = []

    async def _wait() -> int:
        return 0

    async def _communicate() -> tuple[bytes, bytes]:
        return (WINDOWS_TABLE if windows else b"? (192.0.2.5) at 00:0b:82:11:22:33 on eth0\n"), b""

    async def _exec(program: str, *args: str, **_kwargs: Any) -> Any:
        if program == "ping":
            pings.append(args)
        return SimpleNamespace(wait=_wait, communicate=_communicate)

    monkeypatch.setattr(discovery, "_ON_WINDOWS", windows, raising=False)
    monkeypatch.setattr(discovery, "_PROC_NET_ARP", table, raising=False)
    _on_networks(monkeypatch, tmp_path, "192.0.2.0/24")
    monkeypatch.setattr(discovery.asyncio, "create_subprocess_exec", _exec)

    found = await discovery.arp_scan_subnet("192.0.2.0/29")

    assert [(p.ip_address, p.vendor) for p in found] == [("192.0.2.5", "grandstream")]
    assert pings and {p[:-1] for p in pings} == {options}


def _on_networks(monkeypatch, tmp_path, *networks: str) -> None:
    """This machine is on these networks, with a default route through a gateway."""

    def _hex(address: Any) -> str:
        return f"{int.from_bytes(address.packed, sys.byteorder):08X}"

    rows = ["Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT"]
    rows.append("eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0")
    rows.append("eth0\t006433C6\t010200C0\t0003\t0\t0\t0\t00FFFFFF\t0\t0\t0")  # via a gateway
    for network in map(ipaddress.ip_network, networks):
        rows.append(
            f"eth0\t{_hex(network.network_address)}\t00000000\t0001\t0\t0\t0\t"
            f"{_hex(network.netmask)}\t0\t0\t0"
        )
    table = tmp_path / "route"
    table.write_text("\n".join(rows) + "\n", encoding="utf-8")
    monkeypatch.setattr(discovery, "_PROC_NET_ROUTE", table, raising=False)


@pytest.fixture
def probed(monkeypatch: pytest.MonkeyPatch, tmp_path) -> dict[str, list[str]]:
    """A scan of 192.0.2.0/28: what it pinged and probed. 192.0.2.5 is a Grandstream phone
    in the ARP table, 192.0.2.6 a phone of another maker with a web page."""
    seen: dict[str, list[str]] = {"ping": [], "http": [], "sip": []}
    table = tmp_path / "arp"
    table.write_text(LINUX_TABLE, encoding="utf-8")

    async def _done() -> int:
        return 0

    async def _exec(_program: str, *args: str, **_kwargs: Any) -> Any:
        seen["ping"].append(args[-1])
        return SimpleNamespace(wait=_done)

    async def _http(ip: str, *_a: Any, **_k: Any) -> Any:
        seen["http"].append(ip)
        if ip == "192.0.2.6":
            return discovery.DiscoveredPhone(ip_address=ip, discovery_methods=["http_probe"])
        return None

    async def _sip(ip: str, *_a: Any, **_k: Any) -> None:
        seen["sip"].append(ip)

    monkeypatch.setattr(discovery, "_ON_WINDOWS", False)
    monkeypatch.setattr(discovery, "_PROC_NET_ARP", table)
    monkeypatch.setattr(discovery.asyncio, "create_subprocess_exec", _exec)
    monkeypatch.setattr(discovery, "http_probe_host", _http)
    monkeypatch.setattr(discovery, "sip_probe_host", _sip)
    return seen


async def test_a_network_this_machine_is_not_on_is_not_pinged(
    monkeypatch, tmp_path, probed
) -> None:
    """E198: in the shipped stack the worker is on Docker's network, so its ARP table never
    holds a phone, and pinging a /18 took 330 of the scan's 540 seconds."""
    _on_networks(monkeypatch, tmp_path, "172.18.0.0/16")
    phases: list[str] = []

    async def _progress(phase: str, _detail: dict[str, Any]) -> None:
        phases.append(phase)

    await discovery.run_discovery_scan("192.0.2.0/28", on_progress=_progress)

    assert probed["ping"] == [] and len(probed["http"]) == 14
    assert "arp_skipped" in phases and "arp_start" not in phases


async def test_only_the_part_on_its_own_network_is_pinged(monkeypatch, tmp_path, probed) -> None:
    """E198: an address behind a router is never in the ARP table."""
    _on_networks(monkeypatch, tmp_path, "192.0.2.0/29")
    await discovery.arp_scan_subnet("192.0.2.0/28")
    assert sorted(probed["ping"]) == [f"192.0.2.{n}" for n in range(1, 8)]


async def test_a_full_scan_probes_every_host(monkeypatch, tmp_path, probed) -> None:
    """E198: once ARP found a phone, only the addresses of makers it knows were probed, and
    the phones of every other maker were missing."""
    _on_networks(monkeypatch, tmp_path, "192.0.2.0/24")

    found = await discovery.run_discovery_scan("192.0.2.0/28")

    assert len(probed["ping"]) == 14 and len(probed["http"]) == 14
    assert {p.ip_address for p in found} == {"192.0.2.5", "192.0.2.6"}


# ── E191: the task that writes many files ────────────────────────────────────


def test_the_provisioning_task_reads_the_passwords_too(monkeypatch) -> None:
    """E191: it wrote every file without the phone's SIP password."""
    asked: list[dict[str, Any]] = []

    async def _bulk(_self: Any, **kwargs: Any) -> dict[str, Any]:
        asked.append(kwargs)
        return {"total": 1, "generated": 1, "errors": 0}

    async def _commit() -> None:
        return None

    _task_session(monkeypatch, SimpleNamespace(commit=_commit))
    monkeypatch.setattr(ProvisioningService, "bulk_generate_configs", _bulk)

    assert tasks.generate_provisioning_files.run(site_id=str(uuid4()))["generated"] == 1
    assert asked[0]["open_window"] is True


# ── E206: bulk reboot ────────────────────────────────────────────────────────


@pytest.fixture
def events(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []

    async def _record(action: str, **fields: Any) -> None:
        seen.append({"action": action, **fields})

    monkeypatch.setattr("app.modules.voip.events.record_phone_action", _record)
    return seen


async def test_a_queued_reboot_is_not_recorded_as_done(monkeypatch, events) -> None:
    phone, site = uuid4(), uuid4()
    queued: list[str] = []

    async def _execute(_query: Any) -> Any:
        return SimpleNamespace(all=lambda: [SimpleNamespace(id=phone, site_id=site)])

    monkeypatch.setattr(voip_api, "_set_org", lambda svc, _user: svc)
    monkeypatch.setattr("app.core.site_access.assert_site_write_for_request", lambda _s: None)
    monkeypatch.setattr(tasks.reboot_phone, "delay", queued.append)

    reply = await voip_api.bulk_reboot_phones(
        BulkOperationRequest(phone_ids=[phone, phone]),  # named twice: still one phone
        _user(),
        VoIPService(SimpleNamespace(), organization_id=ORG),
        SimpleNamespace(execute=_execute),  # type: ignore[arg-type]
        confirm=True,
    )

    assert queued == [str(phone)]
    assert (reply["total"], reply["succeeded"], reply["failed"]) == (1, 1, 0)
    assert events == []


@pytest.mark.parametrize(
    ("answer", "outcome", "error"),
    [
        (AdapterResult.ok(message="rebooting"), "ok", None),
        (AdapterResult.fail(error="no", error_code="READ_ONLY"), "failed", "READ_ONLY"),
        (ConnectionError("no route"), "failed", "ConnectionError"),
    ],
)
def test_the_reboot_task_records_what_the_phone_did(
    monkeypatch, events, answer, outcome, error
) -> None:
    phone_id = uuid4()

    async def _execute(_query: Any) -> Any:
        return SimpleNamespace(scalar_one_or_none=lambda: ORG)

    async def _phone(_self: Any, _phone_id: UUID) -> Any:
        return SimpleNamespace(
            id=phone_id,
            ip_address="192.0.2.30",
            mac_address="aa:bb:cc:dd:ee:30",
            site_id=uuid4(),
            vendor="grandstream",
        )

    async def _audited(*_a: Any, **_k: Any) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    _task_session(monkeypatch, SimpleNamespace(execute=_execute))
    monkeypatch.setattr(VoIPService, "get_phone", _phone)
    monkeypatch.setattr(tasks, "_phone_creds", lambda _phone: ("admin", "pw"))
    monkeypatch.setattr(tasks, "_phone_adapter", lambda *_a: SimpleNamespace())
    monkeypatch.setattr("app.services.device_writes.audited_device_action", _audited)

    tasks.reboot_phone.run(str(phone_id))

    ((event),) = events
    assert (event["action"], event["outcome"]) == ("reboot", outcome)
    assert (event["phone_id"], event["organization_id"]) == (str(phone_id), ORG)
    assert (error or "") in str(event.get("error") or "")


# ── E200 and E204: extensions ────────────────────────────────────────────────


def _pbx(**kwargs: Any) -> FreePBXAdapter:
    return FreePBXAdapter(host="10.0.0.20", username="admin", password="x", **kwargs)


@pytest.mark.parametrize("extension", ["1900", "1976", "19005", "197612"])
def test_an_internal_extension_is_not_a_premium_number(extension: str) -> None:
    """E200: click-to-call and transfer to extension 1900 were refused."""
    _pbx()._check_destination_safe(extension)


@pytest.mark.parametrize(
    "number", ["19005551234", "1900555", "+1900", "19765551234", "0012", "011"]
)
def test_a_premium_or_international_number_is_still_refused(number: str) -> None:
    """E200: the block stays for every number that leaves the PBX."""
    with pytest.raises(FreePBXError, match="premium-rate"):
        _pbx()._check_destination_safe(number)


def test_switching_an_extension_off_is_refused() -> None:
    """E204: FreePBX was sent nothing, the row said "off" and the reply "updated". The API
    now answers 422 with the reason; an extension marked off before can be set right."""
    with pytest.raises(ValidationError, match="cannot switch an extension off"):
        ExtensionUpdate(is_active=False)
    assert ExtensionUpdate(is_active=True).is_active is True
    assert ExtensionUpdate(display_name="Lobby").is_active is None
