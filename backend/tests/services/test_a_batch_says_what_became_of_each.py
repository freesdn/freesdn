# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E772: what became of each device of an Omada batch, and only devices of its own site.

The batch adoption went to ``cmd/devices/batch/adopt``, which neither 5.15.24.18 nor 6.3.0.111
has. Their ``cmd/devices/batchAdopt`` answers "Success." for the batch as a whole, also for a
device it does not know (lab 6.3.0.111, 2026-12-29), and says nothing of any device. FreeSDN
took the whole batch for adopted, or forgotten, and noted it on every device with one of the
MACs, in whatever site.

The service, the ledger, the client and the database are real; the controller is a stand-in
that answers as the lab one did.
"""

from __future__ import annotations

import copy
import json
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

import app.adapters.omada.client as client_mod
import app.core.runtime_flags as rf
from app.models.core import Controller, Organization, Site
from app.models.devices import Device
from app.models.staging import AdapterPendingChange
from app.services.adapter_omada_bulk import GatewayBulkService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    API,
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install

CMD = f"/sites/{SITE}/cmd/devices"
GONE = (-39013, "Deletion failed. This device does not exist.")
WAITS = {"status": 20, "statusCategory": 2}
ADOPTS = {"status": 22, "statusCategory": 2}
FAILED = {"status": 24, "statusCategory": 2}


def _dashed(mac: str) -> str:
    return mac.replace(":", "-")


class _Omada(FakeLanController):
    """``becomes``: what the list says of a device after the batch, one answer a read."""

    def __init__(self) -> None:
        super().__init__()
        self.listed: dict[str, dict[str, Any]] = {}
        self.becomes: dict[str, list[dict[str, Any]]] = {}
        self.silent: set[str] = set()
        self.says: dict[str, tuple[int, str]] = {}  # its error, for the command to a MAC
        self.list_fails = False
        self.more = 0  # devices that the controller counts after the last page
        self.sent: list[tuple[str, Any]] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path != f"/sites/{SITE}/devices":
            return super().route(path, params)
        if self.list_fails and self.sent:
            return _err(-1, "General error.")
        if self.sent:
            for mac, answers in self.becomes.items():
                self.listed[mac] |= answers.pop(0) if len(answers) > 1 else answers[0]
        rows = [copy.deepcopy(row) for row in self.listed.values()]
        if self.more:
            rows = [] if int(params.get("currentPage", 1)) > 1 else rows
            return _ok({"totalRows": len(self.listed) + self.more, "data": rows})
        return _ok(rows)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if not path.startswith((CMD, f"/sites/{SITE}/cmd/clients")):
            return super().write(method, path, body)
        self.sent.append((path.split("/cmd/")[1], body))
        if path == f"{CMD}/batchAdopt":
            return _ok(None) if set(body) == {"macs"} else _err(-1001, "Invalid parameters.")
        what, mac, *command = path.split("/cmd/")[1].split("/")
        if len(command) != 1:
            return _err(-1600, "Unsupported request path.")
        if mac in self.silent:
            raise httpx.ReadTimeout("no answer")
        if mac in self.says:
            return _err(*self.says[mac])
        if what == "devices" and mac not in self.listed:
            return _err(*GONE)
        if command == ["forget"]:
            del self.listed[mac]
        return _ok(None)


class _MovesAndSwitches(_Omada):
    """With the commands of E1615. ``move_ids``: a move is named in its answer; ``ends``: what
    its status says then, one answer a read."""

    move_ids = True
    copies = True

    def __init__(self) -> None:
        super().__init__()
        self.there: list[str] = []
        self.ends: dict[str, list[int]] = {}
        self.ssids = [{"id": "ssid-1", "name": "Office"}]
        self.sites = [{"id": SITE, "name": "A"}]
        self.templates = [{"id": "tpl-1", "name": "Branch"}]

    async def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.removeprefix(API)
        if request.method == "GET" or not path.startswith(("/migrate", "/sitetemplates")):
            return await super().handler(request)
        return self.write(request.method, path, json.loads(request.content or b"null"))

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        moved = path.removeprefix(f"/sites/{SITE}/devices/move/").removesuffix("/status")
        if moved in self.ends:
            state = self.ends[moved].pop(0) if len(self.ends[moved]) > 1 else self.ends[moved][0]
            return _ok({"moveSiteResult": [{"mac": moved, "moveSiteStatus": state}]})
        rows: dict[str, list[Any]] = {
            "/sites/site-b/devices": [{"mac": mac, "type": "ap"} for mac in self.there],
            f"/sites/{SITE}/setting/wlans": [{"id": "wlan-1"}],
            f"/sites/{SITE}/setting/wlans/wlan-1/ssids": self.ssids,
            "/sites": self.sites,
            "/sitetemplates": self.templates,
        }
        return _ok({"data": rows[path]}) if path in rows else super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path.endswith("/move"):
            self.sent.append((path.split("/cmd/")[1], body))
            [mac] = body["deviceMacs"]
            self.there += [] if self.move_ids else [mac]
            return _ok({"moveSiteId": mac} if self.move_ids else None)
        if path.startswith(("/migrate", "/sitetemplates", f"/sites/{SITE}/setting/wlans/")):
            self.sent.append((f"{method} {path}", body))
            if path == "/migrate/copySite":
                self.sites += [{"id": "site-new", "name": body["name"]}] if self.copies else []
                return _ok("site-new")
            if path == "/sitetemplates/tpl-1":
                self.templates.clear()
                return _ok(None)
            self.ssids[0] |= body or {}
            return _ok(None)
        return super().write(method, path, body)


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Two sites of one controller; ``mine`` are three devices in the first."""
    org = Organization(name="Batch", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    sites = [Site(name=n, slug=uuid4().hex, organization_id=org.id) for n in ("A", "B")]
    db_session.add_all(sites)
    await db_session.flush()
    ctrl = Controller(
        name="c", site_id=sites[0].id, controller_type="omada", host="192.0.2.1", port=443
    )
    ctrl.site_mappings = {SITE: str(sites[0].id), "site-b": str(sites[1].id)}
    db_session.add(ctrl)
    await db_session.commit()
    omada = _MovesAndSwitches()
    _install(monkeypatch, omada)  # type: ignore[arg-type]
    client = (await _adapter())._client
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(client_mod, "_ADOPTION_READ_WAITS", (0.0, 0.0, 0.0), raising=False)
    monkeypatch.setattr(GatewayBulkService, "_get_controller", AsyncMock(return_value=ctrl))
    monkeypatch.setattr(GatewayBulkService, "_get_client", AsyncMock(return_value=client))
    monkeypatch.setattr(GatewayBulkService, "_omada_site_of_change", AsyncMock(return_value=SITE))
    world = SimpleNamespace(db=db_session, org=org, a=sites[0], b=sites[1], ctrl=ctrl, omada=omada)
    world.mine = [await _device(world) for _ in range(3)]
    return world


async def _device(w: Any, site: Any = None, omada_site: str = SITE, **raw: Any) -> str:
    """A device that waits in the list of site A, and FreeSDN's record of it."""
    tail = uuid4().hex[:6].upper()
    mac = f"02:00:00:{tail[:2]}:{tail[2:4]}:{tail[4:]}"
    said = (WAITS | raw) if omada_site == SITE else raw
    w.db.add(
        Device(
            name=mac,
            site_id=(site or w.a).id,
            controller_id=w.ctrl.id,
            device_type="access_point",
            mac_address=mac,
            status="adopting",
            device_metadata={"_omada_site_id": omada_site, **said},
        )
    )
    await w.db.commit()
    if omada_site == SITE:
        w.omada.listed[_dashed(mac)] = {"mac": _dashed(mac), "type": "ap", **said}
    return mac


async def _batch(
    w: Any, feature: str, macs: list[str], operation: str = "create", **payload: Any
) -> tuple[str, str]:
    """The batch as the ledger has it: its status, and why it failed."""
    target = payload.pop("target", None)
    change: Any = SimpleNamespace(
        controller_id=w.ctrl.id,
        organization_id=w.org.id,
        site_id=w.a.id,
        feature=feature,
        operation=operation,
        payload={"macs": macs, **payload},
        target_id=target,
    )
    service = GatewayBulkService(w.db)
    try:
        await AdapterStagingService(w.db).apply_now(
            organization_id=w.org.id,
            controller_id=w.ctrl.id,
            site_id=w.a.id,
            feature=feature,
            operation=operation,
            target_id=target,
            payload=change.payload,
            perform=lambda: service.build_applier(change)(change),
            force=True,
            actor_id=None,
        )
    except Exception:  # noqa: BLE001 - the row has it
        pass
    row = (
        await w.db.scalars(
            select(AdapterPendingChange)
            .where(AdapterPendingChange.organization_id == w.org.id)
            .execution_options(populate_existing=True)
        )
    ).one()
    return row.status, row.failure_reason or ""


async def _adopted(w: Any, *macs: str) -> list[bool]:
    rows = await w.db.execute(select(Device.mac_address, Device.is_adopted))
    known = dict(rows.tuples().all())
    return [known[mac] for mac in macs]


async def test_a_batch_that_was_taken_is_applied(w: Any) -> None:
    """E772: every batch adoption was refused, as no controller has the path. The MACs go
    as the controller writes them."""
    w.omada.becomes = {_dashed(mac): [WAITS, ADOPTS] for mac in w.mine}

    status, why = await _batch(w, "bulk.device.adopt", w.mine)

    assert (status, why) == ("applied", "")
    assert w.omada.sent == [("devices/batchAdopt", {"macs": [_dashed(m) for m in w.mine]})]
    assert await _adopted(w, *w.mine) == [True, True, True]


async def test_only_the_devices_that_the_controller_took_are_adopted(w: Any) -> None:
    """E772: the controller answers "Success." for the batch and leaves devices out."""
    took, failed, waits = w.mine
    unknown = "02:00:00:FF:FF:01"
    w.omada.becomes = {_dashed(took): [ADOPTS], _dashed(failed): [FAILED]}

    status, why = await _batch(w, "bulk.device.adopt", [*w.mine, unknown])

    assert status == "reconciliation_required"
    assert "1 of 4 took the command" in why
    assert f"{failed}: The controller says that its adoption failed" in why
    assert f"{waits}: The controller still lists it as waiting" in why
    assert f"{unknown}: The controller does not list it in this site" in why
    assert took not in why
    assert await _adopted(w, *w.mine) == [True, False, False]


async def test_a_batch_that_nothing_came_of_failed(w: Any) -> None:
    """E772: "Success." for one device that the controller does not know."""
    status, why = await _batch(w, "bulk.device.adopt", ["02:00:00:FF:FF:01"])

    assert status == "failed"
    assert why.startswith("0 of 1 took the command")


async def test_a_batch_whose_list_cannot_be_read_is_not_a_success(w: Any) -> None:
    """E772: what became of the devices is not known then."""
    w.omada.list_fails = True

    status, why = await _batch(w, "bulk.device.adopt", w.mine)

    assert status == "reconciliation_required"
    assert "its device list could not be read" in why
    assert await _adopted(w, *w.mine) == [False, False, False]


async def test_a_device_after_the_part_that_is_read_is_not_a_refusal(w: Any) -> None:
    """Review of 2026-12-29: the list is read to a bound. An adoption that the controller made
    was answered as refused when the device came after it."""
    listed, later = w.mine[0], "02:00:00:FF:FF:01"
    w.omada.becomes = {_dashed(listed): [ADOPTS]}
    w.omada.more = 5000

    status, why = await _batch(w, "bulk.device.adopt", [listed, later])

    assert status == "reconciliation_required"
    assert "1 of 2 took the command" in why
    assert f"{later}: The controller took the request, but it lists more devices than" in why
    assert await _adopted(w, listed) == [True]


async def test_an_adoption_that_only_the_rest_of_the_list_could_show_is_not_known(
    w: Any,
) -> None:
    """Of one device: it was "failed", so FreeSDN said nothing had changed."""
    w.omada.more = 5000

    status, _why = await _batch(w, "bulk.device.adopt", ["02:00:00:FF:FF:01"])

    assert status == "reconciliation_required"


@pytest.mark.parametrize("feature", ["reboot", "adopt", "move_site"])
async def test_one_device_written_in_two_ways_is_one_device(w: Any, feature: str) -> None:
    """Review of 2026-12-29: ``aa:bb`` and ``AA-BB`` were sent as two, and it restarted twice."""
    mac = w.mine[0]
    w.omada.becomes = {_dashed(mac): [ADOPTS]}
    w.omada.listed[_dashed(mac)]["type"] = "ap"
    w.omada.ends = {_dashed(mac): [1]}
    more = {"target_site_id": "site-b"} if feature == "move_site" else {}

    status, why = await _batch(
        w, f"bulk.device.{feature}", [mac, _dashed(mac), mac.lower()], **more
    )

    assert (status, why) == ("applied", "")
    assert len(w.omada.sent) == 1


async def _all_adopted(w: Any) -> None:
    for device in await w.db.scalars(select(Device)):
        device.is_adopted, device.status = True, "online"
        device.device_metadata = {**device.device_metadata, "status": 14, "statusCategory": 1}
    await w.db.commit()


async def test_only_the_devices_that_were_forgotten_are_noted_so(w: Any) -> None:
    """E772: the batch went to the route of one device, with "batch" for its MAC."""
    await _all_adopted(w)
    first, lost, last = w.mine
    del w.omada.listed[_dashed(lost)]

    status, why = await _batch(w, "bulk.device.forget", w.mine)

    assert status == "reconciliation_required"
    assert "2 of 3 took the command" in why and f"Not {lost}: " in why
    assert "does not exist" in why
    assert await _adopted(w, first, lost, last) == [False, True, False]
    assert [path for path, _body in w.omada.sent] == [
        f"devices/{_dashed(mac)}/forget" for mac in w.mine
    ]


async def test_after_a_lost_answer_nothing_more_is_sent(w: Any) -> None:
    """E772: the device that did not answer may have been forgotten, the rest were not."""
    await _all_adopted(w)
    first, lost, last = w.mine
    w.omada.silent = {_dashed(lost)}

    status, why = await _batch(w, "bulk.device.forget", w.mine)

    assert status == "reconciliation_required"
    assert "1 of 3 took the command" in why
    assert f"{last}: The controller had stopped answering before its turn" in why
    assert await _adopted(w, first, lost, last) == [False, True, True]
    assert len(w.omada.sent) == 2


@pytest.mark.parametrize(
    ("feature", "path"),
    [
        ("bulk.device.reboot", "devices/{}/reboot"),
        ("bulk.device.locate", "devices/{}/locate"),
        ("bulk.client.block", "clients/{}/block"),
        ("bulk.client.unblock", "clients/{}/unblock"),
        ("bulk.client.kick", "clients/{}/reconnect"),
    ],
)
async def test_the_other_batches_go_to_each_one(w: Any, feature: str, path: str) -> None:
    """E772, E1615: no version has a batch of these, and each was refused as a whole."""
    status, why = await _batch(w, feature, w.mine)

    assert (status, why) == ("applied", "")
    body = {"locateEnable": True} if path.endswith("/locate") else None
    assert w.omada.sent == [(path.format(_dashed(mac)), body) for mac in w.mine]


NOT_THERE = [
    ("bulk.client.block", "This client does not exist."),
    ("bulk.client.unblock", "This client does not exist."),
    ("bulk.client.kick", "This client does not exist."),
    ("bulk.device.reboot", "This device does not exist."),
    ("bulk.device.forget", "Deletion failed. This device does not exist."),
    (
        "bulk.device.locate",
        "Failed to adopt this device because the device is not connected.",
    ),
]


@pytest.mark.parametrize(("feature", "sentence"), NOT_THERE)
async def test_what_the_controller_does_not_have_is_a_refusal(
    w: Any, feature: str, sentence: str
) -> None:
    """E1729: the controller says so with an error number that FreeSDN does not know, and
    the change was left to be reconciled (lab 6.3.0.111, 2026-12-29)."""
    mac = "02:00:00:FF:FF:01"
    w.omada.says = {_dashed(mac): (-39999, sentence)}

    status, why = await _batch(w, feature, [mac])

    assert status == "failed"
    assert why == f"0 of 1 took the command. Not {mac}: {sentence}"


@pytest.mark.parametrize(
    "sentence",
    [
        "Something went wrong.",
        "",
        "The command was sent. This client does not exist.",
        "This client does not exist in the list yet.",
        "This time range does not exist.",
    ],
)
async def test_an_unknown_error_without_such_a_sentence_stays_unknown(
    w: Any, sentence: str
) -> None:
    """The other side of E1729: only a whole sentence known to say no is read as one."""
    mac = w.mine[0]
    w.omada.says = {_dashed(mac): (-39999, sentence)}

    status, _why = await _batch(w, "bulk.client.block", [mac])

    assert status == "reconciliation_required"


async def test_one_that_is_not_there_does_not_hide_a_lost_answer(w: Any) -> None:
    gone, lost, _last = w.mine
    w.omada.says = {_dashed(gone): (-39999, "This client does not exist.")}
    w.omada.silent = {_dashed(lost)}

    status, why = await _batch(w, "bulk.client.block", [gone, lost])

    assert status == "reconciliation_required"
    assert f"{gone}: This client does not exist" in why


@pytest.mark.parametrize(
    "feature",
    [
        "bulk.device.adopt",
        "bulk.device.forget",
        "bulk.device.reboot",
        "bulk.device.locate",
        "bulk.device.move_site",
    ],
)
@pytest.mark.parametrize("where", ["another site", "another Omada site"])
async def test_a_device_of_another_site_is_refused_unsent(w: Any, feature: str, where: str) -> None:
    """E772, security review: whoever may write in site A named the MAC of a device in site
    B, and that one was noted as adopted, or forgotten. The answer does not say where it is."""
    if where == "another site":
        other = await _device(w, w.b, "site-b", status=14, statusCategory=1)
    else:
        other = await _device(w, w.a, "site-c", status=14, statusCategory=1)
    before = await _adopted(w, other, *w.mine)

    more = {"target_site_id": "site-b"} if feature == "bulk.device.move_site" else {}
    status, why = await _batch(w, feature, [w.mine[0], other], **more)

    assert status == "failed"
    assert why == f"{other}: not a device of this site. Nothing was sent."
    assert w.omada.sent == []
    assert await _adopted(w, other, *w.mine) == before


@pytest.mark.parametrize("named", [True, False], ids=["its status", "the other site's list"])
async def test_a_device_is_moved_by_its_kind_and_looked_after(w: Any, named: bool) -> None:
    """E1615: a move went to ``batch/moveSite``, which no controller has. The answer comes
    before the move is made."""
    w.omada.move_ids = named
    access_point, switch, gateway = (_dashed(mac) for mac in w.mine)
    w.omada.listed[switch]["type"], w.omada.listed[gateway]["type"] = "switch", "gateway"
    w.omada.ends = {mac: [0, 1] for mac in w.omada.listed}

    status, why = await _batch(w, "bulk.device.move_site", w.mine, target_site_id="site-b")

    assert (status, why) == ("applied", "")
    assert w.omada.sent == [
        (f"{kind}/move", {"deviceMacs": [mac], "site": "site-b"})
        for kind, mac in (("eaps", access_point), ("switches", switch), ("gateways", gateway))
    ]


async def test_a_move_says_what_became_of_each_device(w: Any) -> None:
    """E1615."""
    moved, failed, unfinished = w.mine
    unknown = "02:00:00:FF:FF:01"
    w.omada.ends = {_dashed(moved): [1], _dashed(failed): [2], _dashed(unfinished): [0]}

    status, why = await _batch(
        w, "bulk.device.move_site", [*w.mine, unknown], target_site_id="site-b"
    )

    assert status == "reconciliation_required"
    assert "1 of 4 took the command" in why
    assert f"{failed}: The controller says that the move failed" in why
    assert f"{unfinished}: The controller took the request, but does not say yet" in why
    assert f"{unknown}: The controller does not list it in this site" in why
    assert moved not in why
    assert len(w.omada.sent) == 3


async def test_moves_that_all_failed_changed_nothing(w: Any) -> None:
    """E1615."""
    w.omada.ends = {_dashed(mac): [2] for mac in w.mine}

    status, why = await _batch(w, "bulk.device.move_site", w.mine, target_site_id="site-b")

    assert status == "failed"
    assert why.startswith("0 of 3 took the command")


@pytest.mark.parametrize("has_switch", [True, False])
async def test_an_ssid_is_switched_where_the_controller_can(w: Any, has_switch: bool) -> None:
    """E1615: it went to ``ssids/batch/state``, which no controller has. One of today sets it
    per access point, and an SSID without ``enable`` was not to be reported as switched."""
    w.omada.ssids[0] |= {"enable": True} if has_switch else {}
    client = await GatewayBulkService(w.db)._get_client(w.ctrl)
    client._controller_version = "5.9.31" if has_switch else "6.3.0.111"

    status, why = await _batch(
        w, "bulk.ssid.set_state", [], ssid_ids=["ssid-1", "ssid-9"], enabled=False
    )

    sent = [body["enable"] for _path, body in w.omada.sent]
    if has_switch:
        assert (status, sent) == ("reconciliation_required", [False])
        assert "1 of 2 took the command. Not ssid-9: " in why
    else:
        assert (status, sent) == ("failed", [])
        assert "ssid-1: This controller does not turn an SSID on or off for the whole site" in why


async def test_a_site_is_copied_and_looked_for(w: Any) -> None:
    """E1615: ``cmd/clone`` answered -1600. ``migrate/copySite`` answers the new site's id
    (lab 6.3.0.111, 2026-12-29)."""
    assert await _batch(w, "site.clone", [], new_name="Branch 2") == ("applied", "")
    body = {"name": "Branch 2", "copiedSiteId": SITE}
    assert w.omada.sent == [("POST /migrate/copySite", body)]


async def test_a_site_that_is_not_listed_after_the_copy_is_not_a_success(w: Any) -> None:
    """E1615."""
    w.omada.copies = False

    status, _why = await _batch(w, "site.clone", [], new_name="Branch 2")

    assert status == "reconciliation_required"


async def test_the_site_templates_are_listed_and_deleted_where_they_are(w: Any) -> None:
    """E1615: ``setting/siteTemplates`` answered -1600."""
    listed = await GatewayBulkService(w.db).list_site_templates(w.ctrl.id, w.org.id, w.a.id)
    assert listed["items"] == [{"id": "tpl-1", "name": "Branch"}]

    done = await _batch(w, "site.template.delete", [], operation="delete", target="tpl-1")

    assert done == ("applied", "")
    assert w.omada.sent == [("DELETE /sitetemplates/tpl-1", None)]


async def test_a_template_that_the_controller_does_not_have_is_a_plain_refusal(w: Any) -> None:
    """E1729, lab 6.3.0.111: the answer to its delete says neither yes nor no, and the change
    was kept as one that may have been made."""
    status, why = await _batch(w, "site.template.delete", [], operation="delete", target="tpl-9")

    assert status == "failed"
    assert "has no such entry; nothing was changed" in why
    assert w.omada.sent == []


@pytest.mark.parametrize(
    ("feature", "payload", "why"),
    [
        ("bulk.device.factory_reset", {"macs": ["02:00:00:FF:FF:01"]}, "Forget the device"),
        ("site.template.export", {"name": "t"}, "cannot make a site template from a site"),
        ("site.template.apply", {"template_id": "tpl-1"}, "can only bind a site to it"),
        ("site.clone", {"new_name": "x", "copy_devices": True}, "never its devices"),
    ],
)
async def test_what_no_controller_can_do_is_refused(
    w: Any, feature: str, payload: dict[str, Any], why: str
) -> None:
    """E1615: they were staged, and applied to paths that no controller has. One that an
    earlier version staged is refused before anything is sent, too."""
    with pytest.raises(HTTPException) as refused:
        await GatewayBulkService(w.db).stage_change(
            feature=feature,
            operation="create",
            payload=payload,
            controller_id=w.ctrl.id,
            organization_id=w.org.id,
            site_id=w.a.id,
        )
    assert refused.value.status_code == 400
    assert why in refused.value.detail and "Nothing was staged" in refused.value.detail
    assert (await w.db.scalars(select(AdapterPendingChange))).all() == []

    status, said = await _batch(w, feature, payload.pop("macs", w.mine[:1]), **payload)
    assert status == "failed"
    assert why in said and "othing was sent" in said
    assert w.omada.sent == []


async def test_a_device_that_waits_in_every_site_is_adopted_where_its_record_is(w: Any) -> None:
    """E772: every site of the controller lists it, so the site it was read from is not its
    own yet (a rule may have moved its record)."""
    mac = await _device(w, w.a, "site-b", **WAITS)
    w.omada.listed[_dashed(mac)] = {"mac": _dashed(mac), "type": "ap", **ADOPTS}

    status, why = await _batch(w, "bulk.device.adopt", [mac])

    assert (status, why) == ("applied", "")
    assert await _adopted(w, mac) == [True]


async def test_a_waiting_device_of_another_site_is_not_taken_from_there(w: Any) -> None:
    """E772, security review: the controller would adopt it into this site."""
    other = await _device(w, w.b)

    status, why = await _batch(w, "bulk.device.adopt", [other])

    assert (status, w.omada.sent) == ("failed", [])
    assert "not a device of this site" in why
    assert await _adopted(w, other) == [False]


async def test_a_device_that_nobody_knows_yet_is_no_reason_to_refuse(w: Any) -> None:
    """E772: the controller may have found it a minute ago."""
    mac = "02:00:00:FF:FF:02"
    w.omada.listed[_dashed(mac)] = {"mac": _dashed(mac), "type": "ap", **ADOPTS}

    assert await _batch(w, "bulk.device.adopt", [mac]) == ("applied", "")


async def test_the_answer_of_a_refused_batch_is_an_error(w: Any) -> None:
    """E772: never a reply that reads as done."""
    change: Any = SimpleNamespace(
        controller_id=w.ctrl.id,
        organization_id=w.org.id,
        site_id=w.a.id,
        feature="bulk.device.forget",
        operation="create",
        payload={"macs": [await _device(w, w.b, "site-b", status=14)]},
        target_id=None,
    )
    with pytest.raises(HTTPException) as refused:
        await GatewayBulkService(w.db).build_applier(change)(change)
    assert refused.value.status_code == 404
