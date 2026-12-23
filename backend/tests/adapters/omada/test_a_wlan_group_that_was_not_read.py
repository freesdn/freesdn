# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An SSID list without one of its WLAN groups says so (review of the second round, 4).

The group's error was swallowed, so its SSIDs looked deleted and the sync removed their
records. The list is an error now, with the SSIDs of the groups that were read.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import select

from app.adapters.exceptions import AdapterError, AdapterPartialListError
from app.models.core import Controller, Organization, Site
from app.modules.network.models import WifiNetwork
from app.services import controller_sync
from app.services.adapter_factory import _lists_id
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
    _page,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install
from tests.adapters.omada.test_ssids_on_6_3 import GROUP, WLANS, FakeSsidController

_OTHER = "wg-fake-2"


class _TwoGroups(FakeSsidController):
    """``answer`` is what the second group's SSID list says instead of its SSID."""

    def __init__(self) -> None:
        super().__init__()
        self.ssids = {"ssid-a": {"id": "ssid-a", "name": "office"}}
        self.answer: httpx.Response | None = None
        self.none_served = False

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == WLANS:
            return _ok(_page([{"id": GROUP, "name": "A"}, {"id": _OTHER, "name": "B"}], params))
        if path == f"{WLANS}/{_OTHER}/ssids":
            return self.answer or _ok(_page([{"id": "ssid-b", "name": "guests"}], params))
        if self.none_served and path.endswith("/ssids"):
            return self.answer or _err(-1600, "Unsupported request path.")
        return super().route(path, params)


@pytest.fixture
def groups(monkeypatch: pytest.MonkeyPatch) -> _TwoGroups:
    controller = _TwoGroups()
    _install(monkeypatch, controller)  # type: ignore[arg-type]
    return controller


async def test_every_group_that_was_read_is_in_the_list(groups: _TwoGroups) -> None:
    adapter = await _adapter()

    assert [s["name"] for s in await adapter.get_ssids()] == ["office", "guests"]


async def test_a_group_that_was_not_read_makes_the_list_partial(groups: _TwoGroups) -> None:
    groups.answer = _err(-1, "General error.")
    adapter = await _adapter()

    with pytest.raises(AdapterError) as partial:
        await adapter.get_ssids()

    assert [s["name"] for s in getattr(partial.value, "rows", [])] == ["office"]


_NOT_SERVED = {
    "-1600": lambda: _err(-1600, "Unsupported request path."),
    "404": lambda: httpx.Response(404, text="Not Found"),
}


@pytest.fixture
async def sync(db_session: Any) -> Any:
    """Runs the SSID part of a controller's sync; the names of its SSID records then."""
    org = Organization(name="Groups", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="HQ", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    ctrl = Controller(
        name="omada", controller_type="omada", host="192.0.2.1", port=8043, site_id=site.id
    )
    db_session.add(ctrl)
    await db_session.flush()

    async def _run() -> set[str]:
        adapter = await _adapter()
        await controller_sync._sync_wifi_networks(db_session, adapter, ctrl, site.id)
        names = await db_session.scalars(
            select(WifiNetwork.ssid).where(
                WifiNetwork.controller_id == ctrl.id, WifiNetwork.deleted_at.is_(None)
            )
        )
        return set(names)

    return _run


@pytest.mark.parametrize("answer", _NOT_SERVED)
async def test_a_controller_that_serves_no_groups_ssids_keeps_its_records(
    groups: _TwoGroups, sync: Any, answer: str
) -> None:
    """Review of the third round, point 1: the groups were listed and every group's list
    was refused as an unknown path. That read as "it has no SSID", and the sync removed the
    record of every one."""
    assert await sync() == {"office", "guests"}

    groups.answer, groups.none_served = _NOT_SERVED[answer](), True

    assert await sync() == {"office", "guests"}


@pytest.mark.parametrize("answer", _NOT_SERVED)
async def test_a_group_that_is_not_served_removes_nothing_and_the_others_are_taken(
    groups: _TwoGroups, sync: Any, answer: str
) -> None:
    """Review of the third round, point 1: the older case, one group of two."""
    assert await sync() == {"office", "guests"}

    groups.answer = _NOT_SERVED[answer]()
    groups.ssids["ssid-c"] = {"id": "ssid-c", "name": "new"}
    groups.ssids["ssid-a"]["name"] = "renamed"

    assert await sync() == {"renamed", "guests", "new"}


async def test_an_access_points_settings_keep_the_ssids_that_were_read(
    groups: _TwoGroups, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review of the third round, point 1: as before for a group that is not served."""
    groups.answer = _NOT_SERVED["-1600"]()
    adapter = await _adapter()

    settings = await adapter._get_ap_config("AA-BB-CC-00-00-01")

    assert [s["name"] for s in settings["ssids"]] == ["office"]


async def test_only_a_read_that_failed_counts_as_one(groups: _TwoGroups) -> None:
    """A group that is not served can stay so for good; the error names it, and says whether
    anything else was missing."""
    adapter = await _adapter()
    groups.answer, groups.none_served = _NOT_SERVED["404"](), True
    with pytest.raises(AdapterPartialListError) as untold:
        await adapter.get_ssids()
    assert (untold.value.not_served, untold.value.read_failed) == (("A", "B"), False)

    probe = await adapter.run_compatibility_probe()
    assert probe["checks"]["ssids"] == {"ok": True}

    groups.answer, groups.none_served = _err(-1, "General error."), False
    with pytest.raises(AdapterPartialListError) as failed:
        await adapter.get_ssids()
    assert (failed.value.not_served, failed.value.read_failed) == ((), True)


async def test_a_name_in_a_group_that_was_read_is_not_used_twice(groups: _TwoGroups) -> None:
    """Review of the fourth round, point 7: one group's error dropped the check for the
    SSIDs of all of them, and the second "office" was sent."""
    groups.answer = _err(-1, "General error.")
    adapter = await _adapter()

    result = await adapter.create_ssid({"name": "Office", "security": 0})

    assert (result.success, result.error_code) == (False, "DUPLICATE_SSID")
    assert groups.sent == []


async def test_an_ssid_in_a_group_that_was_read_tells_the_site(groups: _TwoGroups) -> None:
    """Review of the fourth round, point 7: two of the controller's sites are one site here,
    and the SSID's own id says which. A write to it was refused, although it was listed."""
    groups.answer = _err(-1, "General error.")
    adapter = await _adapter()

    assert await _lists_id(adapter, "get_ssids", SITE, "ssid-a")
    assert not await _lists_id(adapter, "get_ssids", SITE, "ssid-b")
