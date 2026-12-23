"""Omada 6.3, 6.2 and 5.15 give the WLAN groups in one piece: ``{data, maxSsids2G, ...}``
without a row count or a page number (recorded; the SSIDs of a group are paged). Refused as
part of a list, no SSID was read any more: none was imported, and the backup of the access
points' settings failed."""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install
from tests.adapters.omada.test_ssids_on_6_3 import GROUP, SSIDS, WLANS, FakeSsidController


class _Controller(FakeSsidController):
    """``groups`` and ``list`` replace the answers of the two lists when set."""

    def __init__(self) -> None:
        super().__init__()
        self.ssids = {"ssid-a": {"id": "ssid-a", "name": "office"}}
        self.groups: dict[str, Any] | None = None
        self.list: dict[str, Any] | None = None

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == WLANS and self.groups is not None:
            return _ok(self.groups)
        if path == SSIDS and self.list is not None:
            return _ok(self.list)
        return super().route(path, params)


@pytest.fixture
def controller(monkeypatch: pytest.MonkeyPatch) -> _Controller:
    fake = _Controller()
    _install(monkeypatch, fake)  # type: ignore[arg-type]
    return fake


async def test_the_ssids_are_read(controller: _Controller) -> None:
    assert [s["name"] for s in await (await _adapter()).get_ssids()] == ["office"]


async def test_a_counted_list_of_groups_is_read_as_before(controller: _Controller) -> None:
    groups = [{"id": GROUP, "name": "Default"}]
    controller.groups = {"data": groups, "totalRows": 1, "currentPage": 1, "currentSize": 100}

    assert [s["name"] for s in await (await _adapter()).get_ssids()] == ["office"]


_ROWS = [{"id": f"wg-{n}", "name": f"group {n}"} for n in range(100)]


@pytest.mark.parametrize(
    "answer",
    [
        {"data": _ROWS},  # as long as the page asked for: more may follow
        {"data": _ROWS[:1], "currentPage": 1},  # a page, so a count has to be there
        {"data": _ROWS[:1], "currentSize": 1},
        {"data": _ROWS[:1], "totalRows": 2, "currentPage": 1},
        {"data": []},  # every site has a group: read as "no SSIDs", it removed them all
    ],
    ids=["a-full-page", "a-page-without-its-count", "a-page-size", "one-of-two", "none"],
)
async def test_part_of_the_groups_is_still_refused(
    controller: _Controller, answer: dict[str, Any]
) -> None:
    controller.groups = answer
    adapter = await _adapter()

    with pytest.raises(OmadaApiError):
        await adapter.get_ssids()


async def test_ssids_without_their_count_are_still_refused(controller: _Controller) -> None:
    """The controller pages this list, so an answer without the count may be a part."""
    controller.list = {"data": [{"id": "ssid-a", "name": "office"}]}
    adapter = await _adapter()

    with pytest.raises(OmadaApiError):
        await adapter.get_ssids()
