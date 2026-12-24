# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A change on an Omada controller with several sites is made in a site somebody named.

An adapter that was told no site worked in the first one the controller lists. A page that
reads it shows another site at worst; a change was made in it: an adoption, an 802.1X
setting or a VLAN of a site nobody meant.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.adapters.omada import client as client_mod
from app.adapters.omada.adapter import OmadaAdapter
from tests.adapters.omada.test_dot1x_write_on_6_3 import SETTINGS
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_real_controller_semantics import _err, _ok, _page

MAC = "AA-BB-CC-00-00-01"


class FakeSites(FakeLanController):
    """A 6.3 controller with several sites, each with its devices; it takes every change."""

    def __init__(self) -> None:
        super().__init__()
        self.devices: dict[str, list[str]] = {"site-1": [], "site-2": []}
        #: What a site says of its devices: in use, or waiting to be adopted.
        self.status = {"status": 14, "statusCategory": 1}
        self.changed: list[tuple[str, str]] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == "/sites":
            return _ok(_page([{"siteId": site, "name": site} for site in self.devices], params))
        _, _, site, rest = path.split("/", 3)
        if rest == "devices":
            rows = [{"mac": mac, "type": "ap", "name": mac} for mac in self.devices[site]]
            return _ok([{**row, **self.status} for row in rows])
        if rest == "setting/dot1x":
            return _ok({**SETTINGS, "enable": True, "macFormat": int(site[-1])})
        if rest == "setting/hotspot":  # read before a change of it, which is sent whole
            return _ok({"enable": False})
        if rest == "setting/lan/networks":
            return _ok(_page([], params))
        return _err(-1600, "Unsupported request path.")

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.changed.append((method, path))
        return _ok(None)


@pytest.fixture
async def fake(monkeypatch: pytest.MonkeyPatch) -> Any:
    ctrl = FakeSites()

    def build(*, base_url: str, follow_redirects: bool, **_: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=base_url,
            transport=httpx.MockTransport(ctrl.handler),
            follow_redirects=follow_redirects,
        )

    monkeypatch.setattr(client_mod, "build_async_client", build)
    monkeypatch.setattr(client_mod, "_is_adapter_read_only", lambda: False)
    client_mod._UNSUPPORTED_ENDPOINTS.clear()
    yield ctrl
    client_mod._UNSUPPORTED_ENDPOINTS.clear()


async def _of_nobodys_site() -> OmadaAdapter:
    adapter = await _adapter()
    adapter._site_id = None
    return adapter


CHANGES = [
    pytest.param(lambda a: a.update_dot1x_config({"vlanAssign": True}), id="802.1X"),
    pytest.param(lambda a: a.block_client(MAC), id="block a client"),
    pytest.param(lambda a: a.update_hotspot_config({"enable": True}), id="hotspot"),
    pytest.param(lambda a: a.create_vlan(30, "cameras"), id="VLAN"),
]


@pytest.mark.parametrize("change", CHANGES)
async def test_nothing_is_changed_in_a_site_that_nobody_named(
    fake: FakeSites, change: Callable[[OmadaAdapter], Any]
) -> None:
    result = await change(await _of_nobodys_site())

    assert fake.changed == []
    assert (result.success, result.error_code) == (False, "NO_SITE")
    assert "site-mappings" in result.error
    assert "nothing was sent" in result.error


async def test_the_refusal_names_a_way_that_is_there(fake: FakeSites) -> None:
    """Review of the merged sync round, point 6: "set the site mapping" was the only advice.
    With two of the controller's sites mapped to its site here, or each of them to another
    one, the mapping was set and the change was still refused."""
    result = await (await _of_nobodys_site()).update_hotspot_config({"enable": True})

    assert "on the controller itself, in the site you want" in result.error
    assert "map exactly one of its sites" in result.error


async def test_a_page_still_shows_the_first_site(fake: FakeSites) -> None:
    adapter = await _of_nobodys_site()

    shown = await adapter.get_dot1x_config()

    assert (shown["macFormat"], adapter.get_active_site_id()) == (1, "site-1")
    assert (await adapter.block_client(MAC)).error_code == "NO_SITE"
    assert fake.changed == []


@pytest.mark.parametrize("sites", [("site-1",), ("site-1", "site-2")])
async def test_a_named_or_only_site_is_changed(fake: FakeSites, sites: tuple[str, ...]) -> None:
    fake.devices = {site: [] for site in sites}
    adapter = await _of_nobodys_site()
    if len(sites) > 1:
        await adapter.get_dot1x_config()  # a read in the first one
        adapter.set_active_site(sites[-1])

    assert (await adapter.block_client(MAC)).success
    assert (await adapter.adopt_device(MAC)).success

    commands = f"/sites/{sites[-1]}/cmd"
    assert fake.changed == [
        ("POST", f"{commands}/clients/{MAC}/block"),
        ("POST", f"{commands}/devices/adopt"),
    ]


async def test_a_device_of_the_first_site_is_changed_after_a_read(fake: FakeSites) -> None:
    """It says itself which site it is in, also when that is the one a page was shown of. A
    setting of a site has no more of a name than before."""
    fake.devices["site-1"] = [MAC]
    adapter = await _of_nobodys_site()
    await adapter.get_dot1x_config()

    assert (await adapter.forget_device(MAC)).success
    assert (await adapter.update_dot1x_config({"vlanAssign": True})).error_code == "NO_SITE"

    assert fake.changed == [("POST", f"/sites/site-1/cmd/devices/{MAC}/forget")]


@pytest.mark.parametrize("listed_by", [["site-2"], ["site-1", "site-2"]])
async def test_a_waiting_device_is_adopted_where_it_is_listed(
    fake: FakeSites, listed_by: list[str]
) -> None:
    """Every site may list a device that waits. Then it was adopted into the first one. And
    listed by one it was refused, as if no site had it (review of the merged sync round,
    point 5)."""
    fake.status = {"status": 20, "statusCategory": 2}
    for site in listed_by:
        fake.devices[site] = [MAC]

    result = await (await _of_nobodys_site()).adopt_device(MAC)

    if len(listed_by) == 1:
        assert result.success
        assert fake.changed == [("POST", "/sites/site-2/cmd/devices/adopt")]
    else:
        assert (result.error_code, fake.changed) == ("NO_SITE", [])
