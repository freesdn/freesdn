# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The advanced SSID, WLAN group and MAC filter writes send the whole object.

6.3 replaces a PATCHed object whole, and refuses a partial SSID PATCH (-1001, lab
6.3.0.111). ``update_ssid_advanced``, ``update_wlan_group_advanced`` and
``update_ssid_mac_filter`` sent only the changed fields: the SSID write (the
WPA-Enterprise path) was refused, and a group or filter write could reset what it left
out. They now merge the change onto the object read fresh and read it back, as
``update_ssid`` does.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import OmadaApiError

SSID = {
    "id": "ssid-1",
    "name": "Office",
    "band": 7,
    "security": 3,
    "broadcast": True,
    "vlanEnable": True,
    "vlanId": 30,
    "rateLimit": {"downLimitEnable": False},
    "wlanScheduleEnable": False,
}
GROUP = {"id": "wlan-1", "name": "Default", "bandSteering": False, "mesh": True}
FILTER = {"enable": False, "policy": 0, "macFilterId": "mf-1"}


@pytest.fixture
def client():
    c = OmadaApiClient.__new__(OmadaApiClient)
    c.config = SimpleNamespace(cache_ttl_config=0, is_cloud=False)  # type: ignore[assignment]
    c._invalidate_on_write = lambda: None  # type: ignore[method-assign]
    c.store = {  # type: ignore[attr-defined]
        "/sites/s/setting/wlans/wlan-1": copy.deepcopy(GROUP),
        "/sites/s/setting/wlans/wlan-1/ssids/ssid-1": copy.deepcopy(SSID),
        "/sites/s/setting/wlans/wlan-1/ssids/ssid-1/macFilter": copy.deepcopy(FILTER),
    }
    c.sent = []  # type: ignore[attr-defined]
    c.drops: set[str] = set()  # type: ignore[attr-defined]

    async def _request(method: str, path: str, *, json_data: Any = None, **_kw: Any) -> Any:
        if method == "GET":
            return copy.deepcopy(c.store[path])  # type: ignore[attr-defined]
        c.sent.append((method, path, json_data))  # type: ignore[attr-defined]
        # A whole replace: what is not sent is gone; a field the fake drops is not kept.
        c.store[path] = {k: v for k, v in json_data.items() if k not in c.drops}  # type: ignore[attr-defined]
        return {}

    async def _paginated_request(_method: str, path: str, **_kw: Any) -> list[dict[str, Any]]:
        return [copy.deepcopy(c.store[f"{path}/ssid-1"])]  # type: ignore[attr-defined]

    c._request = _request  # type: ignore[method-assign]
    c._paginated_request = _paginated_request  # type: ignore[method-assign]
    return c


async def test_an_advanced_ssid_change_sends_the_whole_ssid(client) -> None:
    await client.update_ssid_advanced("s", "wlan-1", "ssid-1", {"broadcast": False})

    (_method, _path, body) = client.sent[-1]
    assert body == {**SSID, "broadcast": False}
    assert client.store["/sites/s/setting/wlans/wlan-1/ssids/ssid-1"]["vlanId"] == 30


async def test_a_group_change_keeps_the_rest_of_the_group(client) -> None:
    await client.update_wlan_group_advanced("s", "wlan-1", {"bandSteering": True})

    assert client.store["/sites/s/setting/wlans/wlan-1"] == {**GROUP, "bandSteering": True}


async def test_a_mac_filter_change_keeps_the_rest_of_the_filter(client) -> None:
    await client.update_ssid_mac_filter("s", "wlan-1", "ssid-1", {"enable": True})

    assert client.store["/sites/s/setting/wlans/wlan-1/ssids/ssid-1/macFilter"] == {
        **FILTER,
        "enable": True,
    }


async def test_a_value_the_controller_did_not_keep_is_a_failure(client) -> None:
    client.drops.add("bandSteering")

    with pytest.raises(OmadaApiError, match="did not keep: bandSteering"):
        await client.update_wlan_group_advanced("s", "wlan-1", {"bandSteering": True})
