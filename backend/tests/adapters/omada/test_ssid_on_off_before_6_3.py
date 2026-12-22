# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Turning an SSID on or off is refused on 6.3 only, not on the firmware before it.

6.3 sets an SSID's on/off per access point, and its SSID PATCH keeps no ``enable``: a
change of it is refused before anything is sent (lab 6.3.0.111). That refusal also
stopped a controller before 6.3, whose PATCH took ``enable`` (FreeSDN sent it there
before; unrecorded) (tracked Medium 10). Before 6.3 the on/off is sent with the SSID
and read back when the SSID carries one; a version FreeSDN could not read is taken as 6.3.
6.2.14.11's SSID has no ``enable`` and its PATCH keeps none (lab 1059, 2026-12-21): there
it is treated as on 6.3.
"""

from __future__ import annotations

import copy
from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada.client import OmadaApiClient, _before_6_3
from app.adapters.omada.exceptions import OmadaApiError

ROW = {"id": "ssid-1", "name": "Office", "enable": True, "security": 0, "broadcast": True}


def _client(version: str | None, *, keeps_enable: bool = True) -> OmadaApiClient:
    c = OmadaApiClient.__new__(OmadaApiClient)
    c.config = SimpleNamespace(cache_ttl_config=0, is_cloud=False)  # type: ignore[assignment]
    c._controller_version = version
    c._invalidate_on_write = lambda: None  # type: ignore[method-assign]
    c.row = copy.deepcopy(ROW)  # type: ignore[attr-defined]
    c.sent = []  # type: ignore[attr-defined]

    async def _ssid_row(*_a: Any) -> dict[str, Any]:
        return copy.deepcopy(c.row)  # type: ignore[attr-defined]

    async def _request(method: str, _path: str, *, json_data: Any = None, **_kw: Any) -> Any:
        c.sent.append((method, json_data))  # type: ignore[attr-defined]
        kept = {k: v for k, v in json_data.items() if keeps_enable or k != "enable"}
        c.row = {**c.row, **kept}  # type: ignore[attr-defined]
        return {}

    c._ssid_row = _ssid_row  # type: ignore[method-assign]
    c._request = _request  # type: ignore[method-assign]
    return c


@pytest.mark.parametrize(
    ("version", "before"),
    [
        ("5.15.24.18", True),
        ("6.2.0.17", True),
        ("v6.2.10", True),
        ("V5.15.20.18", True),
        ("v6.3.0", False),
        ("6.3.0.111", False),
        ("6.10.1", False),
        (None, False),
        ("", False),
        ("unknown", False),
    ],
)
def test_only_a_version_known_to_be_older_is_before_6_3(version, before) -> None:
    assert _before_6_3(version) is before


async def test_an_ssid_turned_off_before_6_3_is_sent_and_read_back() -> None:
    client = _client("5.15.24.18")

    await client.update_ssid("s1", "ssid-1", {"enable": False}, wlan_id="wg-1")

    (_method, body) = client.sent[-1]
    assert body["enable"] is False
    assert client.row["enable"] is False


async def test_6_2_whose_ssid_has_no_on_off_is_treated_as_6_3() -> None:
    client = _client("6.2.14.11")
    client.row = {k: v for k, v in ROW.items() if k != "enable"}

    with pytest.raises(OmadaApiError, match=r"per access point\); nothing was sent"):
        await client.update_ssid("s1", "ssid-1", {"enable": False}, wlan_id="wg-1")
    assert client.sent == []

    await client.update_ssid("s1", "ssid-1", {"enable": True, "name": "Office-2"}, wlan_id="wg-1")
    (_method, body) = client.sent[-1]
    assert "enable" not in body and client.row["name"] == "Office-2"


async def test_an_on_off_the_older_controller_did_not_keep_is_a_failure() -> None:
    client = _client("5.15.24.18", keeps_enable=False)

    with pytest.raises(OmadaApiError, match="did not keep: enable"):
        await client.update_ssid("s1", "ssid-1", {"enable": False}, wlan_id="wg-1")


@pytest.mark.parametrize("version", ["6.3.0.111", None])
async def test_on_6_3_or_an_unknown_version_it_is_still_refused(version) -> None:
    client = _client(version)
    client.row = {**ROW, "ssidEnable": True}

    with pytest.raises(OmadaApiError, match="per access point"):
        await client.update_ssid("s1", "ssid-1", {"enable": False}, wlan_id="wg-1")
    assert client.sent == []
