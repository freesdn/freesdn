# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""E1916: an id of a lone dot, or with "?" or "#" in it, never reaches a device.

The HTTP client takes a dot segment out of a path and cuts it at the other two, so
``DELETE .../acl/.`` was sent as ``DELETE .../acl``: the whole list, not one rule of it.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.exceptions import AdapterError
from app.adapters.mikrotik import client as mikrotik
from app.adapters.omada import client as omada
from app.adapters.opnsense import client as opnsense
from app.adapters.pfsense import client as pfsense
from app.adapters.proxmox import client as proxmox
from app.adapters.unifi.client import UniFiClient


@pytest.mark.parametrize("maker", [mikrotik, opnsense, pfsense, proxmox])
@pytest.mark.parametrize("path", ["/api/things/.", "/api/things/./x", "/api/./things"])
def test_a_lone_dot_is_no_part_of_a_path(maker: Any, path: str) -> None:
    maker._validate_path("/api/things/a.b")
    with pytest.raises(AdapterError):
        maker._validate_path(path)


@pytest.mark.parametrize("last", [".", "./x", "%2E", "a?b=c", "a#b", "a%3Fb", "a%23b"])
async def test_omada_is_asked_for_no_such_item(monkeypatch: pytest.MonkeyPatch, last: str) -> None:
    config = omada.OmadaClientConfig(host="192.0.2.1", username="u", password="p")
    client = omada.OmadaApiClient(config)
    sent = AsyncMock()
    monkeypatch.setattr(client, "_ensure_session", sent)
    with apply_window(), pytest.raises(omada.OmadaValidationError):
        await client._request("DELETE", f"/sites/S/switches/AA-BB-CC-00-00-01/acl/{last}")
    sent.assert_not_awaited()


@pytest.mark.parametrize("lane", ["v1", "v2"])
@pytest.mark.parametrize("last", [".", "../user", "?", "?a", "#a"])
async def test_unifi_is_asked_for_no_such_item(
    monkeypatch: pytest.MonkeyPatch, lane: str, last: str
) -> None:
    client = UniFiClient(host="192.0.2.1", username="u", password="p", is_unifi_os=True)
    sent = AsyncMock()
    monkeypatch.setattr(client._client, "request", sent)
    with apply_window(), pytest.raises(AdapterError, match="unsafe UniFi API path"):
        await client._request("DELETE", f"/rest/wlanconf/{last}", lane=lane)
    sent.assert_not_awaited()
