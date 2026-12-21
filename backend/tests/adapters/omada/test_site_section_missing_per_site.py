# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A section one site's settings lack is not taken as missing on the whole controller.

6.3 keeps a site's remote logging, LEDs and time settings as sections of ``GET
setting``. When one site answered without a section, the read fell back to the older
path, as for a firmware without it, and the endpoint was remembered as unsupported for
the controller and its firmware version, so every other site's read and write went to
the older path from then on (tracked Medium 8).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada import client as omada_client
from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import OmadaUnsupportedEndpointError

REMOTE_LOG = {"enable": True, "port": 514, "moreClientLog": False, "server": "192.0.2.9"}
OLDER = {"syslogEnable": False}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(omada_client, "_UNSUPPORTED_ENDPOINTS", {})
    c = OmadaApiClient.__new__(OmadaApiClient)
    c.config = SimpleNamespace(cache_ttl_config=0, is_cloud=False)  # type: ignore[assignment]
    c.base_url = "https://192.0.2.1"
    c._controller_id = "cid"
    c._controller_version = "6.3.0.111"
    c.asked: list[str] = []  # type: ignore[attr-defined]

    async def _request(_method: str, path: str, **_kw: Any) -> Any:
        c.asked.append(path)  # type: ignore[attr-defined]
        if path.endswith("/setting/monitoring/syslog"):
            return OLDER
        if path == "/sites/a/setting":
            return {"site": {"name": "A"}}  # this site answers without remoteLog
        return {"site": {"name": "B"}, "remoteLog": REMOTE_LOG}

    c._request = _request  # type: ignore[method-assign]
    return c


async def test_one_sites_gap_leaves_the_others_on_the_6_3_section(client) -> None:
    assert await client.get_syslog_config("a") == OLDER
    assert await client.get_syslog_config("b") == REMOTE_LOG
    assert "/sites/b/setting" in client.asked
    assert "/sites/b/setting/monitoring/syslog" not in client.asked


async def test_a_firmware_without_the_endpoint_is_still_remembered(client) -> None:
    client._mark_endpoint_unsupported("setting_remote_log", OmadaUnsupportedEndpointError("-1600"))

    assert client._endpoint_unsupported("setting_remote_log")
