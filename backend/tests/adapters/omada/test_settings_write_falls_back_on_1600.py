# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A 6.3 settings write the firmware answers -1600 goes to the older path.

The site and controller settings writes read the 6.3 home first and fall back to the
older path only when that read is refused. A firmware that served the read but answered
-1600 to the write had the change refused outright, though nothing was written (tracked
Medium 13). The write's -1600 now sends the change to the older path and is remembered;
any other refusal of the write is still raised, and the older path is not asked.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada import client as omada_client
from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.constants import OMADA_ERROR_UNSUPPORTED_PATH
from app.adapters.omada.exceptions import OmadaUnsupportedEndpointError

SNMP = "/sites/s1/setting/snmp"
SNMP_OLD = "/sites/s1/setting/monitoring/snmp"
SITE = "/sites/s1/setting"
SYSLOG_OLD = "/sites/s1/setting/monitoring/syslog"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(omada_client, "_UNSUPPORTED_ENDPOINTS", {})
    c = OmadaApiClient.__new__(OmadaApiClient)
    c.config = SimpleNamespace(cache_ttl_config=0, is_cloud=False)  # type: ignore[assignment]
    c.base_url = "https://192.0.2.1"
    c._controller_id = "cid"
    c._controller_version = "6.3.0.111"
    c._invalidate_on_write = lambda: None  # type: ignore[method-assign]
    c.asked = []  # type: ignore[attr-defined]
    c.refuse = {}  # type: ignore[attr-defined]

    async def _request(method: str, path: str, *, json_data: Any = None, **_kw: Any) -> Any:
        c.asked.append((method, path))  # type: ignore[attr-defined]
        code = c.refuse.get((method, path))  # type: ignore[attr-defined]
        if code is not None:
            raise OmadaUnsupportedEndpointError("refused", error_code=code)
        if method == "GET" and path == SNMP:
            return {"enable": False, "community": "x", "location": "lab"}
        if method == "GET" and path == SITE:
            return {"remoteLog": {"enable": False, "port": 514}}
        return {}

    c._request = _request  # type: ignore[method-assign]
    return c


async def test_an_snmp_write_refused_with_1600_goes_to_the_older_path(client) -> None:
    client.refuse[("PUT", SNMP)] = OMADA_ERROR_UNSUPPORTED_PATH

    await client.update_snmp_config("s1", {"enable": True})

    assert client.asked[-1] == ("PUT", SNMP_OLD)
    # Remembered: the next change does not send the 6.3 write again.
    client.asked.clear()
    await client.update_snmp_config("s1", {"enable": True})
    assert ("PUT", SNMP) not in client.asked
    assert client.asked[-1] == ("PUT", SNMP_OLD)


async def test_a_site_settings_write_refused_with_1600_goes_to_the_older_path(client) -> None:
    client.refuse[("PATCH", SITE)] = OMADA_ERROR_UNSUPPORTED_PATH

    await client.update_syslog_config("s1", {"enable": True})

    assert client.asked[-1] == ("PUT", SYSLOG_OLD)


@pytest.mark.parametrize("code", [404, -1001])
async def test_another_refusal_of_the_write_is_raised(client, code) -> None:
    client.refuse[("PUT", SNMP)] = code

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.update_snmp_config("s1", {"enable": True})

    assert ("PUT", SNMP_OLD) not in client.asked
    assert not client._endpoint_unsupported("snmp_write")
