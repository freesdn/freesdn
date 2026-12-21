# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An HTTP 404 to a delete by id is the object, not a path the firmware lacks.

Deleting a voucher already gone answered 404; it was read as "6.3 path not served",
remembered for the controller, and the delete went to the older path, as did every
later voucher delete. The older-path deletes of groups and reboot schedules remembered
a 404 the same way. Only -1600 says a firmware does not serve a write path (tracked
Medium 12, the rule the backup writes follow).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada import client as omada_client
from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.constants import OMADA_ERROR_UNSUPPORTED_PATH
from app.adapters.omada.exceptions import OmadaUnsupportedEndpointError

NEW = "/hotspot/sites/s1/vouchers/v1"
OLD = "/sites/s1/hotspot/vouchers/v1"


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
    c.answers = {}  # type: ignore[attr-defined]

    async def _request(method: str, path: str, **_kw: Any) -> Any:
        c.asked.append((method, path))  # type: ignore[attr-defined]
        code = c.answers.get(path)  # type: ignore[attr-defined]
        if code is not None:
            raise OmadaUnsupportedEndpointError("refused", error_code=code)
        return {}

    c._request = _request  # type: ignore[method-assign]
    return c


async def test_a_voucher_already_gone_is_not_deleted_at_the_older_path(client) -> None:
    client.answers[NEW] = 404

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.delete_voucher("s1", "v1")

    assert ("DELETE", OLD) not in client.asked
    assert not client._endpoint_unsupported("hotspot_vouchers_paged_write")
    # The next voucher delete still goes to the 6.3 path.
    client.answers.pop(NEW)
    await client.delete_voucher("s1", "v1")
    assert client.asked[-1] == ("DELETE", NEW)


async def test_a_firmware_without_the_6_3_path_still_falls_back(client) -> None:
    client.answers[NEW] = OMADA_ERROR_UNSUPPORTED_PATH

    await client.delete_voucher("s1", "v1")

    assert client.asked[-1] == ("DELETE", OLD)
    assert client._endpoint_unsupported("hotspot_vouchers_paged_write")


async def test_an_older_path_404_does_not_close_that_path(client) -> None:
    client.answers[NEW] = OMADA_ERROR_UNSUPPORTED_PATH
    client.answers[OLD] = 404

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client.delete_voucher("s1", "v1")

    assert not client._endpoint_unsupported("site_hotspot_vouchers_write")
