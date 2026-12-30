# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""A radio change that could change nothing is refused before it is sent (E1628)."""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.exceptions import AdapterRefusedError
from tests.adapters.test_unifi_expanded_writes import (
    _FAKE_MAC,
    _FAKE_OID,
    _make_adapter,
    _ok_envelope,
    _stub_client_method,
    _stub_owned_site,
)


def _access_point() -> tuple[Any, Any]:
    adapter = _make_adapter()
    _stub_owned_site(adapter)
    table = [{"radio": "ng", "channel": 1, "ht": 20}, {"radio": "na", "channel": 36, "ht": 80}]
    device = {"_id": _FAKE_OID, "mac": _FAKE_MAC, "radio_table": table}
    _stub_client_method(adapter, "get_device", _ok_envelope([device]))
    return adapter, _stub_client_method(adapter, "update_device")


async def test_a_radio_the_device_lacks_is_refused() -> None:
    """One was made up and sent; the controller drops it, and that read as a change."""
    adapter, sent = _access_point()
    with pytest.raises(AdapterRefusedError, match="no radio 6e; it has: ng, na"):
        await adapter.update_radio("default", _FAKE_MAC, "6e", channel=5, force=True)
    sent.assert_not_awaited()


async def test_a_change_of_nothing_is_refused() -> None:
    adapter, sent = _access_point()
    with pytest.raises(AdapterRefusedError, match="nothing to set"):
        await adapter.update_radio("default", _FAKE_MAC, "na", force=True)
    sent.assert_not_awaited()


async def test_a_real_change_goes_out_with_the_other_radio_as_it_is() -> None:
    adapter, sent = _access_point()
    await adapter.update_radio("default", _FAKE_MAC, "na", channel=44, force=True)
    sent.assert_awaited_once_with(
        _FAKE_OID,
        {
            "radio_table": [
                {"radio": "ng", "channel": 1, "ht": 20},
                {"radio": "na", "channel": 44, "ht": 80},
            ]
        },
    )
