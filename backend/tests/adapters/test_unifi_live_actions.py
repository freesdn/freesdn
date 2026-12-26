# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1540: a UniFi device restarts and blinks from its own page.

Both are live actions that nothing stages. The routes, a batch and an automation call the
vendor-neutral method, which has no ``force``, and the adapter refused every one of them for
want of it, with read-only mode off as well.
"""

from __future__ import annotations

from typing import Any

import pytest

from tests.adapters.test_unifi_expanded_writes import (
    _FAKE_MAC,
    _GATE,
    _make_adapter,
    _stub_client_method,
    _stub_owned_site,
)

ACTIONS = [
    ("reboot_device", (_FAKE_MAC,), {"cmd": "restart", "mac": _FAKE_MAC}),
    ("locate_device", (_FAKE_MAC, 30), {"cmd": "set-locate", "mac": _FAKE_MAC}),
]


@pytest.mark.parametrize(("name", "args", "sent"), ACTIONS, ids=[a[0] for a in ACTIONS])
@pytest.mark.parametrize("read_only", [False, True], ids=["writes on", "read-only"])
async def test_a_live_action_is_refused_in_read_only_mode_alone(
    monkeypatch: pytest.MonkeyPatch,
    read_only: bool,
    name: str,
    args: tuple[Any, ...],
    sent: dict[str, Any],
) -> None:
    monkeypatch.setattr(_GATE, lambda: read_only)
    adapter = _make_adapter()
    _stub_owned_site(adapter)
    command = _stub_client_method(adapter, "cmd_devmgr")

    result = await getattr(adapter, name)(*args)

    if read_only:
        assert (result.success, result.error_code) == (False, "READ_ONLY")
        command.assert_not_awaited()
    else:
        assert result.success, result.error
        command.assert_awaited_once_with(sent)
