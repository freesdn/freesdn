# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E927: an event is handled with the plugin's own authority, whoever's request published it.

The bus hands an event to its handlers within the request that published it. There the SDK
showed the plugin only the sites of that request's user: a drift scan after the change of a
site-limited user covered these sites only, and its outcome replaced the one everybody reads.
On another worker, or on the schedule, the same scan covered them all.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.core import events as events_module
from app.core.events import Event, EventBus
from app.core.site_access import current_user_var, request_need_var, site_ids_for_request
from app.plugins.sdk import (
    FreeSDNPlugin,
    bind_request_caller,
    get_request_caller,
    reset_request_caller,
)


class _Watcher(FreeSDNPlugin):
    def __init__(self) -> None:
        super().__init__()
        self.seen: list[Any] = []

    async def on_event(self, event: Any) -> None:
        self.seen.append((site_ids_for_request(), request_need_var.get(), get_request_caller()))


async def test_an_event_does_not_run_as_the_user_whose_request_published_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bus = EventBus()
    monkeypatch.setattr(events_module, "event_bus", bus)
    organization = uuid4()
    runtime = _Watcher()
    runtime._plugin_manifest_data = SimpleNamespace(
        event_subscriptions=["device.updated"],
        to_module_manifest=lambda: SimpleNamespace(id="watcher", name="Watcher"),
    )
    runtime._ctx = SimpleNamespace(  # type: ignore[assignment]
        organization_id=organization, events=SimpleNamespace(subscribe=lambda _p: None)
    )
    runtime.bind_event_subscriptions()
    granted = uuid4()
    limited = SimpleNamespace(
        is_site_limited=True,
        accessible_site_ids={granted},
        site_level_allows=lambda _permission, _site: True,
    )

    user, need = current_user_var.set(limited), request_need_var.set("write")
    caller = bind_request_caller(limited)
    try:
        await bus.publish(
            Event(event_type="device.updated", payload={}, organization_id=str(organization))
        )
        assert site_ids_for_request() == {granted}, "the request itself goes on as its user"
        assert (request_need_var.get(), get_request_caller()) == ("write", limited)
    finally:
        reset_request_caller(caller)
        request_need_var.reset(need)
        current_user_var.reset(user)

    assert runtime.seen == [(None, "read", None)]
