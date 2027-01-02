# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A page's live read of any device waits its turn, then answers "as of".

``take_device_turn`` (called by the shared helpers that build a device's
client) plus ``DeviceReadTurnMiddleware``, over ASGI and real Valkey. The
endpoints here stand in for any live read: they take the device's turn and
then count a "device request".
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI, Response
from httpx import ASGITransport, AsyncClient

from app.core.config import settings
from app.core.device_slot import acquire_write_turn, device_slots
from app.core.site_access import current_user_var
from app.services import device_live_read
from app.services.device_live_read import (
    DeviceReadTurnMiddleware,
    take_device_turn,
    uncacheable_read,
)

BOX = "host:192.0.2.50"
OTHER = "host:192.0.2.51"


@pytest.fixture
def quick_waits(monkeypatch):
    monkeypatch.setattr(settings, "DEVICE_UI_READ_WAIT_SECONDS", 0.2)
    monkeypatch.setattr(settings, "DEVICE_UI_READ_MAX_WAIT_SECONDS", 0.6)


@pytest.fixture
def box():
    """The fake device and an app whose GET routes read it live."""
    state = SimpleNamespace(calls=0, user=None, body={"hostname": "fw1", "psk": "s3cret-psk"})
    app = FastAPI()
    app.add_middleware(DeviceReadTurnMiddleware)

    async def read(slot: str = BOX) -> None:
        if state.user is not None:
            current_user_var.set(state.user)
        await take_device_turn(slot)
        state.calls += 1

    @app.get("/live")
    async def live() -> dict[str, Any]:
        await read()
        return dict(state.body)

    @app.get("/live-list")
    async def live_list() -> list[dict[str, Any]]:
        await read()
        return [{"name": "eth0"}]

    @app.get("/of-one-site")
    async def of_one_site(response: Response) -> dict[str, Any]:
        await read()
        response.headers["X-Controller-Site"] = "site-b"
        return {"ssids": 2}

    @app.get("/has-own-cached")
    async def has_own_cached() -> dict[str, Any]:
        await read()
        return {"cached": "the vendor's own meaning", "value": 1}

    @app.get("/box/logs")
    @app.get("/box/syslog")
    @app.get("/box/log")
    async def box_logs() -> dict[str, Any]:
        await read()
        return {"lines": ["login https://root:owned-log@192.0.2.1/"]}

    @app.get("/ticket")
    async def ticket() -> dict[str, Any]:
        uncacheable_read()
        await read()
        return {"ticket": state.calls}

    @app.get("/two-boxes")
    async def two_boxes() -> dict[str, Any]:
        await read(BOX)
        await read(OTHER)
        return {"both": True}

    @app.get("/database-only")
    async def database_only() -> dict[str, Any]:
        return {"from": "database"}

    @app.post("/action")
    async def action() -> dict[str, Any]:
        await read()
        return {"done": True}

    @app.get("/slow")
    async def slow() -> dict[str, Any]:
        await read()
        state.in_flight = getattr(state, "in_flight", 0) + 1
        state.max_in_flight = max(getattr(state, "max_in_flight", 0), state.in_flight)
        await asyncio.sleep(0.3)
        state.in_flight -= 1
        return {"ok": True}

    state.app = app
    return state


async def _get(state, path: str, method: str = "GET"):
    async with AsyncClient(
        transport=ASGITransport(app=state.app), base_url="http://ui.test"
    ) as client:
        return await client.request(method, path)


def _hold(slot: str = BOX, holder: str = "NVR alert ingest"):
    lease = device_slots.try_acquire(slot, holder, ttl=60)
    assert lease is not None and lease.guarded, "the test needs real Valkey"
    return lease


async def test_a_live_answer_says_when_it_was_read(box, quick_waits):
    response = await _get(box, "/live")
    assert response.status_code == 200
    body = response.json()
    assert body["cached"] is False and body["cache_reason"] is None
    assert datetime.fromisoformat(body["as_of"]).tzinfo is not None
    # Every field the endpoint returned is still there, unchanged.
    assert body["hostname"] == "fw1" and body["psk"] == "s3cret-psk"
    assert response.headers["x-freesdn-as-of"] == body["as_of"]
    assert response.headers["x-freesdn-cached"] == "false"
    assert "x-freesdn-cache-reason" not in response.headers
    assert int(response.headers["content-length"]) == len(response.content)


async def test_a_busy_device_is_answered_from_the_last_read_without_contacting_it(box, quick_waits):
    first = (await _get(box, "/live")).json()
    box.body["hostname"] = "changed since"
    held = _hold()
    try:
        response = await _get(box, "/live")
    finally:
        device_slots.release(held)
    assert response.status_code == 200
    assert box.calls == 1, "nothing may be sent to a device a poller holds"
    body = response.json()
    assert body["cached"] is True and body["cache_reason"] == "device_busy"
    assert body["as_of"] == first["as_of"] and body["hostname"] == "fw1"
    assert response.headers["x-freesdn-cached"] == "true"
    assert response.headers["x-freesdn-cache-reason"] == "device_busy"
    assert response.headers["x-freesdn-as-of"] == first["as_of"]


async def _change(slot: str = BOX) -> None:
    turn = await acquire_write_turn(slot, "a change")
    await turn.release()


async def _while_busy(state, path: str, slot: str = BOX):
    held = _hold(slot)
    try:
        return await _get(state, path)
    finally:
        device_slots.release(held)


async def test_an_answer_from_before_a_change_is_not_shown_after_it(box, quick_waits):
    """A page reads its list again after a change. A poll had the device just then, and the
    list came from memory: without the change, and on most pages without a word about it."""
    assert (await _get(box, "/live")).json()["hostname"] == "fw1"
    box.body["hostname"] = "renamed"
    await _change()
    busy = await _while_busy(box, "/live")
    assert busy.status_code == 503 and busy.json()["error"]["type"] == "device_busy"
    # An answer from after the change is remembered like any other.
    assert (await _get(box, "/live")).json()["hostname"] == "renamed"
    remembered = await _while_busy(box, "/live")
    assert remembered.json()["hostname"] == "renamed" and remembered.json()["cached"] is True


async def test_the_page_waits_for_the_poll_after_a_change(box, quick_waits):
    await _get(box, "/live")
    box.body["hostname"] = "renamed"
    await _change()
    held = _hold()
    ends = asyncio.get_running_loop().call_later(0.35, device_slots.release, held)
    response = await _get(box, "/live")
    ends.cancel()
    assert response.json()["hostname"] == "renamed" and response.json()["cached"] is False


async def test_a_change_of_one_device_leaves_the_answers_of_another(box, quick_waits):
    await _get(box, "/live")
    await _change(OTHER)
    assert (await _while_busy(box, "/live")).json()["cached"] is True


async def test_an_answer_of_two_devices_is_old_after_a_change_of_either(box, quick_waits):
    """The second one is busy, the first one was changed."""
    await _get(box, "/two-boxes")
    assert (await _while_busy(box, "/two-boxes", OTHER)).status_code == 200
    await _change(BOX)
    assert (await _while_busy(box, "/two-boxes", OTHER)).status_code == 503


async def test_a_write_inside_a_turn_of_its_caller_counts_as_well(box, quick_waits):
    """A sync that corrects a device has its turn already."""
    await _get(box, "/live")
    async with device_slots.hold(BOX, "a sync that corrects") as lease:
        assert lease is not None
        await _change()
    assert (await _while_busy(box, "/live")).status_code == 503


async def test_a_gateway_panel_shows_no_answer_from_before_a_change(quick_waits):
    async def panel() -> Any:
        return await device_live_read.live_or_cached(
            slot_key=BOX,
            cache_key=device_live_read.cache_key("gateway", "g1", "aliases"),
            fetch=lambda: asyncio.sleep(0, {"aliases": ["old"]}),
            holder="UI read",
        )

    await panel()
    held = _hold()
    try:
        assert (await panel())["cached"] is True
    finally:
        device_slots.release(held)
    await _change()
    held = _hold()
    try:
        with pytest.raises(device_live_read.DeviceBusyError):
            await panel()
    finally:
        device_slots.release(held)


async def test_an_old_answer_comes_only_when_the_wait_was_in_vain(box, quick_waits):
    """It could be a day old, and the page does not say so."""
    await _get(box, "/live")
    redis = device_live_read._redis()
    key = next(iter(redis.scan_iter(f"{device_live_read._CACHE_PREFIX}http:*")))
    stored = json.loads(redis.get(key))
    stored["as_of"] = (datetime.now(UTC) - timedelta(hours=20)).isoformat()
    redis.set(key, json.dumps(stored), ex=60)
    box.body["hostname"] = "of today"

    in_vain = (await _while_busy(box, "/live")).json()
    assert in_vain["hostname"] == "fw1" and in_vain["as_of"] == stored["as_of"]
    held = _hold()
    ends = asyncio.get_running_loop().call_later(0.35, device_slots.release, held)
    assert (await _get(box, "/live")).json()["hostname"] == "of today"
    ends.cancel()


async def test_a_remembered_answer_says_which_site_it_shows_too(box, quick_waits):
    """A page of a controller with several sites names the one it shows in a header. The
    answer that a busy controller gets came without it."""
    live = await _get(box, "/of-one-site")
    held = _hold()
    try:
        remembered = await _get(box, "/of-one-site")
    finally:
        device_slots.release(held)

    assert [r.headers["x-freesdn-cached"] for r in (live, remembered)] == ["false", "true"]
    assert [r.headers.get("x-controller-site") for r in (live, remembered)] == ["site-b"] * 2


async def test_with_nothing_remembered_a_busy_device_answers_503_with_retry_after(box, quick_waits):
    held = _hold()
    try:
        response = await _get(box, "/live")
    finally:
        device_slots.release(held)
    assert response.status_code == 503
    assert response.headers["retry-after"] == "5"
    error = response.json()["error"]
    assert error["code"] == 503 and error["type"] == "device_busy"
    assert "NVR alert ingest" in error["message"]
    assert box.calls == 0


async def test_a_reader_with_nothing_remembered_waits_for_the_poll_to_finish(box, quick_waits):
    held = _hold()

    async def finish_poll():
        await asyncio.sleep(0.35)
        await device_slots.arelease(held)

    releaser = asyncio.create_task(finish_poll())
    response = await _get(box, "/live")
    await releaser
    assert response.status_code == 200 and response.json()["cached"] is False
    assert box.calls == 1


async def test_a_list_answer_keeps_its_shape_and_says_its_age_in_headers(box, quick_waits):
    first = await _get(box, "/live-list")
    assert first.json() == [{"name": "eth0"}]
    assert first.headers["x-freesdn-cached"] == "false"
    held = _hold()
    try:
        again = await _get(box, "/live-list")
    finally:
        device_slots.release(held)
    assert again.status_code == 200 and again.json() == [{"name": "eth0"}]
    assert again.headers["x-freesdn-cached"] == "true"
    assert again.headers["x-freesdn-as-of"] == first.headers["x-freesdn-as-of"]
    assert box.calls == 1


async def test_a_body_that_already_uses_the_names_is_left_as_it_is(box, quick_waits):
    response = await _get(box, "/has-own-cached")
    assert response.json() == {"cached": "the vendor's own meaning", "value": 1}
    assert response.headers["x-freesdn-cached"] == "false"


async def test_the_remembered_copy_holds_no_secret(box, quick_waits):
    await _get(box, "/live")
    key = next(iter(device_live_read._redis().scan_iter(f"{device_live_read._CACHE_PREFIX}http:*")))
    stored = json.loads(device_live_read._redis().get(key))
    assert "s3cret-psk" not in json.dumps(stored)
    assert stored["body"]["hostname"] == "fw1"


async def test_a_remembered_answer_is_only_served_to_a_caller_with_the_same_scope(box, quick_waits):
    """An operator limited to one site never gets an answer an admin's read
    left behind, even for the same URL."""
    box.user = SimpleNamespace(
        organization_id="org-1", role="org_admin", is_site_limited=False, _scoped=False
    )
    await _get(box, "/live")
    box.user = SimpleNamespace(
        organization_id="org-1",
        role="operator",
        is_site_limited=True,
        accessible_site_ids={"site-a"},
        _scoped=False,
    )
    held = _hold()
    try:
        response = await _get(box, "/live")
    finally:
        device_slots.release(held)
    assert response.status_code == 503
    assert box.calls == 1


async def test_a_one_time_answer_is_never_served_again(box, quick_waits):
    assert (await _get(box, "/ticket")).json()["ticket"] == 1
    held = _hold()
    try:
        response = await _get(box, "/ticket")
    finally:
        device_slots.release(held)
    assert response.status_code == 503


async def test_a_read_of_two_devices_takes_a_turn_at_each(box, quick_waits):
    held = _hold(OTHER, "Proxmox monitor")
    try:
        response = await _get(box, "/two-boxes")
    finally:
        device_slots.release(held)
    assert response.status_code == 503
    assert "Proxmox monitor" in response.json()["error"]["message"]
    assert box.calls == 1  # the first device answered; the busy one was not contacted


async def test_the_turn_is_given_back_as_soon_as_the_answer_is_ready(box, quick_waits):
    response = await _get(box, "/live")
    assert response.status_code == 200
    poller = device_slots.try_acquire(BOX, "health poll", ttl=30)
    assert poller is not None, "a background poller must get the device after the read"
    device_slots.release(poller)


async def test_ui_reads_of_one_device_never_exceed_the_shared_cap(box, monkeypatch):
    monkeypatch.setattr(settings, "DEVICE_UI_READ_CONCURRENCY", 2)
    monkeypatch.setattr(settings, "DEVICE_UI_READ_WAIT_SECONDS", 5.0)
    responses = await asyncio.gather(*(_get(box, "/slow") for _ in range(5)))
    assert all(r.status_code == 200 for r in responses)
    assert box.max_in_flight <= 2


async def test_database_only_reads_and_writes_are_untouched(box, quick_waits):
    held = _hold()
    try:
        plain = await _get(box, "/database-only")
        write = await _get(box, "/action", method="POST")
    finally:
        device_slots.release(held)
    assert plain.json() == {"from": "database"} and "x-freesdn-as-of" not in plain.headers
    # A POST is not a page read: it neither waits nor answers from memory.
    assert write.status_code == 200 and write.json() == {"done": True}
    assert "x-freesdn-as-of" not in write.headers


async def test_outside_a_page_request_the_turn_is_not_taken():
    """Background pollers hold the device exclusively and must not wait on
    themselves: outside a GET request the helper does nothing."""
    held = _hold()
    try:
        await asyncio.wait_for(take_device_turn(BOX), timeout=0.5)
    finally:
        device_slots.release(held)


async def test_a_gateway_read_that_stays_busy_answers_the_same_envelope():
    """The gateway reads raise DeviceBusyError inside the endpoint; the
    app's handler renders it with ``type: "device_busy"`` like the middleware
    does, instead of the generic envelope the UI could only match by sentence."""
    from app.core.middleware import setup_exception_handlers
    from app.services.device_live_read import DeviceBusyError

    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/gateway-read")
    async def gateway_read() -> dict[str, Any]:
        raise DeviceBusyError("Device busy: gateway full sync since 12:03:04 UTC (12s)")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://ui.test") as client:
        response = await client.get("/gateway-read")
    assert response.status_code == 503 and response.headers["retry-after"] == "5"
    error = response.json()["error"]
    assert error["type"] == "device_busy" and error["code"] == 503
    assert error["message"].startswith("Device busy: gateway full sync")


@pytest.mark.parametrize("path", ["/box/logs", "/box/syslog", "/box/log%0A"])
async def test_a_raw_device_log_is_never_remembered(box, quick_waits, path):
    """Fails on the old middleware: a log answer was stored and served while busy. The log of
    a Proxmox node still was, and any with a line break at the end of its address (E1918)."""
    assert "owned-log" in (await _get(box, path)).text
    assert not list(device_live_read._redis().scan_iter(f"{device_live_read._CACHE_PREFIX}http:*"))
    held = _hold()
    try:
        response = await _get(box, path)
    finally:
        device_slots.release(held)
    assert response.status_code == 503
