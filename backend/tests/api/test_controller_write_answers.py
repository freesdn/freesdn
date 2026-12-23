# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A write a controller took is answered as made (E397).

These routes returned the adapter's ``AdapterResult`` (a batch: a list of them) where
they promise a JSON object. FastAPI refused the reply, so a reboot, a voucher or a
firmware upgrade that had been made answered 500, and a second click made it again. The
endpoint functions are called with a fake adapter, and each reply is put through the
route's own response field, as FastAPI does.
"""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import HTTPException
from fastapi.routing import APIRoute, serialize_response

from app.adapters import io_policy
from app.adapters.apply_context import count_device_write
from app.adapters.base import AdapterResult
from app.adapters.omada import adapter as omada_adapter
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaConnectionError,
    OmadaTimeoutError,
)
from app.api.v1.endpoints import controllers as m
from app.core import device_slot
from app.models.staging import AdapterPendingChange
from app.services import device_writes
from tests.api.test_direct_writes_are_staged import _actions, _Adapter, _ledger, mode, world
from tests.services.test_writes_reach_the_devices_own_site import _Sites

__all__ = ["mode", "world"]

MACS = ["AA:BB:CC:00:00:01", "AA:BB:CC:00:00:02"]


class _Omada(_Adapter):
    async def get_dot1x_config(self) -> dict[str, Any]:
        return {}


async def _reply(name: str, answer: Any) -> Any:
    route = next(r for r in m.router.routes if isinstance(r, APIRoute) and r.name == name)
    return await serialize_response(field=route.response_field, response_content=answer)


@pytest.fixture
def adapter(world, monkeypatch: pytest.MonkeyPatch) -> _Omada:
    fake = _Omada()

    async def _resolve(*_a: Any, **_k: Any) -> Any:
        return world.ctrl, fake

    monkeypatch.setattr(m, "_get_controller_and_adapter", _resolve)
    return fake


def _body(name: str) -> dict[str, Any]:
    return {
        "update_hotspot_config": {"config": {"enabled": True}},
        "update_captive_portal_config": {"config": {"enabled": True}},
        "create_vouchers": {"data": m.VoucherCreateIn(quantity=1)},
        "update_dot1x_config": {"config": {"enabled": True}},
        "update_radius_servers": {"config": m.RadiusConfigUpdate()},
        "update_site_radio_settings": {"config": {"channel": 36}},
        "create_controller_backup": {},
    }[name]


@pytest.mark.parametrize(
    "name",
    [
        "update_hotspot_config",
        "update_captive_portal_config",
        "create_vouchers",
        "update_dot1x_config",
        "update_radius_servers",
        "update_site_radio_settings",
        "create_controller_backup",
    ],
)
@pytest.mark.parametrize("data", [{"id": "v1"}, None])
async def test_a_write_the_controller_took_is_answered(
    name, data, db_session, world, mode, adapter
) -> None:
    adapter.answer = AdapterResult.ok(data)
    answer = await getattr(m, name)(
        world.ctrl.id, **_body(name), session=db_session, current_user=world.user
    )
    assert await _reply(name, answer) == (data or {"success": True})


async def test_a_dot1x_reply_hides_the_secrets(db_session, world, mode, adapter) -> None:
    adapter.answer = AdapterResult.ok({"radiusSecret": "s3cret-value", "enabled": True})
    answer = await m.update_dot1x_config(
        world.ctrl.id, {"enabled": True}, session=db_session, current_user=world.user
    )
    assert "s3cret-value" not in str(await _reply("update_dot1x_config", answer))


async def _batch(name: str, db_session, world, macs: list[str] = MACS) -> Any:
    world.user.has_min_role = lambda _role: True
    answer = await getattr(m, name)(
        world.ctrl.id,
        m.BatchDevicesIn(device_macs=macs),
        session=db_session,
        current_user=world.user,
        confirm=True,
    )
    return await _reply(name, answer)


@pytest.mark.parametrize("name", ["batch_reboot", "batch_firmware_upgrade"])
async def test_a_batch_answers_each_device(name, db_session, world, mode, adapter) -> None:
    adapter.answer = [
        AdapterResult.ok(message="sent"),
        AdapterResult.fail("Device not found", error_code="NOT_FOUND"),
    ]
    answer = await _batch(name, db_session, world)
    assert answer["success"] is False
    assert answer["devices"] == 2
    assert [(r["device_mac"], r["success"]) for r in answer["results"]] == [
        (MACS[0], True),
        (MACS[1], False),
    ]
    assert "not found" in answer["results"][1]["message"].lower()
    assert [r["outcome"] for r in answer["results"]] == ["accepted", "rejected"]


@pytest.mark.parametrize("name", ["batch_reboot", "batch_firmware_upgrade"])
async def test_a_batch_no_device_took_is_a_failure(name, db_session, world, mode, adapter) -> None:
    """It was recorded as made: the list of refusals has no ``success`` of its own."""
    adapter.answer = [AdapterResult.fail("Device not found", error_code="NOT_FOUND")] * 2
    with pytest.raises(HTTPException) as exc:
        await _batch(name, db_session, world)
    assert exc.value.status_code >= 400
    rows: list[AdapterPendingChange] = await _ledger(db_session)
    assert [r for r in rows if r.status == "applied"] == []
    assert await _actions(db_session) == []


class _Fails(_Sites):
    """The second device cannot be looked up."""

    def __init__(self, why: Exception, macs: list[str]) -> None:
        super().__init__(site_1=macs)
        self.why = why

    async def get_sites(self) -> list[dict[str, Any]]:
        sites = await super().get_sites()
        if self.asked.count("sites") == 2:
            raise self.why
        return sites


@pytest.mark.parametrize("name", ["batch_reboot", "batch_firmware_upgrade"])
@pytest.mark.parametrize(
    ("why", "last", "third"),
    [
        (OmadaTimeoutError("no answer"), False, "had stopped answering before its turn"),
        (OmadaApiError("General error."), True, "initiated"),
    ],
    ids=["gone", "one answer failed"],
)
async def test_a_batch_keeps_what_was_done_before_a_failed_lookup(
    name, why, last, third, db_session, world, mode, monkeypatch
) -> None:
    """E397: one device that could not be looked up ended the batch with a 502 and no word
    of those before it, and a second try restarted or upgraded them again. A controller
    that is gone is not asked for each of the others."""
    macs = [*MACS, "AA:BB:CC:00:00:03", "AA:BB:CC:00:00:04"]
    omada: Any = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    omada._client = controller = _Fails(why, macs)
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(m, "_get_controller_and_adapter", AsyncMock(return_value=(None, omada)))

    answer = await _batch(name, db_session, world, macs)

    assert [r["success"] for r in answer["results"]] == [True, False, last, last]
    assert "Nothing was sent to it" in answer["results"][1]["message"]
    assert third in answer["results"][2]["message"]
    taken = [mac for _name, _site, mac in controller.written]
    assert taken == ([macs[0], macs[2], macs[3]] if last else [macs[0]])
    kept = [r.new_state["result"]["data"] for r in await _actions(db_session)] or [
        r.applied_response["data"] for r in await _ledger(db_session)
    ]
    assert [[r["success"] for r in one["results"]] for one in kept] == [[True, False, last, last]]


class _Loses(_Sites):
    """The controller gives no answer to the command for some devices."""

    def __init__(self, macs: list[str], lost: list[str], why: Exception, cause: Exception) -> None:
        super().__init__(site_1=macs)
        self.lost, self.why = lost, why
        self.why.__cause__ = cause
        self.takes = 0.0

    async def _command(self, name: str, site: str, mac: str) -> dict[str, Any]:
        async def sent() -> dict[str, Any]:
            await asyncio.sleep(self.takes)
            self.written.append((name, site, mac))
            if mac in self.lost:
                raise self.why
            return {}

        return await count_device_write(sent())

    async def reboot_device(self, site: str, mac: str) -> dict[str, Any]:
        return await self._command("batch_reboot", site, mac)

    async def trigger_firmware_upgrade(self, site: str, mac: str) -> dict[str, Any]:
        return await self._command("batch_firmware_upgrade", site, mac)


def _losing(
    monkeypatch: pytest.MonkeyPatch,
    macs: list[str],
    lost: list[str],
    why: Exception | None = None,
    cause: Exception | None = None,
) -> tuple[Any, _Loses]:
    omada: Any = OmadaAdapter(host="192.0.2.1", username="u", password="p")
    omada._client = controller = _Loses(
        macs,
        lost,
        why or OmadaTimeoutError("Request timed out"),
        cause or httpx.ReadTimeout("no answer"),
    )
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    monkeypatch.setattr(m, "_get_controller_and_adapter", AsyncMock(return_value=(None, omada)))
    return omada, controller


@pytest.mark.parametrize("name", ["batch_reboot", "batch_firmware_upgrade"])
@pytest.mark.parametrize("lost", [MACS[1:], MACS], ids=["one of two", "both"])
async def test_a_batch_names_the_devices_that_may_have_taken_it(
    name, lost, db_session, world, mode, monkeypatch
) -> None:
    """E397: a command that left and was not answered was a plain failure. When it was the
    only one, "No device took the command" was the answer, with no record of it; a firmware
    upgrade one other device had taken answered 502 with a word of neither. Whoever tried
    again restarted, or upgraded, them twice."""
    _, controller = _losing(monkeypatch, MACS, lost)

    answer = await _batch(name, db_session, world)

    assert [mac for _name, _site, mac in controller.written] == MACS
    taken_by = [mac for mac in MACS if mac not in lost]
    taken = [mac in taken_by for mac in MACS]
    assert [(r["device_mac"], r["success"]) for r in answer["results"]] == list(
        zip(MACS, taken, strict=True)
    )
    assert (answer["success"], answer["devices"]) == (False, 2)
    assert "may have taken the command" in answer["results"][1]["message"]
    # A page need not read the text to know which ones not to send it to again.
    assert [r["outcome"] for r in answer["results"]] == [
        "accepted" if mac in taken_by else "unknown" for mac in MACS
    ]
    if name == "batch_reboot":
        [record] = await _actions(db_session)
        kept = record.new_state["result"]
        assert kept["error_code"] == "OUTCOME_UNKNOWN"
    else:
        [row] = await _ledger(db_session)
        assert row.status == "reconciliation_required"
        kept = row.applied_response["outcome_unknown"]
        assert all(mac in row.failure_reason for mac in lost)
    assert [r["success"] for r in kept["data"]["results"]] == taken


@pytest.mark.parametrize("command", ["reboot_device", "upgrade_firmware"])
@pytest.mark.parametrize(
    ("why", "cause", "code"),
    [
        (OmadaTimeoutError("timed out"), httpx.ReadTimeout("no answer"), "OUTCOME_UNKNOWN"),
        (OmadaConnectionError("not reached"), httpx.ConnectError("no route"), "CONNECTION_ERROR"),
    ],
    ids=["left", "never left"],
)
async def test_a_lost_command_is_not_a_failed_one(command, why, cause, code, monkeypatch) -> None:
    """E397: only a command that never left is a failure to reach the controller."""
    omada, _ = _losing(monkeypatch, MACS, MACS, why, cause)

    result = await getattr(omada, command)(MACS[0])

    assert (result.success, result.error_code) == (False, code)


@pytest.mark.parametrize("name", ["batch_reboot", "batch_firmware_upgrade"])
async def test_a_batch_ends_in_the_time_of_its_request(
    name, db_session, world, mode, monkeypatch
) -> None:
    """E397: a hundred devices took longer than nginx waits: the page had an error, and the
    devices their command. Those whose turn does not come in time are said to be not sent."""
    macs = [f"AA:BB:CC:00:02:{n:02X}" for n in range(10)]
    _, controller = _losing(monkeypatch, macs, [])
    controller.takes = 0.3
    monkeypatch.setattr(omada_adapter, "_COMMAND_SECONDS", 1.0, raising=False)

    with io_policy.time_limit(2.0):
        answer = await _batch(name, db_session, world, macs)

    sent = [mac for _name, _site, mac in controller.written]
    assert 1 <= len(sent) < 10 and sent == macs[: len(sent)]
    assert [r["success"] for r in answer["results"]] == [mac in sent for mac in macs]
    assert "The time for one request was over" in answer["results"][-1]["message"]
    assert [r["outcome"] for r in answer["results"]] == [
        "accepted" if mac in sent else "not_attempted" for mac in macs
    ]
    [route] = [r for r in m.router.routes if isinstance(r, APIRoute) and r.name == name]
    assert [d.dependency for d in route.dependencies] == [device_writes.limit_page_writes]


async def test_the_record_of_a_large_batch_has_every_device(
    db_session, world, mode, adapter
) -> None:
    """E397: the audit record kept 2000 characters: the first dozen of the devices."""
    macs = [f"AA:BB:CC:00:01:{n:02X}" for n in range(100)]
    adapter.answer = [AdapterResult.ok(message="Reboot initiated")] * 100

    await _batch("batch_reboot", db_session, world, macs)

    [record] = await _actions(db_session)
    kept = record.new_state["result"]["data"]["results"]
    assert [row["device_mac"] for row in kept] == macs


async def test_a_firmware_check_answers_its_rows(db_session, world, mode, adapter) -> None:
    adapter.answer = [{"mac": MACS[0], "needUpgrade": True}]
    answer = await m.batch_firmware_check(
        world.ctrl.id, session=db_session, current_user=world.user
    )
    assert await _reply("batch_firmware_check", answer) == {"results": adapter.answer}


class _Kept:
    """The two calls the pause between two reboots makes to Valkey, kept in memory."""

    def __init__(self) -> None:
        self.keys: dict[str, int] = {}

    def set(self, key: str, _value: str, *, nx: bool, ex: int) -> bool | None:
        if nx and key in self.keys:
            return None
        self.keys[key] = ex
        return True

    def delete(self, key: str) -> None:
        self.keys.pop(key, None)


async def test_a_device_is_not_restarted_twice_by_two_clicks(monkeypatch) -> None:
    """E397: the pause of a minute between two reboots was kept in the adapter, and every
    request has a new one: a second click, after an answer that was lost, restarted the
    device again. A command it did not take may be given again at once."""
    kept = _Kept()
    monkeypatch.setattr(device_slot, "_default_redis", lambda: kept)
    first, controller = _losing(monkeypatch, MACS, [MACS[0]])
    assert (await first.reboot_device(MACS[0])).error_code == "OUTCOME_UNKNOWN"
    second, _ = _losing(monkeypatch, MACS, [])
    second._client = controller

    assert (await second.reboot_device(MACS[0])).error_code == "RATE_LIMITED"
    assert (await second.reboot_device(MACS[1])).success
    assert [mac for _name, _site, mac in controller.written] == MACS
    assert list(kept.keys.values()) == [60, 60]

    # A minute later, and the controller refuses it.
    kept.keys.clear()
    for _ in range(2):
        refuses, _ = _losing(monkeypatch, MACS, MACS, OmadaApiError("Not now."), ValueError())
        assert (await refuses.reboot_device(MACS[0])).error_code == "REBOOT_FAILED"
    assert kept.keys == {}


async def test_a_reboot_does_not_need_valkey(monkeypatch) -> None:
    """E397: with Valkey away a device can still be restarted."""

    def away() -> Any:
        raise ConnectionError("no Valkey")

    monkeypatch.setattr(device_slot, "_default_redis", away)
    omada, _ = _losing(monkeypatch, MACS, [])

    assert (await omada.reboot_device(MACS[0])).success
