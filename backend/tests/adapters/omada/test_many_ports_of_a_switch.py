# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E571: one change for many ports of an Omada switch.

Each port took four requests (its settings, its profile, the write, its settings again)
and a controller gets one a second: 48 ports took three minutes, and a schedule was
stopped after two, a request after one."""

from __future__ import annotations

import asyncio
import copy
import time
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from app.adapters import io_policy
from app.adapters.apply_context import counting_device_writes
from app.adapters.exceptions import AdapterConnectionError, AdapterOutOfTimeError
from app.adapters.omada import adapter as omada_adapter
from app.adapters.omada import client as client_mod
from app.adapters.omada.adapter import OmadaAdapter
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
    _page,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import _install
from tests.adapters.omada.test_switch_port_writes import MAC, PORT, PROFILE, FakeSwitch

PORTS = f"/sites/{SITE}/switches/{MAC}/ports"
OFF = {"poe_enabled": False}


class FakeBigSwitch(FakeSwitch):
    """A switch with 48 ports, all following one of two profiles."""

    def __init__(self) -> None:
        super().__init__()
        self.profiles["prof-1"]["poe"] = 1
        self.profiles["prof-2"] = {**copy.deepcopy(PROFILE), "id": "prof-2", "poe": 1}
        self.ports: dict[int, dict[str, Any]] = {
            n: {
                **copy.deepcopy(self.port),
                "port": n,
                "name": f"desk {n}",
                "profileId": "prof-2" if n > 40 else "prof-1",
            }
            for n in range(1, 49)
        }
        self.asked: list[str] = []
        self.written: list[int] = []
        self.left_out_of_the_list: tuple[str, ...] = ()
        #: What is answered to the write of a port, or raised.
        self.answers: dict[int, httpx.Response | Exception] = {}
        #: The ports that cannot be read alone.
        self.unreadable: set[int] = set()
        #: Somebody at the controller: called with the number of writes so far, before each.
        self.meanwhile: Callable[[int], None] = lambda _writes: None

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        self.asked.append(path)
        if path == f"/sites/{SITE}/devices":
            return _ok(_page([{"mac": MAC, "type": "switch"}], params))
        if path == "/sites":
            return _ok(_page([{"id": SITE, "name": "Default"}], params))
        if path == PORTS:
            rows = copy.deepcopy(list(self.ports.values()))
            return _ok([{k: r[k] for k in r if k not in self.left_out_of_the_list} for r in rows])
        if path.startswith(f"{PORTS}/"):
            number = int(path.rsplit("/", 1)[1])
            if number in self.unreadable:
                return _err(-1, "General error.")
            return _ok(copy.deepcopy(self.ports.get(number)))
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        self.asked.append(path)
        number = int(path.rsplit("/", 1)[1])
        self.meanwhile(len(self.written))
        self.written.append(number)
        answer = self.answers.get(number)
        if isinstance(answer, Exception):
            raise answer
        if answer is not None:
            return answer
        self.port = self.ports[number]
        answer = super().write(method, PORT, body)
        self.ports[number] = {**self.port, "port": number}
        return answer


@pytest.fixture()
def switch(monkeypatch: pytest.MonkeyPatch) -> FakeBigSwitch:
    monkeypatch.setattr(client_mod, "_PORT_READ_BACK_WAITS", (0, 0), raising=False)
    ctrl = FakeBigSwitch()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_48_ports_take_few_requests_more_than_their_writes(switch, monkeypatch) -> None:
    """E571: the devices of the site, a list of the ports, one port to check the list by, two
    profiles, a write for each port that is not off yet, the list again after every five,
    and once more to read them back."""
    # Whatever the machine of the test is busy with, no read gets old.
    monkeypatch.setattr(client_mod, "_PORT_READ_AGE", 3600.0, raising=False)
    before = copy.deepcopy(switch.ports)
    switch.ports[3] |= {"profileOverrideEnable": True, "poe": 0}
    adapter = await _adapter()
    switch.asked.clear()

    done = await adapter.change_switch_ports("02:00:00:00:02:00", dict.fromkeys(range(1, 49), OFF))

    assert all(result.success for result in done.values()) and list(done) == list(range(1, 49))
    assert 3 not in switch.written and len(switch.written) == 47
    assert len(switch.asked) == 47 + 5 + 9 + 1
    assert {port["poe"] for port in switch.ports.values()} == {0}
    for number, port in switch.ports.items():
        assert (port["name"], port["profileId"]) == (f"desk {number}", before[number]["profileId"])
        assert port["dot1x"] == before[number]["dot1x"]

    switch.asked.clear()
    again = await adapter.change_switch_ports(MAC, dict.fromkeys(range(1, 49), OFF))
    assert all(result.success for result in again.values())
    # Right already: the reads for the comparison, and nothing to write or read back. The
    # site of the switch is known by now.
    assert len(switch.written) == 47 and len(switch.asked) == 4


async def test_a_list_with_less_than_a_port_has_is_not_written_from(switch) -> None:
    """E571: a port is sent as a whole object: what a list leaves out would be lost."""
    switch.left_out_of_the_list = ("tagIds", "dot1pPriority")

    done = await (await _adapter()).change_switch_ports(MAC, {1: OFF, 2: OFF})

    assert done[1].success and done[2].success
    assert all(body["tagIds"] == ["label-1"] for body in switch.sent)


async def test_one_port_that_fails_leaves_the_others(switch) -> None:
    """E571: each port has its own result: one FreeSDN does not write, one the switch does
    not have, one the controller refuses, one whose change it did not keep."""
    switch.ports[2]["operation"] = "AGGREGATING"
    switch.answers = {3: _err(-1001, "Not now."), 4: _ok(None)}

    with counting_device_writes() as sent:
        done = await (await _adapter()).change_switch_ports(
            MAC, dict.fromkeys((1, 2, 3, 4, 5, 60), OFF)
        )

    assert [n for n, result in done.items() if result.success] == [1, 5]
    assert "part of a LAG" in done[2].error and done[2].error_code == "CONFLICT"
    assert done[3].message == "Not now." and "did not keep" in done[4].error
    assert done[3].error == "controller_error"  # what a reply shows
    assert "did not answer all settings of port 60" in done[60].error
    assert switch.written == [1, 3, 4, 5]
    assert (sent.accepted, sent.refused) == (3, 1)


async def test_ports_that_cannot_be_read_back_are_not_a_success(switch, monkeypatch) -> None:
    """E571: the writes were taken; whether they hold is not known, for any of them."""
    route = switch.route
    monkeypatch.setattr(
        switch,
        "route",
        lambda path, params: _err(-1, "General error.") if switch.sent else route(path, params),
    )

    done = await (await _adapter()).change_switch_ports(MAC, {1: OFF, 2: OFF})

    assert all("could not be read back" in result.error for result in done.values())


@pytest.mark.parametrize("profile_poe", [1, 2])
async def test_ports_go_back_to_their_profiles_together(switch, profile_poe) -> None:
    """E571: what a schedule switched off follows its port profile again when it is on, but
    for a port that somebody changed meanwhile."""
    for profile in switch.profiles.values():
        profile["poe"] = profile_poe
    switch.ports[4] |= {"profileOverrideEnable": True}
    before = copy.deepcopy(switch.ports)
    adapter = await _adapter()
    ports = [1, 2, 4, 41]

    seen, follows = await adapter.read_switch_ports(MAC, ports)
    assert sorted(follows) == [1, 2, 41]
    off = await adapter.change_switch_ports(MAC, dict.fromkeys(ports, OFF), seen)
    assert all(result.success for result in off.values())
    switch.ports[2]["flowControlEnable"] = True
    changes = {
        n: {"poe_enabled": True, **({"follow_again": follows[n]} if n in follows else {})}
        for n in ports
    }
    on = await adapter.change_switch_ports(MAC, changes)

    assert all(result.success for result in on.values()), on
    assert {switch.ports[n]["poe"] for n in ports} == {1}
    assert switch.ports[1] == before[1] and switch.ports[41] == before[41]
    assert switch.ports[2]["profileOverrideEnable"] is True
    assert switch.ports[2]["flowControlEnable"] is True
    said = [n for n, result in on.items() if "own_settings" in result.data]
    assert said == [2]


async def test_no_ports_are_no_request(switch) -> None:
    """E571: a page with nothing to write (every client in its VLAN already) was an error."""
    adapter = await _adapter()
    switch.asked.clear()

    assert await adapter.change_switch_ports(MAC, {}) == {}
    seen, follows = await adapter._client.read_switch_ports(SITE, MAC, []), {}
    assert (seen.rows, follows) == ({}, {}) and switch.asked == []


async def test_a_port_is_written_from_a_new_read(switch) -> None:
    """E571: the 48th port was written from a read 40 seconds old, and the VLAN somebody
    had given it on the controller meanwhile was put back."""

    def meanwhile(writes: int) -> None:
        if writes == 30:
            switch.ports[48] |= {"profileVlanOverrideEnable": True, "nativeNetworkId": "net-cams"}

    switch.meanwhile = meanwhile
    adapter = await _adapter()

    done = await adapter.change_switch_ports(MAC, dict.fromkeys(range(1, 49), OFF))

    assert all(result.success for result in done.values())
    assert (switch.ports[48]["nativeNetworkId"], switch.ports[48]["poe"]) == ("net-cams", 0)


async def test_the_step_back_to_the_profile_is_from_a_new_read_too(switch) -> None:
    """E571: a port whose profile leaves the PoE to it is switched on first and follows its
    profile again after. What somebody changed between the two was lost."""
    switch.profiles["prof-1"]["poe"] = 2
    adapter = await _adapter()
    ports = list(range(1, 9))
    seen, follows = await adapter.read_switch_ports(MAC, ports)
    await adapter.change_switch_ports(MAC, dict.fromkeys(ports, OFF), seen)

    def meanwhile(writes: int) -> None:
        if writes == 8 + 8 + 1:  # all off, all on, and the first follows its profile again
            switch.ports[8]["flowControlEnable"] = True

    switch.meanwhile = meanwhile
    on = {n: {"poe_enabled": True, "follow_again": follows[n]} for n in ports}
    done = await adapter.change_switch_ports(MAC, on)

    assert all(result.success for result in done.values())
    assert [n for n in ports if switch.ports[n]["profileOverrideEnable"]] == [8]
    assert switch.ports[8]["flowControlEnable"] is True and switch.ports[8]["poe"] == 1


@pytest.mark.parametrize(
    ("answer", "third"),
    [
        (httpx.ReadTimeout("no answer"), "OUTCOME_UNKNOWN"),
        (httpx.ReadError("the connection was lost"), "OUTCOME_UNKNOWN"),
        (httpx.ConnectError("no route"), "NOT_SENT"),
    ],
)
async def test_the_first_lost_answer_ends_the_batch(switch, answer, third) -> None:
    """E571: a controller that took requests and answered none was asked for each of 48
    ports, 30 seconds a port. The port it did not answer may have been changed, the ones
    after it were not, and those before it are read back."""
    switch.answers = {3: answer}

    done = await (await _adapter()).change_switch_ports(MAC, dict.fromkeys(range(1, 49), OFF))

    assert switch.written == [1, 2, 3]
    assert done[1].success and done[2].success
    assert [done[n].error_code for n in range(3, 49)] == [third] + ["NOT_SENT"] * 45
    assert "Nothing was sent to it" in done[48].error


@pytest.mark.parametrize(
    ("answer", "gone"),
    [
        (httpx.ReadTimeout("no answer"), True),
        (httpx.ConnectError("no route"), True),
        (_err(-1, "General error."), False),
    ],
)
async def test_a_port_says_when_its_controller_was_gone(switch, answer, gone) -> None:
    """E571: a schedule could not tell a switch that refused a port from a controller that
    gave no answer, and asked it for each of its other switches, 30 seconds each. What the
    time was over for says nothing of the controller."""
    switch.answers = dict.fromkeys((1, 2), answer)
    adapter = await _adapter()

    done = await adapter.change_switch_ports(MAC, {1: OFF, 2: OFF})
    with io_policy.time_limit(5.0):
        late = await adapter.change_switch_ports(MAC, {3: OFF, 4: OFF})

    assert [(done[n].data or {}).get("controller_gone", False) for n in (1, 2)] == [gone, gone]
    late_ones = [(r.error_code, r.data) for r in late.values()]
    assert late_ones == [("NOT_SENT", {"time_over": True})] * 2


async def test_one_port_that_timed_out_may_have_been_changed(switch) -> None:
    """E571: alone, a port whose answer was lost was "controller unreachable"."""
    switch.answers = {1: httpx.ReadTimeout("no answer")}
    adapter = await _adapter()

    for result in (
        await adapter.change_switch_port(MAC, 1, OFF),
        (await adapter.change_switch_ports(MAC, {1: OFF}))[1],
    ):
        assert result.error_code == "OUTCOME_UNKNOWN"
        assert "it may have been made" in result.error


async def test_ports_have_the_time_of_their_request(switch, monkeypatch) -> None:
    """E571: what does not fit into the time of a page's request is not begun, and said to
    be not sent; what was written is read back in it."""
    monkeypatch.setattr(client_mod, "_PORT_WRITE_SECONDS", 0.2)
    monkeypatch.setattr(client_mod, "_PORTS_READ_BACK_SECONDS", 0.2)
    switch.meanwhile = lambda _writes: time.sleep(0.3)
    adapter = await _adapter()

    with io_policy.time_limit(1.0):
        done = await adapter.change_switch_ports(MAC, dict.fromkeys(range(1, 49), OFF))

    written = switch.written
    assert 1 <= len(written) <= 4 and all(done[n].success for n in written)
    left = [done[n] for n in done if n not in written]
    assert len(left) == 48 - len(written) and {r.error_code for r in left} == {"NOT_SENT"}
    assert "The time for one request was over" in left[0].error


async def test_a_hanging_controller_is_not_waited_for_longer_than_that(switch, monkeypatch) -> None:
    """E571: a request that is not answered ends with the time limit, not 30 seconds later;
    its write may have been made."""
    monkeypatch.setattr(client_mod, "_PORT_WRITE_SECONDS", 0.2)
    monkeypatch.setattr(client_mod, "_PORTS_READ_BACK_SECONDS", 0.2)
    answers = switch.handler
    sent: list[str] = []

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PATCH":
            sent.append(request.url.path)
            await asyncio.sleep(20)
        return await answers(request)

    monkeypatch.setattr(switch, "handler", handler)
    adapter = await _adapter()

    begun = time.monotonic()
    with io_policy.time_limit(1.0):
        done = await adapter.change_switch_ports(MAC, {1: OFF, 2: OFF})

    assert time.monotonic() - begun < 5 and len(sent) == 1
    assert [done[n].error_code for n in (1, 2)] == ["OUTCOME_UNKNOWN", "NOT_SENT"]


async def test_a_priority_somebody_set_is_kept(switch) -> None:
    """E571: 802.1p priority and trust mode were not among what a port has from its profile:
    set during the night, they went with the other settings in the morning."""
    adapter = await _adapter()
    seen, follows = await adapter.read_switch_ports(MAC, [1, 2, 3])
    await adapter.change_switch_ports(MAC, dict.fromkeys((1, 2, 3), OFF), seen)
    switch.ports[2]["dot1pPriority"], switch.ports[3]["trustMode"] = 5, 2

    on = {n: {"poe_enabled": True, "follow_again": follows[n]} for n in (1, 2, 3)}
    done = await adapter.change_switch_ports(MAC, on)

    assert [n for n, result in done.items() if "own_settings" in result.data] == [2, 3]
    assert (switch.ports[2]["dot1pPriority"], switch.ports[3]["trustMode"]) == (5, 2)


async def test_a_port_number_the_list_has_twice_is_refused(switch, monkeypatch) -> None:
    """E571: the switches of a stack each have a port 2. The last one's settings were
    written to whichever the controller took."""
    route = switch.route

    def stacked(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == PORTS:
            return _ok([*copy.deepcopy(list(switch.ports.values())), {"port": 2, "name": "b"}])
        return route(path, params)

    monkeypatch.setattr(switch, "route", stacked)

    done = await (await _adapter()).change_switch_ports(MAC, {1: OFF, 2: OFF, 3: OFF})

    assert [n for n, result in done.items() if result.success] == [1, 3] == switch.written
    assert done[2].error_code == "CONFLICT" and "lists port 2 2 times" in done[2].error


async def test_a_port_that_cannot_be_read_alone_fails_alone(switch) -> None:
    """E571: where the list has less than a port, each port is read alone, and one that was
    not answered failed all the others."""
    switch.left_out_of_the_list = ("tagIds",)
    switch.unreadable = {1, 3}

    done = await (await _adapter()).change_switch_ports(MAC, dict.fromkeys((1, 2, 3, 4), OFF))

    assert [n for n, result in done.items() if result.success] == [2, 4] == switch.written
    assert {done[1].message, done[3].message} == {"General error."}


async def test_a_slow_controller_is_read_again_sooner(switch, monkeypatch) -> None:
    """E571: the switch and its profiles were read again after five ports, whatever those
    took: what somebody changed on a slow controller meanwhile was put back."""
    monkeypatch.setattr(client_mod, "_PORT_READ_AGE", 0.3, raising=False)

    def meanwhile(writes: int) -> None:
        if writes == 1:
            switch.ports[3] |= {"profileVlanOverrideEnable": True, "nativeNetworkId": "net-cams"}
            switch.profiles["prof-1"]["dot1x"] = 2
            for number in (3, 4):
                switch.ports[number]["dot1x"] = 2
            time.sleep(0.4)

    switch.meanwhile = meanwhile

    done = await (await _adapter()).change_switch_ports(MAC, dict.fromkeys((1, 2, 3, 4), OFF))

    assert all(result.success for result in done.values())
    assert switch.ports[3]["nativeNetworkId"] == "net-cams"
    assert [switch.ports[number]["dot1x"] for number in (3, 4)] == [2, 2]


async def test_a_list_is_as_old_as_its_answer(switch, monkeypatch) -> None:
    """E571: the ports read alone to check the list by made it look new. What somebody
    changed on a slow controller while they were read was put back."""
    monkeypatch.setattr(client_mod, "_PORT_READ_AGE", 0.3, raising=False)
    route = switch.route

    def slowly(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == f"{PORTS}/1":
            switch.ports[2] |= {"profileVlanOverrideEnable": True, "nativeNetworkId": "net-cams"}
            time.sleep(0.4)
        return route(path, params)

    monkeypatch.setattr(switch, "route", slowly)

    done = await (await _adapter()).change_switch_ports(MAC, {1: OFF, 2: OFF})

    assert all(result.success for result in done.values())
    assert switch.ports[2]["nativeNetworkId"] == "net-cams"


async def test_a_port_with_power_that_does_not_follow_its_profile_yet(switch) -> None:
    """E571: the first of the two steps gave the port its power. That the second was not
    sent made it "nothing was sent": a schedule took the port for off."""
    switch.profiles["prof-1"]["poe"] = 2
    adapter = await _adapter()
    seen, follows = await adapter.read_switch_ports(MAC, [1, 2])
    await adapter.change_switch_ports(MAC, dict.fromkeys((1, 2), OFF), seen)

    def meanwhile(writes: int) -> None:
        if writes == 2 + 2:  # both off, both on
            switch.answers = {1: httpx.ConnectError("no route")}

    switch.meanwhile = meanwhile
    on = {n: {"poe_enabled": True, "follow_again": follows[n]} for n in (1, 2)}
    done = await adapter.change_switch_ports(MAC, on)

    for number in (1, 2):
        assert switch.ports[number]["poe"] == 1
        assert switch.ports[number]["profileOverrideEnable"] is True
        assert done[number].error_code == "OUTCOME_UNKNOWN"
        assert "has PoE power again, but does not follow" in done[number].error


async def test_ports_read_back_before_the_controller_went_are_a_success(switch) -> None:
    """E571: read alone, as where the list has less than a port. One that got no answer
    made the ones read before it unknown too."""
    switch.left_out_of_the_list = ("tagIds",)
    route = switch.route

    def goes(path: str, params: httpx.QueryParams) -> httpx.Response:
        if len(switch.written) == 3 and path == f"{PORTS}/2":
            raise httpx.ConnectError("no route")
        return route(path, params)

    switch.route = goes

    done = await (await _adapter()).change_switch_ports(MAC, dict.fromkeys((1, 2, 3), OFF))

    assert switch.written == [1, 2, 3]
    assert [n for n, result in done.items() if result.success] == [1]
    assert all("could not be read back" in done[n].error for n in (2, 3))


def _hangs(
    switch: FakeBigSwitch, monkeypatch: pytest.MonkeyPatch, when: Callable[[httpx.Request], bool]
) -> None:
    """The controller takes these requests and does not answer them. For what logs in later."""
    answers = switch.handler

    async def handler(request: httpx.Request) -> httpx.Response:
        if when(request):
            await asyncio.sleep(20)
        return await answers(request)

    monkeypatch.setattr(switch, "handler", handler)


async def test_a_request_freesdn_cut_says_nothing_of_the_controller(switch, monkeypatch) -> None:
    """E571: the end of a pass cut the request of a slow controller, and that was read as a
    controller that is gone: it was paused, with all its switches."""
    monkeypatch.setattr(client_mod, "_PORT_WRITE_SECONDS", 0.2)
    monkeypatch.setattr(client_mod, "_PORTS_READ_BACK_SECONDS", 0.2)
    _hangs(switch, monkeypatch, lambda request: request.method == "PATCH")
    adapter = await _adapter()

    with io_policy.time_limit(1.0):
        done = await adapter.change_switch_ports(MAC, {1: OFF, 2: OFF})

    assert [(r.error_code, r.data) for r in done.values()] == [
        ("OUTCOME_UNKNOWN", {"time_over": True}),
        ("NOT_SENT", {"time_over": True}),
    ]


@pytest.mark.parametrize("own", [True, False], ids=["cut by FreeSDN", "no answer"])
async def test_a_login_says_whose_time_was_over(switch, monkeypatch, own) -> None:
    """E571: both were "connection failed". For a page they still are."""
    adapter = OmadaAdapter(host="omada.invalid", username="u", password="p")
    if own:
        _hangs(switch, monkeypatch, lambda request: request.url.path.endswith("/login"))
    else:
        lost = AsyncMock(side_effect=httpx.ReadTimeout("no answer"))
        monkeypatch.setattr(switch, "handler", lost)

    with io_policy.time_limit(0.5), pytest.raises(AdapterConnectionError) as failed:
        await adapter.connect()

    assert isinstance(failed.value, AdapterOutOfTimeError) is own


async def test_a_controller_still_answers_when_it_does_now(switch, monkeypatch) -> None:
    """E571: what a switch that gives no answer is told from a controller that is gone by.
    An answer kept from before is none."""
    monkeypatch.setattr(omada_adapter, "_STILL_ANSWERS_SECONDS", 0.5)
    gone: list[bool] = []
    _hangs(switch, monkeypatch, lambda _request: bool(gone))
    adapter = await _adapter()
    assert await adapter.get_sites() and await adapter.still_answers() is True

    gone.append(True)

    begun = time.monotonic()
    assert await adapter.still_answers() is False and time.monotonic() - begun < 5


async def test_a_question_cut_by_the_end_of_the_task_has_no_answer(switch, monkeypatch) -> None:
    """E722: the time of the pass was over before a controller that is well could answer.
    That was read as no answer, and the controller was paused with all its switches."""
    asked: list[bool] = []
    _hangs(switch, monkeypatch, lambda _request: bool(asked))
    adapter = await _adapter()
    asked.append(True)

    with io_policy.time_limit(0.3):
        assert await adapter.still_answers() is None


async def test_a_controller_with_many_sites_still_answers(switch, monkeypatch) -> None:
    """E726: it was asked for the list of all its sites, and one that takes longer than four
    seconds for that seemed to be gone: it was paused as long as one of its switches gave no
    answer. One row says as much, and has more time."""
    had: list[float] = []
    answers = switch.handler

    async def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/sites"):
            rows = int(request.url.params["currentPageSize"])
            had.append(io_policy.time_left() or 0.0)
            await asyncio.sleep(20 if rows > 1 else 0)
        return await answers(request)

    monkeypatch.setattr(switch, "handler", handler)
    adapter = await _adapter()

    with io_policy.time_limit(60.0):
        assert await adapter.still_answers() is True
    assert had[-1] > 6


async def test_after_a_lost_answer_the_reading_back_is_short(switch, monkeypatch) -> None:
    """E571: a controller that had gone was waited for twice, 30 seconds each: once for the
    port it did not answer, and once more to read back those before it."""
    monkeypatch.setattr(client_mod, "_PORTS_READ_BACK_SECONDS", 0.5)
    switch.answers = {2: httpx.ReadTimeout("no answer")}
    _hangs(switch, monkeypatch, lambda _request: len(switch.written) == 2)
    adapter = await _adapter()

    begun = time.monotonic()
    done = await adapter.change_switch_ports(MAC, {1: OFF, 2: OFF, 3: OFF})

    assert time.monotonic() - begun < 10
    assert [done[n].error_code for n in (1, 2, 3)] == ["OUTCOME_UNKNOWN"] * 2 + ["NOT_SENT"]
    assert [r.data for r in done.values()] == [
        {"time_over": True},
        {"controller_gone": True},
        {"controller_gone": True},
    ]
