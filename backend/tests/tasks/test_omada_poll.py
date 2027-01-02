# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Omada controller monitor → omada.event.* transition logic + alert taxonomy.

Pure (no DB, no Redis, no network): ``_omada_transitions`` decides which
``omada.event.*`` fire given a prev snapshot vs the current alert read — new
alerts (by id SET, normalized to a canonical class), reachability up/down, and
no re-alert on a re-seen alert id.
"""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest

from app.adapters.omada.event_types import (
    DEVICE_OFFLINE,
    FIRMWARE_AVAILABLE,
    GENERIC,
    POE_OVERLOAD,
    ROGUE_AP,
    event_type_for,
    normalize_alert,
    priority_for_level,
)
from app.core.url_secrets import REPLY_TEXT_HIDDEN
from app.tasks.omada_monitor import _omada_snapshot, _omada_transitions


def _ctrl():
    return SimpleNamespace(
        id=uuid.uuid4(), name="OmadaV2", host="192.168.1.250", status="connected"
    )


def _types(evs) -> set[str]:
    return {e.event_type for e in evs}


class TestNormalizeAlert:
    def test_keyword_classes(self) -> None:
        assert normalize_alert("Device", "AP EAP670 went offline") == DEVICE_OFFLINE
        assert normalize_alert("WIDS", "Rogue AP detected on channel 6") == ROGUE_AP
        assert normalize_alert("Switch", "PoE power budget exceeded") == POE_OVERLOAD
        assert normalize_alert("System", "New firmware update available") == FIRMWARE_AVAILABLE
        assert normalize_alert("Device", "Gateway reconnected") == "device_online"

    def test_unknown_is_generic_not_dropped(self) -> None:
        assert normalize_alert("Misc", "something unclassified") == GENERIC
        assert normalize_alert(None, None) == GENERIC

    def test_priority_for_level(self) -> None:
        assert priority_for_level("error") == "high"
        assert priority_for_level("Critical") == "high"
        assert priority_for_level("info") == "normal"
        assert priority_for_level(None) == "normal"


class TestOmadaTransitions:
    def test_new_alert_emits_normalized_event(self) -> None:
        prev = {"reachable": True, "alert_ids": []}
        cur = {
            "alerts": [
                {"id": "a1", "category": "Device", "message": "EAP670 offline", "level": "error"},
            ]
        }
        evs = _omada_transitions(prev, cur, True, _ctrl(), "org-1")
        assert event_type_for(DEVICE_OFFLINE) in _types(evs)
        ev = next(e for e in evs if e.event_type == event_type_for(DEVICE_OFFLINE))
        assert ev.payload["alert_id"] == "a1"
        assert ev.payload["category"] == DEVICE_OFFLINE
        assert ev.payload["raw_category"] == "Device"
        assert str(ev.organization_id) == "org-1"

    def test_an_alert_text_that_may_hold_a_credential_is_hidden(self) -> None:
        """E88: the text is the controller's own, and goes to webhooks and automations."""
        cur = {"alerts": [{"id": "a1", "category": "x", "message": "login: password=hunter2"}]}
        (ev,) = _omada_transitions({"reachable": True, "alert_ids": []}, cur, True, _ctrl(), "o")
        assert ev.payload["message"] == REPLY_TEXT_HIDDEN

    def test_no_realert_on_same_alert_id(self) -> None:
        prev = {"reachable": True, "alert_ids": ["a1"]}
        cur = {"alerts": [{"id": "a1", "category": "Device", "message": "EAP670 offline"}]}
        assert _omada_transitions(prev, cur, True, _ctrl(), "o") == []

    def test_rogue_ap_is_security_category(self) -> None:
        from app.core.events import EventCategory

        prev = {"reachable": True, "alert_ids": []}
        cur = {"alerts": [{"id": "r1", "category": "WIDS", "message": "Rogue AP found"}]}
        ev = next(
            e
            for e in _omada_transitions(prev, cur, True, _ctrl(), "o")
            if e.event_type == event_type_for(ROGUE_AP)
        )
        assert ev.category == EventCategory.SECURITY

    def test_unreachable_then_online(self) -> None:
        evs = _omada_transitions({"reachable": True}, None, False, _ctrl(), "o")
        assert _types(evs) == {"omada.event.controller_unreachable"}
        # staying down → no re-alert
        assert _omada_transitions({"reachable": False}, None, False, _ctrl(), "o") == []
        # recovery
        evs2 = _omada_transitions({"reachable": False}, {"alerts": []}, True, _ctrl(), "o")
        assert "omada.event.controller_online" in _types(evs2)

    def test_alert_cap_bounds_flood(self) -> None:
        prev = {"reachable": True, "alert_ids": []}
        cur = {"alerts": [{"id": str(i), "category": "x", "message": "y"} for i in range(100)]}
        evs = _omada_transitions(prev, cur, True, _ctrl(), "o")
        assert len(evs) == 25  # _MAX_NEW_ALERTS

    def test_snapshot_shape(self) -> None:
        assert _omada_snapshot(False, None) == {"reachable": False}
        snap = _omada_snapshot(True, {"alerts": [{"id": "a1"}, {"id": "a2"}]})
        assert snap["reachable"] is True and snap["alert_ids"] == ["a1", "a2"]


def test_alerts_past_the_cap_are_announced_on_the_next_cycles() -> None:
    """OM-3: the 25 a cycle were announced and the rest marked
    known, so a 26th new alert never ran its automation."""
    prev = {"reachable": True, "alert_ids": []}
    cur = {"alerts": [{"id": str(i), "category": "x", "message": "y"} for i in range(30)]}
    announced: list[str] = []
    for _cycle in range(3):
        evs = _omada_transitions(prev, cur, True, _ctrl(), "o")
        announced += [e.payload["alert_id"] for e in evs if "alert_id" in e.payload]
        prev = _omada_snapshot(True, cur, prev)
    assert announced == [str(i) for i in range(30)]
    assert sorted(prev["alert_ids"], key=int) == [str(i) for i in range(30)]


def _alerts(*ids: str) -> dict:
    return {"alerts": [{"id": i, "category": "x", "message": "y"} for i in ids]}


def test_a_held_alert_off_the_page_is_still_announced_before_newer_ones() -> None:
    """OM-3: the held alerts were remembered only while on the
    newest page; one that fell off it was never announced, and a newer one overtook
    them."""
    page = [str(i) for i in range(100)]  # the newest page, newest first
    prev: dict = {"reachable": True, "alert_ids": []}
    announced: list[str] = []
    pages = [page, ["n1", *page[:99]], *([["n1", *page[:99]]] * 4)]
    for ids in pages:
        cur = _alerts(*ids)
        evs = _omada_transitions(prev, cur, True, _ctrl(), "o")
        announced += [e.payload["alert_id"] for e in evs if "alert_id" in e.payload]
        prev = _omada_snapshot(True, cur, prev)
    assert sorted(announced) == sorted([*page, "n1"])  # each once, "99" included
    assert announced.index("n1") > max(announced.index(i) for i in page)
    assert "alert_pending" not in prev


def test_a_failed_read_keeps_the_backlog_unannounced() -> None:
    """A cycle that could not read the log announces nothing from the backlog, and the
    backlog waits as it was."""
    cur = _alerts(*[str(i) for i in range(30)])
    prev = _omada_snapshot(True, cur, {"reachable": True, "alert_ids": []})
    assert [a["id"] for a in prev["alert_pending"]] == [str(i) for i in range(25, 30)]
    evs = _omada_transitions(prev, {"alerts": None}, True, _ctrl(), "o")
    assert not [e for e in evs if "alert_id" in e.payload]
    assert _omada_snapshot(True, {"alerts": None}, prev)["alert_pending"] == prev["alert_pending"]


class _Bus:
    """An event bus whose publish fails from the ``fail_from``-th event on; with
    ``delivered``, the failing publish reached the API first (its answer was lost)."""

    def __init__(self, fail_from: int | None = None, *, delivered: bool = False) -> None:
        self.fail_from = fail_from
        self.delivered = delivered
        self.sent: list[str] = []
        self.events: list = []
        self.required: list[bool] = []

    async def publish(self, event, *, fanout_required: bool = False) -> None:
        self.required.append(fanout_required)
        failing = self.fail_from is not None and len(self.sent) >= self.fail_from
        if failing and not self.delivered:
            from app.core.events import EventNotDelivered

            raise EventNotDelivered("no subscriber")
        self.sent.append(event.payload.get("alert_id") or event.event_type)
        self.events.append(event)
        if failing:
            raise TimeoutError("the answer to the publish was lost")


async def _cycles(monkeypatch, cur_by_cycle, buses) -> tuple[list[str], dict]:
    """Run the monitor's delivery over cycles: the alerts each cycle reads and the bus
    each cycle publishes on; what went out, and the last saved snapshot."""
    import app.core.events as events_module
    import app.tasks.omada_monitor as monitor

    saved: dict = {}
    monkeypatch.setattr(monitor, "_state_set", lambda cid, snap: saved.update({cid: snap}) is None)
    ctrl = _ctrl()
    out: list[str] = []
    for cur, bus in zip(cur_by_cycle, buses, strict=True):
        monkeypatch.setattr(events_module, "get_event_bus", lambda bus=bus: bus)
        prev = saved.get("c", {"reachable": True, "alert_ids": []})
        # As the poll does: what was not delivered first, then this cycle's events.
        evs = [
            *monitor._queued_events(prev),
            *_omada_transitions(prev, cur, cur is not None, ctrl, "o"),
        ]
        await monitor._deliver("c", _omada_snapshot(cur is not None, cur, prev), evs)
        out += bus.sent
    return out, saved["c"]


async def test_an_alert_whose_event_did_not_go_out_is_announced_next_cycle(monkeypatch) -> None:
    """OM-4: a publish that failed still advanced the
    snapshot, and the worker's publish dropped a failed send: the alert was known and
    never announced. Now each event must reach a process that handles it; the first
    that does not stops the rest, which wait at the head of the backlog in order."""
    cur = _alerts("a1", "a2", "a3")
    buses = [_Bus(fail_from=1), _Bus()]
    out, last = await _cycles(monkeypatch, [cur, cur], buses)
    assert out == ["a1", "a2", "a3"]  # each once, in order
    assert all(buses[0].required) and all(buses[1].required)
    assert sorted(last["alert_ids"]) == ["a1", "a2", "a3"]
    assert "alert_pending" not in last


async def test_a_reachability_change_that_did_not_go_out_is_announced_again(monkeypatch) -> None:
    """OM-4: the controller going down, not delivered, is announced on the next cycle
    it is still down; and coming back, not delivered, holds its alerts back too."""
    out, last = await _cycles(monkeypatch, [None, None], [_Bus(fail_from=0), _Bus()])
    assert out == ["omada.event.controller_unreachable"]
    assert last["reachable"] is False

    cur = _alerts("b1")
    out, last = await _cycles(monkeypatch, [None, cur, cur], [_Bus(), _Bus(fail_from=0), _Bus()])
    assert out == ["omada.event.controller_unreachable", "omada.event.controller_online", "b1"]
    assert last["reachable"] is True


async def test_a_publish_whose_answer_was_lost_goes_out_again_as_the_same_event(
    monkeypatch,
) -> None:
    """OM-4 a publish that raised may have reached
    the API; the retry was made anew under another id, so the automations, which keep
    one run per rule and event id, ran again. It goes out again as it was made."""
    cur = _alerts("a1", "a2")
    buses = [_Bus(fail_from=0, delivered=True), _Bus()]
    out, last = await _cycles(monkeypatch, [cur, cur], buses)
    assert out == ["a1", "a1", "a2"]
    first, again = buses[0].events[0], buses[1].events[0]
    assert (again.id, again.timestamp) == (first.id, first.timestamp)
    assert "event_pending" not in last


async def test_a_controller_back_before_its_outage_went_out_announces_both(monkeypatch) -> None:
    """OM-4 the controller went down, the event did not go out, and it
    was back by the next poll: the old state was put back, so neither change was ever
    announced. Both go out, in order."""
    cur = _alerts("b1")
    out, last = await _cycles(monkeypatch, [None, cur], [_Bus(fail_from=0), _Bus()])
    assert out == ["omada.event.controller_unreachable", "omada.event.controller_online", "b1"]
    assert last["reachable"] is True


class _Store:
    """The state store: ``fail`` lists the saves (counted from 1) that fail."""

    def __init__(self, *fail: int) -> None:
        self.fail = set(fail)
        self.saves = 0
        self.state: dict = {}

    def set(self, cid, snap) -> bool:
        self.saves += 1
        if self.saves in self.fail:
            return False
        self.state[cid] = snap
        return True


async def _run(monkeypatch, store: _Store, cur_by_cycle) -> list:
    """Cycles as the poll runs them, against ``store``; the events that went out."""
    import app.core.events as events_module
    import app.tasks.omada_monitor as monitor

    monkeypatch.setattr(monitor, "_state_set", store.set)
    ctrl, out = _ctrl(), []
    for cur in cur_by_cycle:
        bus = _Bus()
        monkeypatch.setattr(events_module, "get_event_bus", lambda bus=bus: bus)
        prev = store.state.get("c", {"reachable": True, "alert_ids": []})
        evs = [
            *monitor._queued_events(prev),
            *_omada_transitions(prev, cur, cur is not None, ctrl, "o"),
        ]
        await monitor._deliver("c", _omada_snapshot(cur is not None, cur, prev), evs)
        out += bus.events
    return out


async def test_a_cycle_whose_state_cannot_be_saved_publishes_nothing(monkeypatch) -> None:
    """OM-4 a publish that failed and a save that failed lost
    the events. The state is saved with the events queued before they are published; a
    cycle that cannot save it publishes nothing, and the next makes them again."""
    store = _Store(1)
    out = await _run(monkeypatch, store, [_alerts("c1"), _alerts("c1")])
    assert [e.payload.get("alert_id") for e in out] == ["c1"]
    assert "event_pending" not in store.state["c"]


async def test_events_whose_save_after_the_publish_failed_go_out_as_they_were_made(
    monkeypatch,
) -> None:
    """OM-4 the events went out and the save after it failed: the queue saved
    before the publish holds them, and they go out again under their own id and time."""
    store = _Store(2)
    out = await _run(monkeypatch, store, [None, None])
    assert [e.event_type for e in out] == ["omada.event.controller_unreachable"] * 2
    assert (out[0].id, out[0].timestamp) == (out[1].id, out[1].timestamp)
    assert "event_pending" not in store.state["c"]


async def test_two_outages_are_two_events(monkeypatch) -> None:
    """OM-4 a reachability change's id came from a count
    in the snapshot, and a save that failed, or a snapshot lost, made the next outage
    reuse an id, so the automations skipped it as a duplicate. Each change has an id of
    its own; one whose cycle could not be saved went out on none."""
    up = _alerts()
    out = await _run(monkeypatch, _Store(), [None, up, None])
    assert len({e.id for e in out}) == 3
    out = await _run(monkeypatch, _Store(1), [None, up, None])
    assert [e.event_type for e in out] == ["omada.event.controller_unreachable"]


async def test_an_alert_announced_again_is_the_same_event(monkeypatch) -> None:
    """An alert announced again after its snapshot was lost (first-poll behavior) is the
    same event to the automations and Fabric: its id is its controller's and its own."""
    ctrl = _ctrl()
    ids = [
        _omada_transitions({}, _alerts("e1"), True, ctrl, "o")[0].id,
        _omada_transitions({}, _alerts("e1"), True, ctrl, "o")[0].id,
        _omada_transitions({}, _alerts("e2"), True, ctrl, "o")[0].id,
        _omada_transitions({}, _alerts("e1"), True, _ctrl(), "o")[0].id,
    ]
    assert ids[0] == ids[1] and len(set(ids)) == 3


def test_a_state_that_could_not_be_read_is_not_a_first_poll(monkeypatch) -> None:
    """OM-4 a read that failed was taken for a first poll, and the
    snapshot made from nothing was saved over the last one, its queued events with it.
    A read that failed is None (the controller waits); a miss, or a value that is not a
    snapshot, is a first poll."""
    import app.core.celery_app as celery_app
    import app.tasks.omada_monitor as monitor

    class _Redis:
        def __init__(self, value=None, error=None) -> None:
            self.value, self.error = value, error

        def get(self, _key):
            if self.error:
                raise self.error
            return self.value

    for redis, expected in [
        (_Redis(error=ConnectionError("down")), None),
        (_Redis(), {}),
        (_Redis("not json"), {}),
        (_Redis("[1]"), {}),
        (_Redis('{"reachable": false}'), {"reachable": False}),
    ]:
        monkeypatch.setattr(celery_app, "_get_solo_redis", lambda redis=redis: redis)
        assert monitor._state_get("c") == expected


async def _poll(
    monkeypatch, state, *, skipped: bool, saving: bool = True
) -> tuple[dict, list, dict]:
    """One poll of one controller: ``state`` is what the store reads (None: the read
    failed), and ``skipped`` whether the controller's turn is skipped; the poll's result,
    the events that went out and what was saved."""
    import app.core.device_poll as device_poll_module
    import app.core.events as events_module
    import app.modules.poll_gate as poll_gate
    import app.tasks.omada_monitor as monitor

    ctrl = _ctrl()
    ctrl.connection_mode, ctrl.site = "local", SimpleNamespace(organization_id=uuid.uuid4())

    class _Result:
        def scalars(self):
            return SimpleNamespace(all=lambda: [ctrl])

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def execute(self, _stmt):
            return _Result()

    class _Turn:
        reason = "busy"
        skip_kind = "busy"

        def __init__(self) -> None:
            self.skipped = skipped

        def failed(self, _exc) -> None:
            return None

    class _Poll:
        def __init__(self, **_kw) -> None:
            pass

        async def __aenter__(self):
            return _Turn()

        async def __aexit__(self, *_exc):
            return False

    async def _none_disabled(*_a, **_kw):
        return []

    saved: dict = {}
    bus = _Bus()
    monkeypatch.setattr(monitor, "CelerySessionLocal", _Session)
    monkeypatch.setattr(device_poll_module, "device_poll", _Poll)
    monkeypatch.setattr(poll_gate, "orgs_with_module_disabled", _none_disabled)
    monkeypatch.setattr(monitor, "_state_get", lambda _cid: state)
    monkeypatch.setattr(monitor, "_forget_removed", lambda _kept: None)
    monkeypatch.setattr(
        monitor, "_state_set", lambda cid, snap: saving and saved.update({cid: snap}) is None
    )
    monkeypatch.setattr(events_module, "get_event_bus", lambda: bus)
    monkeypatch.setattr(monitor, "_build_omada_adapter", lambda _c: pytest.fail("contacted"))
    result = await monitor._poll_omada_health()
    return result, bus.events, saved


async def test_a_controller_whose_state_was_not_read_is_left_alone(monkeypatch) -> None:
    """OM-4 nothing is polled, published or saved for it."""
    result, out, saved = await _poll(monkeypatch, None, skipped=False)
    assert (result["polled"], result["skipped"], out, saved) == (0, 1, [], {})


async def test_queued_events_go_out_when_the_controller_turn_is_skipped(monkeypatch) -> None:
    """OM-4 the queued events waited for the controller's turn,
    though they need no device."""
    ev = _omada_transitions({}, None, False, _ctrl(), "o")[0]
    state = {"reachable": False, "event_pending": [ev.to_dict()]}
    result, out, saved = await _poll(monkeypatch, state, skipped=True)
    assert result["skipped"] == 1 and [e.id for e in out] == [ev.id]
    [snap] = saved.values()
    assert snap == {"reachable": False}


async def test_a_queued_alert_goes_out_before_a_later_reachability_change(monkeypatch) -> None:
    """OM-4 a reachability change overtook an older alert
    still waiting. Every undelivered event waits in one queue, in order."""
    cur = _alerts("d1")
    out, last = await _cycles(monkeypatch, [cur, None], [_Bus(fail_from=0), _Bus()])
    assert out == ["d1", "omada.event.controller_unreachable"]
    assert "event_pending" not in last


async def test_a_controller_whose_state_was_not_saved_is_not_a_success(monkeypatch) -> None:
    """OM-4 a cycle undone by a save that failed returned
    success with nothing sent."""
    ev = _omada_transitions({}, None, False, _ctrl(), "o")[0]
    state = {"reachable": False, "event_pending": [ev.to_dict()]}
    result, out, _saved = await _poll(monkeypatch, state, skipped=True, saving=False)
    assert (result["success"], result["unsaved"], out) == (False, 1, [])


def test_a_queued_event_is_sent_again_for_twelve_hours() -> None:
    """OM-4 past 12 hours a queued event would start no automation run, and
    sent again past Fabric's claim (a day) it would run a connection again: dropped."""
    from datetime import UTC, datetime, timedelta

    import app.tasks.omada_monitor as monitor

    rows = []
    for hours in (13, 11, 0):
        ev = _omada_transitions({}, None, False, _ctrl(), "o")[0]
        ev.timestamp = datetime.now(UTC) - timedelta(hours=hours)
        rows.append(ev.to_dict())
    naive = dict(
        rows[1],
        id="naive-1",
        timestamp=(datetime.now(UTC) - timedelta(hours=1)).replace(tzinfo=None).isoformat(),
    )
    kept = monitor._queued_events({"event_pending": [*rows, naive]})
    assert [e.id for e in kept] == [rows[1]["id"], rows[2]["id"], naive["id"]]


class _Valkey:
    """The state keys, as the monitor's Valkey client sees them."""

    def __init__(self, *cids: str) -> None:
        self.keys = {f"omada:fabric_health:{c}": "{}" for c in cids} | {"other:key": "x"}
        self.expiry: dict = {}

    def set(self, key, value, ex=None):
        self.keys[key], self.expiry[key] = value, ex

    def scan_iter(self, match, count=None):
        prefix = match.rstrip("*")
        return [k.encode() for k in list(self.keys) if k.startswith(prefix)]

    def delete(self, key):
        self.keys.pop(key.decode() if isinstance(key, bytes) else key, None)


def test_the_state_has_no_expiry_and_a_removed_controller_loses_it(monkeypatch) -> None:
    """OM-4 the state expired after a week, and Valkey's volatile-lru
    evicts a key with an expiry under memory pressure: the next poll was a first poll,
    and a controller still down was announced again under a new id. Without an expiry
    it stays; the state of a controller no longer polled is deleted."""
    import app.core.celery_app as celery_app
    import app.tasks.omada_monitor as monitor

    valkey = _Valkey("c1", "c2", "c3")
    monkeypatch.setattr(celery_app, "_get_solo_redis", lambda: valkey)
    assert monitor._state_set("c1", {"reachable": False}) is True
    assert valkey.expiry == {"omada:fabric_health:c1": None}
    monitor._forget_removed({"c1"})
    assert sorted(valkey.keys) == ["omada:fabric_health:c1", "other:key"]


async def test_a_skipped_poll_drops_the_queued_events_past_their_window(monkeypatch) -> None:
    """OM-4 when every queued event was past _RESEND_FOR and the
    turn was skipped, nothing was saved, and each skipped poll read them again."""
    from datetime import UTC, datetime, timedelta

    ev = _omada_transitions({}, None, False, _ctrl(), "o")[0]
    ev.timestamp = datetime.now(UTC) - timedelta(hours=13)
    state = {"reachable": False, "event_pending": [ev.to_dict()]}
    result, out, saved = await _poll(monkeypatch, state, skipped=True)
    assert (result["success"], out, list(saved.values())) == (True, [], [{"reachable": False}])


def test_the_poll_keeps_the_state_of_every_controller_row(monkeypatch) -> None:
    """OM-4 the poll deleted the state of every controller it did not
    poll, and a controller whose sync was paused for one poll lost its queued events.
    Only a controller whose row is gone loses its state: the kept set is every row,
    deleted to the trash included."""
    import inspect

    import app.tasks.omada_monitor as monitor

    source = inspect.getsource(monitor._poll_omada_health)
    kept = source[source.index("_forget_removed(") :]
    kept = kept[: kept.index("\n        )\n")]
    assert "select(Controller.id).execution_options(include_deleted=True)" in kept
    assert ".where(" not in kept
