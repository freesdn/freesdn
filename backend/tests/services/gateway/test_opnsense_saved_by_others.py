# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What a load of an OPNsense starts besides FreeSDN's own change: what somebody saved there and
nobody applied, a restored configuration, and what is known of the same firewall under another
address (E729, E766, E879, E880, E881, E1030, E1037, E1277).

The firewall is that of ``test_opnsense_waiting_loads``, behind the real client; real PostgreSQL.
"""

from __future__ import annotations

import copy
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.adapters.exceptions import AdapterError
from app.adapters.opnsense.client import OPNsenseAPIError, OPNsenseClient
from app.api.v1.endpoints import alert_rules as alerts_api
from app.models.alert_rules import AlertRule
from app.models.core import Controller
from app.modules.firewall.models import GatewayConnection
from app.schemas.alert_rules import AlertResponse
from app.services.adapter_opnsense_firewall import FILTER_HISTORY
from app.services.adapter_opnsense_shaper import GatewayOpnsenseShaperService
from app.services.alert_rules import AlertRuleService
from app.services.opnsense_waiting_loads import NOT_RUNNING_KEY, settle, settle_from_poll
from tests.services.gateway.test_opnsense_waiting_loads import (
    _NOT_LOADED,
    _THEIRS,
    ADMIN,
    ADMINS_SAVE,
    BLOCKS,
    FREESDN,
    HARMLESS,
    RULE,
    _admin_blocks,
    _an_admins_alias,
    _announced,
    _apply,
    _asked,
    _blocking,
    _cut_off,
    _filling,
    _Firewall,
    _firing,
    _page_cut_off,
    _page_rule,
    _person,
    _press_apply,
    _resolve,
    _rows,
    _stage,
    _staged_rule,
    _the_load,
    _why_not,
    _wireguard,
    box,  # noqa: F401 - the fixture
)

BY_AN_ADMIN = "rule changes (/firewall_rules_edit.php by admin from 198.51.100.20 at 2026-11-02 "


async def _change(f: Any, door: str) -> Callable[..., Awaitable[Any]]:
    """A change from there that loads the rules, each time it is called."""
    pages, about = f.pages, (f.id, f.org.id)
    if door == "a-page-rule":
        return lambda confirmed=False: pages.push_firewall_rule(
            *about, _page_rule("pass"), confirm_cut_off=confirmed
        )
    if door == "a-nat-rule":
        nat = {"interface": "wan", "source_net": "192.0.2.0/24", "target": "wanip"}
        return lambda confirmed=False: pages.create_live_source_nat_rule(
            *about, nat, confirm_cut_off=confirmed
        )
    if door == "ipsec":
        return lambda confirmed=False: pages.apply_live_ipsec_changes(
            *about, confirm_cut_off=confirmed
        )
    if door == "a-route":
        route = {"network": "198.51.100.0/24", "gateway": "WAN_GW"}
        return lambda confirmed=False: pages.create_live_static_route(
            *about, route, confirm_cut_off=confirmed
        )
    if door == "a-restart":
        return lambda confirmed=False: pages.reboot_live_gateway(*about, confirm_cut_off=confirmed)
    if door == "a-peer":
        return await _wireguard(f, door)
    return await _filling(f, door)


# ── a rule somebody saved and nobody applied (E1277) ─────────────────────────


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize(
    "door",
    ["a-page-rule", "a-nat-rule", "an-alias", "a-staged-load", "ipsec", "a-peer", "a-restart"],
)
async def test_a_rule_that_nobody_applied_is_asked_about(
    box: Any,  # noqa: F811
    has_timer: bool,
    door: str,
) -> None:
    """E1277: an admin saved a rule that blocks FreeSDN and did not press Apply. The next change
    from FreeSDN loaded it, unasked, and what FreeSDN went back to held it too. Applied in
    OPNsense, it runs, and nothing is asked."""
    box.firewall.has_timer = has_timer
    box.firewall.load_rules()
    _admin_blocks(box)()
    change = await _change(box, door)
    saves, sent = len(box.firewall.history), len(box.firewall.calls)

    why = await _why_not(change)

    assert "Saved in OPNsense and not loaded yet: " + BY_AN_ADMIN in why
    assert "Check it under Firewall in OPNsense first, then press Apply there or undo it" in why
    assert len(box.firewall.history) == saves and box.firewall.lets_freesdn_in()
    made = [call for call in box.firewall.calls[sent:] if "apply" in call or "reconfigure" in call]
    assert made == [] and box.firewall.running == {}

    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    if door == "a-staged-load":  # it still loads FreeSDN's own rule
        await change(confirmed=True)
    else:
        box.firewall.load_rules()
        await change()
    assert _THEIRS in box.firewall.running


@pytest.mark.parametrize("since", ["a-load-freesdn-made", "a-restart"])
async def test_without_the_right_to_the_log_it_says_that_it_cannot_tell(
    box: Any,  # noqa: F811
    since: str,
) -> None:
    """E1277: only OPNsense's log says when it loaded its rules. Without the right to read that
    FreeSDN asks about what was saved since the last load it knows of, and names the right."""
    box.firewall.log_readable = False
    box.firewall.load_rules()
    _admin_blocks(box)()
    box.firewall.saved[_THEIRS]["action"] = "pass"
    change = await _change(box, "a-page-rule")

    why = await _why_not(change)

    assert (
        f"cannot tell whether this was loaded since it was saved in OPNsense: {BY_AN_ADMIN}" in why
    )
    assert 'the OPNsense right "Diagnostics: Logs: System" only, which its API key lacks' in why

    if since == "a-restart":
        box.firewall.clock = _clock(last_save=0, started=1, now=2)
    else:
        await change(confirmed=True)
    await change()

    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.clock = _clock(last_save=3, started=1, now=4) if since == "a-restart" else {}
    assert BY_AN_ADMIN in await _why_not(change)


def _clock(**minutes: int) -> dict[str, str]:
    """What the firewall says about its time."""
    names = {"last_save": "config", "started": "boottime", "now": "datetime"}
    at = {names[key]: datetime.now(UTC) + timedelta(minutes=one) for key, one in minutes.items()}
    return {what: f"{one:%a %b %d %H:%M:%S} UTC {one:%Y}" for what, one in at.items()}


@pytest.mark.parametrize("log", ["readable", "not-readable"])
@pytest.mark.parametrize("door", ["a-tunnel", "a-distribution", "the-network-page", "a-bulk-job"])
async def test_where_nobody_can_be_asked_it_is_refused(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    door: str,
    log: str,
) -> None:
    """E1277: refused for what is known not to be loaded, and for nothing else: a tunnel or a
    bulk job cannot be told that FreeSDN lacks a right."""
    box.firewall.log_readable = log == "readable"
    box.firewall.load_rules()
    _admin_blocks(box)()

    why = await _asked(box, door, monkeypatch)

    assert (BY_AN_ADMIN in str(why)) is (log == "readable")
    if why is not None:
        box.firewall.saved[_THEIRS]["action"] = "pass"
        box.firewall.load_rules()
        assert await _asked(box, door, monkeypatch) is None


async def test_a_port_forward_is_refused_as_its_page_cannot_ask(
    box: Any,  # noqa: F811
) -> None:
    """E1277: that page has no such question."""
    box.firewall.load_rules()
    _admin_blocks(box)()
    forward = {"interface": "wan", "target_ip": "192.0.2.5", "destination_port": "8443"}

    with pytest.raises(HTTPException) as refused:
        await box.pages.create_live_port_forward(box.id, box.org.id, forward)

    assert refused.value.status_code == 409 and BY_AN_ADMIN in str(refused.value.detail)
    assert box.firewall.running == {} and list(box.firewall.saved) == [_THEIRS]


async def test_what_freesdn_saved_itself_is_not_asked_about(
    box: Any,  # noqa: F811
) -> None:
    """E1277: its own staged rules wait for their load, and are known."""
    await _staged_rule(box, HARMLESS)
    await _staged_rule(box, HARMLESS)

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert len(box.firewall.running) == 3


def _meanwhile(f: Any, path: str, saves: Callable[[], None]) -> None:
    """Somebody ``saves`` right before FreeSDN's first write to ``path`` gets there: FreeSDN
    has read by then which entry of the history is the newest."""
    answer, left = f.firewall.answer, [saves]

    def _answer(request: Any) -> Any:
        if left and request.url.path.startswith(path):
            left.pop()()
        return answer(request)

    f.firewall.answer = _answer


def _somebody_blocks(f: Any, by: str, path: str) -> Callable[[], None]:
    def _saves() -> None:
        f.firewall.saved[_THEIRS] = dict(BLOCKS)
        f.firewall.keep(by, f"{path} made changes")

    return _saves


async def _applied_pipe(f: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """A staged pipe of the traffic shaper, applied: no load of the rules is about that."""

    async def _get_client(_self: Any, _controller: Any) -> Any:
        return f.firewall.client()

    monkeypatch.setattr(GatewayOpnsenseShaperService, "_get_client", _get_client)
    pipe = await _stage(f, "opnsense.shaper.pipe", {"bandwidth": "10"})
    await _apply(f, pipe, GatewayOpnsenseShaperService)


@pytest.mark.parametrize("log", ["readable", "not-readable"])
@pytest.mark.parametrize("door", ["a-route", "ipsec", "a-page-rule", "a-restart"])
async def test_a_save_in_front_of_freesdns_own_is_not_taken_for_it(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    door: str,
    log: str,
) -> None:
    """E1277: a staged write notes the newest history entry before it, and the first save after
    that one counted as its own. An admin's script saved a rule that blocks FreeSDN in between,
    and the next static route started it, unasked."""
    box.firewall.log_readable = log == "readable"
    box.firewall.load_rules()
    path = "/api/firewall/filter/addRule"
    _meanwhile(box, "/api/trafficshaper/", _somebody_blocks(box, ADMIN, path))
    await _applied_pipe(box, monkeypatch)
    assert [said.split(" ")[0] for _, _, said, _ in box.firewall.history[-2:]] == [
        path,
        "/api/trafficshaper/settings/addPipe",
    ]

    why = await _why_not(await _change(box, door))

    assert f"rule changes ({path} by admin from 198.51.100.20 at 2026-11-02 " in why
    assert box.firewall.lets_freesdn_in() and box.firewall.running == {}


async def test_two_saves_to_one_place_are_not_both_freesdns(
    box: Any,  # noqa: F811
) -> None:
    """E1277: an admin's script and FreeSDN each added a rule in the same moment. The first of
    the two counted as FreeSDN's as it followed the entry FreeSDN noted, and the second as
    FreeSDN had sent one there."""
    box.firewall.load_rules()
    path = "/api/firewall/filter/addRule"
    _meanwhile(box, path, _somebody_blocks(box, ADMIN, path))
    await _staged_rule(box, HARMLESS)

    why = await _why_not(await _change(box, "a-restart"))

    assert f"not loaded yet: rule changes ({path} by admin from 198.51.100.20 at " in why


async def test_a_save_as_freesdns_user_in_front_of_its_own_is_not_dropped(
    box: Any,  # noqa: F811
) -> None:
    """E208: with the API key's user somebody saved between the entry FreeSDN noted and its
    staged rule. That save counted as the rule's own, and going back would have dropped it."""
    path = "/api/firewall/source_nat/addRule"
    _meanwhile(box, "/api/firewall/filter/addRule", _somebody_blocks(box, FREESDN, path))
    await _staged_rule(box, HARMLESS)

    with pytest.raises(HTTPException) as refused:
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert refused.value.status_code == 409
    assert "1 changes made outside FreeSDN were saved since" in str(refused.value.detail)


async def test_freesdns_own_rule_stays_known_when_the_firewalls_clock_was_set(
    box: Any,  # noqa: F811
) -> None:
    """E1277: its own save follows the entry it noted, whatever the two clocks say since."""
    box.firewall.load_rules()
    await _staged_rule(box, HARMLESS)
    box.firewall.clock = _clock(last_save=0, started=-60, now=10)

    await (await _change(box, "a-restart"))()


# ── aliases (E1030, E1037) ───────────────────────────────────────────────────


def _an_admins_ports(f: Any, **changed: Any) -> None:
    """A port alias that a rule uses, loaded, and what an admin saved in it since."""
    alias = {"name": "web_ports", "type": "port", "enabled": "1", "action": "pass"}
    f.firewall.saved[_THEIRS] = {**alias, "content": "443\n8443"}
    f.firewall.keep(ADMIN, "/api/firewall/alias/add_item/ made changes")
    f.firewall.load_rules()
    f.firewall.saved[_THEIRS] = {**f.firewall.saved[_THEIRS], **changed}
    f.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{_THEIRS} made changes")


@pytest.mark.parametrize("has_timer", [True, False], ids=["up-to-26.1", "from-26.7"])
@pytest.mark.parametrize(
    "door",
    [
        "a-route",
        "a-page-rule",
        "a-nat-rule",
        "an-alias",
        "a-staged-load",
        "ipsec",
        "a-peer",
        "a-restart",
    ],
)
async def test_ports_that_nobody_applied_are_asked_about(
    box: Any,  # noqa: F811
    has_timer: bool,
    door: str,
) -> None:
    """E1277: an admin took FreeSDN's port out of the port alias of an allow rule and did not
    press Apply. OPNsense writes the ports into the rules, with a reload that leaves the alias
    tables as they are too: the next static route from FreeSDN started that, unasked."""
    box.firewall.has_timer = has_timer
    _an_admins_ports(box, content="8443", action="block")
    change = await _change(box, door)
    saves = len(box.firewall.history)

    why = await _why_not(change)

    assert "Saved in OPNsense and not loaded yet: port alias web_ports. " in why
    assert "heck it under Firewall > Aliases in OPNsense first, then press Apply there" in why
    assert ("loads its firewall rules with this change" in why) is (
        door in ("a-route", "ipsec", "a-peer")
    )
    assert len(box.firewall.history) == saves and box.firewall.lets_freesdn_in()
    assert box.firewall.running[_THEIRS]["content"] == "443\n8443"

    box.firewall.saved[_THEIRS]["action"] = "pass"
    if door == "a-staged-load":  # it still loads FreeSDN's own rule
        await change(confirmed=True)
    else:
        box.firewall.load_rules(tables=False)
        await change()
    assert box.firewall.running[_THEIRS]["content"] == "8443"


@pytest.mark.parametrize("door", ["a-tunnel", "the-network-page"])
async def test_ports_that_nobody_applied_are_refused_where_nobody_is_asked(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    door: str,
) -> None:
    _an_admins_ports(box, enabled="0", action="block")

    assert "port alias web_ports" in str(await _asked(box, door, monkeypatch))

    box.firewall.saved[_THEIRS]["action"] = "pass"
    box.firewall.load_rules()
    assert await _asked(box, door, monkeypatch) is None


async def test_an_alias_under_a_new_name_is_asked_about(
    box: Any,  # noqa: F811
) -> None:
    """E1277: OPNsense renames it in the rules as well, and with a reload that fills no table the
    rules use an empty one."""
    _an_admins_ports(box, type="host", content="198.51.100.9")
    box.firewall.load_rules()
    box.firewall.saved[_THEIRS]["name"] = "office"
    box.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{_THEIRS} made changes")

    why = await _why_not(await _change(box, "a-route"))

    assert "not loaded yet: alias office (renamed from web_ports). OPNsense loads its" in why


@pytest.mark.parametrize("door", ["a-route", "a-page-rule"])
@pytest.mark.parametrize("log", ["readable", "not-readable"])
@pytest.mark.parametrize("what", ["its-description", "undone", "addresses", "a-new-one"])
async def test_an_alias_change_that_no_rule_shows_is_not_asked_about(
    box: Any,  # noqa: F811
    what: str,
    log: str,
    door: str,
) -> None:
    """E1277: only what such a load starts is a reason to ask: not another order of the ports or
    a description, a change that was taken back, addresses, which are in a table, or an alias no
    rule uses yet."""
    box.firewall.log_readable = log == "readable"
    if what == "addresses":
        _an_admins_ports(box, type="host", content="198.51.100.9")
        box.firewall.load_rules()
        box.firewall.saved[_THEIRS]["content"] = "192.0.2.50"
        box.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{_THEIRS} made changes")
    else:
        _an_admins_ports(box, content="8443\n443")
    if what == "undone":
        for ports in ("8443", "443\n8443"):
            box.firewall.saved[_THEIRS]["content"] = ports
            box.firewall.keep(ADMIN, f"/api/firewall/alias/setItem/{_THEIRS} made changes")
    if what == "a-new-one":
        new = str(uuid4())
        ports = {"name": "more", "type": "port", "enabled": "1", "content": "22", "action": "pass"}
        for made in ("add_item/", f"set_item/{new}"):
            box.firewall.saved[new] = dict(ports)
            box.firewall.keep(ADMIN, f"/api/firewall/alias/{made} made changes")

    await (await _change(box, door))()


async def test_ports_that_cannot_be_compared_are_named_as_that(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1277: without the configuration that was loaded last FreeSDN says that it cannot tell."""
    _an_admins_ports(box, content="8443", action="block")

    async def _refused(_self: Any, _entry: str) -> Any:
        raise OPNsenseAPIError("No", status_code=404)

    monkeypatch.setattr(OPNsenseClient, "aliases_in_entry", _refused)

    why = await _why_not(await _change(box, "a-route"))

    assert "cannot tell whether this was loaded since it was saved in OPNsense" in why
    assert "saved in OPNsense: alias changes (/api/firewall/alias/set_item/" in why
    assert f"(/api/firewall/alias/set_item/{_THEIRS} by admin from 198.51.100.20 at " in why
    assert "could not compare them with the configuration that was loaded last" in why


async def test_an_alias_undone_since_is_named_when_the_load_goes_back_to_it(
    box: Any,  # noqa: F811
) -> None:
    """E1030: an admin saved an alias that blocks FreeSDN, did not apply it, and took it back
    after FreeSDN staged a rule. What is saved is what runs, and nothing was asked; the
    configuration from before that rule holds the alias, and going back filled its table."""
    runs, saved = _NOT_LOADED["added-to-a-block-list"]
    _an_admins_alias(box, runs, saved)
    await _staged_rule(box, HARMLESS)
    box.firewall.saved[_THEIRS] |= {"content": runs, "action": "pass"}
    box.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{_THEIRS} made changes")
    load = (await _the_load(box)).id

    why = await _why_not(lambda: _press_apply(box, load))

    assert "Saved in OPNsense and not loaded yet: alias office" in why
    assert (await _press_apply(box, load, confirmed=True)).status == "applied"


@pytest.mark.parametrize("log", ["readable", "not-readable"])
async def test_an_alias_behind_twenty_others_is_not_taken_for_loaded(
    box: Any,  # noqa: F811
    log: str,
) -> None:
    """E1037: FreeSDN compared the first twenty aliases and took the others for loaded. The log
    says which were saved since they were loaded last, and those come first; without the right
    to read it FreeSDN says that it did not look at all."""
    box.firewall.log_readable = log == "readable"
    for number in range(24):
        alias = {"name": f"a{number}", "type": "host", "enabled": "1", "table": True}
        item = str(uuid4())
        box.firewall.saved[item] = {**alias, "action": "pass", "content": f"192.0.2.{number}"}
        box.firewall.running[item] = dict(box.firewall.saved[item])
        box.firewall.keep(ADMIN, f"/api/firewall/alias/set_item/{item} made changes")
    box.firewall.load_rules()
    _an_admins_alias(box, *_NOT_LOADED["one-in-the-place-of-another"])
    fill = await _filling(box, "an-alias")

    why = await _why_not(fill)

    if log == "readable":
        assert "Saved in OPNsense and not loaded yet: alias office. " in why
    else:
        assert "cannot tell whether this was loaded since it was saved in OPNsense: alias a" in why
        assert "FreeSDN looks at no more than 20 alias tables before a load" in why
    assert box.firewall.lets_freesdn_in()


# ── a restored configuration (E766) ──────────────────────────────────────────


async def test_a_restored_entry_is_asked_about_after_the_record_ended(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E766: with a load that is kept the record of a rule that cut FreeSDN off ends. Somebody
    restored a history entry that holds the rule, and a restart started it with nobody asked."""
    await _page_cut_off(box)
    holds_it, with_it = box.firewall.newest, copy.deepcopy(box.firewall.saved)
    del box.firewall.saved[_blocking(box)]
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _resolve(box)
    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))
    assert await _asked(box, "halt", monkeypatch) is None
    box.firewall.saved = with_it
    box.firewall.keep(ADMIN, f"/api/core/backup/revert_backup/{holds_it} made changes")

    why = str(await _asked(box, "restart", monkeypatch))

    assert "an earlier configuration, restored by admin from 198.51.100.20" in why
    assert "A restart starts them" in why


@pytest.mark.parametrize("form", ["as-it-cut-off", "as-it-was-before"])
async def test_only_the_form_that_cut_off_is_marked_again(
    box: Any,  # noqa: F811
    form: str,
) -> None:
    """E766: a change to an existing rule cut FreeSDN off, and the rule was removed. An entry
    from before that change brought the rule back as it was then, and it was asked about as the
    one that cut FreeSDN off."""
    box.firewall.saved[_THEIRS] = dict(HARMLESS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    box.firewall.load_rules()
    await _apply(box, await _stage(box, RULE, BLOCKS, "update", _THEIRS))
    box.firewall.saved["theirs"] = dict(HARMLESS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    with pytest.raises(HTTPException, match="FreeSDN loaded the previous rules"):
        await _press_apply(box, (await _the_load(box)).id, confirmed=True)
    rule = box.firewall.saved.pop(_THEIRS)
    box.firewall.keep(ADMIN, ADMINS_SAVE)
    await settle_from_poll(box.db, box.id, box.firewall.client())
    (change,) = await _rows(box, RULE)
    assert NOT_RUNNING_KEY not in change.applied_response

    box.firewall.saved[_THEIRS] = rule if form == "as-it-cut-off" else dict(HARMLESS)
    box.firewall.keep(ADMIN, "/diag_confbak.php made changes")
    await settle(box.db, box.id, FILTER_HISTORY, client=box.firewall.client())

    (change,) = await _rows(box, RULE)
    assert (NOT_RUNNING_KEY in change.applied_response) is (form == "as-it-cut-off")


# ── an alert that somebody resolved who may not settle it (E881) ─────────────


@pytest.mark.parametrize("who", ["a-person-who-may", "without-the-permission", "a-rule"])
async def test_the_notification_says_that_nothing_was_settled(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    who: str,
) -> None:
    """E881: resolved by somebody who may not change the firewall, or by a rule, the alert about
    a lockout read as done in the reply and in the notification, settled nothing and came back."""
    await _announced(box, monkeypatch)
    await _cut_off(box)
    (alert,) = await _firing(box)
    alert_id, about = alert.id, alert.title
    # Each but a rule's: as one that was opened again for FreeSDN's own change.
    left_out = ["_fired_announced", *([] if who == "a-rule" else ["_unrecorded_change"])]
    known = alert.extra_metadata.items()
    alert.extra_metadata = {key: held for key, held in known if key not in left_out}
    rule = await box.db.get(AlertRule, alert.rule_id)
    rule.notification_channels, rule.notify_on_resolve = {"webhook": {"enabled": True}}, True
    await box.db.commit()
    sent: list[tuple[str, str]] = []

    async def _dispatch(*, title: str, body: str, **_kwargs: Any) -> list[Any]:
        sent.append((title, body))
        return []

    monkeypatch.setattr("app.services.notification_helpers.dispatch_notifications", _dispatch)
    await AlertRuleService(box.db).deliver_pending_announcements()
    assert [title for title, _ in sent] == [about]
    sent.clear()
    may = who == "a-person-who-may"
    if who == "a-rule":
        alerts = AlertRuleService(box.db)
        await alerts.resolve_alert(alert_id, None, note="by a rule")
        await box.db.commit()
        await alerts.deliver_resolutions()
    else:
        person = await _person(box, ("alert:update", *(("firewall:write",) if may else ())))
        answer = await alerts_api.resolve_alert(alert_id, None, box.db, person)
        assert AlertResponse.model_validate(answer).still_to_settle is not may

    ((title, body),) = sent
    assert title.startswith("[RESOLVED]" if may else "[RESOLVED, NOT SETTLED]")
    assert ("someone with write access to the firewall has to resolve it" in body) is not may


# ── OpenVPN (E729) ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("device", "refused"), [("ovpns1", True), ("ovpnc12", True), ("", False), ("igb1", False)]
)
async def test_an_openvpn_change_waits_only_where_it_reloads_the_rules(
    box: Any,  # noqa: F811
    device: str,
    refused: bool,
) -> None:
    """E729: OPNsense reloads its rules when an instance on an assigned interface comes up, and
    only then. Every change to an instance was refused while a staged rule waited."""
    await _staged_rule(box, HARMLESS)
    box.firewall.openvpn_on = device
    apply = await _stage(box, "opnsense.vpn.openvpn.apply", {})

    if refused:
        assert "waiting to be loaded" in await _why_not(lambda: _press_apply(box, apply))
        assert "/api/openvpn/service/reconfigure" not in box.firewall.calls
    else:
        assert (await _press_apply(box, apply)).status == "applied"
        assert "/api/openvpn/service/reconfigure" in box.firewall.calls


# ── the same firewall under another address (E879) ───────────────────────────


async def _added_again(f: Any, *, removed: bool) -> UUID:
    """The gateway of ``f``, in FreeSDN once more by another address; ``removed``: the first
    one is no longer there."""
    first = await f.db.get(GatewayConnection, f.id)
    again = GatewayConnection(
        **{
            key: getattr(first, key)
            for key in ("org_id", "site_id", "vendor", "port", "verify_ssl", "credentials")
        },
        name="edge by name",
        host="fw.example.com",
        settings={},
        sync_enabled=False,
    )
    f.db.add(again)
    if removed:
        first.deleted_at = (await f.db.get(Controller, f.id)).deleted_at = datetime.now(UTC)
    await f.db.flush()
    about = {"name": again.name, "controller_type": "opnsense", "host": again.host, "port": 443}
    f.db.add(Controller(id=again.id, site_id=f.site.id, **about))
    await f.db.commit()
    return again.id


@pytest.mark.parametrize("door", ["a-page-rule", "ipsec", "a-restart", "an-alias"])
@pytest.mark.parametrize("removed", [True, False], ids=["added-again", "there-twice"])
async def test_what_cut_freesdn_off_is_known_under_another_address(
    box: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
    removed: bool,
    door: str,
) -> None:
    """E879: a rule cut FreeSDN off, and somebody let it in at the console. The same firewall
    added again by its name knew nothing of that, and its next change put the rule into effect.
    Another firewall is not held up for it."""
    box.firewall.refuses_entry = box.firewall.newest
    with pytest.raises(AdapterError, match="did not put the previous configuration back"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("block"))
    box.firewall.refuses_entry, box.firewall.filter_on = None, False
    first, box.id = box.id, await _added_again(box, removed=removed)
    change = await _change(box, door)
    saves = len(box.firewall.history)

    why = await _why_not(change)

    assert box.firewall.lets_freesdn_in() and len(box.firewall.history) == saves
    known = await box.db.get(GatewayConnection, first, populate_existing=True)
    if removed:
        assert "resolves the alert about it" in why
        assert known.host == "fw.example.com" and known.deleted_at is not None
    else:
        assert 'in FreeSDN a second time, as "edge" (192.0.2.1)' in why
        assert 'ettle that with "edge", or remove one of the two' in why

    # Another firewall, with a history of its own.
    known.host = "192.0.2.1"
    await box.db.commit()
    box.firewall.__dict__.update(_Firewall().__dict__)
    await change()


async def _copied(f: Any, since: str) -> tuple[UUID, dict[str, Any]]:
    """The firewall of ``f`` after two changes from FreeSDN, both loaded, and a copy of it with
    all its history. ``since``: what was changed on each of the two after that. Its last change
    waits to be loaded, or cut FreeSDN off; the rule both had then, and the copy."""
    rule = (await _staged_rule(f, HARMLESS)).applied_response["uuid"]
    await _staged_rule(f, HARMLESS)
    await _apply(f, (await _the_load(f)).id)
    state = {key: value for key, value in f.firewall.__dict__.items() if key != "answer"}
    copied = _Firewall()
    copied.__dict__.update(copy.deepcopy(state))
    if since == "one-that-cut-off":
        f.firewall.refuses_entry = f.firewall.newest
        with pytest.raises(AdapterError, match="did not put the previous configuration back"):
            await f.pages.push_firewall_rule(f.id, f.org.id, _page_rule("block"))
    elif since == "the-same-rule-on-both":
        await _apply(f, await _stage(f, RULE, BLOCKS, "update", rule))
    else:
        for _ in range(2 if since == "two" else 1):
            await _staged_rule(f, BLOCKS)
    if since in ("one-to-the-same-place", "the-same-rule-on-both"):
        # An hour later, by the clock of the copy and by FreeSDN's.
        path = f"setRule/{rule}" if since == "the-same-rule-on-both" else "addRule"
        copied.keep(FREESDN, f"/api/firewall/filter/{path} made changes")
        _, *entry = copied.history.pop()
        later = f"config-{datetime.now(UTC).timestamp() + 3600:.0f}.0001.xml"
        copied.history.append((later, *entry))
        copied.saved_when[later] = copied._tick()
        copied.load_rules()
        copied.clock = _clock(last_save=60, started=-600, now=0)
    return rule, dict(copied.__dict__)


@pytest.mark.parametrize("door", ["a-route", "a-page-rule"])
@pytest.mark.parametrize(
    ("since", "removed"),
    [
        ("one", True),
        ("two", True),
        ("one-to-the-same-place", True),
        ("the-same-rule-on-both", True),
        ("one-that-cut-off", True),
        ("one-that-cut-off", False),
    ],
)
async def test_a_copy_of_a_firewall_is_another_one(
    box: Any,  # noqa: F811
    since: str,
    removed: bool,
    door: str,
) -> None:
    """E879: a firewall that was copied from another has its history as well, and with two
    entries of that it was taken for the other one: what waited there held up the copy, and the
    removed record of the first got the address of the copy."""
    _, copied = await _copied(box, since)
    first, box.id = box.id, await _added_again(box, removed=removed)
    box.firewall.__dict__.update(copied)

    await (await _change(box, door))()

    known = await box.db.get(GatewayConnection, first, populate_existing=True)
    assert known.host == "192.0.2.1"
    if since not in ("one-that-cut-off", "two"):
        last = (await _rows(box, RULE))[-1]
        assert (last.status, last.controller_id) == ("applied", first)


async def test_a_deletion_that_waits_is_known_under_another_address(
    box: Any,  # noqa: F811
) -> None:
    """E879: the firewall holds nothing that a deletion made; its history shows the save."""
    rule = (await _staged_rule(box, HARMLESS)).applied_response["uuid"]
    await _staged_rule(box, HARMLESS)
    await _apply(box, (await _the_load(box)).id)
    await _apply(box, await _stage(box, RULE, {}, "delete", rule))
    first, box.id = box.id, await _added_again(box, removed=True)
    box.firewall.clock = _clock(last_save=0, started=-600, now=0)

    await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    known = await box.db.get(GatewayConnection, first, populate_existing=True)
    assert known.host == "fw.example.com"


async def test_what_waits_under_a_removed_record_is_loaded_with_a_way_back(
    box: Any,  # noqa: F811
) -> None:
    """E879: a staged rule that blocks FreeSDN waits, and the gateway is removed and added again
    by its name. The next page rule started it, and FreeSDN went back to a configuration with it
    in."""
    before = box.firewall.newest
    await _staged_rule(box, BLOCKS)
    box.id = await _added_again(box, removed=True)

    with pytest.raises(AdapterError, match="cut"):
        await box.pages.push_firewall_rule(box.id, box.org.id, _page_rule("pass"))

    assert box.firewall.lets_freesdn_in() and box.firewall.saved == {}
    assert f"/api/core/backup/revert_backup/{before}" in box.firewall.calls
    (rule,) = await _rows(box, RULE)
    assert rule.status == "failed"
