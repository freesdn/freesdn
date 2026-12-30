# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Loading OPNsense's aliases with a way back (E208).

``/api/firewall/alias/reconfigure`` loads every saved filter rule and then fills the alias
tables (26.7, ``AliasController``: ``filter reload skip_alias`` first). FreeSDN called it on
its own: after an alias change on the gateway page, and before the guarded rule load of
"load the staged firewall changes". A rule that cuts FreeSDN off was loaded there, and the
guard that came after it could not open the connection it puts things back over.

``_Firewall`` is a 26.7 as FreeSDN's connections see it: pf keeps an open connection when it
loads rules and refuses a new one a rule blocks. Synthetic HTTP transport; no device.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import signal
import time
from dataclasses import replace
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from celery import Celery
from fastapi import HTTPException

from app.adapters.base import OUTCOME_UNKNOWN
from app.adapters.exceptions import AdapterConnectionError
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import (
    LOAD_NOT_PUT_BACK,
    LOAD_ROLLS_BACK,
    ConfigRestorePoint,
    FirewallLockoutReverted,
    OPNsenseAPIError,
    OPNsenseClient,
    OPNsenseRefusedError,
    load_guard_code,
)
from app.core import task_time_limit, transaction_keepalive
from app.services.adapter_opnsense_firewall import GatewayOpnsenseFirewallService

FREESDN = "198.51.100.9"
API_USER = f"fsdn@{FREESDN}"
ADD_RULE = "/api/firewall/filter/addRule"
RECONFIGURE = "/api/firewall/alias/reconfigure"
ALIAS_ID = "0b5cc7a0-6e15-4c5a-9a59-7f2a1c3d4e5f"
BLOCK_ALL = {"action": "block", "source_net": "any"}
BLOCK_ALIAS = {"action": "block", "source_net": "bad_hosts"}
PASS_ALIAS = {"action": "pass", "source_net": "admins"}


class _Firewall:
    """What is saved and what runs: the rules, and the entries of the alias tables. Every
    save leaves an entry in the history, a savepoint's and OPNsense's own ones too."""

    def __init__(self, *rules: dict[str, Any], **aliases: list[str]) -> None:
        self.config: dict[str, Any] = {"rules": list(rules), "aliases": dict(aliases)}
        self.rules = copy.deepcopy(self.config["rules"])
        self.tables = copy.deepcopy(self.config["aliases"])
        self.history: list[dict[str, Any]] = [copy.deepcopy(self.config)]
        self.made: list[tuple[str, str]] = [("(root)", "Factory configuration")]
        self.calls: list[str] = []
        self.after_saving: Any = None  # called once, after FreeSDN's next save
        self.crowdsec = False  # a plugin that puts its alias back whenever rules are loaded
        self.reconfigure: Any = None  # an answer, or an exception, in place of "ok"
        self.filter_apply: Any = None  # the same for the rules' own load
        self.has_timer = False  # up to 26.1: a savepoint and OPNsense's own timer
        self.armed: list[dict[str, Any]] | None = None
        # One timer at a time (``flock -n``): when this one ends, None while none runs.
        self.timer_ends: float | None = None
        self.timer_looks = 0.0  # how long after a cancel it sees that, and ends
        self.cancel: httpx.Response | None = None  # an answer that cancels nothing
        # So many loads find the lock of OPNsense's own job taken: "ok", and no table filled.
        self.busy = 0
        self.job_runs_after: int | None = None  # that job fills the tables after so many looks
        self.list_fails = 0  # so many reads of the list of aliases are answered with an error
        self.tables_readable = True  # this key may read what is in them
        self.updates: dict[str, int] = {}  # how often the entries of each table changed

    def job_of_every_minute(self) -> None:
        """OPNsense fills the tables of what is saved by itself (``update_tables.py``)."""
        for name, entries in self.config["aliases"].items():
            if entries != self.tables.get(name):
                self.updates[name] = self.updates.get(name, 0) + 1
        self.tables = copy.deepcopy(self.config["aliases"])

    def timer_runs_out(self) -> None:
        """OPNsense puts the rules (not the aliases) of the savepoint back by itself."""
        self.timer_ends = None
        if self.armed is not None:
            self.config["rules"] = copy.deepcopy(self.armed)
            self.rules, self.armed = self.armed, None
            self._keep("/usr/local/opnsense/scripts/filter/rollback_timer.php", "(root)")

    def _keep(self, said: str, by: str = API_USER) -> None:
        self.history.append(copy.deepcopy(self.config))
        self.made.append((by, f"{said} made changes"))

    def save(
        self, *rules: dict[str, Any], said: str = ADD_RULE, by: str = API_USER, **aliases: list[str]
    ) -> ConfigRestorePoint:
        """Staged changes applied on the box: saved, not loaded. The entry before them."""
        before = self.newest
        self.config["rules"] = [*rules, *self.config["rules"]]
        self.config["aliases"].update(aliases)
        self._keep(said, by)
        point = ConfigRestorePoint.from_backup_id(before)
        assert point is not None
        if self.after_saving is not None:
            hook, self.after_saving = self.after_saving, None
            hook()
        return point

    def _load_rules(self) -> None:
        if self.crowdsec and "crowdsec_blocklists" not in self.config["aliases"]:
            self.config["aliases"]["crowdsec_blocklists"] = []
            self._keep("/usr/local/etc/rc.filter_configure", "(root)")
        self.rules = copy.deepcopy(self.config["rules"])

    @property
    def newest(self) -> str:
        return self.entry(len(self.history))

    @staticmethod
    def entry(number: int) -> str:
        return f"config-1796474000.{number:04d}.xml"

    def lets_freesdn_in(self) -> bool:
        for rule in self.rules:
            named = rule["source_net"]
            if named == "any" or FREESDN in self.tables.get(named, []):
                return rule["action"] == "pass"
        return True

    def answer(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append(path)
        body: Any = {"status": "ok"}
        if path == "/api/firewall/filter/savepoint":
            if self.has_timer:
                self._keep(path)
                # The time in config.xml, with two decimals; the file is named after another.
                return httpx.Response(200, json={"status": "ok", "revision": "1796474000.01"})
            return httpx.Response(404, json={"errorMessage": "Endpoint not found"})
        if path.startswith("/api/firewall/filter/apply/"):
            if isinstance(self.filter_apply, Exception):
                raise self.filter_apply
            # It restores the file with exactly this name, and nothing without one.
            wanted = f"config-{path.rsplit('/', 1)[1]}.xml"
            entries = {self.entry(at): was for at, was in enumerate(self.history, start=1)}
            if self.timer_ends is None or self.timer_ends < time.monotonic():
                self.armed = copy.deepcopy(entries[wanted]["rules"]) if wanted in entries else None
                self.timer_ends = time.monotonic() + 60
            self._load_rules()
        elif path.startswith("/api/firewall/filter/cancelRollback/"):
            if self.cancel is not None:
                return self.cancel
            self.armed, self.timer_ends = None, time.monotonic() + self.timer_looks
        elif path == "/api/firewall/filter/apply":
            if isinstance(self.filter_apply, httpx.Response):
                return self.filter_apply
            self._load_rules()
            if isinstance(self.filter_apply, Exception):
                stalled, self.filter_apply = self.filter_apply, None
                raise stalled
        elif path == RECONFIGURE:
            self._load_rules()
            if self.busy:
                self.busy -= 1
            else:
                self.job_of_every_minute()
            if isinstance(self.reconfigure, Exception):
                raise self.reconfigure
            if self.reconfigure is not None:
                return self.reconfigure
        elif path == "/api/core/backup/backups/this":
            body = {
                "items": [
                    {"id": self.entry(number), "username": by, "description": said}
                    for number, (by, said) in reversed(list(enumerate(self.made, start=1)))
                ]
            }
        elif path.startswith("/api/core/backup/revert_backup/"):
            entry = int(path.rsplit(".", 2)[1])
            self.config = copy.deepcopy(self.history[entry - 1])
            self._keep(path)
            body = {"status": "reverted"}
        elif path == "/api/firewall/alias/searchItem" and self.list_fails:
            self.list_fails -= 1
            return httpx.Response(500, json={"errorMessage": "Unexpected error"})
        elif path == "/api/firewall/alias/searchItem":
            body = {
                "rows": [
                    {
                        "uuid": f"id-of-{name}",
                        "enabled": "1",
                        "name": name,
                        "type": "host",
                        "content": "\n".join(content),
                        "current_items": str(len(self.tables.get(name, []))),
                        "last_updated": str(self.updates.get(name, 0)),
                    }
                    for name, content in self.config["aliases"].items()
                ]
            }
        elif path.startswith("/api/firewall/alias_util/list/") and not self.tables_readable:
            return httpx.Response(403, json={"status": 403, "message": "Forbidden"})
        elif path.startswith("/api/firewall/alias_util/list/"):
            name = path.rsplit("/", 1)[1]
            body = {"rows": [{"ip": address} for address in self.tables.get(name, [])]}
            if self.job_runs_after is not None:
                self.job_runs_after -= 1
                if self.job_runs_after == 0:
                    self.job_of_every_minute()
        elif path == "/api/firewall/alias/addItem":
            alias = json.loads(request.content)["alias"]
            self.save(said=path, **{alias["name"]: alias["content"].split("\n")})
            body = {"result": "saved", "uuid": ALIAS_ID}
        elif path == f"/api/firewall/alias/getItem/{ALIAS_ID}":
            body = {"alias": {"name": "bad_hosts"}}
        elif path == f"/api/firewall/alias/setItem/{ALIAS_ID}":
            alias = json.loads(request.content)["alias"]
            self.save(said=path, **{alias["name"]: alias["content"].split("\n")})
            body = {"result": "saved"}
        elif path == f"/api/firewall/alias/delItem/{ALIAS_ID}":
            self.save(said=path, admins=[])
            body = {"result": "deleted"}
        return httpx.Response(200, json=body)

    def connect(self, client: OPNsenseClient) -> OPNsenseClient:
        """``client`` over one connection: opened with its first request, kept by pf
        whatever is loaded then, and closed by a request that times out."""
        connection = SimpleNamespace(open=False)

        def peer(request: httpx.Request) -> httpx.Response:
            if not connection.open and not self.lets_freesdn_in():
                raise httpx.ConnectTimeout("no answer", request=request)
            connection.open = True
            try:
                return self.answer(request)
            except httpx.ReadTimeout:
                connection.open = False
                raise

        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1", transport=httpx.MockTransport(peer)
        )
        return client


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    monkeypatch.setattr(client_module, "_PROBE_PAUSE_SECONDS", 0)
    monkeypatch.setattr(client_module, "_TIMER_ENDS_SECONDS", 0, raising=False)
    monkeypatch.setattr(client_module, "_LATE_LOAD_SECONDS", 0, raising=False)
    monkeypatch.setattr(client_module, "_LOAD_ENDS_SECONDS", 0, raising=False)
    monkeypatch.setattr(client_module, "_FILL_PAUSE_SECONDS", 0, raising=False)


def _client(box: _Firewall, monkeypatch: pytest.MonkeyPatch) -> OPNsenseClient:
    """FreeSDN's client on ``box``, its connection open; every sibling opens its own."""
    real = OPNsenseClient._sibling

    def sibling(self: OPNsenseClient, **kwargs: Any) -> OPNsenseClient:
        return box.connect(real(self, **kwargs))

    monkeypatch.setattr(OPNsenseClient, "_sibling", sibling)
    return box.connect(OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True))


async def _staged_load(
    box: _Firewall, before: ConfigRestorePoint, monkeypatch: pytest.MonkeyPatch
) -> Any:
    """``opnsense.firewall.apply`` as the operator applies it; ``before`` is the entry the
    first waiting staged write recorded, the newest one read right before the load."""
    before = replace(before, newest=box.newest)
    client = _client(box, monkeypatch)
    await client.get_system_status()
    service = GatewayOpnsenseFirewallService(MagicMock())
    service._resolve_controller_or_gateway = AsyncMock()  # type: ignore[method-assign]
    service._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]
    service._restore_point_for_load = AsyncMock(return_value=before)  # type: ignore[method-assign]
    service._mark_undone = AsyncMock(return_value=1)  # type: ignore[method-assign]
    service._mark_also_undone = AsyncMock(return_value=0)  # type: ignore[method-assign]
    change = SimpleNamespace(
        feature="opnsense.firewall.apply",
        operation="create",
        payload={},
        target_id=None,
        controller_id=uuid4(),
        organization_id=uuid4(),
    )
    return await service.build_applier(change)(change)


@pytest.mark.parametrize("stalls", [False, True], ids=["tables-loaded", "tables-time-out"])
@pytest.mark.parametrize(
    "staged",
    [([BLOCK_ALL], {}), ([BLOCK_ALIAS], {"bad_hosts": [FREESDN]})],
    ids=["a-block-rule", "a-block-rule-on-a-new-alias"],
)
async def test_a_staged_load_that_cuts_freesdn_off_is_put_back(
    staged: Any, stalls: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E208: the alias reconfigure had loaded the rule before the guard existed. A rule on
    a new alias blocks FreeSDN only once its table is filled, so FreeSDN looks after both;
    and the tables' own request may time out without taking the way back with it."""
    rules, aliases = staged
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(*rules, **aliases)
    if stalls:
        box.reconfigure = httpx.ReadTimeout("a list is being downloaded")

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert caught.value.status_code == 502
    assert "FreeSDN put the configuration from before the change back" in caught.value.detail


@pytest.mark.parametrize("busy", [1, 3])
async def test_tables_opnsense_left_out_are_loaded_again_before_freesdn_is_sure(
    busy: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1029: OPNsense's job of every minute holds the lock of the tables. A load that comes
    then answers "ok" and fills none; FreeSDN still got in, kept the load, and was out as
    soon as the job ran, with nothing left to put it back."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=[FREESDN])
    box.busy = busy

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    box.job_of_every_minute()
    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_the_job_that_fills_them_while_freesdn_looks_is_seen_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1029: the job itself fills the tables, right after FreeSDN read them as empty (the
    second look; the first is from before the load)."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=[FREESDN])
    box.busy, box.job_runs_after = 1, 2

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_tables_left_out_once_that_let_freesdn_in_are_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1029: the same with a harmless alias ends as a load that worked."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=["192.0.2.7"])
    box.busy = 1

    await _staged_load(box, before, monkeypatch)

    assert box.tables == {"bad_hosts": ["192.0.2.7"]}
    assert box.calls.count(RECONFIGURE) == 2


async def test_tables_that_stay_left_out_are_not_reported_as_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1029: nothing is put back while FreeSDN gets in, but it does not say "loaded"."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=["192.0.2.7"])
    box.busy = 99

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert "was busy with its alias tables" in caught.value.detail
    assert box.config != box.history[0] and box.rules == box.config["rules"]
    assert box.calls.count(RECONFIGURE) == client_module._FILL_LOOKS


async def test_a_load_that_filled_the_tables_is_asked_for_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1029: without the lock in the way nothing is loaded a second time."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=["192.0.2.7"])

    await _staged_load(box, before, monkeypatch)

    assert box.calls.count(RECONFIGURE) == 1


def _restored_with(address: str) -> tuple[_Firewall, ConfigRestorePoint]:
    """After a restore every alias of addresses may be a changed one. Twenty-two of them are not,
    and ``bad_hosts``, listed behind them, gets ``address`` in the place of the one it has."""
    same = {f"same_{number:02d}": ["192.0.2.1"] for number in range(22)}
    box = _Firewall({"action": "pass", "source_net": "any"}, **same, bad_hosts=["192.0.2.7"])
    box._keep("/api/core/backup/revert_backup/config-1796400000.0001.xml", "admin@192.0.2.5")
    before = box.save(BLOCK_ALIAS, bad_hosts=[address], said="/api/firewall/alias/import")
    return box, before


async def test_an_alias_behind_the_twentieth_is_filled_before_freesdn_is_sure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1037: twenty tables are read before a load. The one that mattered came after them, and
    was taken for one with nothing to fill: OPNsense left the load of the tables out, FreeSDN
    kept it, and was out as soon as OPNsense's own job ran."""
    box, before = _restored_with(FREESDN)
    box.busy = 1

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    box.job_of_every_minute()
    assert box.lets_freesdn_in()
    assert box.config == box.history[1]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_a_harmless_alias_behind_the_twentieth_is_loaded_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1037: its table is looked at after the load, with those that were not read before."""
    box, before = _restored_with("192.0.2.8")

    await _staged_load(box, before, monkeypatch)

    assert box.tables["bad_hosts"] == ["192.0.2.8"]
    assert box.calls.count(RECONFIGURE) == 1
    assert "/api/firewall/alias_util/list/bad_hosts" in box.calls


async def test_a_list_that_could_not_be_read_before_the_load_is_no_empty_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1037: the list of aliases was answered with an error right before the load. That counted
    as "nothing to fill", so nobody looked whether the load of the tables had run."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=[FREESDN])
    box.busy = box.list_fails = 1

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    box.job_of_every_minute()
    assert box.lets_freesdn_in()
    assert "put the configuration from before the change back" in caught.value.detail


async def test_tables_nobody_could_look_at_are_not_reported_as_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1037: nothing is put back while FreeSDN gets in, but it does not say "loaded"."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALIAS, bad_hosts=["192.0.2.7"])
    box.list_fails = 99

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert "could not read whether OPNsense filled its alias tables" in caught.value.detail
    assert box.config != box.history[0]


@pytest.mark.parametrize("ran", ["192.0.2.7", None], ids=["one-in-the-place-of-another", "new"])
async def test_a_key_that_may_read_no_table_sees_in_the_list_that_one_was_filled(
    ran: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1037: such a key got no answer about any table, and nobody looked again."""
    held = {"bad_hosts": [ran]} if ran else {}
    box = _Firewall({"action": "pass", "source_net": "any"}, **held)
    box.tables_readable = False
    before = box.save(BLOCK_ALIAS, bad_hosts=[FREESDN], said="/api/firewall/alias/import")
    box.busy = 1

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert "put the configuration from before the change back" in caught.value.detail


async def test_a_key_that_may_read_no_table_loads_them_as_often_as_it_may_need(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1037: nothing shows that a table was filled which holds the same as before. FreeSDN got
    in after each of the loads, and the change is kept."""
    held = {"bad_hosts": ["192.0.2.7"]}
    box = _Firewall({"action": "pass", "source_net": "any"}, **held)
    box.tables_readable = False
    before = box.save(BLOCK_ALIAS, said="/api/firewall/alias/import", **held)

    await _staged_load(box, before, monkeypatch)

    assert box.calls.count(RECONFIGURE) == client_module._FILL_LOOKS
    assert box.config != box.history[0]


@pytest.mark.parametrize("entry", ["config-1796400000.0001.xml", ""])
@pytest.mark.parametrize("has_timer", [False, True], ids=["26.7", "26.1"])
async def test_a_load_with_no_known_way_back_puts_nothing_back_and_says_so(
    has_timer: bool, entry: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E758: the operator loads changes whose restore point FreeSDN does not know. When they
    cut it off, the entry to restore by hand is named, or that there is none to name."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = has_timer
    box.save(BLOCK_ALIAS, bad_hosts=[FREESDN])
    by_hand = ConfigRestorePoint(backup_id=entry, revision=None, own_guard=True, by_hand=True)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, by_hand, monkeypatch)

    said = caught.value.detail
    assert "FreeSDN put nothing back" in said
    assert (f"history entry {entry}, by the firewall's clock" in said) is bool(entry)
    assert ("Restore a configuration from before them on" in said) is (not entry)
    assert not box.lets_freesdn_in() and not [path for path in box.calls if "revert" in path]


async def test_a_load_with_no_known_way_back_that_lets_freesdn_in_is_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E758: OPNsense 26.7 refused such a load for good."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.save(BLOCK_ALIAS, bad_hosts=["192.0.2.7"])
    by_hand = ConfigRestorePoint(backup_id="", revision=None, by_hand=True)

    await _staged_load(box, by_hand, monkeypatch)

    assert box.rules == box.config["rules"] and box.tables == box.config["aliases"]


@pytest.mark.parametrize(
    ("product", "timer"),
    [
        ({"product_version": "25.7.11"}, True),
        ({"product_version": "26.1_4"}, True),
        ({"product_version": "26.7.11"}, False),
        ({"product_version": "26.10"}, False),
        ({"product_version": None}, None),
        (None, None),
    ],
)
async def test_which_opnsense_has_the_rollback_timer(
    product: Any, timer: bool | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E758: up to 26.1. One that does not say its version is not taken to have one, nor to
    have none: a page then asks as it does up to 26.1 (E802)."""
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    monkeypatch.setattr(client, "get_firmware_status", AsyncMock(return_value={"product": product}))
    assert await client.has_rollback_timer() is timer


async def test_a_key_that_may_not_read_the_version_is_asked_not_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E758: a refused read of the version would have ended the load with its error, in place
    of the question whether to go on without a way back."""
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    refused = OPNsenseAPIError("Forbidden", status_code=403)
    monkeypatch.setattr(client, "get_firmware_status", AsyncMock(side_effect=refused))
    assert await client.has_rollback_timer() is None


@pytest.mark.parametrize(
    ("answer", "entries"),
    [
        ({"total": 2, "rows": [{"ip": "192.0.2.7"}, {"ip": "::1"}]}, ["192.0.2.7", "::1"]),
        ({"total": 0, "rows": []}, []),
        ({}, []),
        ([], []),
    ],
)
async def test_what_is_in_an_aliass_table_now(answer: Any, entries: list[str]) -> None:
    """E760: an odd answer holds nothing, so the alias goes on waiting."""
    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    asked: list[str] = []

    def _answer(request: httpx.Request) -> httpx.Response:
        asked.append(f"{request.method} {request.url.path}")
        return httpx.Response(200, json=answer)

    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(_answer)
    )
    assert await client.alias_entries("bad_hosts") == entries
    assert asked == ["GET /api/firewall/alias_util/list/bad_hosts"]


async def test_a_pass_rule_on_a_new_alias_is_no_lockout(monkeypatch: pytest.MonkeyPatch) -> None:
    """E208: with the rules alone loaded, the alias that lets FreeSDN in is still empty."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(PASS_ALIAS, BLOCK_ALL, admins=[FREESDN])

    await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert box.rules == box.config["rules"] and box.tables == {"admins": [FREESDN]}
    assert not [path for path in box.calls if "revert" in path]


async def test_tables_opnsense_refuses_are_said_and_the_rules_stay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A list that cannot be downloaded: OPNsense's own reason, as before, and FreeSDN
    still gets in, so nothing is put back."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save({"action": "block", "source_net": "bad_hosts"}, bad_hosts=["192.0.2.7"])
    box.reconfigure = httpx.Response(
        500, json={"errorTitle": "Alias", "errorMessage": "bad_hosts: fetch failed"}
    )

    with pytest.raises(OPNsenseRefusedError, match="fetch failed"):
        await _staged_load(box, before, monkeypatch)

    assert box.rules == box.config["rules"]
    assert not [path for path in box.calls if "revert" in path]


async def test_up_to_26_1_opnsenses_own_timer_puts_the_staged_rules_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: the timer restores the rules alone, and also when FreeSDN stops meanwhile;
    the staged load had moved to FreeSDN's own guard, which restores the whole
    configuration and needs FreeSDN to be there."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = True
    before = box.save(BLOCK_ALL)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert caught.value.status_code == 502
    assert not [path for path in box.calls if "revert" in path or path == RECONFIGURE]
    box.timer_runs_out()
    assert box.lets_freesdn_in()


@pytest.mark.parametrize("noted", [True, False], ids=["an-entry", "only-a-savepoint"])
async def test_up_to_26_1_the_timer_restores_only_an_entry_of_the_history(
    noted: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E802: with no entry known FreeSDN gave the timer the savepoint's revision, which is in
    no file's name, and said that the rules come back. Nothing did."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = True
    before = box.save(BLOCK_ALL)
    client = _client(box, monkeypatch)
    await client.get_system_status()

    with pytest.raises(AdapterConnectionError) as cut_off:
        await client.apply_firewall_changes(force=True, restore_to=before if noted else None)

    box.timer_runs_out()
    assert box.lets_freesdn_in() is noted
    assert load_guard_code(cut_off.value) == (LOAD_ROLLS_BACK if noted else LOAD_NOT_PUT_BACK)
    assert ("within 60 seconds" in str(cut_off.value)) is noted


@pytest.mark.parametrize("before_it", ["no-entry-known", "kept"])
async def test_up_to_26_1_the_next_load_has_a_timer_of_its_own(
    before_it: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E826: OPNsense starts no second timer while one runs. A load with no entry known had
    one that restores nothing, for a minute when its cancel failed; and one that was
    cancelled ends up to a second later. The next load was said to be taken back, and was not."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = True
    client = _client(box, monkeypatch)
    before = box.save({"action": "pass", "source_net": "192.0.2.7"})
    if before_it == "kept":
        box.timer_looks = 0.5
        monkeypatch.setattr(client_module, "_TIMER_ENDS_SECONDS", 0.6, raising=False)
        await client.apply_firewall_changes(force=True, restore_to=before)
    else:
        box.cancel = httpx.Response(502, text="Bad Gateway")
        await client.apply_firewall_changes(force=True)
        box.cancel = None
    before = box.save(BLOCK_ALL)

    with pytest.raises(AdapterConnectionError, match="within 60 seconds"):
        await client.apply_firewall_changes(force=True, restore_to=before)

    box.timer_runs_out()
    assert box.lets_freesdn_in()


@pytest.mark.parametrize("load", ["page-rule", "staged-rules", "source-nat"])
async def test_up_to_26_1_freesdn_guards_what_the_timer_leaves(
    load: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E742: with an alias or a port forward waiting (``own_guard``) no load is left to
    OPNsense's timer: FreeSDN restores the whole configuration, and gets in again."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = True
    before = box.save(BLOCK_ALL, bad_hosts=["192.0.2.7"])
    before = replace(before, newest=box.newest, own_guard=True)
    client = _client(box, monkeypatch)
    await client.get_system_status()

    with pytest.raises(FirewallLockoutReverted):
        if load == "source-nat":
            await client.apply_source_nat_changes(force=True, restore_to=before)
        else:
            await client.apply_firewall_changes(
                force=True, restore_to=before, aliases=load == "staged-rules"
            )

    assert box.lets_freesdn_in() and box.config == box.history[0]
    assert box.tables == {}
    assert "/api/firewall/filter/savepoint" not in box.calls


async def test_up_to_26_1_the_tables_are_loaded_after_the_rules_were_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: filter/apply fills no alias tables, so the staged load does it itself, under
    FreeSDN's guard: an alias that then blocks FreeSDN is put back."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = True
    before = box.save(BLOCK_ALIAS, bad_hosts=["192.0.2.7"])
    await _staged_load(box, before, monkeypatch)
    assert box.armed is None
    assert box.rules == box.config["rules"] and box.tables == {"bad_hosts": ["192.0.2.7"]}

    before = box.save(bad_hosts=[FREESDN])
    with pytest.raises(HTTPException, match="put the configuration from before the change back"):
        await _staged_load(box, before, monkeypatch)
    assert box.lets_freesdn_in()


async def test_up_to_26_1_freesdns_own_savepoint_is_nobody_elses_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: the savepoint writes a history entry of its own (``savepointAction``), and
    FreeSDN took it for a change somebody made meanwhile. After the alias tables cut it off
    it loaded the configuration from before, then made the cutting one the saved one again,
    and the firewall's next start would have cut FreeSDN off."""
    box = _Firewall(BLOCK_ALIAS, bad_hosts=[])
    box.has_timer = True
    before = box.save(bad_hosts=[FREESDN])

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.made[2] == (API_USER, "/api/firewall/filter/savepoint made changes")
    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_what_opnsense_saves_while_it_loads_rules_is_nobody_elses_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: a plugin's hook in the rule load itself saves an alias it misses (CrowdSec), as
    ``(root)``. Taken for somebody's change, the configuration that cuts FreeSDN off was
    made the saved one again."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.crowdsec = True
    before = box.save(BLOCK_ALL)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert BLOCK_ALL not in box.config["rules"]
    assert "put the configuration from before the change back" in caught.value.detail


def test_up_to_26_1_the_rollback_timers_own_save_is_nobody_elses_change() -> None:
    """E208: the timer that took an earlier load back saves the configuration too, as
    ``(root)``: a later put-back made the cutting one the saved one again for it."""
    entries = [
        client_module.ConfigHistoryEntry("config-1796474000.0003.xml", by, said)
        for by, said in [
            ("(root)", "/usr/local/opnsense/scripts/filter/rollback_timer.php made changes"),
            (API_USER, "/api/firewall/filter/savepoint made changes"),
            ("root@192.0.2.8", "/api/firewall/filter/set_rule/1 made changes"),
        ]
    ]

    assert client_module.saves_by_people(entries) == entries[2:]


@pytest.mark.parametrize("by", ["root@192.0.2.8", API_USER], ids=["another-user", "the-same"])
async def test_an_admins_save_to_the_same_page_of_the_api_is_kept(
    by: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E208: an admin adds an alias right after FreeSDN's own and before the load. The
    history names both by the same path, so it passed as FreeSDN's, and the put-back
    dropped it."""
    box = _Firewall(BLOCK_ALIAS, bad_hosts=[])
    box.after_saving = lambda: box.save(
        said="/api/firewall/alias/addItem", by=by, their_hosts=["192.0.2.7"]
    )
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    adapter._api = _client(box, monkeypatch)

    result = await adapter.create_alias({"name": "bad_hosts", "type": "host", "content": FREESDN})

    assert box.lets_freesdn_in()
    assert box.config["aliases"].get("their_hosts") == ["192.0.2.7"]
    assert result.error_code == client_module.LOAD_RUNS_PREVIOUS


@pytest.mark.parametrize("has_timer", [False, True], ids=["26.7", "26.1"])
async def test_a_put_back_leaves_changes_freesdn_did_not_make_saved(
    has_timer: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E208: somebody else saved a change after the first staged rule. FreeSDN loads the
    rules from before it and then makes the newest configuration the saved one again."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = has_timer
    before = box.save(BLOCK_ALL)
    box.save(their_hosts=["192.0.2.8"])
    saved = copy.deepcopy(box.config)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, replace(before, saved_since=box.newest), monkeypatch)

    assert box.lets_freesdn_in()
    assert box.config == saved
    assert "left the saved configuration as it is" in caught.value.detail
    assert "load again only once it is gone or corrected" in caught.value.detail


@pytest.mark.parametrize("cuts_off", [False, True])
async def test_a_rule_load_that_takes_too_long_is_not_a_lockout(
    cuts_off: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E208: a long rule set loads for longer than a request waits, and FreeSDN put it back
    unasked. It looks first whether it still gets in; when not, the connection that timed
    out is closed, and a second one, opened before the load, is the way back."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALL if cuts_off else PASS_ALIAS, admins=["192.0.2.7"])
    box.filter_apply = httpx.ReadTimeout("still loading")

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    if cuts_off:
        assert box.config == box.history[0]
        assert "put the configuration from before the change back" in caught.value.detail
    else:
        assert box.rules == box.config["rules"] == box.history[1]["rules"]
        assert "OPNsense did not say whether it loaded" in caught.value.detail
        assert "put nothing back" in caught.value.detail


class _SlowFirewall(_Firewall):
    """A firewall whose rules take ``runs_after`` seconds to load, and whose web server
    closes a connection that is idle for ``idle_limit`` or carried 15 requests (lighttpd:
    30 s). The request for the load times out after ``times_out``."""

    idle_limit = 0.15
    runs_after = 0.0
    times_out = 0.0
    refuses_after = 0.0  # how long a new connection waits for an answer it does not get
    history_hangs = False  # once FreeSDN is cut off

    def connect(self, client: OPNsenseClient) -> OPNsenseClient:
        connection = SimpleNamespace(open=False, used=0.0, requests=0)

        async def peer(request: httpx.Request) -> httpx.Response:
            idle = time.monotonic() - connection.used
            if connection.open and (idle > self.idle_limit or connection.requests >= 15):
                connection.open = False
            if not connection.open:
                if not self.lets_freesdn_in():
                    await asyncio.sleep(self.refuses_after)
                    raise httpx.ConnectTimeout("no answer", request=request)
                connection.open, connection.requests = True, 0
            if (
                self.history_hangs
                and request.url.path == "/api/core/backup/backups/this"
                and not self.lets_freesdn_in()
            ):
                connection.open = False
                raise httpx.ReadTimeout("no answer", request=request)
            connection.requests += 1
            if request.url.path == "/api/firewall/filter/apply" and self.times_out:
                wait, self.times_out = self.times_out, 0.0
                asyncio.get_running_loop().call_later(self.runs_after, self.answer, request)
                await asyncio.sleep(wait)
                connection.open = False
                raise httpx.ReadTimeout("still loading", request=request)
            connection.used = time.monotonic()
            return self.answer(request)

        client._client = httpx.AsyncClient(
            base_url="https://192.0.2.1", transport=httpx.MockTransport(peer)
        )
        return client


async def test_the_second_connection_outlives_a_long_load(monkeypatch: pytest.MonkeyPatch) -> None:
    """E208: it was opened before the load and not used while that ran, so the web server
    had closed it by the time the load's own request timed out: no way back was left."""
    monkeypatch.setattr(client_module, "_KEEPALIVE_SECONDS", 0.01)
    box = _SlowFirewall({"action": "pass", "source_net": "any"})
    box.runs_after, box.times_out = 0.5, 0.6
    before = box.save(BLOCK_ALL)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_a_load_that_ends_after_freesdn_looked_is_judged_too(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: FreeSDN looked once, got in, and left; the rules came into effect after that."""
    monkeypatch.setattr(client_module, "_KEEPALIVE_SECONDS", 0.01)
    monkeypatch.setattr(client_module, "_LATE_LOAD_SECONDS", 0.05)
    monkeypatch.setattr(client_module, "_LOAD_ENDS_SECONDS", 0.8, raising=False)
    box = _SlowFirewall({"action": "pass", "source_net": "any"})
    box.runs_after, box.times_out = 0.4, 0.02
    before = box.save(BLOCK_ALL)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)
    await asyncio.sleep(0.5)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


@pytest.mark.parametrize("cuts_off", [False, True])
async def test_a_key_with_rights_for_the_aliases_only_still_loads_them(
    cuts_off: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E208: the load of the rules first needs a right the alias reconfigure does not, so
    such a key saved the alias and never loaded it. The put-back works with it too."""
    box = _Firewall(BLOCK_ALIAS, bad_hosts=[])
    box.filter_apply = httpx.Response(403, json={"status": 403, "message": "Forbidden"})
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    adapter._api = _client(box, monkeypatch)
    content = FREESDN if cuts_off else "192.0.2.7"

    result = await adapter.create_alias({"name": "bad_hosts", "type": "host", "content": content})

    assert box.lets_freesdn_in()
    if cuts_off:
        assert result.error_code == client_module.LOAD_PUT_BACK, result.error
        assert box.config == box.history[0]
    else:
        assert result.success, result.error
        assert box.tables == {"bad_hosts": ["192.0.2.7"]}


@pytest.mark.parametrize("write", ["create", "update", "delete"])
async def test_an_alias_change_that_cuts_freesdn_off_is_put_back(
    write: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E208: on the gateway page. The rules that run name the alias, and its new entries
    block FreeSDN (or no longer let it in)."""
    if write == "delete":
        box = _Firewall(PASS_ALIAS, BLOCK_ALL, admins=[FREESDN])
    else:
        box = _Firewall(BLOCK_ALIAS, bad_hosts=[])
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    adapter._api = _client(box, monkeypatch)
    body = {"name": "bad_hosts", "type": "host", "content": FREESDN}

    if write == "create":
        result = await adapter.create_alias(body)
    elif write == "update":
        result = await adapter.update_alias(ALIAS_ID, body)
    else:
        result = await adapter.delete_alias(ALIAS_ID)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert not result.success and result.error_code == client_module.LOAD_PUT_BACK
    assert "FreeSDN put the configuration from before the change back" in str(result.error)


async def test_an_alias_change_that_lets_freesdn_in_is_loaded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    box = _Firewall(BLOCK_ALIAS, bad_hosts=[])
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    adapter._api = _client(box, monkeypatch)
    body = {"name": "bad_hosts", "type": "host", "content": "192.0.2.7"}

    result = await adapter.create_alias(body)

    assert result.success, result.error
    assert box.tables == {"bad_hosts": ["192.0.2.7"]}
    assert box.calls.count(RECONFIGURE) == 1


async def test_the_way_back_keeps_requests_for_the_put_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: a load that gets no answer for as long as OPNsense may take (130 s; here 1 s is
    200). The reads that keep the way back open were counted anew after the load, and the
    put-back's reload was the request too many for the web server."""
    monkeypatch.setattr(client_module, "_KEEPALIVE_SECONDS", 0.05)
    monkeypatch.setattr(client_module, "_LATE_LOAD_SECONDS", 0.1)
    monkeypatch.setattr(client_module, "_LOAD_ENDS_SECONDS", 0.65)
    box = _SlowFirewall({"action": "pass", "source_net": "any"})
    box.runs_after, box.times_out, box.refuses_after = 0.0, 0.65, 0.04
    before = box.save(BLOCK_ALL)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_a_history_that_does_not_answer_leaves_the_way_back_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: what somebody saved meanwhile was read over the way back itself. A read that
    timed out closed it, and nothing could be put back."""
    monkeypatch.setattr(client_module, "_KEEPALIVE_SECONDS", 0.05)
    box = _SlowFirewall({"action": "pass", "source_net": "any"})
    box.history_hangs = True
    before = box.save(BLOCK_ALL)

    with pytest.raises(HTTPException) as caught:
        await _staged_load(box, before, monkeypatch)

    assert box.lets_freesdn_in()
    assert box.config == box.history[0]
    assert "put the configuration from before the change back" in caught.value.detail


async def test_up_to_26_1_a_load_that_stops_answering_has_no_known_outcome(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: whether the timer started that takes the rules back is not known, and the
    change was recorded as one OPNsense takes back."""
    box = _Firewall({"action": "pass", "source_net": "any"})
    box.has_timer = True
    box.filter_apply = httpx.ReadTimeout("no answer")
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    adapter._api = _client(box, monkeypatch)

    result = await adapter.apply_firewall_changes()

    assert result.error_code == OUTCOME_UNKNOWN
    assert "does not know" in str(result.error)


async def test_the_devices_turn_is_renewed_while_a_load_is_watched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: the load, the look whether FreeSDN gets in and the put-back can take longer
    than the turn a request gets (180 s), and a poll or another write came in between."""
    renewed: list[tuple[Any, float]] = []
    monkeypatch.setattr(
        "app.core.device_slot.prolong", lambda lease, seconds: renewed.append((lease, seconds))
    )
    box = _Firewall({"action": "pass", "source_net": "any"})
    before = box.save(PASS_ALIAS, admins=["192.0.2.7"])
    transaction_keepalive.track_turn("the turn")
    try:
        await _staged_load(box, before, monkeypatch)
    finally:
        transaction_keepalive.untrack_turn("the turn")

    assert ("the turn", 180.0) in renewed


@pytest.mark.skipif(not hasattr(signal, "SIGUSR1"), reason="a worker's limit is a signal")
def test_a_workers_time_limit_waits_for_the_put_back(monkeypatch: pytest.MonkeyPatch) -> None:
    """E208: a distribution's soft time limit ended the guard between the load and the
    put-back, and left the firewall with the rules that cut FreeSDN off. It comes after."""

    class _Limit(Exception):
        """What the worker's signal handler raises."""

    def _limit(*_args: Any) -> None:
        raise _Limit

    class _LimitedFirewall(_Firewall):
        def answer(self, request: httpx.Request) -> httpx.Response:
            answer = super().answer(request)
            if request.url.path == "/api/firewall/filter/apply" and not self.lets_freesdn_in():
                os.kill(os.getpid(), signal.SIGUSR1)
            return answer

    monkeypatch.setattr(task_time_limit, "_THEN_SECONDS", 0.2, raising=False)
    box = _LimitedFirewall({"action": "pass", "source_net": "any"})
    before = box.save(BLOCK_ALL)
    told: list[str] = []

    async def _task() -> None:
        try:
            await _staged_load(box, before, monkeypatch)
        except HTTPException as exc:
            told.append(str(exc.detail))
        await asyncio.sleep(10)  # what the task had left to do

    # Not shared: Celery puts a shared task into every other app's registry too.
    @Celery("lab", set_as_current=False).task(shared=False)
    def distribute() -> None:
        asyncio.run(_task())

    handler = signal.signal(signal.SIGUSR1, _limit)
    try:
        with pytest.raises(_Limit):
            distribute.apply(throw=True)
    finally:
        signal.signal(signal.SIGUSR1, handler)

    assert box.lets_freesdn_in()
    assert len(told) == 1 and "put the configuration from before the change back" in told[0]


@pytest.mark.skipif(not hasattr(signal, "SIGUSR1"), reason="a worker's limit is a signal")
async def test_the_apis_own_handling_of_that_signal_is_left_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E208: to the API's server (gunicorn) the same signal says to open its logs again. A
    load from a page held it back, and sent it to the server again seconds later."""
    came: list[str] = []

    class _RotatedFirewall(_Firewall):
        def answer(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/firewall/filter/apply":
                os.kill(os.getpid(), signal.SIGUSR1)
                came.append("the load went on")
            return super().answer(request)

    box = _RotatedFirewall({"action": "pass", "source_net": "any"})
    before = box.save(PASS_ALIAS, admins=["192.0.2.7"])
    handler = signal.signal(signal.SIGUSR1, lambda *_args: came.append("logs opened"))
    try:
        await _staged_load(box, before, monkeypatch)
    finally:
        signal.signal(signal.SIGUSR1, handler)

    assert came[0] == "logs opened"
