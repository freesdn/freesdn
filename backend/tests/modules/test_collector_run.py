# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Unit tests for the dedicated collector runner (app/modules/collector/run.py).

The runner was previously untested — which is how the reload-rebind race and the
no-retry behaviour slipped through. These lock the pure logic: change detection,
env-port single-source, the bind-verification that drives the self-healing retry,
and the per-org merge (incl. the soft-delete-filtered org query path).
"""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.modules.collector import run as collector_run


def _cfg(**kw: object) -> SimpleNamespace:
    base: dict[str, object] = {
        "snmp_enabled": False,
        "snmp_port": 162,
        "snmp_community": "public",
        "syslog_enabled": False,
        "syslog_port": 514,
        "netflow_enabled": False,
        "netflow_port": 2055,
        "allowed_source_ips": [],
    }
    base.update(kw)
    return SimpleNamespace(**base)


def test_the_runner_logs_as_the_server_does(monkeypatch, capsys) -> None:
    """It set up plain logging of its own, without the masking of secrets."""

    async def fails() -> None:
        logging.getLogger("probe").error("Illegal header value b'Token made-up'")

    monkeypatch.setattr(logging.getLogger(), "handlers", [])
    monkeypatch.setattr(collector_run, "_run", fails)

    collector_run.main()

    shown = "".join(capsys.readouterr())
    assert "Illegal header value [REDACTED]" in shown and "made-up" not in shown


# --------------------------------------------------------------------------- #
# _profile_key — change detection
# --------------------------------------------------------------------------- #
def test_profile_key_none_is_empty() -> None:
    assert collector_run._profile_key(None) == ()


def test_profile_key_changes_with_allowlist() -> None:
    a = _cfg(syslog_enabled=True, allowed_source_ips=["10.0.0.0/8"])
    b = _cfg(syslog_enabled=True, allowed_source_ips=["10.0.0.0/8", "192.168.0.0/16"])
    assert collector_run._profile_key(a) != collector_run._profile_key(b)


def test_profile_key_stable_for_same_profile() -> None:
    a = _cfg(syslog_enabled=True, allowed_source_ips=["10.0.0.0/8"])
    b = _cfg(syslog_enabled=True, allowed_source_ips=["10.0.0.0/8"])
    assert collector_run._profile_key(a) == collector_run._profile_key(b)


async def test_the_log_shows_the_profile_without_the_community(
    monkeypatch, caplog, tmp_path
) -> None:
    """E656: each applied profile wrote the SNMP community to the container's log, for
    everybody who reads that log and wherever it is forwarded to."""
    from app.modules.collector.services import manager as manager_module

    started: list[SimpleNamespace] = []

    class _Manager:
        async def start(self, cfg: SimpleNamespace) -> None:
            started.append(cfg)

        async def stop(self) -> None:
            pass

        def status(self) -> dict:
            return {"snmp_trap": {"running": True}}

    async def _merged(_db: object) -> SimpleNamespace:
        return _cfg(snmp_enabled=True, snmp_port=1162, snmp_community="s3cret-traps")

    applied = asyncio.Event()

    async def _published(_manager: object) -> None:
        applied.set()

    monkeypatch.setattr(manager_module, "get_collector_manager", _Manager)
    monkeypatch.setattr(collector_run, "_load_merged_config", _merged)
    monkeypatch.setattr(collector_run, "_publish_status", _published)
    monkeypatch.setattr(collector_run, "_HEARTBEAT", tmp_path / "collector.alive")
    with caplog.at_level(logging.DEBUG):
        running = asyncio.create_task(collector_run._run())
        await asyncio.wait_for(applied.wait(), 10)
        running.cancel()
        with pytest.raises(asyncio.CancelledError):
            await running

    assert started[0].snmp_community == "s3cret-traps"  # the receiver still gets it
    (line,) = [m for m in caplog.messages if "listen profile applied" in m]
    assert "1162" in line
    assert "s3cret-traps" not in caplog.text


class _Receivers:
    """A manager whose trap receiver binds and whose syslog port ``taken`` says is in use;
    ``bound`` are the ports that listen."""

    def __init__(self, taken: set[int]) -> None:
        self.taken = taken
        self.bound: dict[str, int] = {}

    async def start(self, cfg: SimpleNamespace) -> None:
        if cfg.snmp_enabled:
            self.bound.setdefault("snmp_trap", cfg.snmp_port)
        if cfg.syslog_enabled and cfg.syslog_port not in self.taken:
            self.bound.setdefault("syslog", cfg.syslog_port)

    async def stop(self) -> None:
        self.bound.clear()

    async def reload_config(self, cfg: SimpleNamespace) -> None:
        await self.stop()
        await self.start(cfg)

    def status(self) -> dict:
        return {name: {"running": True} for name in self.bound}


async def _bound_after(
    monkeypatch, tmp_path, receivers: _Receivers, profiles: list[SimpleNamespace | None]
) -> list[dict[str, int]]:
    """What listens after each of ``profiles``, read one after the other by the runner."""
    from app.modules.collector.services import manager as manager_module

    left = list(profiles)
    seen: list[dict[str, int]] = []
    done = asyncio.Event()

    async def _merged(_db: object) -> SimpleNamespace | None:
        return left.pop(0) if left else profiles[-1]

    async def _published(_manager: object) -> None:
        seen.append(dict(receivers.bound))
        if len(seen) == len(profiles):
            done.set()

    monkeypatch.setattr(manager_module, "get_collector_manager", lambda: receivers)
    monkeypatch.setattr(collector_run, "_load_merged_config", _merged)
    monkeypatch.setattr(collector_run, "_publish_status", _published)
    monkeypatch.setattr(collector_run, "_HEARTBEAT", tmp_path / "collector.alive")
    monkeypatch.setattr(collector_run, "_POLL_INTERVAL_SECONDS", 0.01)
    running = asyncio.create_task(collector_run._run())
    await asyncio.wait_for(done.wait(), 10)
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    return seen[: len(profiles)]


async def test_switching_off_after_a_partial_bind_stops_what_did_bind(
    monkeypatch, tmp_path
) -> None:
    """E1577: the syslog port was taken, so the profile was never noted as applied, and
    switching both receivers off looked like no change: traps were still taken in."""
    both = _cfg(snmp_enabled=True, snmp_port=1162, syslog_enabled=True, syslog_port=1514)

    seen = await _bound_after(monkeypatch, tmp_path, _Receivers({1514}), [both, both, None, None])

    assert seen == [{"snmp_trap": 1162}, {"snmp_trap": 1162}, {}, {}]


async def test_going_back_to_the_profile_before_a_partial_bind_applies_it(
    monkeypatch, tmp_path
) -> None:
    """E1577: the same for a profile that was changed and changed back."""
    before = _cfg(snmp_enabled=True, snmp_port=1162)
    changed = _cfg(snmp_enabled=True, snmp_port=2162, syslog_enabled=True, syslog_port=1514)

    seen = await _bound_after(
        monkeypatch, tmp_path, _Receivers({1514}), [before, changed, before, before]
    )

    assert seen == [{"snmp_trap": 1162}, {"snmp_trap": 2162}, *[{"snmp_trap": 1162}] * 2]


async def test_switching_off_after_a_start_that_failed_stops_what_did_bind(
    monkeypatch, tmp_path
) -> None:
    """E1577: a start that raises half way leaves a receiver that listens."""

    class _FailsHalfWay(_Receivers):
        async def start(self, cfg: SimpleNamespace) -> None:
            await super().start(cfg)
            raise OSError("no buffer space")

    both = _cfg(snmp_enabled=True, snmp_port=1162, syslog_enabled=True, syslog_port=1514)

    seen = await _bound_after(monkeypatch, tmp_path, _FailsHalfWay({1514}), [both, None, None])

    assert seen == [{"snmp_trap": 1162}, {}, {}]


# --------------------------------------------------------------------------- #
# _port_from_env — deployment owns the listen port
# --------------------------------------------------------------------------- #
def test_port_from_env_default_when_unset(monkeypatch) -> None:
    monkeypatch.delenv("COLLECTOR_SYSLOG_PORT", raising=False)
    assert collector_run._port_from_env("COLLECTOR_SYSLOG_PORT", 514) == 514


def test_port_from_env_override(monkeypatch) -> None:
    monkeypatch.setenv("COLLECTOR_SYSLOG_PORT", "5514")
    assert collector_run._port_from_env("COLLECTOR_SYSLOG_PORT", 514) == 5514


def test_port_from_env_invalid_falls_back(monkeypatch) -> None:
    monkeypatch.setenv("COLLECTOR_SYSLOG_PORT", "not-a-port")
    assert collector_run._port_from_env("COLLECTOR_SYSLOG_PORT", 514) == 514


# --------------------------------------------------------------------------- #
# _all_receivers_bound — the bind check that makes a failed rebind self-heal
# --------------------------------------------------------------------------- #
def _mgr(status: dict) -> SimpleNamespace:
    return SimpleNamespace(status=lambda: status)


def test_all_bound_true_when_enabled_running() -> None:
    mgr = _mgr({"syslog": {"running": True}, "snmp_trap": {"running": False}})
    assert collector_run._all_receivers_bound(mgr, _cfg(syslog_enabled=True)) is True


def test_all_bound_false_when_enabled_not_running() -> None:
    mgr = _mgr({"syslog": {"running": False}})
    assert collector_run._all_receivers_bound(mgr, _cfg(syslog_enabled=True)) is False


def test_all_bound_ignores_disabled_protocols() -> None:
    # snmp not running, but it is also not enabled → still "all bound".
    mgr = _mgr({"syslog": {"running": True}, "snmp_trap": {"running": False}})
    assert collector_run._all_receivers_bound(mgr, _cfg(syslog_enabled=True)) is True


# --------------------------------------------------------------------------- #
# _load_merged_config — merge + env-port single-source + idle cases
# --------------------------------------------------------------------------- #
class _Scalars:
    def __init__(self, items: list) -> None:
        self._items = items

    def all(self) -> list:
        return self._items


class _Res:
    def __init__(self, rows: list | None = None, scalar_list: list | None = None) -> None:
        self._rows = rows or []
        self._scalars = scalar_list or []

    def all(self) -> list:
        return self._rows

    def scalars(self) -> _Scalars:
        return _Scalars(self._scalars)


class _FakeDB:
    """Returns canned results for the 3 selects in _load_merged_config (active orgs,
    orgs that disabled the module, configs) — the select() objects are ignored."""

    def __init__(self, results: list) -> None:
        self._results = results
        self._i = 0

    async def execute(self, *_a: object, **_k: object) -> _Res:
        r = self._results[self._i]
        self._i += 1
        return r


async def test_merged_config_merges_and_unions(monkeypatch) -> None:
    monkeypatch.delenv("COLLECTOR_SYSLOG_PORT", raising=False)
    org = uuid4()
    cfg = _cfg(organization_id=org, syslog_enabled=True, allowed_source_ips=["10.0.0.0/8"])
    db = _FakeDB([_Res(rows=[(org,)]), _Res(rows=[]), _Res(scalar_list=[cfg])])
    merged = await collector_run._load_merged_config(db)
    assert merged is not None
    assert merged.syslog_enabled is True
    assert merged.syslog_port == 514
    assert merged.allowed_source_ips == ["10.0.0.0/8"]


async def test_merged_config_env_port_wins(monkeypatch) -> None:
    monkeypatch.setenv("COLLECTOR_SYSLOG_PORT", "5514")
    org = uuid4()
    cfg = _cfg(organization_id=org, syslog_enabled=True, syslog_port=514)
    db = _FakeDB([_Res(rows=[(org,)]), _Res(rows=[]), _Res(scalar_list=[cfg])])
    merged = await collector_run._load_merged_config(db)
    assert merged is not None
    assert merged.syslog_port == 5514  # deployment env overrides the DB port


async def test_merged_config_none_when_no_eligible_org() -> None:
    db = _FakeDB([_Res(rows=[]), _Res(rows=[]), _Res(scalar_list=[])])
    assert await collector_run._load_merged_config(db) is None


async def test_merged_config_skips_an_org_that_disabled_the_module() -> None:
    org = uuid4()
    db = _FakeDB([_Res(rows=[(org,)]), _Res(rows=[(org,)]), _Res(scalar_list=[])])
    assert await collector_run._load_merged_config(db) is None


async def test_merged_config_none_when_all_protocols_disabled() -> None:
    org = uuid4()
    cfg = _cfg(organization_id=org)  # eligible org, but nothing enabled
    db = _FakeDB([_Res(rows=[(org,)]), _Res(rows=[]), _Res(scalar_list=[cfg])])
    assert await collector_run._load_merged_config(db) is None
