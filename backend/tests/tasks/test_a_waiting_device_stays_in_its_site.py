# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E671: a device that waits in several sites of a controller is adopted where it was said.

Omada lists a device that waits for its adoption in every site it may go to. The discovery
made its record in the site it read first, and a rule for that site matched. The listing of
the next site moved the record there in the same run, and the rule's job adopted the device
into that one.

The discovery, the rules, the job, the adapter and the database are real; the client of the
controller is a stand-in.
"""

from __future__ import annotations

from contextlib import nullcontext
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import select

import app.core.runtime_flags as rf
from app.adapters.omada.adapter import OmadaAdapter
from app.api.v1.endpoints import devices
from app.core.dependencies import CurrentUser
from app.models.core import User
from app.models.devices import Device
from app.models.ztp import AdoptionJob, AutoAdoptionRule
from app.services import device_live_read, ztp
from app.services.adapter_factory import build_adapter_for_controller
from app.services.ztp import AdoptionOrchestrator, ZTPEngine
from app.tasks import adoption, discovery
from tests.services.test_writes_reach_the_devices_own_site import _Sites
from tests.tasks.test_discovery_sites_and_status import (  # noqa: F401 - world is a fixture
    _discover,
    _mac,
    _Omada,
    world,
)

_evaluate = ZTPEngine.evaluate_device


class _Controller(_Sites):
    """Two sites that both list the device as waiting; those in ``down`` do not answer."""

    down: tuple[str, ...] = ()

    async def get_devices(self, site_id: str) -> list[dict[str, Any]]:
        if site_id in self.down:
            raise RuntimeError("busy")
        return await super().get_devices(site_id)


@pytest.fixture
async def w(world: Any, monkeypatch: pytest.MonkeyPatch) -> Any:  # noqa: F811
    """site-1 is A here and site-2 is B; a new device waits in both."""
    world.mac = _mac()
    world.omada = _Controller(site_1=[world.mac], site_2=[world.mac])
    world.omada.pending = ("site-1", "site-2")
    world.upstream = ["site-1", "site-2"]
    world.ctrl.config = {"username": "u", "password": "p"}
    world.ctrl.site_mappings = {"site-1": str(world.a.id), "site-2": str(world.b.id)}
    world.user = CurrentUser(
        user=User(
            id=uuid4(),
            email=f"{uuid4().hex[:10]}@example.com",
            organization_id=world.org.id,
            role="org_admin",
            hashed_password="x",
            is_active=True,
        ),
        permissions=["*"],
    )
    await world.db.commit()

    def adapter(*args: Any) -> Any:
        built: Any = build_adapter_for_controller(*args)
        built._client = world.omada
        return built

    class _Lists(_Omada):
        async def discover_devices(self) -> list[Any]:
            real = adapter(world.ctrl)
            found = await real.discover_devices()
            self.sites_not_read = getattr(real, "sites_not_read", ())
            return list(found)

    async def page(device: Device, *_more: Any) -> Any:
        return adapter(world.ctrl, device)

    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    monkeypatch.setattr(ZTPEngine, "evaluate_device", _evaluate)
    monkeypatch.setattr(adoption.execute_adoption, "delay", lambda _job: None)
    monkeypatch.setattr(discovery, "build_adapter_for_controller", lambda *_a, **_k: _Lists(world))
    monkeypatch.setattr(ztp, "build_adapter_for_controller", adapter)
    monkeypatch.setattr(devices, "_get_adapter_for_device", page)
    monkeypatch.setattr(device_live_read, "take_device_turn", AsyncMock())
    monkeypatch.setattr(OmadaAdapter, "connect", AsyncMock(return_value=True))
    monkeypatch.setattr(OmadaAdapter, "disconnect", AsyncMock())
    return world


async def _rule(w: Any, **sites: Any) -> AutoAdoptionRule:
    rule = AutoAdoptionRule(organization_id=w.org.id, name="all", enabled=True, **sites)
    w.db.add(rule)
    await w.db.commit()
    return rule


async def _found(w: Any) -> Device:
    return (await w.db.scalars(select(Device).where(Device.mac_address == w.mac))).one()


async def _at(w: Any) -> tuple[str, str]:
    """The site of the record here, and the controller's own one that is stored with it."""
    device = await _found(w)
    await w.db.refresh(device)
    name = {w.a.id: "A", w.b.id: "B"}[device.site_id]
    return name, device.device_metadata["_omada_site_id"]


async def _run_the_job(w: Any) -> dict[str, Any]:
    job = (await w.db.scalars(select(AdoptionJob))).one()
    orchestrator = AdoptionOrchestrator(ledger_session_factory=lambda: nullcontext(w.db))
    return await orchestrator._step_adopt(await _found(w), job, w.db)


async def test_a_rule_for_a_site_adopts_into_that_one(w: Any) -> None:
    await _rule(w, match_site_id=w.a.id)

    for _ in range(3):
        await _discover(w)
        assert await _at(w) == ("A", "site-1")

    assert (await _run_the_job(w))["success"] is True
    assert w.omada.written == [("adopt_device", "site-1", w.mac)]


async def test_a_rule_that_moves_the_device_adopts_it_there(w: Any) -> None:
    await _rule(w, match_site_id=w.a.id, target_site_id=w.b.id)
    await _discover(w)
    await _discover(w)

    assert (await _at(w))[0] == "B"
    assert (await _run_the_job(w))["success"] is True
    assert w.omada.written == [("adopt_device", "site-2", w.mac)]


async def test_a_rule_without_a_site_leaves_the_choice_to_a_person(w: Any) -> None:
    """Each site is as good as the other. By hand it goes to the site that the page shows."""
    await _rule(w)
    await _discover(w)

    refused = await _run_the_job(w)

    assert w.omada.written == [] and refused["success"] is False
    assert "Adopt it by hand from its page" in refused["error"]
    assert "give the auto-adoption rule a site" in refused["error"]
    shown, _stored = await _at(w)
    await devices.adopt_device((await _found(w)).id, w.user, w.db)
    into = {"A": "site-1", "B": "site-2"}[shown]
    assert w.omada.written == [("adopt_device", into, w.mac)]


@pytest.mark.parametrize(
    ("given", "into"), [("match_site_id", "site-1"), ("target_site_id", "site-2")]
)
async def test_the_job_does_it_once_the_rule_has_a_site(w: Any, given: str, into: str) -> None:
    """As the refusal says: a rule is asked for a new device only, so its job is retried."""
    rule = await _rule(w)
    await _discover(w)
    assert (await _run_the_job(w))["success"] is False
    setattr(rule, given, w.a.id if into == "site-1" else w.b.id)
    await w.db.commit()

    assert (await _run_the_job(w))["success"] is True

    assert w.omada.written == [("adopt_device", into, w.mac)]
    assert await _at(w) == ({"site-1": "A", "site-2": "B"}[into], into)
    await _discover(w)
    assert await _at(w) == ({"site-1": "A", "site-2": "B"}[into], into)


async def test_the_device_moves_when_its_site_does_not_list_it_any_more(w: Any) -> None:
    await _discover(w)
    assert await _at(w) == ("A", "site-1")
    w.omada.down = ("site-1",)
    await _discover(w)
    assert await _at(w) == ("A", "site-1")  # it may still list it

    w.omada.down = ()
    w.omada.devices["site-1"] = []
    await _discover(w)
    assert await _at(w) == ("B", "site-2")

    w.omada.devices["site-1"] = [w.mac]  # listed there again: it stays in the one it is in
    await _discover(w)
    assert await _at(w) == ("B", "site-2")

    w.omada.pending = ("site-2",)  # adopted on the controller itself
    await _discover(w)
    assert await _at(w) == ("A", "site-1")
