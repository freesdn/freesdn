"""A module lost at startup is named, not hidden (baseline review B24).

A module whose discovery, load, route registration or start failed was logged and
skipped: the registry and the subsystem read healthy, its routes were missing, and no
health check said so.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI

from app import main
from app.api.v1.endpoints import health
from app.core.startup import MODULE_FAILURES, MODULE_FAILURES_ENABLED, SUBSYSTEM_STATUS
from app.modules.base import ModuleLoadError
from app.modules.loader import ModuleLoader


@pytest.fixture(autouse=True)
def clean_failures() -> Iterator[None]:
    MODULE_FAILURES.clear()
    MODULE_FAILURES_ENABLED.clear()
    yield
    MODULE_FAILURES.clear()
    MODULE_FAILURES_ENABLED.clear()


def test_a_module_that_cannot_be_imported_is_recorded(tmp_path: Path) -> None:
    broken = tmp_path / "brokenmod"
    broken.mkdir()
    (broken / "module.py").write_text("raise ImportError('a dependency went missing')\n")
    loader = ModuleLoader(registry=SimpleNamespace(), modules_path=tmp_path)  # type: ignore[arg-type]

    assert loader.discover_modules() == []
    assert MODULE_FAILURES == {"brokenmod": "discover"}


async def test_a_module_that_fails_to_load_is_recorded_and_the_others_load() -> None:
    registry = SimpleNamespace(mark_initialized=lambda: None)
    loader = ModuleLoader(registry=registry)  # type: ignore[arg-type]
    loader._load_order = ["good", "broken"]
    good = SimpleNamespace(id="good")

    async def _load(module_id: str) -> Any:
        if module_id == "broken":
            raise ModuleLoadError(module_id, "on_load raised")
        return good

    loader.load_module = _load  # type: ignore[method-assign]

    assert await loader.load_all_modules() == [good]
    assert MODULE_FAILURES == {"broken": "load"}


def test_a_module_whose_routes_fail_is_recorded() -> None:
    def _no_router() -> Any:
        raise RuntimeError("router import failed")

    module = SimpleNamespace(id="voip", name="VoIP", get_router=_no_router)
    loader = ModuleLoader(registry=SimpleNamespace(modules={"voip": module}))  # type: ignore[arg-type]
    loader.subscribe_event_handlers = lambda: []  # type: ignore[method-assign]

    loader.register_routes(FastAPI())
    assert MODULE_FAILURES == {"voip": "routes"}


class _Rows:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self.rows = rows

    def all(self) -> list[tuple[Any, ...]]:
        return self.rows


async def test_a_start_that_fails_and_a_lost_module_turned_on_are_named(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    org = uuid4()
    answers = [
        _Rows([(org,)]),
        _Rows([("voip", org), ("lost", org), ("fine", org), ("off_elsewhere", uuid4())]),
    ]
    db = SimpleNamespace(execute=lambda _q: _next(answers))
    started: list[str] = []

    async def _start(module_id: str, _org: Any, _db: Any) -> None:
        if module_id == "voip":
            raise RuntimeError("listener port taken")
        started.append(module_id)

    registry = SimpleNamespace(
        modules={"voip": object(), "fine": object()}, start_module_for_org=_start
    )
    monkeypatch.setattr(main, "module_registry", registry)
    MODULE_FAILURES["lost"] = "load"
    MODULE_FAILURES["off_elsewhere"] = "load"

    assert await main._rehydrate_enabled_modules(db) == 1
    assert started == ["fine"]
    assert MODULE_FAILURES == {"lost": "load", "off_elsewhere": "load", "voip": "start"}
    assert sorted(MODULE_FAILURES_ENABLED) == ["lost", "voip"]


async def _next(answers: list[_Rows]) -> _Rows:
    return answers.pop(0)


def test_the_health_detail_names_the_lost_modules_and_readiness_is_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(SUBSYSTEM_STATUS, "modules", "healthy")
    MODULE_FAILURES.update({"voip": "start", "lost": "load"})
    MODULE_FAILURES_ENABLED.add("voip")

    component = health._modules_component(None)

    assert component is not None
    assert component.status == health.HealthStatus.DEGRADED
    assert component.details == {
        "reason": "module(s) failed at startup",
        "failed": {"lost": "load", "voip": "start"},
        "enabled": ["voip"],
    }
    assert SUBSYSTEM_STATUS["modules"] == "healthy"


def test_a_failed_loading_keeps_its_reason_and_says_which_modules() -> None:
    MODULE_FAILURES["lost"] = "discover"
    loading = health.ComponentHealth(
        status=health.HealthStatus.DEGRADED, details={"reason": "failed during startup"}
    )

    component = health._modules_component(loading)

    assert component is not None and component.details is not None
    assert component.details["reason"] == "failed during startup"
    assert component.details["failed"] == {"lost": "discover"}


def test_every_module_up_adds_nothing() -> None:
    assert health._modules_component(None) is None
