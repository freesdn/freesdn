"""Ratchet: a gateway service refuses at stage time a change its applier cannot apply.

Found by the API sweeps of 2026-12-10: services without ``STAGED_WRITES`` staged any
``<vendor>.<area>.<name>`` with 201, and the change could only fail at apply (Proxmox
Ceph and replication, pfSense routing and VPN have no writes at all). Every service with
an ``_APPLY`` table now declares it, and since 2026-12-10 every service has one: a new
service without a table fails here (write the table and declare it).

A service whose applier comes from a vendor base (the UniFi services dispatch through
``GatewayUniFiServiceBase.build_applier`` and their ``APPLY_MAP``) counts too: the first
version of this ratchet looked only at classes defining ``build_applier`` themselves and
missed 8 UniFi services that still staged anything. A base class is not a service.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil

import pytest
from fastapi import HTTPException

import app.services as services_pkg
from app.services.adapter_base import GatewayServiceBase

# Refuses every stage itself, before the hook (409: SDN writes are blocked by design).
EXEMPT = {"proxmox_sdn"}

# No ``_APPLY`` table. Empty since 2026-12-10: keep it so.
NO_TABLE: set[str] = set()


def _services() -> dict[str, tuple[object, type]]:
    """Every service with an applier, its own or a vendor base's; bases left out."""
    classes: list[tuple[str, object, type]] = []
    for info in pkgutil.iter_modules(services_pkg.__path__):
        if not info.name.startswith("adapter_"):
            continue
        module = importlib.import_module(f"app.services.{info.name}")
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if (
                cls.__module__ == module.__name__
                and issubclass(cls, GatewayServiceBase)
                and getattr(cls, "build_applier", None) is not None
            ):
                classes.append((info.name.removeprefix("adapter_"), module, cls))
    bases = {base for _, _, cls in classes for base in cls.__mro__[1:]}
    services = [(n, m, c) for n, m, c in classes if c not in bases]
    names = [n for n, _, _ in services]
    assert len(names) == len(set(names)), "two services in one module"
    return {n: (m, c) for n, m, c in services}


SERVICES = _services()
WITH_TABLE = sorted(n for n, (m, _) in SERVICES.items() if hasattr(m, "_APPLY") and n not in EXEMPT)


def test_the_services_are_found() -> None:
    # 80 since the switch settings no Omada controller offers went, with their service.
    assert len(WITH_TABLE) >= 80
    assert "unifi_dns" in WITH_TABLE  # an applier inherited from the UniFi base
    assert "unifi_common" not in SERVICES  # a base, not a service
    assert set(SERVICES) >= EXEMPT


@pytest.mark.parametrize("name", WITH_TABLE)
def test_a_service_with_an_apply_table_declares_it(name: str) -> None:
    module, cls = SERVICES[name]
    assert cls.STAGED_WRITES is module._APPLY


@pytest.mark.parametrize("name", WITH_TABLE)
def test_an_unknown_change_is_refused_when_staged(name: str) -> None:
    _, cls = SERVICES[name]
    with pytest.raises(HTTPException) as exc:
        cls.__new__(cls).prepare_staged_change(
            feature="zz.not_real.change", operation="create", payload={}, target_id="x"
        )
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)


def test_services_without_a_table_only_shrink() -> None:
    without = {n for n, (m, _) in SERVICES.items() if not hasattr(m, "_APPLY")}
    assert without <= NO_TABLE, f"new service without an _APPLY table: {sorted(without - NO_TABLE)}"
    stale = NO_TABLE - without
    assert not stale, f"has a table now; drop it from NO_TABLE: {sorted(stale)}"
