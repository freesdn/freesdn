"""OPNsense and pfSense gateway services refuse at stage time what their applier cannot apply.

Found while sweeping the Proxmox areas (2026-12-10): a gateway service without
``STAGED_WRITES`` staged any ``<vendor>.<area>.<name>`` with 201 and left a change that could
only fail at apply (pfSense routing and VPN have no writes at all). Each service now
declares its apply table; the pfSense hooks that normalize a delete call the base check
first.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil

import pytest
from fastapi import HTTPException

import app.services as services_pkg
from app.services.adapter_base import GatewayServiceBase


def _services() -> dict[str, tuple[object, type]]:
    found: dict[str, tuple[object, type]] = {}
    for info in pkgutil.iter_modules(services_pkg.__path__):
        if not info.name.startswith(("adapter_opnsense_", "adapter_pfsense_")):
            continue
        module = importlib.import_module(f"app.services.{info.name}")
        if not hasattr(module, "_APPLY"):
            continue
        for _, cls in inspect.getmembers(module, inspect.isclass):
            if (
                cls.__module__ == module.__name__
                and issubclass(cls, GatewayServiceBase)
                and "build_applier" in cls.__dict__
            ):
                found[info.name.removeprefix("adapter_")] = (module, cls)
    return found


SERVICES = _services()


def test_every_opnsense_and_pfsense_service_is_covered() -> None:
    assert len([n for n in SERVICES if n.startswith("opnsense_")]) == 12
    assert len([n for n in SERVICES if n.startswith("pfsense_")]) == 9


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_the_apply_table_is_what_can_be_staged(name: str) -> None:
    module, cls = SERVICES[name]
    assert cls.STAGED_WRITES is module._APPLY


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_every_applicable_change_passes_the_check(name: str) -> None:
    module, cls = SERVICES[name]
    svc = cls.__new__(cls)
    for feature, operation in module._APPLY:
        payload, target = GatewayServiceBase.prepare_staged_change(
            svc, feature=feature, operation=operation, payload={"a": 1}, target_id="t"
        )
        assert (payload, target) == ({"a": 1}, "t")


@pytest.mark.parametrize("name", sorted(SERVICES))
def test_an_unknown_change_is_refused_before_anything(name: str) -> None:
    _, cls = SERVICES[name]
    vendor, area = name.split("_", 1)
    with pytest.raises(HTTPException) as exc:
        cls.__new__(cls).prepare_staged_change(
            feature=f"{vendor}.{area}.not_real", operation="create", payload={}, target_id="x"
        )
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)


@pytest.mark.parametrize("name", ["pfsense_routing", "pfsense_vpn"])
def test_read_only_pfsense_areas_stage_nothing(name: str) -> None:
    module, cls = SERVICES[name]
    assert module._APPLY == {}
    with pytest.raises(HTTPException) as exc:
        cls.__new__(cls).prepare_staged_change(
            feature=f"pfsense.{name.split('_')[1]}.route",
            operation="create",
            payload={},
            target_id="x",
        )
    assert "FreeSDN cannot apply it" in str(exc.value.detail)


@pytest.mark.parametrize(
    ("name", "feature"),
    [
        ("pfsense_dhcp", "pfsense.dhcp.static_mapping"),
        ("pfsense_dns", "pfsense.dns.override"),
        ("pfsense_nat", "pfsense.nat.port_forward"),
    ],
)
def test_pfsense_hooks_check_the_table_first(name: str, feature: str) -> None:
    """The delete-key hooks ran their own check only: an operation the table lacks
    (``update`` on these three) was staged and failed at apply."""
    module, cls = SERVICES[name]
    assert (feature, "update") not in module._APPLY
    with pytest.raises(HTTPException) as exc:
        cls.__new__(cls).prepare_staged_change(
            feature=feature, operation="update", payload={}, target_id="x"
        )
    assert exc.value.status_code == 400
    assert "nothing was staged" in str(exc.value.detail)
