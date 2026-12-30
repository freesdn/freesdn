# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN template makes a VLAN the brain can route, or says why it cannot.

Found on the lab (2026-12-09):

* the page suggested ``10.{site}.30.0/24`` as a template's subnet, but nothing fills a
  placeholder in. The template was saved and applied as it was, and the VLAN's
  distribution reached the OpenWrt brain: it took an interface with no address and a
  DHCP scope, then the run failed at the address set, after the writes;
* the page asks for no gateway, so a template's VLAN had none, and the brain's
  interface came up with no address;
* creating a template with a gateway address was a 500 (``create_template`` had no
  such argument) and an edit of it was dropped.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.modules.gateway.models import CanonicalVLAN, NetworkRole
from app.modules.gateway.schemas import VLANTemplateCreate, VLANTemplateUpdate
from app.modules.gateway.services.distribution_service import (
    DistributionError,
    DistributionService,
)
from app.modules.gateway.services.template_service import (
    TemplateInvalidError,
    TemplateService,
)

PLACEHOLDER = "10.{site}.78.0/24"


@pytest.mark.parametrize("subnet", [PLACEHOLDER, "10.252.78.0/33", "lan"])
def test_a_subnet_that_is_not_a_cidr_is_refused(subnet) -> None:
    with pytest.raises(ValidationError, match="Invalid CIDR subnet"):
        VLANTemplateCreate(name="t", vlan_id=78, subnet_template=subnet)
    with pytest.raises(ValidationError, match="Invalid CIDR subnet"):
        VLANTemplateUpdate(subnet_template=subnet)


def test_a_gateway_outside_the_subnet_is_refused() -> None:
    with pytest.raises(ValidationError, match="outside"):
        VLANTemplateCreate(
            name="t", vlan_id=78, subnet_template="10.252.78.0/24", gateway_ip_template="10.9.9.1"
        )
    with pytest.raises(ValidationError, match="Invalid gateway"):
        VLANTemplateUpdate(gateway_ip_template="ten.one")


def test_a_template_without_a_gateway_is_valid() -> None:
    body = VLANTemplateCreate(name="t", vlan_id=78, subnet_template="10.252.78.0/24")
    assert body.gateway_ip_template == ""


class _DB:
    """Answers each ``execute`` with the next row (or none) and records what is added."""

    def __init__(self, *rows: Any) -> None:
        self._rows = list(rows)
        self.added: list[Any] = []

    async def scalar(self, _stmt: Any) -> Any:
        return uuid4()  # the site a template is applied to is there (E1714)

    async def execute(self, _stmt: Any) -> Any:
        row = self._rows.pop(0) if self._rows else None
        return SimpleNamespace(scalar_one_or_none=lambda: row)

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def flush(self) -> None:
        return None

    async def refresh(self, _obj: Any) -> None:
        return None


async def test_a_template_with_a_gateway_is_created_with_it() -> None:
    db = _DB(None)
    body = VLANTemplateCreate(
        name="cams",
        vlan_id=78,
        subnet_template="10.252.78.0/24",
        gateway_ip_template="10.252.78.254",
    )

    tmpl = await TemplateService(db).create_template(  # type: ignore[arg-type]
        uuid4(), **body.model_dump(exclude_unset=True)
    )

    assert tmpl.gateway_ip_template == "10.252.78.254"


async def test_an_edit_of_the_gateway_is_kept() -> None:
    tmpl = _template("10.252.78.0/24")
    svc = TemplateService(MagicMock())
    svc.get_template = AsyncMock(return_value=tmpl)  # type: ignore[method-assign]
    svc.db.flush = AsyncMock()
    svc.db.refresh = AsyncMock()

    await svc.update_template(uuid4(), uuid4(), gateway_ip_template="10.252.78.254")

    assert tmpl.gateway_ip_template == "10.252.78.254"


def _template(subnet: str, gateway: str = "") -> Any:
    return SimpleNamespace(
        id=uuid4(),
        name="cams",
        description=None,
        vlan_id=78,
        subnet_template=subnet,
        gateway_ip_template=gateway,
        purpose="general",
        dhcp_enabled=True,
        dhcp_options={},
    )


async def _apply(tmpl: Any) -> tuple[_DB, Any]:
    db = _DB(None)
    svc = TemplateService(db)  # type: ignore[arg-type]
    svc.get_template = AsyncMock(return_value=tmpl)  # type: ignore[method-assign]
    return db, await svc.apply_template(tmpl.id, uuid4(), uuid4())


async def test_a_template_saved_with_a_placeholder_makes_no_vlan() -> None:
    db = _DB(None)
    svc = TemplateService(db)  # type: ignore[arg-type]
    svc.get_template = AsyncMock(return_value=_template(PLACEHOLDER))  # type: ignore[method-assign]

    with pytest.raises(TemplateInvalidError, match="no usable subnet"):
        await svc.apply_template(uuid4(), uuid4(), uuid4())

    assert db.added == []


async def test_a_template_without_a_gateway_gives_the_vlan_the_first_host() -> None:
    _db, vlan = await _apply(_template("10.252.78.0/24"))

    assert (vlan.subnet, vlan.gateway_ip) == ("10.252.78.0/24", "10.252.78.1")


async def test_a_template_with_a_gateway_gives_the_vlan_that_gateway() -> None:
    _db, vlan = await _apply(_template("10.252.78.0/24", "10.252.78.254"))

    assert vlan.gateway_ip == "10.252.78.254"


def _brain_map() -> Any:
    brain = SimpleNamespace(
        role=NetworkRole.BRAIN, device_id=uuid4(), gateway_id=uuid4(), device_type="gateway"
    )
    return SimpleNamespace(assignments=[brain])


@pytest.mark.parametrize(
    ("subnet", "gateway"),
    [
        (PLACEHOLDER, ""),
        ("10.252.78.0/24", ""),
        ("10.252.78.0/24", "10.9.9.1"),
        (None, None),
        ("0.0.0.0/0", "0.0.0.0"),  # an import up to 26.12 that could not read the address
    ],
    ids=["placeholder", "no-gateway", "gateway-outside", "nothing", "not-read"],
)
async def test_the_engine_refuses_a_vlan_its_brain_cannot_route(subnet, gateway) -> None:
    vlan = CanonicalVLAN(
        organization_id=uuid4(),
        site_id=uuid4(),
        vlan_id=78,
        name="cams",
        subnet=subnet,
        gateway_ip=gateway,
    )
    db = MagicMock(execute=AsyncMock(return_value=MagicMock()))

    with pytest.raises(DistributionError, match="Nothing was written"):
        await DistributionService(db).distribute_vlan(vlan, _brain_map())

    db.add.assert_not_called()
