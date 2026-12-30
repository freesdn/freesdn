# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A VLAN FreeSDN creates keeps the controller's own id for it.

A controller sync imports VLANs by the id the controller's VLAN list gives them
(``controller_sync``: ``id``, else ``networkId``). The VLAN page's create kept only
an OPNsense ``uuid`` and Distribute only a dict answer's ``id``; UniFi answers its
create with a list, so an Omada or UniFi VLAN made in FreeSDN came back as a second
record on the next sync (PLAN-27.01.md, the VLAN page row). The id is now read from
the controller's list on the open adapter right after the create, and only when
exactly one VLAN there has the tag.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.api.v1.endpoints import network as ep
from app.services import vlan_records


@pytest.fixture(autouse=True)
def _no_other_record_holds_the_vlan(monkeypatch: pytest.MonkeyPatch) -> None:
    """This file's session is a stand-in: whether another record already changes a VLAN
    a create made (and the lock it is checked under) is tested on PostgreSQL in
    ``tests/api/test_vlan_manage_step.py``."""

    async def _none(*_args: Any, **_kwargs: Any) -> bool:
        return False

    async def _no_lock(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(ep.vlan_records, "writer_elsewhere", _none)
    monkeypatch.setattr(ep.vlan_records, "lock_controller", _no_lock)


class _Listing:
    """A UniFi-like adapter: the create answers a list, ``get_vlans`` the ids."""

    def __init__(self, created: AdapterResult, listed: Any) -> None:
        self.created = created
        self.listed = listed
        self.lists = 0

    async def __aenter__(self) -> _Listing:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def create_vlan(self, *args: Any, **kwargs: Any) -> AdapterResult:
        return self.created

    async def get_vlans(self, site_id: str | None = None) -> Any:
        self.lists += 1
        if isinstance(self.listed, Exception):
            raise self.listed
        return self.listed


CREATED = AdapterResult.ok(data=[{"_id": "u-net-30", "vlan": 30}])
LISTED = AdapterResult.ok(data=[{"id": "u-net-1", "vlan_id": 1}, {"id": "u-net-30", "vlan_id": 30}])


async def _page_create(monkeypatch: pytest.MonkeyPatch, adapter: _Listing) -> tuple[Any, Any]:
    net = SimpleNamespace(
        vlan_id=30,
        name="cameras",
        description="",
        external_id=None,
        controller_id=uuid4(),
        site_id=uuid4(),
        network_metadata=None,
    )
    ctrl = SimpleNamespace(id=net.controller_id, controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    )
    session.flush = AsyncMock()

    async def straight(_db: Any, **kwargs: Any) -> Any:
        return await kwargs["perform"]()

    monkeypatch.setattr(ep, "_get_adapter_for_controller", AsyncMock(return_value=adapter))
    monkeypatch.setattr(ep, "write_through_staging", straight)
    monkeypatch.setattr(ep, "controller_scope", AsyncMock(return_value=(uuid4(), uuid4())))
    out = await ep._push_vlan_to_controller(session, net, "create")
    return net, out


async def test_a_page_create_keeps_the_id_the_controller_lists(monkeypatch) -> None:
    net, out = await _page_create(monkeypatch, _Listing(CREATED, LISTED))
    assert out["controller_synced"] is True
    assert net.external_id == "u-net-30"  # the key the next sync looks for
    assert vlan_records.reaches_controller(net)


@pytest.mark.parametrize(
    "listed",
    [
        # two VLANs with the tag: no proof which one FreeSDN made
        AdapterResult.ok(data=[{"id": "a", "vlan_id": 30}, {"id": "b", "vlan": 30}]),
        AdapterResult.ok(data=[]),
        AdapterResult.fail("controller busy"),
        RuntimeError("connection reset"),
    ],
)
async def test_no_clear_id_leaves_it_unset_and_the_create_stands(monkeypatch, listed) -> None:
    net, out = await _page_create(monkeypatch, _Listing(CREATED, listed))
    assert out["controller_synced"] is True and out["controller_warning"] is None
    assert net.external_id is None
    assert net.network_metadata == {vlan_records.CREATED: True}


async def test_a_vlan_the_controller_already_had_is_not_looked_up(monkeypatch) -> None:
    adapter = _Listing(AdapterResult.ok({"id": "theirs"}, message="VLAN already exists"), LISTED)
    net, _out = await _page_create(monkeypatch, adapter)
    assert adapter.lists == 0 and net.external_id is None
    assert not vlan_records.reaches_controller(net)


async def test_distribute_keeps_the_listed_id_too(monkeypatch) -> None:
    adapter = _Listing(CREATED, LISTED)
    source = SimpleNamespace(
        id=uuid4(),
        site_id=uuid4(),
        name="cameras",
        vlan_id=30,
        description="",
        purpose="Interface",
        gateway=None,
        subnet=None,
        subnet_mask=None,
        cidr=None,
        dhcp_enabled=False,
        dhcp_start=None,
        dhcp_end=None,
    )
    ctrl = SimpleNamespace(id=uuid4(), name="unifi-ctrl", controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        side_effect=[
            SimpleNamespace(scalar_one_or_none=lambda: source),
            SimpleNamespace(scalars=lambda: SimpleNamespace(all=lambda: [ctrl])),
        ]
    )
    session.flush = AsyncMock()
    session.commit = AsyncMock()
    added: list[Any] = []
    session.add = added.append

    async def _adapter_for(_ctrl: Any) -> _Listing:
        return adapter

    async def _no_record(*_args: Any) -> None:
        return None

    monkeypatch.setattr(ep.vlan_records, "record_on", _no_record)

    monkeypatch.setattr(ep, "_org_id", lambda _user: uuid4())
    monkeypatch.setattr(ep, "_verify_site_grant", lambda *_a, **_k: None)
    monkeypatch.setattr(ep, "_get_adapter_for_controller", _adapter_for)
    import app.services.device_writes as device_writes
    from tests.fixtures_harness.change_groups import run_group

    monkeypatch.setattr(device_writes, "apply_group_through_staging", run_group)
    body = ep.VlanDistributeIn(
        source_network_id=str(source.id), target_controller_ids=[str(ctrl.id)]
    )
    resp = await ep.distribute_vlan(body, session=session, _user=SimpleNamespace(id=uuid4()))
    assert resp.succeeded == 1
    (row,) = added
    assert row.external_id == "u-net-30"
