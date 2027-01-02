# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""One box, one spelling of its address (G10-19).

The device's turn and the tunnel hold know a box by its configured address, so a
hostname and the address it resolves to were two boxes: two records saved that way
could write to one OPNsense at once, and an unsettled tunnel write through one did not
hold the other. A controller or gateway is now refused at
save when its address reaches a box another record reaches under another spelling.
"""

from __future__ import annotations

import asyncio
import secrets
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import create_test_engine
from app.models.core import Controller, Organization, Site
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewayConnection
from app.services import same_box
from app.services.same_box import refuse_another_spelling


def _address() -> str:
    return ".".join(["10", *(str(secrets.randbelow(250) + 1) for _ in range(3))])


def _name() -> str:
    return f"gw-{uuid4().hex[:12]}.box.test"


class Dns(dict[str, list[str]]):
    """Names resolve only through this map; a name not in it does not resolve."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []

    async def lookup(self, name: str) -> list[str]:
        self.asked.append(name)
        if name not in self:
            raise OSError("no such name")
        return self[name]


@pytest.fixture
def dns(monkeypatch: pytest.MonkeyPatch) -> Dns:
    names = Dns()
    monkeypatch.setattr(same_box, "_lookup", names.lookup)
    # The saves look the name up themselves, once for all their checks.
    monkeypatch.setattr(
        "app.core.security_utils._resolve_hostname", lambda name: names.get(name, [])
    )
    return names


@pytest_asyncio.fixture
async def org(db_session: AsyncSession) -> Organization:
    owner = Organization(name="Same box", slug="same-box-" + uuid4().hex)
    db_session.add(owner)
    await db_session.flush()
    return owner


@pytest_asyncio.fixture
async def site(db_session: AsyncSession, org: Organization) -> Site:
    place = Site(name="Same box site", slug="same-box-" + uuid4().hex, organization_id=org.id)
    db_session.add(place)
    await db_session.flush()
    return place


async def _controller(db: AsyncSession, site: Site, host: str, **extra) -> Controller:
    row = Controller(
        name="c-" + uuid4().hex[:8],
        site_id=site.id,
        controller_type="opnsense",
        host=host,
        port=443,
        **extra,
    )
    db.add(row)
    await db.flush()
    return row


async def _gateway(db: AsyncSession, org: Organization, host: str) -> GatewayConnection:
    row = GatewayConnection(
        org_id=org.id, name="g-" + uuid4().hex[:8], vendor="opnsense", host=host, port=443
    )
    db.add(row)
    await db.flush()
    return row


async def test_a_hostname_of_a_saved_address_is_refused(db_session, org, site, dns):
    address, name = _address(), _name()
    await _controller(db_session, site, address)
    dns[name] = [address]

    with pytest.raises(HTTPException) as refused:
        await refuse_another_spelling(db_session, name, org_id=org.id)

    assert refused.value.status_code == 409
    assert f"Save it as {address}" in refused.value.detail


async def test_an_address_a_saved_hostname_reaches_is_refused(db_session, org, dns):
    address, name = _address(), _name()
    await _gateway(db_session, org, name)
    dns[name] = [address]

    with pytest.raises(HTTPException) as refused:
        await refuse_another_spelling(db_session, f"https://{address}:443/", org_id=org.id)

    assert refused.value.status_code == 409 and f"Save it as {name}" in refused.value.detail


async def test_two_names_of_one_box_are_refused(db_session, org, dns):
    address, first, second = _address(), _name(), _name()
    await _gateway(db_session, org, first)
    dns[first] = [address]
    dns[second] = ["fd00::1", address]

    with pytest.raises(HTTPException):
        await refuse_another_spelling(db_session, second, org_id=org.id)


async def test_the_same_spelling_is_one_box_already(db_session, org, site, dns):
    first, second, name = _address(), _address(), _name()
    await _gateway(db_session, org, name.upper())
    await _controller(db_session, site, second)
    dns[name] = [first]

    await refuse_another_spelling(db_session, f"{name}.", org_id=org.id)
    await refuse_another_spelling(db_session, f"{second}:8443", org_id=org.id)


@pytest.mark.parametrize("others", [0, 1])
async def test_a_name_that_does_not_resolve_is_refused(db_session, org, site, dns, others):
    """Project decision 2026-12-19 (SORT row 46): a name that did not resolve at save was
    taken as spelled and passed; the box it resolved to later could be another
    record's. It is refused, alone or beside other records, with what to do."""
    for _ in range(others):
        await _controller(db_session, site, _address())
    name = _name()

    with pytest.raises(HTTPException) as refused:
        await refuse_another_spelling(db_session, name, org_id=org.id)

    assert refused.value.status_code == 422
    assert refused.value.detail == (
        f"{name} does not resolve to an address (FreeSDN waited 3 seconds). "
        "Try again, or save it with its IP address."
    )


async def test_a_name_of_the_overlay_is_saved_when_its_proxy_looks_it_up(
    db_session, org, site, dns, monkeypatch: pytest.MonkeyPatch
):
    """E1129 (project decision 2026-12-25): with VPN_MODE=userspace only the overlay knows its
    names, so none resolves here. They are taken, no other name is."""
    await _controller(db_session, site, _address())
    names = ["nas.tailnet-example.ts.net", "NAS.tailnet-example.ts.net."]
    others = [_name(), "nas.ts.net.box.test", "nasts.net"]

    async def refused(name: str) -> bool:
        try:
            await refuse_another_spelling(db_session, name, org_id=org.id)
        except HTTPException as answer:
            assert answer.status_code == 422
            return True
        return False

    assert [await refused(name) for name in names] == [True, True], "no proxy knows them"
    monkeypatch.setattr("app.core.http_client.overlay_socks_proxy", lambda: "socks5://p:1055")
    assert [await refused(name) for name in names] == [False, False]
    assert [await refused(name) for name in others] == [True] * len(others)


@pytest.mark.parametrize("host", ["admin:pw@{}", "https://admin:pw@{}:8443"])
async def test_a_host_with_a_login_is_refused_without_repeating_it(db_session, org, dns, host):
    """The refusal of a name that does not resolve quoted it (review of 7f1e26290)."""
    with pytest.raises(HTTPException) as refused:
        await refuse_another_spelling(db_session, host.format(_name()), org_id=org.id)

    assert refused.value.status_code == 422
    assert refused.value.detail == "Enter the host without a login; the login has its own fields."


async def test_another_box_passes(db_session, org, site, dns):
    name = _name()
    await _controller(db_session, site, _address())
    await _gateway(db_session, org, name)
    dns[name] = [_address()]

    await refuse_another_spelling(db_session, _address(), org_id=org.id)


async def test_the_record_being_saved_and_its_paired_controller_are_left_out(
    db_session, org, site, dns
):
    address, name = _address(), _name()
    gateway = await _gateway(db_session, org, name)
    await _controller(db_session, site, name, id=gateway.id)
    dns[name] = [address]

    await refuse_another_spelling(db_session, address, org_id=org.id, saving=gateway.id)


async def test_a_cloud_controller_is_not_compared(db_session, org, site, dns):
    address, name = _address(), _name()
    await _controller(db_session, site, name, config={"connection_mode": "cloud"})
    dns[name] = [address]

    await refuse_another_spelling(db_session, address, org_id=org.id)


async def test_a_deleted_record_is_not_compared(db_session, org, site, dns):
    address, name = _address(), _name()
    await _controller(db_session, site, name, deleted_at=datetime.now(UTC))
    dns[name] = [address]

    await refuse_another_spelling(db_session, address, org_id=org.id)


async def test_another_organization_s_spelling_is_not_named(db_session, org, dns):
    address, name = _address(), _name()
    other = Organization(name="Other box owner", slug="other-box-" + uuid4().hex)
    db_session.add(other)
    await db_session.flush()
    await _gateway(db_session, other, name)
    dns[name] = [address]

    with pytest.raises(HTTPException) as refused:
        await refuse_another_spelling(db_session, address, org_id=org.id)

    assert refused.value.status_code == 409 and name not in refused.value.detail


def _gateway_fields(host: str) -> dict:
    return {
        "vendor": "opnsense",
        "host": host,
        "port": 443,
        "api_key": "synthetic-key",
        "api_secret": "synthetic-secret",
        "sync_enabled": False,
    }


async def test_a_gateway_saved_by_name_beside_its_address_is_refused(db_session, org, dns):
    address, name = _address(), _name()
    service = GatewayService(db_session)
    await service.create_gateway(org.id, name="by address", **_gateway_fields(address))
    dns[name] = [address]

    with pytest.raises(HTTPException) as refused:
        await service.create_gateway(org.id, name="by name", **_gateway_fields(name))

    assert refused.value.status_code == 409
    saved = (
        await db_session.execute(
            select(GatewayConnection.name).where(
                GatewayConnection.org_id == org.id, GatewayConnection.deleted_at.is_(None)
            )
        )
    ).scalars()
    assert list(saved) == ["by address"]


async def test_a_gateway_moved_to_another_spelling_of_a_saved_box_is_refused(db_session, org, dns):
    address, name = _address(), _name()
    service = GatewayService(db_session)
    await service.create_gateway(org.id, name="by address", **_gateway_fields(address))
    other = await service.create_gateway(org.id, name="elsewhere", **_gateway_fields(_address()))
    before = other.host
    dns[name] = [address]

    with pytest.raises(HTTPException) as refused:
        await service.update_gateway(
            other.id, org.id, host=name, api_key="synthetic-key", api_secret="synthetic-secret"
        )

    assert refused.value.status_code == 409
    await db_session.refresh(other)
    assert other.host == before


async def test_a_gateway_saved_again_at_its_own_address_is_not_looked_up(db_session, org, dns):
    address = _address()
    service = GatewayService(db_session)
    saved = await service.create_gateway(org.id, name="kept", **_gateway_fields(address))
    asked = len(dns.asked)

    await service.update_gateway(saved.id, org.id, host=address, name="renamed")

    assert len(dns.asked) == asked


async def test_a_controller_moved_to_another_spelling_of_a_saved_box_is_refused(monkeypatch):
    """The controller routes ask the same question (the edit path, with its own row
    left out); a save that keeps the address does not ask."""
    from app.api.v1.endpoints import controllers as ctl
    from app.core.crypto import encrypt_credential
    from app.schemas.core import ControllerUpdate

    ctrl = Controller(
        id=uuid4(),
        site_id=uuid4(),
        name="c",
        controller_type="omada",
        host="10.0.0.5",
        port=8043,
        use_ssl=True,
        verify_ssl=False,
        status="unknown",
        sync_enabled=True,
        sync_interval_seconds=300,
        is_active=True,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        config={"connection_mode": "local", "password": encrypt_credential("kept")},
    )
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    )
    session.commit = AsyncMock()
    session.flush = AsyncMock()
    session.refresh = AsyncMock()
    refuse = AsyncMock(side_effect=HTTPException(409, "same box"))
    monkeypatch.setattr(same_box, "refuse_another_spelling", refuse)
    monkeypatch.setattr(ctl, "is_unscoped_superuser", MagicMock(return_value=True))

    with pytest.raises(HTTPException) as refused:
        await ctl.update_controller(
            ctrl.id,
            ControllerUpdate(host="omada.box.test", password="kept"),
            MagicMock(),
            session,
            confirm_public_host=False,
        )
    assert refused.value.status_code == 409 and ctrl.host == "10.0.0.5"
    assert refuse.await_args.kwargs["saving"] == ctrl.id

    refuse.reset_mock()
    await ctl.update_controller(
        ctrl.id,
        ControllerUpdate(name="renamed", host="10.0.0.5"),
        MagicMock(),
        session,
        confirm_public_host=False,
    )
    refuse.assert_not_awaited()


# ── two saves at the same moment ─────────────


async def test_two_saves_of_one_box_at_once_are_checked_one_after_the_other(dns) -> None:
    """A save by name and a save by its address made at the same moment: the second
    check waits for the first save's commit, sees its record and is refused. Before,
    each check read before the other record was committed, and both were saved."""
    address, name = _address(), _name()
    dns[name] = [address]
    engine = create_test_engine()
    owner = Organization(name="Same box at once", slug="same-box-" + uuid4().hex)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as setup:
            setup.add(owner)
            await setup.commit()
        async with (
            AsyncSession(engine, expire_on_commit=False) as first,
            AsyncSession(engine, expire_on_commit=False) as second,
        ):
            await refuse_another_spelling(first, name, org_id=owner.id)
            first.add(
                GatewayConnection(
                    org_id=owner.id, name="g-first", vendor="opnsense", host=name, port=443
                )
            )
            await first.flush()

            waiting = asyncio.create_task(refuse_another_spelling(second, address, org_id=owner.id))
            await asyncio.sleep(0.5)
            assert not waiting.done(), "the second check read before the first save committed"

            await first.commit()
            with pytest.raises(HTTPException) as refused:
                await asyncio.wait_for(waiting, 10)
            assert refused.value.status_code == 409
            assert f"Save it as {name}" in refused.value.detail
            await second.rollback()
    finally:
        async with AsyncSession(engine) as cleanup:
            await cleanup.execute(
                delete(GatewayConnection).where(GatewayConnection.org_id == owner.id)
            )
            await cleanup.execute(delete(Organization).where(Organization.id == owner.id))
            await cleanup.commit()
        await engine.dispose()


async def test_a_save_that_waits_too_long_is_refused_and_the_other_goes_on(
    dns, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait is bounded and never a wait in the database: a save still waiting after
    LOCK_WAIT_SECONDS is refused (503), and the save holding the check is untouched."""
    monkeypatch.setattr(same_box, "LOCK_WAIT_SECONDS", 0.3)
    engine = create_test_engine()
    try:
        async with (
            AsyncSession(engine) as first,
            AsyncSession(engine) as second,
        ):
            await refuse_another_spelling(first, _address(), org_id=uuid4())

            with pytest.raises(HTTPException) as refused:
                await refuse_another_spelling(second, _address(), org_id=uuid4())

            assert refused.value.status_code == 503
            assert "being saved" in refused.value.detail
            await second.rollback()
            # The holder still holds it, and gives it back with its transaction.
            await refuse_another_spelling(first, _address(), org_id=uuid4())
            await first.rollback()
            await refuse_another_spelling(second, _address(), org_id=uuid4())
            await second.rollback()
    finally:
        await engine.dispose()
