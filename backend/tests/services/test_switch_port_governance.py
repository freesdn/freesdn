# SPDX-License-Identifier: AGPL-3.0-only
"""Real ledger/SQL checks with an isolated fake controller; no hardware writes."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, create_autospec
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, update

from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.exceptions import (
    OmadaNotSentError,
    OmadaPortBounceError,
    OmadaRefusedError,
    OmadaUnsettledWriteError,
)
from app.api.v1.endpoints import switches
from app.core.dependencies import CurrentUser
from app.core.site_access import current_user_var
from app.models.core import Controller, Organization, Site, User, UserRole
from app.models.devices import Device, DevicePort, PortStatus
from app.models.staging import AdapterPendingChange
from app.services.adapter_omada_switch_ports import GatewaySwitchPortsService
from app.services.adapter_staging import AdapterStagingService


@pytest.fixture
async def port_context(db_session, monkeypatch):
    org = Organization(id=uuid4(), name="Port governance fixture", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(id=uuid4(), organization_id=org.id, name="Fixture site", slug=uuid4().hex)
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role=UserRole.ORG_ADMIN,
    )
    db_session.add_all([site, user])
    await db_session.flush()
    ctrl = Controller(
        id=uuid4(),
        site_id=site.id,
        name="Fake controller",
        controller_type="omada",
        host="192.0.2.10",
        port=8043,
        site_mappings={"native-site": str(site.id)},
    )
    db_session.add(ctrl)
    await db_session.flush()
    device = Device(
        id=uuid4(),
        site_id=site.id,
        controller_id=ctrl.id,
        name="Fake switch",
        device_type="switch",
        mac_address="02:" + ":".join(f"{value:02x}" for value in uuid4().bytes[:5]),
        device_metadata={"_omada_site_id": "native-site"},
    )
    db_session.add(device)
    await db_session.flush()
    port = DevicePort(device_id=device.id, port_number=1, is_enabled=True, is_poe_enabled=True)
    db_session.add(port)
    await db_session.commit()
    # Enforce the real client signatures: a permissive AsyncMock alone could
    # hide a broken readback argument or a misspelled controller method.
    client = create_autospec(OmadaApiClient, instance=True)
    client.change_switch_port.return_value = {"disable": True, "poe": 0}
    client.bounce_switch_port.return_value = {"disable": False, "poe": 1}
    client_factory = AsyncMock(return_value=client)
    monkeypatch.setattr(GatewaySwitchPortsService, "_get_client", client_factory)
    monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: False))
    principal = CurrentUser(user=user, permissions=["*"])
    token = current_user_var.set(principal)
    try:
        yield SimpleNamespace(
            db=db_session,
            org=org,
            site=site,
            user=principal,
            ctrl=ctrl,
            device=device,
            port=port,
            client=client,
            client_factory=client_factory,
        )
    finally:
        current_user_var.reset(token)


@pytest.mark.parametrize("kind", ["enabled", "poe"])
async def test_synchronous_actions_use_ledger_and_fresh_readback(port_context, kind):
    c = port_context
    endpoint = switches.toggle_port if kind == "enabled" else switches.toggle_port_poe
    response = await endpoint(
        str(c.device.id), 1, switches.PortToggleIn(enabled=False, force=True), c.db, c.user
    )
    change = await c.db.get(AdapterPendingChange, UUID(response.data["change_id"]))
    assert response.success and response.data["readback_verified"]
    assert change.status == "applied" and change.created_by == c.user.id
    assert change.site_id == c.site.id and change.organization_id == c.org.id
    assert change.feature == f"switch.port.{kind}"
    expected = {"enabled": False} if kind == "enabled" else {"poe_enabled": False}
    assert c.client.change_switch_port.await_args.args[-1] == expected
    await c.db.refresh(c.port)
    assert (c.port.is_enabled if kind == "enabled" else c.port.is_poe_enabled) is False
    # A duplicate apply cannot send the hardware operation again.
    svc = GatewaySwitchPortsService(c.db)
    with pytest.raises(HTTPException) as exc:
        await svc.staging.apply_change(change.id, force=True, applier=svc.build_applier(change))
    assert exc.value.status_code == 409
    c.client.change_switch_port.assert_awaited_once()


@pytest.mark.parametrize("failure", ["missing", "mismatch", "connect_failure"])
async def test_acknowledged_but_unverified_write_requires_reconciliation(port_context, failure):
    c = port_context
    if failure == "connect_failure":
        # What the client raises for a write that was taken and could not be read back.
        c.client.change_switch_port.side_effect = OmadaUnsettledWriteError(
            "The controller took the change of port 1, but its readback failed"
        )
    else:
        c.client.change_switch_port.return_value = (
            {} if failure == "missing" else {"disable": False}
        )
    with pytest.raises(HTTPException) as exc:
        await switches.toggle_port(
            str(c.device.id), 1, switches.PortToggleIn(enabled=False, force=True), c.db, c.user
        )
    assert exc.value.status_code == 502 and "staged change" in exc.value.detail
    row = (
        await c.db.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.organization_id == c.org.id)
        )
    ).scalar_one()
    assert row.status == "reconciliation_required" and row.applied_at is None
    assert "readback" in row.failure_reason
    await c.db.refresh(c.port)
    assert c.port.is_enabled is True
    c.client.change_switch_port.assert_awaited_once()
    svc = GatewaySwitchPortsService(c.db)
    with pytest.raises(HTTPException) as retry:
        await svc.staging.apply_change(row.id, force=True, applier=svc.build_applier(row))
    assert retry.value.status_code == 409
    c.client.change_switch_port.assert_awaited_once()


@pytest.mark.parametrize(
    "guard", ["read_only", "force", "foreign_org", "missing_port", "site_grant"]
)
async def test_refusal_creates_no_change_and_calls_no_controller(port_context, monkeypatch, guard):
    c = port_context
    user = c.user
    if guard == "read_only":
        monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: True))
    elif guard == "foreign_org":
        user = CurrentUser(
            user=SimpleNamespace(id=c.user.id, organization_id=uuid4(), role=UserRole.ORG_ADMIN),
            permissions=["*"],
        )
    elif guard == "site_grant":
        user = CurrentUser(
            user=SimpleNamespace(id=c.user.id, organization_id=c.org.id, role="site_admin"),
            permissions=["network:write"],
            accessible_site_ids={uuid4()},
        )
    with pytest.raises(HTTPException) as exc:
        await switches.toggle_port(
            str(c.device.id),
            99 if guard == "missing_port" else 1,
            switches.PortToggleIn(enabled=False, force=guard != "force"),
            c.db,
            user,
        )
    assert exc.value.status_code == (403 if guard in {"read_only", "force"} else 404)
    c.client_factory.assert_not_awaited()
    assert (
        not (
            await c.db.execute(
                select(AdapterPendingChange).where(AdapterPendingChange.organization_id == c.org.id)
            )
        )
        .scalars()
        .all()
    )


async def _bounce(c, user=None, force=True):
    return await switches.bounce_port(
        str(c.device.id), 1, switches.PortBounceIn(force=force), c.db, user or c.user
    )


async def _the_change(c):
    query = select(AdapterPendingChange).where(AdapterPendingChange.organization_id == c.org.id)
    return (await c.db.execute(query)).scalar_one_or_none()


async def test_a_restart_of_a_port_is_one_change_and_one_call(port_context):
    """E1858: the page sent "off" and "on" as two changes, and closed in between it left the
    port off."""
    c = port_context
    response = await _bounce(c)

    assert response.success
    assert response.message == "Port 1 switched off and on again (readback verified)"
    change = await _the_change(c)
    assert (change.feature, change.status) == ("switch.port.bounce", "applied")
    assert change.payload == {"device_id": str(c.device.id), "port_index": 1}
    c.client.bounce_switch_port.assert_awaited_once_with("native-site", change.target_id, 1)
    c.client.change_switch_port.assert_not_awaited()
    await c.db.refresh(c.port)
    assert c.port.is_enabled is True and c.port.status == PortStatus.UNKNOWN


async def test_a_port_that_stayed_off_is_shown_off_and_said_to_be(port_context):
    c = port_context
    said = (
        "Port 1 was switched off and could not be switched on again. It is switched off: "
        "switch it on."
    )
    c.client.bounce_switch_port.side_effect = OmadaPortBounceError(said, left_off=True)

    with pytest.raises(HTTPException) as failed:
        await _bounce(c)

    assert failed.value.status_code == 502 and failed.value.detail.startswith(said)
    change = await _the_change(c)
    assert (change.status, change.failure_reason) == ("reconciliation_required", said)
    await c.db.refresh(c.port)
    assert c.port.is_enabled is False and c.port.status == PortStatus.DISABLED
    assert c.port.port_metadata["uncertain"] is True


async def test_a_restart_that_is_not_confirmed_leaves_the_port_shown_on(port_context):
    c = port_context
    c.client.bounce_switch_port.side_effect = OmadaPortBounceError(
        "Port 1 is switched on, but nobody saw it off", left_off=False
    )
    with pytest.raises(HTTPException) as failed:
        await _bounce(c)
    assert failed.value.status_code == 502 and "nobody saw it off" in failed.value.detail
    await c.db.refresh(c.port)
    assert c.port.is_enabled is True


@pytest.mark.parametrize(
    ("refusal", "status"),
    [
        (OmadaRefusedError("Port 1 is switched off. Nothing was sent."), 409),
        (OmadaNotSentError("There is too little time left. Nothing was sent."), 502),
    ],
)
async def test_a_port_that_is_not_restarted_is_a_failed_change(port_context, refusal, status):
    """A port that is off was on after a restart, though somebody had switched it off."""
    c = port_context
    c.client.bounce_switch_port.side_effect = refusal
    with pytest.raises(HTTPException) as refused:
        await _bounce(c)
    assert refused.value.status_code == status and "Nothing was sent" in refused.value.detail
    change = await _the_change(c)
    assert change.status == "failed" and "Nothing was sent" in change.failure_reason
    await c.db.refresh(c.port)
    assert c.port.is_enabled is True and "uncertain" not in (c.port.port_metadata or {})


@pytest.mark.parametrize("guard", ["read_only", "force", "site_grant"])
async def test_a_restart_nobody_may_make_reaches_no_controller(port_context, monkeypatch, guard):
    c, user = port_context, None
    if guard == "read_only":
        monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: True))
    if guard == "site_grant":
        user = await _site_admin(c, "read")
    token = current_user_var.set(user or c.user)
    try:
        with pytest.raises(HTTPException) as refused:
            await _bounce(c, user, force=guard != "force")
    finally:
        current_user_var.reset(token)
    assert refused.value.status_code == 403
    c.client_factory.assert_not_awaited()
    assert await _the_change(c) is None


@pytest.mark.parametrize("kind", ["bounce", "enabled"])
async def test_a_restart_whose_server_stopped_names_the_port_that_may_be_off(port_context, kind):
    """No code ran after the switch-off: the sweep closes the change, and its general text
    said neither which port nor what to do."""
    c = port_context
    svc = GatewaySwitchPortsService(c.db)
    enabled = None if kind == "bounce" else False
    change = await svc.stage_state(c.device, 1, enabled, kind, c.org.id, c.user.id)
    long_ago = datetime.now(UTC) - timedelta(hours=1)
    await c.db.execute(
        update(AdapterPendingChange)
        .where(AdapterPendingChange.id == change.id)
        .values(status="applying", updated_at=long_ago)
    )
    await c.db.commit()

    assert await svc.staging._recover_stale_applying(c.org.id) == 1

    await c.db.refresh(change)
    assert change.status == "reconciliation_required"
    named = "port 1 may be switched off" in change.failure_reason
    assert named is (kind == "bounce")
    assert change.failure_reason.startswith("apply timed out in the 'applying' state: ")


async def test_mapping_change_between_stage_and_apply_blocks_write(port_context):
    c = port_context
    svc = GatewaySwitchPortsService(c.db)
    change = await svc.stage_state(c.device, 1, False, "enabled", c.org.id, c.user.id)
    c.ctrl.site_mappings = {"different-native-site": str(c.site.id)}
    await c.db.commit()
    with pytest.raises(HTTPException) as exc:
        await svc.staging.apply_change(change.id, force=True, applier=svc.build_applier(change))
    assert exc.value.status_code == 409
    c.client_factory.assert_not_awaited()


async def test_a_switch_a_zero_touch_rule_keeps_here_is_asked_where_it_is(port_context):
    """Review of 12-29: such a rule keeps a switch in its FreeSDN site though the controller
    has it in another one. No sync moves it, and its ports were refused for good."""
    c = port_context
    c.device.device_metadata = {"_omada_site_id": "other-site"}
    await c.db.commit()
    svc = GatewaySwitchPortsService(c.db)
    with pytest.raises(HTTPException) as exc:
        await svc.stage_state(c.device, 1, False, "enabled", c.org.id, c.user.id)
    assert exc.value.status_code == 409  # no rule: the next sync moves it

    c.device.discovery_data = {"site_assigned": True}
    await c.db.commit()
    change = await svc.stage_state(c.device, 1, False, "enabled", c.org.id, c.user.id)
    assert change.omada_site_id == "other-site"
    await svc.staging.apply_change(change.id, force=True, applier=svc.build_applier(change))
    assert c.client.change_switch_port.await_args.args[0] == "other-site"
    assert change.status == "applied"


async def test_serialized_controller_rejection_is_a_failed_change(port_context):
    c = port_context
    c.client.change_switch_port.return_value = {"success": False, "error": "configuration refused"}
    with pytest.raises(HTTPException) as exc:
        await switches.toggle_port(
            str(c.device.id), 1, switches.PortToggleIn(enabled=False, force=True), c.db, c.user
        )
    assert exc.value.status_code == 502
    row = (
        await c.db.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.organization_id == c.org.id)
        )
    ).scalar_one()
    assert row.status == "failed"


async def test_pending_change_api_uses_the_same_verified_applier(port_context):
    from app.api.v1.endpoints.adapter_omada_vpn import apply_change
    from app.schemas.gateway_vpn import ApplyPendingChangeRequest

    c = port_context
    svc = GatewaySwitchPortsService(c.db)
    change = await svc.stage_state(c.device, 1, False, "poe", c.org.id, c.user.id)
    response = await apply_change(
        change.id,
        ApplyPendingChangeRequest(force=True),
        c.user,
        c.db,
    )
    assert response.status == "applied"
    assert response.applied_response["readback_verified"] is True
    c.client.change_switch_port.assert_awaited_once()


async def _site_admin(c, level):
    user = User(
        id=uuid4(),
        organization_id=c.org.id,
        email=f"{uuid4().hex}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role=UserRole.SITE_ADMIN,
    )
    c.db.add(user)
    await c.db.commit()
    return CurrentUser(
        user=user,
        permissions=["network:*"],
        accessible_site_ids={c.site.id},
        site_access_levels={c.site.id: level},
    )


async def test_read_only_site_grant_cannot_write_a_port(port_context):
    c = port_context
    reader = await _site_admin(c, "read")
    token = current_user_var.set(reader)
    try:
        with pytest.raises(HTTPException) as exc:
            await switches.toggle_port(
                str(c.device.id), 1, switches.PortToggleIn(enabled=False, force=True), c.db, reader
            )
        assert exc.value.status_code == 403
        with pytest.raises(HTTPException) as staged:
            await GatewaySwitchPortsService(c.db).stage_state(
                c.device, 1, False, "poe", c.org.id, reader.id
            )
        assert staged.value.status_code == 403
    finally:
        current_user_var.reset(token)
    c.client.change_switch_port.assert_not_awaited()
    rows = (
        await c.db.execute(
            select(AdapterPendingChange).where(AdapterPendingChange.organization_id == c.org.id)
        )
    ).all()
    assert rows == []


async def test_grant_reduced_to_read_after_staging_refuses_the_apply(port_context):
    c = port_context
    writer = await _site_admin(c, "write")
    svc = GatewaySwitchPortsService(c.db)
    token = current_user_var.set(writer)
    try:
        change = await svc.stage_state(c.device, 1, False, "enabled", c.org.id, writer.id)
    finally:
        current_user_var.reset(token)
    # The next request loads the reduced grant.
    reduced = CurrentUser(
        user=writer.user,
        permissions=["network:*"],
        accessible_site_ids={c.site.id},
        site_access_levels={c.site.id: "read"},
    )
    token = current_user_var.set(reduced)
    try:
        with pytest.raises(HTTPException) as exc:
            await svc.staging.apply_change(change.id, force=True, applier=svc.build_applier(change))
    finally:
        current_user_var.reset(token)
    assert exc.value.status_code == 403
    c.client.change_switch_port.assert_not_awaited()
    await c.db.refresh(change)
    assert change.status == "pending"
