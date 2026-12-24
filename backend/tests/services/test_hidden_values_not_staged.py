# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1071: a staged change does not take the sign for a hidden value as the value.

A read shows a stored secret as ``***`` (Omada's own settings as ``***redacted***``). A
script that read an object, changed one field and staged it whole staged the sign too, and
the apply made it the device's password or key.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

import app.core.runtime_flags as rf
from app.adapters.exceptions import AdapterRefusedError
from app.adapters.omada.client import _REDACTED_PASSWORD, OmadaApiClient
from app.adapters.unifi.adapter import _moved_dhcp
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_omada_system import _scrub
from app.services.adapter_redaction import redact_secrets
from app.services.adapter_staging import AdapterStagingService

RADIUS = {
    "name": "office",
    "authServer": [{"radiusServerIp": "192.0.2.5", "radiusPwd": "s3cret-1"}],
}
ACCOUNT = {"name": "guest", "x_password": "s3cret-1"}
PPP = {"name": "branch", "password": "s3cret-1", "disabled": "false"}
CERTIFICATE = {"cert_pem": "x", "private_key": "s3cret-1"}
MAIL = {"server": "192.0.2.9", "password": "s3cret-1"}


@pytest.fixture
async def target(db_session: Any) -> dict[str, Any]:
    org = Organization(name="hidden values", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    controller = Controller(
        name="c", site_id=site.id, controller_type="omada", host="192.0.2.10", port=443
    )
    db_session.add(controller)
    await db_session.commit()
    return {"organization_id": org.id, "site_id": site.id, "controller_id": controller.id}


@pytest.mark.parametrize(
    ("feature", "operation", "payload", "where"),
    [
        ("profile.radius_profile", "update", redact_secrets(RADIUS), "authServer[0].radiusPwd"),
        ("profile.radius_profile", "create", redact_secrets(RADIUS), "authServer[0].radiusPwd"),
        ("unifi.radius.update", "update", redact_secrets(ACCOUNT), "x_password"),
        ("mikrotik.ppp.secret", "update", redact_secrets(PPP), "password"),
        ("opnsense.syslog.target", "update", {"url": "***"}, "url"),
        ("system.ssl_cert", "update", _scrub(CERTIFICATE), "private_key"),
        # A list sent back with another row edited: the controller's own sign (review).
        (
            "network.vrrp",
            "update",
            {"groups": [{"vrid": 1, "authKey": "********"}, {"vrid": 2, "priority": 90}]},
            "groups[0].authKey",
        ),
    ],
    ids=[
        "omada",
        "omada-copy",
        "unifi",
        "mikrotik",
        "a-hidden-address",
        "omada-settings",
        "the-controllers-own-asterisks",
    ],
)
async def test_the_sign_for_a_hidden_value_is_refused(
    db_session: Any,
    target: dict[str, Any],
    feature: str,
    operation: str,
    payload: dict[str, Any],
    where: str,
) -> None:
    """E1071, whichever adapter's change it is."""
    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).stage_change(
            **target, feature=feature, operation=operation, target_id="101", payload=payload
        )

    assert refused.value.status_code == 422
    assert refused.value.detail.startswith(f"{where} was sent as the sign for a hidden value")
    waiting = select(func.count()).select_from(AdapterPendingChange)
    assert (await db_session.execute(waiting)).scalar() == 0


@pytest.mark.parametrize(
    ("feature", "operation", "payload"),
    [
        # These two writes take the sign for "keep the stored one" (E255).
        ("system.smtp", "update", _scrub(MAIL)),
        ("monitoring.snmp", "update", {"communityString": _REDACTED_PASSWORD}),
        # A delete sends no values: a page may name the row it read.
        ("mikrotik.ppp.secret", "delete", redact_secrets(PPP)),
        # The rule as the page read it is compared, never sent.
        ("mikrotik.firewall.filter", "update", {"action": "drop", "_opened": {"content": "***"}}),
        ("opnsense.firewall.rule", "update", {"description": "*** do not touch ***"}),
        ("mikrotik.ppp.secret", "update", PPP),
    ],
    ids=["mail", "snmp", "delete", "opened-rule", "a-text-with-stars", "a-new-secret"],
)
async def test_what_is_no_hidden_value_is_staged(
    db_session: Any, target: dict[str, Any], feature: str, operation: str, payload: dict[str, Any]
) -> None:
    change = await AdapterStagingService(db_session).stage_change(
        **target, feature=feature, operation=operation, target_id="101", payload=payload
    )

    assert change.status == "pending" and change.payload == payload


async def _waiting(
    db_session: Any, target: dict[str, Any], feature: str, operation: str, payload: dict[str, Any]
) -> AdapterPendingChange:
    """A change that an earlier version staged, without asking."""
    change = AdapterPendingChange(
        **target,
        feature=feature,
        operation=operation,
        target_id="101",
        payload=payload,
        status="pending",
    )
    db_session.add(change)
    await db_session.commit()
    return change


async def test_a_change_staged_before_the_upgrade_is_asked_too(
    db_session: Any, target: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1071, review: the sign was looked for only when a change is staged, so one that was
    waiting still made it the device's key."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    change = await _waiting(
        db_session, target, "profile.radius_profile", "update", redact_secrets(RADIUS)
    )
    applier = AsyncMock(return_value={})

    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).apply_change(
            change.id, force=True, confirmed=True, applier=applier
        )

    assert refused.value.status_code == 422
    assert refused.value.detail.startswith("authServer[0].radiusPwd was sent as the sign")
    applier.assert_not_awaited()
    await db_session.refresh(change)
    assert change.status == "pending"


@pytest.mark.parametrize(
    ("feature", "operation", "payload"),
    [
        ("system.smtp", "update", {"server": "192.0.2.9", "password": _REDACTED_PASSWORD}),
        ("profile.radius_profile", "delete", {"name": "office", "secret": "***"}),
    ],
    ids=["mail", "delete"],
)
async def test_a_waiting_change_that_may_hold_the_sign_is_applied(
    db_session: Any,
    target: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    feature: str,
    operation: str,
    payload: dict[str, Any],
) -> None:
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    change = await _waiting(db_session, target, feature, operation, payload)

    applied = await AdapterStagingService(db_session).apply_change(
        change.id, force=True, confirmed=True, applier=AsyncMock(return_value={})
    )

    assert applied.status == "applied"


async def _masked_neighbor(_change: Any) -> Any:
    client = OmadaApiClient.__new__(OmadaApiClient)
    stored = {"asn": 65001, "neighbors": [{"password": "******"}]}
    client._request = AsyncMock(return_value=stored)  # type: ignore[method-assign]
    return await client.update_bgp_config("site", {"asn": 65002})


async def _range_without_a_place(_change: Any) -> Any:
    stored = {
        "ip_subnet": "192.168.1.1/24",
        "dhcpd_enabled": True,
        "dhcpd_start": "192.168.1.100",
        "dhcpd_stop": "192.168.1.200",
    }
    return _moved_dhcp(stored, {"ip_subnet": "10.0.5.1/28"})


@pytest.mark.parametrize(
    ("applier", "what_to_do"),
    [
        (_masked_neighbor, "neighbors[0].password of the BGP settings only masked"),
        (_range_without_a_place, "name the new range (dhcpd_start and dhcpd_stop)"),
    ],
    ids=["omada", "unifi"],
)
async def test_a_refusal_of_freesdns_own_says_what_to_do(
    db_session: Any,
    target: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    applier: Any,
    what_to_do: str,
) -> None:
    """E1070 and E1068, review: the change kept only the name of the error's class."""
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    change = await _waiting(db_session, target, "network.settings", "update", {"asn": 65002})

    with pytest.raises(HTTPException) as failed:
        await AdapterStagingService(db_session).apply_change(
            change.id, force=True, confirmed=True, applier=applier
        )

    assert isinstance(failed.value.__cause__, AdapterRefusedError)
    assert what_to_do in failed.value.detail
    await db_session.refresh(change)
    assert change.status == "failed" and what_to_do in change.failure_reason
