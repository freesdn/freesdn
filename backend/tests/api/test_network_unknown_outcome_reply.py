# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""12-18 recheck of row 109: a VLAN or SSID write whose answer was lost is no refusal.

The routes save FreeSDN's record first and report the controller's part as a warning;
a lost answer read as "controller write failed", and a delete as "the controller did not
delete this", so the operator made again a change the controller may have made."""

from __future__ import annotations

from collections.abc import Awaitable
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient

from app.adapters.exceptions import (
    AdapterOutcomeUnknownError,
    leaves_outcome_unknown,
    mark_outcome_unknown,
)
from app.api.v1.endpoints import network
from app.core.middleware import setup_middleware
from app.services import vlan_records


def test_a_lost_answer_is_reported_with_its_own_code() -> None:
    refused = network._refusal_of(AdapterOutcomeUnknownError("lost"), "create", "VLAN")

    envelope = network._sync_envelope(refused)

    assert envelope["controller_synced"] is False
    assert envelope["controller_warning_code"] == "outcome_unknown"
    assert "may have made it" in envelope["controller_warning"]


def test_a_timeout_staging_marked_is_reported_so_too() -> None:
    timed_out = httpx.ReadTimeout("no answer")
    mark_outcome_unknown(timed_out)

    assert network._refusal_of(timed_out, "update", "SSID").code == "outcome_unknown"
    assert network._refusal_of(httpx.ReadTimeout("no answer"), "update", "SSID").code is None


async def test_a_delete_whose_answer_was_lost_keeps_the_record_and_says_why() -> None:
    async def _push() -> None:
        raise network._refusal_of(AdapterOutcomeUnknownError("lost"), "delete", "VLAN")

    delete, body = await network._delete_on_controller(_push, "VLAN", False)

    assert delete is False
    assert body["record_kept"] is True and body["success"] is False
    assert body["controller_warning_code"] == "outcome_unknown"
    assert "may have deleted" in body["reason"]


# ── 12-18 the create and update routes ─────────────────────────────
# FreeSDN's record is saved before the push; a lost answer was answered 201 or 200
# with a warning, which read as done. It is answered 502, type outcome_unknown.


def _user() -> Any:
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=uuid4(),
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["config:write"], accessible_site_ids=set())


def _lost(action: str, what: str) -> dict[str, Any]:
    """What a push helper returns for a write whose answer was lost."""
    refused = network._refusal_of(AdapterOutcomeUnknownError("lost"), action, what)
    return network._sync_envelope(refused)


def _session(found: Any = None) -> MagicMock:
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=found or uuid4()))
    )
    session.add = MagicMock()
    session.commit = AsyncMock()
    session.refresh = AsyncMock()
    session.flush = AsyncMock()
    return session


async def _answered_unknown(call: Awaitable[Any], what: str, action: str) -> None:
    with pytest.raises(HTTPException) as raised:
        await call

    assert raised.value.status_code == 502 and leaves_outcome_unknown(raised.value)
    assert f"answer to the {what} {action} was lost" in str(raised.value.detail)
    assert "Local DB updated" in str(raised.value.detail)


async def test_a_vlan_create_whose_answer_was_lost_is_saved_and_answered_unknown(
    monkeypatch,
) -> None:
    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(
        network, "_push_vlan_to_controller", AsyncMock(return_value=_lost("create", "VLAN"))
    )
    monkeypatch.setattr(network, "_refuse_a_second_vlan", AsyncMock(), raising=False)
    session = _session()
    data = network.VlanCreate(name="guests", vlan_id=20, site_id=str(uuid4()))

    await _answered_unknown(network.create_vlan(data, session, _user()), "VLAN", "create")

    # Saved, and marked as not made by FreeSDN before the answer (later edits stay here).
    (made,) = session.add.call_args.args
    assert vlan_records.not_created(made)
    # The record, then its mark with what the push wrote, before the 502:
    # the outcome helper commits the mark, so a failing commit is still the 502 (F71).
    assert session.commit.await_count == 2


async def test_a_vlan_update_whose_answer_was_lost_is_answered_unknown(monkeypatch) -> None:
    from app.modules.network.models import Network

    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(
        network, "_push_vlan_to_controller", AsyncMock(return_value=_lost("update", "VLAN"))
    )
    stored = Network(id=uuid4(), name="guests", vlan_id=20, site_id=uuid4(), dhcp_enabled=False)
    session = _session(stored)

    await _answered_unknown(
        network.update_vlan(str(stored.id), network.VlanUpdate(name="visitors"), session, _user()),
        "VLAN",
        "update",
    )
    assert stored.name == "visitors"
    session.commit.assert_awaited()


async def test_an_ssid_create_whose_answer_was_lost_is_answered_unknown(monkeypatch) -> None:
    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(network, "_wifi_goes_to_a_controller", AsyncMock(return_value=True))
    monkeypatch.setattr(
        network, "_push_wifi_to_controller", AsyncMock(return_value=_lost("create", "SSID"))
    )
    monkeypatch.setattr(network, "_refuse_a_second_ssid", AsyncMock(), raising=False)
    session = _session()
    data = network.WifiNetworkCreate(
        site_id=str(uuid4()), ssid="net", security="wpa2_wpa3_personal", password="test-key-1"
    )

    await _answered_unknown(network.create_wifi(data, session, _user()), "SSID", "create")
    session.commit.assert_awaited()


@pytest.mark.parametrize("warning", [None, "the controller refused it"])
async def test_a_push_settled_either_way_keeps_its_answer(monkeypatch, warning) -> None:
    """Synced, or refused by the controller: the saved record and its warning."""
    from app.modules.network.models import Network

    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    refused = None if warning is None else network.ControllerRefusedError(502, warning)
    monkeypatch.setattr(
        network,
        "_push_vlan_to_controller",
        AsyncMock(return_value=network._sync_envelope(refused)),
    )
    stored = Network(id=uuid4(), name="guests", vlan_id=20, site_id=uuid4(), dhcp_enabled=False)

    out = await network.update_vlan(
        str(stored.id), network.VlanUpdate(name="visitors"), _session(stored), _user()
    )

    assert out.controller_synced is (warning is None)
    assert out.controller_warning == warning


def _stored_wifi() -> Any:
    from app.modules.network.models import WifiNetwork

    return WifiNetwork(
        id=uuid4(),
        site_id=uuid4(),
        controller_id=uuid4(),
        external_id="ssid-1",
        ssid="net",
        security="open",
        band="both",
        hidden=False,
        enabled=True,
        vlan_id=None,
        client_isolation=False,
        band_steering=False,
        fast_roaming=False,
        rate_limit_enabled=False,
        rate_limit_up=None,
        rate_limit_down=None,
        wifi_metadata={},
    )


async def test_an_ssid_update_whose_answer_was_lost_answers_502_through_the_api(
    monkeypatch,
) -> None:
    """The route, its push and the API's middleware: staging raises the lost answer,
    the push reads it, the route answers it, and the API says so."""
    wifi = _stored_wifi()
    controller = SimpleNamespace(id=wifi.controller_id, controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(
            scalar_one_or_none=MagicMock(side_effect=[wifi, controller]),
            first=MagicMock(return_value=(wifi.controller_id,)),
        )
    )
    session.commit = AsyncMock()
    session.refresh = AsyncMock()
    session.flush = AsyncMock()
    monkeypatch.setattr(network, "_verify_site_grant", MagicMock())
    # The fake session answers every read with a record; the rename check (R9) is not
    # what this test is about.
    monkeypatch.setattr(network, "_refuse_a_second_ssid", AsyncMock())
    monkeypatch.setattr(network, "_get_adapter_for_controller", AsyncMock(return_value=object()))
    monkeypatch.setattr(network, "controller_scope", AsyncMock(return_value=(uuid4(), uuid4())))
    sent: list[dict[str, Any]] = []

    async def _staging(_session: Any, **kw: Any) -> Any:
        sent.append(kw)
        raise AdapterOutcomeUnknownError("the controller's answer was lost")

    monkeypatch.setattr(network, "write_through_staging", _staging)
    app = FastAPI()

    @app.get("/write")
    async def _write() -> Any:
        return await network.update_wifi(
            str(wifi.id), network.WifiNetworkUpdate(ssid="renamed"), session, _user()
        )

    setup_middleware(app, enable_rate_limiting=False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://ui.test") as client:
        answer = await client.get("/write")

    assert answer.status_code == 502
    body = answer.json()["error"]
    assert body["type"] == "outcome_unknown"
    assert body["message"].startswith(
        "Local DB updated but the controller's answer to the SSID update was lost"
    )
    # FreeSDN's record was saved, and the push was made.
    assert wifi.ssid == "renamed" and [kw["operation"] for kw in sent] == ["update"]
    session.commit.assert_awaited()
