# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""R22: SLA policies, correlation rules, agents and agent schedules stored their
notification channels as typed (replies have masked them since S9b), so a database dump
or backup carried every webhook URL, signing secret, key and header in them. As alert
rules' since R20: an edit stores each hidden value sealed with the field key, a reply
masks the opened value (the very masks a reader was shown before), and a notification
opens them where it is sent. Without a database: the storage helper the four edits
store through, their reply models, and a schedule's notification;
tests/security/test_notification_channel_secrets_elsewhere.py runs the edits on one."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints.agent_schedules import AgentScheduleResponse
from app.core.channel_secrets import (
    HIDDEN_SETTING_UNKNOWN,
    MASK,
    channels_for_storage,
    is_mask,
    is_sealed,
    mask_channels,
    open_channels,
    seal_channels,
)
from app.schemas.agents import AgentResponse
from app.schemas.correlation import CorrelationRuleResponse
from app.schemas.sla import SLAPolicyResponse
from app.services import notification_helpers

HOOK = "https://hooks.example.invalid/services/T01/B02/r22-hidden"
PLAIN: dict[str, Any] = {
    "email": {"enabled": True, "recipients": "ops@example.invalid"},
    "slack": {"enabled": True, "channel": "#noc"},
    "webhook": {
        "enabled": True,
        "url": HOOK,
        "secret": "r22-signing",
        "headers": {"Authorization": "Bearer r22-token"},
    },
}
EDITED = {**PLAIN, "slack": {"enabled": True, "channel": "#alerts"}}
SECRETS = ("hooks.example.invalid", "r22-signing", "r22-token")


def _leaks(value: Any) -> list[str]:
    text = json.dumps(value, default=str)
    return [s for s in SECRETS if s in text]


def test_a_new_record_stores_its_hidden_settings_sealed() -> None:
    stored = channels_for_storage(PLAIN, None)

    assert _leaks(stored) == []
    assert is_sealed(stored["webhook"]["url"])
    assert is_sealed(stored["webhook"]["headers"]["Authorization"])
    assert stored["slack"] == PLAIN["slack"], "a setting shown as it is stays as it is"
    assert open_channels(stored) == PLAIN


@pytest.mark.parametrize("before", ["sealed", "plain"])
def test_an_edit_keeps_what_its_reader_was_shown_and_stores_it_sealed(before: str) -> None:
    """A record saved before the upgrade (or the migration) holds its settings plain:
    the masks its reader was shown are the same, and its edit stores them sealed."""
    record = str(uuid4())
    stored = seal_channels(PLAIN) if before == "sealed" else PLAIN
    shown = mask_channels(PLAIN, context=record)  # what a reply showed, then and now
    sent = {**shown, "slack": {"enabled": True, "channel": "#alerts"}}

    kept = channels_for_storage(sent, stored, context=record)

    assert _leaks(kept) == []
    assert is_sealed(kept["webhook"]["url"])
    assert open_channels(kept) == EDITED


def test_a_mask_with_nothing_stored_behind_it_is_still_refused() -> None:
    with pytest.raises(HTTPException) as refused:
        channels_for_storage({"webhook": {"url": MASK}}, None)
    assert (refused.value.status_code, refused.value.detail) == (422, HIDDEN_SETTING_UNKNOWN)


def _stamps() -> dict[str, Any]:
    return {"created_at": datetime.now(UTC), "updated_at": datetime.now(UTC)}


def _sla_policy(record: UUID) -> dict[str, Any]:
    return {
        "id": record,
        "organization_id": uuid4(),
        "name": "r22",
        "description": None,
        "status": "active",
        "scope": "organization",
        "scope_id": None,
        "scope_name": None,
        "thresholds": {"health_score_min": 80},
        "evaluation_window_minutes": 60,
        "breach_after_consecutive": 3,
        "warning_threshold_percent": 10.0,
        "escalation_policy": None,
        "current_compliance_percent": None,
        "last_evaluated_at": None,
        **_stamps(),
    }


def _correlation_rule(record: UUID) -> dict[str, Any]:
    return {
        "id": record,
        "organization_id": uuid4(),
        "name": "r22",
        "description": None,
        "status": "active",
        "event_patterns": [{"event_type": "camera.*", "min_count": 1}],
        "time_window_seconds": 300,
        "scope": "organization",
        "conditions": None,
        "severity": "warning",
        "auto_resolve_seconds": None,
        "fire_count": 0,
        "last_fired_at": None,
        **_stamps(),
    }


def _agent(record: UUID) -> dict[str, Any]:
    return {
        "id": record,
        "name": "r22",
        "description": None,
        "agent_type": "site",
        "version": None,
        "platform": None,
        "capabilities": {},
        "supported_vendors": [],
        "config": {},
        "last_ip": None,
        "last_hostname": None,
        "status": "offline",
        "last_seen": None,
        "last_heartbeat": None,
        "uptime_seconds": 0,
        "connected_at": None,
        "disconnected_at": None,
        "total_connections": 0,
        "total_tasks_executed": 0,
        "failed_tasks": 0,
        "poll_interval": 30,
        "is_approved": True,
        "approved_at": None,
        "is_enabled": True,
        "site_id": None,
        "organization_id": None,
        **_stamps(),
    }


def _agent_schedule(record: UUID) -> dict[str, Any]:
    return {
        "id": record,
        "organization_id": uuid4(),
        "site_id": uuid4(),
        "agent_id": None,
        "name": "r22",
        "scan_type": "nmap",
        "cron": "0 3 * * *",
        "targets": [],
        "interface": None,
        "enabled": True,
        "last_fired_at": None,
        "notify_on_failure": True,
        "notify_on_new_devices": 0,
        **_stamps(),
    }


REPLIES: dict[str, tuple[Any, Any]] = {
    "sla policy": (SLAPolicyResponse, _sla_policy),
    "correlation rule": (CorrelationRuleResponse, _correlation_rule),
    "agent": (AgentResponse, _agent),
    "agent schedule": (AgentScheduleResponse, _agent_schedule),
}


@pytest.mark.parametrize("kind", sorted(REPLIES))
def test_a_reply_masks_a_sealed_setting_as_it_masked_it_plain(kind: str) -> None:
    model, fields = REPLIES[kind]
    record = uuid4()
    values = fields(record)
    plain = model.model_validate({**values, "notification_channels": PLAIN})
    sealed = model.model_validate({**values, "notification_channels": seal_channels(PLAIN)})

    assert sealed.model_dump_json() == plain.model_dump_json(), "the reply is unchanged"
    assert sealed.notification_channels == mask_channels(PLAIN, context=str(record))
    assert is_mask(sealed.notification_channels["webhook"]["url"])
    assert _leaks(sealed.model_dump()) == []


async def test_a_schedule_notification_is_sent_to_the_opened_address(monkeypatch) -> None:
    from app.services.remote_agent import _maybe_notify_schedule_run

    sent: list[Any] = []

    class _Service:
        def __init__(self, _db: Any) -> None:
            pass

        async def load_providers_from_db(self, **_k: Any) -> None:
            return None

        async def send(self, **values: Any) -> Any:
            sent.append(values["recipient"])
            return SimpleNamespace(success=True, status="sent", delivery_id=None)

    monkeypatch.setattr(notification_helpers, "NotificationService", _Service)
    stored = seal_channels({"webhook": {"enabled": True, "url": HOOK}})
    schedule = SimpleNamespace(
        id=uuid4(),
        name="r22",
        cron="0 3 * * *",
        site_id=uuid4(),
        organization_id=uuid4(),
        notification_channels=stored,
        notify_on_failure=True,
        notify_on_new_devices=0,
    )

    await _maybe_notify_schedule_run(
        None,
        schedule=schedule,
        run_status="failed",
        new_host_count=0,
        total_device_count=0,
        duration_seconds=1.0,
        error_message="r22",
    )

    assert sent == [HOOK]
    assert is_sealed(schedule.notification_channels["webhook"]["url"]), "kept sealed"
