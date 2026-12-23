# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E430: an error text a reply shows later is masked there, wherever it was kept.

A library's error quotes the address it called, with the login in it. These texts are
stored or carried first (a scan's errors, a job's, a tunnel's last error) and were sent
as they were.
"""

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1.endpoints import discovery, network, ztp
from app.core.url_secrets import REPLY_TEXT_HIDDEN
from app.modules.cameras.api import _tour_refused
from app.services.vpn_reconnect import VPNReconnectService

LEAKS = "GET https://admin:hunter2@192.0.2.7/login failed"
PLAIN = "the device did not answer"


def _scan(text: str) -> Any:
    progress = SimpleNamespace(
        scan_id="s1",
        status="failed",
        total_hosts=1,
        scanned_hosts=1,
        discovered_hosts=0,
        current_phase="",
        phase_progress=0,
        progress_pct=0,
        hosts_found=[],
        errors=[text],
        elapsed_seconds=1,
        estimated_remaining_seconds=None,
        started_at=None,
        completed_at=None,
    )
    return discovery._progress_snapshot(progress)["errors"][0]


def _wifi(text: str) -> Any:
    refused = network.ControllerRefusedError(502, text)
    return network._sync_envelope(refused)["controller_warning"]


def _raised(text: str) -> Any:
    refused = network.ControllerRefusedError(502, text, raised=True)
    return network._sync_envelope(refused)["controller_warning"].removeprefix(
        "Local DB updated but "
    )


def _tour(text: str) -> Any:
    return _tour_refused({"error": text}, "save the tour").detail.removeprefix(
        "The camera did not save the tour: "
    )


def _adoption(text: str) -> Any:
    job = SimpleNamespace(
        id=uuid4(),
        device_id=uuid4(),
        device=None,
        status="failed",
        current_step=None,
        steps_completed=[],
        error_message=text,
        retry_count=0,
        triggered_by=None,
        rule_id=None,
        profile_id=None,
        started_at=None,
        completed_at=None,
        created_at=None,
        updated_at=None,
    )
    return ztp._job_to_dict(job)["error_message"]


@pytest.mark.parametrize("shown", [_scan, _wifi, _raised, _tour, _adoption])
def test_a_kept_error_text_is_masked_when_shown(shown: Any) -> None:
    assert shown(LEAKS) == REPLY_TEXT_HIDDEN
    assert shown(PLAIN) == PLAIN


async def test_a_tunnels_last_error_is_masked() -> None:
    state = SimpleNamespace(
        connection_id=uuid4(),
        attempt_count=1,
        max_attempts=5,
        next_retry_at=None,
        backoff_seconds=30,
        state="waiting",
        last_error=LEAKS,
    )

    class _Session:
        async def execute(self, _statement: Any) -> Any:
            return SimpleNamespace(scalar_one_or_none=lambda: state)

    service = VPNReconnectService(_Session())
    assert (await service.get_reconnect_status(state.connection_id))["last_error"] == (
        REPLY_TEXT_HIDDEN
    )
