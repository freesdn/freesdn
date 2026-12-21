# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A plugin that is not running still shows, and can toggle, its schedules.

Lab, 2026-12-10: config-drift-guard disabled for the organization listed no
schedules, and turning drift_scan off answered 404 "declares no schedule named
'drift_scan'", so an operator could not stop a schedule before enabling a plugin.
The manifest is stored with the install. Real PostgreSQL.
"""

from __future__ import annotations

from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints.plugins import (
    PluginScheduleUpdate,
    list_plugin_schedules,
    set_plugin_schedule_enabled,
)
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.models.plugins import InstalledPlugin

MANIFEST = {
    "id": "sched-probe",
    "schedules": [
        {
            "name": "drift_scan",
            "method": "scan",
            "interval_seconds": 900,
            "description": "Scan for drift",
            "enabled_by_default": True,
        }
    ],
}


async def test_a_plugin_that_is_not_running_lists_and_toggles_its_schedules(db_session):
    org = Organization(name="Schedules", slug="schedules-" + uuid4().hex)
    db_session.add(org)
    plugin_id = "sched-probe-" + uuid4().hex[:8]
    db_session.add(
        InstalledPlugin(
            plugin_id=plugin_id,
            name="Schedule probe",
            version="1.0.0",
            plugin_dir="/nonexistent",
            manifest_cache=MANIFEST,
        )
    )
    await db_session.flush()
    user = CurrentUser(
        User(id=uuid4(), organization_id=org.id, role="org_admin"), permissions=["settings:write"]
    )

    listed = await list_plugin_schedules(plugin_id, user, db_session)
    assert [(s.name, s.enabled, s.next_run_at) for s in listed] == [("drift_scan", True, None)]

    off = await set_plugin_schedule_enabled(
        plugin_id, "drift_scan", PluginScheduleUpdate(enabled=False), user, db_session
    )
    assert (off.name, off.enabled) == ("drift_scan", False)
    listed = await list_plugin_schedules(plugin_id, user, db_session)
    assert [(s.name, s.enabled) for s in listed] == [("drift_scan", False)]

    with pytest.raises(HTTPException) as exc:
        await set_plugin_schedule_enabled(
            plugin_id, "no_such", PluginScheduleUpdate(enabled=False), user, db_session
        )
    assert exc.value.status_code == 404
