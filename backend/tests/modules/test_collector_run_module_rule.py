# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The collector process listens for an org that has not disabled the module.

Found on the lab (2026-12-10): the collector settings saved syslog, traps and NetFlow
as enabled, the collector container ran healthy, and nothing was ever received. The
dedicated runner only counted orgs with an explicit "collector enabled" row, which a
normal install never has; the module's own routes (and the poll gate) treat a missing
row as enabled and only an explicit ``is_enabled=False`` as disabled. Real PostgreSQL.
"""

from __future__ import annotations

from uuid import uuid4

from app.models.core import Organization
from app.modules.collector import run as collector_run
from app.modules.collector.models import CollectorConfig
from app.modules.models import OrganizationModule


async def _org_with_syslog_on(db_session) -> Organization:
    org = Organization(name="collector lab", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    db_session.add(
        CollectorConfig(
            organization_id=org.id, syslog_enabled=True, allowed_source_ips=["10.250.0.0/16"]
        )
    )
    await db_session.flush()
    return org


async def test_an_install_with_no_module_row_listens(db_session, monkeypatch):
    monkeypatch.delenv("COLLECTOR_SYSLOG_PORT", raising=False)
    await _org_with_syslog_on(db_session)
    merged = await collector_run._load_merged_config(db_session)
    assert merged is not None
    assert merged.syslog_enabled is True
    assert merged.allowed_source_ips == ["10.250.0.0/16"]


async def test_an_org_that_disabled_the_module_is_not_listened_for(db_session):
    org = await _org_with_syslog_on(db_session)
    db_session.add(
        OrganizationModule(organization_id=org.id, module_id="collector", is_enabled=False)
    )
    await db_session.flush()
    assert await collector_run._load_merged_config(db_session) is None
