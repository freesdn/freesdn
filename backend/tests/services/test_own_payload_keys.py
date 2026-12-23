# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E208: what FreeSDN notes in a staged change's payload is not a caller's to give.

A staged payload is stored as sent. Some of its keys are FreeSDN's own word, on which it
acts later: the blob an upload reads and the end of the change deletes, the mark of a
reviewed guest change, the step of a distribution a row stands for.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

from app.core.fabric import durable_store as store_module
from app.db.models import Controller
from app.models.core import Organization, Site
from app.models.staging import AdapterPendingChange
from app.services.adapter_staging import AdapterStagingService


@pytest.fixture
async def target(db_session: Any) -> dict[str, Any]:
    org = Organization(name="own keys", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    controller = Controller(
        name="c", site_id=site.id, controller_type="truenas", host="192.0.2.10", port=443
    )
    db_session.add(controller)
    await db_session.commit()
    return {"organization_id": org.id, "site_id": site.id, "controller_id": controller.id}


async def test_a_caller_names_no_blob_of_another_change(
    db_session: Any, target: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Discarding a change whose payload named another change's blob deleted it: the upload
    that waited for its sign-off then had nothing to send."""
    store = store_module.DurableArtifactStore(tmp_path)
    monkeypatch.setattr(store_module, "durable_store", store)
    org = target["organization_id"]
    waiting = await store.put(b"footage", org, "image/jpeg")
    staging = AdapterStagingService(db_session)

    change = await staging.stage_change(
        **target,
        feature="storage.store_blob",
        operation="create",
        payload={"dataset_path": "/mnt/tank/freesdn", "filename": "a.jpg", "_artifact": waiting},
    )
    await staging.discard(change.id, organization_id=org)

    assert await store.get(waiting["durable_token"], org) == b"footage"


async def test_a_caller_does_not_mark_a_change_as_freesdns(
    db_session: Any, target: dict[str, Any]
) -> None:
    asked = {"action": "pass", "interface": "lan"}

    change = await AdapterStagingService(db_session).stage_change(
        **target,
        feature="opnsense.firewall.rule",
        operation="update",
        target_id="101",
        payload={**asked, "distribution_step": "0:create_vlan:x"},
    )

    assert change.payload == asked


async def test_a_callers_reviewed_guest_change_is_refused(
    db_session: Any, target: dict[str, Any]
) -> None:
    """The mark was dropped without a word, and the plan staged as a payload that no applier
    reads as one: it failed only when somebody applied it."""
    plan = {"guest_change_version": 1, "vm_type": "qemu", "action": "config", "config": {}}

    with pytest.raises(HTTPException) as refused:
        await AdapterStagingService(db_session).stage_change(
            **target, feature="proxmox.vm.config", operation="update", target_id="101", payload=plan
        )

    assert refused.value.status_code == 400
    assert "Nothing was staged" in str(refused.value.detail)
    assert await db_session.scalar(select(func.count(AdapterPendingChange.id))) == 0
