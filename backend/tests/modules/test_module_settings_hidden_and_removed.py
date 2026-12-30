# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The settings of a module: what everybody reads of them, and what a change refuses.

E1685: the settings are free text and everybody in the organization reads them, as they were
stored, and so the history. A key could not be removed. A feature of an unknown organization
was an error 500, and switching off an unknown module stored a row for it.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import func, select

from app.models.core import Organization
from app.modules.loader import ModuleLoader
from app.modules.models import ModuleFeatureFlag, OrganizationModule
from app.modules.registry import module_registry
from tests.account_helpers import account, organization, signed_in, use_session

MARK = "***REDACTED***"
STORED = {
    "retention": 30,
    "api_key": "Key-Probe-1",
    "hook": "https://probe:Url-Probe-1@192.0.2.6/in",
    "servers": [{"name": "a", "password": "List-Probe-1"}],
}
SHOWN = {
    "retention": 30,
    "api_key": MARK,
    "hook": MARK,
    "servers": [{"name": "a", "password": MARK}],
}


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    monkeypatch.setattr(module_registry, "_modules", {})
    loader = ModuleLoader()
    loader.discover_modules()
    await loader.load_all_modules()
    org = await organization(db_session)
    db_session.add(
        OrganizationModule(
            organization_id=org.id, module_id="voip", is_enabled=True, settings=STORED
        )
    )
    await db_session.commit()
    return SimpleNamespace(
        db=db_session,
        org=org,
        path=f"/api/v1/modules/org/{org.id}",
        viewer=await account(db_session, org, "viewer"),
        admin=await account(db_session, org, "org_admin"),
        root=await account(db_session, None, "super_admin"),
    )


async def _put(w: Any, settings: dict[str, Any]) -> Any:
    async with signed_in(w.admin) as client:
        return await client.put(f"{w.path}/voip/settings", json={"settings": settings})


async def _stored(w: Any) -> Any:
    return await w.db.scalar(
        select(OrganizationModule.settings).where(
            OrganizationModule.organization_id == w.org.id, OrganizationModule.module_id == "voip"
        )
    )


async def test_a_viewer_reads_the_settings_and_the_history_without_secrets(w: Any) -> None:
    """E1685: the old and the new values are in the history."""
    changed = await _put(w, {"retention": 60, "token": "Token-Probe-1"})
    assert changed.status_code == 200, changed.text
    async with signed_in(w.viewer) as client:
        listed = await client.get(w.path)
        history = await client.get("/api/v1/modules/events")

    (voip,) = [row for row in listed.json()["modules"] if row["module_id"] == "voip"]
    assert voip["settings"] == {**SHOWN, "retention": 60, "token": MARK}
    (event,) = history.json()["events"]
    assert event["details"]["old_settings"] == SHOWN
    assert event["details"]["new_settings"]["retention"] == 60
    assert "Probe-1" not in changed.text + listed.text + history.text


async def test_what_was_read_can_be_sent_back(w: Any) -> None:
    """E1685: the hidden values keep what is stored."""
    answer = await _put(w, {**SHOWN, "retention": 90})
    assert answer.status_code == 200, answer.text
    assert await _stored(w) == {**STORED, "retention": 90}


@pytest.mark.parametrize("sent", [{"new_key": MARK}, {"deep": {"psk": MARK}}, {"list": [MARK]}])
async def test_a_mark_with_nothing_stored_is_refused(w: Any, sent: dict[str, Any]) -> None:
    """E1685: it would become the value itself."""
    answer = await _put(w, sent)
    assert answer.status_code == 422, answer.text
    assert "hidden value" in answer.text or "Enter the secret" in answer.text
    assert await _stored(w) == STORED


async def test_a_key_sent_as_null_is_removed(w: Any) -> None:
    """E1685: a merge alone kept every key for good."""
    answer = await _put(w, {"api_key": None, "never_there": None})
    assert answer.status_code == 200, answer.text
    assert await _stored(w) == {k: v for k, v in STORED.items() if k != "api_key"}


async def test_the_value_of_a_feature_is_hidden_and_kept(w: Any) -> None:
    """E1685: the same free text."""
    path = f"{w.path}/voip/features/probe"
    async with signed_in(w.admin) as client:
        made = await client.put(path, json={"is_enabled": True, "value": STORED})
        again = await client.put(path, json={"is_enabled": False, "value": SHOWN})
        listed = await client.get(f"{w.path}/voip/features")
    assert made.json()["value"] == again.json()["value"] == SHOWN
    assert listed.json()["flags"][0]["value"] == SHOWN
    stored = await w.db.scalar(
        select(ModuleFeatureFlag.value).where(ModuleFeatureFlag.organization_id == w.org.id)
    )
    assert stored == STORED


async def test_a_change_of_an_unknown_organization_is_not_found(w: Any) -> None:
    """E1685: a feature was an error 500."""
    base = f"/api/v1/modules/org/{uuid4()}"
    async with signed_in(w.root) as client:
        answers = [
            await client.put(f"{base}/voip/features/probe", json={"is_enabled": True}),
            await client.put(f"{base}/voip/settings", json={"settings": {}}),
            await client.post(f"{base}/enable", json={"module_id": "voip"}),
            await client.post(f"{base}/disable", json={"module_id": "voip"}),
        ]
    assert [a.status_code for a in answers] == [404] * 4
    assert {a.json()["error"]["message"] for a in answers} == {"Organization not found"}


async def test_an_unknown_module_is_not_found_and_stores_nothing(w: Any) -> None:
    """E1685: switching it off answered 200 and stored a row."""
    async with signed_in(w.admin) as client:
        off = await client.post(f"{w.path}/disable", json={"module_id": "no-such"})
        flag = await client.put(f"{w.path}/no-such/features/probe", json={"is_enabled": True})
    assert (off.status_code, flag.status_code) == (404, 404), off.text + flag.text
    for model in (OrganizationModule, ModuleFeatureFlag):
        rows = select(func.count()).select_from(model).where(model.module_id == "no-such")
        assert await w.db.scalar(rows) == 0


async def test_a_deleted_organization_counts_as_unknown(w: Any) -> None:
    gone = Organization(id=uuid4(), name="Gone", slug=uuid4().hex, deleted_at=func.now())
    w.db.add(gone)
    await w.db.commit()
    async with signed_in(w.root) as client:
        answer = await client.post(
            f"/api/v1/modules/org/{gone.id}/disable", json={"module_id": "voip"}
        )
    assert answer.status_code == 404, answer.text
