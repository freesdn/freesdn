# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A first-install vault restore into an organization this instance holds (row 55).

The first-install restore is open while no super admin exists. When every super admin
of an organization is gone, its records are still here, and a vault of that
organization overwrote them with no undo point: a normal restore refuses to run
without one. The snapshot cannot be taken under the bootstrap lock (a backup commits,
and the lock ends with the transaction), so the route reads the vault first,
snapshots the organization in a session of its own, and only then takes the lock.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import HTTPException

import app.services.backup as backup_mod
from app.services.backup import (
    BackupEncryption,
    BackupInputError,
    BackupRecoveryError,
    BackupService,
)
from app.services.backup_contributors import (
    BackupArchive,
    BackupManifest,
    ContributorEntry,
)
from app.services.backup_contributors.rollback import ROLLBACK_BACKUP_TYPE

PASSPHRASE = "Owned first install undo point passphrase"


def _sealed_vault(org: UUID) -> bytes:
    archive = BackupArchive(
        manifest=BackupManifest(
            backup_id=str(uuid4()),
            created_at=datetime.now(UTC),
            organization_id=str(org),
            contributors=[ContributorEntry(id="core", schema_version="2.0.0", counts={})],
        ),
        contributors={"core": {"users": [{"id": str(uuid4()), "organization_id": str(org)}]}},
    )
    body, key_id = BackupEncryption(master_key=PASSPHRASE).encrypt(
        gzip.compress(archive.model_dump_json().encode())
    )
    header = json.dumps(
        {
            "backup_id": archive.manifest.backup_id,
            "checksum": hashlib.sha256(body).hexdigest(),
            "encrypted": True,
            "compressed": True,
            "secrets": True,
            "key_id": key_id,
            "version": "2.0",
        }
    ).encode()
    return len(header).to_bytes(4, "big") + header + body


class _Result:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar_one_or_none(self) -> Any:
        return self._value


class _Session:
    """Just enough session for the restore: the organization is held or not."""

    def __init__(self, held: bool) -> None:
        self.held = held
        self.added: list[Any] = []
        self.bind = object()

    @asynccontextmanager
    async def _nested(self):
        yield

    def begin_nested(self):
        return self._nested()

    async def execute(self, _stmt: Any) -> _Result:
        return _Result(SimpleNamespace(id="held") if self.held else None)

    def add(self, row: Any) -> None:
        self.added.append(row)

    async def flush(self) -> None:
        return None

    async def scalar(self, _stmt: Any) -> Any:
        # The restored administrator after the restore; the held organization's id
        # for capture_first_install_undo_point.
        return uuid4() if self.held or self.added else None


@pytest.fixture
def dispatched(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def _dispatch(self: Any, archive: Any, **kwargs: Any) -> dict[str, Any]:
        calls.append(kwargs)
        return {"summary": {"contributors_failed": 0, "total_errors": 0}}

    monkeypatch.setattr(BackupService, "_dispatch_restore_via_contributors", _dispatch)
    return calls


async def test_a_held_organization_is_not_overwritten_without_an_undo_point(
    dispatched: list[dict[str, Any]],
) -> None:
    org = uuid4()
    with pytest.raises(BackupRecoveryError, match="no undo snapshot of it was taken"):
        await BackupService(_Session(held=True)).restore_fresh_instance_from_vault(
            _sealed_vault(org), passphrase=PASSPHRASE
        )
    assert dispatched == []


async def test_with_an_undo_point_a_held_organization_is_restored(
    dispatched: list[dict[str, Any]],
) -> None:
    org = uuid4()
    svc = BackupService(_Session(held=True))
    vault = await svc.parse_fresh_vault(_sealed_vault(org), passphrase=PASSPHRASE)
    assert vault.organization_id == org
    result = await svc.restore_fresh_instance_from_vault(
        b"", passphrase=PASSPHRASE, vault=vault, undo_point=uuid4()
    )
    assert result["organization_id"] == str(org)
    assert len(dispatched) == 1
    assert dispatched[0]["organization_id"] == org
    assert dispatched[0]["restore_options"]["overwrite_existing"] is True


async def test_a_fresh_install_needs_no_undo_point(dispatched: list[dict[str, Any]]) -> None:
    org = uuid4()
    session = _Session(held=False)
    result = await BackupService(session).restore_fresh_instance_from_vault(
        _sealed_vault(org), passphrase=PASSPHRASE
    )
    assert result["organization_id"] == str(org)
    assert len(dispatched) == 1
    assert [row.id for row in session.added] == [org]


class _OwnSession:
    """The snapshot's own session: bound like the request's, committed itself."""

    made: list[_OwnSession] = []

    def __init__(self, *, bind: Any, **_kwargs: Any) -> None:
        self.bind = bind
        self.commits = 0
        _OwnSession.made.append(self)

    async def __aenter__(self) -> _OwnSession:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None

    async def commit(self) -> None:
        self.commits += 1


@pytest.fixture
def snapshots(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """create_backup's calls; ``omitted`` is what the snapshot it makes lacks."""
    seen = SimpleNamespace(calls=[], omitted=[])
    _OwnSession.made = []
    monkeypatch.setattr(backup_mod, "AsyncSession", _OwnSession)

    async def _create_backup(self: Any, **kwargs: Any) -> Any:
        seen.calls.append({"session": self.db, **kwargs})
        return SimpleNamespace(id=uuid4(), omitted_contributors=list(seen.omitted))

    monkeypatch.setattr(BackupService, "create_backup", _create_backup)
    return seen


async def test_an_organization_not_held_needs_no_snapshot(snapshots: SimpleNamespace) -> None:
    taken = await backup_mod.capture_first_install_undo_point(_Session(held=False), uuid4())
    assert taken is None
    assert snapshots.calls == [] and _OwnSession.made == []


async def test_a_held_organization_is_snapshotted_in_a_session_of_its_own(
    snapshots: SimpleNamespace,
) -> None:
    org = uuid4()
    request_session = _Session(held=True)
    taken = await backup_mod.capture_first_install_undo_point(request_session, org)
    assert isinstance(taken, UUID)
    (call,) = snapshots.calls
    (own,) = _OwnSession.made
    assert call["session"] is own and own.bind is request_session.bind and own.commits == 1
    assert call["organization_id"] == org
    assert call["backup_type"] == ROLLBACK_BACKUP_TYPE
    assert call["include_secrets"] is False
    assert "first-install vault restore" in call["name"]
    assert "\u2014" not in call["name"] + call["description"]


async def test_a_snapshot_lacking_a_module_refuses_the_restore(
    snapshots: SimpleNamespace,
) -> None:
    snapshots.omitted = ["z_module"]
    with pytest.raises(BackupRecoveryError, match="could not be taken"):
        await backup_mod.capture_first_install_undo_point(_Session(held=True), uuid4())
    (own,) = _OwnSession.made
    (made,) = snapshots.calls
    assert own.commits == 1 and made["session"] is own


async def test_a_failed_snapshot_refuses_the_restore(monkeypatch: pytest.MonkeyPatch) -> None:
    _OwnSession.made = []
    monkeypatch.setattr(backup_mod, "AsyncSession", _OwnSession)

    async def _broken(self: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("owned storage failure with a path /owned/where")

    monkeypatch.setattr(BackupService, "create_backup", _broken)
    with pytest.raises(BackupRecoveryError) as raised:
        await backup_mod.capture_first_install_undo_point(_Session(held=True), uuid4())
    assert "/owned/where" not in str(raised.value)


async def test_a_snapshot_that_says_why_it_failed_is_heard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Too little memory is not a failure to look for and to try again (E1943)."""
    monkeypatch.setattr(backup_mod, "AsyncSession", _OwnSession)

    async def _no_room(self: Any, **_kwargs: Any) -> Any:
        raise BackupInputError("This backup needs more memory")

    monkeypatch.setattr(BackupService, "create_backup", _no_room)
    said = r"^Nothing was restored: the snapshot .* not be stored\. This backup needs more memory$"
    with pytest.raises(BackupRecoveryError, match=said):
        await backup_mod.capture_first_install_undo_point(_Session(held=True), uuid4())


class _SetupService:
    def __init__(self, order: list[str]) -> None:
        self.order = order
        self.db = SimpleNamespace(commit=self._commit, rollback=self._rollback)

    async def _commit(self) -> None:
        self.order.append("commit")

    async def _rollback(self) -> None:
        self.order.append("rollback")

    async def lock_bootstrap_if_incomplete(self) -> bool:
        self.order.append("lock")
        return True


@pytest.fixture
def route(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    import app.setup.api as setup_api

    state: dict[str, Any] = {"order": [], "snapshot_error": None}
    org = uuid4()
    undo = uuid4()

    async def _parse(self: Any, raw: bytes, *, passphrase: str) -> Any:
        state["order"].append("parse")
        return backup_mod.FreshVault(archive=None, organization_id=org)

    async def _undo(db: Any, organization_id: UUID) -> UUID:
        state["order"].append("snapshot")
        assert organization_id == org
        if state["snapshot_error"] is not None:
            raise state["snapshot_error"]
        return undo

    async def _restore(self: Any, raw: bytes, **kwargs: Any) -> dict[str, Any]:
        state["order"].append("restore")
        state["restore_kwargs"] = kwargs
        return {"organization_id": str(org), "result": {}}

    async def _cleared() -> None:
        return None

    monkeypatch.setattr(BackupService, "parse_fresh_vault", _parse)
    monkeypatch.setattr(backup_mod, "capture_first_install_undo_point", _undo)
    monkeypatch.setattr(BackupService, "restore_fresh_instance_from_vault", _restore)
    monkeypatch.setattr(setup_api, "clear_setup_code", _cleared)
    state["api"] = setup_api
    state["undo"] = undo
    return state


async def test_the_route_snapshots_before_the_bootstrap_lock(route: dict[str, Any]) -> None:
    answer = await route["api"]._rebuild_from_vault(
        b"archive", PASSPHRASE, None, _SetupService(route["order"])
    )
    assert answer["success"] is True
    assert route["order"] == ["parse", "snapshot", "lock", "restore", "commit"]
    assert route["restore_kwargs"]["undo_point"] == route["undo"]


async def test_a_refused_snapshot_takes_no_lock_and_restores_nothing(route: dict[str, Any]) -> None:
    route["snapshot_error"] = BackupRecoveryError("owned snapshot refusal")
    with pytest.raises(HTTPException) as raised:
        await route["api"]._rebuild_from_vault(
            b"archive", PASSPHRASE, None, _SetupService(route["order"])
        )
    assert raised.value.status_code == 409
    assert raised.value.detail == "owned snapshot refusal"
    assert route["order"] == ["parse", "snapshot", "rollback"]
