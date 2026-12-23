# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A changed audit key starts a new signed part of the chain (E545).

Every audit write failed from the moment AUDIT_HMAC_KEY was set, or SECRET_KEY changed
without it, and with them MFA resets, camera addresses and agent tasks. Real PostgreSQL.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.audit_state import INITIAL_STATE, AuditStateSignatureError
from app.core.config import settings
from app.models.security_audit import AuditLogRecord
from app.services import audit_chain
from app.services.audit import AuditService
from app.services.audit_chain import prune_prefix
from app.services.audit_retention import retention_progress
from app.services.security_audit import PersistentSecurityAuditService


@pytest_asyncio.fixture
async def db(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[AsyncSession]:
    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", None)
    engine = create_async_engine(os.environ["DATABASE_URL"], poolclass=NullPool)
    async with AsyncSession(engine, expire_on_commit=False) as session:
        yield session
        await session.rollback()
        await session.execute(delete(AuditLogRecord))
        await session.commit()
    await engine.dispose()


async def _write(db: AsyncSession, name: str, days_ago: int = 0) -> UUID:
    row = await AuditService(db).persist_record(
        AuditLogRecord(
            id=uuid4(),
            timestamp=datetime.now(UTC) - timedelta(days=days_ago),
            action="owned_key_change",
            resource_type="owned",
            resource_name=name,
        )
    )
    await db.commit()
    return row.id


async def _rows(db: AsyncSession) -> list[AuditLogRecord]:
    db.expire_all()
    return list(
        (await db.scalars(select(AuditLogRecord).order_by(AuditLogRecord.append_sequence))).all()
    )


async def _check(db: AsyncSession, **window: Any) -> dict[str, Any]:
    return await AuditService(db).validate_audit_chain(**window)


def _set_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", "a-key-set-on-an-install-in-use")


def _change_secret_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "SECRET_KEY", "another-secret-key-" + "x" * 32)


async def test_setting_the_key_goes_on_and_keeps_the_history_checkable(db, monkeypatch) -> None:
    for name in ("one", "two"):
        await _write(db, name)
    _set_the_key(monkeypatch)
    untouched = await _check(db)
    assert untouched["valid"] and untouched["retained_history_authenticated"]

    await _write(db, "three")
    await _write(db, "four")
    rows = await _rows(db)
    assert [r.resource_name for r in rows] == ["one", "two", "Audit log key", "three", "four"]
    change = rows[2]
    assert change.status == "success"
    assert change.extra_metadata["event"] == "audit_key_changed"
    assert change.prev_hash == rows[1].row_hmac
    whole = await _check(db)
    assert whole["valid"] and whole["complete"] and whole["retained_history_authenticated"]


async def test_an_entry_from_before_the_change_cannot_be_altered(db, monkeypatch) -> None:
    first = await _write(db, "one")
    await _write(db, "two")
    _set_the_key(monkeypatch)
    await _write(db, "three")
    await db.execute(
        text("UPDATE audit.audit_logs SET resource_name='altered' WHERE id=:id"), {"id": first}
    )
    await db.commit()
    answer = await _check(db)
    assert not answer["valid"] and answer["broken_at"] == str(first)
    with pytest.raises(ValueError):
        await prune_prefix(db, datetime.now(UTC) + timedelta(days=1))


async def test_an_entry_after_the_change_needs_the_new_key(db, monkeypatch) -> None:
    """Who knows SECRET_KEY alone cannot sign an entry of the new part."""
    from app.services.audit import _compute_row_hmac, _derived_hmac_key

    await _write(db, "one")
    _set_the_key(monkeypatch)
    await _write(db, "two")
    await _write(db, "three")
    row = (await _rows(db))[2]
    row.resource_name = "altered"
    forged = _compute_row_hmac(row.prev_hash, row, _derived_hmac_key(settings.SECRET_KEY))
    await db.execute(
        text("UPDATE audit.audit_logs SET resource_name='altered', row_hmac=:h WHERE id=:id"),
        {"h": forged, "id": row.id},
    )
    await db.commit()
    answer = await _check(db)
    assert not answer["valid"] and answer["broken_at"] == str(row.id)


@pytest.mark.parametrize("change", ["secret_key", "audit_key", "audit_key_removed"])
async def test_a_change_from_an_unknown_key_goes_on_and_says_so(db, monkeypatch, change) -> None:
    if change != "secret_key":
        monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", "the-first-key")
    first = await _write(db, "one", days_ago=200)
    await _write(db, "two", days_ago=190)
    if change == "secret_key":
        _change_secret_key(monkeypatch)
    else:
        new = None if change == "audit_key_removed" else "the-second-key"
        monkeypatch.setattr(settings, "AUDIT_HMAC_KEY", new)

    await _write(db, "three")
    rows = await _rows(db)
    assert [r.resource_name for r in rows] == ["one", "two", "Audit log key", "three"]
    assert rows[2].status == "failure"
    assert "treat this as tampering" in rows[2].error_message

    whole = await _check(db)
    assert not whole["valid"] and not whole["retained_history_authenticated"]
    assert whole["broken_at"] == str(first)
    assert "signed with another key" in whole["broken_reason"]
    since = await _check(db, start_id=rows[2].id)
    assert since["valid"] and since["checked"] == 2
    assert not since["complete"] and not since["boundary_verified"]

    # Retention removes them when the row that records the change is past it, and what is
    # left can be verified whole. Not before: their own dates are not proven.
    await _write(db, "four")
    assert await prune_prefix(db, datetime.now(UTC) - timedelta(days=90)) == 0
    # With "three", whose own time is just before that of the row its write began with.
    assert await prune_prefix(db, _just_after(rows[2])) == 4
    await db.commit()
    assert [r.resource_name for r in await _rows(db)] == ["four"]
    rest = await _check(db)
    assert rest["valid"] and rest["complete"], rest
    await _write(db, "five")
    assert (await _check(db))["valid"]


async def test_the_removal_of_entries_no_known_key_verified_is_said(
    db, monkeypatch, caplog
) -> None:
    """The change said it was tampering or a new key, and 90 days later the entries went
    without a word. Who can write to the database can cause that."""
    for name, days in (("one", 190), ("two", 200), ("three", 195)):
        await _write(db, name, days_ago=days)
    _change_secret_key(monkeypatch)
    await _write(db, "four")
    rows = await _rows(db)
    assert (rows[3].resource_name, rows[3].status) == ("Audit log key", "failure")
    past, newest, oldest = _just_after(rows[3]), rows[0].timestamp, rows[1].timestamp
    await _write(db, "five")

    said = []
    for cutoff in (datetime.now(UTC) - timedelta(days=90), past, past):
        caplog.clear()
        with caplog.at_level(logging.CRITICAL):
            removed = await PersistentSecurityAuditService.cleanup_old_entries(db, cutoff=cutoff)
        await db.commit()
        said.append((removed["audit_logs"], [r.getMessage() for r in caplog.records]))
    # Held first. Then with the entry of the change and "four", which are not counted.
    assert [count for count, _ in said] == [0, 5, 0]
    assert said[0][1] == said[2][1] == []
    (line,) = said[1][1]
    assert f"removes 3 entries, dated {oldest.isoformat()} to {newest.isoformat()}:" in line
    assert "no known key verified them when the audit key was changed" in line


@pytest.mark.parametrize("lost", [True, False], ids=["lost", "still_known"])
async def test_the_removal_of_entries_whose_key_was_lost_is_said(
    db, monkeypatch, caplog, lost
) -> None:
    """Their key was known at the change, and SECRET_KEY changed later: they are removed
    without a check of their signatures, and nothing was logged. Ones that can still be
    checked go without a word, as any other."""
    for name, days in (("one", 190), ("two", 200)):
        await _write(db, name, days_ago=days)
    _set_the_key(monkeypatch)
    await _write(db, "three")
    rows = await _rows(db)
    assert (rows[2].resource_name, rows[2].status) == ("Audit log key", "success")
    past, newest, oldest = _just_after(rows[2]), rows[0].timestamp, rows[1].timestamp
    if lost:
        _change_secret_key(monkeypatch)
    await _write(db, "four")

    counts, said = [], []
    caplog.clear()  # of what the change itself logged
    with caplog.at_level(logging.CRITICAL):
        for cutoff in (datetime.now(UTC) - timedelta(days=90), past, past):
            removed = await PersistentSecurityAuditService.cleanup_old_entries(db, cutoff=cutoff)
            await db.commit()
            counts.append(removed["audit_logs"])
            said.append(len(caplog.records))
    if not lost:
        assert (counts, said) == ([2, 2, 0], [0, 0, 0])
        return
    assert (counts, said) == ([0, 4, 0], [0, 1, 1])
    line = caplog.records[0].getMessage()
    assert f"removes 2 entries, dated {oldest.isoformat()} to {newest.isoformat()}:" in line
    assert "the key they were signed with is not known any more" in line
    assert "tampering" not in line


def _just_after(row: AuditLogRecord) -> datetime:
    """The cutoff of the first cleanup that finds ``row`` too old."""
    return row.timestamp + timedelta(microseconds=1)


async def test_a_secret_key_changed_after_the_audit_key_was_set(db, monkeypatch) -> None:
    """The change was proven, and then the key of the entries before it went away. Every
    cleanup failed once the first of them was past the retention, for good."""
    first = await _write(db, "one", days_ago=200)
    await _write(db, "two", days_ago=190)
    _set_the_key(monkeypatch)
    await _write(db, "three")
    change = (await _rows(db))[2]
    assert (change.resource_name, change.status) == ("Audit log key", "success")
    _change_secret_key(monkeypatch)
    await _write(db, "four")
    assert len(await _rows(db)) == 5  # AUDIT_HMAC_KEY signs: no second change

    whole = await _check(db)
    assert not whole["valid"] and whole["broken_at"] == str(first)
    assert "signed with another key" in whole["broken_reason"]
    since = await _check(db, start_id=change.id)
    assert since["valid"] and since["checked"] == 3, since
    assert not since["complete"] and not since["boundary_verified"]

    # As after a change that is not proven: held until the change itself is past it.
    assert await prune_prefix(db, datetime.now(UTC) - timedelta(days=90)) == 0
    assert await prune_prefix(db, _just_after(change)) == 4
    await db.commit()
    rest = await _check(db)
    assert rest["valid"] and rest["complete"], rest
    await _write(db, "five")
    assert [r.resource_name for r in await _rows(db)] == ["four", "five"]
    assert (await _check(db))["valid"]


async def _alter(db: AsyncSession, *ids: UUID) -> None:
    for ident in ids:
        await db.execute(
            text("UPDATE audit.audit_logs SET resource_name='altered' WHERE id=:id"),
            {"id": ident},
        )
    await db.commit()


@pytest.mark.parametrize("batch_size", [1, 1000])
async def test_an_altered_newest_entry_does_not_make_the_key_unknown(
    db, monkeypatch, caplog, batch_size
) -> None:
    """The newest entry before the change told alone whether their key is still known.
    Altering that one had retention remove every other altered one, and the check then read
    valid. One entry that verifies proves the key: the others were altered."""
    first = await _write(db, "one", days_ago=200)
    altered = [await _write(db, name, days_ago=195) for name in ("two", "three")]
    _set_the_key(monkeypatch)
    await _write(db, "four")
    change = (await _rows(db))[3]
    assert (change.resource_name, change.status) == ("Audit log key", "success")
    await _alter(db, *altered)

    removed = 0
    with caplog.at_level(logging.CRITICAL), pytest.raises(ValueError):
        for _ in range(4):
            removed += await prune_prefix(db, _just_after(change), batch_size=batch_size)
            await db.commit()
    await db.rollback()
    assert removed == 0
    # Named for whoever reads the log, and still there for whoever looks into it.
    assert str(altered[0]) in caplog.text
    assert [r.id for r in await _rows(db)][:3] == [first, *altered]
    assert not (await _check(db))["valid"]
    # Nor is the change a point to check from while the entries before it can be checked.
    since = await _check(db, start_id=change.id)
    assert not since["valid"] and since["broken_at"] == str(altered[1])


async def test_the_entries_of_a_lost_key_go_in_more_than_one_batch(db, monkeypatch) -> None:
    """None of them verifies, however many there are and in whatever batch they come. The
    first run already removes one: nothing has to be looked for before."""
    for name in ("one", "two", "three"):
        await _write(db, name, days_ago=200)
    _set_the_key(monkeypatch)
    await _write(db, "four")
    change = (await _rows(db))[3]
    _change_secret_key(monkeypatch)
    await _write(db, "five")
    for _ in range(5):
        assert await prune_prefix(db, _just_after(change), batch_size=1) == 1
        await db.commit()
    assert [r.resource_name for r in await _rows(db)] == ["five"]
    assert (await _check(db))["valid"]


@pytest_asyncio.fixture
async def three(db, monkeypatch) -> list[AuditLogRecord]:
    """Three old entries, the change of the key after them, and "after"."""
    for name in ("one", "two", "three"):
        await _write(db, name, days_ago=200)
    _set_the_key(monkeypatch)
    await _write(db, "after")
    rows = await _rows(db)
    db.expunge_all()  # as they were written, whatever becomes of them
    return rows


@pytest.mark.parametrize("restored", [False, True], ids=["all", "all_but_one_restored"])
@pytest.mark.parametrize("sealed", [True, False], ids=["sealed", "with_the_upgrade"])
async def test_altering_every_earlier_entry_does_not_make_the_key_gone(
    db, monkeypatch, caplog, sealed, restored
) -> None:
    """That none of them verified was taken for proof that their key was gone. Who can write
    to the database altered all of them, for one run of the cleanup or for good: retention
    signed that the key was gone, and removed them without a word 90 days later."""
    names = ("one", "two", "three")
    ids = [await _write(db, name, days_ago=200) for name in names]
    if not sealed:
        await _not_sealed_yet(db)
    _set_the_key(monkeypatch)
    await _write(db, "after")
    change = (await _rows(db))[3]
    assert (change.resource_name, change.status) == ("Audit log key", "success")
    held, past = datetime.now(UTC) - timedelta(days=90), _just_after(change)

    async def cleanup(cutoff: datetime) -> int:
        caplog.clear()
        with caplog.at_level(logging.CRITICAL):
            try:
                removed = await prune_prefix(db, cutoff)
            except ValueError:
                await db.rollback()
                return 0
        await db.commit()
        return removed

    await _alter(db, *ids)
    assert await cleanup(held) == 0
    altered = ids[0]
    if restored:
        altered = ids[1]
        for ident, name in ((ids[0], "one"), (ids[2], "three")):
            await db.execute(
                text("UPDATE audit.audit_logs SET resource_name=:n WHERE id=:id"),
                {"n": name, "id": ident},
            )
        await db.commit()
    for _ in range(3):
        assert await cleanup(past) == 0
        assert str(altered) in caplog.text
    assert [r.id for r in await _rows(db)][:3] == ids
    assert (await _check(db))["broken_at"] == str(altered)


async def test_a_lost_key_is_known_without_reading_the_earlier_entries(
    db, monkeypatch, three
) -> None:
    """The check from the change looked at up to 1,000 of them in the request, and answered
    ``valid: true`` with a reason why it might not be when there were more."""
    from app.services import audit

    seen: list[str | None] = []
    real = audit._compute_row_hmac

    def _signature(prev_hash: Any, record: Any, *key: Any) -> str:
        seen.append(record.resource_name)
        return real(prev_hash, record, *key)

    monkeypatch.setattr(audit, "_compute_row_hmac", _signature)
    _change_secret_key(monkeypatch)
    since = await _check(db, start_id=three[3].id)
    assert since["valid"] and since["checked"] == 2 and since["broken_reason"] is None
    assert not since["boundary_verified"]
    assert {"one", "two"}.isdisjoint(seen)  # only the one it links to
    seen.clear()
    assert await prune_prefix(db, datetime.now(UTC) - timedelta(days=90)) == 0
    assert {"one", "two", "three"}.isdisjoint(seen)


async def test_a_lost_key_that_is_put_back_counts_again(db, monkeypatch, three) -> None:
    """The operator puts the old SECRET_KEY back: the entries can be checked again, and one
    that was altered is refused."""
    known = settings.SECRET_KEY
    _change_secret_key(monkeypatch)
    assert await prune_prefix(db, datetime.now(UTC) - timedelta(days=90)) == 0
    await db.commit()
    assert not (await _check(db))["valid"]
    monkeypatch.setattr(settings, "SECRET_KEY", known)
    assert (await _check(db))["valid"]
    await _alter(db, three[0].id)
    with pytest.raises(ValueError):
        await prune_prefix(db, _just_after(three[3]))
    await db.rollback()
    assert len(await _rows(db)) == 5


@pytest.mark.parametrize("name", ["0" * 64, None], ids=["another", "none"])
async def test_nobody_changes_the_name_of_the_earlier_key(db, three, name) -> None:
    """Else whoever can write to the database had the key called gone. The name is not the
    key, and holds nothing of it."""
    from app.services.audit import _derived_hmac_key

    stored = bytes(await db.scalar(text("SELECT state_bytes FROM audit.audit_chain_state")))
    key = _derived_hmac_key(settings.SECRET_KEY)
    for secret in (settings.SECRET_KEY, key.hex(), settings.AUDIT_HMAC_KEY):
        assert secret.encode() not in stored
    held = json.dumps(json.loads(stored)["segment"]["key"]).encode()
    changed = stored.replace(held, json.dumps(name).encode())
    assert changed != stored
    await db.execute(
        text("UPDATE audit.audit_chain_state SET revision=revision+1, state_bytes=:b"),
        {"b": changed},
    )
    await db.commit()
    with pytest.raises(AuditStateSignatureError):
        await prune_prefix(db, _just_after(three[3]))
    await db.rollback()
    assert len(await _rows(db)) == 5


class _Containers:
    """The process in the old container and the one in the new, in turns."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, change: str = "audit_key") -> None:
        self.patch, self.change, self.secret = monkeypatch, change, settings.SECRET_KEY
        monkeypatch.setattr(audit_chain, "_told_of_earlier_key", False, raising=False)

    def run(self, created: datetime | None, *, new_key: bool) -> None:
        self.patch.setattr(audit_chain, "_container_created", lambda: created, raising=False)
        changed = self.change == "secret_key" and new_key
        self.patch.setattr(settings, "SECRET_KEY", "another-" * 5 if changed else self.secret)
        audit = {"audit_key": new_key, "removed": not new_key}.get(self.change, False)
        self.patch.setattr(settings, "AUDIT_HMAC_KEY", "a-key-set-later" if audit else None)


async def _changes(db: AsyncSession) -> list[str]:
    return [r.status for r in await _rows(db) if r.resource_name == "Audit log key"]


@pytest.mark.parametrize("change", ["audit_key", "secret_key", "removed"])
async def test_an_old_worker_does_not_take_the_new_key_back(
    db, monkeypatch, caplog, change
) -> None:
    """``docker compose up -d`` starts the new api while the old workers finish. One of them
    recorded a change back to its own key: a false sign of tampering, for 90 days."""
    now = datetime.now(UTC)
    old, new = now - timedelta(days=9), now - timedelta(minutes=2)
    containers = _Containers(monkeypatch, change)
    containers.run(old, new_key=False)
    await _write(db, "one")
    containers.run(new, new_key=True)
    await _write(db, "two")
    recorded, valid = await _changes(db), (await _check(db))["valid"]
    known = change == "audit_key"
    assert (recorded, valid) == (["success" if known else "failure"], known)

    containers.run(old, new_key=False)
    caplog.clear()
    for _ in range(3):
        with pytest.raises(AuditStateSignatureError):
            await _write(db, "from the old worker")
        await db.rollback()
    said = [r for r in caplog.records if r.name == audit_chain.__name__]
    assert [r.levelname for r in said] == ["WARNING"]
    assert "still has the audit key from before the change" in said[0].getMessage()
    assert "docker compose up -d" in said[0].getMessage()

    containers.run(new, new_key=True)
    await _write(db, "three")
    assert await _changes(db) == recorded
    assert (await _check(db))["valid"] is valid


@pytest.mark.parametrize("cannot_tell", ["old", "new"])
async def test_the_api_that_made_the_change_goes_on(db, monkeypatch, cannot_tell) -> None:
    """It was started before its own record, and before the one of an old worker that took
    the key back because one of the two could not tell its age. The api is not the old one."""
    now = datetime.now(UTC)
    old = None if cannot_tell == "old" else now - timedelta(days=9)
    new = now - timedelta(minutes=30)
    containers = _Containers(monkeypatch)
    containers.run(old, new_key=False)
    await _write(db, "one")
    containers.run(None if cannot_tell == "new" else new, new_key=True)
    await _write(db, "two")
    containers.run(old, new_key=False)
    await _write(db, "taken back")
    assert await _changes(db) == ["success", "failure"]
    containers.run(new, new_key=True)
    for name in ("three", "four"):
        await _write(db, name)
    assert await _changes(db) == ["success", "failure", "success"]


@pytest.mark.parametrize(
    ("own", "recorder"),
    [
        (None, timedelta(minutes=5)),
        (timedelta(days=9), None),
        (timedelta(minutes=5, seconds=40), timedelta(minutes=5)),
        (timedelta(days=9), -timedelta(hours=1)),
        (timedelta(minutes=5), timedelta(days=9)),
    ],
    ids=["no_container", "recorder_unknown", "clocks_differ", "in_the_future", "newer"],
)
async def test_a_change_is_recorded_unless_the_container_is_surely_older(
    db, monkeypatch, own, recorder
) -> None:
    """Refused where nothing says so, every audit write failed for good (E545). The last one
    is an operator who takes the key out again."""
    now = datetime.now(UTC)
    containers = _Containers(monkeypatch)
    containers.run(None, new_key=False)
    await _write(db, "one")
    containers.run(None if recorder is None else now - recorder, new_key=True)
    await _write(db, "two")
    containers.run(None if own is None else now - own, new_key=False)
    await _write(db, "three")
    assert await _changes(db) == ["success", "failure"]


async def test_a_container_is_as_old_as_the_file_docker_makes_with_it(
    monkeypatch, tmp_path
) -> None:
    mark = tmp_path / "dockerenv"
    monkeypatch.setattr(audit_chain, "_CONTAINER_MARK", mark)
    assert audit_chain._container_created() is None
    mark.touch()
    os.utime(mark, (1_790_000_000, 1_790_000_000))
    assert audit_chain._container_created() == datetime.fromtimestamp(1_790_000_000, UTC)


async def test_retention_goes_on_where_it_had_removed_entries_before(db, monkeypatch) -> None:
    for days in (300, 200, 190):
        await _write(db, "old", days_ago=days)
    assert await prune_prefix(db, datetime.now(UTC) - timedelta(days=250)) == 1
    await db.commit()
    _change_secret_key(monkeypatch)
    await _write(db, "new")
    change = (await _rows(db))[2]
    await _write(db, "later")
    assert await prune_prefix(db, _just_after(change)) == 4
    await db.commit()
    assert [r.resource_name for r in await _rows(db)] == ["later"]
    assert (await _check(db))["valid"]


async def test_altered_entries_dated_back_are_not_cleaned_away(db) -> None:
    """Whoever can write to the database altered the history, dated it past the retention
    and spoiled the state's signature. The next write began a new part, the cleanup five
    minutes later believed the dates and deleted the rows, and the check read valid."""
    for name in ("one", "two"):
        await _write(db, name)
    await db.execute(
        text(
            "UPDATE audit.audit_logs SET resource_name='altered', "
            "timestamp=timestamp - interval '200 days'"
        )
    )
    await db.execute(
        text("UPDATE audit.audit_chain_state SET revision=revision+1, state_hmac=repeat('0',64)")
    )
    await db.commit()
    await _write(db, "three")

    cutoff = datetime.now(UTC) - timedelta(days=90)
    for _ in range(2):
        removed = await PersistentSecurityAuditService.cleanup_old_entries(db, cutoff=cutoff)
        assert removed["audit_logs"] == 0
        progress = await retention_progress(db, cutoff, audit_deleted=removed["audit_logs"])
        await db.commit()
        # The page of the cleanup says that something holds it, and it does not spin.
        assert (progress["blocked_prefix"], progress["more_available"]) == (True, False)
        assert not (await _check(db))["valid"]
    assert [r.resource_name for r in await _rows(db)] == [
        "altered",
        "altered",
        "Audit log key",
        "three",
    ]


async def _not_sealed_yet(db: AsyncSession) -> None:
    """The state as an upgrade from a release without one leaves it, over the same rows."""
    await db.execute(text("ALTER TABLE audit.audit_chain_state DISABLE TRIGGER USER"))
    await db.execute(
        text("UPDATE audit.audit_chain_state SET revision=0, state_bytes=:b, state_hmac=NULL"),
        {"b": INITIAL_STATE},
    )
    await db.execute(text("ALTER TABLE audit.audit_chain_state ENABLE TRIGGER USER"))
    await db.commit()


async def test_a_key_set_with_the_upgrade_that_adds_the_state(db, monkeypatch) -> None:
    """The rows are signed with the key derived from SECRET_KEY, nothing is sealed yet, and
    compose passes AUDIT_HMAC_KEY for the first time: every audit write failed."""
    first = await _write(db, "one")
    await _write(db, "two")
    await _not_sealed_yet(db)
    _set_the_key(monkeypatch)
    assert (await _check(db))["valid"]
    await _write(db, "three")
    rows = await _rows(db)
    assert [r.resource_name for r in rows] == ["one", "two", "Audit log key", "three"]
    assert (rows[2].status, rows[2].prev_hash) == ("success", rows[1].row_hmac)
    assert (await _check(db))["valid"]

    await db.execute(
        text("UPDATE audit.audit_logs SET resource_name='altered' WHERE id=:id"), {"id": first}
    )
    await db.commit()
    assert not (await _check(db))["valid"]


async def test_an_unknown_key_with_the_upgrade_that_adds_the_state(db, monkeypatch) -> None:
    await _write(db, "one")
    await _not_sealed_yet(db)
    _change_secret_key(monkeypatch)
    assert not (await _check(db))["valid"]
    await _write(db, "two")
    rows = await _rows(db)
    assert [r.status for r in rows if r.resource_name == "Audit log key"] == ["failure"]
    assert not (await _check(db))["valid"]
    assert (await _check(db, start_id=rows[1].id))["valid"]


async def test_the_same_key_over_an_unsealed_state_changes_nothing(db) -> None:
    await _write(db, "one")
    await _not_sealed_yet(db)
    await _write(db, "two")
    assert [r.resource_name for r in await _rows(db)] == ["one", "two"]
    assert (await _check(db))["valid"]


async def test_an_emptied_log_with_an_altered_state_is_never_valid(db) -> None:
    """The key did not change: whoever did this gets a new part, and a check that fails."""
    for name in ("one", "two"):
        await _write(db, name)
    await db.execute(delete(AuditLogRecord))
    await db.execute(
        text("UPDATE audit.audit_chain_state SET revision=revision+1, state_hmac=repeat('0',64)")
    )
    await db.commit()
    await _write(db, "three")
    answer = await _check(db)
    assert not answer["valid"]
    assert "rows before the change may be missing" in answer["broken_reason"]


async def test_a_shortened_log_is_refused_across_a_change_of_key(db, monkeypatch) -> None:
    """The old state still verifies, and names the entry that is gone."""
    await _write(db, "one")
    last = await _write(db, "two")
    await db.execute(delete(AuditLogRecord).where(AuditLogRecord.id == last))
    await db.commit()
    _set_the_key(monkeypatch)
    assert not (await _check(db))["valid"]
    with pytest.raises(ValueError, match="tail differs"):
        await _write(db, "three")


async def test_a_second_change_keeps_what_the_first_left_open(db, monkeypatch) -> None:
    await _write(db, "one")
    _change_secret_key(monkeypatch)
    await _write(db, "two")
    _set_the_key(monkeypatch)
    await _write(db, "three")
    rows = await _rows(db)
    assert [r.status for r in rows if r.resource_name == "Audit log key"] == ["failure", "success"]
    assert not (await _check(db))["valid"]
    assert (await _check(db, start_id=rows[1].id))["valid"] is False
    assert (await _check(db, start_id=rows[3].id))["valid"] is True
