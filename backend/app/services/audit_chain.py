# SPDX-License-Identifier: AGPL-3.0-only
"""Transactional local audit anchors and one-statement verification snapshots.

Caller owns commit/rollback. Every writer/cleaner takes the shared advisory
lock after its caller-state autoflush, then locks state, tail and prefix rows.
An external immutable checkpoint is still needed to detect whole-DB rollback.
"""

from __future__ import annotations

import hmac
import itertools
import json
import logging
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, cast, overload
from uuid import UUID, uuid4

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit_state import (
    MAX_REVISION,
    AuditPosition,
    AuditState,
    AuditStateSignatureError,
    decode_state,
    encode_state,
    name_key,
    position_key,
    sign_state,
    validate_state,
)
from app.models.security_audit import AUDIT_APPEND_SEQUENCE, AuditChainState, AuditLogRecord

logger = logging.getLogger(__name__)

#: Docker makes this file when it creates a container, and does not touch it at a restart.
_CONTAINER_MARK = Path("/.dockerenv")
#: Containers created within this of each other are not told apart by age: the clocks of two
#: hosts differ, by seconds as a rule.
_CLOCKS_DIFFER = timedelta(minutes=1)
_told_of_earlier_key = False


class AuditOtherKeyError(ValueError):
    """A row from before a change of the audit key that no key still known verifies."""


class AuditSnapshotRowError(ValueError):
    """A specific row body failed after its snapshot position was authenticated."""

    def __init__(self, message: str, row: AuditLogRecord) -> None:
        super().__init__(message)
        self.row = row


@overload
def position(row: None) -> None: ...


@overload
def position(row: AuditLogRecord) -> AuditPosition: ...


def position(row: AuditLogRecord | None) -> AuditPosition | None:
    if row is None:
        return None
    return {
        "id": str(row.id),
        "sequence": row.append_sequence,
        "timestamp": row.timestamp.astimezone(UTC).isoformat(),
        "hash": row.row_hmac,
    }


@overload
def from_json(body: None) -> None: ...


@overload
def from_json(body: dict[str, Any]) -> AuditLogRecord: ...


def from_json(body: dict[str, Any] | None) -> AuditLogRecord | None:
    if body is None:
        return None
    fields = dict(body)
    fields["extra_metadata"] = fields.pop("metadata")
    for name in ("id", "organization_id", "site_id"):
        if fields[name] is not None:
            fields[name] = UUID(fields[name])
    fields["timestamp"] = datetime.fromisoformat(fields["timestamp"]).astimezone(UTC)
    if fields["response_time_ms"] is not None:
        fields["response_time_ms"] = float(fields["response_time_ms"])
    return AuditLogRecord(**fields)


def _key() -> bytes:
    from app.services.audit import _resolve_hmac_key

    return _resolve_hmac_key()


def _earlier_keys() -> list[bytes]:
    from app.services.audit import _earlier_hmac_keys

    return _earlier_hmac_keys()


_JSON_COLUMNS = ("changes", "previous_state", "new_state", "extra_metadata")
#: Up to this many numbers of two forms, a row is tried with every mix of them. One with more
#: is tried with all of them in the older one, with the zeros only, and without the zeros.
_NUMBERS_TRIED = 8


class _OlderBody:
    """A row with its JSON columns in the form they were signed in."""

    def __init__(self, row: AuditLogRecord, columns: dict[str, Any]) -> None:
        self.__dict__.update(columns)
        self._row = row

    def __getattr__(self, name: str) -> Any:
        return getattr(self._row, name)


def _other_form(value: Any) -> float | None:
    """The number a JSONB column gives back as ``value`` in another form, if there is one:
    ``-0.0`` for ``0.0``, and ``1e+16`` for that whole number."""
    if type(value) is float and value == 0.0:
        return -0.0
    if type(value) is int and 10**16 <= abs(value) < 10**308:
        number = float(value)
        return number if int(Decimal(repr(number))) == value else None
    return None


def _with_forms(value: Any, other: Iterator[bool]) -> Any:
    """``value`` with the numbers of two forms in the other one where ``other`` says so."""
    if isinstance(value, dict):
        return {key: _with_forms(item, other) for key, item in value.items()}
    if isinstance(value, list):
        return [_with_forms(item, other) for item in value]
    form = _other_form(value)
    return form if form is not None and next(other) else value


def _older_bodies(row: AuditLogRecord) -> Iterator[AuditLogRecord]:
    """``row`` as it may have been signed up to 27.01.0-beta.4, with its numbers as they were
    passed and not as they are stored. Its check failed, and as the newest row it stopped
    every audit write from then on, also after the upgrade that signs them as stored
    (E1267). They are the same numbers, so no altered row passes for it."""

    def zeros_in(value: Any) -> Iterator[bool]:
        """For each number of two forms, whether it is a zero."""
        if isinstance(value, (dict, list)):
            for item in value.values() if isinstance(value, dict) else value:
                yield from zeros_in(item)
        elif _other_form(value) is not None:
            yield value == 0

    columns = {name: getattr(row, name) for name in _JSON_COLUMNS}
    zeros = tuple(zeros_in(columns))
    mixes: Iterable[tuple[bool, ...]]
    if len(zeros) <= _NUMBERS_TRIED:
        mixes = itertools.product((True, False), repeat=len(zeros))
    else:
        mixes = dict.fromkeys(((True,) * len(zeros), zeros, tuple(not zero for zero in zeros)))
    for other in mixes:
        if any(other):
            body = _OlderBody(row, _with_forms(columns, iter(other)))
            yield cast(AuditLogRecord, body)


def _signed_with(row: AuditLogRecord, key: bytes) -> bool:
    from app.services.audit import _compute_row_hmac

    signature = row.row_hmac
    return signature is not None and any(
        hmac.compare_digest(_compute_row_hmac(row.prev_hash, body, key), signature)
        for body in itertools.chain((row,), _older_bodies(row))
    )


def verify_body(row: AuditLogRecord, *, earlier: bool = False) -> None:
    """Check the row's signature; for one written before a change of the key
    (``earlier``) also against the keys used before, as far as they are known."""
    if row.row_hmac is None:
        if row.append_sequence is not None:
            raise ValueError("Unsigned sequenced audit row")
        return
    keys = [_key(), *_earlier_keys()] if earlier else [_key()]
    if any(_signed_with(row, key) for key in keys):
        return
    if earlier:
        raise AuditOtherKeyError(
            "Audit row is signed with another key, or was altered: the audit key was changed "
            "after it was written"
        )
    raise ValueError("Audit row body or position signature mismatch")


def before_segment(row: AuditLogRecord, state: AuditState | None) -> bool:
    """Whether the row was written before the audit key was last changed."""
    segment = state.get("segment") if state is not None else None
    return segment is not None and position_key(position(row)) < position_key(segment["start"])


def earlier_key_gone(state: AuditState | None) -> bool:
    """Whether the rows from before the recorded change of the key cannot be checked: no
    known key verified them then, or the one that did is not known any more, since
    SECRET_KEY was changed after AUDIT_HMAC_KEY was set.

    The signed state names that key. The rows do not tell: whoever can write to the
    database can make every one of them fail."""
    segment = state.get("segment") if state is not None else None
    if state is None or segment is None:
        return False
    return segment["key"] not in {
        name_key(key, state["epoch"]) for key in (_key(), *_earlier_keys())
    }


_CAPTURE = """
SELECT jsonb_build_object(
    'live_rows',count(*), 'legacy_rows',count(*) FILTER (WHERE append_sequence IS NULL),
    'unsigned_rows',count(*) FILTER (WHERE row_hmac IS NULL),
    'tail',(SELECT to_jsonb(a) FROM audit.audit_logs a
            ORDER BY COALESCE(append_sequence,0) DESC,timestamp DESC,id DESC LIMIT 1)
) AS value FROM audit.audit_logs
"""


def captured_state(capture: dict[str, Any]) -> AuditState:
    return {
        "v": 1,
        "epoch": str(uuid4()),
        "tail": position(from_json(capture["tail"])),
        "boundary": None,
        "live_rows": capture["live_rows"],
        "legacy_rows": capture["legacy_rows"],
        "unsigned_history_rows": capture["unsigned_rows"],
    }


async def load_locked_state(db: AsyncSession) -> tuple[int, AuditState]:
    raw = (
        await db.execute(
            select(
                AuditChainState.id,
                AuditChainState.revision,
                AuditChainState.state_bytes,
                AuditChainState.state_hmac,
            )
            .where(AuditChainState.id == 1)
            .with_for_update()
        )
    ).first()
    if raw is None:
        raise ValueError("Missing audit chain state; refusing silent genesis")
    try:
        state = decode_state(raw.revision, bytes(raw.state_bytes), raw.state_hmac, _key())
    except AuditStateSignatureError:
        if raw.revision == MAX_REVISION:
            raise ValueError("Audit state revision exhausted") from None
        state, known = await _state_before_change(
            db, raw.revision, bytes(raw.state_bytes), raw.state_hmac
        )
        _refuse_with_the_earlier_key(bytes(raw.state_bytes))
        return await _begin_segment(db, raw.revision, state, known=known)
    if raw.revision == MAX_REVISION:
        raise ValueError("Audit state revision exhausted")
    if state is None:
        # A migration-created unsealed marker is not authentication of old
        # history. Preserve old fields/signatures and remember unsigned rows.
        state = captured_state(await db.scalar(text(_CAPTURE)))
        newest = await _newest_locked_row(db)
        if newest is not None and newest.row_hmac is not None:
            # The rows may be signed with another key than the state will be: this start
            # may be the first with AUDIT_HMAC_KEY, too. The same three cases as below.
            try:
                verify_body(newest)
            except ValueError:
                known = next((k for k in _earlier_keys() if _signed_with(newest, k)), None)
                return await _begin_segment(db, raw.revision, state, known=known)
    return raw.revision, state


def _signed_with_earlier_key(row: AuditLogRecord) -> bool:
    try:
        verify_body(row, earlier=True)
    except AuditOtherKeyError:
        return False
    return True


async def _state_before_change(
    db: AsyncSession, revision: int, data: bytes, signature: str | None
) -> tuple[AuditState, bytes | None]:
    """The state to go on from when its signature fails, and the key used before that
    verified it, if one did.

    A changed key and an altered state both fail the signature, and are told apart so:

    * The state verifies with a key used before that is still known (the one derived from
      SECRET_KEY, now that AUDIT_HMAC_KEY is set). The change is proven, and the earlier
      rows go on being checked with that key.
    * It does not, but the newest row verifies with a known key. The key is the same, so the
      state was altered: refused, as before.
    * Neither verifies. The key was changed to or from one that is not known here, or both
      were altered; nothing here can tell. The new part starts, is marked as not proven, and
      the chain check answers that it is not valid for as long as earlier rows are kept.
    """
    for key in _earlier_keys():
        try:
            state = decode_state(revision, data, signature, key)
        except AuditStateSignatureError:
            continue
        if state is not None:
            await check_locked_tail(db, state, earlier=True)
            return state, key
    newest = await _newest_locked_row(db)
    if newest is not None and _signed_with_earlier_key(newest):
        raise AuditStateSignatureError("Audit state signature mismatch")
    return captured_state(await db.scalar(text(_CAPTURE))), None


def _container_created() -> datetime | None:
    """When the container of this process was created. Its environment is from then, and with
    it the audit key, however late the process itself was started in it. None outside one."""
    try:
        return datetime.fromtimestamp(_CONTAINER_MARK.stat().st_mtime, UTC)
    except OSError:
        return None


def _refuse_with_the_earlier_key(data: bytes) -> None:
    """Raise in a container older than the one that recorded the change of the key.

    ``docker compose up -d`` can start the new api while the old workers finish their tasks.
    One of them took the new key for a change to its own, recorded that, and the check failed
    for 90 days. The two containers are compared, not this one and the time of the record: the
    api that records a change was itself created before. ``data`` cannot be verified here, so
    all it can do is to refuse, as an altered state does; a new container goes on.
    """
    global _told_of_earlier_key
    created = _container_created()
    if created is None:
        return
    try:
        state = json.loads(data)
        validate_state(state)
        recorder = datetime.fromisoformat(state["segment"]["container"])
        since = state["segment"]["start"]["timestamp"]
    except Exception:  # no change recorded, or not by whom; nothing vouches for these bytes
        return
    if not created + _CLOCKS_DIFFER < recorder <= datetime.now(UTC) + _CLOCKS_DIFFER:
        return
    if not _told_of_earlier_key:
        _told_of_earlier_key = True
        logger.warning(
            "This process still has the audit key from before the change of %s, so it writes no "
            "audit entries. Replace its container with docker compose up -d (a restart keeps the "
            "old key). If nobody changed the key, treat this as tampering.",
            since,
        )
    raise AuditStateSignatureError("This process still has the audit key from before the change")


async def _begin_segment(
    db: AsyncSession, revision: int, state: AuditState, *, known: bytes | None
) -> tuple[int, AuditState]:
    """Go on under a changed key: every audit write failed from then on (E545).

    The first row signed with the new key records the change, linked to the row before it.
    ``known``: the key used before that what came before was verified with.
    """
    before = state.get("segment")
    name = None
    if known is not None and (before is None or before["key"] is not None):
        name = name_key(known, state["epoch"])
    text_said = (
        "The audit key was changed. The entries before this one were verified with the key "
        "derived from SECRET_KEY, and can be checked while that one stays the same."
        if known
        else "The audit key was changed, or the audit log was altered: the entries before this "
        "one cannot be verified with the current key. If nobody changed AUDIT_HMAC_KEY or "
        "SECRET_KEY, treat this as tampering."
    )
    logger.log(logging.WARNING if known else logging.CRITICAL, "%s", text_said)
    now = datetime.now(UTC)
    row = AuditLogRecord(
        id=uuid4(),
        timestamp=now,
        action="update",
        resource_type="settings",
        resource_id="audit_key",
        resource_name="Audit log key",
        actor_type="system",
        status="success" if known else "failure",
        error_message=None if known else text_said,
        tags=[],
        extra_metadata={
            "event": "audit_key_changed",
            "message": text_said,
            "earlier_entries_verified": known is not None,
            "earlier_entries": state["live_rows"],
        },
    )
    await append_locked(db, state, row)
    start = position(row)
    state["v"] = 2
    state["segment"] = {"start": start, "key": name}
    created = _container_created()
    if created is not None:
        state["segment"]["container"] = created.isoformat()
    await store_locked_state(db, revision, state)
    return revision + 1, state


async def append_locked(db: AsyncSession, state: AuditState, record: AuditLogRecord) -> None:
    """Sign a new row onto the checked tail and advance ``state``; the caller stores it."""
    from app.services.audit import _compute_row_hmac

    tail = state["tail"]
    record.prev_hash = tail["hash"] if tail is not None else None
    sequence = cast(int, await db.scalar(AUDIT_APPEND_SEQUENCE.next_value()))
    record.append_sequence = sequence
    if sequence <= (tail["sequence"] or 0 if tail else 0):
        raise ValueError("Audit append sequence does not advance retained state")
    record.row_hmac = _compute_row_hmac(record.prev_hash, record)
    db.add(record)
    await db.flush()
    state["tail"] = position(record)
    state["live_rows"] += 1


async def _newest_locked_row(db: AsyncSession) -> AuditLogRecord | None:
    row: AuditLogRecord | None = (
        await db.scalars(
            select(AuditLogRecord)
            .order_by(
                func.coalesce(AuditLogRecord.append_sequence, 0).desc(),
                AuditLogRecord.timestamp.desc(),
                AuditLogRecord.id.desc(),
            )
            .limit(1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).first()
    return row


async def check_locked_tail(db: AsyncSession, state: AuditState, *, earlier: bool = False) -> None:
    row = await _newest_locked_row(db)
    if state["live_rows"]:
        if row is None or position(row) != state["tail"]:
            raise ValueError("Audit tail differs from authenticated state")
        verify_body(row, earlier=earlier)
    elif row is not None or state["tail"] != state["boundary"]:
        raise ValueError("Empty audit history differs from authenticated boundary")


async def store_locked_state(db: AsyncSession, revision: int, state: AuditState) -> None:
    payload = encode_state(state)
    signature = sign_state(revision + 1, payload, _key())
    result = await db.execute(
        update(AuditChainState)
        .where(
            AuditChainState.id == 1,
            AuditChainState.revision == revision,
        )
        .values(revision=revision + 1, state_bytes=payload, state_hmac=signature)
    )
    if cast(CursorResult[Any], result).rowcount != 1:
        raise ValueError("Audit state changed during serialized operation")


async def prune_prefix(db: AsyncSession, cutoff: datetime, *, batch_size: int = 1000) -> int:
    """Delete at most one eligible append prefix and atomically seal its boundary."""
    from app.services.audit import _AUDIT_CHAIN_LOCK_KEY

    if type(batch_size) is not int or not 1 <= batch_size <= 1000:
        raise ValueError("Invalid audit retention batch size")
    async with db.begin_nested():
        await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _AUDIT_CHAIN_LOCK_KEY})
        revision, state = await load_locked_state(db)
        await check_locked_tail(db, state)
        actual = await db.scalar(select(func.count()).select_from(AuditLogRecord))
        if actual != state["live_rows"]:
            raise ValueError("Audit retention refuses an unaccounted row-count change")
        rows = list(
            (
                await db.scalars(
                    select(AuditLogRecord)
                    .order_by(
                        func.coalesce(AuditLogRecord.append_sequence, 0),
                        AuditLogRecord.timestamp,
                        AuditLogRecord.id,
                    )
                    .limit(batch_size + 1)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).all()
        )
        expected = state["boundary"]["hash"] if state["boundary"] is not None else None
        segment = state.get("segment")
        unproven = earlier_key_gone(state)
        if segment is not None and unproven and rows and before_segment(rows[0], state):
            # The times of these rows are not proven either: whoever altered them could date
            # them back, and have retention remove what the check still reports. The row that
            # records the change is signed with the current key. They go when it is past the
            # cutoff itself, so the check says ``valid: false`` for a whole retention period.
            if datetime.fromisoformat(segment["start"]["timestamp"]) >= cutoff:
                return 0
            if state["boundary"] is None:
                # The boundary was in the state that could not be verified.
                expected = rows[0].prev_hash
        saw_signature = expected is not None

        def verify(row: AuditLogRecord) -> None:
            try:
                verify_body(row, earlier=before_segment(row, state))
            except AuditOtherKeyError:
                # No key left to check it with: its links are, and the change that made it
                # so is on record. Refusing would keep these rows for good.
                if not unproven:
                    logger.critical(
                        "Audit retention refused: the entry %s, from before the change of the "
                        "audit key, does not verify, and its key is still known. Treat it as "
                        "altered.",
                        row.id,
                    )
                    raise

        chosen = []
        for row in rows[:batch_size]:
            if row.timestamp >= cutoff:
                break
            verify(row)
            if row.prev_hash != expected:
                raise ValueError("Audit retention would hide a broken link")
            if row.row_hmac is None and saw_signature:
                raise ValueError("Audit retention would hide an unsigned interior row")
            if row.row_hmac is not None:
                saw_signature = True
            expected = row.row_hmac
            chosen.append(row)
        if not chosen:
            return 0
        if len(chosen) > state["live_rows"]:
            raise ValueError("Audit retention count differs from authenticated state")
        if len(chosen) < len(rows):
            following = rows[len(chosen)]
            verify(following)
            if saw_signature and (following.row_hmac is None or following.prev_hash != expected):
                raise ValueError("Audit retention boundary does not link to the retained row")
        elif len(chosen) != state["live_rows"] or position(chosen[-1]) != state["tail"]:
            raise ValueError("Audit retention tail/count differs from authenticated state")
        state["boundary"] = position(chosen[-1])
        state["live_rows"] -= len(chosen)
        state["legacy_rows"] -= sum(row.append_sequence is None for row in chosen)
        unverified = [row.timestamp for row in chosen if unproven and before_segment(row, state)]
        if segment is not None and not before_segment(chosen[-1], state):
            # Nothing signed with an earlier key is left.
            del state["segment"]
            state["v"] = 1
        result = await db.execute(
            delete(AuditLogRecord).where(
                AuditLogRecord.id.in_([row.id for row in chosen]),
            )
        )
        if cast(CursorResult[Any], result).rowcount != len(chosen):
            raise ValueError("Audit retention delete count changed")
        await store_locked_state(db, revision, state)
        if segment is not None and unverified:
            # The last that is heard of them. Nothing proves the times they give, nor, where
            # no key verified them, that the key was changed at all.
            logger.critical(
                "Audit retention removes %d entries, dated %s to %s: %s",
                len(unverified),
                min(unverified).isoformat(),
                max(unverified).isoformat(),
                "no known key verified them when the audit key was changed. If nobody changed "
                "AUDIT_HMAC_KEY or SECRET_KEY, treat this as tampering."
                if segment["key"] is None
                else "the key they were signed with is not known any more, since SECRET_KEY was "
                "changed after AUDIT_HMAC_KEY was set. Whether one was altered since then could "
                "not be checked.",
            )
        return len(chosen)


_SNAPSHOT = """
WITH start_row AS (SELECT * FROM audit.audit_logs WHERE id=CAST(:start_id AS uuid)),
end_row AS (SELECT * FROM audit.audit_logs WHERE id=CAST(:end_id AS uuid)),
picked AS MATERIALIZED (
 SELECT a.* FROM audit.audit_logs a
 WHERE (CAST(:start_id AS uuid) IS NULL OR EXISTS (
   SELECT 1 FROM start_row s WHERE
   (COALESCE(a.append_sequence,0),a.timestamp,a.id) >=
   (COALESCE(s.append_sequence,0),s.timestamp,s.id)))
 AND (CAST(:end_id AS uuid) IS NULL OR EXISTS (
   SELECT 1 FROM end_row e WHERE
   (COALESCE(a.append_sequence,0),a.timestamp,a.id) <=
   (COALESCE(e.append_sequence,0),e.timestamp,e.id)))
 ORDER BY COALESCE(a.append_sequence,0),a.timestamp,a.id LIMIT :fetch
), first_row AS (
 SELECT * FROM picked ORDER BY COALESCE(append_sequence,0),timestamp,id LIMIT 1
), previous_row AS (
 SELECT a.* FROM audit.audit_logs a WHERE EXISTS (
 SELECT 1 FROM first_row f WHERE
 (COALESCE(a.append_sequence,0),a.timestamp,a.id) <
 (COALESCE(f.append_sequence,0),f.timestamp,f.id))
 ORDER BY COALESCE(a.append_sequence,0) DESC,a.timestamp DESC,a.id DESC LIMIT 1
), stats AS (
 SELECT count(*) AS live_rows,count(*) FILTER(WHERE append_sequence IS NULL) AS legacy_rows,
        count(*) FILTER(WHERE row_hmac IS NULL) AS unsigned_rows FROM audit.audit_logs
)
SELECT 0 AS kind,0::bigint AS ordinal,jsonb_build_object(
 'anchor',(SELECT jsonb_build_object('revision',revision,'bytes',encode(state_bytes,'hex'),
                                   'signature',state_hmac) FROM audit.audit_chain_state WHERE id=1),
 'stats',(SELECT to_jsonb(stats) FROM stats),
 'tail',(SELECT to_jsonb(a) FROM audit.audit_logs a
         ORDER BY COALESCE(append_sequence,0) DESC,timestamp DESC,id DESC LIMIT 1),
 'previous',(SELECT to_jsonb(previous_row) FROM previous_row),
 'start_exists',CAST(:start_id AS uuid) IS NULL OR EXISTS(SELECT 1 FROM start_row),
 'end_exists',CAST(:end_id AS uuid) IS NULL OR EXISTS(SELECT 1 FROM end_row),
 'bounds_ordered',CAST(:start_id AS uuid) IS NULL OR CAST(:end_id AS uuid) IS NULL OR EXISTS (
   SELECT 1 FROM start_row s CROSS JOIN end_row e WHERE
   (COALESCE(s.append_sequence,0),s.timestamp,s.id) <=
   (COALESCE(e.append_sequence,0),e.timestamp,e.id))
) AS value
UNION ALL SELECT 1,row_number() OVER(ORDER BY COALESCE(p.append_sequence,0),p.timestamp,p.id),
                      to_jsonb(p) FROM picked p
ORDER BY kind,ordinal
"""


async def snapshot(
    db: AsyncSession,
    start_id: UUID | None,
    end_id: UUID | None,
    size: int,
) -> tuple[dict[str, Any], list[AuditLogRecord]]:
    """One PostgreSQL statement/snapshot, including the caller's flushed writes."""
    cursor = await db.stream(
        text(_SNAPSHOT).execution_options(yield_per=50),
        {
            "start_id": start_id,
            "end_id": end_id,
            "fetch": size + 1,
        },
    )
    meta: dict[str, Any] | None = None
    rows: list[AuditLogRecord] = []
    used = 0
    try:
        async for result in cursor:
            # These JSON objects are emitted by the fixed _SNAPSHOT query; row
            # values are mapped back through the model before HMAC validation.
            body = cast(dict[str, Any], result.value)
            used += len(json.dumps(body, separators=(",", ":")).encode())
            if used > 8 * 1024 * 1024:
                raise ValueError("Audit verification window exceeds 8 MiB; choose a smaller window")
            if result.kind == 0:
                if meta is not None:
                    raise ValueError("Duplicate audit verification metadata")
                meta = body
            else:
                rows.append(from_json(body))
    finally:
        await cursor.close()
    if meta is None:
        raise ValueError("Missing audit verification metadata")
    return meta, rows


def verified_snapshot_state(meta: dict[str, Any]) -> tuple[AuditState | None, bool]:
    """The state, and whether the key was changed since it was signed (nothing has been
    written since: the next entry records the change)."""
    raw = meta["anchor"]
    if raw is None:
        raise ValueError("Missing audit chain state")
    signed = (raw["revision"], bytes.fromhex(raw["bytes"]), raw["signature"])
    changed = False
    try:
        state = decode_state(*signed, _key())
    except AuditStateSignatureError as current:
        for key in _earlier_keys():
            try:
                state = decode_state(*signed, key)
                changed = True
                break
            except AuditStateSignatureError:
                continue
        else:
            raise AuditStateSignatureError(
                "Audit state signature mismatch: it was altered, or the audit key was changed "
                "and nothing has been written since"
            ) from current
    if state is None:
        # Not sealed yet: the first write does it, and then looks at the key the same way.
        newest = from_json(meta["tail"])
        if newest is None or newest.row_hmac is None:
            return None, False
        try:
            verify_body(newest)
        except ValueError:
            return None, _signed_with_earlier_key(newest)
        return None, False
    if (
        meta["stats"]["live_rows"] != state["live_rows"]
        or meta["stats"]["legacy_rows"] != state["legacy_rows"]
    ):
        raise ValueError("Retained audit row count differs from authenticated state")
    if meta["stats"]["unsigned_rows"] > state["unsigned_history_rows"]:
        raise ValueError("Audit history contains unexpected unsigned records")
    tail = from_json(meta["tail"])
    if state["live_rows"]:
        if tail is None or position(tail) != state["tail"]:
            raise ValueError("Audit tail differs from authenticated state")
        try:
            verify_body(tail, earlier=changed)
        except ValueError as exc:
            # Preserve the known row for diagnostics without accepting its body.
            # Earlier state/count/position failures do not identify a bad row.
            raise AuditSnapshotRowError(str(exc), tail) from exc
    elif tail is not None or state["tail"] != state["boundary"]:
        raise ValueError("Empty retained audit history differs from authenticated boundary")
    return state, changed
