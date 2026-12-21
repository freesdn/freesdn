# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Runtime-toggleable platform flags (no restart required).

The write-safety switch has two sources, and the more restrictive one wins:

  * ``ADAPTER_READ_ONLY`` in the server environment, set at deploy time. The
    Settings switch can never turn it off; the API refuses and says why.
  * The Settings switch, stored durably in Postgres (``core.platform_settings``,
    key ``adapter_read_only``) and cached in Valkey, so every process (API
    workers, Celery workers, beat) sees a change within seconds.

    effective read-only = environment OR stored switch

Until 26.12 the switch lived only in a Valkey key. A flush, a lost volume or a
Valkey error turned an operator's "read-only" into the environment default,
which the shipped compose file sets to read-write. Postgres is now the record;
Valkey only carries it to every process quickly.

The Valkey cache is two keys: ``freesdn:config:adapter_read_only``
("true"/"false", the key the switch used to live in, so a process still running
the previous version reads the same value) and
``freesdn:config:adapter_read_only:version``, the row version. A refill only
replaces a cached value with a NEWER version (compared inside Valkey), so a
stale read can never overwrite a newer write. After a restore the versions go back,
so read-write replaces a read-only value only when the writer read that value in
Valkey before the Postgres read (or the commit) behind its write.

Per process:
  * an in-process cache answers for ``_CACHE_TTL_S``;
  * a refresh reads Valkey, and reads Postgres every ``_DB_TTL_S`` and on every
    refresh while Valkey cannot be read or holds no value. The newer version
    wins, and Valkey is refilled when it is behind;
  * a process that can read neither keeps the last value it had and, before it
    has ever had one, refuses writes. The gate never fails OPEN, during a
    Postgres blip, a Valkey blip or both.

WHERE THIS RUNS. ``is_adapter_read_only()`` is a plain ``def`` invoked from
``AdapterStagingService.apply_change`` and from every vendor client's per-write
gate -- all coroutines on the API event loop. A blocking read there holds the
*whole worker* for the round trip, so:

  * one pooled Valkey client for the process, because ``get_sync_redis()``
    builds a fresh ``redis.Redis`` (and pool) per call;
  * once primed, the refresh runs on a worker thread, so a degraded-but-
    reachable Valkey or Postgres can no longer freeze every request on the
    worker for the socket timeout; and
  * Postgres is read on its own short-lived connection with tight timeouts,
    from a thread with its own event loop, never on the caller's loop.

The very first read per process still blocks, on Valkey and Postgres. That is
deliberate: serving the environment default, or a cached value, before the
record has ever been consulted would let a write through that the operator had
disabled from Settings. Until Postgres has answered once in a process, a cached
"read-only" is honoured but a cached "read-write" is not: Valkey can hold an
older value than the row (a save whose cache update failed, or an upgrade that
saved read-only while Valkey was down and Valkey later came back).
"""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final, Literal

if TYPE_CHECKING:  # pragma: no cover - typing only
    from redis import Redis
    from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

logger = logging.getLogger(__name__)

_REDIS_KEY = "freesdn:config:adapter_read_only"
_REDIS_VERSION_KEY = "freesdn:config:adapter_read_only:version"
_CACHE_TTL_S = (
    5.0  # bounds Valkey reads to ~once/5s per worker; a toggle propagates within this window
)
#: How often a process re-reads Postgres while Valkey answers normally. This is
#: what repairs a cache that missed a write (a PUT made while Valkey was down).
_DB_TTL_S = 30.0

# Bound the blocking window explicitly. redis-py falls back
# ``socket_connect_timeout = socket_connect_timeout or socket_timeout``, and
# get_sync_redis() only passes socket_timeout=5 -- so a half-open connection
# could hold a caller for ~5s. This gate is a cheap boolean.
_SOCKET_TIMEOUT_S = 1.0
#: Connect and statement timeout for the Postgres read, in seconds.
_DB_TIMEOUT_S = 2.0

#: Compare-and-set in Valkey: write the value only when its version is newer
#: than the cached one (or the value key is missing and the version is not
#: older). Two keys change together or not at all.
#:
#: And read-write over a read-only value only when the writer saw that very value (its
#: version in ARGV[3]; 0 for a value without a version) before the Postgres read or the
#: commit behind its write. A read-only value it did not see may be what the database
#: answered another process after a restore: the versions cannot tell (the restore took
#: them back), and each process's mark of a read-only answer is its own. A process that
#: had read read-write 99 before a restore wrote it over the read-only 81 another one had
#: refilled since, and Valkey held a value the database had lost until the next save
#: (F122).
_CAS_SCRIPT = """
local cur = tonumber(redis.call('GET', KEYS[2]) or '-1')
local new = tonumber(ARGV[2])
if new > cur or (redis.call('EXISTS', KEYS[1]) == 0 and new >= cur) then
  if ARGV[3] and ARGV[1] == 'false' and redis.call('GET', KEYS[1]) == 'true' then
    local held = cur
    if held < 0 then held = 0 end
    if tonumber(ARGV[3]) ~= held then
      return 0
    end
  end
  redis.call('SET', KEYS[1], ARGV[1])
  redis.call('SET', KEYS[2], ARGV[2])
  return 1
end
return 0
"""

StoredSource = Literal["database", "cache", "legacy_cache", "default"]


@dataclass(frozen=True)
class StoredSwitch:
    """What the Settings switch says, and where that answer came from.

    ``version`` is the row version; 0 means there is no row behind the value
    (a value cached by a version older than 26.12, or "never set").
    """

    read_only: bool
    version: int
    source: StoredSource
    #: For a Postgres read: the monotonic time just before its query was sent. The
    #: database answered from a moment after it, so the read holds every save that
    #: committed before then (``_lost``). None for any other answer.
    read_started: float | None = field(default=None, compare=False)


class _NoRow:
    """Postgres answered: the switch has never been saved."""


_NO_ROW: Final = _NoRow()

# (stored switch, monotonic expiry). None means "not known": refuse writes.
_cache: tuple[StoredSwitch | None, float] = (None, 0.0)
# False until a refresh has run at least once in this process. Until then a
# caller must wait for a real answer rather than be served a guess.
_cache_primed = False

# The last successful Postgres read: a StoredSwitch, _NO_ROW, or None (never).
_db_state: StoredSwitch | _NoRow | None = None
_db_read_at: float | None = None

# When the answer kept in ``_cache`` and the one in ``_db_state`` were taken (monotonic):
# a Postgres read sent after that holds the save behind them, unless the database lost
# it (``_lost``).
_kept_seen_at = 0.0
_db_state_seen_at = 0.0

# When the evidence behind the kept answer and behind ``_db_state`` was read (monotonic):
# a Postgres read's send time, the start of the refresh whose Valkey read gave it, or a
# save's commit. None: not known, which counts as before any read-only read (``_stale``).
_kept_read_at: float | None = None
_db_state_read_at: float | None = None

#: The read-only answer of the latest Postgres read that gave one, by when its query was
#: sent (or a read-only save, by its commit), and that time; never moved back. A
#: read-write answer read before it is stale: never taken as the Postgres state,
#: published, kept or written to Valkey, whatever its version or the disputes (
#: a fallback re-picked such an answer, an equal-version read moved the state's time
#: back, and a late refill put one back in Valkey).
_read_only_read: StoredSwitch | None = None
_read_only_read_at: float | None = None

# Postgres reads are numbered as they start. When a gate's forced read fails, the
# number of that read: writes are refused until a Postgres read that started after it
# succeeds. A refresh that started earlier may have read before a save whose Valkey
# update was missed, so its answer cannot lift this, and neither can a cached or a
# Valkey answer, nor a second failed read.
_db_read_seq = 0
_unverified_after: int | None = None

#: Read-write versions Valkey held that a Postgres read sent after them contradicted
#: (a lower version, read-only): a save commits before Valkey is told, so the database
#: lost them (a restore). One is not followed while Valkey holds it; Postgres is read
#: instead (12-18 review: a stale read-write 90 replaced a lost read-only 100 though
#: Postgres held read-only 81, and was kept). A version leaves the set once Postgres
#: answers it or a higher one. A set, not one version: two overlapping refreshes
#: disputed 100 and then 90, the later one replaced 100 with 90, and the next refresh
#: followed read-write 100 from Valkey alone (High).
#:
#: Each version maps to the number of Postgres reads started when it was disputed
#: (``_db_read_seq``): only a read started after that ends the dispute. A read sent
#: before, answered late (one stalled through a Valkey outage), says nothing of a
#: version Valkey showed since: it ended a dispute it predated, and the next ordinary
#: refresh followed the lost read-write version from Valkey (High).
_disputed_versions: dict[int, int] = {}
#: How many disputes this process has made: a refresh that sees the count change between
#: its Valkey read and its publication holds a read-write answer read before a dispute,
#: and does not publish it.
_disputes_made = 0

_state_lock = threading.Lock()
_refresh_in_flight = False

# Held only to compare an answer with the one published and publish it, never across a
# store read: a refresh or save that compared, then lost the processor before it
# published, put its older answer over one published meanwhile (RO-1).
_publish_lock = threading.Lock()

# One client per process, so a refresh is a pooled round trip rather than a
# fresh connect + AUTH. Sentinel-backed clients re-resolve the master per
# connection, so caching the object stays failover-correct.
_client: Redis | None = None
_db_engine: AsyncEngine | None = None


def _get_client() -> Redis:
    """Return the process-wide sync client, creating it on first use."""
    global _client
    client = _client
    if client is None:
        from app.core.redis_client import get_sync_redis

        client = get_sync_redis(
            decode_responses=True,
            socket_timeout=_SOCKET_TIMEOUT_S,
            socket_connect_timeout=_SOCKET_TIMEOUT_S,
        )
        _client = client
    return client


def _get_db_engine() -> AsyncEngine:
    """A NullPool engine with tight timeouts, usable from any event loop.

    NullPool opens and closes a connection per read, so the engine holds no
    connection bound to a loop that has since finished; each read runs under
    its own ``asyncio.run`` on a worker thread.
    """
    global _db_engine
    engine = _db_engine
    if engine is None:
        from sqlalchemy.ext.asyncio import create_async_engine
        from sqlalchemy.pool import NullPool

        from app.core.config import settings

        engine = create_async_engine(
            str(settings.DATABASE_URL),
            hide_parameters=True,
            poolclass=NullPool,
            connect_args={
                "timeout": _DB_TIMEOUT_S,
                "command_timeout": _DB_TIMEOUT_S,
                "statement_cache_size": 0,
            },
        )
        _db_engine = engine
    return engine


def _env_default() -> bool:
    """``ADAPTER_READ_ONLY`` from the environment; True if config is unreadable."""
    try:
        from app.core.config import settings

        return bool(getattr(settings, "ADAPTER_READ_ONLY", True))
    except Exception:
        return True


class _Unreadable(Exception):
    """A source could not be asked; distinct from "no value is stored"."""


def _on_event_loop() -> bool:
    """True when the caller is running inside an asyncio event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return False
    return True


def _run_blocking[T](factory: Callable[[], Coroutine[Any, Any, T]], timeout: float) -> T:
    """Run a coroutine to completion from synchronous code, on its own loop.

    On a thread with no running loop that is ``asyncio.run``. On an event-loop
    thread (the cold first read) it runs on a helper thread and waits, bounded,
    because ``asyncio.run`` cannot nest inside a running loop.
    """
    if not _on_event_loop():
        return asyncio.run(factory())
    box: list[Any] = []
    errors: list[BaseException] = []

    def _target() -> None:
        try:
            box.append(asyncio.run(factory()))
        except BaseException as exc:  # noqa: BLE001 - re-raised on the caller's thread
            errors.append(exc)

    worker = threading.Thread(target=_target, name="adapter-read-only-db", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise TimeoutError("platform setting read timed out")
    if errors:
        raise errors[0]
    result: T = box[0]
    return result


def _parse_cached(value: Any, version: Any) -> StoredSwitch | None:
    if value is None:
        return None
    read_only = str(value).strip().lower() == "true"
    try:
        ver = int(version) if version is not None else 0
    except (TypeError, ValueError):
        ver = 0
    return StoredSwitch(read_only, ver, "cache" if ver > 0 else "legacy_cache")


def _read_cache() -> StoredSwitch | None:
    """The cached switch, or None when Valkey holds no value.

    Raises :class:`_Unreadable` when Valkey cannot be read. An outage used to
    be reported as "no value", which fell back to the environment default; on
    the shipped compose that default is read-WRITE.
    """
    try:
        raw: Any = _get_client().mget([_REDIS_KEY, _REDIS_VERSION_KEY])
        values: list[Any] = list(raw)
    except Exception as exc:
        raise _Unreadable from exc
    return _parse_cached(values[0], values[1] if len(values) > 1 else None)


#: ``seen`` for a write that read no read-only value in Valkey before the read or the
#: commit behind it: it never replaces one.
_UNSEEN: Final = -2


def _write_cache(stored: StoredSwitch, *, seen: int) -> bool:
    """Put a row's value in Valkey unless Valkey already holds a newer one, or holds a
    read-only value a read-write ``stored`` would replace other than ``seen``: the
    version of the read-only value read in Valkey before the Postgres read or the commit
    behind ``stored`` (``_UNSEEN``: none).

    Returns True when the value was written. Raises on a Valkey error.
    """
    written = _get_client().eval(
        _CAS_SCRIPT,
        2,
        _REDIS_KEY,
        _REDIS_VERSION_KEY,
        "true" if stored.read_only else "false",
        str(stored.version),
        str(seen),
    )
    return bool(written)


def _read_only_seen() -> int:
    """The version of the read-only value Valkey holds now (0 for one without a
    version), for a save to send with its write; ``_UNSEEN`` when Valkey holds none or
    cannot be read."""
    try:
        cached = _read_cache()
    except _Unreadable:
        return _UNSEEN
    return cached.version if cached is not None and cached.read_only else _UNSEEN


def _stored_from_row(value: Any, version: Any) -> StoredSwitch:
    read_only = value.get("read_only") if isinstance(value, dict) else None
    if not isinstance(read_only, bool):
        # A row nobody can interpret must not be read as read-write.
        logger.error("adapter_read_only setting row is malformed; treating it as read-only")
        read_only = True
    return StoredSwitch(read_only, int(version or 0), "database")


async def _read_db_async() -> StoredSwitch | _NoRow:
    from sqlalchemy import select

    from app.models.platform_settings import ADAPTER_READ_ONLY_KEY, PlatformSetting

    async with _get_db_engine().connect() as conn:
        started = time.monotonic()
        row = (
            await conn.execute(
                select(PlatformSetting.value, PlatformSetting.version).where(
                    PlatformSetting.key == ADAPTER_READ_ONLY_KEY
                )
            )
        ).first()
    if row is None:
        return _NO_ROW
    return replace(_stored_from_row(row[0], row[1]), read_started=started)


def _read_db() -> StoredSwitch | _NoRow:
    """The stored switch from Postgres, or ``_NO_ROW``. Raises ``_Unreadable``."""
    try:
        return _run_blocking(_read_db_async, timeout=2 * _DB_TIMEOUT_S + 1.0)
    except Exception as exc:
        raise _Unreadable from exc


async def _promote_cached_async(cached: StoredSwitch) -> StoredSwitch | _NoRow:
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from app.models.platform_settings import ADAPTER_READ_ONLY_KEY, PlatformSetting

    async with _get_db_engine().begin() as conn:
        await conn.execute(
            pg_insert(PlatformSetting)
            .values(
                key=ADAPTER_READ_ONLY_KEY,
                value={"read_only": cached.read_only},
                # Never below what Valkey holds, so the row is not "older" than
                # the cache and later saves move past both.
                version=max(cached.version, 1),
            )
            .on_conflict_do_nothing(index_elements=[PlatformSetting.key])
        )
    return await _read_db_async()


def _promote_cached(cached: StoredSwitch) -> StoredSwitch | _NoRow:
    """Copy a value only Valkey holds into Postgres, unless a row appeared meanwhile.

    A switch saved before 26.12 lives only in Valkey when the upgrade could not
    read it. Left there, losing the key later would silently restore the
    environment default (read-write on the shipped compose). Raises
    ``_Unreadable`` when Postgres cannot be written; the next refresh retries.
    """
    try:
        result = _run_blocking(
            lambda: _promote_cached_async(cached), timeout=4 * _DB_TIMEOUT_S + 1.0
        )
    except Exception as exc:
        raise _Unreadable from exc
    logger.warning(
        "adapter_read_only: the switch saved in Valkey (read_only=%s) had no Postgres "
        "row; it is now stored in Postgres",
        cached.read_only,
    )
    return result


def _decide(
    cached: StoredSwitch | None,
    cache_unreadable: bool,
    db: StoredSwitch | _NoRow | None,
) -> StoredSwitch | None:
    """Combine what Valkey and Postgres said. None means "not known"."""
    if isinstance(db, StoredSwitch):
        if cached is not None and cached.version > db.version:
            # A write newer than our last Postgres read already reached Valkey.
            return cached
        if cached is not None and cached.version == db.version:
            # Same version, so the same write. Should agree; if not, restrict.
            return db if db.read_only or not cached.read_only else cached
        return db
    if isinstance(db, _NoRow):
        if cached is not None:
            # Saved by a version older than 26.12, before the switch moved into
            # Postgres, and not migrated (Valkey was down during the upgrade).
            return cached
        if cache_unreadable:
            return None
        return StoredSwitch(False, 0, "default")
    # Postgres has never answered in this process. A cached "read-only" only
    # restricts, so it is honoured; a cached "read-write" may be older than the
    # row and grants nothing until the record has been read.
    if cached is not None and cached.read_only:
        return cached
    return None


def _newer(current: StoredSwitch | None, candidate: StoredSwitch | None) -> StoredSwitch | None:
    """The answer to keep: ``candidate``, unless ``current`` is a newer version.

    Refreshes and saves publish from several threads, and a gate about to act reads
    what they leave: a refresh that read the stores before a save, or a save whose
    publication came late, put an older answer over a newer one, and a refresh during
    an outage put the last Postgres answer over a newer one Valkey had given.
    A save's version is always above every earlier one, so nothing newer is ever kept
    out.

    The same version should be the same answer. Where it is not (a process older than
    the version key wrote Valkey without one), the restrictive answer is kept, as
    ``_decide`` does: a same-version "off" during a Postgres outage replaced a known "on"
    (RO-1). The next save, a higher version, lifts it."""
    if candidate is None:
        return current
    if current is None or candidate.version > current.version:
        return candidate
    if candidate.version == current.version:
        return current if current.read_only and not candidate.read_only else candidate
    return current


def _newer_db(
    current: StoredSwitch | _NoRow | None,
    candidate: StoredSwitch | _NoRow,
    *,
    current_at: float | None = None,
    candidate_at: float | None = None,
) -> StoredSwitch | _NoRow | None:
    """``_newer`` for the Postgres state: a row read once is never replaced by an older
    one, nor by a read that found none.

    Nor by a read whose query went before the one behind it (``candidate_at`` before
    ``current_at``, when their queries were sent), whatever its version: the read sent
    later holds every save the earlier one saw, unless the database went back. A read
    sent before a restore answered read-only 110 after one sent since had read the
    read-write 81; taken as the higher version, it was refilled into Valkey over the 81,
    and every process followed 110 from Valkey above Postgres's 81, read-only until the
    switch was saved again (F46,). The order of the reads decides, as for a
    read-write answer read before a read-only one (``_stale``)."""
    if (
        isinstance(current, StoredSwitch)
        and isinstance(candidate, StoredSwitch)
        and current_at is not None
        and candidate_at is not None
        and candidate_at < current_at
    ):
        return current
    if isinstance(current, StoredSwitch) and not (
        isinstance(candidate, StoredSwitch) and candidate.version >= current.version
    ):
        return current
    return candidate


def _lost(kept: StoredSwitch | _NoRow | None, seen_at: float, read: Any) -> bool:
    """Whether the Postgres read ``read`` shows that the database no longer holds the
    save behind ``kept``: a lower version, from a query sent after ``kept`` was taken.

    A save commits before anything publishes it, so such a read holds it, unless the
    database went back (a restore, a failover to a replica that missed it). A process
    that kept the higher answer then ignored every save numbered below it: after a
    restore with Valkey emptied, a worker whose clock ran fast kept a version above any
    save another one made (12-17 late reviews, High). A read sent before ``kept`` was
    taken proves nothing: two overlapping reads can answer in either order."""
    return (
        isinstance(kept, StoredSwitch)
        and isinstance(read, StoredSwitch)
        and read.read_started is not None
        and seen_at < read.read_started
        and kept.version > read.version
    )


def _held_since(read_version: int | None) -> tuple[bool, StoredSwitch | None]:
    """After a refused refill: whether Valkey, asked again, holds a value newer than the
    one it was read to hold (None: it held none), put there since by another refresh or
    a save; and that value (None when there is none, or Valkey could not be read). A
    version key left without its value (an eviction, a partial flush) refuses every
    refill below it too, and proves nothing about the kept answer: read as a newer
    value, it kept a read-write version Postgres had lost on every refresh (12-18
    recheck). Valkey unreadable: unsure, so True."""
    try:
        now = _read_cache()
    except _Unreadable:
        return True, None
    if now is not None and (read_version is None or now.version > read_version):
        return True, now
    return False, None


def _dispute(version: int) -> None:
    """Mark a read-write version Valkey holds as one Postgres lost (under
    ``_publish_lock``): only a Postgres read started after now can end it."""
    global _disputes_made
    _disputed_versions[version] = _db_read_seq
    _disputes_made += 1


def _is_disputed(stored: StoredSwitch | None) -> bool:
    """Whether ``stored`` is a read-write version disputed now (under ``_publish_lock``)."""
    return stored is not None and not stored.read_only and stored.version in _disputed_versions


def _covered(read: StoredSwitch | _NoRow, read_seq: int) -> bool:
    """Whether the Postgres answer ``read`` is read-write from a read started before a
    dispute still standing (under ``_publish_lock``, after the read's own pass over the
    disputes): it says nothing of what the database holds since. By the order of the
    reads, not the version: a read sent before a restore answered read-write 99 under a
    dispute of 100, was not covered as a lower version, and was taken over the read-only
    81 the dispute was made with (High). A read started after a dispute ends it
    at its version and below; one below it is a save made since."""
    return (
        isinstance(read, StoredSwitch)
        and not read.read_only
        and any(read_seq <= after for after in _disputed_versions.values())
    )


def _stale(read_at: float | None) -> bool:
    """Whether a read-write answer read at ``read_at`` predates the latest read-only one
    (``_read_only_read_at``, under ``_publish_lock``). A Postgres read sent after a Valkey
    read holds every save Valkey had been told of, so a read-write answer Valkey gave
    before it is one the database lost. One from an earlier Postgres read may be a save
    the later read missed (two reads can answer in either order); the next read settles
    it, read-only meanwhile."""
    return _read_only_read_at is not None and (read_at is None or read_at < _read_only_read_at)


def _saw_read_only(answer: StoredSwitch, at: float) -> None:
    """Record a read-only answer read at ``at`` (under ``_publish_lock``). The mark never
    moves back: an earlier read answered later leaves it (High: an
    equal-version answer read earlier replaced the later one, and its time with it)."""
    global _read_only_read, _read_only_read_at
    if _read_only_read_at is None or at > _read_only_read_at:
        _read_only_read, _read_only_read_at = answer, at


def _refresh_cache(*, force_db: bool = False) -> None:
    """Re-read the switch and replace the in-process cache. Blocks; never raises.

    Each answer is kept only over an older one (``_newer``), so refreshes may overlap.

    A failed read never moves the gate toward read-write: when no source can
    say what the switch is, the value last read is kept, and before the first
    successful read in this process writes are refused until a read succeeds.
    The cache is still marked primed, so later refreshes stay off the event
    loop during an outage.
    """
    global _cache, _cache_primed, _db_state, _db_read_at, _db_read_seq, _unverified_after
    global _kept_seen_at, _db_state_seen_at, _kept_read_at, _db_state_read_at
    now = time.monotonic()
    with _publish_lock:
        disputes_seen = _disputes_made
    cache_unreadable = False
    try:
        cached = _read_cache()
    except _Unreadable:
        cached = None
        cache_unreadable = True
    # A Postgres read sent after this holds what Valkey was read to hold (F122).
    valkey_read_at = time.monotonic()
    read_in_valkey = cached.version if cached is not None else None
    in_valkey = cached
    with _publish_lock:
        if _is_disputed(cached):
            cached = None  # a version the database lost: Postgres is read instead
        # A read-write value in Valkey above a read-only Postgres state is confirmed in
        # Postgres before it is followed: another process's late refill (a read-write 99
        # the database lost, written over the read-only 81) was followed from Valkey
        # alone, Postgres not due, and that process's dispute of it stays its own
        # (High). Turning read-only off costs each process one read.
        # So is a read-only value in Valkey below a read-write Postgres state read before
        # it: another process's refill of what Postgres answered it after a restore, or
        # an older value a missed refill left. Only a Postgres read sent after this Valkey
        # read tells which, and only such a read refills read-write over it: a process
        # that had read read-write 99 before a restore put it back over the read-only 81
        # another one had refilled since (F122).
        confirm = (
            cached is not None
            and isinstance(_db_state, StoredSwitch)
            and (
                (
                    not cached.read_only
                    and _db_state.read_only
                    and cached.version > _db_state.version
                )
                or (
                    cached.read_only
                    and not _db_state.read_only
                    and cached.version < _db_state.version
                )
            )
        )

    if cache_unreadable or cached is None or force_db or confirm or _db_read_at is None:
        # Postgres is read on the first refresh in a process, even a cold read
        # on the event loop: a cached value alone never grants writes.
        db_due = True
    else:
        db_due = now - _db_read_at >= _DB_TTL_S
    db_answered = False
    read: StoredSwitch | _NoRow | None = None
    read_seq = 0
    own_read_stale = False
    if db_due:
        with _publish_lock:
            _db_read_seq += 1
            read_seq = _db_read_seq
        sent = time.monotonic()
        try:
            read = _read_db()
        except _Unreadable:
            logger.debug("adapter_read_only: Postgres read failed", exc_info=True)
        else:
            with _publish_lock:
                if isinstance(read, StoredSwitch):
                    # Postgres holds a disputed version itself, or a higher one: a save
                    # made after the read that disputed it. Valkey is followed again;
                    # below Postgres's version it is not followed anyway (``_decide``).
                    # Only by a read started after the dispute.
                    for version, after in list(_disputed_versions.items()):
                        if version <= read.version and read_seq > after:
                            del _disputed_versions[version]
                # When the query went: the read's own stamp, taken once connected. A
                # read that began connecting first can send its query last: judged by
                # when it began, a read-write 99 queried before the read-only 81 passed
                # as newer than it (High).
                at = sent
                if isinstance(read, StoredSwitch) and read.read_started is not None:
                    at = read.read_started
                if isinstance(read, StoredSwitch) and read.read_only:
                    _saw_read_only(read, at)
                # A read-write answer a dispute still covers is not the database's state:
                # a read sent before the dispute, answered late, put the disputed
                # read-write 100 over the read-only 81 the dispute was made with, the
                # higher version, and the refresh's own answer was disputed with nothing
                # left to fall back on (High). Nor one sent before a read that
                # answered read-only: it never lifts it (rounds 7 and 8, High).
                if (
                    isinstance(read, StoredSwitch)
                    and not read.read_only
                    and (_covered(read, read_seq) or _stale(at))
                ):
                    logger.debug(
                        "adapter_read_only: Postgres answered %s, sent before a dispute "
                        "or a read-only answer; not taken as its state",
                        read,
                    )
                    own_read_stale = True
                # A row read once is not replaced by an older one, unless this read was
                # sent after it was taken: then the database went back (``_lost``).
                elif _lost(_db_state, _db_state_seen_at, read):
                    logger.warning(
                        "adapter_read_only: Postgres no longer holds version %s of the "
                        "switch (a restore?); following its version %s",
                        _db_state.version if isinstance(_db_state, StoredSwitch) else 0,
                        read.version if isinstance(read, StoredSwitch) else 0,
                    )
                    _db_state = read
                elif (
                    isinstance(read, StoredSwitch)
                    and read.read_only
                    and isinstance(_db_state, StoredSwitch)
                    and not _db_state.read_only
                    and _stale(_db_state_read_at)
                ):
                    # A read-write state read before this read-only answer: taken in when
                    # this read was already sent, it was kept as the higher version and
                    # published by the very refresh that read read-only (High).
                    _db_state = read
                else:
                    # By the order of the reads first, then by version (F46).
                    _db_state = _newer_db(
                        _db_state, read, current_at=_db_state_read_at, candidate_at=at
                    )
                if _db_state is read:
                    _db_state_seen_at = time.monotonic()
                    _db_state_read_at = at
                _db_read_at = now
                if _unverified_after is not None and read_seq > _unverified_after:
                    _unverified_after = None
            db_answered = True
    forced_read_failed = force_db and not db_answered
    if forced_read_failed:
        # A gate about to act asked for Postgres and could not read it: every answer
        # this process holds may be older than a save whose Valkey update was missed.
        # Writes are refused until a Postgres read that started after this one
        # succeeds (``_unverified_after``); the answers below are still kept in
        # version order for when one does.
        with _publish_lock:
            if _unverified_after is None or read_seq > _unverified_after:
                _unverified_after = read_seq
    if (
        db_answered
        and in_valkey is not None
        and not in_valkey.read_only
        and isinstance(read, StoredSwitch)
        and read.read_only
        and in_valkey.version > read.version
    ):
        # Read after Valkey was, so it holds every save Valkey had been told of, unless
        # the database went back: the read-write version Valkey holds is not followed.
        # Disputed again when it already was (filtered above): this read is the newest
        # evidence, and only a read started after it ends the dispute.
        if cached is not None:
            logger.warning(
                "adapter_read_only: Valkey holds read-write version %s, which Postgres "
                "(at read-only version %s) no longer holds (a restore?); following Postgres",
                in_valkey.version,
                read.version,
            )
        with _publish_lock:
            _dispute(in_valkey.version)
        cached = None
    with _publish_lock:
        db_state = _db_state
        db_state_read_at = _db_state_read_at
    if db_answered and isinstance(db_state, _NoRow) and cached is not None:
        promote_sent = time.monotonic()
        try:
            promoted = _promote_cached(cached)
        except _Unreadable:
            logger.debug("adapter_read_only: promoting the cached switch failed", exc_info=True)
        else:
            with _publish_lock:
                promoted_at = promote_sent
                if isinstance(promoted, StoredSwitch) and promoted.read_started is not None:
                    promoted_at = promoted.read_started
                # Read back from Postgres: a read-only answer like any other. Unmarked, a
                # read-write 99 queried before it was taken and published (High).
                if isinstance(promoted, StoredSwitch) and promoted.read_only:
                    _saw_read_only(promoted, promoted_at)
                # By the order of the reads first, then by version, as a refresh's own
                # read (F46): a read-back sent before a restore answered read-only 110
                # after a refresh sent since had read the read-write 81 (R10).
                _db_state = _newer_db(
                    _db_state,
                    promoted,
                    current_at=_db_state_read_at,
                    candidate_at=promoted_at,
                )
                if _db_state is promoted:
                    _db_state_seen_at = time.monotonic()
                    _db_state_read_at = promoted_at
                _db_read_at = now
                db_state = _db_state
                db_state_read_at = _db_state_read_at

    stored = _decide(cached, cache_unreadable, db_state)
    # When the evidence behind the answer was read: the Valkey read (this refresh's
    # start) or the read behind the Postgres state.
    stored_at = now if stored is not None and stored is cached else db_state_read_at
    if stored is None:
        with _publish_lock:
            last_known = _cache[0] if _cache_primed else None
            if _is_disputed(last_known):
                last_known = None  # not known: writes are refused
            elif last_known is not None and not last_known.read_only and _stale(_kept_read_at):
                last_known = _read_only_read  # read before a read-only answer
            _cache = (last_known, time.monotonic() + _CACHE_TTL_S)
            _cache_primed = True
        return

    # A read-write answer read before a read-only one is not written back: a refresh
    # that read read-write 99 before a restore refilled Valkey with it after another had
    # refilled the read-only 81, and the next ordinary refresh followed 99 from Valkey
    # alone, Postgres not due (High).
    with _publish_lock:
        refill_stale = not stored.read_only and _stale(stored_at)
    if (
        not cache_unreadable
        and not forced_read_failed
        and not refill_stale
        and isinstance(db_state, StoredSwitch)
        and stored is db_state
        and (cached is None or cached.version < db_state.version)
    ):
        try:
            # Refused: Valkey may hold a newer version than it did when read, put
            # there since by another refresh or a save; it may be the one kept here.
            # Valkey is asked again: a version key alone refuses too (12-18 recheck).
            refill_unsure = False
            # Read-write over the read-only value this refresh read in Valkey only when
            # the Postgres read behind it went after that Valkey read; over any other
            # read-only value never: one put there since, by another process's refill
            # of a read-only answer this one never saw (F122).
            seen = (
                in_valkey.version
                if in_valkey is not None
                and in_valkey.read_only
                and stored_at is not None
                and stored_at >= valkey_read_at
                else _UNSEEN
            )
            written = _write_cache(db_state, seen=seen)
            if written and not db_state.read_only:
                # A read-only answer that arrived while it was written: the read-write
                # value is disputed, so no refresh follows it from Valkey alone.
                with _publish_lock:
                    if _stale(stored_at):
                        _dispute(db_state.version)
            elif not written and (read_in_valkey is None or read_in_valkey < db_state.version):
                refill_unsure, since = _held_since(read_in_valkey)
                if (
                    since is not None
                    and not since.read_only
                    and db_state.read_only
                    and since.version > db_state.version
                ):
                    # A read-write version above Postgres's read-only one: a save made
                    # after this read, or one the database lost (a restore). Disputed:
                    # Postgres is read before Valkey's read-write is followed. Unmarked,
                    # the next ordinary refresh took it from Valkey alone, Postgres not
                    # due for its TTL (12-18, High).
                    with _publish_lock:
                        _dispute(since.version)
        except Exception:
            refill_unsure = True
            logger.debug("adapter_read_only: Valkey refill failed", exc_info=True)
            # A write whose reply was lost may have landed: disputed as one that
            # answered, once a read-only answer overtook it (High).
            if not db_state.read_only:
                with _publish_lock:
                    if _stale(stored_at):
                        _dispute(db_state.version)
    else:
        refill_unsure = False

    with _publish_lock:
        published = _cache[0] if _cache_primed else None
        kept = published
        # A read-write answer read before the latest read-only one is not kept either:
        # kept over that answer as the higher version, it went on being enforced (round
        # 8, High).
        if kept is not None and (
            _is_disputed(kept) or (not kept.read_only and _stale(_kept_read_at))
        ):
            kept = None
        # A read-write version disputed since it was read is neither published nor kept:
        # a refresh that took read-write 100 from Valkey, then paused, published it over
        # the read-only 81 a forced refresh had just disputed it with and published, as
        # the higher version (High). Postgres's answer is published instead;
        # none known, writes are refused.
        # Nor a read-write answer read before a dispute made since, or before the read
        # behind a read-only Postgres state: a refresh that read read-write 99 from
        # Valkey before a restore, and stalled, published it over the read-only 81 read
        # after it, 99 being neither the disputed 100 nor below 81 (High).
        # A refresh whose own Postgres answer was not taken read Valkey before it, as
        # stale: its read-write 90 from Valkey was followed over the read-only 81, its
        # Postgres 100 being the version disputed (High).
        # No new decision is made from the Postgres state instead: it can hold the very
        # read-write answer that predates the dispute, and the forced refresh that had
        # read read-only 81 published it (High). The answer published is the
        # kept one when it still stands (a read-only one, or a read-write one read after
        # every read-only answer), else the latest read-only answer; a read-only one
        # published here stays, for a refresh that decided earlier to compare with
        # (High). None known: writes are refused.
        if not stored.read_only and (
            own_read_stale
            or _disputes_made != disputes_seen
            or _is_disputed(stored)
            or _stale(stored_at)
        ):
            answer = _newer(kept, _read_only_read) if kept is None or kept.read_only else kept
            if answer is not published:
                _kept_seen_at = time.monotonic()
                if answer is _read_only_read:
                    _kept_read_at = _read_only_read_at
            _cache = (answer, time.monotonic() + _CACHE_TTL_S)
            _cache_primed = True
            return
        # The answer kept here, newer than both stores now (Valkey read before this
        # Postgres read, and not holding it either), is one the database lost: kept
        # over them, it went on being enforced, and every save numbered below it was
        # ignored (12-17 late reviews, High). Valkey unread proves nothing.
        # Nor while a refill was refused: Valkey then holds something newer than what
        # it was read to hold (12-18 review: the kept version itself, put there by a
        # refresh between this one's two reads, was dropped). The next refresh reads it.
        # A hold never keeps a read-write answer over a read-only one: unsure which
        # store is right, the restrictive answer is enforced (12-18 recheck: a kept
        # read-write 100 outlived Postgres's read-only 81 on every refresh).
        held = refill_unsure and (kept is None or kept.read_only or not stored.read_only)
        dropped = (
            not cache_unreadable
            and not held
            and (cached is None or (kept is not None and cached.version < kept.version))
            and _lost(kept, _kept_seen_at, read)
        )
        if dropped:
            logger.warning(
                "adapter_read_only: neither store holds version %s of the switch any "
                "longer (a restore?); following version %s",
                kept.version if kept is not None else 0,
                stored.version,
            )
        answer = stored if dropped else _newer(kept, stored)
        if answer is not kept:
            _kept_seen_at = time.monotonic()
            _kept_read_at = stored_at
        _cache = (answer, time.monotonic() + _CACHE_TTL_S)
        _cache_primed = True


def _refresh_in_background() -> None:
    """Kick off at most one off-loop refresh, then return immediately."""
    global _refresh_in_flight
    with _state_lock:
        if _refresh_in_flight:
            return
        _refresh_in_flight = True

    def _worker() -> None:
        global _refresh_in_flight
        try:
            _refresh_cache()
        finally:
            with _state_lock:
                _refresh_in_flight = False

    # A daemon thread rather than loop.run_in_executor: this module is also
    # imported by Celery workers, and the refresh must not depend on an event
    # loop existing or outliving it.
    threading.Thread(target=_worker, name="adapter-read-only-refresh", daemon=True).start()


def _effective(stored: StoredSwitch | None) -> bool:
    if _env_default():
        return True
    if stored is None or _unverified_after is not None:
        return True
    return stored.read_only


def is_adapter_read_only() -> bool:
    """Effective read-only state for the adapter write gates.

    True when ``ADAPTER_READ_ONLY`` is set in the environment, when the
    Settings switch is on, or when this process has never been able to read the
    switch's Postgres record (a cached "off" alone is not enough). Cheap and non-blocking on the hot path: an in-process cache (TTL 5s)
    bounds reads, and once primed the refresh is handed to a worker thread. A
    stale value is served for the duration of that refresh -- the toggle
    already lags up to the TTL, so this widens an existing window rather than
    opening a new one.
    """
    stored, expiry = _cache
    if time.monotonic() < expiry:
        return _effective(stored)

    if _cache_primed and _on_event_loop():
        _refresh_in_background()
        return _effective(stored)

    _refresh_cache()
    return _effective(_cache[0])


EnforcedBy = Literal["environment", "setting", "environment_and_setting", "unverified", "none"]


@dataclass(frozen=True)
class ReadOnlyStatus:
    """Both sources of the write-safety mode, and which one is in force."""

    read_only: bool
    env_read_only: bool
    setting_read_only: bool | None
    setting_version: int
    setting_source: StoredSource | None
    enforced_by: EnforcedBy


def _status_from(stored: StoredSwitch | None) -> ReadOnlyStatus:
    env = _env_default()
    setting = stored.read_only if stored is not None else None
    enforced_by: EnforcedBy
    if env and setting:
        enforced_by = "environment_and_setting"
    elif env:
        enforced_by = "environment"
    elif stored is None or _unverified_after is not None:
        enforced_by = "unverified"
    elif setting:
        enforced_by = "setting"
    else:
        enforced_by = "none"
    return ReadOnlyStatus(
        read_only=_effective(stored),
        env_read_only=env,
        setting_read_only=setting,
        setting_version=stored.version if stored is not None else 0,
        setting_source=stored.source if stored is not None else None,
        enforced_by=enforced_by,
    )


async def refresh_adapter_read_only() -> None:
    """Re-read the switch now, Postgres included, off the event loop: for a gate
    about to act on a device (the staging chokepoint before an apply, a live device
    action). The in-process cache answers the hot paths for a few seconds, an idle
    process once more with a value of any age while it refreshes, and a save whose
    Valkey update was missed reached the other processes only at their next Postgres
    read: a gate that refreshes first acts on what the switch is now, in every
    process (RO-1: S6). Nothing to
    read while the environment enforces read-only mode."""
    if _env_default():
        return
    await asyncio.to_thread(_refresh_cache, force_db=True)


async def read_only_status() -> ReadOnlyStatus:
    """Re-read both stores now and report what this process enforces.

    For the Settings page: a fresh answer, read off the event loop, rather than
    whatever the five-second cache happens to hold.
    """
    await asyncio.to_thread(_refresh_cache, force_db=True)
    return _status_from(_cache[0])


class EnvironmentEnforcesReadOnly(Exception):
    """The Settings switch cannot turn off read-only mode set by the environment."""


@dataclass(frozen=True)
class StoredResult:
    status: ReadOnlyStatus
    #: False when Valkey could not be told. Every process still picks the change
    #: up from Postgres within ``_DB_TTL_S``.
    propagated: bool
    #: Turning read-only on: False when a write that read the switch before it was
    #: still being sent after ``_DRAIN_S`` (RO-2).
    drained: bool = True


#: How long turning read-only mode on waits for the writes already being sent.
_DRAIN_S = 30.0


def _version_floor() -> int:
    """The highest version of the switch this process or Valkey has seen.

    A save is numbered above it. After a database restore to a lower version, a save
    numbered from the restored row came out below the answer every process kept, so
    they ignored it while the save reported its value (RO-1, tracked Medium). Valkey
    keeps the highest version any process published; when it cannot be read, this
    process's own answers are the floor."""
    with _publish_lock:
        seen = [
            s.version
            for s in (_cache[0] if _cache_primed else None, _db_state)
            if isinstance(s, StoredSwitch)
        ]
    try:
        # The version key alone: Valkey can keep it while its value is gone, and a
        # save numbered below it was refused there.
        answer: Any = _get_client().mget([_REDIS_KEY, _REDIS_VERSION_KEY])
        values: list[Any] = list(answer)
        if len(values) > 1 and values[1] is not None:
            seen.append(int(values[1]))
    except Exception:  # noqa: BLE001 - Valkey down or a bad value: this process's own floor
        pass
    return max(seen, default=0)


def _next_version(floor: int) -> int:
    """The version a save takes: above ``floor`` and at least the time in milliseconds.

    A process keeps the newest version it saw and ignores anything lower. After a
    database restore with Valkey emptied, no process can see the version another one
    kept, so a save numbered from what it can see came out below it, and that process
    went on enforcing the old answer (12-17 evening security review, High). Numbered
    from the clock, a save is above every version an earlier save gave out while the
    clocks agree. Where they do not (a worker's clock ran fast), nothing rests on it: a
    process drops a version neither store holds any longer (``_lost``, 12-17 late
    reviews)."""
    return max(floor + 1, time.time_ns() // 1_000_000)


async def store_adapter_read_only(
    db: AsyncSession, read_only: bool, *, actor_id: Any = None
) -> StoredResult:
    """Save the Settings switch in Postgres, then tell every process through Valkey.

    Raises :class:`EnvironmentEnforcesReadOnly` when asked to turn read-only
    mode off while ``ADAPTER_READ_ONLY`` is set in the environment: the switch
    cannot loosen what the deployment enforces, and saving "off" would only
    take effect, unannounced, the day someone changes the environment.

    The row commits first. If Valkey cannot be written the change is still
    durable, the other processes read it from Postgres within ``_DB_TTL_S``, and
    the result says so.
    """
    global _cache, _cache_primed, _db_state, _db_read_at, _kept_seen_at, _db_state_seen_at
    global _kept_read_at, _db_state_read_at
    if not read_only and _env_default():
        raise EnvironmentEnforcesReadOnly
    from sqlalchemy import func
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from app.models.platform_settings import ADAPTER_READ_ONLY_KEY, PlatformSetting

    # The read-only value Valkey holds before the commit: a read-write save replaces it
    # there, and no other one, such as another process's refill of what Postgres
    # answered after a restore that lost this save (F122). Not read for a read-only
    # save, which replaces any older value.
    seen = _UNSEEN if read_only else await asyncio.to_thread(_read_only_seen)
    next_version = _next_version(await asyncio.to_thread(_version_floor))
    insert = pg_insert(PlatformSetting).values(
        key=ADAPTER_READ_ONLY_KEY,
        value={"read_only": bool(read_only)},
        version=next_version,
        updated_by=actor_id,
    )
    stmt = insert.on_conflict_do_update(
        index_elements=[PlatformSetting.key],
        set_={
            "value": insert.excluded.value,
            "version": func.greatest(PlatformSetting.version + 1, next_version),
            "updated_by": insert.excluded.updated_by,
            "updated_at": func.now(),
        },
    ).returning(PlatformSetting.version)
    version = int((await db.execute(stmt)).scalar_one())
    await db.commit()
    committed_at = time.monotonic()

    stored = StoredSwitch(bool(read_only), version, "database")
    # The save's evidence is its commit. A read-write save that a read-only answer read
    # after it overtook (a restore lost it) is neither written to Valkey nor published:
    # delayed on its way to Valkey, a read-write 99 was written over the read-only 81
    # refilled meanwhile, and published stamped after it (High).
    with _publish_lock:
        attempted = stored.read_only or not _stale(committed_at)
    try:
        # Valkey refuses a version below the one it keeps: the other processes then
        # read the save from Postgres, and the answer says it did not go out (it said
        # it did).
        propagated = attempted and await asyncio.to_thread(_write_cache, stored, seen=seen)
        if attempted and not propagated:
            logger.warning(
                "adapter_read_only saved (version %s) but Valkey refused it: it keeps a "
                "higher version, or a read-only value put there after this save read it; "
                "processes reading Valkey may keep its value until they read Postgres",
                version,
            )
    except Exception:
        logger.warning(
            "adapter_read_only saved (version %s) but Valkey could not be updated; "
            "other processes pick it up from Postgres within %ss",
            version,
            int(_DB_TTL_S),
            exc_info=True,
        )
        propagated = False
    with _publish_lock:
        now = time.monotonic()
        if not stored.read_only and _stale(committed_at):
            if attempted:
                # It may have reached Valkey: disputed, so no refresh follows it there.
                _dispute(stored.version)
            propagated = False
            logger.warning(
                "adapter_read_only saved read-write (version %s), but a read-only answer "
                "read after its commit overtook it (a restore?); it is not followed",
                version,
            )
        else:
            if stored.read_only:
                _saw_read_only(stored, committed_at)
            # A read sent after the commit holds the save, unless the database went
            # back: it is not replaced by the save's version (F46 for the save, R10).
            _db_state = _newer_db(
                _db_state, stored, current_at=_db_state_read_at, candidate_at=committed_at
            )
            if _db_state is stored:
                _db_state_seen_at = now
                _db_state_read_at = committed_at
            kept = _cache[0] if _cache_primed else None
            answer = _newer(kept, stored)
            if answer is not kept:
                _kept_seen_at = now
                _kept_read_at = committed_at
            _db_read_at = now
            _cache = (answer, now + _CACHE_TTL_S)
            _cache_primed = True
    drained = True
    if read_only:
        # RO-2: a write that read the switch before this commit may still be sending.
        # Every write holds the switch's lock shared from its check to the end of its
        # send; taking it exclusively waits for them, so "on" means none is left.
        from app.core.controller_reach import wait_for_writes_in_flight

        drained = await wait_for_writes_in_flight(_DRAIN_S, db.bind)
        if not drained:
            logger.warning(
                "adapter_read_only turned on (version %s); a device write that started "
                "before it was still being sent after %ss",
                version,
                int(_DRAIN_S),
            )
    return StoredResult(status=_status_from(stored), propagated=propagated, drained=drained)
