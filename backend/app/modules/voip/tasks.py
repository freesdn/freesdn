# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VoIP Module Celery Tasks
========================================

Background tasks for VoIP operations:
  - Periodic phone fleet sync (via Grandstream adapter)
  - CDR sync from PBX (via FreePBX adapter)
  - Extension state polling
  - Phone provisioning file generation (via ProvisioningService)
  - Network discovery scan (via discovery scanner)
  - Phone health check
  - Firmware compliance check
"""

import asyncio
import contextlib
import json
import logging
import time
from datetime import UTC, date, datetime, timedelta
from typing import Any
from uuid import UUID

from celery import shared_task

from app.adapters.grandstream.exceptions import GrandstreamLoginRefusedError
from app.core.tls_errors import failure_in_words
from app.core.url_secrets import reply_text

logger = logging.getLogger(__name__)


def _get_adapter(vendor: str, host: str, username: str, password: str, **kwargs):
    """Create an adapter instance by vendor name."""
    from app.adapters.registry import adapter_registry

    return adapter_registry.create_adapter(vendor, host, username, password, **kwargs)


def _phone_adapter(phone, username: str, password: str):
    """The vendor adapter for one phone, built as the service's own phone client is: the
    phone row's scheme (``use_ssl``) and the saved login."""
    vendor = (phone.vendor or "grandstream").lower()
    kwargs = {"phone_use_ssl": bool(getattr(phone, "use_ssl", True))}
    return _get_adapter(
        vendor,
        host=phone.ip_address,
        username=username,
        password=password,
        **(kwargs if vendor == "grandstream" else {}),
    )


def _phone_key(adapter, phone, password: str) -> str:
    """Add the phone to its adapter; the key to address it by.

    The Grandstream adapter answers only for phones added to it. The status polls asked a
    fresh adapter for the phone by MAC without adding it, so every read answered "Phone
    ... not registered" and the grace gate turned every phone offline (the lab GXP2170,
    registered and in calls, shown offline; 2026-12-09). Call it inside ``async with
    adapter``: leaving the adapter forgets its phones.
    """
    add = getattr(adapter, "add_phone", None)
    if add is None:
        return phone.mac_address or ""
    return add(
        phone.ip_address,
        mac=phone.mac_address or "",
        password=password,
        acknowledge_plaintext=bool(getattr(phone, "acknowledge_plaintext", False)),
    )


def _phone_creds(phone) -> tuple[str, str] | None:
    """The phone's saved admin login, or None when none is saved.

    ``VoIPService.save_phone_credentials`` stores ``web_username`` and a
    Fernet-encrypted ``web_password``. These tasks used to read ``username`` /
    ``password``, which nothing writes, and fall back to ``admin``/``admin``, so
    every poll tried the factory default against the phone instead of the login
    the operator saved. Rows written before that change may carry the plain
    keys, so they are still honoured. A default is never guessed: a wrong guess
    every five minutes is how a phone locks its admin account.
    """
    from app.core.crypto import decrypt_credential, is_encrypted

    settings = phone.settings or {}
    password = settings.get("web_password") or settings.get("password")
    if not password:
        return None
    if is_encrypted(password):
        try:
            password = decrypt_credential(password)
        except ValueError:
            # One phone's unreadable password ended the whole run, for every phone (E1501).
            logger.warning(
                "The saved login of phone %s cannot be read; save it on the phone again", phone.id
            )
            return None
    username = settings.get("web_username") or settings.get("username") or "admin"
    return username, password


#: Phones an operator has adopted. Onboarding moves a phone to "onboarding" and
#: nothing moves it on to "managed" (and under ADAPTER_READ_ONLY a phone cannot be
#: provisioned at all), so polling only
#: "managed" phones polled none: status, SIP registration and uptime froze at
#: whatever the discovery scan saw.
_POLLED_LIFECYCLE_STATES = ("managed", "onboarding")


#: The page the phone health check reads the adopted phones in.
ADOPTED_PHONE_PAGE = 2000


async def _adopted_phones(service, site_id: str | None, limit: int | None) -> list:
    """The adopted phones: at most ``limit`` per lifecycle state, by name, or every one
    (``None``), read in pages.

    The health check read at most 2,000 per state by name, so a phone past them was
    never handed to the rotation and never polled, run after run (R4). It now reads
    them all; the rotation and the poll budget decide which are reached in a run.
    A phone a page boundary showed twice is kept once."""
    phones: list = []
    seen: set = set()
    for state in _POLLED_LIFECYCLE_STATES:
        offset = 0
        while True:
            page = limit if limit is not None else ADOPTED_PHONE_PAGE
            batch, total = await service.list_phones(
                site_id=UUID(site_id) if site_id else None,
                lifecycle_state=state,
                limit=page,
                offset=offset,
            )
            for phone in batch:
                if phone.id not in seen:
                    seen.add(phone.id)
                    phones.append(phone)
            offset += len(batch)
            if limit is not None or not batch or offset >= total:
                break
    return phones


async def _sync_phone_shadow_status(
    session, phone_id, status: str, last_seen=None, uptime_seconds=None
) -> None:
    """
    Keep the devices.devices shadow row in sync with the voip.phones record.

    Called after every phone poll so the Device Inventory always reflects
    the latest reachability result from the VoIP module.
    """
    from sqlalchemy import select as sa_select

    from app.models.devices import Device

    ext_id = f"voip_phone:{phone_id}"
    row = (
        (await session.execute(sa_select(Device).where(Device.external_id == ext_id)))
        .scalars()
        .first()
    )
    if row:
        status_map = {
            "online": "online",
            "registered": "online",
            "offline": "offline",
            "ringing": "online",
            "in_call": "online",
            "error": "error",
        }
        row.status = status_map.get(status, status)
        if last_seen is not None:
            row.last_seen = last_seen
        elif status in ("online", "registered"):
            from datetime import datetime

            row.last_seen = datetime.now(UTC)
        if uptime_seconds is not None:
            row.uptime_seconds = uptime_seconds


# Don't flip a phone OFFLINE on a single failed poll — a brief blip, a busy
# call, or an auth-challenge timeout shouldn't churn the fleet. Require N
# consecutive failures OR a last_seen older than the grace window before we
# trust the offline verdict (mirrors the 30-min stale grace the core
# mark_stale_devices_offline sweep uses, from which voip_phone is excluded).
_PHONE_OFFLINE_FAIL_THRESHOLD = 3
_PHONE_OFFLINE_GRACE = timedelta(minutes=15)


def _should_mark_phone_offline(phone) -> bool:
    """Decide whether a poll failure should flip the phone offline now.

    Returns True only once the phone has failed ``_PHONE_OFFLINE_FAIL_THRESHOLD``
    consecutive polls OR has not been seen within ``_PHONE_OFFLINE_GRACE``.
    Otherwise the prior status is retained (the caller increments the counter).
    Already-offline phones stay offline.
    """
    if phone.status == "offline":
        return True
    settings = phone.settings or {}
    fail_count = int(settings.get("_health_fail_count", 0)) + 1
    if fail_count >= _PHONE_OFFLINE_FAIL_THRESHOLD:
        return True
    last_seen = phone.last_seen
    return last_seen is None or (datetime.now(UTC) - last_seen) > _PHONE_OFFLINE_GRACE


async def _bump_phone_fail_count(session, phone) -> None:
    """Record one consecutive poll failure in the phone's settings JSONB.

    Only the counter is written: the row was read before the phones were polled, and a
    login saved or cleared since then must stay as it is (E182).
    """
    from app.modules.voip.service import merge_settings

    failed = int((phone.settings or {}).get("_health_fail_count", 0)) + 1
    await merge_settings(session, phone, {"_health_fail_count": failed})


async def _reset_phone_fail_count(session, phone) -> None:
    """Clear what earlier polls noted, after a successful one: the consecutive-failure
    counter, and that the phone refused its login."""
    from app.modules.voip.service import LOGIN_REFUSED_AT, merge_settings

    settings = phone.settings or {}
    if settings.get("_health_fail_count") or LOGIN_REFUSED_AT in settings:
        await merge_settings(session, phone, {"_health_fail_count": 0}, remove=(LOGIN_REFUSED_AT,))


async def _phone_refused_login(session, phone) -> None:
    """The phone answered and refused its saved login: it is there, and the polls leave it
    alone until another login is saved or an hour is over (E1497). Its status said
    "offline" after three of them. Commits."""
    from app.modules.voip.service import merge_settings, note_refused_login

    logger.warning(
        "Phone %s (%s) refused its saved login; not polled until a login is saved again, "
        "for an hour at most",
        phone.id,
        phone.ip_address,
    )
    await note_refused_login(session, phone)
    phone.last_seen = datetime.now(UTC)
    if phone.status == "offline":
        phone.status = "online"
    if (phone.settings or {}).get("_health_fail_count"):
        await merge_settings(session, phone, {"_health_fail_count": 0})
    # The phone first and by itself, as ``update_phone`` saves it: a restore holds the devices
    # and then asks for the phones.
    await session.commit()
    await _sync_phone_shadow_status(session, phone.id, phone.status, phone.last_seen)
    await session.commit()


async def _read_phone_status(adapter, key: str) -> Any:
    """The phone's status read, raising what went wrong where the adapter can say it."""
    read = getattr(adapter, "read_device_status", None) or adapter.get_device_status
    return await read(key)


# Columns only a status poll writes: update_phone keeps the fields an operator edits,
# so the polls set these on the row themselves, as they do last_seen.
_PHONE_POLLED_COLUMNS = ("sip_registered", "uptime_seconds", "cpu_usage", "memory_usage")


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _phone_poll_fields(status_data: Any) -> dict[str, Any] | None:
    """What a phone's status read says, in the phone row's terms; None when it failed.

    The Grandstream adapter answers ``PhoneStatus.model_dump()``: the firmware under
    ``info``, the registration per account under ``accounts``, the uptime as text under
    ``network``. The polls used to look for flat ``sip_registered`` / ``firmware_version``
    / ``uptime`` keys, found none, and every Grandstream phone read "not registered" (lab
    GXP2170 registered as 7920, 2026-12-09). Flat keys still win when a reply has them.
    A failed read comes back as ``{"status": "offline", "error": ...}`` (the adapter
    catches its own errors), which used to count as a good poll and mark the phone online.
    """
    if not status_data or not isinstance(status_data, dict):
        return None
    sd = status_data.get("data", status_data)
    if not isinstance(sd, dict) or sd.get("error"):
        return None
    out: dict[str, Any] = {}
    info = sd.get("info") if isinstance(sd.get("info"), dict) else {}
    firmware = sd.get("firmware_version") or info.get("firmware_version")
    # 0.0.0.0 is no version: the GXP2170's login reply says it whatever its firmware,
    # and the poll wrote it over the row's 1.0.11.106 (lab, 2026-12-09).
    if firmware and str(firmware) != "0.0.0.0":
        out["firmware_version"] = str(firmware)
    if "sip_registered" in sd:
        out["sip_registered"] = bool(sd["sip_registered"])
    elif isinstance(sd.get("accounts"), list):
        out["sip_registered"] = any(
            isinstance(a, dict)
            and str(
                getattr(a.get("registration_status"), "value", a.get("registration_status"))
            ).lower()
            == "registered"
            for a in sd["accounts"]
        )
    uptime = _number(sd.get("uptime", sd.get("uptime_seconds")))
    if uptime is None and _number(info.get("uptime")):
        uptime = _number(info.get("uptime"))  # PhoneInfo.uptime, seconds; 0 is unknown
    if uptime is not None:
        out["uptime_seconds"] = int(uptime)
    for key in ("cpu_usage", "memory_usage"):
        value = _number(sd.get(key))
        if value is not None:
            out[key] = value
    return out


def _apply_polled_columns(phone, polled: dict[str, Any]) -> None:
    for key in _PHONE_POLLED_COLUMNS:
        if key in polled:
            setattr(phone, key, polled[key])


def _pbx_adapter(pbx):
    """Build the adapter for a saved PBX the same way the UI and staging do.

    These tasks used to read ``settings.api_username`` / ``settings.api_password``
    and hand them to the generic registry. The password moved to the encrypted
    ``web_password_enc`` column long ago, so every task logged in with an empty
    password, and no AMI or ARI login was ever passed, so the AMI fallback that
    extension listing and state polling depend on could not connect either.

    ``build_freepbx_adapter_from_pbx`` is the one place that knows the column
    precedence, the AMI/ARI logins, OAuth2 vs web session and the TLS
    acknowledgement gate; using it here means a task authenticates exactly as an
    operator's click does. Returns ``None`` for PBX types it cannot build.
    """
    if (pbx.pbx_type or "freepbx") not in ("freepbx", "asterisk"):
        return None
    from app.modules.voip.adapter_factory import build_freepbx_adapter_from_pbx

    return build_freepbx_adapter_from_pbx(pbx)


def _result_list(result) -> list:
    """Unwrap an ``AdapterResult`` (or a bare list) into a list of records.

    The FreePBX adapter returns ``AdapterResult`` envelopes. Iterating the
    envelope itself, as ``sync_extensions`` did, raises before any record is
    read; a failed result is an empty batch, not an exception.
    """
    if result is None:
        return []
    if hasattr(result, "success"):
        if not result.success:
            return []
        result = result.data
    if isinstance(result, list):
        return result
    return []


# =============================================================================
# Phone Fleet Sync
# =============================================================================


@shared_task(
    bind=True,
    name="voip.sync_phones",
    max_retries=3,
    default_retry_delay=60,
)
def sync_phones(self, site_id: str | None = None) -> dict:
    """
    Sync phone fleet status from Grandstream adapter.

    Contacts all registered phones, updates online/offline status,
    firmware versions, and SIP registration state in the database.
    """
    import asyncio

    async def run_sync():
        from app.db.session import celery_session_factory

        async with celery_session_factory() as session:
            from app.modules.voip.service import VoIPService, login_refused_lately

            service = VoIPService(session)
            phones = await _adopted_phones(service, site_id, limit=1000)

            synced = 0
            errors = 0
            no_credentials = 0
            login_refused = 0

            # Group phones by IP for batch probes  (one adapter per phone)
            for phone in phones:
                if not phone.ip_address:
                    continue
                creds = _phone_creds(phone)
                if creds is None:
                    # Not knowing the login says nothing about the phone, so
                    # leave its status alone rather than counting a failure.
                    no_credentials += 1
                    continue
                if login_refused_lately(phone):
                    login_refused += 1
                    continue
                uname, pwd = creds
                try:
                    adapter = _phone_adapter(phone, uname, pwd)
                    async with adapter:
                        status_data = await _read_phone_status(
                            adapter, _phone_key(adapter, phone, pwd)
                        )
                    # Update phone from adapter response
                    update: dict = {"last_seen": datetime.now(UTC)}
                    polled = _phone_poll_fields(status_data)
                    if polled is not None:
                        if "firmware_version" in polled:
                            update["firmware_version"] = polled["firmware_version"]
                        _apply_polled_columns(phone, polled)
                        update["status"] = "online"
                        # Good poll — clear the consecutive-failure counter and
                        # refresh last_seen directly (update_phone won't persist
                        # these non-mutable fields).
                        await _reset_phone_fail_count(session, phone)
                        phone.last_seen = update["last_seen"]
                    else:
                        # Empty/non-dict response is a soft failure: only flip
                        # offline once we're past the consecutive-failure /
                        # grace gate, otherwise retain the prior status.
                        if _should_mark_phone_offline(phone):
                            update["status"] = "offline"
                        else:
                            update["status"] = phone.status
                        await _bump_phone_fail_count(session, phone)

                    await service.update_phone(phone.id, update)
                    synced += 1

                    # Sync shadow row in devices.devices — only mirror offline
                    # once the phone row itself has actually flipped offline.
                    await _sync_phone_shadow_status(
                        session,
                        phone.id,
                        update.get("status", "online"),
                        update.get("last_seen"),
                        uptime_seconds=update.get("uptime_seconds"),
                    )
                except GrandstreamLoginRefusedError:
                    login_refused += 1
                    with contextlib.suppress(Exception):
                        await _phone_refused_login(session, phone)
                except Exception as exc:
                    logger.warning(
                        "Phone sync failed for %s (%s): %s",
                        phone.mac_address,
                        phone.ip_address,
                        exc,
                    )
                    errors += 1
                    # Transient poll failure: apply the consecutive-failure /
                    # last_seen grace gate before flipping offline so a single
                    # blip doesn't flap the phone row (and its shadow Device row).
                    try:
                        if _should_mark_phone_offline(phone):
                            await service.update_phone(phone.id, {"status": "offline"})
                            await _sync_phone_shadow_status(session, phone.id, "offline")
                        await _bump_phone_fail_count(session, phone)
                        # The next phone is polled now: do not hold this row meanwhile.
                        await session.commit()
                    except Exception:
                        pass

            await session.commit()
            return {
                "status": "success",
                "synced": synced,
                "errors": errors,
                "no_credentials": no_credentials,
                "login_refused": login_refused,
                "total": len(phones),
            }

    return asyncio.run(run_sync())


# =============================================================================
# CDR Sync
# =============================================================================


# Bounds for one CDR sync of one PBX. The first sync of a PBX imports at most
# the last CDR_BACKFILL_DAYS; a PBX that fell behind catches up at most
# CDR_MAX_DAYS_PER_RUN days per run; each day is read in pages of CDR_PAGE_SIZE
# (``after``, a row offset within the day) up to CDR_MAX_RECORDS_PER_DAY. A day past
# that is imported in part and the run says so (status "partial").
CDR_BACKFILL_DAYS = 7
CDR_MAX_DAYS_PER_RUN = 8
CDR_PAGE_SIZE = 1000
CDR_MAX_RECORDS_PER_DAY = 25000
# A day imported in part stays in the state (and the runs say "partial") this long: a
# later run that read only later days answered ok and cleared it, and the import
# looked whole.
CDR_TRUNCATED_SHOWN_DAYS = 30
# Days before the last day read that every run reads again: a PBX dates its records
# in its own time zone, up to a day behind UTC's date, and can write a record late.
CDR_REREAD_DAYS = 1


def _cdr_resume_day(pbx: Any, today: date) -> date | None:
    """The last day the call import has read through.

    Release gate 09: runs resumed from the newest stored call's day, so after a quiet
    stretch longer than one run's days every run read the same empty days and the
    import never got past them. Every run since writes ``cdr_sync.read_through``, and a
    run that reads nothing keeps the one before. A state from before has only
    ``through``, which a failed run set to its whole window's last day, so that is
    taken only from a successful run. A checkpoint after today (a clock set ahead
    when it was written) is held to today."""
    state = (pbx.settings or {}).get("cdr_sync")
    if not isinstance(state, dict):
        return None
    if "read_through" in state:
        raw = state["read_through"]
    elif state.get("status") == "ok":
        raw = state.get("through")
    else:
        return None
    try:
        day = date.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        return None
    return min(day, today) if day else None


async def _correct_call_directions(session: Any, pbx_id: UUID, extensions: set[str]) -> None:
    """Correct stored calls named inbound although one of this PBX's extensions made them.

    An import that ran before the first extension sync knew no extensions and stored
    every call as inbound, for good: a call read again keeps its row (E194).
    """
    from sqlalchemy import case, update

    from app.modules.voip.models import CallLog

    await session.execute(
        update(CallLog)
        .where(
            CallLog.pbx_id == pbx_id,
            CallLog.direction == "inbound",
            CallLog.caller_number.in_(extensions),
        )
        .values(
            direction=case((CallLog.callee_number.in_(extensions), "internal"), else_="outbound")
        )
        .execution_options(synchronize_session=False)
    )


def _call_direction(record: dict, extensions: set[str]) -> str:
    """inbound / outbound / internal from the PBX's own extension numbers."""
    src = str(record.get("cnum") or record.get("src") or "")
    dst = str(record.get("dst") or "")
    if src in extensions and dst in extensions:
        return "internal"
    if src in extensions:
        return "outbound"
    return "inbound"


async def _record_cdr_state(session, pbx, **state) -> None:
    """Keep the last sync outcome on the PBX row, where the API returns it.

    Without it a PBX that cannot provide call history and a PBX on which nobody
    made a call look identical: an empty Call History page.

    A state that does not say which days were imported in part keeps the days the
    last state named: a run that read nothing (no Admin API application for a while)
    does not make an import cut short look whole.

    Only ``cdr_sync`` is written: the row was read before an import that can take
    minutes, and a login changed meanwhile must stay changed (E181).
    """
    from app.modules.voip.service import merge_settings

    earlier = ((pbx.settings or {}).get("cdr_sync") or {}).get("truncated_days")
    if "truncated_days" not in state and isinstance(earlier, list) and earlier:
        state = {**state, "truncated_days": earlier}
    outcome = {"last_run_at": datetime.now(UTC).isoformat(), **state}
    await merge_settings(session, pbx, {"cdr_sync": outcome})


async def _record_cdr_day(session, pbx, read_through: date, truncated: list[str]) -> None:
    """Keep how far the import has read while it runs, next to the last run's outcome: a
    run that is cut off goes on from there, not from where it began (E1499)."""
    from app.modules.voip.service import merge_settings

    state = (pbx.settings or {}).get("cdr_sync")
    state = state if isinstance(state, dict) else {}
    earlier = state.get("truncated_days")
    if isinstance(earlier, list):
        truncated = sorted({*truncated, *(d for d in earlier if isinstance(d, str))})
    state = {**state, "read_through": read_through.isoformat(), "truncated_days": truncated}
    await merge_settings(session, pbx, {"cdr_sync": state})


async def _sync_cdr_for_pbx(pbx_id: str) -> dict:
    """Import new call detail records for one PBX into voip.call_logs.

    Incremental: resumes from the last day the import has read through, reading the
    day before it again (``create_call_log`` skips a ``unique_id`` it already has, so
    re-reads and retries never duplicate); ``read_through`` records the last day
    actually read and outlives a failed run. Bounded by the constants above. Each day is
    committed with its checkpoint.
    """
    from sqlalchemy import func, select

    from app.db.session import celery_session_factory
    from app.modules.voip.models import CallLog, Extension
    from app.modules.voip.service import VoIPService, pbx_now, stored_ones_first

    async with celery_session_factory() as session:
        service = VoIPService(session)
        try:
            pbx = await service.get_pbx(UUID(pbx_id))
        except Exception:
            return {"status": "error", "reason": f"PBX {pbx_id} not found"}

        adapter = _pbx_adapter(pbx)
        if adapter is None:
            return {"status": "skipped", "reason": f"no adapter for {pbx.pbx_type}"}
        # Only the OAuth2 Admin API serves CDR. Do not log in to a PBX just to
        # be told so every fifteen minutes.
        has_api_app = getattr(pbx, "api_client_id", None) and getattr(
            pbx, "api_client_secret_enc", None
        )
        if not has_api_app:
            reason = (
                "This PBX is connected with a web session; call history needs a "
                "FreePBX Admin API (OAuth2) application on the connection"
            )
            # The checkpoint outlives a while without the application: the import then
            # resumes where it stopped, not with a new backfill.
            kept = _cdr_resume_day(pbx, datetime.now(UTC).date())
            await _record_cdr_state(
                session,
                pbx,
                status="unsupported",
                imported=0,
                error=reason,
                read_through=kept.isoformat() if kept else None,
            )
            await session.commit()
            return {"status": "unsupported", "pbx_id": pbx_id, "reason": reason}

        today = (await pbx_now(session, pbx.id)).date()
        # The import's own checkpoint, not the newest stored call: a call stored with a
        # wrong date would move that past days never read. The newest call is the
        # resume point only for a PBX whose state predates the checkpoint.
        checkpoint = _cdr_resume_day(pbx, today)
        resume = checkpoint
        if resume is None:
            newest = await session.scalar(
                select(func.max(CallLog.start_time)).where(CallLog.pbx_id == pbx.id)
            )
            resume = newest.date() if newest else None
        if resume is None:
            first_day = today - timedelta(days=CDR_BACKFILL_DAYS)
        else:
            first_day = min(resume, today) - timedelta(days=CDR_REREAD_DAYS)
        days = [
            first_day + timedelta(days=i)
            for i in range(CDR_MAX_DAYS_PER_RUN)
            if first_day + timedelta(days=i) <= today
        ]
        if days[-1] == today:
            # The PBX dates its records by its own clock, which can be ahead of the site's:
            # east of UTC its calls of the morning came in only after UTC's midnight (E1503).
            days.append(today + timedelta(days=1))
        extensions = {
            str(n)
            for n in (
                await session.execute(
                    select(Extension.extension_number).where(
                        Extension.pbx_id == pbx.id, Extension.deleted_at.is_(None)
                    )
                )
            ).scalars()
        }

        imported = 0
        truncated: list[str] = []
        status, error = "ok", None
        read_through: date | None = None
        # One request group per PBX across every poller and process
        # (app/core/device_slot.py): a PBX another poller or a page is reading is
        # left to the next run, and its last sync outcome stands.
        from app.core.device_poll import device_poll
        from app.core.device_slot import pbx_slot_key

        async with device_poll(
            slot_key=pbx_slot_key(pbx), breaker=None, breaker_key=None, holder="CDR sync"
        ) as turn:
            if turn.skipped:
                return {"status": "skipped", "pbx_id": pbx_id, "reason": turn.reason}
            try:
                async with adapter:
                    for day in days:
                        stamp = day.isoformat()
                        offset, failed, new = 0, False, 0
                        seen: set[str] = set()
                        taken: set[Any] = set()  # the stored calls its records stand for
                        # Release gate 09: one request per day stopped at its cap and
                        # the checkpoint moved past the rest of that day. A page that
                        # fails leaves the day unread.
                        while True:
                            result = await adapter.search_call_logs(
                                start_date=stamp,
                                end_date=stamp,
                                limit=CDR_PAGE_SIZE,
                                offset=offset,
                            )
                            if not getattr(result, "success", False):
                                failed = True
                                if day > today:
                                    # Only a look ahead: the day is read again when it comes.
                                    logger.info("PBX %s gave no calls of %s", pbx_id, stamp)
                                    break
                                code = getattr(result, "error_code", None)
                                status = "unsupported" if code == "NOT_SUPPORTED" else "error"
                                error = str(getattr(result, "error", "") or "CDR read failed")
                                error = error[:300]
                                break
                            rows = [r for r in (result.data or []) if isinstance(r, dict)]
                            # Newest first: calls written while the day is read push the
                            # end of a page onto the next, and those records were stored
                            # twice (E1498). The same record again is alike in every
                            # field; another one with its unique_id is another leg.
                            page = [(json.dumps(r, sort_keys=True, default=str), r) for r in rows]
                            fresh = [dict(r) for key, r in page if key not in seen]
                            seen.update(key for key, _r in page)
                            stored = await service.stored_call_logs(pbx.id, fresh)
                            for record in stored_ones_first(fresh, stored):
                                record.setdefault("direction", _call_direction(record, extensions))
                                call = await service.create_call_log(
                                    pbx_id=pbx.id, stored=stored, taken=taken, **record
                                )
                                taken.add(call)
                                if call in session.new:
                                    new += 1
                                elif call.direction == "inbound":
                                    # Stored before the extensions were known (E194).
                                    call.direction = record["direction"]
                            offset += len(rows)
                            if len(rows) < CDR_PAGE_SIZE:
                                break
                            if offset >= CDR_MAX_RECORDS_PER_DAY:
                                truncated.append(stamp)
                                break
                        if failed:
                            imported += new  # stored with the outcome below
                            break
                        done = min(day, today)  # tomorrow is never read through
                        # Per day, so the next day's look-up sees these calls too.
                        reached = max(done, checkpoint or done)
                        await _record_cdr_day(session, pbx, reached, truncated)
                        await session.commit()
                        read_through, imported = done, imported + new
            except Exception as exc:
                logger.warning("CDR sync failed for PBX %s: %s", pbx_id, type(exc).__name__)
                status, error = "error", f"CDR sync failed ({failure_in_words(exc)})"
                turn.failed(exc)
                # The day it stopped in is read again; a call that could not be stored
                # leaves the session unusable until this.
                await session.rollback()
                await session.refresh(pbx)

        if extensions:
            await _correct_call_directions(session, pbx.id, extensions)
        earlier = ((pbx.settings or {}).get("cdr_sync") or {}).get("truncated_days")
        shown_from = (today - timedelta(days=CDR_TRUNCATED_SHOWN_DAYS)).isoformat()
        if isinstance(earlier, list):
            truncated = sorted(
                {*truncated, *(d for d in earlier if isinstance(d, str) and d >= shown_from)}
            )
        if truncated:
            logger.warning(
                "CDR sync for PBX %s imported only the first %d calls of %s",
                pbx_id,
                CDR_MAX_RECORDS_PER_DAY,
                ", ".join(truncated),
            )
            if status == "ok":
                status = "partial"
                error = (
                    f"More than {CDR_MAX_RECORDS_PER_DAY} calls on {', '.join(truncated)}: "
                    f"only the first {CDR_MAX_RECORDS_PER_DAY} of each were imported"
                )[:300]
        # A run that stopped before reading a day keeps the checkpoint it started from.
        # A first import that read nothing anchors it before its first day, which the
        # backfill window would otherwise move forward with the date.
        kept = max((d for d in (read_through, checkpoint) if d is not None), default=None)
        if kept is None and resume is None:
            kept = first_day - timedelta(days=1)
        await _record_cdr_state(
            session,
            pbx,
            status=status,
            imported=imported,
            error=error,
            # This run's last day read; read_through is the import's checkpoint.
            through=read_through.isoformat() if read_through else None,
            read_through=kept.isoformat() if kept else None,
            truncated_days=truncated,
        )
        await session.commit()
        return {"status": status, "pbx_id": pbx_id, "new_records": imported, "error": error}


@shared_task(
    bind=True,
    name="voip.sync_cdr",
    max_retries=3,
    default_retry_delay=120,
    soft_time_limit=540,
    time_limit=600,
)
def sync_cdr(self, pbx_id: str) -> dict:
    """Import new call detail records from one PBX (see ``_sync_cdr_for_pbx``).

    One run per PBX at a time: two overlapping runs would both read the same
    day before either stored it.
    """
    import asyncio

    from app.core.celery_app import acquire_solo_lock, release_solo_lock

    lock = f"voip.sync_cdr:{pbx_id}"
    token = acquire_solo_lock(lock, ttl_seconds=600)
    if not token:
        return {"status": "skipped", "pbx_id": pbx_id, "reason": "already_running"}
    try:
        return asyncio.run(_sync_cdr_for_pbx(pbx_id))
    finally:
        release_solo_lock(lock, token)


@shared_task(name="voip.sync_all_cdr", soft_time_limit=60, time_limit=90)
def sync_all_cdr() -> dict:
    """Beat entry: queue a CDR sync for every active FreePBX/Asterisk PBX.

    ``voip.sync_cdr`` was registered and never scheduled, so stored call history
    (the Call History page and its stats) stayed empty on every install.
    """
    import asyncio

    async def _pbx_ids() -> list[str]:
        from sqlalchemy import select

        from app.db.session import celery_session_factory
        from app.models.core import Site
        from app.modules.enablement import is_module_explicitly_disabled
        from app.modules.voip.models import PBX

        async with celery_session_factory() as session:
            rows = (
                await session.execute(
                    select(PBX.id, Site.organization_id)
                    .join(Site, PBX.site_id == Site.id)
                    .where(
                        PBX.deleted_at.is_(None),
                        PBX.is_active.is_(True),
                        PBX.pbx_type.in_(("freepbx", "asterisk")),
                        Site.alive(),
                    )
                )
            ).all()
            # An organization that switched the VoIP module off is not polled:
            # disabling a module must stop its background work, not only its UI.
            disabled = {
                org
                for org in {row[1] for row in rows}
                if await is_module_explicitly_disabled(session, org, "voip")
            }
            return [str(pbx_id) for pbx_id, org in rows if org not in disabled]

    ids = asyncio.run(_pbx_ids())
    for pbx_id in ids:
        # No queue=: routes to "default", which every tier consumes.
        sync_cdr.apply_async(args=[pbx_id], expires=840)
    return {"dispatched": len(ids)}


# =============================================================================
# Extension Sync
# =============================================================================


@shared_task(
    bind=True,
    name="voip.sync_extensions",
    max_retries=3,
    default_retry_delay=60,
)
def sync_extensions(self, pbx_id: str) -> dict:
    """
    Sync extension list from a PBX into the FreeSDN database.
    """
    import asyncio

    async def run_ext_sync():
        from app.db.session import celery_session_factory

        async with celery_session_factory() as session:
            from app.modules.voip.service import VoIPService

            service = VoIPService(session)

            try:
                pbx = await service.get_pbx(UUID(pbx_id))
            except Exception:
                return {"status": "error", "reason": f"PBX {pbx_id} not found"}

            adapter = _pbx_adapter(pbx)
            if adapter is None:
                return {"status": "skipped", "reason": f"no adapter for {pbx.pbx_type}"}

            added = updated = removed = 0
            try:
                async with adapter:
                    if hasattr(adapter, "list_extensions"):
                        remote_exts = _result_list(await adapter.list_extensions())
                        # Upsert each extension
                        db_exts, _ = await service.list_extensions(
                            pbx_id=UUID(pbx_id),
                            limit=5000,
                        )
                        db_ext_map = {e.extension_number: e for e in db_exts}

                        for ext in remote_exts:
                            ext_num = str(ext.get("extension", ext.get("number", "")))
                            if ext_num in db_ext_map:
                                updated += 1
                            else:
                                await service.create_extension(
                                    pbx_id=UUID(pbx_id),
                                    extension_number=ext_num,
                                    display_name=ext.get("name", ext_num),
                                    ext_type=ext.get("type", "sip"),
                                )
                                added += 1
            except Exception as exc:
                logger.warning("Extension sync failed for PBX %s: %s", pbx_id, exc)
                return {
                    "status": "partial",
                    "pbx_id": pbx_id,
                    "error": reply_text(f"Extension sync failed ({failure_in_words(exc)})"),
                }

            await session.commit()
            return {
                "status": "success",
                "pbx_id": pbx_id,
                "added": added,
                "updated": updated,
                "removed": removed,
            }

    return asyncio.run(run_ext_sync())


# =============================================================================
# Provisioning (uses ProvisioningService)
# =============================================================================


@shared_task(
    bind=True,
    name="voip.generate_provisioning_files",
    max_retries=2,
    default_retry_delay=30,
)
def generate_provisioning_files(
    self,
    site_id: str | None = None,
    phone_ids: list[str] | None = None,
) -> dict:
    """
    Generate XML provisioning files via ProvisioningService.

    If ``phone_ids`` is None, generates for all managed phones in the site.
    """
    import asyncio

    async def run_provision():
        from app.db.session import celery_session_factory

        async with celery_session_factory() as session:
            from app.modules.voip.provisioning import ProvisioningService

            prov = ProvisioningService(session)

            ids = [UUID(pid) for pid in phone_ids] if phone_ids else None
            sid = UUID(site_id) if site_id else None

            # As the Provision actions do: without ``open_window`` the files are written
            # without the phones' SIP passwords (E191).
            result = await prov.bulk_generate_configs(
                phone_ids=ids,
                site_id=sid,
                open_window=True,
            )
            await session.commit()
            return {
                "status": "success",
                "total": result["total"],
                "generated": result["generated"],
                "changed": result.get("changed", 0),
                "errors": result["errors"],
            }

    return asyncio.run(run_provision())


# =============================================================================
# Extension State Polling
# =============================================================================


@shared_task(name="voip.poll_extension_states")
def poll_extension_states() -> dict:
    """
    Poll extension states from all connected PBX systems.

    Run frequently (Celery beat every 30s) for live dashboard updates.
    """
    import asyncio

    async def run_poll():
        from app.db.session import celery_session_factory

        async with celery_session_factory() as session:
            from app.modules.voip.service import VoIPService

            service = VoIPService(session)
            pbx_list, total = await service.list_pbx_systems(limit=200)
            if total > len(pbx_list):
                # Don't silently drop PBXes past the cap — make it visible.
                logger.warning(
                    "poll_extension_states: %d PBX systems but only polling %d "
                    "(page cap); some will not be polled this beat",
                    total,
                    len(pbx_list),
                )

            # Bounded concurrency: poll up to N PBXes at once instead of
            # strictly sequentially, so the run finishes well inside the beat
            # interval on larger fleets. Each poll builds its own per-PBX
            # adapter (no shared socket), so concurrency is safe; the semaphore
            # just caps simultaneous connections.
            sem = asyncio.Semaphore(5)

            async def _poll_one(pbx) -> int:
                async with sem:
                    try:
                        adapter = _pbx_adapter(pbx)
                        if adapter is None:
                            return 0
                        async with adapter:
                            # The adapter has no extension-state method of its
                            # own (BaseAdapter stubs get_* to NOT_SUPPORTED);
                            # the states come from its AMI client.
                            ami = getattr(adapter, "_ami", None)
                            if ami is not None and getattr(ami, "connected", False):
                                states = await ami.get_extension_states()
                                return len(states) if states else 0
                    except Exception as exc:
                        logger.debug("Extension poll failed for PBX %s: %s", pbx.id, exc)
                    return 0

            counts = await asyncio.gather(*(_poll_one(p) for p in pbx_list))
            return {"status": "success", "polled": sum(counts)}

    return asyncio.run(run_poll())


# =============================================================================
# Phone Reboot
# =============================================================================

#: A reboot is for now: one that waited longer (no worker ran) is dropped, not sent into
#: the calls of a later hour.
PHONE_REBOOT_EXPIRES = 600


@shared_task(
    bind=True,
    name="voip.reboot_phone",
    max_retries=2,
    default_retry_delay=10,
)
def reboot_phone(
    self, phone_id: str, actor_id: str | None = None, request_id: str | None = None
) -> dict:
    """Reboot a single phone via its vendor adapter.

    Records ``phone.reboot.ok`` or ``phone.reboot.failed`` from what the phone did. The
    bulk route recorded "ok" when it had only queued this task (E206). ``request_id`` is
    this phone's place in one request: a worker that is lost after the phone took the
    command gets the message again, and the phone restarted a second time (E1335).
    """
    import asyncio

    phone_org: UUID | None = None

    async def run_reboot():
        from app.core.events import EventPriority
        from app.modules.voip.events import record_phone_action

        outcome = await reboot()
        if phone_org is None:
            return outcome  # no such phone any more: nobody to tell
        done = outcome["status"] == "success"
        await record_phone_action(
            "reboot",
            phone_id=phone_id,
            adapter_id="grandstream",
            organization_id=phone_org,
            outcome="ok" if done else "failed",
            priority=EventPriority.HIGH,
            bulk=True,
            **({} if done else {"error": outcome.get("error") or outcome.get("reason")}),
        )
        return outcome

    async def reboot() -> dict[str, Any]:
        nonlocal phone_org
        from sqlalchemy import select as _select

        from app.db.session import celery_session_factory
        from app.models.core import Site as _Site

        async with celery_session_factory() as session:
            from app.modules.voip.service import VoIPService

            service = VoIPService(session)
            try:
                phone = await service.get_phone(UUID(phone_id))
            except Exception:
                return {"status": "error", "reason": f"Phone {phone_id} not found"}

            phone_org = (
                await session.execute(
                    _select(_Site.organization_id).where(
                        _Site.id == getattr(phone, "site_id", None)
                    )
                )
            ).scalar_one_or_none()

            if not phone.ip_address:
                return {"status": "error", "reason": "Phone has no IP address"}

            creds = _phone_creds(phone)
            if creds is None:
                return {
                    "status": "error",
                    "reason": "Phone has no saved admin credentials that can be read; "
                    "save them on the phone first",
                }
            uname, pwd = creds
            adapter = _phone_adapter(phone, uname, pwd)

            try:
                from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult
                from app.core.device_slot import begin_cooldown, phone_slot_key
                from app.services.device_writes import audited_device_action

                async def _reboot() -> Any:
                    # Login and reboot are one request group, inside the
                    # phone's turn, so neither lands on a health poll.
                    async with adapter:
                        if request_id and not await begin_cooldown(
                            request_id, "phone reboot", 86400
                        ):
                            return AdapterResult.fail(
                                error="Already sent once; how it went is not known",
                                error_code="ALREADY_SENT",
                            )
                        return await adapter.reboot_phone(_phone_key(adapter, phone, pwd))

                result = await audited_device_action(
                    session,
                    action="reboot_phone",
                    target_type="device",
                    target_id=phone.id,
                    target_name=f"phone {phone.ip_address}",
                    organization_id=phone_org,
                    site_id=getattr(phone, "site_id", None),
                    actor_id=UUID(actor_id) if actor_id else None,
                    parameters={"phone_ip": phone.ip_address},
                    perform=_reboot,
                    slot_key=phone_slot_key(phone),
                )
                if getattr(result, "error_code", None) == OUTCOME_UNKNOWN:
                    return {
                        "status": "error",
                        "phone_id": phone_id,
                        "error": "It is not known whether the phone took the reboot",
                    }
                if not getattr(result, "success", False):
                    # A refusal (read-only mode, the phone said no) is no reboot: it
                    # was reported as one.
                    return {
                        "status": "error",
                        "phone_id": phone_id,
                        "error": "Reboot refused ("
                        + str(getattr(result, "error_code", None) or "failed")
                        + ")",
                    }
                return {"status": "success", "phone_id": phone_id, "adapter_result": True}
            except Exception as exc:
                logger.warning("Reboot failed for phone %s: %s", phone_id, exc)
                return {
                    "status": "error",
                    "phone_id": phone_id,
                    "error": reply_text(f"Reboot failed ({failure_in_words(exc)})"),
                }

    return asyncio.run(run_reboot())


# =============================================================================
# Network Discovery Scan
# =============================================================================


#: How long a scan probes: it is stopped after 540 s, and what it found has to be stored
#: by then. A /20 takes longer; it lost everything it had found, and read "running" for
#: good (E1500).
SCAN_PROBE_SECONDS = 420.0
#: A scan this old that still reads "running" lost its worker (hard limit: 600 s).
SCAN_ABANDONED_AFTER = timedelta(minutes=15)


async def _close_abandoned_scans() -> None:
    """Scans whose worker was stopped or restarted: nothing else ends them (E1500)."""
    from sqlalchemy import update

    from app.db.session import celery_session_factory
    from app.modules.voip.models import DiscoveryScan, ScanStatus

    now = datetime.now(UTC)
    try:
        async with celery_session_factory() as session:
            await session.execute(
                update(DiscoveryScan)
                .where(
                    DiscoveryScan.status == ScanStatus.RUNNING.value,
                    DiscoveryScan.started_at < now - SCAN_ABANDONED_AFTER,
                )
                .values(
                    status=ScanStatus.FAILED.value,
                    completed_at=now,
                    error_message="The scan was stopped before its end; start it again",
                )
                .execution_options(synchronize_session=False)
            )
            await session.commit()
    except Exception as exc:
        logger.warning("Abandoned discovery scans were not closed: %s", type(exc).__name__)


@shared_task(
    bind=True,
    name="voip.run_discovery_scan",
    max_retries=1,
    default_retry_delay=30,
    time_limit=600,  # 10 minute hard limit
    soft_time_limit=540,
)
def run_discovery_scan_task(
    self,
    scan_id: str,
    transient_creds: dict | None = None,
    try_default_credentials: bool = False,
) -> dict:
    """
    Run a network discovery scan for VoIP devices.

    Dispatched from the /discovery/scan endpoint. Updates the
    DiscoveryScan record with progress and results as they come in.

    Args:
        scan_id: UUID of the DiscoveryScan record.
        transient_creds: Optional dict with ``username`` and encrypted
            ``password``.  Passed transiently from the API — never
            persisted in the DB. Without them phones are only identified.
        try_default_credentials: the operator's explicit opt-in to also try
            the phones' factory default login.
    """
    import asyncio

    async def run_scan():
        from app.db.session import celery_session_factory

        async with celery_session_factory() as session:
            from app.modules.voip.discovery import run_discovery_scan
            from app.modules.voip.models import ScanStatus
            from app.modules.voip.service import VoIPService

            service = VoIPService(session)

            try:
                scan = await service.get_discovery_scan(UUID(scan_id))
            except Exception:
                return {"status": "error", "reason": f"Scan {scan_id} not found"}

            if scan.status == ScanStatus.CANCELLED.value:
                # Cancelled while it waited in the queue: it ran anyway (E196).
                return {"status": "cancelled", "scan_id": scan_id}

            # Mark scan as running
            scan.status = ScanStatus.RUNNING.value
            scan.started_at = datetime.now(UTC)
            scan.metadata_json = {
                **(scan.metadata_json or {}),
                "progress": {
                    "phase": "starting",
                    "percent": 0,
                    "message": "Initializing scan...",
                    "devices_found": 0,
                    "log": [],
                },
            }
            await session.commit()

            unreached: list[str] = []

            # Progress callback — writes to DB so frontend can poll
            async def on_progress(phase: str, detail: dict):
                stopped = ""
                if phase == "out_of_time":
                    stopped = str(detail["step"])
                    if "probed" in detail:
                        stopped += f" after {detail['probed']} of {detail['total']} addresses"
                    unreached.append(stopped)
                meta = scan.metadata_json or {}
                prog = meta.get("progress", {})
                log = prog.get("log", [])

                # Map phase → percent + message
                phase_map = {
                    "init": (
                        2,
                        f"Scanning {detail.get('total_hosts', 0)} hosts on {detail.get('subnet', '')}",
                    ),
                    "arp_start": (5, "ARP sweep — populating ARP table..."),
                    "arp_done": (
                        30,
                        f"ARP complete — {detail.get('found', 0)} VoIP devices found via MAC OUI",
                    ),
                    "arp_skipped": (
                        30,
                        "ARP sweep skipped: FreeSDN is not on this network, so it cannot see "
                        "MAC addresses there",
                    ),
                    "http_start": (
                        35,
                        f"HTTP probe — checking {detail.get('hosts_to_probe', 0)} hosts for phone web UIs...",
                    ),
                    "http_progress": (
                        35 + int(25 * detail.get("probed", 0) / max(detail.get("total", 1), 1)),
                        f"HTTP probing... {detail.get('probed', 0)}/{detail.get('total', 0)} hosts",
                    ),
                    "http_done": (
                        60,
                        f"HTTP complete — {detail.get('found', 0)} phone web UIs detected",
                    ),
                    "sip_start": (
                        65,
                        f"SIP OPTIONS — probing {detail.get('hosts_to_probe', 0)} endpoints...",
                    ),
                    "sip_progress": (
                        65 + int(25 * detail.get("probed", 0) / max(detail.get("total", 1), 1)),
                        f"SIP probing... {detail.get('probed', 0)}/{detail.get('total', 0)} hosts",
                    ),
                    "sip_done": (
                        90,
                        f"SIP complete — {detail.get('found', 0)} SIP devices responded",
                    ),
                    "out_of_time": (prog.get("percent", 0), f"Out of time: {stopped}"),
                    "complete": (
                        100,
                        f"Scan complete — {detail.get('total_devices', 0)} devices found in {detail.get('elapsed', 0)}s",
                    ),
                }

                percent, message = phase_map.get(phase, (prog.get("percent", 0), phase))

                # Append to log
                log.append(
                    {
                        "ts": datetime.now(UTC).isoformat(),
                        "phase": phase,
                        "message": message,
                    }
                )
                # Keep last 50 log entries
                log = log[-50:]

                # Collect live device list
                devices = detail.get("devices", prog.get("devices", []))

                prog.update(
                    {
                        "phase": phase,
                        "percent": percent,
                        "message": message,
                        "devices_found": detail.get("total_devices", prog.get("devices_found", 0)),
                        "log": log,
                        "devices": devices,
                    }
                )
                meta["progress"] = prog
                scan.metadata_json = meta
                scan.devices_found = prog["devices_found"]
                # Force SQLAlchemy to detect the JSONB mutation
                from sqlalchemy.orm.attributes import flag_modified

                flag_modified(scan, "metadata_json")
                await session.commit()

            try:
                subnet = scan.subnet  # the API names it (the site's network by default)
                if not subnet:
                    raise ValueError("discovery scan has no subnet")
                scan_type = scan.scan_type or "full"

                # Use transient credentials passed from the API (not persisted in DB)
                # Never fill in a default: a missing username or password
                # means "identify only", unless the operator opted in below.
                scan_credentials = None
                if transient_creds and isinstance(transient_creds, dict):
                    from app.core.crypto import decrypt_credential, is_encrypted

                    raw_user = transient_creds.get("username")
                    raw_pw = transient_creds.get("password")
                    if raw_pw and is_encrypted(raw_pw):
                        raw_pw = decrypt_credential(raw_pw)
                    if raw_user and raw_pw:
                        scan_credentials = {"username": raw_user, "password": raw_pw}

                discovered = await run_discovery_scan(
                    subnet=subnet,
                    scan_type=scan_type,
                    on_progress=on_progress,
                    credentials=scan_credentials,
                    try_default_credentials=bool(try_default_credentials),
                    time_limit=SCAN_PROBE_SECONDS,
                )

                # Check if scan was cancelled during execution
                await session.refresh(scan, ["status"])
                if scan.status == ScanStatus.CANCELLED.value:
                    return {"status": "cancelled", "scan_id": scan_id}

                # Upsert discovered devices into the phones table, each on its own: one
                # that cannot be stored does not take the others with it (E1500).
                new_count = 0
                updated_count = 0
                not_stored = 0
                metadata = scan.metadata_json or {}
                #: (phone id, lifecycle state, is new) of each device found. Not the rows: a
                #: later rollback empties them.
                upserted_phones: list[tuple[Any, Any, bool]] = []

                for device in discovered:
                    try:
                        phone, is_new = await service.upsert_discovered_phone(
                            ip_address=device.ip_address,
                            mac_address=device.mac_address,
                            vendor=device.vendor,
                            model=device.model,
                            firmware_version=device.firmware_version,
                            discovery_method=",".join(device.discovery_methods),
                            site_id=scan.site_id,
                            sip_registered=device.sip_registered,
                            sip_account=device.sip_account,
                            sip_registrar=device.sip_registrar,
                            authenticated=device.authenticated,
                            raw_data=device.raw_data,
                        )
                    except Exception as exc:
                        logger.warning(
                            "Discovery scan %s: the device at %s was not stored (%s)",
                            scan_id,
                            device.ip_address,
                            type(exc).__name__,
                        )
                        await session.rollback()
                        await session.refresh(scan)
                        not_stored += 1
                        upserted_phones.append((None, None, False))
                        continue
                    if is_new:
                        new_count += 1
                    else:
                        updated_count += 1
                    upserted_phones.append(
                        (phone.id, phone.lifecycle_state, is_new)
                        if phone is not None
                        else (None, None, is_new)
                    )
                notes = []
                if unreached:
                    notes.append(
                        f"Not every address was reached in time: {', '.join(unreached)}. "
                        "Scan a smaller network"
                    )
                if not_stored:
                    notes.append(f"{not_stored} device(s) could not be stored")

                # Auto-onboard if requested
                auto_onboard = metadata.get("auto_onboard", False)
                template_id = metadata.get("config_template_id")

                onboarded = onboard_failed = 0
                if auto_onboard and not template_id:
                    # The API refuses this now; a scan queued before may still ask for it.
                    notes.append(
                        "No phone was onboarded: auto-onboarding needs a configuration template"
                    )
                elif auto_onboard:
                    for phone_id, state, _is_new in upserted_phones:
                        if phone_id is None or state != "discovered":
                            continue
                        try:
                            await service.onboard_phone(
                                phone_id=phone_id,
                                config_template_id=UUID(template_id),
                            )
                            onboarded += 1
                        except Exception as exc:
                            onboard_failed += 1
                            logger.warning(
                                "Discovery scan %s: phone %s was not onboarded (%s)",
                                scan_id,
                                phone_id,
                                type(exc).__name__,
                            )
                            await session.rollback()
                            await session.refresh(scan)
                    if onboard_failed:
                        # The scan read "completed", without a word about them (E444).
                        notes.append(f"{onboard_failed} phone(s) could not be onboarded")

                # Final update
                scan.error_message = "; ".join(notes) or None
                scan.status = ScanStatus.COMPLETED.value
                scan.completed_at = datetime.now(UTC)
                scan.devices_found = new_count + updated_count
                scan.new_devices = new_count
                scan.updated_devices = updated_count
                scan.duration_seconds = (scan.completed_at - scan.started_at).total_seconds()
                # ``discovered`` and ``upserted_phones`` are built in the same
                # loop above with 1:1 correspondence, so they zip cleanly. Carry
                # the upserted phone id (+ is_new) into each result row so the
                # Discovery results dialog "View" button can navigate to it.
                scan.results = [
                    {
                        "ip": d.ip_address,
                        "mac": d.mac_address,
                        "vendor": d.vendor,
                        "model": d.model,
                        "firmware": d.firmware_version,
                        "methods": d.discovery_methods,
                        "sip_registered": d.sip_registered,
                        "sip_account": d.sip_account,
                        "sip_registrar": d.sip_registrar,
                        "authenticated": d.authenticated,
                        "phone_id": str(phone_id) if phone_id is not None else None,
                        "is_new": is_new,
                    }
                    for d, (phone_id, _state, is_new) in zip(
                        discovered, upserted_phones, strict=True
                    )
                ]
                # Final progress
                meta = scan.metadata_json or {}
                meta["progress"] = {
                    "phase": "done",
                    "percent": 100,
                    "message": f"Complete: {scan.devices_found} devices "
                    f"({new_count} new, {updated_count} updated)"
                    + (f". {scan.error_message}" if scan.error_message else ""),
                    "devices_found": scan.devices_found,
                    "onboarded": onboarded,
                    "onboard_failed": onboard_failed,
                    "log": meta.get("progress", {}).get("log", []),
                    "devices": scan.results,
                }
                scan.metadata_json = meta
                from sqlalchemy.orm.attributes import flag_modified

                flag_modified(scan, "metadata_json")
                await session.commit()

                return {
                    "status": "success",
                    "scan_id": scan_id,
                    "found": new_count + updated_count,
                    "new": new_count,
                    "updated": updated_count,
                    "onboarded": onboarded,
                    "onboard_failed": onboard_failed,
                }

            except (Exception, asyncio.CancelledError) as exc:
                # Cancelled: the task's time limit, or its worker stops.
                cut_off = isinstance(exc, asyncio.CancelledError)
                said = reply_text("The scan was stopped before its end" if cut_off else exc)
                logger.exception("Discovery scan %s failed: %s", scan_id, said)
                # The failure may be the session's own: it takes nothing more until then,
                # and the scan read "running" for good (E1500).
                await session.rollback()
                await session.refresh(scan)
                scan.status = ScanStatus.FAILED.value
                scan.completed_at = datetime.now(UTC)
                scan.error_message = said
                meta = scan.metadata_json or {}
                meta["progress"] = {
                    "phase": "error",
                    "percent": 0,
                    "message": f"Scan failed: {said}",
                    "devices_found": 0,
                    "log": meta.get("progress", {}).get("log", []),
                    "devices": [],
                }
                scan.metadata_json = meta
                scan.results = [{"error": reply_text(f"Scan failed ({type(exc).__name__})")}]
                from sqlalchemy.orm.attributes import flag_modified

                flag_modified(scan, "metadata_json")
                await session.commit()
                if cut_off:
                    raise
                return {
                    "status": "error",
                    "scan_id": scan_id,
                    "error": reply_text(f"Scan failed ({type(exc).__name__})"),
                }

    return asyncio.run(run_scan())


# =============================================================================
# Phone Health Check
# =============================================================================


#: ``_poll_phone_status`` could not read the phone.
_POLL_FAILED = object()
#: The phone answered and refused its saved login.
_POLL_LOGIN_REFUSED = object()
#: The phone's device slot or breaker turned the poll away (nothing was sent).
_POLL_SKIPPED = object()

#: Phones polled at once. Each poll is one login and one status read; the database
#: work stays serial on the task's one session, after the polls. One at a time, 300
#: phones at two seconds each outlasted the run's 300 s soft limit (baseline B37).
PHONE_POLL_CONCURRENCY = 4
#: No new poll starts once this much of the run is spent: the polls under way finish
#: and the phones left come first in the next run (least recently visited first). At
#: most this share of the run's interval, and never more than the cap, so the polls,
#: their tail and the database work stay inside the 300 s soft limit.
PHONE_POLL_BUDGET_SHARE = 0.6
PHONE_POLL_BUDGET_MAX_SECONDS = 180.0


def _phone_poll_budget() -> float:
    from app.core.config import settings

    return min(
        PHONE_POLL_BUDGET_MAX_SECONDS,
        PHONE_POLL_BUDGET_SHARE * settings.VOIP_HEALTH_INTERVAL_SECONDS,
    )


def _phone_rotation():
    from app.core.poll_rotation import PollRotation

    return PollRotation("voip-phone-health")


async def _poll_phones(candidates: list, budget: float) -> dict[int, Any]:
    """Poll ``candidates`` (phone, username, password) in order, at most
    :data:`PHONE_POLL_CONCURRENCY` at once, starting none once ``budget`` seconds are
    spent. Each phone keeps its device slot and breaker. Returns each started
    phone's answer by its index: the status, ``_POLL_FAILED``, ``_POLL_LOGIN_REFUSED`` or
    ``_POLL_SKIPPED``.

    Phones that share a device slot (one host) are one group, polled one after
    another by one worker: polled at once, the second found the slot held by the first
    and was skipped, every run."""
    from app.core.device_breaker import phone_breaker, phone_key
    from app.core.device_poll import device_poll
    from app.core.device_slot import phone_slot_key

    deadline = time.monotonic() + budget
    groups: dict[str, list[tuple[int, Any]]] = {}
    for index, candidate in enumerate(candidates):
        groups.setdefault(phone_slot_key(candidate[0]), []).append((index, candidate))
    queue = iter(list(groups.values()))
    answers: dict[int, Any] = {}

    async def _worker() -> None:
        while time.monotonic() < deadline:
            try:
                group = next(queue)
            except StopIteration:
                return
            for index, (phone, uname, pwd) in group:
                if time.monotonic() >= deadline:
                    return
                # The phone's shared breaker and device slot: a phone that does not
                # answer is not logged into every 5 minutes, and one that a discovery
                # scan or a UI read is talking to keeps its status.
                async with device_poll(
                    slot_key=phone_slot_key(phone),
                    breaker=phone_breaker,
                    breaker_key=phone_key(phone.id),
                    holder="phone health check",
                ) as turn:
                    if turn.skipped:
                        answers[index] = _POLL_SKIPPED
                        continue
                    answers[index] = await _poll_phone_status(turn, phone, uname, pwd)

    workers = min(PHONE_POLL_CONCURRENCY, len(groups))
    await asyncio.gather(*(_worker() for _ in range(workers)))
    return answers


async def _poll_phone_status(turn, phone, username: str, password: str):
    """One login and one status read, or ``_POLL_FAILED`` or ``_POLL_LOGIN_REFUSED``."""
    try:
        adapter = _phone_adapter(phone, username, password)
        async with adapter:
            return await _read_phone_status(adapter, _phone_key(adapter, phone, password))
    except GrandstreamLoginRefusedError:
        return _POLL_LOGIN_REFUSED
    except Exception as exc:
        # WARNING, not DEBUG: at DEBUG a fleet whose every poll failed produced
        # no log line at all.
        logger.warning(
            "Phone health check failed for %s (%s): %s",
            phone.id,
            phone.ip_address,
            type(exc).__name__,
        )
        turn.failed(exc)
        return _POLL_FAILED


async def _sites_with_voip_disabled(session, phones) -> set:
    """Sites whose phones are not polled: deleted ones, and those of organizations that
    explicitly switched the VoIP module off."""
    from sqlalchemy import select

    from app.models.core import Site
    from app.modules.poll_gate import orgs_with_module_disabled

    # freesdn:include-deleted -- a deleted site is looked up to leave its phones out.
    site_ids = {getattr(p, "site_id", None) for p in phones} - {None}
    if not site_ids:
        return set()
    rows = (
        await session.execute(
            select(Site.id, Site.organization_id, Site.deleted_at).where(Site.id.in_(site_ids))
        )
    ).all()
    disabled = await orgs_with_module_disabled(session, "voip", {org for _, org, _ in rows})
    return {sid for sid, org, gone in rows if gone is not None or org in disabled}


@shared_task(name="voip.health_check")
def health_check(site_id: str | None = None) -> dict:
    """
    Run a health check across all managed phones.

    Updates status, SIP registration, uptime, CPU/memory metrics.
    Should be run by Celery beat every 5 minutes.
    """
    import asyncio

    async def run_health():
        from app.db.session import celery_session_factory

        await _close_abandoned_scans()
        async with celery_session_factory() as session:
            from app.modules.voip.service import VoIPService, login_refused_lately

            service = VoIPService(session)
            # Every adopted phone: the rotation orders them all (R4).
            phones = await _adopted_phones(service, site_id, limit=None)
            # Not polled: a deleted site, an organization that switched VoIP off.
            disabled_sites = await _sites_with_voip_disabled(session, phones)

            healthy = 0
            degraded = 0
            offline = 0
            no_credentials = 0
            login_refused = 0
            skipped = 0

            candidates: list = []
            for phone in phones:
                if getattr(phone, "site_id", None) in disabled_sites:
                    continue
                if not phone.ip_address:
                    offline += 1
                    continue
                creds = _phone_creds(phone)
                if creds is None:
                    # Unknown login is not evidence the phone is down: leave its
                    # status alone instead of letting the grace gate flip it.
                    no_credentials += 1
                    continue
                if login_refused_lately(phone):
                    login_refused += 1
                    continue
                candidates.append((phone, *creds))

            # Least recently visited first: the phones a run did not reach come first
            # in the next one, whatever their names (baseline B37).
            rotation = _phone_rotation()
            candidates = await rotation.order(candidates, key=lambda c: str(c[0].id))

            # No database transaction is held while the phones answer: what was
            # read is committed here, and each phone's update is written after the
            # polls, serially on this session.
            await session.commit()
            budget = _phone_poll_budget()
            answers = await _poll_phones(candidates, budget)
            left = len(candidates) - len(answers)
            await rotation.visited(
                (candidates[i][0] for i, a in answers.items() if a is not _POLL_SKIPPED),
                key=lambda p: str(p.id),
            )
            if left:
                logger.warning(
                    "Phone health check: %d of %d phones left for the next run "
                    "(no new poll after %.0f s)",
                    left,
                    len(candidates),
                    budget,
                )

            for index in sorted(answers):
                phone = candidates[index][0]
                status_data = answers[index]
                await session.commit()
                if status_data is _POLL_SKIPPED:
                    skipped += 1
                    continue
                if status_data is _POLL_LOGIN_REFUSED:
                    login_refused += 1
                    with contextlib.suppress(Exception):
                        await _phone_refused_login(session, phone)
                    continue
                if status_data is _POLL_FAILED:
                    # Transient failure: only flip offline once past the grace
                    # gate so a single blip doesn't flap the phone row.
                    with contextlib.suppress(Exception):
                        if _should_mark_phone_offline(phone):
                            await service.update_phone(phone.id, {"status": "offline"})
                            offline += 1
                        await _bump_phone_fail_count(session, phone)
                    continue

                try:
                    update: dict = {"last_seen": datetime.now(UTC)}
                    polled = _phone_poll_fields(status_data)
                    if polled is not None:
                        update["status"] = "online"
                        if "firmware_version" in polled:
                            update["firmware_version"] = polled["firmware_version"]
                        _apply_polled_columns(phone, polled)

                        # A reachable phone that is not SIP-registered stays
                        # "online"; sip_registered=False above records the
                        # registration problem. This used to write "warning",
                        # which is not a PhoneStatus, so the phone pages counted
                        # the phone as neither online nor offline.
                        if polled.get("sip_registered") is False:
                            degraded += 1
                        else:
                            healthy += 1
                        # Reachable — clear the consecutive-failure counter and
                        # refresh last_seen (update_phone won't persist these).
                        await _reset_phone_fail_count(session, phone)
                        phone.last_seen = update["last_seen"]
                    else:
                        # Empty/non-dict response is a soft failure: respect the
                        # consecutive-failure / grace gate before flipping offline.
                        if _should_mark_phone_offline(phone):
                            update["status"] = "offline"
                            offline += 1
                        else:
                            update["status"] = phone.status
                        await _bump_phone_fail_count(session, phone)

                    await service.update_phone(phone.id, update)

                except Exception as exc:
                    logger.warning(
                        "Phone health update failed for %s: %s", phone.id, type(exc).__name__
                    )

            await session.commit()
            return {
                "status": "success",
                "total": len(phones),
                "healthy": healthy,
                "degraded": degraded,
                "offline": offline,
                "no_credentials": no_credentials,
                "login_refused": login_refused,
                "skipped": skipped,
                "left": left,
            }

    return asyncio.run(run_health())


# =============================================================================
# Firmware Compliance Check
# =============================================================================


@shared_task(name="voip.check_firmware_compliance")
def check_firmware_compliance(site_id: str | None = None) -> dict:
    """
    Check firmware compliance across the fleet.

    Compares phone firmware versions against registered firmware tracks
    and generates a compliance report. Run daily by Celery beat.
    """
    import asyncio

    async def run_check():
        from app.db.session import celery_session_factory

        async with celery_session_factory() as session:
            from app.modules.voip.service import VoIPService

            service = VoIPService(session)
            sid = UUID(site_id) if site_id else None

            report = await service.get_firmware_compliance(site_id=sid)

            total_compliant = sum(r["compliant"] for r in report)
            total_non_compliant = sum(r["non_compliant"] for r in report)

            return {
                "status": "success",
                "compliant": total_compliant,
                "non_compliant": total_non_compliant,
                "groups": len(report),
            }

    return asyncio.run(run_check())


# ═══════════════════════════════════════════════════════════════════════════
# Full PBX sync with interactive progress (canonical async-progress template)
# ═══════════════════════════════════════════════════════════════════════════
#
# Architecture:
#   API endpoint  → sync_pbx_full.delay(pbx_id)  →  returns task_id (202)
#   Celery task   → service.sync_pbx(progress_callback=_emit_progress)
#   Each stage    → publish_adapter_event("pbx.sync.progress", ...)
#                 → fans out to WebSocket subscribers
#   Frontend      → useWebSocket() filter on adapter_id == pbx:<uuid>
#                 → interactive progress bar with per-resource counts
#
# This is the reference pattern other long-running adapter operations
# should follow (Omada full controller sync, Proxmox cluster scan, etc.).


def _emit_pbx_sync_event(
    pbx_id: str,
    event_type: str,
    payload: dict,
    organization_id: str | None = None,
) -> None:
    """Publish a ``pbx.sync.*`` event from inside a Celery task.

    Celery tasks run in a different process from the API. The in-process
    ``EventBus`` only fans events to handlers registered IN THE SAME
    process — the API's WebSocket forwarder (which lives in the FastAPI
    process) only sees events that arrive over Redis pub/sub.

    The bus's ``connect()`` sets up that Redis publish, but it's not
    auto-called in Celery worker context. To avoid the lifecycle dance
    of repeatedly connecting/disconnecting a fresh asyncio loop on every
    progress tick, we publish DIRECTLY to the same Redis channel the
    API's subscriber listens on:

        channel = "freesdn:events:<category>:<org_id|system>"
        payload = JSON-serialised :meth:`Event.to_dict` (so the API's
                  subscriber decodes it back into an Event identical to
                  what the bus would have produced).

    Best-effort — any failure logs at DEBUG and the sync continues.
    The actual sync work has already succeeded by the time we emit;
    losing the WebSocket event just means the operator's progress bar
    won't tick, not that the device write failed.
    """
    import json
    import logging
    from datetime import UTC, datetime
    from uuid import uuid4

    try:
        from app.core.events import EventCategory, EventPriority

        category = EventCategory.DEVICE
        priority = EventPriority.NORMAL

        # Same payload shape the bus would build for publish_adapter_event,
        # plus pbx_id so frontend handlers can filter to a specific PBX
        # without parsing the adapter_id slug.
        full_payload = {
            **(payload or {}),
            "adapter_id": f"pbx:{pbx_id}",
            "pbx_id": pbx_id,
        }

        # ``Event.to_dict`` would JSON-serialise the datetime/enum
        # fields. We mirror that shape here without importing the
        # dataclass (avoids loading the whole bus on every emit).
        envelope = {
            "id": str(uuid4()),
            "event_type": event_type,
            "category": category.value,
            "priority": priority.value,
            "payload": full_payload,
            "timestamp": datetime.now(UTC).isoformat(),
            "organization_id": organization_id,
            "site_id": None,
            "user_id": None,
            "correlation_id": None,
            "source": f"adapter:pbx:{pbx_id}",
        }

        # Publish to the same Redis channel the API subscriber listens
        # on. The API decodes the envelope back into an Event and fans
        # it to WebSocket clients filtered by organization_id.
        from app.core.redis_client import get_sync_redis  # Sentinel-aware sync client

        r = get_sync_redis()
        try:
            org_scope = organization_id or "system"
            channel = f"freesdn:events:{category.value}:{org_scope}"
            r.publish(channel, json.dumps(envelope))
        finally:
            try:
                r.close()
            except Exception:
                pass
    except Exception:
        logging.getLogger(__name__).debug(
            "pbx.sync.%s publish skipped for pbx=%s",
            event_type,
            pbx_id,
            exc_info=True,
        )


@shared_task(
    bind=True,
    name="voip.sync_pbx_full",
    max_retries=0,  # operator-triggered; auto-retry would double-sync
    soft_time_limit=300,  # 5min soft cap; FreePBX REST hits 23 endpoints
    time_limit=360,
)
def sync_pbx_full(
    self,
    pbx_id: str,
    organization_id: str | None = None,
    actor_id: str | None = None,
) -> dict:
    """Background PBX sync with per-stage WebSocket progress events.

    Replaces the blocking ``POST /voip/pbx/{id}/sync`` path. The API
    endpoint dispatches this task and returns the Celery ``task_id``
    immediately so the browser tab never hangs. Operators see live
    progress through the ``pbx.sync.*`` event taxonomy:

        pbx.sync.started     — task picked up by worker
        pbx.sync.progress    — per-stage update with
                               ``{stage, current, total, percent, message, data}``
        pbx.sync.completed   — final summary with per-resource counts
        pbx.sync.failed      — error with adapter-level message

    All events carry ``adapter_id="pbx:<uuid>"`` so the frontend can
    filter by PBX without cross-tenant noise (organization_id is also
    set on the event itself).
    """
    import asyncio

    task_id = self.request.id

    _emit_pbx_sync_event(
        pbx_id,
        "pbx.sync.started",
        {"task_id": task_id, "actor_id": actor_id},
        organization_id,
    )

    def _on_progress(stage: str, current: int, total: int, message: str | None, data: dict) -> None:
        _emit_pbx_sync_event(
            pbx_id,
            "pbx.sync.progress",
            {
                "task_id": task_id,
                "stage": stage,
                "current": current,
                "total": total,
                "percent": int((current / total) * 100) if total else 0,
                "message": message,
                "data": data,
            },
            organization_id,
        )
        # Also write to Celery's own task state so /task-status
        # polling endpoints can read it without the event bus.
        try:
            self.update_state(
                state="PROGRESS",
                meta={
                    "stage": stage,
                    "current": current,
                    "total": total,
                    "message": message,
                    "data": data,
                },
            )
        except Exception:
            pass

    async def _run_sync():
        from app.db.session import celery_session_factory
        from app.modules.voip.service import VoIPService

        async with celery_session_factory() as session:
            service = VoIPService(session)
            if organization_id:
                service.organization_id = UUID(organization_id)
            return await service.sync_pbx(
                UUID(pbx_id),
                progress_callback=_on_progress,
            )

    try:
        result = asyncio.run(_run_sync())
        # service.sync_pbx returns a dict instead of raising on
        # adapter-layer failure (so partial success can still ship a
        # summary). Translate that into the right event so the
        # frontend doesn't show "success" for a failed sync.
        inner_status = (result or {}).get("status", "success")
        if inner_status == "failed":
            _emit_pbx_sync_event(
                pbx_id,
                "pbx.sync.failed",
                {
                    "task_id": task_id,
                    "error": (result or {}).get("message", "Sync reported failed"),
                    "errors": (result or {}).get("errors", []),
                    "partial_summary": {
                        "extensions_synced": (result or {}).get("extensions_synced", 0),
                        "ring_groups_synced": (result or {}).get("ring_groups_synced", 0),
                        "trunks_found": (result or {}).get("trunks_found", 0),
                    },
                },
                organization_id,
            )
        else:
            _emit_pbx_sync_event(
                pbx_id,
                "pbx.sync.completed",
                {"task_id": task_id, "result": result},
                organization_id,
            )
        return result
    except Exception as exc:
        err_msg = str(exc) or type(exc).__name__
        logger.error("sync_pbx_full failed for pbx=%s: %s", pbx_id, err_msg, exc_info=True)
        _emit_pbx_sync_event(
            pbx_id,
            "pbx.sync.failed",
            {"task_id": task_id, "error": reply_text(exc) or type(exc).__name__},
            organization_id,
        )
        raise
