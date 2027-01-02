# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VoIP Module Service
=================================

Business logic for VoIP management — GDMS-style fleet operations.
"""

import asyncio
import contextlib
import logging
import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import HTTPException
from sqlalchemy import Integer, Text, bindparam, case, cast, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm.attributes import set_committed_value

from app.adapters.base import OUTCOME_UNKNOWN, AdapterResult
from app.adapters.exceptions import (
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterReadOnlyError,
)
from app.adapters.freepbx.exceptions import FreePBXApiError
from app.adapters.grandstream.exceptions import GrandstreamLoginRefusedError
from app.core.crypto import decrypt_credential, encrypt_credential, is_encrypted
from app.core.device_slot import normalize_host, pbx_slot_key, phone_slot_key
from app.core.owned_async import complete_before_stop
from app.core.tls_errors import failure_in_words, failure_name
from app.core.url_secrets import reply_text
from app.modules.voip.adapter_factory import DEFAULT_FREEPBX_USERNAME, pbx_username
from app.modules.voip.schemas import (
    CHANNEL_PATTERN,
    ActiveCallResponse,
    QueueResponse,
    VoicemailBoxResponse,
)
from app.services.device_live_read import take_device_turn
from app.services.public_host import (
    ask_about_a_public_host,
    judged_hosts,
    look_up,
    tested_address,
)
from app.services.site_contents import hold_live_site

logger = logging.getLogger(__name__)


def _escape_like(value: str) -> str:
    """Escape SQL LIKE special characters to prevent pattern injection."""
    return value.replace("%", r"\%").replace("_", r"\_")


# Regex for validating AMI/SIP inputs — prevents CRLF injection. Checked with fullmatch:
# with ``match``, ``$`` also matches before a trailing newline ("1001\n" passed).
_SAFE_EXTENSION_RE = re.compile(r"^[0-9A-Za-z*#]+$")
# A number to dial may also be written internationally: +15551234567 (E201).
_SAFE_DESTINATION_RE = re.compile(r"^\+?[0-9A-Za-z*#]+$")
_SAFE_CHANNEL_RE = re.compile(CHANNEL_PATTERN)
_ALLOWED_CONTEXTS = frozenset({"from-internal", "from-internal-additional"})


def _voip_live_writes_blocked() -> bool:
    """True (default-safe) when ``ADAPTER_READ_ONLY`` refuses live phone writes.

    The phone-control operations (reboot / factory-reset / SIP-config push)
    talk to the ``GrandstreamPhoneClient`` directly rather than through the
    adapter facade, so they must enforce the same read-only contract the
    adapter's gated write methods do. An approved staged-apply window
    (``apply_context``) still permits the write; otherwise live writes are
    refused unless the operator has cleared ``ADAPTER_READ_ONLY``.
    """
    try:
        from app.adapters.apply_context import in_apply_window
        from app.core.runtime_flags import is_adapter_read_only

        if in_apply_window():
            return False
        # Honor the LIVE Settings-UI/Redis read-only override (parity with every
        # other adapter + the staging service), not just the import-time env
        # default — so an operator's emergency "freeze writes" toggle covers VoIP.
        return is_adapter_read_only()
    except Exception:
        return True


# Fields that may be updated via generic setattr loops
_PBX_MUTABLE_FIELDS = frozenset(
    {
        "name",
        "description",
        "ip_address",
        "api_port",
        "sip_port",
        "pbx_type",
        "is_active",
        # OAuth2 + TLS-ack fields landed in the same PR as the
        # ``api_client_secret_enc`` column; ``api_client_id`` is plain.
        "api_client_id",
        "tls_verify_disabled_acknowledged",
    }
)
_EXTENSION_MUTABLE_FIELDS = frozenset(
    {
        "display_name",
        "caller_id_name",
        "caller_id_number",
        "voicemail_enabled",
        "voicemail_pin",
        "is_active",
        "settings",
    }
)

_CALLER_ID_FIELDS = ("caller_id_name", "caller_id_number")


def _with_stored_caller_id(data: dict[str, Any], stored: Any) -> dict[str, Any]:
    """An extension update naming one half of the caller ID takes the other from the
    stored row: FreePBX keeps the two as one value (its Outbound CID), so the half sent
    alone would replace both."""
    given = [key for key in _CALLER_ID_FIELDS if data.get(key) is not None]
    if stored is None or len(given) != 1:
        return data
    filled = dict(data)
    for key in _CALLER_ID_FIELDS:
        if filled.get(key) is None:
            filled[key] = getattr(stored, key, None)
    return filled


def _for_the_pbx(data: dict[str, Any], stored: Any) -> dict[str, Any]:
    """An extension change as the PBX gets it: without ``settings``, FreeSDN's own copy.

    A client that sends the copy back changes nothing. One that changes an emergency
    setting in it is refused, though it would not reach the PBX: FreeSDN would show a
    value the PBX does not have (E567).
    """
    from app.adapters.freepbx.rest_client import EMERGENCY_REFUSED, names_emergency_setting

    known = getattr(stored, "settings", None) or {}
    new = {k: v for k, v in (data.get("settings") or {}).items() if v != known.get(k)}
    if names_emergency_setting(new):
        raise HTTPException(422, detail=EMERGENCY_REFUSED)
    return {key: value for key, value in data.items() if key != "settings"}


#: Why the rest of many SIP secrets was not read (E191).
SIP_SECRETS_OUT_OF_TIME = (
    "Reading the SIP passwords from the PBX took too long; try again, with fewer phones at "
    "once if there were many"
)

#: FreePBX's Outbound CID with a number of its own: ``"Name" <number>`` or ``<number>``.
_OUTBOUND_CID_RE = re.compile(r'^\s*"?([^"<>]*?)"?\s*<([^<>]*)>\s*$')


def _caller_id_parts(outbound_cid: str) -> tuple[str | None, str | None]:
    """The caller ID name and number of FreePBX's Outbound CID (one value there).

    None for a part it does not have, or that the row cannot hold: the value as FreePBX
    wrote it stays in the row's ``settings``.
    """
    found = _OUTBOUND_CID_RE.match(outbound_cid)
    name, number = found.groups() if found else ("", outbound_cid)
    number = number.strip()
    if len(name) > 100 or not re.fullmatch(r"[\d*#+]{1,20}", number):
        return None, None
    return name or None, number


def _ami_fields(row: dict[str, Any]) -> dict[str, str]:
    """An AMI message's headers by lower-case name, without those that say nothing:
    Asterisk writes ``<unknown>`` for a caller ID it does not have (lab recordings)."""
    fields = {str(key).lower(): str(value).strip() for key, value in row.items()}
    return {key: value for key, value in fields.items() if value not in ("", "<unknown>")}


def _ami_number(value: str | None) -> int:
    """A count, or a duration as seconds or as ``HH:MM:SS`` (a channel's, lab recordings)."""
    parts = (value or "0").split(":")
    if not all(part.isdecimal() for part in parts):
        return 0
    total = 0
    for part in parts:
        total = total * 60 + int(part)
    return total


def _ami_rest(row: dict[str, Any], *used: str) -> dict[str, Any]:
    """The headers no field of the reply takes, for its ``settings``."""
    left_out = {"event", "actionid", *used}
    return {key: value for key, value in row.items() if str(key).lower() not in left_out}


def _active_call_row(row: dict[str, Any]) -> dict[str, Any]:
    """AMI's ``CoreShowChannel`` as the reply's fields. Its own names reached the page,
    which showed "-" everywhere and hung up no channel (E436)."""
    ami = _ami_fields(row)
    return ActiveCallResponse(
        channel=ami.get("channel", ""),
        caller_id_name=ami.get("calleridname"),
        caller_id_num=ami.get("calleridnum"),
        connected_line_name=ami.get("connectedlinename"),
        connected_line_num=ami.get("connectedlinenum"),
        state=ami.get("channelstatedesc"),
        application=ami.get("application"),
        duration=_ami_number(ami.get("duration")),
        bridge_id=ami.get("bridgeid"),
        context=ami.get("context"),
        extension=ami.get("exten"),
    ).model_dump()


def _queue_row(row: dict[str, Any]) -> dict[str, Any]:
    """AMI's ``QueueSummary`` as the reply's fields (E437); a row of FreePBX's web page as
    it is. The summary has no completed or abandoned calls: those stay out, not 0."""
    ami = _ami_fields(row)
    if ami.get("event", "").lower() != "queuesummary" or "queue" not in ami:
        return row
    return QueueResponse(
        name=ami["queue"],
        # The members Asterisk can reach now: the summary counts no others.
        member_count=_ami_number(ami.get("loggedin")),
        callers_waiting=_ami_number(ami.get("callers")),
        holdtime=_ami_number(ami.get("holdtime")),
        talk_time=_ami_number(ami.get("talktime")),
        settings=_ami_rest(row, "queue", "loggedin", "callers", "holdtime", "talktime"),
    ).model_dump(exclude_unset=True)


def _new_voicemails(boxes: list[dict[str, Any]] | None) -> int | None:
    """The new messages of the boxes a sync read; None when none did."""
    if boxes is None:
        return None
    counts = (_voicemail_box_row(box).get("new_messages") for box in boxes)
    return sum(_ami_number(str(count or 0)) for count in counts)


def _voicemail_box_row(row: dict[str, Any]) -> dict[str, Any]:
    """AMI's ``VoicemailUserEntry`` as the reply's fields (E437). The synced cache holds
    the raw rows."""
    ami = _ami_fields(row)
    if "voicemailbox" not in ami:
        return row
    return VoicemailBoxResponse(
        mailbox=ami["voicemailbox"],
        context=ami.get("vmcontext"),
        name=ami.get("fullname"),
        email=ami.get("email"),
        new_messages=_ami_number(ami.get("newmessagecount")),
        old_messages=_ami_number(ami.get("oldmessagecount")),
        settings=_ami_rest(
            row,
            "voicemailbox",
            "vmcontext",
            "fullname",
            "email",
            "newmessagecount",
            "oldmessagecount",
        ),
    ).model_dump()


def _did_row(row: dict[str, Any]) -> dict[str, Any]:
    """An inbound route with its destination under the page's name (E443): FreePBX's API
    application has it as text for people ("Extensions:201 Desk"), its web page as it is."""
    if row.get("destination") or not row.get("destinationConnection"):
        return row
    return {**row, "destination": row["destinationConnection"]}


def _trunk_row(row: dict[str, Any]) -> dict[str, Any]:
    """A trunk without the state a sync before E438 made up from its configuration."""
    if row.get("status") in ("registered", "online"):
        return {**row, "status": "configured"}
    return row


def _whole_extension_list(adapter: Any) -> bool:
    """Whether the adapter's extension list is the PBX's whole list: FreePBX's REST or
    GraphQL answer. Without REST it falls back to AMI's SIP peers, which are not."""
    rest = getattr(adapter, "rest", None)
    return bool(getattr(rest, "api_available", False))


def _online_extension_count(states: list[Any], known: set[str]) -> int:
    """How many of the PBX's extensions FreePBX's hints call reachable.

    ``states`` are AMI ``ExtensionStatus`` events (``ExtensionStateList``). FreePBX keeps
    each extension's hint in ``ext-local``; a registered endpoint reads Idle (0), In use,
    Busy, Ringing or On hold (combinations of 1, 2, 8, 16); an unregistered one
    Unavailable (4); -1 and -2 are no hint and a removed one. The dashboard said 0 online
    whatever the PBX knew (lab, 2026-12-09: extension 7920 registered, 0 online).
    """
    online: set[str] = set()
    for event in states:
        get = getattr(event, "get", None)
        if get is None or get("Context") != "ext-local" or get("Exten") not in known:
            continue
        try:
            status = int(get("Status", "-1"))
        except ValueError:
            continue
        if status >= 0 and status != 4:
            online.add(get("Exten"))
    return len(online)


_PHONE_MUTABLE_FIELDS = frozenset(
    {
        "name",
        "description",
        "tags",
        "mac_address",
        "model",
        "firmware_version",
        "sip_account",
        "sip_registrar",
        "location",
        "notes",
        "status",
        "is_active",
    }
)
_VOICEMAIL_MUTABLE_FIELDS = frozenset(
    {
        "is_read",
        "folder",
        "is_urgent",
    }
)

# Keys to strip from PBX settings before returning to the client
_SENSITIVE_SETTINGS_KEYS = frozenset(
    {
        "api_password",
        "api_key",
        "ami_secret",
        "ami_password",
        "ari_password",
        "web_password",
    }
)

# Credential fields that must be encrypted at rest
_CREDENTIAL_FIELDS = frozenset(
    {
        "api_password",
        "api_key",
        "ami_secret",
        "ami_password",
        "ari_password",
        "web_password",
    }
)

# Fields to strip from AMI manager data before caching
_AMI_MANAGER_SENSITIVE_KEYS = frozenset(
    {
        "secret",
        "password",
        "ha1",
        "md5secret",
    }
)

# Fields to strip from any synced-cache list of dicts before persisting.
# Applied to admin_users, ami_managers, trunks (PJSIP secrets) etc.
_GENERIC_SENSITIVE_CACHE_KEYS = frozenset(
    {
        "secret",
        "password",
        "ha1",
        "md5secret",
        "ari_password",
        "web_password",
        "sip_password",
        "auth_password",
        "admin_password",
        "xml_password",
        "pjsip_password",
        "pjsip_secret",
        "authpassword",
        "register",  # a trunk's "user:secret@host" (E1506)
    }
)


def _scrub_cache_entries(items: Any) -> Any:
    """Recursively strip credential-like keys from a synced_cache value.

    Applied to every list-of-dicts and dict synced into ``pbx.settings.
    synced_cache``. Cache data is round-tripped to the UI on read, so
    plaintext credentials in here are a leak primitive. This function
    matches whatever ``redact_secrets`` would strip from a controller
    response — keeping the local cache in lock-step.
    """
    if isinstance(items, dict):
        return {
            k: ("***" if k.lower() in _GENERIC_SENSITIVE_CACHE_KEYS else _scrub_cache_entries(v))
            for k, v in items.items()
        }
    if isinstance(items, list):
        return [_scrub_cache_entries(i) for i in items]
    return items


#: Sync labels whose read answers a dict (the others answer lists).
_SYNC_DICT_LABELS = frozenset({"SIP settings", "Parking config"})


async def _sync_fetch(coro: Any, label: str) -> tuple[Any, str | None]:
    """One read of the full PBX sync: ``(data, error)``, never an exception.

    A read the adapter answered with a failure is an error of the sync too. It used
    to become an empty list with no error, so a PBX whose trunks, queues or IVRs
    could not be read (FreePBX's API application reaches none of them) synced as
    "0 trunks, 0 queues" and said nothing (lab FreePBX 17, 2026-12-07).
    """
    empty: Any = {} if label in _SYNC_DICT_LABELS else []
    try:
        result = await coro
    except Exception as exc:
        # A device's or a library's text: the sync's reply and its progress show it.
        return empty, f"{label} sync error: {reply_text(exc)}"
    if not result.success:
        return empty, f"{label}: {reply_text(result.error) or 'the read failed'}"
    return (result.data or empty), None


def _synced_cache_patch(sections: dict[str, tuple[Any, str | None]]) -> dict[str, Any]:
    """What one PBX sync writes into ``synced_cache``, merged onto what is there: each
    section it read (scrubbed), ``section_errors`` (each section whose read failed, with
    its error; ``{}`` when every one read) and ``synced_at``. A section whose read failed
    is left out, so its last good list stays. It used to become an empty list and its
    error was never stored: the page showed nothing and no reason (SORT E99)."""
    out: dict[str, Any] = {
        key: _scrub_cache_entries(data) for key, (data, error) in sections.items() if not error
    }
    out["section_errors"] = {key: error for key, (_data, error) in sections.items() if error}
    out["synced_at"] = datetime.now(UTC).isoformat()
    return out


def _synced_cache_update(
    pbx_id: UUID, synced_from: tuple[Any, Any, Any], cache_patch: dict[str, Any]
) -> Any:
    """The sync's write: ``cache_patch`` merged onto ``synced_cache`` as it is now, for a
    PBX still at the address, port and type it was read from.

    Only the cache key is written, into the settings as they are now. Writing back the
    whole settings object read when the sync began restored a password an administrator
    replaced or cleared while it ran, together with a new address (found in review of
    26.11.3). The merge keeps the last good list of a section whose read failed (E99).
    """
    from app.modules.voip.models import PBX

    cache_now = func.coalesce(PBX.settings["synced_cache"], text("'{}'::jsonb"))
    merged = cache_now.op("||")(bindparam("synced_cache_patch", cache_patch, type_=JSONB))
    return (
        update(PBX)
        .where(
            PBX.id == pbx_id,
            PBX.deleted_at.is_(None),
            PBX.ip_address == synced_from[0],
            PBX.api_port == synced_from[1],
            PBX.pbx_type == synced_from[2],
        )
        .values(
            settings=func.coalesce(PBX.settings, text("'{}'::jsonb")).op("||")(
                func.jsonb_build_object(text("'synced_cache'::text"), merged)
            )
        )
        .execution_options(synchronize_session=False)
    )


async def merge_settings(
    db: AsyncSession, row: Any, patch: dict[str, Any], *, remove: tuple[str, ...] = ()
) -> None:
    """Write only the keys of ``patch`` into a PBX's or phone's ``settings``, as they are now.

    ``row`` was often read before a slow device call. Writing back its whole settings
    object restored a login that an administrator had replaced or cleared meanwhile (SORT
    E181, E182). ``remove`` drops keys. The caller commits, before it waits for a device:
    the row is locked until then.
    """
    model = type(row)
    now: Any = case(
        (func.jsonb_typeof(model.settings) == "object", model.settings),
        else_=text("'{}'::jsonb"),
    )
    if remove:
        now = now.op("-")(cast(list(remove), ARRAY(Text)))
    merged = await db.scalar(
        update(model)
        .where(model.id == row.id)
        .values(settings=now.op("||")(bindparam("settings_patch", patch, type_=JSONB)))
        .returning(model.settings)
        .execution_options(synchronize_session=False)
    )
    if merged is not None:
        set_committed_value(row, "settings", merged)


#: In a phone's ``settings``: when it last refused its saved login (ISO, UTC).
LOGIN_REFUSED_AT = "login_refused_at"
#: How long the polls then leave the phone alone, unless a login is saved before. A phone
#: locks its admin after five refused logins, and the health check brought one every five
#: minutes: the operator was locked out as well (E1497).
LOGIN_REFUSED_PAUSE = timedelta(hours=1)
#: The saved login in a phone's ``settings``; the last two are of rows from before it was
#: encrypted.
_PHONE_LOGIN_KEYS = ("web_username", "web_password", "username", "password")


def login_refused_lately(phone: Any) -> bool:
    """Whether a poll leaves ``phone`` alone, because it refused its saved login."""
    try:
        refused = datetime.fromisoformat((phone.settings or {})[LOGIN_REFUSED_AT])
        age = datetime.now(UTC) - refused
    except (KeyError, TypeError, ValueError):
        return False
    return timedelta(0) <= age < LOGIN_REFUSED_PAUSE


async def note_refused_login(db: AsyncSession, phone: Any) -> None:
    """Record that ``phone`` refused the login in ``phone.settings``, and commit.

    Not when another login was saved while the phone was asked: that one has not been
    tried yet, and saving it is what ends the pause.
    """
    from app.modules.voip.models import Phone

    tried = [(phone.settings or {}).get(key) for key in _PHONE_LOGIN_KEYS]
    now = await db.scalar(
        select(Phone.settings)
        .where(Phone.id == phone.id, Phone.deleted_at.is_(None))
        .with_for_update()
    )
    if [(now or {}).get(key) for key in _PHONE_LOGIN_KEYS] == tried:
        await merge_settings(db, phone, {LOGIN_REFUSED_AT: datetime.now(UTC).isoformat()})
    await db.commit()


async def _phone_answer(command: Any) -> Any:
    """What the phone made of a restart or a reset, for ``_phone_action``. A command it may
    have got without answering is a result too, so that it is recorded (E1505)."""
    try:
        return {"success": bool(await command)}
    except AdapterOutcomeUnknownError as exc:
        return AdapterResult.fail(reply_text(exc), error_code=OUTCOME_UNKNOWN)


def _phone_took(result: Any, what: str) -> bool:
    """Whether the phone took the command. Raises when that is not known: the API answers
    it as such, never as done or refused."""
    if isinstance(result, AdapterResult):
        text = f"It is not known whether the phone took the {what}; look at it before a retry"
        raise VoIPError(text) from AdapterOutcomeUnknownError(result.error or text)
    return bool(result["success"])


def _call_count(channels: list[dict[str, Any]]) -> int:
    """How many calls ``channels`` are: every party of a call has a channel, and they share
    Asterisk's ``Linkedid`` (E1509: one call between two phones counted as two)."""
    calls = set()
    for number, channel in enumerate(channels):
        named = {str(key).lower(): value for key, value in channel.items()}
        calls.add(str(named.get("linkedid") or f"channel {number}"))
    return len(calls)


async def pbx_now(db: AsyncSession, pbx_id: UUID) -> datetime:
    """The time now at a PBX, by its site's time zone: its day begins and ends with that, not
    with UTC's (E1503). UTC for a site with no time zone, or with one not installed."""
    from app.models.core import Site
    from app.modules.voip.models import PBX

    zone = (
        await db.execute(
            select(Site.timezone)
            .join(PBX, PBX.site_id == Site.id)
            .where(PBX.id == pbx_id, Site.deleted_at.is_(None))
        )
    ).scalar_one_or_none()
    try:
        return datetime.now(ZoneInfo(str(zone or "UTC")))
    except (KeyError, ValueError, OSError):
        return datetime.now(UTC)


def _call_unique_id(record: dict[str, Any]) -> str | None:
    """The PBX's id of a call record, as it is stored."""
    for key in ("unique_id", "uniqueid", "linkedid"):
        if record.get(key) not in (None, ""):
            return str(record[key])[:100]
    return None


def _utc(when: datetime) -> datetime:
    """``when`` as an instant: a time without a zone is stored, and read, as UTC."""
    return when if when.tzinfo is not None else when.replace(tzinfo=UTC)


def _cdr_time(value: Any) -> datetime | None:
    """A time of a call record: a datetime, an epoch, ISO or Asterisk's calldate."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        with contextlib.suppress(Exception):
            return datetime.fromtimestamp(float(value), tz=UTC)
        return None
    text = str(value).strip()
    # epoch-as-string
    if text.isdigit():
        with contextlib.suppress(Exception):
            return datetime.fromtimestamp(int(text), tz=UTC)
    # ISO / "YYYY-MM-DD HH:MM:SS" (Asterisk calldate)
    with contextlib.suppress(Exception):
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    return None


def _call_began(record: dict[str, Any]) -> datetime | None:
    """FreePBX's ``timestamp`` (epoch) before its ``calldate``, which is the PBX's local
    time without a zone and was stored as UTC."""
    for key in ("start_time", "timestamp", "calldate", "start", "eventtime"):
        if record.get(key) not in (None, ""):
            return _cdr_time(record[key])
    return None


def _call_starts(record: dict[str, Any]) -> set[datetime]:
    """The starts the stored row of this record can have: its instant, or its calldate read
    as UTC, as it was stored before the import read the instant."""
    began = _call_began(record)
    if began is None:
        return set()
    return {_utc(began), _utc(_cdr_time(record.get("calldate")) or began)}


def stored_ones_first(
    records: list[dict[str, Any]], stored: dict[str, list[Any]]
) -> list[dict[str, Any]]:
    """``records`` of a page, first those whose call is stored at its own start: the look for a
    call that a new time zone of the PBX moved (E1824) then takes no row of another one."""

    def is_new(record: dict[str, Any]) -> bool:
        starts = _call_starts(record)
        calls = stored.get(_call_unique_id(record) or "", [])
        return not any(_utc(call.start_time) in starts for call in calls)

    return sorted(records, key=is_new)


def _encrypt_settings_credentials(settings: dict[str, Any]) -> dict[str, Any]:
    """Encrypt credential fields in a settings dict before DB persistence."""
    out = dict(settings)
    for key in _CREDENTIAL_FIELDS:
        if key in out and out[key] and not is_encrypted(str(out[key])):
            out[key] = encrypt_credential(str(out[key]))
    return out


def _decrypt_settings_credentials(settings: dict[str, Any]) -> dict[str, Any]:
    """Decrypt credential fields in a settings dict for runtime use."""
    out = dict(settings)
    for key in _CREDENTIAL_FIELDS:
        if key in out and out[key] and is_encrypted(str(out[key])):
            try:
                out[key] = decrypt_credential(str(out[key]))
            except ValueError:
                logger.warning("Failed to decrypt %s — may be plaintext", key)
    return out


def _decrypt_or_legacy(enc_value: str | None, legacy_value: str | None) -> str:
    """Resolve a credential from either the encrypted column or the legacy JSONB key.

    During the v2.6.0 to v2.7.0 migration window, existing PBX rows
    will have the credential in BOTH places: the new
    ``*_password_enc`` column (Fernet) and the legacy
    ``settings.api_password`` key. The original
    ``014_voip_secrets_encrypted`` migration (since squashed into the
    ``001_initial`` baseline) stripped the JSONB copy, but in-place
    upgrades from that era may still hit a partially-
    migrated row. We prefer the encrypted column when it's set,
    fall back to legacy plaintext otherwise.
    """
    if enc_value:
        try:
            return decrypt_credential(enc_value)
        except ValueError:
            logger.warning("Encrypted credential column failed to decrypt — falling back to legacy")
    return str(legacy_value or "")


def _sanitize_pbx_settings(settings: dict[str, Any] | None) -> dict[str, Any]:
    """Remove sensitive credential fields from settings before API response."""
    if not settings:
        return {}
    return {k: v for k, v in settings.items() if k not in _SENSITIVE_SETTINGS_KEYS}


def _validate_extension_input(value: str, label: str = "extension") -> str:
    """Validate extension/destination input against CRLF and injection."""
    if not _SAFE_EXTENSION_RE.fullmatch(value):
        raise VoIPError(f"Invalid {label}: must contain only digits, *, #")
    return value


def _validate_destination_input(value: str) -> str:
    """Validate a number to dial against CRLF and injection."""
    if not _SAFE_DESTINATION_RE.fullmatch(value):
        raise VoIPError("Invalid destination: must contain only digits, *, #, or a leading +")
    return value


async def _refuse_call_control_in_read_only(what: str) -> None:
    """Live call control is a device action: refused in read-only mode before the PBX
    is reached (decided 2026-12-12; it used to pass with force=True), on the switch as
    it is now (RO-1)."""
    from app.adapters.apply_context import refuse_live_action_now

    await refuse_live_action_now(f"FreePBX call control ({what})", adapter_id="freepbx")


_REBOOT_REFUSED = (
    "Refusing phone reboot: ADAPTER_READ_ONLY is set; set "
    "ADAPTER_READ_ONLY=false to allow live phone writes."
)


async def _voip_live_writes_blocked_now() -> bool:
    """``_voip_live_writes_blocked`` on the switch as it is now: read again first,
    Postgres included (RO-1), with the switch's lock held until the action's scope
    ends (RO-2, ``refuse_live_action_now``)."""
    from app.core.controller_reach import hold_switch_for_live_action
    from app.core.runtime_flags import refresh_adapter_read_only

    await hold_switch_for_live_action()
    await refresh_adapter_read_only()
    return _voip_live_writes_blocked()


def _validate_channel_input(value: str) -> str:
    """Validate AMI channel name."""
    if not _SAFE_CHANNEL_RE.fullmatch(value):
        raise VoIPError("Invalid channel format")
    return value


def _validate_context(value: str) -> str:
    """Validate Asterisk dial context against allowlist."""
    if value not in _ALLOWED_CONTEXTS:
        raise VoIPError(f"Invalid context: {value}")
    return value


# =============================================================================
# Exceptions
# =============================================================================


class VoIPError(Exception):
    """Base VoIP error."""

    pass


class PBXRefusedError(VoIPError):
    """The PBX answered and refused the action. The message is its own reason
    (AMI's ``Message``: "Unable to add interface: Already there"), safe to show;
    the API answers 409 with it instead of a generic gateway error."""


class PBXAmiNotConnectedError(VoIPError):
    """The action needs AMI and this PBX has no AMI connection. Its text is safe to show;
    the API answers 503 with ``ami_not_connected``. The adapter logs the failed connect."""


def _pbx_failed(what: str, result: Any) -> Exception:
    """The error for a failed adapter result: the PBX's refusal as such, read-only
    mode's as such (a 403, never a gateway error), anything else (no answer, a broken
    connection) as a gateway error."""
    from app.adapters.freepbx.adapter import AMI_REFUSED, READ_ONLY_REFUSED

    if getattr(result, "error_code", None) == READ_ONLY_REFUSED:
        return AdapterReadOnlyError(result.error or "Read-only mode is on", adapter_id="freepbx")
    if getattr(result, "error_code", None) == AMI_REFUSED:
        return PBXRefusedError(result.error or "the PBX refused it")
    return VoIPError(f"{what}: {result.error}")


class CrossTenantError(VoIPError):
    """A client-supplied FK references a row outside the caller's organization.

    Mirrors the access_control module's CrossTenantError. Endpoints map this
    to HTTP 404 (not 403) to avoid leaking the existence of foreign rows.
    """

    pass


class PhoneNotFoundError(VoIPError):
    """Phone not found."""

    def __init__(self, phone_id: UUID):
        super().__init__(f"Phone not found: {phone_id}")


class DuplicatePhoneMACError(VoIPError):
    """Another live phone already has this MAC.

    ``existing`` is that phone when it belongs to the caller's organization, so
    the API can name it; None when it does not (nothing about it is disclosed).
    """

    def __init__(self, mac: str, existing: Any | None):
        self.mac = mac
        self.existing = existing
        if existing is not None:
            detail = f"phone {existing.name!r} ({existing.id}) already has MAC {mac}"
        else:
            detail = f"MAC {mac} is already registered to another phone"
        super().__init__(detail)


class PBXNotFoundError(VoIPError):
    """PBX not found."""

    def __init__(self, pbx_id: UUID):
        super().__init__(f"PBX not found: {pbx_id}")


class VoicemailNotFoundError(VoIPError):
    """Voicemail not found."""

    def __init__(self, vm_id: UUID):
        super().__init__(f"Voicemail not found: {vm_id}")


class DiscoveryScanNotFoundError(VoIPError):
    """Discovery scan not found."""

    def __init__(self, scan_id: UUID):
        super().__init__(f"Discovery scan not found: {scan_id}")


# =============================================================================
# VoIP Service
# =============================================================================


def _refuse_stored_ciphertext(data: dict[str, Any]) -> None:
    """Refuse a credential supplied as FreeSDN's own ciphertext.

    The encryption helper keeps a value that is already encrypted, so sending a
    stored ciphertext back as the "new" password, with a new address, made
    FreeSDN decrypt it and send it there (found in review of 26.11.3). A
    credential arrives through the API as plain text, or not at all.
    """
    from app.core.crypto import is_encrypted

    supplied = [data.get(key) for key in ("api_password", "api_key", "api_client_secret")]
    supplied += [(data.get("settings") or {}).get(key) for key in _CREDENTIAL_FIELDS]
    if any(isinstance(v, str) and v and is_encrypted(v) for v in supplied):
        raise VoIPError("Enter the credential itself, not a stored value")


def _pbx_has_saved_credentials(pbx: Any) -> bool:
    settings = pbx.settings or {}
    return bool(
        any(settings.get(key) for key in _CREDENTIAL_FIELDS)
        or getattr(pbx, "api_client_secret_enc", None)
        or getattr(pbx, "ami_secret_enc", None)
        or getattr(pbx, "ari_password_enc", None)
        or getattr(pbx, "web_password_enc", None)
    )


def _moved_managed_phone(phone: Any, ip_address: str | None) -> bool:
    """True when discovery reports a phone with a recorded address somewhere else.

    Every lifecycle state: a phone still "discovered" can already hold saved
    credentials and an open provisioning window, and one in maintenance keeps
    its configuration (found in review of 26.11.3).
    """
    return bool(ip_address and phone.ip_address and phone.ip_address != ip_address)


class VoIPService:
    """Service for VoIP management — GDMS-style fleet operations."""

    def __init__(
        self,
        db: AsyncSession,
        organization_id: UUID | None = None,
        accessible_site_ids: set[UUID] | None = None,
    ):
        self.db = db
        self.organization_id = organization_id
        # when set (site-limited caller), phone reads/lists are
        # further restricted to these sites. None = no per-site restriction.
        self.accessible_site_ids = accessible_site_ids

    #: Set by a route that only lists, shows, moves or deletes a record and never contacts
    #: the PBX or phone. A caller who is not limited to sites then also reaches those on a
    #: deleted site: they were on no page, so nobody could remove them (E645).
    record_only = False

    def _sites_for_org(self):
        """Subquery of site IDs for the current organization.

        when the caller is site-limited
        (``accessible_site_ids`` set), the subquery is further narrowed to
        the granted sites. Because nearly every site-scoped VoIP query
        (``_pbx_ids_for_org``, ``get_pbx``, ``list_pbx_systems``, the
        ``_assert_*_in_org`` FK guards, bulk reboot, PBX enterprise reads)
        flows through this subquery, this single intersection enforces the
        per-user site grant across the whole module. It is a no-op for
        super_admin / org_admin (``accessible_site_ids`` is ``None``).
        """
        from app.models.core import Site

        query = select(Site.id).where(Site.organization_id == self.organization_id)
        if self.accessible_site_ids is not None or not self.record_only:
            query = query.where(Site.deleted_at.is_(None))
        if self.accessible_site_ids is not None:
            query = query.where(Site.id.in_(self.accessible_site_ids))
        return query.subquery()

    def _require_org(self) -> None:
        """Raise if no organization context."""
        if not self.organization_id:
            raise ValueError("Organization context required for this operation")

    async def _audit_device_mutation(
        self,
        *,
        action: Any,
        site_id: UUID | None,
        resource_id: UUID | None = None,
        resource_name: str | None = None,
        extra_metadata: dict[str, Any] | None = None,
        status: str = "success",
    ) -> None:
        """Write a durable audit-log record for a live VoIP device mutation.

        ``site_id``: the phone's or PBX's, or the Logs page leaves the record out once a
        site is chosen (E1210).

        These device-control operations (extension/ring-group delete, phone
        reboot / factory-reset / SIP push) talk to the vendor adapter directly
        rather than through ``AdapterStagingService``, so the staged-write
        audit trail never sees them. Persist an ``AuditLogRecord`` here so the
        mutation is non-repudiable. Actor / org / IP are pulled from the
        request context automatically by ``AuditService.log``. Best-effort:
        an audit failure must never mask or roll back the operation result, so
        it is swallowed (the real write already happened on the device).
        """
        try:
            from app.services.audit import AuditService, ResourceType

            await AuditService(self.db).log(
                action=action,
                resource_type=ResourceType.DEVICE,
                resource_id=resource_id,
                resource_name=resource_name,
                organization_id=self.organization_id,
                site_id=site_id,
                status=status,
                tags=["voip", "device-mutation"],
                extra_metadata=extra_metadata or {},
            )
            await self.db.commit()
        except Exception as exc:  # noqa: BLE001 - audit must not break the op
            logger.warning("Failed to write VoIP device-mutation audit record: %s", exc)
            with contextlib.suppress(Exception):
                await self.db.rollback()

    async def _phone_action(
        self, phone: Any, *, action: str, perform: Any, refusal: str | None = None
    ) -> Any:
        """A phone action (reboot, factory reset), audited once the phone accepts it.

        ``perform`` returns ``{"success": bool}``. It runs in the phone's turn
        (``app/core/device_slot.py``), so the login and the command never land
        on a health poll in progress. ``refusal``: refused with it when live phone
        writes are blocked as the turn is taken (RO-1 the check before the
        wait for the turn was the only one).
        """

        async def _still_writable() -> None:
            if refusal is not None and _voip_live_writes_blocked():
                raise VoIPError(refusal)

        from app.core.device_slot import phone_slot_key
        from app.services.device_writes import audited_device_action, device_scope, request_actor_id

        scope = await device_scope(self.db, phone)
        return await audited_device_action(
            self.db,
            action=action,
            target_type="device",
            target_id=phone.id,
            target_name=f"phone {phone.ip_address}",
            organization_id=scope.organization_id,
            site_id=scope.site_id,
            actor_id=request_actor_id(),
            parameters={"phone_ip": phone.ip_address},
            perform=perform,
            slot_key=phone_slot_key(phone),
            recheck=_still_writable,
        )

    async def _pbx_write(
        self,
        pbx_id: UUID,
        *,
        feature: str,
        operation: str,
        target_id: str,
        payload: dict[str, Any],
        perform: Any,
    ) -> tuple[Any, Any]:
        """A PBX configuration write, staged and applied in this request.

        Was ``_with_adapter``: connect, write, and only the request knew. Now the
        PBX is looked up (organization-scoped) first; read-only mode refuses the
        write before the PBX is contacted; the write runs in the PBX's turn and
        is recorded as a ``direct.<feature>`` ledger row (secrets masked). A
        failure is a ``VoIPError``, as before. ``perform(adapter)`` makes the
        call; the PBX row and the adapter's result are returned.
        """
        from app.adapters.apply_context import device_took_a_write
        from app.core.device_slot import host_slot_key
        from app.services.adapter_freepbx_base import failed_change, waits_for_a_reload
        from app.services.device_writes import device_scope, request_actor_id, write_through_staging

        pbx = await self.get_pbx(pbx_id)
        if pbx.pbx_type not in ("freepbx", "asterisk"):
            raise VoIPError(f"Adapter not available for PBX type: {pbx.pbx_type}")
        scope = await device_scope(self.db, pbx)
        to_reload = False

        async def _on_pbx() -> Any:
            nonlocal to_reload
            adapter = self._adapter_from_pbx(pbx)
            adapter.needs_ari = False
            try:
                await adapter.connect()
                result = await perform(adapter)
                to_reload = waits_for_a_reload(result)
                if not result.success and device_took_a_write():
                    raise failed_change(result)  # its reason reaches the record and the operator
                return result
            finally:
                with contextlib.suppress(Exception):
                    await adapter.disconnect()

        try:
            result = await write_through_staging(
                self.db,
                organization_id=scope.organization_id,
                controller_id=None,
                site_id=scope.site_id,
                feature=feature,
                operation=operation,
                target_id=target_id,
                payload={"pbx_id": str(pbx.id), **payload},
                perform=_on_pbx,
                force=True,
                actor_id=request_actor_id(),
                return_failed_result=True,
                slot_key=host_slot_key(pbx.ip_address, fallback=f"pbx:{pbx.id}"),
            )
        except HTTPException:
            # Read-only mode, device busy: refused before the PBX was contacted. Or the PBX
            # took a write and the change failed after it.
            if to_reload:
                try:
                    await self.set_needs_reload(pbx.id, True)
                except Exception:  # noqa: BLE001 - why the change failed is worth more
                    logger.warning("PBX %s could not be marked for a reload", pbx_id, exc_info=True)
            raise
        except Exception as exc:
            err_msg = str(exc) or type(exc).__name__
            logger.error("PBX %s %s failed: %s", pbx.name, feature, err_msg)
            raise VoIPError(f"{feature} {operation} failed: {err_msg}") from exc
        pbx.last_seen = datetime.now(UTC)
        if result.success:
            # In FreePBX's database, but not on the running Asterisk until a reload: show
            # "Apply Config", as after a staged change (``refresh_after_apply``, E184).
            await self.set_needs_reload(pbx.id, True)
        return pbx, result

    def _pbx_ids_for_org(self):
        """Subquery of PBX IDs belonging to the current organization's sites."""
        from app.modules.voip.models import PBX

        return (
            select(PBX.id)
            .where(
                PBX.site_id.in_(select(self._sites_for_org().c.id)),
                PBX.deleted_at.is_(None),
            )
            .subquery()
        )

    def _pbx_ids_for_site(self, site_id: UUID):
        """Subquery of PBX IDs at the given site.

        Used to scope PBX-child lists (extensions, ring_groups,
        call_logs, voicemails) by site even though those tables
        only carry pbx_id, not site_id directly.

        Layered query: callers should AND this subquery into any
        ``pbx_id IN (...)`` predicate, so multiple filters stack
        correctly. ``deleted_at IS NULL`` keeps soft-deleted PBXes
        out of the scope.
        """
        from app.modules.voip.models import PBX

        return (
            select(PBX.id)
            .where(
                PBX.site_id == site_id,
                PBX.deleted_at.is_(None),
            )
            .subquery()
        )

    # -------------------------------------------------------------------------
    # Cross-tenant FK guards
    #
    # PhoneCreate / PhoneOnboardRequest carry client-supplied site_id, pbx_id,
    # extension_id and config_template_id. FK constraints only validate row
    # EXISTENCE, not organization ownership, so without these guards a
    # site_admin in org A could bind a phone to org B's site/PBX/extension/
    # template (cross-tenant write + reference injection). These mirror the
    # access_control module's _assert_*_in_org helpers.
    # -------------------------------------------------------------------------

    async def _assert_site_in_org(self, site_id: UUID) -> None:
        """Reject a site_id outside the caller's org OR per-user site grant.

        the previous implementation checked only
        ``Site.organization_id`` and ignored ``accessible_site_ids``, so a
        site-limited operator (``site_admin`` with ``voip.manage_phones``)
        could place a phone into a SIBLING site of the same org by supplying
        its ``site_id``. The sibling FK guards (``_assert_pbx_in_org`` /
        ``_assert_extension_in_org`` / ``_assert_config_template_in_org``)
        already route through ``_sites_for_org()`` which intersects the grant;
        only this one bypassed it. Resolve the site through the same
        grant-aware subquery so the membership check covers both org AND the
        per-user grant. No-op for super_admin / org_admin
        (``accessible_site_ids`` is ``None``).
        """
        if not self.organization_id:
            return

        # ONE subquery, reused. Two calls would be two FROM entities and a
        # cartesian product -- one row per accessible site, which blows up
        # scalar_one_or_none() as soon as the org has more than one site.
        sites = self._sites_for_org()
        result = await self.db.execute(select(sites.c.id).where(sites.c.id == site_id).limit(1))
        if result.scalar() is None:
            raise CrossTenantError(f"site_id {site_id} is not in your organization")

    async def _assert_pbx_in_org(self, pbx_id: UUID) -> None:
        """Reject a pbx_id whose site is outside the caller's org."""
        if not self.organization_id:
            return
        from app.modules.voip.models import PBX

        result = await self.db.execute(
            select(PBX.id).where(
                PBX.id == pbx_id,
                PBX.deleted_at.is_(None),
                PBX.site_id.in_(select(self._sites_for_org().c.id)),
            )
        )
        if result.scalar_one_or_none() is None:
            raise CrossTenantError(f"pbx_id {pbx_id} is not in your organization")

    async def _assert_extension_in_org(self, extension_id: UUID) -> None:
        """Reject an extension_id whose PBX/site is outside the caller's org."""
        if not self.organization_id:
            return
        from app.modules.voip.models import Extension

        result = await self.db.execute(
            select(Extension.id).where(
                Extension.id == extension_id,
                Extension.deleted_at.is_(None),
                Extension.pbx_id.in_(select(self._pbx_ids_for_org().c.id)),
            )
        )
        if result.scalar_one_or_none() is None:
            raise CrossTenantError(f"extension_id {extension_id} is not in your organization")

    async def _assert_config_template_in_org(self, config_template_id: UUID) -> None:
        """Reject a config_template_id whose site is outside the caller's org."""
        if not self.organization_id:
            return
        from app.modules.voip.models import ConfigTemplate

        result = await self.db.execute(
            select(ConfigTemplate.id).where(
                ConfigTemplate.id == config_template_id,
                ConfigTemplate.deleted_at.is_(None),
                ConfigTemplate.site_id.in_(select(self._sites_for_org().c.id)),
            )
        )
        if result.scalar_one_or_none() is None:
            raise CrossTenantError(
                f"config_template_id {config_template_id} is not in your organization"
            )

    async def _assert_phone_fks_in_org(self, data: dict[str, Any]) -> None:
        """Validate every tenant-scoped FK present in a phone create/onboard payload.

        Also refuses a site the caller holds only a read-only grant on, for the
        phone's site and for the site whose template it would use: provisioning
        renders that template's credentials into the phone's config (found in
        review of 26.11.3).
        """
        from app.core.site_access import assert_site_write_for_request

        if data.get("site_id") is not None:
            await self._assert_site_in_org(data["site_id"])
            assert_site_write_for_request(data["site_id"])
        if data.get("pbx_id") is not None:
            await self._assert_pbx_in_org(data["pbx_id"])
        if data.get("extension_id") is not None:
            await self._assert_extension_in_org(data["extension_id"])
        if data.get("config_template_id") is not None:
            await self._assert_config_template_in_org(data["config_template_id"])
            from app.modules.voip.models import ConfigTemplate

            template_site = await self.db.scalar(
                select(ConfigTemplate.site_id).where(
                    ConfigTemplate.id == data["config_template_id"],
                    ConfigTemplate.deleted_at.is_(None),
                )
            )
            assert_site_write_for_request(template_site)

    # -------------------------------------------------------------------------
    # Phone Management
    # -------------------------------------------------------------------------

    async def list_phones(
        self,
        site_id: UUID | None = None,
        pbx_id: UUID | None = None,
        status: str | None = None,
        lifecycle_state: str | None = None,
        vendor: str | None = None,
        config_template_id: UUID | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Any], int]:
        """List phones with optional filters. Returns (items, total_count)."""
        from app.modules.voip.models import Phone

        base = select(Phone).where(Phone.deleted_at.is_(None))

        # Organization isolation
        if self.organization_id:
            base = base.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        # per-user site grant for list.
        if self.accessible_site_ids is not None:
            base = base.where(Phone.site_id.in_(self.accessible_site_ids))

        if site_id:
            base = base.where(Phone.site_id == site_id)
        if pbx_id:
            base = base.where(Phone.pbx_id == pbx_id)
        if status:
            base = base.where(Phone.status == status)
        if lifecycle_state:
            base = base.where(Phone.lifecycle_state == lifecycle_state)
        if vendor:
            base = base.where(Phone.vendor == vendor)
        if config_template_id:
            base = base.where(Phone.config_template_id == config_template_id)
        if search:
            pattern = f"%{_escape_like(search)}%"
            base = base.where(
                or_(
                    Phone.name.ilike(pattern, escape="\\"),
                    Phone.ip_address.ilike(pattern, escape="\\"),
                    Phone.mac_address.ilike(pattern, escape="\\"),
                    Phone.model.ilike(pattern, escape="\\"),
                    Phone.location.ilike(pattern, escape="\\"),
                )
            )

        # Total count (without limit/offset)
        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        # By name, then id: phones of one name keep one order, so a read in pages
        # neither skips nor repeats one (R4).
        query = base.order_by(Phone.name, Phone.id).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def get_phone_for_delete(self, phone_id: UUID) -> Any:
        """The phone, for removing it: a ``write`` site grant may not delete."""
        from app.core.site_access import assert_site_write_for_request

        phone = await self.get_phone(phone_id)
        assert_site_write_for_request(phone.site_id, "device:delete")
        return phone

    async def get_phone_for_write(self, phone_id: UUID) -> Any:
        """The phone, for a call that changes it or the device itself.

        ``get_phone`` only asks whether the caller may SEE the phone's site, so
        a read-only site grant still let its holder reboot, factory-reset,
        push SIP to, decommission, put in maintenance or delete a phone (found
        in review of 26.11.3). Every phone-changing method loads it here.
        """
        from app.core.site_access import assert_site_write_for_request

        phone = await self.get_phone(phone_id)
        assert_site_write_for_request(phone.site_id)
        return phone

    async def get_phone(self, phone_id: UUID) -> Any:
        """Get a phone by ID."""
        from app.modules.voip.models import Phone

        query = select(Phone).where(
            Phone.id == phone_id,
            Phone.deleted_at.is_(None),
        )

        # Organization isolation
        if self.organization_id:
            query = query.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        # per-user site grant (covers all phone get/action routes).
        if self.accessible_site_ids is not None:
            query = query.where(Phone.site_id.in_(self.accessible_site_ids))

        result = await self.db.execute(query)
        phone = result.scalar_one_or_none()

        if not phone:
            raise PhoneNotFoundError(phone_id)

        return phone

    async def get_phone_by_mac(self, mac_address: str) -> Any | None:
        """Get a phone by MAC address (returns None if not found)."""
        from app.modules.voip.models import Phone

        normalized = mac_address.replace("-", "").replace(".", "").lower()
        colon_mac = ":".join(normalized[i : i + 2] for i in range(0, 12, 2))

        query = select(Phone).where(
            Phone.mac_address == colon_mac,
            Phone.deleted_at.is_(None),
        )

        # Organization isolation
        if self.organization_id:
            query = query.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))

        # Two phones may hold one MAC (``mac_review``): the one seen last (E1502).
        query = query.order_by(Phone.last_seen.desc().nulls_last(), Phone.id).limit(1)
        result = await self.db.execute(query)
        return result.scalar_one_or_none()

    async def create_phone(self, data: dict[str, Any]) -> Any:
        """Create a new phone."""
        from app.modules.voip.models import Phone

        # every client-supplied FK must belong to the caller's org.
        await self._assert_phone_fks_in_org(data)

        if data.get("mac_address"):
            data = {**data, "mac_address": await self._claim_mac(data["mac_address"])}

        if isinstance(data.get("settings"), dict):
            # Phone reads show a placeholder for each P-value credential; a
            # phone created from one stores nothing there, never the stars.
            from app.modules.voip.setting_secrets import restore_redacted

            data = {**data, "settings": restore_redacted(data["settings"], None)}
        await hold_live_site(self.db, data.get("site_id"))
        phone = Phone(**data)
        self.db.add(phone)
        await self.db.commit()
        await self.db.refresh(phone)

        return phone

    async def update_phone(self, phone_id: UUID, data: dict[str, Any]) -> Any:
        """Update a phone."""
        phone = await self.get_phone_for_write(phone_id)

        if data.get("mac_address"):
            from app.modules.voip.provisioning_auth import normalize_mac

            mac = normalize_mac(data["mac_address"]) or data["mac_address"]
            if mac != phone.mac_address:  # re-sending its own MAC is not a claim
                mac = await self._claim_mac(mac, exclude_id=phone.id)
                await self._release_mac_pair(phone)
            data = {**data, "mac_address": mac}

        for key, value in data.items():
            if key in _PHONE_MUTABLE_FIELDS and hasattr(phone, key):
                setattr(phone, key, value)

        await self.db.commit()
        await self.db.refresh(phone)

        return phone

    async def _claim_mac(self, raw: str, *, exclude_id: UUID | None = None) -> str:
        """Canonicalise ``raw`` and refuse it if another live phone holds it.

        Checked across every organization, like the unique index and the
        unauthenticated provisioning lookup, which resolves a phone by MAC alone;
        the other phone is named only when it is in the caller's organization.
        """
        from app.modules.voip.provisioning_auth import live_phones_with_mac, normalize_mac

        mac = normalize_mac(raw) or raw
        others = await live_phones_with_mac(self.db, mac, exclude_id=exclude_id, limit=1)
        if others:
            existing = others[0]
            if self.organization_id is not None:
                from app.models.core import Site

                # freesdn:include-deleted -- the other phone is live and holds
                # the MAC even when its site was soft-deleted; its organization
                # only decides whether the error may name it.
                org = await self.db.scalar(
                    select(Site.organization_id).where(Site.id == existing.site_id)
                )
                if org != self.organization_id:
                    existing = None
            raise DuplicatePhoneMACError(mac, existing)
        return mac

    async def save_phone_credentials(
        self, phone_id: UUID, username: str, password: str, *, commit: bool = True
    ) -> Any:
        """Save login credentials to a phone's settings JSONB field (encrypted).

        ``commit=False`` leaves the change to the caller's commit, so a login
        and the address it belongs to are saved together or not at all.
        """
        phone = await self.get_phone_for_write(phone_id)
        await merge_settings(
            self.db,
            phone,
            {"web_username": username, "web_password": encrypt_credential(password)},
            remove=(LOGIN_REFUSED_AT,),
        )
        if commit:
            await self.db.commit()
            await self.db.refresh(phone)
        return phone

    async def delete_phone(self, phone_id: UUID) -> bool:
        """Soft delete a phone."""
        phone = await self.get_phone_for_delete(phone_id)
        await self._release_mac_pair(phone)
        phone.deleted_at = datetime.now(UTC)
        await self.db.commit()
        return True

    async def _release_mac_pair(self, phone: Any) -> None:
        """``phone`` is leaving its MAC (deleted, or given another): settle the flags.

        Deleting or re-addressing one of a pair flagged by migration 032 resolves
        it, so the phone loses its flag and a sole remaining twin loses its own;
        the API stops reporting them and the twin can be provisioned again.
        """
        from app.modules.voip.models import MAC_REVIEW_DUPLICATE
        from app.modules.voip.provisioning_auth import live_phones_with_mac

        phone.mac_review = None
        if not phone.mac_address:
            return
        twins = await live_phones_with_mac(self.db, phone.mac_address, exclude_id=phone.id, limit=2)
        if len(twins) == 1 and twins[0].mac_review == MAC_REVIEW_DUPLICATE:
            twins[0].mac_review = None

    async def get_phone_stats(self, site_id: UUID | None = None) -> dict[str, int]:
        """Get phone statistics."""
        from app.modules.voip.models import Phone, PhoneStatus

        query = select(Phone.status, func.count(Phone.id)).where(Phone.deleted_at.is_(None))

        # Organization isolation
        if self.organization_id:
            query = query.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            query = query.where(Phone.site_id == site_id)

        query = query.group_by(Phone.status)

        result = await self.db.execute(query)
        stats = dict(result.all())

        return {
            "total": sum(stats.values()),
            "online": stats.get(PhoneStatus.ONLINE.value, 0),
            "offline": stats.get(PhoneStatus.OFFLINE.value, 0),
            "in_call": stats.get(PhoneStatus.IN_CALL.value, 0),
        }

    # -------------------------------------------------------------------------
    # Fleet Dashboard (GDMS-style)
    # -------------------------------------------------------------------------

    async def get_fleet_dashboard(self, site_id: UUID | None = None) -> dict[str, Any]:
        """Get comprehensive fleet dashboard metrics.

        Uses consolidated queries to minimize database round-trips.
        """
        from app.modules.voip.models import (
            Phone,
            PhoneStatus,
            ProvisionStatus,
        )

        base_filter = [Phone.deleted_at.is_(None)]

        # Organization isolation
        if self.organization_id:
            base_filter.append(Phone.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            base_filter.append(Phone.site_id == site_id)

        # ── Single-pass aggregation: status, SIP, recent, pending ──
        cutoff = datetime.now(UTC) - timedelta(hours=24)
        agg_q = select(
            func.count(Phone.id).label("total"),
            func.count(Phone.id).filter(Phone.sip_registered.is_(True)).label("sip_reg"),
            func.count(Phone.id).filter(Phone.sip_registered.is_(False)).label("sip_unreg"),
            func.count(Phone.id).filter(Phone.discovered_at >= cutoff).label("recent"),
            func.count(Phone.id)
            .filter(
                Phone.provision_status.in_(
                    [
                        ProvisionStatus.PENDING.value,
                        ProvisionStatus.STALE.value,
                    ]
                )
            )
            .label("pending"),
        ).where(*base_filter)
        agg_result = await self.db.execute(agg_q)
        agg = agg_result.one()

        # ── Breakdown queries (3 round-trips instead of 5) ──
        status_q = (
            select(Phone.status, func.count(Phone.id)).where(*base_filter).group_by(Phone.status)
        )
        lifecycle_q = (
            select(Phone.lifecycle_state, func.count(Phone.id))
            .where(*base_filter)
            .group_by(Phone.lifecycle_state)
        )
        vendor_q = (
            select(Phone.vendor, func.count(Phone.id))
            .where(*base_filter, Phone.vendor.isnot(None))
            .group_by(Phone.vendor)
        )
        model_q = (
            select(Phone.model, func.count(Phone.id))
            .where(*base_filter, Phone.model.isnot(None))
            .group_by(Phone.model)
        )
        fw_q = (
            select(Phone.firmware_version, func.count(Phone.id))
            .where(*base_filter, Phone.firmware_version.isnot(None))
            .group_by(Phone.firmware_version)
        )

        status_result = await self.db.execute(status_q)
        status_counts = dict(status_result.all())
        lifecycle_result = await self.db.execute(lifecycle_q)
        lifecycle_counts = dict(lifecycle_result.all())
        vendor_result = await self.db.execute(vendor_q)
        vendor_counts = dict(vendor_result.all())
        model_result = await self.db.execute(model_q)
        model_counts = dict(model_result.all())
        fw_result = await self.db.execute(fw_q)
        fw_counts = dict(fw_result.all())

        return {
            "total_phones": agg.total,
            "online": status_counts.get(PhoneStatus.ONLINE.value, 0),
            "offline": status_counts.get(PhoneStatus.OFFLINE.value, 0),
            "in_call": status_counts.get(PhoneStatus.IN_CALL.value, 0),
            "by_lifecycle": lifecycle_counts,
            "by_vendor": vendor_counts,
            "by_model": model_counts,
            "by_firmware": fw_counts,
            "sip_registered": agg.sip_reg,
            "sip_unregistered": agg.sip_unreg,
            "recently_discovered": agg.recent,
            "pending_provision": agg.pending,
        }

    # -------------------------------------------------------------------------
    # Device Lifecycle Management (GDMS-style)
    # -------------------------------------------------------------------------

    async def onboard_phone(
        self,
        phone_id: UUID,
        name: str | None = None,
        pbx_id: UUID | None = None,
        extension_id: UUID | None = None,
        config_template_id: UUID | None = None,
        location: str | None = None,
        tags: list[str] | None = None,
    ) -> Any:
        """
        Onboard a discovered phone into managed state.

        Transitions lifecycle: discovered → onboarding → managed.
        Optionally assigns PBX, extension, config template.
        """
        from app.modules.voip.models import PhoneLifecycleState, ProvisionStatus

        phone = await self.get_phone_for_write(phone_id)

        if phone.lifecycle_state not in (
            PhoneLifecycleState.DISCOVERED.value,
            PhoneLifecycleState.DECOMMISSIONED.value,
        ):
            raise VoIPError(
                f"Phone {phone_id} cannot be onboarded from state '{phone.lifecycle_state}'"
            )

        # get_phone() already org-scopes the target phone, but the
        # PBX / extension / config-template being assigned are client-supplied
        # and must also belong to the caller's org (reference injection guard).
        await self._assert_phone_fks_in_org(
            {
                "site_id": phone.site_id,  # onboarding changes the phone: needs write
                "pbx_id": pbx_id,
                "extension_id": extension_id,
                "config_template_id": config_template_id,
            }
        )

        # Update fields
        phone.lifecycle_state = PhoneLifecycleState.ONBOARDING.value
        phone.onboarded_at = datetime.now(UTC)

        if name:
            phone.name = name
        if pbx_id:
            phone.pbx_id = pbx_id
        if extension_id:
            phone.extension_id = extension_id
        if config_template_id:
            phone.config_template_id = config_template_id
        if location:
            phone.location = location
        if tags is not None:
            phone.tags = tags

        phone.provision_status = ProvisionStatus.PENDING.value

        await self.db.commit()
        await self.db.refresh(phone)

        logger.info(
            "Onboarded phone %s (%s) — lifecycle → onboarding",
            phone.mac_address,
            phone.name,
        )
        return phone

    async def _grandstream_client_for_phone(self, phone: Any) -> Any:
        """Build a connected GrandstreamPhoneClient for the given phone.

        Centralises the credential lookup + ack-plaintext logic so
        reboot / factory_reset / live_status / push_sip_config all
        share the same connect path.

        Credentials are stored by ``save_phone_credentials`` into
        ``settings.web_password`` (Fernet-encrypted) — NOT in the
        ``admin_password_enc`` column (that column exists for an
        older Add-Phone form path). Look in the right place.
        """
        from app.adapters.grandstream.client import GrandstreamPhoneClient
        from app.core.crypto import decrypt_credential, is_encrypted

        if not phone.ip_address:
            raise VoIPError(f"Phone {phone.id} has no IP address")

        settings = phone.settings or {}
        enc_pw = settings.get("web_password")
        if not enc_pw:
            raise VoIPError(
                "Phone has no saved admin credentials — open the "
                "phone detail page and run Test Phone Connection "
                "with 'Save credentials' enabled first"
            )
        try:
            admin_pw = decrypt_credential(enc_pw) if is_encrypted(enc_pw) else enc_pw
        except ValueError as exc:
            raise VoIPError(
                "The phone's saved admin credentials cannot be read (the encryption key "
                "may have changed); save them on the phone again"
            ) from exc

        # A page's live read waits briefly for the phone's turn, or is answered
        # with its last response (app/services/device_live_read.py).
        await take_device_turn(phone_slot_key(phone))
        return GrandstreamPhoneClient(
            host=phone.ip_address,
            username=settings.get("web_username", "admin"),
            password=admin_pw,
            use_ssl=phone.use_ssl,
            acknowledge_plaintext=phone.acknowledge_plaintext,
        )

    @staticmethod
    async def refuse_reboot_in_read_only() -> None:
        """Raise :class:`VoIPError` while FreeSDN is read-only: for one phone, and for a
        list of them before any is queued (E1526)."""
        if await _voip_live_writes_blocked_now():
            raise VoIPError(_REBOOT_REFUSED)

    async def reboot_phone(self, phone_id: UUID) -> dict[str, Any]:
        """Send a reboot command to the phone via the vendor adapter.

        The phone drops its HTTP socket as part of the reboot, so the
        adapter treats a mid-response disconnect as success. The phone
        record's ``last_reboot`` timestamp is updated on the way out.
        """
        phone = await self.get_phone_for_write(phone_id)
        await self.refuse_reboot_in_read_only()
        client = await self._grandstream_client_for_phone(phone)

        async def _reboot() -> Any:
            async with client:
                return await _phone_answer(client.reboot())

        try:
            # Audited once the phone accepts it (device_action:reboot), or may have.
            answer = await self._phone_action(
                phone, action="reboot", perform=_reboot, refusal=_REBOOT_REFUSED
            )
            ok = _phone_took(answer, "reboot")
        except (HTTPException, VoIPError):
            raise
        except Exception as exc:
            logger.warning(
                "reboot_phone failed for %s: %s",
                phone.ip_address,
                exc,
                exc_info=True,
            )
            raise VoIPError(f"Reboot failed: {failure_in_words(exc)}") from exc
        if ok:
            phone.last_reboot = datetime.now(UTC)
            await self.db.commit()
        else:
            await self._audit_device_mutation(
                action="reboot",
                site_id=phone.site_id,
                resource_id=phone.id,
                resource_name=f"phone {phone.ip_address}",
                status="failure",
                extra_metadata={"phone_ip": phone.ip_address},
            )
        return {
            "status": "success" if ok else "failed",
            "phone_id": str(phone.id),
            "phone_ip": phone.ip_address,
            "message": (
                # The lab GXP2170 was away for about two minutes (2026-12-09).
                f"Reboot command sent to {phone.ip_address}; the phone "
                "will be unavailable for about two minutes while it restarts."
                if ok
                else "Phone rejected the reboot command"
            ),
        }

    async def factory_reset_phone(self, phone_id: UUID) -> dict[str, Any]:
        """Send a factory-reset command. Destructive — wipes ALL config.

        Auto-clears the FreeSDN-side linkage as well — after a factory
        reset the phone has no SIP creds and will need to be re-onboarded.
        The saved login goes with it: the phone no longer has that password, and
        the polls would lock its admin with it (E1497). Only once the phone took
        the reset; it still has the password otherwise.
        """
        phone = await self.get_phone_for_write(phone_id)
        refusal = (
            "Refusing factory reset: ADAPTER_READ_ONLY is set — set "
            "ADAPTER_READ_ONLY=false to allow live phone writes."
        )
        if await _voip_live_writes_blocked_now():
            raise VoIPError(refusal)
        client = await self._grandstream_client_for_phone(phone)

        async def _reset() -> Any:
            async with client:
                return await _phone_answer(client.factory_reset())

        try:
            # Audited once the phone accepts it (device_action:factory_reset), or may have.
            answer = await self._phone_action(
                phone, action="factory_reset", perform=_reset, refusal=refusal
            )
            ok = _phone_took(answer, "factory reset")
        except (HTTPException, VoIPError):
            raise
        except Exception as exc:
            logger.warning(
                "factory_reset_phone failed for %s: %s",
                phone.ip_address,
                exc,
                exc_info=True,
            )
            raise VoIPError(f"Factory reset failed: {failure_in_words(exc)}") from exc
        if ok:
            # Clear the linkage — the phone has no SIP config any more.
            phone.last_reboot = datetime.now(UTC)
            phone.sip_registered = False
            await merge_settings(self.db, phone, {}, remove=(*_PHONE_LOGIN_KEYS, LOGIN_REFUSED_AT))
            await self.db.commit()
        else:
            await self._audit_device_mutation(
                action="delete",
                site_id=phone.site_id,
                resource_id=phone.id,
                resource_name=f"phone {phone.ip_address}",
                status="failure",
                extra_metadata={"phone_ip": phone.ip_address, "operation": "factory_reset"},
            )
        return {
            "status": "success" if ok else "failed",
            "phone_id": str(phone.id),
            "phone_ip": phone.ip_address,
            "message": (
                f"Factory reset sent to {phone.ip_address}. The phone "
                "will reboot with default settings — re-onboard required."
                if ok
                else "Phone rejected the factory-reset command"
            ),
        }

    async def get_phone_live_status(self, phone_id: UUID) -> dict[str, Any]:
        """Cheap live-state probe — what's the phone doing RIGHT NOW.

        Returns phone_state ('available', 'in_call', 'ringing', ...),
        per-line activity, and lockout state. ~150-300 ms hot-path.

        Designed for FE polling at ~5 s intervals — does NOT update
        the DB so concurrent polls don't trample each other. Except once, when
        the phone refuses the saved login: asked again every 5 s it locks its
        admin within half a minute (E1497).
        """
        phone = await self.get_phone(phone_id)
        if login_refused_lately(phone):
            raise VoIPError(
                "The phone refused its saved admin credentials; save the right ones, or "
                "wait an hour for the next try"
            )
        client = await self._grandstream_client_for_phone(phone)
        try:
            async with client:
                # Three small calls — total ~250 ms over the same session.
                from app.adapters.grandstream.constants import (
                    PHONE_API_GET_LINE_STATUS,
                    PHONE_API_GET_LOCKOUT,
                    PHONE_API_GET_PHONE_STATUS,
                )

                phone_state_resp = await client._request(
                    "GET",
                    PHONE_API_GET_PHONE_STATUS,
                )
                line_resp = await client._request(
                    "GET",
                    PHONE_API_GET_LINE_STATUS,
                )
                lockout_resp = await client._request(
                    "GET",
                    PHONE_API_GET_LOCKOUT,
                    include_sid=False,
                )
        except GrandstreamLoginRefusedError as exc:
            await note_refused_login(self.db, phone)
            raise VoIPError("The phone refused its saved admin credentials") from exc
        except Exception as exc:
            logger.debug(
                "get_phone_live_status failed for %s: %s",
                phone.ip_address,
                exc,
            )
            raise VoIPError(f"Live status failed: {failure_in_words(exc)}") from exc

        # Normalise. Each GS endpoint returns a slightly different shape.
        phone_state = phone_state_resp.get("body") if isinstance(phone_state_resp, dict) else None
        lines = line_resp.get("body", []) if isinstance(line_resp, dict) else []
        lockout = lockout_resp.get("body") if isinstance(lockout_resp, dict) else None
        return {
            "phone_id": str(phone.id),
            "phone_ip": phone.ip_address,
            "phone_state": phone_state or "unknown",
            "active_lines": [
                {
                    "line": ln.get("line"),
                    "state": ln.get("state"),
                    "remote_name": ln.get("remotename"),
                    "remote_number": ln.get("remotenumber"),
                }
                for ln in (lines if isinstance(lines, list) else [])
                if ln.get("state") and ln.get("state") != "idle"
            ],
            "total_lines": len(lines) if isinstance(lines, list) else 0,
            "lockout": lockout or "unknown",
            "ts": datetime.now(UTC).isoformat(),
        }

    async def read_sip_secrets(
        self, pbx_id: UUID, numbers: list[str], *, time_limit: float = 30.0
    ) -> tuple[dict[str, str], dict[str, str]]:
        """FreePBX's own SIP secret of each of these extensions, read in one connection,
        and for each it could not read the reason, as an operator may see it.

        For a push to a phone or the phone's provisioning file only (E191): used there,
        never stored on a row, logged or returned by the API.

        FreePBX refusing one extension does not stop the others. A PBX that does not
        answer does: each further read would wait for its own timeout, inside the
        request. All of it together, the PBX's turn and the connect included, takes
        ``time_limit`` seconds at most.
        """
        ends = asyncio.get_running_loop().time() + time_limit

        async def _read(adapter: Any, _pbx: Any) -> tuple[dict[str, str], dict[str, str]]:
            found: dict[str, str] = {}
            unread: dict[str, str] = {}
            failed: AdapterError | None = None
            stopped: str | None = None
            until_connected.reschedule(None)  # each read has its own bound, and keeps the others
            for number in numbers:
                if stopped is not None:
                    unread[number] = stopped
                    continue
                try:
                    async with asyncio.timeout_at(ends):
                        secret = await adapter.read_extension_secret(number)
                except TimeoutError:
                    unread[number] = stopped = SIP_SECRETS_OUT_OF_TIME
                except AdapterError as exc:
                    failed = exc
                    unread[number] = reply_text(exc) or failure_name(exc)
                    if not isinstance(exc, FreePBXApiError) or (exc.status_code or 0) >= 500:
                        stopped = unread[number]
                else:
                    if secret:
                        found[number] = secret
                    else:
                        unread[number] = f"FreePBX has no SIP secret for extension {number}"
            if failed is not None and not found:
                raise failed
            return found, unread

        try:
            async with asyncio.timeout_at(ends) as until_connected:
                read: tuple[dict[str, str], dict[str, str]] = await self._with_adapter(
                    pbx_id, "read_extension_secret", _read
                )
        except TimeoutError:
            return {}, dict.fromkeys(numbers, SIP_SECRETS_OUT_OF_TIME)
        return read

    async def push_sip_config_to_phone(
        self,
        phone_id: UUID,
        *,
        sip_password: str | None = None,
        account_index: int = 1,
        dry_run: bool = False,
        extension_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Push the bound extension's SIP credentials down to the phone.

        This is the FreeSDN → phone provisioning path (the inverse of
        the discovery/sync path). The phone must already be linked to
        a FreePBX extension (``phone.extension_id`` set via auto-link
        or manual onboard).

        Why the operator supplies the password: FreeSDN deliberately
        does NOT cache SIP secrets — the FreePBX adapter redacts them
        on the read path so they never land in our DB. For a one-shot
        provisioning event we want the secret to travel
        server-side-only: API → adapter → phone, never round-tripping
        through any persistent store.

        Without ``sip_password`` the phone gets FreePBX's own secret for the
        extension, read from the PBX here: FreePBX makes it when the extension
        is created and its API cannot set one (``EXT_SECRET_NOT_SETTABLE``).
        It is used once and never stored, logged or returned. A dry run reads it
        too, so it shows whether the live push could.

        ``dry_run=True`` returns the P-value plan without writing.

        Account 1 carries the phone's own extension (onboarding binds it). A second
        line goes in account 2 to 6 with ``extension_id``: another extension on the
        same PBX, which the phone row does not record.
        """
        from app.adapters.grandstream.constants import (
            MAX_SIP_ACCOUNT,
            sip_account_p_values,
            sip_server_value,
        )
        from app.modules.voip.models import PBX, Extension

        phone = await self.get_phone_for_write(phone_id)
        if not phone.extension_id or not phone.pbx_id:
            raise VoIPError(
                f"Phone {phone_id} is not linked to a PBX extension — "
                "run auto-link first or pick an extension manually"
            )
        if not phone.ip_address:
            raise VoIPError(f"Phone {phone_id} has no IP address")

        # Refuse the live push under read-only (fail fast, before any DB
        # work). ``dry_run`` only previews the plan and writes nothing, so it
        # stays allowed. Same contract the adapter's write methods enforce —
        # this path talks to the GrandstreamPhoneClient directly so it gates here.
        if not dry_run and await _voip_live_writes_blocked_now():
            raise VoIPError(
                "Refusing SIP-config push: ADAPTER_READ_ONLY is set — set "
                "ADAPTER_READ_ONLY=false to allow live phone writes (use "
                "dry_run=true to preview without writing)."
            )

        if not 1 <= account_index <= MAX_SIP_ACCOUNT:
            raise VoIPError(
                f"account_index={account_index}: FreeSDN maps the phone's accounts 1 to "
                f"{MAX_SIP_ACCOUNT}"
            )
        if account_index == 1:
            if extension_id is not None and extension_id != phone.extension_id:
                raise VoIPError(
                    "Account 1 carries the phone's own extension, which onboarding binds; "
                    "push another extension into account 2 or later"
                )
            wanted = phone.extension_id
        elif extension_id is None:
            raise VoIPError(
                f"Name the extension for account {account_index} (extension_id); account 1 "
                "carries the phone's own"
            )
        else:
            wanted = extension_id

        # Look up extension + PBX. The phone is org-scoped via get_phone; the
        # extension must be on the phone's own PBX.
        ext = (
            await self.db.execute(
                select(Extension).where(Extension.id == wanted, Extension.pbx_id == phone.pbx_id)
            )
        ).scalar_one_or_none()
        if ext is None and account_index != 1:
            raise VoIPError(f"Extension {wanted} is not on this phone's PBX")
        pbx = (
            await self.db.execute(select(PBX).where(PBX.id == phone.pbx_id))
        ).scalar_one_or_none()
        if not ext or not pbx:
            raise VoIPError("Phone bound to extension/PBX that no longer exists")

        # The account's own P-values (sip_account_p_values): account 1 is P47 (server),
        # P35 (user), P36 (auth id), P34 (password), P3 (display), P271 (active), and
        # P48 its outbound proxy, not the port; account N from 2 is the block at
        # 100 * N + 200. The old comment here said account 2 was "+100" (P147, P135),
        # which is not what the phone uses (lab GXP2170, 2026-12-09).
        keys = sip_account_p_values(account_index)

        secret_source = "given"
        if sip_password is None:
            if pbx.pbx_type != "freepbx":
                raise VoIPError(
                    "Give the SIP secret; FreeSDN reads an extension's secret only from FreePBX"
                )
            extension_number = str(ext.extension_number)
            secrets, unread = await self.read_sip_secrets(pbx.id, [extension_number])
            sip_password = secrets.get(extension_number)
            if not sip_password:
                raise VoIPError(unread[extension_number])
            secret_source = "pbx"

        plan = {
            # With the PBX's SIP port when it is not 5060, as the provisioning file (E192).
            keys["server"]: sip_server_value(str(pbx.ip_address or ""), pbx.sip_port),
            keys["user_id"]: str(ext.extension_number),
            keys["auth_id"]: str(ext.extension_number),
            # ALWAYS redacted. `plan` is what goes back to the caller in the
            # HTTP response body; `write_plan` below is the only dict that ever
            # carries the real secret, and it never leaves this method.
            #
            # This used to read `"********" if dry_run else str(sip_password)`,
            # so the LIVE push -- the one an operator actually clicks -- returned
            # the SIP secret in cleartext, into the browser's react-query cache,
            # any HAR or devtools capture, and any reverse proxy or APM that
            # records response bodies. Only the dry run, which never carries a
            # secret worth protecting, was redacted. The two comments below
            # ("NEVER returned to the caller" and "password redacted before
            # returning") both described this intended behaviour rather than
            # what the code did.
            keys["password"]: "********",
            keys["display_name"]: str(ext.display_name or ext.extension_number),
            keys["enable"]: "1",
        }

        if dry_run:
            return {
                "status": "dry_run",
                "secret_source": secret_source,
                "phone_id": str(phone.id),
                "phone_ip": phone.ip_address,
                "extension": ext.extension_number,
                "extension_display": ext.display_name,
                "pbx": pbx.name,
                "plan": plan,
                "message": (
                    f"Dry-run: would push extension {ext.extension_number} "
                    f"({ext.display_name}) → phone {phone.ip_address} "
                    f"as Account {account_index}. No write performed."
                ),
            }

        # Live write — connect via the same helper as reboot/live_status
        # so the credential-lookup logic stays in one place. The real
        # plan has the actual secret; build a new dict that's NEVER
        # returned to the caller.
        write_plan = {**plan, keys["password"]: str(sip_password)}
        client = await self._grandstream_client_for_phone(phone)

        async def _push() -> dict[str, bool]:
            async with client:
                # This push used to write the SIP port, 5060, into P48, account 1's
                # outbound proxy: the phone sent its REGISTER to a host named "5060" and
                # never registered (the lab GXP2170, 2026-12-09). A port there is that
                # old write, so it is cleared; a real proxy is left alone.
                proxy_key = keys["outbound_proxy"]
                proxy = (await client.get_config([proxy_key[1:]])).get(proxy_key[1:], "")
                if proxy.strip().isdigit():
                    write_plan[proxy_key] = ""
                return {"success": bool(await client.set_config(write_plan))}

        from app.core.device_slot import phone_slot_key
        from app.services.device_writes import device_scope, request_actor_id, write_through_staging

        scope = await device_scope(self.db, phone)
        try:
            # Staged and applied in this request; the ledger keeps the redacted
            # plan (P34 masked), never the SIP secret.
            ok = (
                await write_through_staging(
                    self.db,
                    organization_id=scope.organization_id,
                    controller_id=None,
                    site_id=scope.site_id,
                    feature="phone.sip_config",
                    operation="update",
                    target_id=str(phone.id),
                    payload={"phone_ip": phone.ip_address, "account": account_index, **plan},
                    perform=_push,
                    force=True,
                    actor_id=request_actor_id(),
                    return_failed_result=True,
                    slot_key=phone_slot_key(phone),
                )
            )["success"]
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(
                "push_sip_config_to_phone failed for %s: %s",
                phone.ip_address,
                exc,
                exc_info=True,
            )
            raise VoIPError(f"Phone push failed: {failure_in_words(exc)}") from exc

        # Update last_provisioned_at so the UI reflects the operation.
        if ok:
            phone.last_provisioned_at = datetime.now(UTC)
            await self.db.commit()
            await self.db.refresh(phone)

        # Durable audit of the live SIP-credential push. The secret itself is
        # never recorded — only the device, extension and PBX identifiers.
        await self._audit_device_mutation(
            action="provision",
            site_id=scope.site_id,
            resource_id=phone.id,
            resource_name=f"phone {phone.ip_address}",
            status="success" if ok else "failure",
            extra_metadata={
                "phone_ip": phone.ip_address,
                "extension": str(ext.extension_number),
                "pbx": pbx.name,
                "account_index": account_index,
                "operation": "sip_config_push",
            },
        )

        return {
            "status": "success" if ok else "failed",
            "secret_source": secret_source,
            "phone_id": str(phone.id),
            "phone_ip": phone.ip_address,
            "extension": ext.extension_number,
            "extension_display": ext.display_name,
            "pbx": pbx.name,
            # Plan with the password redacted before returning.
            "plan": plan,
            "message": (
                f"Pushed extension {ext.extension_number} "
                f"({ext.display_name}) → phone {phone.ip_address} "
                f"as Account {account_index}"
                if ok
                else "Phone rejected the config_update write"
            ),
        }

    async def get_phones_by_extension_ids(self, ext_ids: set[UUID]) -> list[Any]:
        """Return all phones bound to any of the given extension IDs.

        Used by the PBX extensions listing to render bound-phone info
        per extension in one batched query (avoids N+1 detail-fetch
        from the FE).
        """
        from app.modules.voip.models import Phone

        if not ext_ids:
            return []
        q = select(Phone).where(
            Phone.extension_id.in_(ext_ids),
            Phone.deleted_at.is_(None),
        )
        if self.organization_id:
            q = q.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        result = await self.db.execute(q)
        return list(result.scalars())

    async def get_pbx_systems_by_ids(self, pbx_ids: set[UUID]) -> dict[UUID, Any]:
        """Return ``{pbx_id: PBX}`` for the given IDs, org-scoped.

        Used by the phones list endpoint to batch-resolve the ``pbx.name``
        for each row so the UI can render bound-PBX info without N+1.
        """
        from app.modules.voip.models import PBX

        if not pbx_ids:
            return {}
        q = select(PBX).where(
            PBX.id.in_(pbx_ids),
            PBX.deleted_at.is_(None),
        )
        if self.organization_id:
            q = q.where(PBX.site_id.in_(select(self._sites_for_org().c.id)))
        result = await self.db.execute(q)
        return {p.id: p for p in result.scalars()}

    async def get_extensions_by_ids(self, ext_ids: set[UUID]) -> dict[UUID, Any]:
        """Return ``{extension_id: Extension}`` for the given IDs, org-scoped."""
        from app.modules.voip.models import PBX, Extension

        if not ext_ids:
            return {}
        q = select(Extension).where(
            Extension.id.in_(ext_ids),
            Extension.deleted_at.is_(None),
        )
        if self.organization_id:
            q = q.join(PBX, PBX.id == Extension.pbx_id).where(
                PBX.site_id.in_(select(self._sites_for_org().c.id))
            )
        result = await self.db.execute(q)
        return {e.id: e for e in result.scalars()}

    async def auto_link_phones_to_pbx(
        self,
        *,
        site_id: UUID | None = None,
        phone_ids: list[UUID] | None = None,
        onboard: bool = False,
    ) -> dict[str, Any]:
        """Match discovered phones to PBX extensions automatically.

        Linkage rule (deliberately simple so it's predictable):

          1. Phone's reported ``sip_registrar`` host must match a PBX
             record's ``ip_address`` (e.g. ``"pbx.example.com"``) in the
             same org.
          2. Phone's reported ``sip_user_id`` (from settings, populated
             at discovery time from the GS API ``user_id`` field) must
             match an Extension's ``extension_number`` for that PBX.

        Phones already linked to BOTH a pbx_id and extension_id are
        skipped. Conflicting matches (e.g. two PBXes serve the same
        host, or two extensions have the same number — should never
        happen, but defensively handled) skip and surface in
        ``conflicts``.

        ``onboard=True`` additionally promotes ``discovered`` phones
        to ``onboarding`` state so they're queued for provisioning.

        Returns a summary dict: linked / already_linked / skipped /
        conflicts with per-phone details.
        """
        from app.modules.voip.models import (
            PBX,
            Extension,
            Phone,
            PhoneLifecycleState,
            ProvisionStatus,
        )

        # Build a (pbx.ip_address → pbx_id) lookup, scoped to the
        # caller's org so we never reach across tenants.
        pbx_q = select(PBX).where(PBX.deleted_at.is_(None))
        if self.organization_id:
            pbx_q = pbx_q.where(PBX.site_id.in_(select(self._sites_for_org().c.id)))
        if site_id:
            pbx_q = pbx_q.where(PBX.site_id == site_id)
        pbx_result = await self.db.execute(pbx_q)
        pbxes = list(pbx_result.scalars())

        # registrar host → list of PBX records (defensive: usually 1)
        host_to_pbxes: dict[str, list[PBX]] = {}
        for p in pbxes:
            if p.ip_address:
                host_to_pbxes.setdefault(p.ip_address.lower(), []).append(p)

        # Pre-fetch all extensions for these PBXes — one query each.
        ext_lookup: dict[tuple[UUID, str], Extension] = {}
        if pbxes:
            ext_q = select(Extension).where(
                Extension.deleted_at.is_(None),
                Extension.pbx_id.in_([p.id for p in pbxes]),
            )
            ext_result = await self.db.execute(ext_q)
            for ext in ext_result.scalars():
                ext_lookup[(ext.pbx_id, str(ext.extension_number))] = ext

        # Now walk the candidate phones.
        phone_q = select(Phone).where(Phone.deleted_at.is_(None))
        if self.organization_id:
            phone_q = phone_q.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
        if site_id:
            phone_q = phone_q.where(Phone.site_id == site_id)
        if phone_ids:
            phone_q = phone_q.where(Phone.id.in_(phone_ids))
        phone_result = await self.db.execute(phone_q)
        phones = list(phone_result.scalars())
        # Linking changes each phone: leave out phones on a site the caller
        # may only read (26.11.3), as assert_site_write_for_request would.
        from app.core.site_access import current_user_var

        caller = current_user_var.get()
        if caller is not None:
            phones = [p for p in phones if caller.site_level_allows("device:write", p.site_id)]

        linked: list[dict[str, Any]] = []
        already_linked: list[str] = []
        skipped: list[dict[str, Any]] = []
        conflicts: list[dict[str, Any]] = []

        for phone in phones:
            settings = phone.settings or {}
            registrar = (settings.get("sip_registrar") or phone.sip_server or "").lower().strip()
            sip_user = str(settings.get("sip_user_id") or "").strip()

            if not registrar or not sip_user:
                skipped.append(
                    {
                        "phone_id": str(phone.id),
                        "ip": phone.ip_address,
                        "reason": "no sip_registrar/sip_user_id captured at discovery",
                    }
                )
                continue

            # Already fully linked → leave it alone (idempotent re-run).
            if phone.pbx_id and phone.extension_id:
                already_linked.append(str(phone.id))
                continue

            candidates = host_to_pbxes.get(registrar, [])
            if not candidates:
                skipped.append(
                    {
                        "phone_id": str(phone.id),
                        "ip": phone.ip_address,
                        "reason": f"no PBX with ip_address={registrar!r}",
                    }
                )
                continue
            if len(candidates) > 1:
                conflicts.append(
                    {
                        "phone_id": str(phone.id),
                        "ip": phone.ip_address,
                        "reason": f"{len(candidates)} PBXes match host {registrar!r}",
                    }
                )
                continue
            pbx = candidates[0]

            ext = ext_lookup.get((pbx.id, sip_user))
            if not ext:
                skipped.append(
                    {
                        "phone_id": str(phone.id),
                        "ip": phone.ip_address,
                        "reason": f"no extension {sip_user!r} on PBX {pbx.name}",
                    }
                )
                continue

            # Link.
            phone.pbx_id = pbx.id
            phone.extension_id = ext.id
            if onboard and phone.lifecycle_state == PhoneLifecycleState.DISCOVERED.value:
                phone.lifecycle_state = PhoneLifecycleState.ONBOARDING.value
                phone.onboarded_at = datetime.now(UTC)
                phone.provision_status = ProvisionStatus.PENDING.value

            linked.append(
                {
                    "phone_id": str(phone.id),
                    "ip": phone.ip_address,
                    "mac": phone.mac_address,
                    "pbx": pbx.name,
                    "extension": ext.extension_number,
                    "extension_display": ext.display_name,
                }
            )
            logger.info(
                "Auto-linked phone %s (%s) → PBX %s ext %s (%s)",
                phone.ip_address,
                phone.mac_address,
                pbx.name,
                ext.extension_number,
                ext.display_name,
            )

        if linked:
            await self.db.commit()

        return {
            "linked": linked,
            "already_linked": already_linked,
            "skipped": skipped,
            "conflicts": conflicts,
            "counts": {
                "linked": len(linked),
                "already_linked": len(already_linked),
                "skipped": len(skipped),
                "conflicts": len(conflicts),
            },
        }

    async def decommission_phone(self, phone_id: UUID) -> Any:
        """Decommission a phone — remove from active management."""
        from app.modules.voip.models import PhoneLifecycleState

        phone = await self.get_phone_for_write(phone_id)
        phone.lifecycle_state = PhoneLifecycleState.DECOMMISSIONED.value
        phone.pbx_id = None
        phone.extension_id = None
        phone.config_template_id = None
        phone.provision_status = None

        await self.db.commit()
        await self.db.refresh(phone)
        logger.info("Decommissioned phone %s (%s)", phone.mac_address, phone.name)
        return phone

    async def set_maintenance_mode(self, phone_id: UUID, enabled: bool) -> Any:
        """Toggle maintenance mode on a phone."""
        from app.modules.voip.models import PhoneLifecycleState

        phone = await self.get_phone_for_write(phone_id)

        if enabled:
            phone.lifecycle_state = PhoneLifecycleState.MAINTENANCE.value
        else:
            # Return to managed if it was in maintenance
            if phone.lifecycle_state == PhoneLifecycleState.MAINTENANCE.value:
                phone.lifecycle_state = PhoneLifecycleState.MANAGED.value

        await self.db.commit()
        await self.db.refresh(phone)
        return phone

    # -------------------------------------------------------------------------
    # Discovery Scan Management
    # -------------------------------------------------------------------------

    async def create_discovery_scan(self, data: dict[str, Any]) -> Any:
        """Create a new discovery scan record."""
        from app.modules.voip.models import DiscoveryScan

        # FSDN-SG-003 (defence in depth): the route enforces the per-user site
        # grant on the supplied/auto-selected site, but fold it at the sink too
        # so the grant can never be bypassed by another caller of this service
        # method. No-op for super_admin / org_admin (accessible_site_ids None).
        if data.get("site_id") is not None:
            await self._assert_site_in_org(data["site_id"])

        scan = DiscoveryScan(**data)
        self.db.add(scan)
        await self.db.commit()
        await self.db.refresh(scan)
        return scan

    async def get_discovery_scan(self, scan_id: UUID) -> Any:
        """Get a discovery scan by ID (full record including results)."""
        from app.modules.voip.models import DiscoveryScan

        query = select(DiscoveryScan).where(DiscoveryScan.id == scan_id)

        # Organization isolation
        if self.organization_id:
            query = query.where(DiscoveryScan.site_id.in_(select(self._sites_for_org().c.id)))

        result = await self.db.execute(query)
        scan = result.scalar_one_or_none()
        if not scan:
            raise DiscoveryScanNotFoundError(scan_id)
        return scan

    async def get_discovery_scan_status(self, scan_id: UUID) -> dict[str, Any]:
        """Lightweight status query — skips heavy 'results' JSONB.

        Only loads the columns needed for progress polling, avoiding the
        potentially large results array.
        """
        from app.modules.voip.models import DiscoveryScan

        query = select(
            DiscoveryScan.id,
            DiscoveryScan.status,
            DiscoveryScan.devices_found,
            DiscoveryScan.started_at,
            DiscoveryScan.completed_at,
            DiscoveryScan.metadata_json,
            DiscoveryScan.error_message,
        ).where(DiscoveryScan.id == scan_id)

        # Organization isolation
        if self.organization_id:
            query = query.where(DiscoveryScan.site_id.in_(select(self._sites_for_org().c.id)))

        result = await self.db.execute(query)
        row = result.one_or_none()
        if not row:
            raise DiscoveryScanNotFoundError(scan_id)
        return {
            "id": row.id,
            "status": row.status,
            "devices_found": row.devices_found or 0,
            "started_at": row.started_at,
            "completed_at": row.completed_at,
            "metadata_json": row.metadata_json or {},
            "error_message": row.error_message,
        }

    async def cancel_discovery_scan(self, scan_id: UUID) -> Any:
        """Cancel a running/pending discovery scan."""
        from app.modules.voip.models import DiscoveryScan, ScanStatus

        query = select(DiscoveryScan).where(DiscoveryScan.id == scan_id)

        # Organization isolation
        if self.organization_id:
            query = query.where(DiscoveryScan.site_id.in_(select(self._sites_for_org().c.id)))

        result = await self.db.execute(query)
        scan = result.scalar_one_or_none()
        if scan is not None:
            from app.core.site_access import assert_site_write_for_request

            assert_site_write_for_request(scan.site_id)
        if not scan:
            raise DiscoveryScanNotFoundError(scan_id)

        if scan.status not in (ScanStatus.PENDING.value, ScanStatus.RUNNING.value):
            raise ValueError(f"Cannot cancel scan with status '{scan.status}'")

        scan.status = ScanStatus.CANCELLED.value
        scan.completed_at = datetime.now(UTC)
        scan.error_message = "Cancelled by user"
        meta = scan.metadata_json or {}
        meta["progress"] = {
            **(meta.get("progress") or {}),
            "phase": "cancelled",
            "message": "Scan cancelled by user",
        }
        scan.metadata_json = meta
        from sqlalchemy.orm.attributes import flag_modified

        flag_modified(scan, "metadata_json")
        await self.db.commit()
        await self.db.refresh(scan)
        return "Scan cancelled successfully"

    async def delete_discovery_scan(self, scan_id: UUID) -> None:
        """Permanently delete a discovery scan record."""
        from app.modules.voip.models import DiscoveryScan

        query = select(DiscoveryScan).where(DiscoveryScan.id == scan_id)

        # Organization isolation
        if self.organization_id:
            query = query.where(DiscoveryScan.site_id.in_(select(self._sites_for_org().c.id)))

        result = await self.db.execute(query)
        scan = result.scalar_one_or_none()
        if scan is not None:
            from app.core.site_access import assert_site_write_for_request

            assert_site_write_for_request(scan.site_id)
        if not scan:
            raise DiscoveryScanNotFoundError(scan_id)
        # Don't allow deletion of running scans
        if scan.status in ("running", "pending"):
            raise ValueError("Cannot delete a running or pending scan")
        await self.db.delete(scan)
        await self.db.commit()

    async def list_discovery_scans(
        self,
        site_id: UUID | None = None,
        status: str | None = None,
        limit: int = 20,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        """List discovery scans with optional filters.

        Returns (items, total) where items are lightweight dicts
        that EXCLUDE the heavy 'results' JSONB column.
        """
        from app.modules.voip.models import DiscoveryScan

        # Build filter conditions
        conditions = []

        # Organization isolation
        if self.organization_id:
            conditions.append(DiscoveryScan.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            conditions.append(DiscoveryScan.site_id == site_id)
        if status:
            conditions.append(DiscoveryScan.status == status)

        # Count query (single pass)
        count_q = select(func.count(DiscoveryScan.id))
        for cond in conditions:
            count_q = count_q.where(cond)
        total = (await self.db.execute(count_q)).scalar_one()

        # Select lightweight columns only — skip 'results' JSONB
        data_q = select(
            DiscoveryScan.id,
            DiscoveryScan.site_id,
            DiscoveryScan.scan_type,
            DiscoveryScan.subnet,
            DiscoveryScan.port_range,
            DiscoveryScan.status,
            DiscoveryScan.started_at,
            DiscoveryScan.completed_at,
            DiscoveryScan.devices_found,
            DiscoveryScan.new_devices,
            DiscoveryScan.updated_devices,
            DiscoveryScan.duration_seconds,
            DiscoveryScan.error_message,
            DiscoveryScan.created_at,
        )
        for cond in conditions:
            data_q = data_q.where(cond)
        data_q = data_q.order_by(DiscoveryScan.created_at.desc()).limit(limit).offset(offset)

        result = await self.db.execute(data_q)
        rows = result.all()

        items = [
            {
                "id": str(r.id),
                "site_id": str(r.site_id),
                "scan_type": r.scan_type,
                "subnet": r.subnet,
                "port_range": r.port_range,
                "status": r.status,
                "started_at": r.started_at.isoformat() if r.started_at else None,
                "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                "devices_found": r.devices_found or 0,
                "new_devices": r.new_devices or 0,
                "updated_devices": r.updated_devices or 0,
                "duration_seconds": r.duration_seconds or 0,
                "error_message": r.error_message,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]

        return items, total

    async def upsert_discovered_phone(
        self,
        site_id: UUID,
        ip_address: str,
        mac_address: str | None,
        vendor: str | None,
        model: str | None = None,
        firmware_version: str | None = None,
        serial_number: str | None = None,
        discovery_method: str = "arp_scan",
        *,
        sip_registered: bool = False,
        sip_account: str | None = None,
        sip_registrar: str | None = None,
        authenticated: bool = False,
        raw_data: dict[str, Any] | None = None,
    ) -> tuple[Any, bool]:
        """
        Upsert a discovered phone. Returns (phone, is_new).

        Matches by MAC address first, then by IP.
        Updates existing records with fresh data; creates new ones as 'discovered'.
        Persists SIP, network, and status data into dedicated columns and
        settings JSONB.
        """
        from sqlalchemy.orm.attributes import flag_modified

        from app.modules.voip.models import Phone, PhoneLifecycleState

        existing = None

        # Try MAC match first (most reliable)
        if mac_address:
            mac_query = select(Phone).where(
                Phone.mac_address == mac_address,
                Phone.deleted_at.is_(None),
            )
            # Organization isolation
            if self.organization_id:
                mac_query = mac_query.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
            # Two phones may hold one MAC (``mac_review``), and the second ended the whole
            # scan (E1502): this site's, then the one recorded at this address.
            mac_query = mac_query.order_by(
                (Phone.site_id == site_id).desc(),
                (Phone.ip_address == ip_address).desc().nulls_last(),
                Phone.last_seen.desc().nulls_last(),
                Phone.id,
            ).limit(1)
            result = await self.db.execute(mac_query)
            existing = result.scalar_one_or_none()
            if existing is not None and existing.site_id != site_id:
                # A scan of one site never changes a phone recorded on another
                # (the scan was authorized for its own site only; 26.11.3), and
                # returns no phone, so the worker cannot onboard it either.
                logger.warning(
                    "Discovery on site %s saw MAC %s, which belongs to phone %s on "
                    "site %s; left unchanged",
                    site_id,
                    mac_address,
                    existing.id,
                    existing.site_id,
                )
                return None, False

        # Fallback: IP match within same site
        if not existing:
            ip_query = select(Phone).where(
                Phone.ip_address == ip_address,
                Phone.site_id == site_id,
                Phone.deleted_at.is_(None),
            )
            if mac_address:
                # No phone has this MAC, so a phone recorded here with another one is
                # another phone whose address this one took over (DHCP): writing to it
                # gave it the new phone's model, account and status (E189).
                ip_query = ip_query.where(or_(Phone.mac_address.is_(None), Phone.mac_address == ""))
            # Organization isolation
            if self.organization_id:
                ip_query = ip_query.where(Phone.site_id.in_(select(self._sites_for_org().c.id)))
            # Two records may share an address: the one seen there last.
            ip_query = ip_query.order_by(Phone.last_seen.desc().nulls_last(), Phone.id).limit(1)
            result = await self.db.execute(ip_query)
            existing = result.scalar_one_or_none()

        now = datetime.now(UTC)
        rd = raw_data or {}

        def _apply_discovery_data(phone: Phone) -> None:
            """Apply all discovered data to a phone record."""
            # Dedicated columns
            phone.ip_address = ip_address
            phone.last_seen = now
            phone.status = "online"
            if vendor:
                phone.vendor = vendor
            if model:
                phone.model = model
            if firmware_version:
                phone.firmware_version = firmware_version
            if serial_number and not phone.serial_number:
                phone.serial_number = serial_number
            if mac_address and not phone.mac_address:
                phone.mac_address = mac_address
            if sip_registered:
                phone.sip_registered = True
            elif "_registered_accounts" in rd:  # read, and none is
                phone.sip_registered = False
            if sip_registrar:
                phone.sip_server = sip_registrar

            # Merge into settings JSONB (preserve credentials etc.)
            settings = phone.settings or {}
            if sip_account:
                settings["sip_user_id"] = sip_account
            if sip_registrar:
                settings["sip_registrar"] = sip_registrar
            if authenticated:
                settings["authenticated"] = True
                settings["last_authenticated_at"] = now.isoformat()

            # Structured data from raw_data
            if "_registered_accounts" in rd:
                settings["registered_accounts"] = rd["_registered_accounts"]
            if rd.get("_phone_status"):
                settings["phone_status"] = rd["_phone_status"]
            if rd.get("_line_status"):
                settings["line_status"] = rd["_line_status"]

            phone.settings = settings
            flag_modified(phone, "settings")

        if existing and _moved_managed_phone(existing, ip_address):
            # A phone reported at another address. Discovery is not
            # authenticated (any device can answer with the phone's MAC), and
            # FreeSDN sends that phone its SIP password and reboots it at its
            # recorded address, so the address is NOT changed here: it is kept
            # as pending until an operator confirms it with a connection test
            # (found in review of 26.11.3).
            pending = dict(existing.settings or {})
            pending["discovered_address"] = {"ip": ip_address, "at": now.isoformat()}
            existing.settings = pending
            from sqlalchemy.orm.attributes import flag_modified

            flag_modified(existing, "settings")
            logger.warning(
                "Discovery saw phone %s at %s, not at its recorded address %s; "
                "keeping the recorded address until a connection test confirms the new one",
                existing.id,
                ip_address,
                existing.ip_address,
            )
            await self.db.commit()
            await self.db.refresh(existing)
            return existing, False

        if existing:
            _apply_discovery_data(existing)
            await self.db.commit()
            await self.db.refresh(existing)
            return existing, False
        else:
            # Create new phone in 'discovered' state.
            #
            # use_ssl / acknowledge_plaintext: phones discovered via
            # http_probe were reached over plain HTTP, so we know they
            # speak HTTP at that IP. Default the new record to
            # use_ssl=False with the plaintext-ack flag set so later
            # actions (test-connection, push-config, live-status,
            # reboot) can use the same transport without manual DB
            # tweaking. The column default of use_ssl=True caused
            # every action-on-a-discovered-phone to time out trying
            # HTTPS against a port-80-only listener — see commit notes.
            http_discovered = "http" in (discovery_method or "").lower()
            await hold_live_site(self.db, site_id)
            phone = Phone(
                site_id=site_id,
                name=f"{vendor or 'Unknown'} {model or 'Phone'} ({ip_address})",
                ip_address=ip_address,
                mac_address=mac_address,
                vendor=vendor,
                model=model,
                firmware_version=firmware_version,
                serial_number=serial_number,
                status="online",
                lifecycle_state=PhoneLifecycleState.DISCOVERED.value,
                discovery_method=discovery_method,
                discovered_at=now,
                last_seen=now,
                use_ssl=not http_discovered,
                acknowledge_plaintext=http_discovered,
            )
            self.db.add(phone)
            # Apply SIP/status to newborn phone too
            _apply_discovery_data(phone)
            await self.db.commit()
            await self.db.refresh(phone)
            return phone, True

    # -------------------------------------------------------------------------
    # Firmware Compliance
    # -------------------------------------------------------------------------

    async def get_firmware_compliance(self, site_id: UUID | None = None) -> list[dict[str, Any]]:
        """Get firmware compliance report per vendor/model.

        A firmware track belongs to a site, so each phone is measured against its own
        site's recommendation (E199: any site's was used for all). Where sites recommend
        different versions, a model has one entry for each of them.

        Uses batch queries to avoid N+1 — one query for version
        distributions, one for recommended firmware tracks.
        """
        from app.modules.voip.models import FirmwareTrack, Phone

        base_filter = [Phone.deleted_at.is_(None)]

        # Organization isolation
        if self.organization_id:
            base_filter.append(Phone.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            base_filter.append(Phone.site_id == site_id)

        # Batch query: firmware version distribution per vendor/model
        dist_q = (
            select(
                Phone.site_id,
                Phone.vendor,
                Phone.model,
                Phone.firmware_version,
                func.count(Phone.id).label("cnt"),
            )
            .where(*base_filter, Phone.vendor.isnot(None), Phone.model.isnot(None))
            .group_by(Phone.site_id, Phone.vendor, Phone.model, Phone.firmware_version)
        )
        dist_result = await self.db.execute(dist_q)
        dist_rows = dist_result.all()

        # Batch query: all recommended firmware tracks
        rec_q = select(
            FirmwareTrack.site_id, FirmwareTrack.vendor, FirmwareTrack.model, FirmwareTrack.version
        ).where(FirmwareTrack.is_recommended.is_(True))
        rec_result = await self.db.execute(rec_q)
        rec_map = {(row.site_id, row.vendor, row.model): row.version for row in rec_result.all()}

        # Build report from batch results
        combo_data: dict[tuple[str, str, str | None], dict[str | None, int]] = {}
        for phone_site, vendor, model, fw_ver, cnt in dist_rows:
            key = (vendor, model, rec_map.get((phone_site, vendor, model)))
            versions = combo_data.setdefault(key, {})
            versions[fw_ver] = versions.get(fw_ver, 0) + cnt

        reports = []
        for (vendor, model, rec_version), versions in combo_data.items():
            total = sum(versions.values())
            compliant = versions.get(rec_version, 0) if rec_version else 0
            unknown = versions.get(None, 0)

            reports.append(
                {
                    "vendor": vendor,
                    "model": model,
                    "recommended_version": rec_version,
                    "total_phones": total,
                    "compliant": compliant,
                    "non_compliant": total - compliant - unknown,
                    "unknown": unknown,
                    "versions": {k or "unknown": v for k, v in versions.items()},
                }
            )

        return reports

    async def list_firmware_tracks(
        self,
        site_id: UUID | None = None,
        vendor: str | None = None,
        model: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Any]:
        """List firmware tracks."""
        from app.modules.voip.models import FirmwareTrack

        query = select(FirmwareTrack)

        # Organization isolation
        if self.organization_id:
            query = query.where(FirmwareTrack.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            query = query.where(FirmwareTrack.site_id == site_id)
        if vendor:
            query = query.where(FirmwareTrack.vendor == vendor)
        if model:
            query = query.where(FirmwareTrack.model == model)
        query = (
            query.order_by(FirmwareTrack.vendor, FirmwareTrack.model).limit(limit).offset(offset)
        )

        result = await self.db.execute(query)
        return list(result.scalars().all())

    async def create_firmware_track(self, data: dict[str, Any]) -> Any:
        """Register a firmware version."""
        from app.modules.voip.models import FirmwareTrack

        # FSDN-SG (site-grant): a caller-supplied site_id must be inside the
        # caller's org AND per-user grant (mirrors create_discovery_scan /
        # create_phone). No-op for super_admin / org_admin (grant is None).
        if data.get("site_id") is not None:
            await self._assert_site_in_org(data["site_id"])
            from app.core.site_access import assert_site_write_for_request

            assert_site_write_for_request(data["site_id"])

        track = FirmwareTrack(**data)
        self.db.add(track)
        await self.db.commit()
        await self.db.refresh(track)
        return track

    async def bulk_update_firmware(
        self,
        phone_ids: list[UUID],
        target_version: str,
        schedule_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Bulk-set firmware target on multiple phones (single UPDATE query)."""
        from app.modules.voip.models import Phone

        conditions = [Phone.id.in_(phone_ids), Phone.deleted_at.is_(None)]

        # Organization isolation
        if self.organization_id:
            conditions.append(Phone.site_id.in_(select(self._sites_for_org().c.id)))

        # Every site touched must be writable for the caller, not just visible.
        from app.core.site_access import assert_site_write_for_request

        for site_id in (
            await self.db.scalars(select(Phone.site_id).where(*conditions).distinct())
        ).all():
            assert_site_write_for_request(site_id)

        stmt = (
            update(Phone)
            .where(*conditions)
            .values(
                firmware_target=target_version,
                firmware_upgrade_scheduled=schedule_at,
            )
        )
        result = await self.db.execute(stmt)
        await self.db.commit()

        updated = result.rowcount
        return {
            "total": len(phone_ids),
            "succeeded": updated,
            "failed": len(phone_ids) - updated,
            "skipped": 0,
            "errors": [],
        }

    # -------------------------------------------------------------------------
    # PBX Management
    # -------------------------------------------------------------------------

    async def list_pbx_systems(
        self,
        site_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Any], int]:
        """List PBX systems. Returns (items, total)."""
        from app.modules.voip.models import PBX

        base = select(PBX).where(PBX.deleted_at.is_(None))

        # Organization isolation
        if self.organization_id:
            base = base.where(PBX.site_id.in_(select(self._sites_for_org().c.id)))

        if site_id:
            base = base.where(PBX.site_id == site_id)

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(PBX.name).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def get_pbx_for_write(self, pbx_id: UUID) -> Any:
        """The PBX, for a call that changes its record or its live state.

        ``get_pbx`` only asks whether the caller may SEE the PBX's site; a
        read-only site grant could still edit or delete the PBX, re-sync it, or
        place, hang up, transfer and queue calls on it (found in review of
        26.11.3). Device configuration writes already go through staging,
        which applies the same ceiling.
        """
        from app.core.site_access import assert_site_write_for_request

        pbx = await self.get_pbx(pbx_id)
        assert_site_write_for_request(pbx.site_id)
        return pbx

    async def get_pbx(self, pbx_id: UUID) -> Any:
        """Get a PBX by ID."""
        from app.modules.voip.models import PBX

        query = select(PBX).where(
            PBX.id == pbx_id,
            PBX.deleted_at.is_(None),
        )

        # Organization isolation
        if self.organization_id:
            query = query.where(PBX.site_id.in_(select(self._sites_for_org().c.id)))

        result = await self.db.execute(query)
        pbx = result.scalar_one_or_none()

        if not pbx:
            raise PBXNotFoundError(pbx_id)

        return pbx

    async def create_pbx(
        self,
        data: dict[str, Any],
        *,
        confirm_public_host: bool = False,
        current_user: Any = None,
    ) -> Any:
        """Create a new PBX connection."""
        from app.modules.voip.models import PBX

        # Auto-resolve site_id when not provided (deterministic: earliest)
        if not data.get("site_id"):
            from app.models.core import Site

            site_query = select(Site.id).where(Site.deleted_at.is_(None))
            # Organization isolation
            if self.organization_id:
                site_query = site_query.where(Site.organization_id == self.organization_id)
            # a site-limited caller (voip.manage_phones, not
            # org_admin) must auto-select a GRANTED site, not the org's oldest
            # site. accessible_site_ids is None for super/org admin → no-op.
            if self.accessible_site_ids is not None:
                site_query = site_query.where(Site.id.in_(self.accessible_site_ids))
            site_query = site_query.order_by(Site.created_at).limit(1)
            result = await self.db.execute(site_query)
            site_id = result.scalar_one_or_none()
            if not site_id:
                raise VoIPError("No site found. Create a site first.")
            data["site_id"] = site_id
        else:
            # a client-supplied site_id must belong to the caller's
            # org AND (for a site-limited caller) the per-user grant. Reuse the
            # grant-aware FK guard which routes through _sites_for_org().
            await self._assert_site_in_org(data["site_id"])

        from app.core.site_access import assert_site_write_for_request

        assert_site_write_for_request(data["site_id"])  # 26.11.3: read-only grants
        _refuse_stored_ciphertext(data)
        # Its login goes there at every later test, sync and change (E791).
        ask_about_a_public_host(
            "PBX",
            await look_up(data.get("ip_address")),
            purpose=f"{data.get('name')!r} added",
            confirmed=confirm_public_host,
            current_user=current_user,
        )

        # Move credential fields into settings JSONB (encrypted at rest)
        settings = data.pop("settings", {}) or {}
        for cred_field in ("api_username", "api_password", "api_key"):
            val = data.pop(cred_field, None)
            if val is not None:
                settings[cred_field] = val
        data["settings"] = _encrypt_settings_credentials(settings)

        # OAuth2 client_credentials: ``api_client_id`` is plain, the
        # secret is encrypted into the dedicated ``api_client_secret_enc``
        # column (matches the pattern used for ami_secret / ari_password
        # / web_password).
        secret = data.pop("api_client_secret", None)
        if secret:
            data["api_client_secret_enc"] = encrypt_credential(str(secret))

        await hold_live_site(self.db, data.get("site_id"))
        pbx = PBX(**data)
        self.db.add(pbx)
        await self.db.commit()
        await self.db.refresh(pbx)

        logger.info("Created PBX %s (%s) at %s", pbx.name, pbx.pbx_type, pbx.ip_address)
        return pbx

    async def update_pbx(
        self,
        pbx_id: UUID,
        data: dict[str, Any],
        *,
        confirm_public_host: bool = False,
        current_user: Any = None,
    ) -> Any:
        """Update a PBX connection."""
        pbx = await self.get_pbx_for_write(pbx_id)
        _refuse_stored_ciphertext(data)

        # Saved credentials belong to the PBX they were entered for. Pointing
        # the record at another address, port or type without entering them
        # again would send them there (found in review of 26.11.3).
        retarget = any(
            key in data and data[key] is not None and data[key] != getattr(pbx, key)
            for key in ("ip_address", "api_port", "pbx_type")
        )
        supplied_settings = data.get("settings") or {}
        new_secret = any(
            data.get(key) for key in ("api_password", "api_key", "api_client_secret")
        ) or any(supplied_settings.get(key) for key in _CREDENTIAL_FIELDS)
        if retarget and not new_secret and _pbx_has_saved_credentials(pbx):
            raise VoIPError(
                "Enter the PBX credentials again when you change its address, port or type"
            )
        # Asked for a new address, and for the first login of a PBX without one; the edit
        # form sends the unchanged address with every save (E791).
        address = data.get("ip_address") or pbx.ip_address
        if normalize_host(address) != normalize_host(pbx.ip_address) or (
            new_secret and not _pbx_has_saved_credentials(pbx)
        ):
            ask_about_a_public_host(
                "PBX",
                await look_up(address),
                purpose=f"{pbx.id} changed",
                confirmed=confirm_public_host,
                current_user=current_user,
            )
        if retarget:
            # Every saved credential is forgotten; only those entered with this
            # change are kept. Supplying one new secret used to keep all the
            # others, which the next connection then sent to the new address.
            pbx.settings = {
                k: v for k, v in (pbx.settings or {}).items() if k not in _CREDENTIAL_FIELDS
            }
            pbx.api_client_secret_enc = None
            pbx.ami_secret_enc = None
            pbx.ari_password_enc = None
            pbx.web_password_enc = None

        # OAuth2: write client_id (plain) + secret (encrypted) into the
        # dedicated columns. Empty string clears; ``None`` keeps the
        # existing value (so PATCH-without-secret doesn't wipe creds).
        secret_in = data.pop("api_client_secret", None)
        if secret_in is not None:
            pbx.api_client_secret_enc = encrypt_credential(str(secret_in)) if secret_in else None

        # Merge credential fields into existing settings (encrypted at rest)
        for cred_field in ("api_username", "api_password", "api_key"):
            val = data.pop(cred_field, None)
            if val is not None:
                current_settings = dict(pbx.settings or {})
                if cred_field == "api_username" and pbx_username(val) is None:
                    # Blanking the username means "use the default login", the
                    # same as never entering one. Storing "" made the saved PBX
                    # log in with an empty username.
                    current_settings.pop(cred_field, None)
                else:
                    current_settings[cred_field] = (
                        pbx_username(val) if cred_field == "api_username" else val
                    )
                pbx.settings = current_settings

        settings_update = data.pop("settings", None)
        if settings_update is not None:
            current_settings = dict(pbx.settings or {})
            current_settings.update(settings_update)
            pbx.settings = current_settings

        # Encrypt all credential fields before persisting
        pbx.settings = _encrypt_settings_credentials(dict(pbx.settings or {}))

        for key, value in data.items():
            if value is not None and key in _PBX_MUTABLE_FIELDS:
                setattr(pbx, key, value)

        # Persist changes
        from sqlalchemy.orm.attributes import flag_modified

        flag_modified(pbx, "settings")
        await self.db.commit()
        await self.db.refresh(pbx)
        return pbx

    async def delete_pbx(self, pbx_id: UUID) -> bool:
        """Soft delete a PBX (a ``write`` site grant may not delete)."""
        from app.core.site_access import assert_site_write_for_request
        from app.models.core import Controller

        pbx = await self.get_pbx(pbx_id)
        assert_site_write_for_request(pbx.site_id, "device:delete")
        pbx.deleted_at = datetime.now(UTC)
        # The controller row a staged change paired with it (same id) goes with it, as a
        # gateway's does: it stayed on the controllers page and kept its site in use (E488).
        pair = await self.db.get(Controller, pbx.id)
        if pair is not None and pair.deleted_at is None:
            pair.deleted_at = pbx.deleted_at
        await self.db.commit()
        logger.info("Deleted PBX %s", pbx.name)
        return True

    async def test_pbx_connection(
        self,
        pbx_type: str,
        ip_address: str,
        api_port: int = 443,
        api_username: str | None = None,
        api_password: str | None = None,
        api_key: str | None = None,
        *,
        verify_ssl: bool = True,
        api_client_id: str | None = None,
        api_client_secret: str | None = None,
        confirm_public_host: bool = False,
        current_user: Any = None,
    ) -> dict[str, Any]:
        """Test connectivity to a PBX system using the real adapter.

        Read-only connectivity probe — never mutates the PBX. When
        ``api_client_id`` + ``api_client_secret`` are supplied the adapter
        exercises the OAuth2 + GraphQL path; ``verify_ssl`` controls TLS
        certificate verification for the test. These mirror the fields the
        UI collects so an operator can validate an OAuth2 / TLS-verify
        config before saving the PBX.

        Falls back to TCP check for non-FreePBX types.
        """
        import asyncio
        import time

        start = time.monotonic()

        # SSRF guard: this is an authenticated probe to an OPERATOR-SUPPLIED
        # host (not yet persisted/validated by an ip_address field_validator),
        # so before either the FreePBX adapter connect or the raw TCP fallback
        # below opens a socket we must drop loopback / link-local / cloud-
        # metadata targets. ``validate_target_host`` resolves hostnames before
        # checking (closes the "pbx.evil.com → 169.254.169.254" vector) while
        # intentionally allowing RFC1918 / on-prem hosts (allow_private=True),
        # so legitimate private PBXes still connect.
        from app.core.security_utils import validate_target_host

        addresses = await look_up(ip_address)
        try:
            validate_target_host(ip_address, addresses=addresses)
        except ValueError as exc:
            logger.warning("PBX connection test refused SSRF-unsafe host %s: %s", ip_address, exc)
            return {
                "status": "failed",
                "message": "Connection failed — target host is not permitted",
                "pbx_version": None,
                "extensions_found": None,
                "response_time_ms": round((time.monotonic() - start) * 1000, 1),
            }
        try:
            ip_address = await tested_address(
                "PBX",
                ip_address,
                verified=verify_ssl,
                purpose="connection test",
                confirmed=confirm_public_host,
                current_user=current_user,
                addresses=addresses,
            )
        except AdapterConnectionError:
            return {
                "status": "failed",
                "message": "Connection failed: the host's name has no address.",
                "pbx_version": None,
                "extensions_found": None,
                "response_time_ms": round((time.monotonic() - start) * 1000, 1),
            }

        # For FreePBX, use the real adapter. No username entered means the same
        # default login the saved PBX would use (adapter_factory), and a failed
        # test says so instead of leaving the operator to guess which login ran.
        username_given = pbx_username(api_username)
        blank_username_hint = (
            ""
            if username_given
            else (
                f" No username was entered, so the test signed in as "
                f"'{DEFAULT_FREEPBX_USERNAME}', the FreePBX default. Enter the "
                "PBX's AMI and web username if it is different."
            )
        )
        if pbx_type in ("freepbx", "asterisk"):
            adapter = None
            try:
                # In a thread: every adapter looks the name it is made for up (E830).
                adapter = await asyncio.to_thread(
                    self._create_adapter,
                    host=ip_address,
                    username=username_given or DEFAULT_FREEPBX_USERNAME,
                    password=api_password or "",
                    web_port=api_port,
                    verify_ssl=verify_ssl,
                    api_client_id=api_client_id or None,
                    api_client_secret=api_client_secret or None,
                    # Verified TLS keeps the name; AMI and ARI have no certificate to hold
                    # it to and looked it up once more (E831).
                    ami_ari_hosts=judged_hosts(ip_address, addresses),
                )
                result = await adapter.test_connection()
                elapsed = (time.monotonic() - start) * 1000

                if result.success:
                    data = result.data or {}
                    version = None
                    ext_count = None
                    if data.get("ami", {}).get("version"):
                        version = data["ami"]["version"]
                    # Filter response to safe subset only
                    safe_details = {
                        "ami": {
                            "connected": data.get("ami", {}).get("connected", False),
                            "version": version,
                        },
                        "ari": {"connected": data.get("ari", {}).get("connected", False)},
                        "rest": {"connected": data.get("rest", {}).get("connected", False)},
                    }
                    reached = ", ".join(
                        f"{name.upper()}: {'✓' if part['connected'] else '✗'}"
                        for name, part in safe_details.items()
                    )
                    return {
                        "status": "success",
                        "message": f"FreePBX connected: {reached}",
                        "pbx_version": version,
                        "extensions_found": ext_count,
                        "response_time_ms": round(elapsed, 1),
                        "details": safe_details,
                    }
                else:
                    return {
                        "status": "auth_error" if "auth" in str(result.error).lower() else "failed",
                        "message": (reply_text(result.error) or "Connection test failed")
                        + blank_username_hint,
                        "pbx_version": None,
                        "extensions_found": None,
                        "response_time_ms": round(elapsed, 1),
                    }
            except Exception as exc:
                elapsed = (time.monotonic() - start) * 1000
                logger.warning(
                    "PBX connection test failed for %s:%s: %s", ip_address, api_port, exc
                )
                return {
                    "status": "failed",
                    "message": "Connection failed: check credentials and network."
                    + blank_username_hint,
                    "pbx_version": None,
                    "extensions_found": None,
                    "response_time_ms": round(elapsed, 1),
                }
            finally:
                if adapter:
                    with contextlib.suppress(Exception):
                        await adapter.disconnect()

        # Fallback: TCP-only check for other PBX types, to a checked address.
        try:
            from app.core.http_client import open_checked_connection

            reader, writer = await asyncio.wait_for(
                open_checked_connection(ip_address, api_port),
                timeout=5.0,
            )
            writer.close()
            await writer.wait_closed()
            elapsed = (time.monotonic() - start) * 1000

            return {
                "status": "success",
                "message": f"Successfully connected to {pbx_type} at {ip_address}:{api_port}",
                "pbx_version": None,
                "extensions_found": None,
                "response_time_ms": round(elapsed, 1),
            }
        except TimeoutError:
            return {
                "status": "timeout",
                "message": f"Connection timed out to {ip_address}:{api_port}",
                "pbx_version": None,
                "extensions_found": None,
                "response_time_ms": 5000.0,
            }
        except OSError as exc:
            return {
                "status": "failed",
                "message": f"Connection failed: {reply_text(exc)}",
                "pbx_version": None,
                "extensions_found": None,
                "response_time_ms": round((time.monotonic() - start) * 1000, 1),
            }

    def _create_adapter(
        self,
        host: str,
        username: str = "admin",
        password: str = "",
        *,
        web_port: int = 443,
        ami_username: str | None = None,
        ami_secret: str | None = None,
        ari_username: str | None = None,
        ari_password: str | None = None,
        allowed_outbound_prefixes: tuple[str, ...] = (),
        verify_ssl: bool = True,
        api_client_id: str | None = None,
        api_client_secret: str | None = None,
        ami_ari_hosts: Sequence[str] = (),
    ) -> Any:
        """Create a FreePBX adapter instance.

        When ``api_client_id`` + ``api_client_secret`` are supplied, the
        adapter's REST client activates the OAuth2 + GraphQL path
        (FreePBX 16+ Admin API). Without them, falls back to web-session
        auth + legacy AJAX endpoints.
        """
        from app.adapters.freepbx import FreePBXAdapter

        return FreePBXAdapter(
            host=host,
            username=username,
            password=password,
            ami_username=ami_username,
            ami_secret=ami_secret,
            ari_username=ari_username,
            ari_password=ari_password,
            web_port=web_port,
            allowed_outbound_prefixes=allowed_outbound_prefixes,
            verify_ssl=verify_ssl,
            api_client_id=api_client_id,
            api_client_secret=api_client_secret,
            ami_ari_hosts=ami_ari_hosts,
        )

    def _adapter_from_pbx(self, pbx: Any) -> Any:
        """Create a FreePBX adapter from a PBX database model.

        Delegates to the shared :func:`build_freepbx_adapter_from_pbx`
        factory so the staged-write bridge (``FreePBXServiceBase``) and
        this direct-call path build adapters identically — credential
        precedence, OAuth2-vs-session selection, and the TLS-verification
        acknowledgement gate live in exactly one place and cannot drift.
        """
        from app.modules.voip.adapter_factory import build_freepbx_adapter_from_pbx

        return build_freepbx_adapter_from_pbx(pbx)

    # Operations that change the PBX's live state: they need write access to
    # its site, like the record edits (get_pbx_for_write).
    _LIVE_WRITE_OPERATIONS = frozenset(
        {
            "originate_call",
            "hangup_call",
            "transfer_call",
            "reload_config",
            "queue_add_member",
            "queue_remove_member",
        }
    )
    # Needs write access to the PBX's site. A SIP secret read (for a push to a phone)
    # is not a change, but it needs the same access as one; it persists nothing, as no
    # read does (S3-4).
    _WRITE_ACCESS_OPERATIONS = _LIVE_WRITE_OPERATIONS | {"read_extension_secret"}

    async def _with_adapter(self, pbx_id: UUID, operation: str, fn):
        """Connect adapter, run operation, disconnect. Returns result dict."""
        if operation in self._WRITE_ACCESS_OPERATIONS:
            pbx = await self.get_pbx_for_write(pbx_id)
        else:
            pbx = await self.get_pbx(pbx_id)

        if pbx.pbx_type not in ("freepbx", "asterisk"):
            raise VoIPError(f"Adapter not available for PBX type: {pbx.pbx_type}")

        await take_device_turn(pbx_slot_key(pbx))
        adapter = self._adapter_from_pbx(pbx)
        try:
            await adapter.connect()
            result = await fn(adapter, pbx)

            # A read persists nothing: a Fabric read operation (``write=False``, such as
            # ``voip.pbx.active_calls``) committed the PBX's last_seen, and with it
            # anything else pending in the caller's session (S3-4).
            # A live write records that the PBX answered.
            if operation in self._LIVE_WRITE_OPERATIONS:
                pbx.last_seen = datetime.now(UTC)
                await self.db.commit()

            return result
        except (PBXRefusedError, PBXAmiNotConnectedError, AdapterReadOnlyError):
            raise
        except Exception as exc:
            err_msg = str(exc) or type(exc).__name__
            logger.error("PBX %s %s failed: %s", pbx.name, operation, err_msg)
            raise VoIPError(f"{operation} failed: {err_msg}") from exc
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()

    async def connect_pbx(self, pbx_id: UUID) -> dict[str, Any]:
        """Full connection test for a saved PBX using the real adapter."""
        pbx = await self.get_pbx_for_write(pbx_id)  # uses its saved credentials

        if pbx.pbx_type not in ("freepbx", "asterisk"):
            raise VoIPError(f"Adapter not available for PBX type: {pbx.pbx_type}")

        adapter = self._adapter_from_pbx(pbx)
        try:
            await adapter.connect()
            result = await adapter.test_connection()
            data = result.data or {}

            if result.success:  # a PBX that did not answer was not seen
                pbx.last_seen = datetime.now(UTC)
                await self.db.commit()

            return {
                "status": "connected" if result.success else "failed",
                "message": reply_text(result.message or str(result.error or "")),
                "ami": data.get("ami", {}),
                "ari": data.get("ari", {}),
                "rest": data.get("rest", {}),
            }
        except Exception as exc:
            return {
                "status": "failed",
                "message": reply_text(exc),
                "ami": {},
                "ari": {},
                "rest": {},
            }
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()

    async def get_pbx_system_info(self, pbx_id: UUID) -> dict[str, Any]:
        """Get real-time system information from a PBX."""

        async def _op(adapter, pbx):
            result = await adapter.get_system_info()
            return result.data if result.success else {"error": reply_text(result.error)}

        return await self._with_adapter(pbx_id, "get_system_info", _op)

    async def get_pbx_dashboard(self, pbx_id: UUID) -> dict[str, Any]:
        """Get comprehensive PBX dashboard combining DB + optional adapter data."""
        from app.modules.voip.models import CallLog, Extension, RingGroup

        pbx = await self.get_pbx(pbx_id)

        # DB stats
        ext_count = await self.db.execute(
            select(func.count()).select_from(
                select(Extension.id)
                .where(
                    Extension.pbx_id == pbx_id,
                    Extension.deleted_at.is_(None),
                )
                .subquery()
            )
        )
        total_extensions = ext_count.scalar_one()
        known_extensions = {
            str(number)
            for number in (
                await self.db.execute(
                    select(Extension.extension_number).where(
                        Extension.pbx_id == pbx_id,
                        Extension.deleted_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        }

        rg_count = await self.db.execute(
            select(func.count()).select_from(
                select(RingGroup.id)
                .where(
                    RingGroup.pbx_id == pbx_id,
                    RingGroup.deleted_at.is_(None),
                )
                .subquery()
            )
        )
        total_ring_groups = rg_count.scalar_one()

        # Today's calls, by the clock of the PBX's site
        today_start = (await pbx_now(self.db, pbx_id)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        calls_today_q = await self.db.execute(
            select(func.count()).select_from(
                select(CallLog.id)
                .where(
                    CallLog.pbx_id == pbx_id,
                    CallLog.start_time >= today_start,
                )
                .subquery()
            )
        )
        calls_today = calls_today_q.scalar_one()

        cache = (pbx.settings or {}).get("synced_cache", {})
        dashboard = {
            "pbx_id": str(pbx.id),
            "name": pbx.name,
            "pbx_type": pbx.pbx_type,
            "status": "online"
            if pbx.last_seen and (datetime.now(UTC) - pbx.last_seen).total_seconds() < 600
            else "unknown",
            "ip_address": pbx.ip_address,
            "api_port": pbx.api_port,
            "sip_port": pbx.sip_port,
            "total_extensions": total_extensions,
            "online_extensions": 0,
            "total_trunks": 0,
            "active_calls": 0,
            "calls_today": calls_today,
            "voicemail_boxes": 0,
            # The new messages in the boxes the last sync read, unknown before it. It was
            # counted in FreeSDN's own list of messages, which nothing fills (E1763).
            "unread_voicemails": _new_voicemails(cache.get("voicemail_boxes")),
            "ring_groups": total_ring_groups,
            "queues": 0,
            "ivrs": 0,
            "dids": 0,
            "ami_connected": False,
            "ari_connected": False,
            "rest_available": False,
            "asterisk_version": None,
            "last_sync": cache.get("synced_at"),
            # When the PBX last answered; ``last_sync`` said this time (E1763).
            "last_seen": pbx.last_seen.isoformat() if pbx.last_seen else None,
            # Set when a staged config change is applied to the FreePBX DB but
            # not yet reloaded into the running Asterisk; cleared on reload.
            # Drives the "Apply Config to activate" banner on the PBX page.
            "needs_reload": bool((pbx.settings or {}).get("needs_reload", False)),
        }

        # Populate counts from synced_cache (always available after sync)
        if cache:
            dashboard["total_trunks"] = len(cache.get("trunks", []))
            dashboard["queues"] = len(cache.get("queues", []))
            dashboard["ivrs"] = len(cache.get("ivrs", []))
            dashboard["dids"] = len(cache.get("dids", []))
            dashboard["voicemail_boxes"] = len(cache.get("voicemail_boxes", []))

        # Try to enrich with live adapter data (connection status, active calls)
        if pbx.pbx_type in ("freepbx", "asterisk"):
            await take_device_turn(pbx_slot_key(pbx))
            adapter = self._adapter_from_pbx(pbx)
            try:
                await adapter.connect()

                dashboard["ami_connected"] = adapter.ami.connected
                dashboard["ari_connected"] = adapter.ari.connected
                dashboard["rest_available"] = adapter.rest.api_available

                # Online extensions, from the hints FreePBX keeps (only with AMI).
                if adapter.ami.connected:
                    try:
                        states = await adapter.ami.get_extension_states()
                        dashboard["online_extensions"] = _online_extension_count(
                            states, known_extensions
                        )
                    except Exception:
                        logger.debug("Extension states unavailable for PBX %s", pbx_id)
                dashboard["status"] = "online"

                # Active calls (only if AMI available)
                if adapter.ami.connected:
                    try:
                        calls_result = await adapter.get_active_calls()
                        if calls_result.success:
                            dashboard["active_calls"] = _call_count(calls_result.data or [])
                    except Exception:
                        pass

                # If no cache, try live counts
                if not cache:
                    # Trunks count
                    try:
                        trunks_result = await adapter.list_trunks()
                        if trunks_result.success:
                            dashboard["total_trunks"] = len(trunks_result.data or [])
                    except Exception:
                        pass

                    # Queues count
                    try:
                        queues_result = await adapter.list_queues()
                        if queues_result.success:
                            dashboard["queues"] = len(queues_result.data or [])
                    except Exception:
                        pass

                    # IVR count
                    try:
                        ivrs_result = await adapter.list_ivrs()
                        if ivrs_result.success:
                            dashboard["ivrs"] = len(ivrs_result.data or [])
                    except Exception:
                        pass

                # Version
                try:
                    version = await adapter.ami.get_version()
                    dashboard["asterisk_version"] = version
                except Exception:
                    pass

                # A dashboard read persists nothing (S3-4): the PBX poller keeps
                # last_seen, and a commit here wrote the caller's pending work too.

            except Exception as exc:
                err_msg = str(exc) or type(exc).__name__
                logger.warning("Dashboard adapter enrichment failed for %s: %s", pbx.name, err_msg)
                dashboard["status"] = "offline"
            finally:
                with contextlib.suppress(Exception):
                    await adapter.disconnect()

        return dashboard

    async def sync_pbx(
        self,
        pbx_id: UUID,
        *,
        progress_callback: Any = None,
    ) -> dict[str, Any]:
        """Sync extensions, ring groups, and data from a PBX via the adapter.

        Pulls data from the FreePBX adapter and upserts into the local DB.

        ``progress_callback`` is an optional ``(stage, current, total,
        message, data)`` callable. The Celery wrapper passes one that
        publishes ``pbx.sync.progress`` events to the WebSocket so the
        operator sees an interactive progress bar instead of a frozen
        Sync button. Best-effort — failures in the callback never
        break the sync itself.

        Stages (6 total):
            1. ``connecting``   — auth + handshake to the adapter
            2. ``extensions``   — list + DB upsert
            3. ``ring_groups``  — list + DB upsert
            4. ``live_data``    — fan-out fetch of 23 vendor endpoints
            5. ``persisting``   — commit synced_cache JSONB
            6. ``done``         — final summary emitted
        """

        def _emit(
            stage: str,
            current: int,
            total: int,
            message: str | None = None,
            data: dict[str, Any] | None = None,
        ) -> None:
            """Fire a progress event. Best-effort, swallow all errors."""
            if progress_callback is None:
                return
            try:
                progress_callback(stage, current, total, message, data or {})
            except Exception:
                logger.debug("progress_callback raised for stage=%s", stage, exc_info=True)

        pbx = await self.get_pbx_for_write(pbx_id)
        # Where this sync reads from; its cache is saved only if the PBX still
        # points there when the sync ends.
        synced_from = (pbx.ip_address, pbx.api_port, pbx.pbx_type)

        if pbx.pbx_type not in ("freepbx", "asterisk"):
            # For unsupported types, just update last_seen
            pbx.last_seen = datetime.now(UTC)
            await self.db.commit()
            _emit("done", 6, 6, "Sync not available for this PBX type", {})
            return {
                "status": "success",
                "message": f"Sync not available for {pbx.pbx_type} — marked as seen",
                "pbx_id": str(pbx.id),
                "extensions_synced": 0,
                "ring_groups_synced": 0,
            }

        _emit("connecting", 1, 6, f"Connecting to {pbx.name}", {"host": pbx.ip_address})
        adapter = self._adapter_from_pbx(pbx)
        extensions_synced = 0
        ring_groups_synced = 0
        trunks_found = 0
        errors: list[str] = []

        try:
            await adapter.connect()

            # ── Sync Extensions ──
            _emit("extensions", 2, 6, "Fetching extensions", {})
            try:
                ext_result = await adapter.list_extensions()
                # A failed or a partial read is said, as for the other sections (E185).
                if not ext_result.success:
                    errors.append(
                        f"Extensions: {reply_text(ext_result.error) or 'the read failed'}"
                    )
                elif not _whole_extension_list(adapter):
                    errors.append(
                        "Extensions: FreePBX's API and web login are not available, so only "
                        "the phones Asterisk lists were read, not every extension"
                    )
                if ext_result.success and ext_result.data:
                    extensions_synced = await self._upsert_extension_rows(
                        pbx_id, ext_result.data, prune=_whole_extension_list(adapter)
                    )
            except Exception as exc:
                errors.append(f"Extension sync error: {reply_text(exc)}")
                logger.warning("Extension sync failed for %s: %s", pbx.name, exc)
            _emit(
                "extensions",
                2,
                6,
                f"Synced {extensions_synced} extensions",
                {"count": extensions_synced},
            )

            # ── Sync Ring Groups ──
            _emit("ring_groups", 3, 6, "Fetching ring groups", {})
            try:
                rg_result = await adapter.list_ring_groups()
                if not rg_result.success:
                    errors.append(
                        f"Ring groups: {reply_text(rg_result.error) or 'the read failed'}"
                    )
                if rg_result.success and rg_result.data:
                    ring_groups_synced = await self._upsert_ring_group_rows(pbx_id, rg_result.data)
            except Exception as exc:
                errors.append(f"Ring group sync error: {reply_text(exc)}")
                logger.warning("Ring group sync failed for %s: %s", pbx.name, exc)
            _emit(
                "ring_groups",
                3,
                6,
                f"Synced {ring_groups_synced} ring groups",
                {"count": ring_groups_synced},
            )

            # ── Parallel fetch of all cache-only data ──
            _emit("live_data", 4, 6, "Fetching live data (trunks, queues, IVR, DIDs, ...)", {})

            # These don't touch the DB — just collect data for synced_cache.
            # Run them concurrently with asyncio.gather for ~10x speedup.

            (
                (trunks_data, e1),
                (queues_data, e2),
                (ivrs_data, e3),
                (dids_data, e4),
                (voicemail_data, e5),
                (outbound_routes_data, e6),
                (followme_data, e7),
                (announcements_data, e8),
                (paging_data, e9),
                (daynight_data, e10),
                (blacklist_data, e11),
                (certificates_data, e12),
                (admin_users_data, e13),
                (time_conditions_data, e14),
                (contacts_data, e15),
                (recordings_data, e16),
                (moh_data, e17),
                (ami_managers_data, e18),
                (backup_data, e19),
                (sip_settings_data, e20),
                (parking_data, e21),
                (feature_codes_data, e22),
                (modules_data, e23),
            ) = await asyncio.gather(
                _sync_fetch(adapter.list_trunks_with_details(), "Trunk"),
                _sync_fetch(adapter.list_queues(), "Queue"),
                _sync_fetch(adapter.list_ivrs(), "IVR"),
                _sync_fetch(adapter.list_dids(), "DID"),
                _sync_fetch(adapter.list_voicemail_boxes(), "Voicemail"),
                _sync_fetch(adapter.list_outbound_routes(), "Outbound routes"),
                _sync_fetch(adapter.list_followme(), "Follow-Me"),
                _sync_fetch(adapter.list_announcements(), "Announcements"),
                _sync_fetch(adapter.list_paging_groups(), "Paging"),
                _sync_fetch(adapter.list_daynight(), "Day/Night"),
                _sync_fetch(adapter.list_blacklist(), "Blacklist"),
                _sync_fetch(adapter.list_certificates(), "Certificate"),
                _sync_fetch(adapter.list_admin_users(), "Admin users"),
                _sync_fetch(adapter.list_time_conditions(), "Time conditions"),
                _sync_fetch(adapter.list_contacts(), "Contacts"),
                _sync_fetch(adapter.list_system_recordings(), "System recordings"),
                _sync_fetch(adapter.list_music_on_hold(), "Music on hold"),
                _sync_fetch(adapter.list_ami_managers(), "AMI managers"),
                _sync_fetch(adapter.list_backup_jobs(), "Backup jobs"),
                _sync_fetch(adapter.get_sip_settings(), "SIP settings"),
                _sync_fetch(adapter.get_parking_config(), "Parking config"),
                _sync_fetch(adapter.get_feature_codes(), "Feature codes"),
                _sync_fetch(adapter.get_installed_modules(), "Installed modules"),
            )
            trunks_found = len(trunks_data) if isinstance(trunks_data, list) else 0
            # Collect any errors from parallel fetches
            for err in (
                e1,
                e2,
                e3,
                e4,
                e5,
                e6,
                e7,
                e8,
                e9,
                e10,
                e11,
                e12,
                e13,
                e14,
                e15,
                e16,
                e17,
                e18,
                e19,
                e20,
                e21,
                e22,
                e23,
            ):
                if err:
                    errors.append(err)
                    logger.warning("%s for %s", err, pbx.name)

            # ── Persist all cached data into PBX settings ──
            # Every list-of-dicts is scrubbed of credential-like keys
            # via ``_scrub_cache_entries`` before going into the JSONB
            # blob. The original cache used to round-trip plaintext
            # AMI manager secrets, admin user passwords, and PJSIP
            # trunk secrets to the UI on every GET — the audit's
            # C2/C3 findings.
            synced_cache = _synced_cache_patch(
                {
                    "trunks": (trunks_data, e1),
                    "queues": (queues_data, e2),
                    "ivrs": (ivrs_data, e3),
                    "dids": (dids_data, e4),
                    "voicemail_boxes": (voicemail_data, e5),
                    "outbound_routes": (outbound_routes_data, e6),
                    "followme": (followme_data, e7),
                    "announcements": (announcements_data, e8),
                    "paging_groups": (paging_data, e9),
                    "daynight": (daynight_data, e10),
                    "blacklist": (blacklist_data, e11),
                    "certificates": (certificates_data, e12),
                    "admin_users": (admin_users_data, e13),
                    "time_conditions": (time_conditions_data, e14),
                    "contacts": (contacts_data, e15),
                    "system_recordings": (recordings_data, e16),
                    "music_on_hold": (moh_data, e17),
                    "ami_managers": (ami_managers_data, e18),
                    "backup_jobs": (backup_data, e19),
                    "sip_settings": (sip_settings_data, e20),
                    "parking": (parking_data, e21),
                    "feature_codes": (feature_codes_data, e22),
                    "installed_modules": (modules_data, e23),
                }
            )
            await self.db.execute(_synced_cache_update(pbx.id, synced_from, synced_cache))

            _emit("persisting", 5, 6, "Saving to database", {})
            pbx.last_seen = datetime.now(UTC)
            await self.db.commit()

            summary = {
                "extensions": extensions_synced,
                "ring_groups": ring_groups_synced,
                "trunks": trunks_found,
                "queues": len(queues_data) if isinstance(queues_data, list) else 0,
                "ivrs": len(ivrs_data) if isinstance(ivrs_data, list) else 0,
                "dids": len(dids_data) if isinstance(dids_data, list) else 0,
                "voicemail_boxes": len(voicemail_data) if isinstance(voicemail_data, list) else 0,
                "followme": len(followme_data) if isinstance(followme_data, list) else 0,
                "announcements": len(announcements_data)
                if isinstance(announcements_data, list)
                else 0,
                "paging_groups": len(paging_data) if isinstance(paging_data, list) else 0,
                "blacklist": len(blacklist_data) if isinstance(blacklist_data, list) else 0,
                "certificates": len(certificates_data)
                if isinstance(certificates_data, list)
                else 0,
                "admin_users": len(admin_users_data) if isinstance(admin_users_data, list) else 0,
                "modules": len(modules_data) if isinstance(modules_data, list) else 0,
            }
            _emit(
                "done",
                6,
                6,
                f"Sync complete for {pbx.name}",
                {"summary": summary, "errors": errors},
            )

            return {
                "status": "success",
                "message": (
                    f"Synced {extensions_synced} extensions, "
                    f"{ring_groups_synced} ring groups, "
                    f"{trunks_found} trunks, "
                    f"{len(queues_data)} queues, "
                    f"{len(ivrs_data)} IVRs, "
                    f"{len(dids_data)} DIDs, "
                    f"{len(followme_data)} follow-me, "
                    f"{len(announcements_data)} announcements, "
                    f"{len(paging_data)} paging, "
                    f"{len(certificates_data)} certs "
                    f"from {pbx.name}"
                ),
                "pbx_id": str(pbx.id),
                "pbx_type": pbx.pbx_type,
                "extensions_synced": extensions_synced,
                "ring_groups_synced": ring_groups_synced,
                "trunks_found": trunks_found,
                "queues_found": len(queues_data),
                "ivrs_found": len(ivrs_data),
                "dids_found": len(dids_data),
                "voicemail_boxes_found": len(voicemail_data),
                "outbound_routes_found": len(outbound_routes_data),
                "followme_found": len(followme_data),
                "announcements_found": len(announcements_data),
                "paging_found": len(paging_data),
                "daynight_found": len(daynight_data),
                "blacklist_found": len(blacklist_data),
                "certificates_found": len(certificates_data),
                "admin_users_found": len(admin_users_data),
                "errors": errors,
            }

        except Exception as exc:
            err_msg = str(exc) or type(exc).__name__
            logger.error("PBX sync failed for %s: %s", pbx.name, err_msg)
            shown = reply_text(exc) or type(exc).__name__
            _emit(
                "failed",
                6,
                6,
                f"Sync failed: {shown}",
                {"error": shown, "errors": errors + [shown]},
            )
            return {
                "status": "failed",
                "message": f"Sync failed: {shown}",
                "pbx_id": str(pbx.id),
                "pbx_type": pbx.pbx_type,
                "extensions_synced": extensions_synced,
                "ring_groups_synced": ring_groups_synced,
                "trunks_found": 0,
                "errors": errors + [shown],
            }
        finally:
            with contextlib.suppress(Exception):
                await adapter.disconnect()

    # -------------------------------------------------------------------------
    # PBX Live Operations (via adapter)
    # -------------------------------------------------------------------------

    async def list_pbx_trunks(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """List SIP trunks — reads from synced cache, falls back to live adapter."""
        pbx = await self.get_pbx(pbx_id)
        cached = (pbx.settings or {}).get("synced_cache", {}).get("trunks")
        if cached is not None:
            return [_trunk_row(trunk) for trunk in cached]

        # Fallback: live adapter (with full PJSIP detail)
        async def _op(adapter, _pbx):
            result = await adapter.list_trunks_with_details()
            if not result.success:
                raise VoIPError(f"Failed to list trunks: {result.error}")
            return result.data or []

        return await self._with_adapter(pbx_id, "list_trunks", _op)

    async def get_trunk_detail(self, pbx_id: UUID, trunk_id: str) -> dict[str, Any]:
        """Get detailed information about a single SIP trunk."""
        # First check cached data
        pbx = await self.get_pbx(pbx_id)
        cached_trunks = (pbx.settings or {}).get("synced_cache", {}).get("trunks", [])
        cached_trunk = None
        for t in cached_trunks:
            tid = str(t.get("trunkid", t.get("channelid", t.get("trunk_id", ""))))
            if tid == trunk_id or t.get("name") == trunk_id:
                cached_trunk = t
                break

        # Try live adapter for richer data
        live_data = None
        try:

            async def _op(adapter, _pbx):
                result = await adapter.get_trunk(trunk_id)
                return result.data if result.success else None

            live_data = await self._with_adapter(pbx_id, "get_trunk", _op)
        except Exception:
            pass

        if live_data:
            detail = dict(live_data)
            detail["_source"] = "live"
            return detail

        if cached_trunk:
            detail = dict(_trunk_row(cached_trunk))
            detail["_source"] = "cache"
            return detail

        raise VoIPError(f"Trunk {trunk_id} not found")

    # Trunk create/update/delete were removed: FreePBX exposes no API to write
    # trunks, so the direct (non-staged) trunk write methods only ever 502'd
    # and bypassed the staged dual-gate. The /trunks POST/PATCH/DELETE routes
    # now return 501 (see voip/api.py). Trunks remain read-only/listable.

    # ── Shared upsert helpers (full sync + targeted post-apply refresh) ──
    #
    # Extracted so the full ``sync_pbx`` loop and the lighter
    # ``refresh_*_from_live`` paths normalise FreePBX's loose field names
    # exactly the same way. Each returns the number of rows upserted; the
    # caller (``_with_adapter`` or ``sync_pbx``) owns the commit.

    async def _upsert_extension_rows(
        self, pbx_id: UUID, data: list[dict[str, Any]], *, prune: bool = False
    ) -> int:
        """Upsert a live extension list into the Extension table.

        ``prune`` soft-deletes the rows the list no longer has; pass it only for the PBX's
        whole list (FreePBX's REST or GraphQL answer, never AMI's SIP peers). This only
        ever added: an extension deleted on the PBX, through FreeSDN's own staged delete
        too, kept its row, the dashboard counted it and a push could pick it (lab,
        2026-12-09: FreeSDN listed 7901, 7913, 7920 and 7921; the PBX had 7920).
        """
        from app.modules.voip.models import Extension

        existing_q = await self.db.execute(
            select(Extension).where(
                Extension.pbx_id == pbx_id,
                Extension.deleted_at.is_(None),
            )
        )
        ext_map = {e.extension_number: e for e in existing_q.scalars().all()}

        count = 0
        seen: set[str] = set()
        for ext_data in data:
            ext_num = str(
                ext_data.get("extension")
                or ext_data.get("extension_number")
                or ext_data.get("id", "")
            )
            if not ext_num:
                continue
            display = ext_data.get("name") or ext_data.get("display_name") or ext_num
            cid_name = ext_data.get("caller_id_name") or ext_data.get("callerid", "")
            cid_num = ext_data.get("caller_id_number") or ""
            # The PBX's row says which caller ID it has, or that it has none (E439).
            says_cid = isinstance(ext_data.get("outboundcid"), str)
            if says_cid:
                cid_name, cid_num = _caller_id_parts(ext_data["outboundcid"])
            # None when the PBX's row does not say: the stored value stays (SORT E101:
            # a default of on marked every extension read over GraphQL as having voicemail)
            vm_enabled = ext_data.get("voicemail_enabled")
            if isinstance(vm_enabled, str):
                vm_enabled = vm_enabled.lower() in ("yes", "true", "1", "enabled")

            ext = ext_map.get(ext_num)
            if ext:
                ext.display_name = display
                ext.caller_id_name = cid_name or (None if says_cid else ext.caller_id_name)
                ext.caller_id_number = cid_num or (None if says_cid else ext.caller_id_number)
                if vm_enabled is not None:
                    ext.voicemail_enabled = bool(vm_enabled)
                ext.settings = {**(ext.settings or {}), **ext_data}
            else:
                ext = Extension(
                    pbx_id=pbx_id,
                    extension_number=ext_num,
                    display_name=display,
                    caller_id_name=cid_name or None,
                    caller_id_number=cid_num or None,
                    voicemail_enabled=True if vm_enabled is None else bool(vm_enabled),
                    settings={**ext_data},
                )
                self.db.add(ext)
            count += 1
            seen.add(ext_num)
        if prune and seen:
            now = datetime.now(UTC)
            for number, row in ext_map.items():
                if number not in seen:
                    row.deleted_at = now
        return count

    async def _upsert_ring_group_rows(self, pbx_id: UUID, data: list[dict[str, Any]]) -> int:
        """Upsert a live ring-group list into the RingGroup table. A group the PBX no
        longer lists is retired, when the list holds any group.

        FreePBX's API application (GraphQL) names the fields ``groupNumber``,
        ``groupList`` and ``groupTime``, and its ``id`` is a relay id (base64 of
        ``ringgroup:7961``); the web login's grid ``grpnum``, ``grplist`` and ``grptime``
        (lab FreePBX 17, recorded). Reading only the grid's names, a GraphQL sync stored
        the relay id as the number, no members and a ring time of 20, and a group removed
        on the PBX kept its row (SORT E97).
        """
        from app.modules.voip.models import RingGroup

        existing_rg_q = await self.db.execute(
            select(RingGroup).where(
                RingGroup.pbx_id == pbx_id,
                RingGroup.deleted_at.is_(None),
            )
        )
        rg_map = {rg.group_number: rg for rg in existing_rg_q.scalars().all()}

        count = 0
        seen: set[str] = set()
        for rg_data in data:
            grp_num = str(
                rg_data.get("grpnum")
                or rg_data.get("groupNumber")
                or rg_data.get("group_number")
                or ""
            )
            if not grp_num:
                continue
            name = rg_data.get("description") or rg_data.get("name") or f"Ring Group {grp_num}"
            strategy = rg_data.get("strategy") or rg_data.get("ring_strategy") or "ringall"
            ring_time = int(
                rg_data.get("grptime") or rg_data.get("groupTime") or rg_data.get("ring_time") or 20
            )
            members = (
                rg_data.get("grplist") or rg_data.get("groupList") or rg_data.get("members") or []
            )
            if isinstance(members, str):
                members = [m.strip() for m in members.split("-") if m.strip()]

            rg = rg_map.get(grp_num)
            if rg:
                rg.name = name
                if "description" in rg_data:
                    rg.description = rg_data["description"] or None
                rg.ring_strategy = strategy
                rg.ring_time = ring_time
                rg.members = members
                rg.settings = {**(rg.settings or {}), "synced_data": rg_data}
            else:
                rg = RingGroup(
                    pbx_id=pbx_id,
                    name=name,
                    description=rg_data.get("description") or None,
                    group_number=grp_num,
                    ring_strategy=strategy,
                    ring_time=ring_time,
                    members=members,
                    settings={"synced_data": rg_data},
                )
                self.db.add(rg)
            count += 1
            seen.add(grp_num)
        if seen:
            now = datetime.now(UTC)
            for number, row in rg_map.items():
                if number not in seen:
                    row.deleted_at = now
        return count

    # ── Targeted post-apply refreshers ──────────────────────────────────
    #
    # After a staged ``pbx.*`` change applies to the live device, the synced
    # view of that one entity is stale. These re-read just that entity from
    # the device so the operator sees the change immediately, without paying
    # for a full ``sync_pbx``. ``_with_adapter`` commits on success.

    async def _refresh_dids_cache(self, pbx_id: UUID) -> None:
        """Re-fetch DIDs / inbound routes and update synced_cache["dids"]."""

        async def _op(adapter, pbx):
            result = await adapter.list_dids()
            if result.success and result.data is not None:
                # Merged like the sync's own write: only this list, into the settings as
                # they are now (E181).
                patch = {"dids": result.data}
                cache = (pbx.settings or {}).get("synced_cache") or {}
                errors = dict(cache.get("section_errors") or {})
                if errors.pop("dids", None) is not None:
                    patch["section_errors"] = errors
                read_from = (pbx.ip_address, pbx.api_port, pbx.pbx_type)
                await self.db.execute(_synced_cache_update(pbx.id, read_from, patch))
            return result.data if result.success else None

        await self._with_adapter(pbx_id, "list_dids", _op)

    async def refresh_extensions_from_live(self, pbx_id: UUID) -> None:
        """Re-fetch extensions from the device and upsert into the table."""

        async def _op(adapter, _pbx):
            result = await adapter.list_extensions()
            if result.success and result.data:
                await self._upsert_extension_rows(
                    pbx_id, result.data, prune=_whole_extension_list(adapter)
                )
            return None

        await self._with_adapter(pbx_id, "list_extensions", _op)

    async def refresh_ring_groups_from_live(self, pbx_id: UUID) -> None:
        """Re-fetch ring groups from the device and upsert into the table."""

        async def _op(adapter, _pbx):
            result = await adapter.list_ring_groups()
            if result.success and result.data:
                await self._upsert_ring_group_rows(pbx_id, result.data)
            return None

        await self._with_adapter(pbx_id, "list_ring_groups", _op)

    async def _retire_deleted(self, pbx_id: UUID, feature: str, number: str) -> None:
        """Retire the row of the extension or ring group a staged delete removed.

        The refresh after it cannot when that was the last one: an empty list retires
        nothing, as it may be a read that said nothing (E195).
        """
        from app.modules.voip.models import Extension, RingGroup

        rows: dict[str, tuple[Any, Any]] = {
            "pbx.extension.delete": (Extension, Extension.extension_number),
            "pbx.ring_group.delete": (RingGroup, RingGroup.group_number),
        }
        model, column = rows[feature]
        await self.db.execute(
            update(model)
            .where(model.pbx_id == pbx_id, column == number, model.deleted_at.is_(None))
            .values(deleted_at=datetime.now(UTC))
        )
        await self.db.commit()

    async def keep_applied_extension(
        self, pbx_id: UUID, ext_number: str, change: dict[str, Any]
    ) -> None:
        """What FreeSDN keeps of an extension ``change`` the PBX took, without asking the PBX:
        that it waits for a reload, and the extension's row. The page's edit form starts from
        that row and sends name and caller ID with every change: an old value there undid this
        change with the next one (E587)."""
        from app.adapters.freepbx.rest_client import FreePBXRestClient
        from app.modules.voip.models import Extension

        await self.set_needs_reload(pbx_id, True)
        stored = await self.db.scalar(
            select(Extension).where(
                Extension.pbx_id == pbx_id,
                Extension.extension_number == ext_number,
                Extension.deleted_at.is_(None),
            )
        )
        if stored is None:
            return  # the next sync brings it
        sent = FreePBXRestClient._extension_input(ext_number, change, update=True)
        columns = {"name": "name", "outboundCid": "outboundcid", "vmEnable": "voicemail_enabled"}
        row = {column: sent[field] for field, column in columns.items() if field in sent}
        await self._upsert_extension_rows(
            pbx_id, [{"extension": ext_number, "name": stored.display_name, **row}]
        )
        await self.db.commit()

    async def refresh_after_apply(
        self,
        pbx_id: UUID,
        feature: str,
        target_id: str | None = None,
        *,
        ask_the_pbx: bool = True,
    ) -> None:
        """Refresh the synced view of whichever entity an apply just mutated.

        Best-effort, called right after a staged ``pbx.*`` change applies to
        the live device. Only the entities with a working write path need a
        refresh (extensions / ring groups / inbound routes); trunks, queues,
        and IVRs have no apply path so nothing changed there.

        Also flags the PBX as needing a reload: the GraphQL write lands in the
        FreePBX DB but is inert on the running Asterisk until a doreload, so the
        PBX page shows an 'Apply Config to activate' banner until reload.

        ``ask_the_pbx`` is off when the request has no time for it (E587): the next sync
        brings the rest.
        """
        # Flag first (DB-only, commits) so the banner shows even if the live
        # entity refresh below fails.
        await self.set_needs_reload(pbx_id, True)
        if target_id and feature in ("pbx.extension.delete", "pbx.ring_group.delete"):
            await self._retire_deleted(pbx_id, feature, target_id)
        if not ask_the_pbx:
            return
        if feature.startswith("pbx.extension."):
            await self.refresh_extensions_from_live(pbx_id)
        elif feature.startswith("pbx.ring_group."):
            await self.refresh_ring_groups_from_live(pbx_id)
        elif feature.startswith("pbx.inbound_route."):
            await self._refresh_dids_cache(pbx_id)

    async def list_pbx_queues(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """List call queues — reads from synced cache, falls back to live adapter."""
        pbx = await self.get_pbx(pbx_id)
        cached = (pbx.settings or {}).get("synced_cache", {}).get("queues")
        if cached is not None:
            return [_queue_row(queue) for queue in cached]

        async def _op(adapter, _pbx):
            result = await adapter.list_queues()
            if not result.success:
                raise VoIPError(f"Failed to list queues: {result.error}")
            return [_queue_row(queue) for queue in result.data or []]

        return await self._with_adapter(pbx_id, "list_queues", _op)

    async def list_pbx_ivrs(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """List IVR menus — reads from synced cache, falls back to live adapter."""
        pbx = await self.get_pbx(pbx_id)
        cached = (pbx.settings or {}).get("synced_cache", {}).get("ivrs")
        if cached is not None:
            return cached

        async def _op(adapter, _pbx):
            result = await adapter.list_ivrs()
            if not result.success:
                raise VoIPError(f"Failed to list IVRs: {result.error}")
            return result.data or []

        return await self._with_adapter(pbx_id, "list_ivrs", _op)

    async def get_pbx_active_calls(
        self, pbx_id: UUID, *, with_ami_names: bool = False
    ) -> list[dict[str, Any]]:
        """The calls in progress on the PBX, read from it now (``ActiveCallResponse``).

        ``with_ami_names`` keeps AMI's own fields (``Channel``, ``CallerIDNum``) next to
        these: automations written before E436 read them.

        Raises ``VoIPError`` when they could not be read, also when AMI is not
        connected: an unread list is never "no calls" (E187).
        """

        async def _op(adapter, _pbx):
            if not adapter.ami.connected:
                raise PBXAmiNotConnectedError(
                    "The active calls could not be read: AMI is not connected for this PBX"
                )
            result = await adapter.get_active_calls()
            if not result.success:
                raise VoIPError(
                    f"The active calls could not be read: {result.error or 'the read failed'}"
                )
            return [
                {**(call if with_ami_names else {}), **_active_call_row(call)}
                for call in result.data or []
            ]

        return await self._with_adapter(pbx_id, "get_active_calls", _op)

    async def list_pbx_dids(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """List DIDs / Inbound Routes — reads from synced cache."""
        pbx = await self.get_pbx(pbx_id)
        cached = (pbx.settings or {}).get("synced_cache", {}).get("dids")
        return [_did_row(did) for did in cached or []]

    async def list_pbx_voicemail_boxes(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """List voicemail boxes — reads from synced cache, falls back to live adapter."""
        pbx = await self.get_pbx(pbx_id)
        cached = (pbx.settings or {}).get("synced_cache", {}).get("voicemail_boxes")
        if cached is not None:
            return [_voicemail_box_row(box) for box in cached]

        async def _op(adapter, _pbx):
            result = await adapter.list_voicemail_boxes()
            if not result.success:
                raise VoIPError(f"Failed to list voicemail boxes: {result.error}")
            return [_voicemail_box_row(box) for box in result.data or []]

        return await self._with_adapter(pbx_id, "list_voicemail_boxes", _op)

    async def voicemail_boxes_read(self, pbx_id: UUID) -> dict[str, Any]:
        """When the boxes of :meth:`list_pbx_voicemail_boxes` were read, for the page to
        say: their message counts are as old as that. When the last sync could not read
        them its error is there instead, and the boxes are those of an earlier one."""
        cache = ((await self.get_pbx(pbx_id)).settings or {}).get("synced_cache", {})
        if cache.get("voicemail_boxes") is None:
            return {"read_at": datetime.now(UTC).isoformat(), "read_error": None}
        error = (cache.get("section_errors") or {}).get("voicemail_boxes")
        return {"read_at": None if error else cache.get("synced_at"), "read_error": error}

    # ── New rich-data list methods ────────────────────────────

    async def _list_from_cache(self, pbx_id: UUID, cache_key: str) -> list[dict[str, Any]]:
        """Generic helper: read a list from synced_cache by key."""
        pbx = await self.get_pbx(pbx_id)
        return (pbx.settings or {}).get("synced_cache", {}).get(cache_key) or []

    async def list_pbx_outbound_routes(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """Outbound routes from synced cache."""
        return await self._list_from_cache(pbx_id, "outbound_routes")

    async def list_pbx_followme(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """Follow-Me entries from synced cache."""
        return await self._list_from_cache(pbx_id, "followme")

    async def list_pbx_announcements(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """Announcements from synced cache."""
        return await self._list_from_cache(pbx_id, "announcements")

    async def list_pbx_paging_groups(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """Paging / intercom groups from synced cache."""
        return await self._list_from_cache(pbx_id, "paging_groups")

    async def list_pbx_daynight(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """Day/Night call-flow controls from synced cache."""
        return await self._list_from_cache(pbx_id, "daynight")

    async def list_pbx_blacklist(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """Blacklisted numbers from synced cache."""
        return await self._list_from_cache(pbx_id, "blacklist")

    async def list_pbx_certificates(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """SSL / TLS certificates from synced cache."""
        return await self._list_from_cache(pbx_id, "certificates")

    async def list_pbx_admin_users(self, pbx_id: UUID) -> list[dict[str, Any]]:
        """FreePBX admin (AMP) users from synced cache."""
        return await self._list_from_cache(pbx_id, "admin_users")

    async def get_pbx_full_config(self, pbx_id: UUID) -> dict[str, Any]:
        """Return the full synced configuration snapshot for a PBX.

        Includes extensions, ring groups, trunks, queues, IVRs, DIDs,
        voicemail, outbound routes, follow-me, announcements, paging,
        day/night, blacklist, certificates and admin users.
        """
        from app.modules.voip.models import Extension, RingGroup

        pbx = await self.get_pbx(pbx_id)
        cache = (pbx.settings or {}).get("synced_cache", {})

        # Also include DB-resident extensions & ring groups
        ext_q = await self.db.execute(
            select(Extension).where(
                Extension.pbx_id == pbx_id,
                Extension.deleted_at.is_(None),
            )
        )
        rg_q = await self.db.execute(
            select(RingGroup).where(
                RingGroup.pbx_id == pbx_id,
                RingGroup.deleted_at.is_(None),
            )
        )
        exts = ext_q.scalars().all()
        rgs = rg_q.scalars().all()

        def _flat_settings(s):
            """Flatten old synced_data nesting if present."""
            out = dict(s or {})
            if "synced_data" in out:
                synced = out.pop("synced_data")
                if isinstance(synced, dict):
                    out.update(synced)
            return out

        return {
            "pbx_id": str(pbx.id),
            "pbx_name": pbx.name,
            "pbx_type": pbx.pbx_type,
            "synced_at": cache.get("synced_at"),
            # each section whose last read failed, with its error; its list is the last
            # good read (SORT E99)
            "section_errors": cache.get("section_errors", {}),
            "extensions": [
                {
                    "id": str(e.id),
                    "extension_number": e.extension_number,
                    "display_name": e.display_name,
                    "is_active": e.is_active,
                    "settings": _flat_settings(e.settings),
                }
                for e in exts
            ],
            "ring_groups": [
                {
                    "id": str(r.id),
                    "group_number": r.group_number,
                    "name": r.name,
                    "strategy": r.ring_strategy,
                    "ring_time": r.ring_time,
                    "members": r.members,
                    "is_active": r.is_active,
                    "settings": r.settings,
                }
                for r in rgs
            ],
            "trunks": [_trunk_row(trunk) for trunk in cache.get("trunks") or []],
            "queues": [_queue_row(queue) for queue in cache.get("queues") or []],
            "ivrs": cache.get("ivrs", []),
            "dids": [_did_row(did) for did in cache.get("dids") or []],
            "voicemail_boxes": [
                _voicemail_box_row(box) for box in cache.get("voicemail_boxes") or []
            ],
            "outbound_routes": cache.get("outbound_routes", []),
            "followme": cache.get("followme", []),
            "announcements": cache.get("announcements", []),
            "paging_groups": cache.get("paging_groups", []),
            "daynight": cache.get("daynight", []),
            "blacklist": cache.get("blacklist", []),
            "certificates": cache.get("certificates", []),
            "admin_users": cache.get("admin_users", []),
            "time_conditions": cache.get("time_conditions", []),
            "contacts": cache.get("contacts", []),
            "system_recordings": cache.get("system_recordings", []),
            "music_on_hold": cache.get("music_on_hold", []),
            "ami_managers": cache.get("ami_managers", []),
            "backup_jobs": cache.get("backup_jobs", []),
            "sip_settings": cache.get("sip_settings", {}),
            "parking": cache.get("parking", {}),
            "feature_codes": cache.get("feature_codes", []),
            "installed_modules": cache.get("installed_modules", []),
        }

    async def _live_row(self, model: Any, number_column: Any, pbx_id: UUID, number: str) -> Any:
        """The live extension or ring group row with this number, or None.

        A number can be free on the PBX and still have a live row here (deleted on the
        PBX itself). A second row for it was never retired: the syncs update one (E195).
        """
        return await self.db.scalar(
            select(model)
            .where(
                model.pbx_id == pbx_id,
                number_column == str(number),
                model.deleted_at.is_(None),
            )
            .order_by(model.created_at, model.id)
            .limit(1)
        )

    async def create_pbx_extension(self, pbx_id: UUID, data: dict[str, Any]) -> dict[str, Any]:
        """Create a new extension on the PBX via adapter + save to DB."""
        from app.modules.voip.models import Extension
        from app.services.adapter_freepbx_base import failed_change

        ext_number = data.get("extension_number", "")
        display_name = data.get("display_name", ext_number)
        sent = _for_the_pbx(data, None)

        _pbx, result = await self._pbx_write(
            pbx_id,
            feature="pbx.extension",
            operation="create",
            target_id=str(ext_number),
            payload=dict(sent),
            perform=lambda adapter: adapter.create_extension(ext_number, sent),
        )
        if not result.success:
            raise failed_change(result)
        # Save to DB: in the number's live row when it has one (E195)
        ext = await self._live_row(Extension, Extension.extension_number, pbx_id, ext_number)
        if ext is None:
            ext = Extension(pbx_id=pbx_id, extension_number=ext_number)
            self.db.add(ext)
        ext.display_name = display_name
        ext.caller_id_name = data.get("caller_id_name")
        ext.caller_id_number = data.get("caller_id_number")
        ext.voicemail_enabled = data.get("voicemail_enabled", False)
        ext.voicemail_pin = data.get("voicemail_pin")
        ext.is_active = True
        ext.settings = data.get("settings", {})
        await self.db.commit()
        await self.db.refresh(ext)

        return {
            "id": str(ext.id),
            "extension_number": ext_number,
            "display_name": display_name,
            "message": f"Extension {ext_number} created",
        }

    @complete_before_stop
    async def update_pbx_extension(
        self, pbx_id: UUID, ext_number: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        """Update an extension on the PBX via adapter + update DB.

        To its end, also when FreeSDN is stopped meanwhile: FreePBX removes the user and adds
        it again, and only FreeSDN sees when the second part fails (E587).
        """
        from app.modules.voip.models import Extension
        from app.services.adapter_freepbx_base import failed_change, told_when_lost

        stored = await self.db.execute(
            select(Extension).where(
                Extension.pbx_id == pbx_id,
                Extension.extension_number == ext_number,
                Extension.deleted_at.is_(None),
            )
        )
        row = stored.scalar_one_or_none()
        data = _with_stored_caller_id(data, row)
        sent = _for_the_pbx(data, row)

        _pbx, result = await self._pbx_write(
            pbx_id,
            feature="pbx.extension",
            operation="update",
            target_id=str(ext_number),
            payload=dict(sent),
            perform=lambda adapter: told_when_lost(
                pbx_id, adapter.update_extension(ext_number, sent)
            ),
        )
        if not result.success:
            # With its reason: the route said "PBX communication error" (E587).
            raise failed_change(result)
        # Update DB
        existing = await self.db.execute(
            select(Extension).where(
                Extension.pbx_id == pbx_id,
                Extension.extension_number == ext_number,
                Extension.deleted_at.is_(None),
            )
        )
        ext = existing.scalar_one_or_none()
        if ext:
            for key, value in data.items():
                if value is not None and key in _EXTENSION_MUTABLE_FIELDS:
                    setattr(ext, key, value)
            # The page's edit form starts from this copy of the PBX's values: an old one there
            # would be sent back with the next change.
            shown = {"name": data["display_name"]} if data.get("display_name") else {}
            if any(data.get(key) is not None for key in _CALLER_ID_FIELDS):
                from app.adapters.freepbx.rest_client import _outbound_cid

                name, number = data.get("caller_id_name"), data.get("caller_id_number")
                shown["outboundcid"] = _outbound_cid(name or "", number) if number else ""
            if shown:
                ext.settings = {**(ext.settings or {}), **shown}
        await self.db.commit()
        return {
            "extension_number": ext_number,
            "message": result.message or f"Extension {ext_number} updated",
        }

    async def delete_pbx_extension(self, pbx_id: UUID, ext_number: str) -> dict[str, Any]:
        """Delete an extension from the PBX via adapter + remove from DB."""
        from app.modules.voip.models import Extension
        from app.services.adapter_freepbx_base import failed_change

        pbx, result = await self._pbx_write(
            pbx_id,
            feature="pbx.extension",
            operation="delete",
            target_id=str(ext_number),
            payload={"extension_number": ext_number},
            perform=lambda adapter: adapter.delete_extension(ext_number),
        )
        if not result.success:
            # With its reason, as for a change (E587).
            raise failed_change(result)
        # Soft-delete from DB
        existing = await self.db.execute(
            select(Extension).where(
                Extension.pbx_id == pbx_id,
                Extension.extension_number == ext_number,
                Extension.deleted_at.is_(None),
            )
        )
        ext = existing.scalar_one_or_none()
        ext_db_id = ext.id if ext else None
        if ext:
            ext.deleted_at = datetime.now(UTC)
        await self.db.commit()

        await self._audit_device_mutation(
            action="delete",
            site_id=pbx.site_id,
            resource_id=ext_db_id,
            resource_name=f"extension {ext_number}",
            extra_metadata={"pbx_id": str(pbx_id), "extension_number": ext_number},
        )
        return {
            "extension_number": ext_number,
            "message": result.message or f"Extension {ext_number} deleted",
        }

    async def originate_call(
        self,
        pbx_id: UUID,
        extension: str,
        destination: str,
        caller_id: str | None = None,
        context: str = "from-internal",
    ) -> dict[str, Any]:
        """Originate a call via the PBX adapter.

        The endpoint already gates on ``voip.manage_phones`` + the
        site-admin role; reaching here means the caller has authority
        to issue writes, so we pass ``force=True`` to satisfy the
        adapter's dual-gate contract.
        """
        _validate_extension_input(extension, "extension")
        _validate_destination_input(destination)
        _validate_context(context)
        await _refuse_call_control_in_read_only("originate a call")

        async def _op(adapter, pbx):
            # The extension's own device from its hint (PJSIP on FreePBX 17:
            # Asterisk 21+ has no chan_sip, and a "SIP/" Originate is queued and
            # then never rings).
            channel = await adapter.extension_channel(extension)
            result = await adapter.originate_call(
                channel=channel,
                exten=destination,
                context=context,
                caller_id=caller_id or extension,
                force=True,
            )
            if not result.success:
                raise _pbx_failed("Failed to originate call", result)
            # Call control changes no stored configuration (read-only mode refuses
            # it, before this): leave a durable record of it, as the camera
            # PTZ/audio actions do.
            await self._audit_device_mutation(
                action="call_originate",
                site_id=pbx.site_id,
                resource_id=pbx_id,
                resource_name=f"PBX {pbx.name}",
                extra_metadata={
                    "pbx_id": str(pbx_id),
                    "channel": channel,
                    "destination": destination,
                    "context": context,
                },
            )
            return {
                "status": "originated",
                "channel": channel,
                "destination": destination,
                "data": result.data,
            }

        return await self._with_adapter(pbx_id, "originate_call", _op)

    async def hangup_call(self, pbx_id: UUID, channel: str) -> dict[str, Any]:
        """Hang up an active call via the PBX adapter."""
        _validate_channel_input(channel)
        await _refuse_call_control_in_read_only("hang up a call")

        async def _op(adapter, pbx):
            result = await adapter.hangup_call(channel, force=True)
            if not result.success:
                raise _pbx_failed("Failed to hang up", result)
            await self._audit_device_mutation(
                action="call_hangup",
                site_id=pbx.site_id,
                resource_id=pbx_id,
                resource_name=f"PBX {pbx.name}",
                extra_metadata={"pbx_id": str(pbx_id), "channel": channel},
            )
            return {"status": "hungup", "channel": channel}

        return await self._with_adapter(pbx_id, "hangup_call", _op)

    async def transfer_call(
        self,
        pbx_id: UUID,
        channel: str,
        destination: str,
        context: str = "from-internal",
    ) -> dict[str, Any]:
        """Transfer an active call via the PBX adapter."""
        _validate_channel_input(channel)
        _validate_destination_input(destination)
        _validate_context(context)
        await _refuse_call_control_in_read_only("transfer a call")

        async def _op(adapter, pbx):
            result = await adapter.transfer_call(channel, destination, context, force=True)
            if not result.success:
                raise _pbx_failed("Failed to transfer", result)
            await self._audit_device_mutation(
                action="call_transfer",
                site_id=pbx.site_id,
                resource_id=pbx_id,
                resource_name=f"PBX {pbx.name}",
                extra_metadata={
                    "pbx_id": str(pbx_id),
                    "channel": channel,
                    "destination": destination,
                    "context": context,
                },
            )
            return {"status": "transferred", "channel": channel, "destination": destination}

        return await self._with_adapter(pbx_id, "transfer_call", _op)

    async def reload_pbx_config(self, pbx_id: UUID) -> dict[str, Any]:
        """Apply pending PBX configuration changes (doreload) and clear the
        ``needs_reload`` flag so the 'Apply Config' banner goes away.

        Refused in read-only mode on the switch as it is now, Postgres included, in
        every process (RO-1): the adapter's own gate reads this process's cache.
        """
        from app.adapters.apply_context import refuse_live_action_now

        await refuse_live_action_now("a FreePBX configuration reload", adapter_id="freepbx")

        async def _op(adapter, pbx):
            result = await adapter.reload_pbx_config(force=True)
            if not result.success:
                # Read-only mode's refusal stays one (403), never "PBX communication
                # error" (502): ``force`` never lifts read-only mode.
                raise _pbx_failed("Failed to reload", result)
            await merge_settings(self.db, pbx, {"needs_reload": False})
            return {"status": "reloaded", "message": result.message, "data": result.data}

        return await self._with_adapter(pbx_id, "reload_config", _op)

    async def set_needs_reload(self, pbx_id: UUID, value: bool) -> None:
        """Set/clear the PBX ``needs_reload`` flag (DB-only, no device call).

        A staged config change applies to the FreePBX DB but is inert on the
        running Asterisk until a doreload, so the apply path flags this and the
        PBX page shows an 'Apply Config to activate' banner until reload.
        """
        pbx = await self.get_pbx(pbx_id)
        await merge_settings(self.db, pbx, {"needs_reload": value})
        await self.db.commit()

    async def queue_add_member(
        self,
        pbx_id: UUID,
        queue_name: str,
        interface: str,
        member_name: str = "",
    ) -> dict[str, Any]:
        """Add a member to a call queue."""
        await _refuse_call_control_in_read_only("change a call queue")

        async def _op(adapter, pbx):
            # Live AMI write: refused up front in read-only mode, and by the
            # adapter's own gate if read-only mode is switched on meanwhile (force
            # never lifts read-only mode).
            result = await adapter.queue_add_member(queue_name, interface, member_name)
            if not result.success:
                raise _pbx_failed("Failed to add queue member", result)
            return {"status": "added", "queue": queue_name, "interface": interface}

        return await self._with_adapter(pbx_id, "queue_add_member", _op)

    async def queue_remove_member(
        self,
        pbx_id: UUID,
        queue_name: str,
        interface: str,
    ) -> dict[str, Any]:
        """Remove a member from a call queue."""
        await _refuse_call_control_in_read_only("change a call queue")

        async def _op(adapter, pbx):
            # Live AMI write: refused in read-only mode, up front and by the
            # adapter's own gate (force never lifts read-only mode).
            result = await adapter.queue_remove_member(queue_name, interface)
            if not result.success:
                raise _pbx_failed("Failed to remove queue member", result)
            return {"status": "removed", "queue": queue_name, "interface": interface}

        return await self._with_adapter(pbx_id, "queue_remove_member", _op)

    async def search_pbx_call_logs(
        self,
        pbx_id: UUID,
        start_date: str | None = None,
        end_date: str | None = None,
        src: str | None = None,
        dst: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Search call logs from the PBX adapter (live CDR)."""

        async def _op(adapter, pbx):
            result = await adapter.search_call_logs(
                start_date=start_date,
                end_date=end_date,
                src=src,
                dst=dst,
                limit=limit,
                offset=offset,
            )
            if not result.success:
                raise VoIPError(f"Failed to search CDR: {result.error}")
            return result.data or []

        return await self._with_adapter(pbx_id, "search_cdr", _op)

    # -------------------------------------------------------------------------
    # Extension Management
    # -------------------------------------------------------------------------

    async def get_extension_detail(
        self,
        pbx_id: UUID,
        ext_number: str,
    ) -> dict[str, Any]:
        """Get full extension detail: DB record + live adapter data merged."""
        from app.modules.voip.models import Extension

        # Fetch from DB
        ext_query = select(Extension).where(
            Extension.pbx_id == pbx_id,
            Extension.extension_number == ext_number,
            Extension.deleted_at.is_(None),
        )

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            ext_query = ext_query.where(Extension.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        q = await self.db.execute(ext_query)
        db_ext = q.scalar_one_or_none()
        if not db_ext:
            raise VoIPError(f"Extension {ext_number} not found")

        # Flatten settings: merge synced_data into top-level if old nesting exists
        raw_settings = dict(db_ext.settings or {})
        if "synced_data" in raw_settings:
            synced = raw_settings.pop("synced_data")
            if isinstance(synced, dict):
                raw_settings.update(synced)

        # redact SIP secrets FreePBX sync may stuff into settings before
        # returning them on the extension-detail read path.
        from app.core.redaction import redact_secrets

        detail: dict[str, Any] = {
            "id": str(db_ext.id),
            "pbx_id": str(db_ext.pbx_id),
            "extension_number": db_ext.extension_number,
            "display_name": db_ext.display_name,
            "caller_id_name": db_ext.caller_id_name,
            "caller_id_number": db_ext.caller_id_number,
            "voicemail_enabled": db_ext.voicemail_enabled,
            "ext_type": raw_settings.get("tech", "pjsip"),
            "is_active": db_ext.is_active,
            "settings": redact_secrets(raw_settings),
            "created_at": db_ext.created_at.isoformat() if db_ext.created_at else None,
            "updated_at": db_ext.updated_at.isoformat() if db_ext.updated_at else None,
        }

        # Try to enrich with live adapter data
        try:

            async def _op(adapter, pbx):
                result = await adapter.get_extension(ext_number)
                return result.data if result.success else None

            live_data = await self._with_adapter(pbx_id, "get_extension", _op)
            if live_data and isinstance(live_data, dict):
                # the live FreePBX AJAX grid returns the SIP secret
                # (secret/sippasswd) in cleartext — redact it the same way the DB
                # path above does, so a voip.view caller never sees the live secret.
                detail["live"] = redact_secrets(live_data)
        except Exception:
            detail["live"] = None

        return detail

    async def list_extensions(
        self,
        pbx_id: UUID,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[Any], int]:
        """List extensions for a PBX. Returns (items, total)."""
        from app.modules.voip.models import Extension

        base = select(Extension).where(
            Extension.pbx_id == pbx_id,
            Extension.deleted_at.is_(None),
        )

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            base = base.where(Extension.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(Extension.extension_number).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def list_all_extensions(
        self,
        limit: int = 100,
        offset: int = 0,
        site_id: UUID | None = None,
    ) -> tuple[list[Any], int]:
        """List all extensions across all PBX systems. Returns (items, total).

        Pass ``site_id`` to scope to a single site (via the PBX's
        ``site_id``). Extensions live under PBXes, not directly under
        sites, so the filter has to join through ``voip.pbx``.
        """
        from app.modules.voip.models import Extension

        base = select(Extension).where(Extension.deleted_at.is_(None))

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            base = base.where(Extension.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))
        if site_id:
            base = base.where(Extension.pbx_id.in_(select(self._pbx_ids_for_site(site_id).c.id)))

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(Extension.extension_number).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def list_ring_groups(
        self,
        pbx_id: UUID | None = None,
        limit: int = 100,
        offset: int = 0,
        site_id: UUID | None = None,
    ) -> tuple[list[Any], int]:
        """List ring groups. Returns (items, total).

        ``site_id`` scopes to one site via the PBX-site join (ring
        groups inherit their site from the PBX they belong to).
        """
        from app.modules.voip.models import RingGroup

        base = select(RingGroup).where(RingGroup.deleted_at.is_(None))

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            base = base.where(RingGroup.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        if pbx_id:
            base = base.where(RingGroup.pbx_id == pbx_id)
        if site_id:
            base = base.where(RingGroup.pbx_id.in_(select(self._pbx_ids_for_site(site_id).c.id)))

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(RingGroup.group_number).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def create_ring_group(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create a ring group on the PBX via adapter + save to DB.

        Twin of :meth:`create_pbx_extension` — push to the device through
        the adapter first, then persist the local mirror row. ``pbx_id`` is
        resolved through :meth:`get_pbx`, which enforces organization
        isolation, so a caller can never create a ring group on a PBX
        outside their org.
        """
        from app.modules.voip.models import RingGroup

        pbx_id = data["pbx_id"]
        group_number = data["group_number"]
        name = data.get("name", group_number)

        # Adapter payload — FreePBX ring-group keys. ``grpnum``/``grplist``
        # are the field names the adapter/REST surface expects; ``members``
        # is joined into the dial list FreePBX stores ("-" separated).
        adapter_payload: dict[str, Any] = {
            "grpnum": group_number,
            "description": name,
            "grplist": "-".join(str(m) for m in data.get("members", [])),
            "strategy": data.get("ring_strategy", "ringall"),
            "grptime": data.get("ring_time", 20),
        }

        _pbx, result = await self._pbx_write(
            pbx_id,
            feature="pbx.ring_group",
            operation="create",
            target_id=str(group_number),
            payload=dict(adapter_payload),
            perform=lambda adapter: adapter.create_ring_group(adapter_payload),
        )
        if not result.success:
            raise VoIPError(f"Failed to create ring group: {result.error}")
        # In the number's live row when it has one (E195)
        rg = await self._live_row(RingGroup, RingGroup.group_number, pbx_id, group_number)
        if rg is None:
            rg = RingGroup(pbx_id=pbx_id, group_number=group_number)
            self.db.add(rg)
        rg.name = name
        rg.description = data.get("description")
        rg.ring_strategy = data.get("ring_strategy", "ringall")
        rg.ring_time = data.get("ring_time", 20)
        rg.members = data.get("members", [])
        rg.is_active = True
        rg.settings = data.get("settings", {})
        await self.db.commit()
        await self.db.refresh(rg)

        return {
            "id": str(rg.id),
            "pbx_id": str(pbx_id),
            "group_number": group_number,
            "name": name,
            "message": f"Ring group {group_number} created",
        }

    async def delete_ring_group(self, ring_group_id: UUID) -> dict[str, Any]:
        """Delete a ring group from the PBX via adapter + soft-delete the row.

        The row is looked up first so we can (a) resolve the owning PBX
        and group number, and (b) enforce organization isolation via the
        ``_pbx_ids_for_org`` subquery — a caller cannot delete a ring
        group belonging to another org's PBX.
        """
        from app.modules.voip.models import RingGroup

        query = select(RingGroup).where(
            RingGroup.id == ring_group_id,
            RingGroup.deleted_at.is_(None),
        )
        if self.organization_id:
            query = query.where(RingGroup.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        result = await self.db.execute(query)
        rg = result.scalar_one_or_none()
        if not rg:
            raise VoIPError(f"Ring group {ring_group_id} not found")

        pbx_id = rg.pbx_id
        group_number = rg.group_number

        pbx, result = await self._pbx_write(
            pbx_id,
            feature="pbx.ring_group",
            operation="delete",
            target_id=str(group_number),
            payload={"group_number": group_number},
            perform=lambda adapter: adapter.delete_ring_group(group_number),
        )
        if not result.success:
            raise VoIPError(f"Failed to delete ring group: {result.error}")
        rg.deleted_at = datetime.now(UTC)
        await self.db.commit()

        await self._audit_device_mutation(
            action="delete",
            site_id=pbx.site_id,
            resource_id=ring_group_id,
            resource_name=f"ring group {group_number}",
            extra_metadata={"pbx_id": str(pbx_id), "group_number": str(group_number)},
        )

        return {
            "id": str(ring_group_id),
            "group_number": group_number,
            "message": f"Ring group {group_number} deleted",
        }

    # -------------------------------------------------------------------------
    # Call Logs
    # -------------------------------------------------------------------------

    async def extension_counts(self, pbx_ids: list[UUID]) -> dict[UUID, int]:
        """Count non-deleted extensions per PBX (for list/detail badges).

        Grouped in one query to avoid an N+1 when the PBX list renders an
        extension-count column for every row.
        """
        from app.modules.voip.models import Extension

        if not pbx_ids:
            return {}
        rows = await self.db.execute(
            select(Extension.pbx_id, func.count())
            .where(Extension.pbx_id.in_(pbx_ids), Extension.deleted_at.is_(None))
            .group_by(Extension.pbx_id)
        )
        return dict(rows.all())

    async def stored_call_logs(
        self, pbx_id: UUID, records: list[dict[str, Any]]
    ) -> dict[str, list[Any]]:
        """The calls of ``records`` that are stored, by ``unique_id``: one query for a page
        of them, where each record had its own (E1499). The legs of a call have one id."""
        from app.modules.voip.models import CallLog

        ids = {uid for record in records if (uid := _call_unique_id(record)) is not None}
        if not ids:
            return {}
        rows = await self.db.scalars(
            select(CallLog)
            .where(CallLog.pbx_id == pbx_id, CallLog.unique_id.in_(ids))
            .order_by(CallLog.start_time.desc(), CallLog.id)
        )
        calls: dict[str, list[Any]] = {}
        for call in rows:
            calls.setdefault(str(call.unique_id), []).append(call)
        return calls

    async def create_call_log(
        self,
        pbx_id: UUID,
        *,
        stored: dict[str, list[Any]] | None = None,
        taken: set[Any] | None = None,
        **record: Any,
    ) -> Any:
        """Persist one adapter CDR record as a ``CallLog`` row.

        Called by the CDR-sync task per record returned from
        ``adapter.search_call_logs``. Tolerant of BOTH already-normalized
        records (``caller_number``/``callee_number``/``direction``/``status``/
        ``start_time``/``duration_seconds``) AND raw Asterisk/FreePBX CDR keys
        (``src``/``clid``/``cnum``, ``dst``, ``disposition``, ``calldate``,
        ``duration``, ``billsec``, ``uniqueid``, ``recordingfile``) so it works
        regardless of how a given adapter shapes its CDR.

        Does NOT commit — the caller owns the transaction. Idempotent on
        ``unique_id`` and the start: the row stored for this record is returned
        rather than duplicated, so repeated syncs don't pile up dupes. A row
        stored at the PBX's local clock is restamped from the record's
        ``timestamp`` (``_restamp``). ``stored`` is ``stored_call_logs`` of the page the
        record is from; without it the record is looked up by itself. ``taken`` are the
        rows that records read before it stand for: legs of one call may start together.
        """
        from app.modules.voip.models import CallLog

        def _first(*keys: str, default: Any = None) -> Any:
            for k in keys:
                v = record.get(k)
                if v not in (None, ""):
                    return v
            return default

        def _to_int(value: Any) -> int:
            with contextlib.suppress(Exception):
                return int(float(value))
            return 0

        def _restamp(call: Any) -> None:
            """A call imported before the import read FreePBX's ``timestamp`` was stored
            at its ``calldate``, the PBX's local clock without a zone, read as UTC: five
            hours early on an Eastern PBX. Read again, the PBX says the instant: the
            stored time is replaced only when it is exactly that calldate read as UTC
            and the instant differs, so a call stored since, or on a PBX whose clock is
            UTC, is left as it is (SORT row 112)."""
            instant = _cdr_time(record.get("timestamp"))
            local = _cdr_time(record.get("calldate"))
            stored = getattr(call, "start_time", None)
            if not (
                isinstance(instant, datetime)
                and instant.tzinfo is not None
                and isinstance(local, datetime)
                and local.tzinfo is None
                and isinstance(stored, datetime)
            ):
                return
            if stored.tzinfo is None:
                stored = stored.replace(tzinfo=UTC)
            if stored == local.replace(tzinfo=UTC) and stored != instant:
                call.start_time = instant

        began = _call_began(record)
        caller = str(_first("caller_number", "src", "cnum", "clid", default="unknown"))[:50]
        callee = str(_first("callee_number", "dst", "dnis", default="unknown"))[:50]
        # The PBX counts the whole call (``duration``) and the time after the answer
        # (``billsec``); it rang for the rest. ``billsec`` itself was stored (E202).
        duration = _to_int(_first("duration_seconds", "duration", default=0))

        def _in_another_zone(call: Any, start: datetime) -> bool:
            """The same call, as many quarter hours apart as two time zones can be."""
            apart = abs(_utc(call.start_time) - start)
            return (
                apart <= timedelta(hours=26)
                and not apart % timedelta(minutes=15)
                and (call.caller_number, call.callee_number) == (caller, callee)
                and call.duration_seconds == duration
            )

        def _its_own(calls: list[Any]) -> Any:
            """The row stored for this record. The legs of a call (a transfer, a queue) have
            one id: by the id alone, a leg that came with a later run was taken for the one
            stored before it and never kept (E1816)."""
            if began is None:
                return calls[0] if calls else None
            starts = _call_starts(record)
            free = [call for call in calls if taken is None or call not in taken]
            for call in free:
                if _utc(call.start_time) in starts:
                    return call
            # The PBX's own time zone was changed since: its ``timestamp`` moves with it, for
            # old calls too. They were stored a second time (E1824). The row keeps its time.
            return next((call for call in free if _in_another_zone(call, _utc(began))), None)

        unique_id = _call_unique_id(record)
        if unique_id is not None:
            if stored is None:
                stored = await self.stored_call_logs(pbx_id, [record])
            existing = _its_own(stored.get(unique_id, []))
            if existing is not None:
                _restamp(existing)
                return existing

        # Disposition (ANSWERED / NO ANSWER / BUSY / FAILED) → our status vocab
        raw_status = str(_first("status", "disposition", default="unknown")).strip().lower()
        status_map = {
            "answered": "completed",
            "no answer": "no_answer",
            "noanswer": "no_answer",
            "busy": "busy",
            "failed": "failed",
            "congestion": "failed",
            "completed": "completed",
        }
        status = (status_map.get(raw_status, raw_status) or "unknown")[:20]

        direction = (str(_first("direction", default="")).strip().lower() or "unknown")[:20]

        ringing = _first("ring_duration_seconds")
        if ringing is None:
            talked = _first("billsec")
            ringing = max(duration - _to_int(talked), 0) if talked is not None else 0

        call = CallLog(
            pbx_id=pbx_id,
            unique_id=unique_id,
            caller_number=caller,
            caller_name=(_first("caller_name", "cnam") or None),
            callee_number=callee,
            callee_name=(_first("callee_name") or None),
            direction=direction,
            status=status,
            start_time=began or datetime.now(UTC),
            answer_time=_cdr_time(_first("answer_time", "answer")),
            end_time=_cdr_time(_first("end_time", "end")),
            duration_seconds=duration,
            ring_duration_seconds=_to_int(ringing),
            recording_path=(_first("recording_path", "recordingfile") or None),
            metadata_json={},
        )
        self.db.add(call)
        return call

    async def search_call_logs(
        self,
        pbx_id: UUID | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        direction: str | None = None,
        status: str | None = None,
        caller: str | None = None,
        callee: str | None = None,
        limit: int = 100,
        offset: int = 0,
        site_id: UUID | None = None,
    ) -> tuple[list[Any], int]:
        """Search call logs with pagination. Returns (items, total).

        ``site_id`` scopes to one site via PBX (CDR is PBX-scoped, so
        site filtering joins through voip.pbx).
        """
        from app.modules.voip.models import CallLog

        base = select(CallLog)

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            base = base.where(CallLog.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        if pbx_id:
            base = base.where(CallLog.pbx_id == pbx_id)
        if site_id:
            base = base.where(CallLog.pbx_id.in_(select(self._pbx_ids_for_site(site_id).c.id)))
        if start_time:
            base = base.where(CallLog.start_time >= start_time)
        if end_time:
            base = base.where(CallLog.start_time <= end_time)
        if direction:
            base = base.where(CallLog.direction == direction)
        if status:
            # The CDR normalizer (_normalize_and_store_cdr) stores answered
            # calls as "completed" and never stores "answered"/"missed".
            # Accept the canonical-enum / human synonyms an API client (or the
            # old FE dropdown) may send so the filter doesn't silently match
            # zero rows. "missed" maps to "no_answer" (the stored equivalent).
            status_synonyms = {"answered": "completed", "missed": "no_answer"}
            base = base.where(CallLog.status == status_synonyms.get(status, status))
        if caller:
            base = base.where(CallLog.caller_number.ilike(f"%{_escape_like(caller)}%", escape="\\"))
        if callee:
            base = base.where(CallLog.callee_number.ilike(f"%{_escape_like(callee)}%", escape="\\"))

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(CallLog.start_time.desc()).limit(limit).offset(offset)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def get_call_stats(
        self,
        pbx_id: UUID | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        site_id: UUID | None = None,
    ) -> dict[str, Any]:
        """Get call statistics, optionally scoped to a single site."""
        from app.modules.voip.models import CallLog

        query = select(
            func.count(CallLog.id).label("total_calls"),
            func.sum(CallLog.duration_seconds).label("total_duration"),
            func.avg(CallLog.duration_seconds).label("avg_duration"),
        )

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            query = query.where(CallLog.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        if pbx_id:
            query = query.where(CallLog.pbx_id == pbx_id)
        if site_id:
            query = query.where(CallLog.pbx_id.in_(select(self._pbx_ids_for_site(site_id).c.id)))
        if start_time:
            query = query.where(CallLog.start_time >= start_time)
        if end_time:
            query = query.where(CallLog.start_time <= end_time)

        result = await self.db.execute(query)
        row = result.one()

        return {
            "total_calls": row.total_calls or 0,
            "total_duration": row.total_duration or 0,
            "avg_duration": float(row.avg_duration or 0),
        }

    # -------------------------------------------------------------------------
    # Voicemail Management
    # -------------------------------------------------------------------------

    async def list_voicemails(
        self,
        extension_number: str | None = None,
        folder: str | None = None,
        is_read: bool | None = None,
        limit: int = 100,
        offset: int = 0,
        site_id: UUID | None = None,
    ) -> tuple[list[Any], int]:
        """List voicemail messages. Returns (items, total).

        ``site_id`` scopes to one site via PBX (voicemails are
        PBX-scoped, so the filter joins through voip.pbx).
        """
        from app.modules.voip.models import VoicemailMessage

        base = select(VoicemailMessage).where(VoicemailMessage.deleted_at.is_(None))

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            base = base.where(VoicemailMessage.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        if extension_number:
            base = base.where(VoicemailMessage.extension_number == extension_number)
        if folder:
            base = base.where(VoicemailMessage.folder == folder)
        if is_read is not None:
            base = base.where(VoicemailMessage.is_read == is_read)
        if site_id:
            base = base.where(
                VoicemailMessage.pbx_id.in_(select(self._pbx_ids_for_site(site_id).c.id))
            )

        count_result = await self.db.execute(select(func.count()).select_from(base.subquery()))
        total = count_result.scalar_one()

        query = base.order_by(VoicemailMessage.message_date.desc()).limit(limit).offset(offset)

        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def get_voicemail(self, vm_id: UUID) -> Any:
        """Get a voicemail by ID."""
        from app.modules.voip.models import VoicemailMessage

        query = select(VoicemailMessage).where(
            VoicemailMessage.id == vm_id,
            VoicemailMessage.deleted_at.is_(None),
        )

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            query = query.where(VoicemailMessage.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        result = await self.db.execute(query)
        vm = result.scalar_one_or_none()

        if not vm:
            raise VoicemailNotFoundError(vm_id)

        return vm

    async def get_voicemail_for_write(self, vm_id: UUID) -> Any:
        """The voicemail, for a call that changes it: write access to its PBX's site."""
        from app.core.site_access import assert_site_write_for_request

        vm = await self.get_voicemail(vm_id)
        if vm.pbx_id is not None:
            pbx = await self.get_pbx(vm.pbx_id)
            assert_site_write_for_request(pbx.site_id)
        return vm

    async def update_voicemail(self, vm_id: UUID, data: dict[str, Any]) -> Any:
        """Update a voicemail (mark read, move folder, etc.)."""
        vm = await self.get_voicemail_for_write(vm_id)

        for key, value in data.items():
            if value is not None and key in _VOICEMAIL_MUTABLE_FIELDS:
                setattr(vm, key, value)

        await self.db.commit()
        await self.db.refresh(vm)
        return vm

    async def delete_voicemail(self, vm_id: UUID) -> bool:
        """Soft-delete a voicemail message."""
        vm = await self.get_voicemail_for_write(vm_id)
        vm.deleted_at = datetime.now(UTC)
        await self.db.commit()
        return True

    async def mark_voicemail_read(self, vm_id: UUID) -> Any:
        """Mark a voicemail as read."""
        return await self.update_voicemail(vm_id, {"is_read": True})

    async def get_voicemail_stats(
        self,
        extension_number: str | None = None,
        site_id: UUID | None = None,
    ) -> dict[str, int]:
        """Get voicemail statistics, optionally scoped to one site."""
        from app.modules.voip.models import VoicemailMessage

        query = select(
            func.count(VoicemailMessage.id).label("total"),
            func.sum(func.cast(~VoicemailMessage.is_read, Integer)).label("unread"),
            func.sum(func.cast(VoicemailMessage.is_urgent, Integer)).label("urgent"),
        ).where(VoicemailMessage.deleted_at.is_(None))

        # Organization isolation (via PBX ownership)
        if self.organization_id:
            query = query.where(VoicemailMessage.pbx_id.in_(select(self._pbx_ids_for_org().c.id)))

        if extension_number:
            query = query.where(VoicemailMessage.extension_number == extension_number)
        if site_id:
            query = query.where(
                VoicemailMessage.pbx_id.in_(select(self._pbx_ids_for_site(site_id).c.id))
            )

        result = await self.db.execute(query)
        row = result.one()

        return {
            "total": row.total or 0,
            "unread": int(row.unread or 0),
            "urgent": int(row.urgent or 0),
        }
