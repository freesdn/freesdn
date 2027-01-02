# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Adapter staging service
==================================

Implements the read-only / preview pattern that gates writes to managed
controllers. While read-only mode is on (the switch in Settings, or
``ADAPTER_READ_ONLY=true`` in the environment), every UI-authored mutation
becomes a row in ``core.adapter_pending_changes`` and the live device
is left untouched. Operators review the pending queue and explicitly
opt in to apply each change in a non-prod environment.

This service is adapter-agnostic by design — every vendor adapter
(Omada, UniFi, MikroTik, OPNsense, pfSense, Proxmox, …) stages writes
through the same table. The dispatcher routes by ``feature`` prefix to
the right vendor's applier at apply-time. The adapter contract defines
the production-safety invariants every adapter inherits.

Read paths bypass this service entirely — they call the adapter
directly. Only writes route through ``stage_change()``.

Usage shape:

    staging = AdapterStagingService(db)

    # Always-safe — records the intent, may or may not push:
    pending = await staging.stage_change(
        organization_id=current_user.organization_id,
        controller_id=ctrl.id,
        feature="vpn.ipsec.policy",
        operation="create",
        payload={"name": "branch-1", "remoteSubnet": "10.20.0.0/16", ...},
        site_id=site.id,
        omada_site_id="abc123",
    )

    # Returns the pending row. The user can then review it in the UI.
    # When they explicitly hit "Apply", the endpoint calls:
    #   await staging.apply_change(pending.id, ...)
    # which is the only code path that ever touches the live controller.

The legacy ``AdapterStagingService`` symbol is exported at the bottom as
a deprecated alias for any external code that imported the old name
through the rename.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import traceback
from collections.abc import Awaitable, Callable, MutableMapping, Sequence
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast
from uuid import UUID, uuid4

from fastapi import HTTPException, status
from sqlalchemy import and_, case, func, or_, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, AsyncSessionTransaction

from app.adapters.exceptions import (
    AdapterNotFoundError,
    AdapterOutcomeUnknownError,
    AdapterPartlyDoneError,
    AdapterRefusedError,
    mark_outcome_unknown,
    outcome_is_known,
)
from app.core.adapter_result import adapter_result_field
from app.core.site_access import (
    assert_site_access_for_request,
    assert_site_write_for_request,
    current_user_var,
    site_scope_filter,
)
from app.core.tls_errors import failure_name
from app.core.transaction_keepalive import kept_with
from app.core.url_secrets import JudgedText, reply_text
from app.models.staging import AdapterChangeGroup, AdapterPendingChange

if TYPE_CHECKING:
    from app.adapters.apply_context import DeviceWriteLedger

_log = logging.getLogger(__name__)


class _TurnAndHold:
    """The device's turn and the controller's hold (``app/core/controller_reach.py``),
    released together: the hold first, so a settings save waiting for the send goes
    ahead before the next write takes the turn."""

    def __init__(self, turn: Any, hold: Any) -> None:
        self._turn = turn
        self._hold = hold

    async def release(self) -> None:
        try:
            await self._hold.release()
        finally:
            await self._turn.release()


class _ProxmoxApplyView:
    """Transient confirmation for Proxmox's second, device-aware preflight.

    Never modify the ORM row or pass confirmation to another vendor's applier:
    some of those forward their entire payload to the provider.
    """

    def __init__(self, change: AdapterPendingChange, confirmed: bool) -> None:
        self._change = change
        self.payload = {**(change.payload or {}), "confirmed": confirmed}

    def __getattr__(self, name: str) -> Any:
        return getattr(self._change, name)


def _jsonable_applied_response(response: Any) -> dict[str, Any]:
    """
    Render an applier's return value into something the JSONB column accepts.

    This must NEVER raise, and the reason is the whole point of the function:
    by the time it runs, the write has ALREADY landed on the live device. A
    serialisation error here does not prevent a bad write -- it corrupts the
    bookkeeping for a good one.

    That is exactly what used to happen. The code stored
    ``response if isinstance(response, dict) else {"data": response}``, and most
    appliers return an ``AdapterResult`` dataclass, not a dict -- the success
    check immediately above literally reads ``getattr(response, "success", ...)``,
    so the author knew. ``{"data": AdapterResult(...)}`` is not JSON
    serialisable, so committing raised, the operator was told the apply FAILED
    for a VLAN that exists on the controller, and the audit row went back with
    it. Even ``asdict()`` alone is not enough: AdapterResult carries a
    ``datetime``.

    So: coerce to a plain dict, then force a real json round-trip with
    ``default=str`` as the backstop for anything still exotic nested inside
    (UUIDs, datetimes, adapter-specific objects in ``data``).
    """
    candidate: Any
    if isinstance(response, dict):
        candidate = response
    elif is_dataclass(response) and not isinstance(response, type):
        candidate = asdict(response)
    elif hasattr(response, "model_dump"):
        try:
            candidate = response.model_dump()
        except Exception:  # pragma: no cover - defensive
            candidate = {"data": response}
    else:
        candidate = {"data": response}

    if not isinstance(candidate, dict):
        candidate = {"data": candidate}

    try:
        return dict(_storable(json.loads(json.dumps(candidate, default=str))))
    except Exception:  # pragma: no cover - last resort, must not raise
        return {"data": storable_text(repr(response)[:2000])}


def _stored_applied_answer(response: Any, sent: frozenset[str] = frozenset()) -> dict[str, Any]:
    """A device's answer to an applied change as it is stored: every value under a
        secret's name masked (``redact_secrets``), and every secret the change sent
        (``sent``: its payload's, ``secret_values``) masked wherever a text quotes it. A
        controller can echo what it was sent (an OPNsense WireGuard create answering with
        its ``privkey``; a message "saved <key>"), and the answer was stored as it came.
    Its other texts are kept: a
        Proxmox task id (``UPID:...:root@pam:``) reads as a login to the credential check
        of a kept unknown answer, and the task is followed by it."""
    from app.core.redaction import redact_secrets, without_values

    return dict(without_values(redact_secrets(_jsonable_applied_response(response)), sent))


#: A text a kept answer keeps: one token shaped like an id, a name or a key (an OPNsense
#: uuid, an OpenWrt section, a RouterOS row id such as ``*1A``, a WireGuard public key),
#: at most 128 characters.
_KEPT_TOKEN = re.compile(r"[A-Za-z0-9_.:@/+=*-]{1,128}")
#: An answer's own words about what happened: not kept (the change's failure reason
#: says what failed).
_UNKEPT_FIELDS = ("error", "message")


def _ids_only(value: Any, depth: int = 0) -> Any:
    """``value`` with every text that is not one id-shaped token (``_KEPT_TOKEN``)
    masked whole: a device's diagnostic text is not kept, the ids it names are."""
    if isinstance(value, str):
        return value if _KEPT_TOKEN.fullmatch(value) else "***"
    if depth >= 32:
        return "***"
    if isinstance(value, dict):
        return {key: _ids_only(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_ids_only(item, depth + 1) for item in value]
    return value


def _kept_unknown_answer(response: Any, sent: frozenset[str] = frozenset()) -> dict[str, Any]:
    """A device's answer to a change whose outcome is unknown, as it is kept with the
    change (under ``OUTCOME_UNKNOWN_ANSWER``): the ids it names, for a later step to tell
    what was made. A failed answer can quote the device's own text (a MikroTik error
    per item, an OPNsense body, a header with a token in it), and it was stored as it
    came. Kept: every field but its error and
    message (``_UNKEPT_FIELDS``), so an applier's own answer keeps its shape too (a bulk
    firewall change's per-rule results, piece 1), with every value under a
    secret's name masked, every text that may hold a credential masked (a public key
    kept, as the live-read cache does), and every other text that is not one id-shaped
    token masked whole."""
    from app.adapters.base import OUTCOME_UNKNOWN_ANSWER
    from app.core.redaction import redact_secrets, without_values
    from app.core.url_secrets import mask_url_credentials_in
    from app.services.device_config_render import _PUBLIC_KEY_NAMES, name_is_secret

    # A secret the change sent is masked wherever it is quoted: a WireGuard key is one
    # id-shaped token, and ``_ids_only`` keeps those (``sent``).
    whole = without_values(_jsonable_applied_response(response), sent)
    answer = {field: value for field, value in whole.items() if field not in _UNKEPT_FIELDS}
    masked = mask_url_credentials_in(
        redact_secrets(answer), lambda _text: "***", name_is_secret, keep=_PUBLIC_KEY_NAMES
    )
    return {OUTCOME_UNKNOWN_ANSWER: _ids_only(masked)}


#: What PostgreSQL cannot store in text or JSONB: U+0000, and a lone surrogate (UTF-8
#: has no form for one; a JSON answer can carry one as an escape).
_UNSTORABLE = re.compile(r"[\x00\ud800-\udfff]")


def storable_text(text: str) -> str:
    """``text`` with what PostgreSQL refuses replaced by U+FFFD; one that was judged part by
    part stays so."""
    storable = _UNSTORABLE.sub("\ufffd", text)
    return JudgedText(storable) if isinstance(text, JudgedText) else storable


def _failure_reason(why: BaseException | str) -> str:
    """Why a change failed, as its row keeps it and its event says it: hidden whole when
    it may hold a credential (a device's refusal is its own text), then cut, then without
    what PostgreSQL refuses. A text judged part by part is kept whole: it is FreeSDN's own
    list of what to set by hand (E587)."""
    said = reply_text(why)
    return storable_text(said if isinstance(said, JudgedText) else said[:1000])


def _traceback_without(secrets: frozenset[str]) -> str:
    """The current error's traceback for the server log, without ``secrets``: a device can
    repeat what a change sent in its refusal (E1842). Line by line for the short ones, each
    of which takes its whole line."""
    from app.core.redaction import without_values_by_line

    return without_values_by_line(traceback.format_exc(), secrets)


def _said_or_name(exc: BaseException, sent: frozenset[str] = frozenset()) -> str:
    """Why a write failed, for its row and its reply: the words an error has for the page,
    else the name of its class. A change of a group said only the name (E1692). ``sent``:
    the secrets of the change, masked where a device's words repeat one."""
    from app.core.redaction import without_values

    if isinstance(exc, AdapterRefusedError):
        # The device answered with its reason for saying no, in text meant
        # for its own user ("Alias in use"): keep that, not the class name.
        masked = without_values(str(exc), sent)
        return _failure_reason(exc if masked == str(exc) else masked)
    # "UniFiAPIError", "OmadaApiError" and "MikroTikAPIError" told nobody why (E1631,
    # E1638, E1723).
    words = getattr(exc, "refusal_words", None)
    if not isinstance(words, str):
        return type(exc).__name__
    return _failure_reason(str(without_values(words, sent)))


def _words_of_its_cause(why: BaseException | None, sent: frozenset[str]) -> str:
    """What the device said at the step that ended a write whose outcome is open, for the end
    of the fixed sentence (E1810). Not when it says that nothing was changed: that is true
    of this step alone, and the write before it may stand (E1820). Without the secrets of
    the change, also in a device's own reason (E1823)."""
    words = str(why) if isinstance(why, AdapterRefusedError) else None
    if words is None:
        words = getattr(why, "refusal_words", None)
    if not isinstance(words, str) or not words.strip() or "nothing was" in words.lower():
        return ""
    from app.core.redaction import without_values

    return f" The last step failed: {_failure_reason(str(without_values(words, sent)))}"


def _hide_what_was_sent(response: Any, sent: frozenset[str]) -> None:
    """Mask the secrets of a change in the words of a failed answer, in the answer itself:
    the row, the reply and the caller that takes a failed result back read the same object.
    Only an error that was raised was masked (E1838)."""
    from app.core.redaction import without_values

    for name in ("error", "message"):
        words = adapter_result_field(response, name)
        if not isinstance(words, str) or (masked := without_values(words, sent)) == words:
            continue
        if isinstance(response, MutableMapping):
            response[name] = masked
        else:
            setattr(response, name, masked)


def _names_nothing(exc: BaseException) -> bool:
    """Whether the device has nothing with the id the change is for: a 404, as the same
    write made in the request answers, not a fault of the controller (E1724, E1729)."""
    return isinstance(exc, AdapterNotFoundError) or getattr(exc, "no_such_item", False) is True


def _storable(value: Any) -> Any:
    """A JSON value PostgreSQL's JSONB takes: every string and key through
    :func:`storable_text`, and a number that is not finite (JSON has none; Python's
    reader takes ``NaN``) as its text. A device's answer kept with its change is
    stored in the same commit as the outcome: an answer it could not store lost the
    outcome and the id the answer named (``{"result":
    "saved", "uuid": "u1", "message": "\\u0000"}``)."""
    if isinstance(value, str):
        return storable_text(value)
    if isinstance(value, float) and not math.isfinite(value):
        return str(value)
    if isinstance(value, dict):
        return {storable_text(str(key)): _storable(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_storable(item) for item in value]
    return value


def storable_json(value: Any) -> Any:
    """``value`` (JSON-shaped) as PostgreSQL's JSONB takes it (see ``_storable``): for
    a record that keeps a device's text or ids past the staging row
    (a distribution's step results and a member's reason)."""
    return _storable(value)


# ── Cross-cutting integration ────────────────────────────────────────
#
# Every state transition (stage / apply-success / apply-fail / discard)
# emits a single event to the event bus. Downstream subscribers wire
# automatically: WebSocket forwarder broadcasts to browser clients
# (instant cross-tab + cross-operator updates), automation engine
# matches rules (notify-slack-on-failure, auto-rollback-on-firmware-
# install-failure, etc.), and plugins subscribe by pattern. This is
# the load-bearing hook for platform integration — without it the entire
# stage-and-apply pipeline was invisible to notifications, webhooks (via
# automation), real-time UI, and plugins.
#
# Event taxonomy::
#
#     controller.change.staged         INFO     a row landed in the queue
#     controller.change.applied        HIGH     write succeeded against device
#     controller.change.failed         HIGH     write failed at device or applier
#     controller.change.discarded      LOW      operator dropped from queue
#
# Catastrophic features (reboot/restore/firmware) emit at CRITICAL.

_CATASTROPHIC_EVENT_PREFIXES = (
    "proxmox.firewall.operation",
    "mikrotik.system.reboot",
    "mikrotik.system.shutdown",
    "mikrotik.system.firmware.install",
    "mikrotik.system.backup.restore",
    "unifi.devices.restart",
    "unifi.devices.disable",
    "unifi.devices.upgrade",
    # Destructive config deletes — escalate to CRITICAL-priority audit +
    # out-of-band notify (the confirmed=true preflight remains the access gate).
    # Prefix-matched, so "unifi.firewall.delete" covers delete_policy/zone/rule/
    # group/nat (audit #1 F3).
    "unifi.networks.delete",
    "unifi.wlans.delete_ssid",
    "unifi.firewall.delete",
    "unifi.vpn.delete",
    "opnsense.system.reboot",
    "opnsense.system.firmware_update",
    "pfsense.system.reboot",
    "pfsense.system.firmware_update",
    "proxmox.node.shutdown",
    "proxmox.node.reboot",
    # Omada features are bare (no vendor prefix — legacy of being the original
    # adapter); these are the irreversible device/controller ops that warrant a
    # CRITICAL-priority change event (out-of-band notify + escalated audit).
    "bulk.device.factory_reset",
    "bulk.device.forget",
    "firmware.upgrade",  # also matches firmware.upgrade.batch
    "system.backup.restore",
)

# Feature families permitted to stage with ``controller_id = NULL`` — appliance-local
# daemon writes that have no vendor controller (the overlay/VPN plane). Centralized so
# the staging permit (``stage_change`` below) and the apply/discard site-grant guard
# (``adapter_omada_vpn.py``) reason about the SAME set. A controllerless change carries
# no ``site_id`` to bound it, so a *site-limited* operator must be denied on EVERY
# family listed here (audit Finding 1); the apply/discard guard is deliberately
# prefix-agnostic (it denies any ``controller_id is None`` change for a site-limited
# user), and ``tests/services/gateway/test_overlay_vpn_writes.py`` asserts that every
# prefix here is covered. Adding a family is a deliberate authz decision.
CONTROLLERLESS_FEATURE_PREFIXES: tuple[str, ...] = ("overlay.",)

#: The operations a staged change may carry. An action that is not a CRUD
#: verb (a reboot, a scrub) stages as ``create`` (a run of it is created).
#: Every ``_APPLY`` table must key on these (``tests/services/
#: test_staged_operation_vocabulary.py``): the TrueNAS scrub keyed on
#: ``start``, which this chokepoint refused, so it could never be staged.
STAGED_OPERATIONS: tuple[str, ...] = ("create", "update", "delete")

#: Feature prefix of a change staged and applied in the same request
#: (:meth:`AdapterStagingService.apply_now`): an endpoint or service that writes
#: to a device when called with ``force=true``. The row is the ledger entry for
#: that write (who, what, when, result). It has no stored applier, its payload
#: is kept with secrets redacted, and it can never be applied from the queue.
#: May target no controller (cameras, phones and PBXs are not controller rows);
#: the request that wrote it did its own authorization.
DIRECT_FEATURE_PREFIX = "direct."

#: How the failure reason begins of a part of a change to several devices that was closed
#: before its turn: nothing was sent to its device.
NEVER_SENT = ("not applied", "preflight refused: ")

#: Payload keys FreeSDN acts on later as its own word: the blob a storage upload reads,
#: which the end of the change deletes (``_cleanup_durable_artifact``); the mark that a
#: Proxmox guest change was reviewed (``hypervisor_guest_changes``); the step of a
#: distribution a row stands for, by which a stopped run is rebuilt and rolled back.
#: Dropped from what a caller stages, or refused with it (``stage_change``).
_OWN_PAYLOAD_KEYS = frozenset({"_artifact", "guest_change_version", "distribution_step"})

#: The payload key that completes a change's object where its target id does not name
#: one alone: the same service runs on every node, a snapshot's name is unique only
#: within its guest, and a port, radio or client only within its switch, access point
#: or site. Without it a waiting "restart corosync" on one node held back "start
#: corosync" on another. Only a key that names one object in one way belongs here: a
#: newer change must not pass an older one that spells the same object differently (a
#: MAC address). The page's ``olderChangeFirst`` must order by the same rule.
_TARGET_WITHIN: dict[str, str] = {
    "proxmox.node.service_action": "node",
    "proxmox.snapshot.create": "vmid",
    "proxmox.snapshot.delete": "vmid",
    "proxmox.snapshot.rollback": "vmid",
    "switch.port.bounce": "port_index",
    "switch.port.enabled": "port_index",
    "switch.port.poe": "port_index",
    "unifi.clients.block": "site",
    "unifi.clients.forget": "site",
    "unifi.clients.unblock": "site",
    "unifi.devices.port_override": "port_idx",
    "unifi.devices.set_port_poe": "port_idx",
    "unifi.radios.update": "radio",
    "unifi.switch.port_profile": "port_idx",
    "unifi.switch.power_cycle": "port_idx",
    "unifi.switch.set_poe": "port_idx",
    "unifi.switch.update_port": "port_idx",
    "pbx.inbound_route.delete": "cidnum",
}

#: The keys among them that the appliers read with ``int()``, and a number written
#: plainly. "05" or 5.0 may be port 5 as well: it counts as the same port as any other,
#: so the newer change is held rather than let past.
_NUMBERS_WITHIN = frozenset({"port_idx", "port_index", "vmid"})
_PLAIN_NUMBER = "^(0|[1-9][0-9]*)$"

# Backstop on un-applied changes a single org can accumulate. A runaway Connection
# / API loop staging writes (each also copies a durable artifact to disk) must not
# fill the queue + the persistent volume without bound. Generous — well above any
# realistic legitimate backlog (apply or discard to make room).
_MAX_PENDING_PER_ORG = 2000

#: Terminal-ish state for a change whose apply outcome is UNKNOWN -- the row was
#: left in ``applying`` past the TTL (typically a worker killed between the
#: device write and the terminal commit). Distinct from ``failed``, which
#: asserts the controller rejected the change. A row in this state is refused by
#: the apply guard and by unforced discard; the operator resolves it with
#: ``discard(force=True)`` after verifying the device, or a future sweep
#: reconciles it with a controller read-back.
STATUS_RECONCILIATION_REQUIRED = "reconciliation_required"
#: How the reason of a change begins whose apply was stopped: the sweep closed it, at least
#: ``APPLYING_TTL_SECONDS`` after it was sent.
APPLY_STOPPED = "apply timed out in the 'applying' state"


#: Transport failures that happen AFTER the request is on the wire. The device
#: may have applied the change even though we never saw the response, so the
#: outcome is UNKNOWN and the row must not claim the controller rejected it.
_UNKNOWN_OUTCOME_EXC_NAMES = frozenset(
    {
        # httpx
        "ReadTimeout",
        "WriteTimeout",
        "ReadError",
        "WriteError",
        "RemoteProtocolError",
        "DecodingError",
        # A body over the size cap: refused after the device answered.
        "ResponseTooLargeError",
        # aiohttp. ``SocketTimeoutError`` is the read-phase SUBCLASS of
        # ``ServerTimeoutError``; the MRO walk below catches it via the base, but
        # it is named here too so the intent is readable.
        "ServerTimeoutError",
        "SocketTimeoutError",
        "ServerDisconnectedError",
        "ClientPayloadError",
        # stdlib / asyncio
        "TimeoutError",
        "ConnectionResetError",
        "IncompleteReadError",
        # A redirect off the request's origin, not followed (S13): the device
        # answered the request, and a write it answered so may have been made.
        "RedirectNotFollowed",
        # The next hop of a redirect a device answered could not be reached.
        "FollowedHopNotReached",
    }
)

#: Connect-phase and pre-flight failures: the request never reached the device,
#: so recording ``failed`` IS a true statement.
_NEVER_SENT_EXC_NAMES = frozenset(
    {
        "ConnectError",
        "ConnectTimeout",
        # httpx: waiting to acquire a connection from the LOCAL pool. Nothing has
        # been sent, so this is a true failure, not an unknown outcome.
        "PoolTimeout",
        "InvalidURL",
        "UnsupportedProtocol",
        "ClientConnectorError",
        # aiohttp's connection-phase timeout subclass.
        "ConnectionTimeoutError",
        "AdapterReadOnlyError",
    }
)


#: The request, or its answer, was lost on the way. By name, as above.
_NO_ANSWER_EXC_NAMES = frozenset(
    {
        "TimeoutException",
        "NetworkError",
        "RemoteProtocolError",
        "ClientConnectionError",
        "TimeoutError",
        "ConnectionError",
        "IncompleteReadError",
    }
)

#: What is said of a change that ended at such a read, before it sent anything.
_NOTHING_WAS_SENT = "the device did not answer; nothing was sent"


class RepeatedOperationError(HTTPException):
    """409: the operation a change group carries out already ran as a group.

    A caller that can run the same operation again (a redelivered or retried Celery
    task) tells this apart from a refused write: it is not a failure to record or
    to retry by hand.
    """

    def __init__(self, detail: str) -> None:
        super().__init__(status.HTTP_409_CONFLICT, detail=detail)


def never_sent(exc: BaseException) -> bool:
    """True when ``exc`` (or one it wraps) is a connect-phase or pre-flight failure:
    the request never reached the device."""
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if {cls.__name__ for cls in type(cur).__mro__} & _NEVER_SENT_EXC_NAMES:
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _chain(exc: BaseException) -> list[BaseException]:
    """``exc`` and every error behind it."""
    seen: set[int] = set()
    chain: list[BaseException] = []
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        chain.append(cur)
        cur = cur.__cause__ or cur.__context__
    return chain


def _lost_its_first_read(exc: BaseException) -> bool:
    """Whether the device did not answer a read (``count_device_read``) that came before
    it took a write of the change. Not one that it answered with an error."""
    from app.adapters.apply_context import NOTHING_SENT_MARK

    chain = _chain(exc)
    names = {cls.__name__ for e in chain for cls in type(e).__mro__}
    return bool(names & _NO_ANSWER_EXC_NAMES) and any(
        getattr(e, NOTHING_SENT_MARK, False) is True for e in chain
    )


def outcome_is_unknown(exc: BaseException) -> bool:
    """True when ``exc`` leaves it genuinely unknown whether the device applied
    the change.

    ``failed`` is a positive assertion that the controller rejected the write
    (see the lifecycle on :class:`AdapterPendingChange`). A read timeout or a
    connection reset mid-response is not that: the request was already on the
    wire, so the device may have applied it and only the acknowledgement was
    lost. Those rows belong in ``reconciliation_required``.

    Walks the ``__cause__`` / ``__context__`` chain because adapters wrap
    transport errors in vendor-specific exception types. A connect-phase
    failure anywhere in the chain wins: nothing was sent, so ``failed`` is
    honest.

    Defaults to False. An unrecognised exception is usually a vendor API error
    (the device answered and said no) or a local logic error, and both are
    correctly ``failed``; only the transport-ambiguous set above is escalated,
    so the common case keeps its precise label. An error that says what became of the
    write (``AdapterKnownOutcomeError``) settles it, whatever request failed behind it.
    """
    if outcome_is_known(exc):
        return False
    chain = _chain(exc)

    # Match against each exception's whole MRO, not just its concrete class name.
    # These taxonomies are inheritance-based: aiohttp's ``SocketTimeoutError`` (a
    # read-phase failure) is a SUBCLASS of ``ServerTimeoutError``, so exact-name
    # matching classified it as a definite failure and invited the operator to
    # re-run a write the device may already have applied.
    names = {cls.__name__ for e in chain for cls in type(e).__mro__}
    if "AdapterOutcomeUnknownError" in names:
        # An acknowledged write followed by a failed READ is still uncertain,
        # including when that read failed before opening its own connection.
        return True
    from app.adapters.apply_context import NOTHING_SENT_MARK

    if any(getattr(e, NOTHING_SENT_MARK, False) is True for e in chain):
        # A read that failed before the apply sent any write (``count_device_read``).
        return False
    if names & _NEVER_SENT_EXC_NAMES:
        return False
    return bool(names & _UNKNOWN_OUTCOME_EXC_NAMES)


def _event_priority_for(feature: str, fallback: str = "normal") -> str:
    """Pick the right event priority based on the feature's blast radius."""
    if feature.startswith(_CATASTROPHIC_EVENT_PREFIXES):
        return "critical"
    return fallback


_OUTCOME_FROM_EVENT: dict[str, str] = {
    "controller.change.staged": "staged",
    "controller.change.applied": "applied",
    "controller.change.failed": "failed",
    "controller.change.discarded": "discarded",
}


async def _publish_change_event(
    change: Any,
    *,
    event_type: str,
    priority: str = "normal",
    actor_id: UUID | None = None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Publish a controller.change.* event + bump the Prometheus
    counter. Best-effort — never raises.

    The event bus is the single fan-out point: WebSocket forwarder
    (real-time UI), automation engine (rule matching → notifications +
    webhooks + scripts), and plugins all subscribe. A publish failure
    must never break the staging path.

    The Prometheus increment is co-located with the event so Grafana
    + alertmanager see exactly the same lifecycle the UI sees — no
    drift between the audit log, the event stream, and the metrics.
    """
    vendor = (change.feature or "").split(".", 1)[0] or "unknown"

    # Prometheus counter — separate try/except so a Prom failure
    # doesn't block the event bus publish (and vice versa).
    try:
        from app.core.metrics import staged_changes_total

        outcome = _OUTCOME_FROM_EVENT.get(event_type, "unknown")
        staged_changes_total.labels(
            vendor=vendor,
            operation=change.operation or "unknown",
            outcome=outcome,
        ).inc()
    except Exception:
        import logging

        logging.getLogger(__name__).debug(
            "metric increment skipped for %s",
            event_type,
            exc_info=True,
        )

    try:
        from app.core.events import (
            FABRIC_CONNECTIONS,
            Event,
            EventCategory,
            EventPriority,
            get_event_bus,
            running_connections,
        )

        # Map the string priority into the EventPriority enum. Default
        # to NORMAL if the caller passed an unknown value.
        try:
            ep = EventPriority(priority)
        except ValueError:
            ep = EventPriority.NORMAL

        payload: dict[str, Any] = {
            "change_id": str(change.id),
            # None for controllerless overlay.* daemon writes (not the string "None")
            "controller_id": str(change.controller_id) if change.controller_id else None,
            "feature": change.feature,
            "operation": change.operation,
            "target_id": change.target_id,
            "vendor": vendor,
            "status": change.status,
        }
        if change.site_id is not None:
            payload["site_id"] = str(change.site_id)
        if change.applied_at is not None:
            payload["applied_at"] = change.applied_at.isoformat()
        if actor_id is not None:
            payload["actor_id"] = str(actor_id)
        if extra:
            payload.update(extra)

        led_here = running_connections.get()
        await get_event_bus().publish(
            Event(
                event_type=event_type,
                category=EventCategory.CONTROLLER,
                priority=ep,
                payload=payload,
                organization_id=str(change.organization_id),
                source="staging",
                metadata={FABRIC_CONNECTIONS: list(led_here)} if led_here else {},
            )
        )
    except Exception:
        # The event bus is best-effort. A broken Redis pub/sub or a
        # subscriber raising MUST NEVER fail the apply / discard path.
        import logging

        log = logging.getLogger(__name__)
        # For catastrophic-priority events (rule/route/firewall deletes
        # — see ``_CATASTROPHIC_EVENT_PREFIXES``), escalate the log
        # level to ERROR and include the full payload so an operator
        # scraping logs can reconstruct the missed notification.
        # Subscribers downstream (automation, WebSocket forwarders)
        # won't see this event — alertmanager can match on the ERROR
        # log + counter to page someone for replay. Building a real
        # DLQ table is a planned future enhancement.
        is_catastrophic = (change.feature or "").startswith(
            _CATASTROPHIC_EVENT_PREFIXES
        ) or priority in ("critical", "high")
        if is_catastrophic:
            log.error(
                "DROPPED critical event %s for change=%s (feature=%s op=%s priority=%s payload=%s)",
                event_type,
                getattr(change, "id", "?"),
                change.feature,
                change.operation,
                priority,
                payload,
                exc_info=True,
            )
            # Best-effort Prometheus counter so dashboards can alert
            # on critical-event drops without parsing logs.
            try:
                from app.core.metrics import event_publish_failures_total

                event_publish_failures_total.labels(
                    vendor=vendor,
                    priority=priority,
                ).inc()
            except Exception:
                pass
        else:
            log.warning(
                "event bus publish failed for %s (change=%s)",
                event_type,
                getattr(change, "id", "?"),
                exc_info=True,
            )


# ── Defense-in-depth: payload keys that flow into Omada client URL ──
# At apply time, every ``build_applier`` may extract these keys from
# ``payload`` and pass them as positional args to Omada client methods
# that interpolate them into URL paths via f-strings (the client does
# NOT URL-encode path segments). Validate at stage time so a bad value
# never reaches the DB row, let alone the live controller.
#
# False positives (a legitimate JSON field named ``mac`` that doesn't
# flow into a URL) still satisfy the safe-id regex, so this is
# strictly defensive.
# Any string value that contains these tokens is a path-traversal
# attempt — refuse it regardless of which key carries it. The narrow
# regex here intentionally leaves room for legitimate dotted IPv4 /
# version strings, etc., while catching ``..``, ``/``, and ``\``.
_PATH_TRAVERSAL_RE = re.compile(r"\.\.|/|\\")


_ZFS_ID_ALLOWED = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]*$")


def _validate_structured_zfs_id(value: str) -> None:
    """Validate a ZFS snapshot id (``dataset/path@name``).

    A snapshot id legitimately contains ``/`` (the dataset path) and exactly one
    ``@``, so the generic URL-path guard's blanket ``/`` rejection is a false
    positive. This permits that structure while still refusing genuine traversal
    -- ``..``, backslashes, and control characters. The storage service re-runs
    its own strict ``_validate_snapshot_id`` when the change is applied.
    """
    if ".." in value or "\\" in value or not _ZFS_ID_ALLOWED.match(value):
        raise HTTPException(400, detail=f"snapshot_id is not a valid dataset@name id: {value!r}")


def _validate_url_path_payload_keys(payload: dict[str, Any]) -> None:
    from app.adapters.validation import validate_id, validate_mac

    mac_keys = {"mac", "switch_mac", "device_mac", "ap_mac"}
    # Keys whose value has a legitimate STRUCTURE that contains "/" -- a ZFS
    # snapshot id is ``dataset/path@name``. The generic ``*_id`` fallback below
    # would reject the "/" as traversal, but these never flow into a URL path
    # (storage stages to JSON-RPC params, not f-string URLs), and the storage
    # service applies its own strict ZFS validator at apply time. Real traversal
    # (``..``, ``\``) is still refused here.
    structured_path_keys = {"snapshot_id"}
    id_keys = {
        "wlan_id",
        "ssid_id",
        "portal_id",
        "backup_id",
        "template_id",
        "target_site_id",
        "schedule_id",
        "user_id",
        "admin_id",
        "policy_id",
        "operator_id",
        # Additional URL-path-bound keys.
        # Each of these flows into f-string-built Omada URLs in at
        # least one ``build_applier``; a path-traversal payload here
        # would short-circuit the staging gate.
        "change_id",
        "network_id",
        "route_id",
        "lag_id",
        "binding_id",
        "reservation_id",
        "rule_id",
        "port_id",
        "vlan_id",
    }

    for key, value in payload.items():
        if not isinstance(key, str):
            continue
        # Strict allow-list validators for known URL-path-bound keys.
        validator: Any = None
        if key in mac_keys:
            validator = validate_mac
        elif key in structured_path_keys:
            validator = _validate_structured_zfs_id  # allows / and @, blocks .. and \
        elif key in id_keys or key == "device_mac":
            validator = lambda v, _k=key: validate_id(v, label=_k)  # noqa: E731

        if validator is not None:
            if isinstance(value, str):
                validator(value)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        validator(item)

        # Defense-in-depth fallback: any string value at the top level
        # of the payload whose key SUFFIX suggests it might be
        # interpolated into a URL (``*_id``, ``*_mac``, ``id``, ``mac``)
        # but isn't in the strict allowlist above is still subjected to
        # the path-traversal regex. We deliberately do NOT recurse into
        # nested dicts — those frequently carry legitimate CIDRs, file
        # paths, or descriptions and would false-positive.
        if (
            validator is None
            and isinstance(key, str)
            and (key.endswith("_id") or key.endswith("_mac") or key in {"id", "mac"})
        ):
            if isinstance(value, str) and _PATH_TRAVERSAL_RE.search(value):
                raise HTTPException(
                    400,
                    detail=(f"payload[{key!r}] contains path-traversal characters"),
                )
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str) and _PATH_TRAVERSAL_RE.search(item):
                        raise HTTPException(
                            400,
                            detail=(
                                f"payload[{key!r}] list element contains path-traversal characters"
                            ),
                        )


#: Substrings that mark a key as secret in a same-request ledger payload, on
#: top of ``redact_secrets``' list. The payload is a description only (the write
#: runs from the request), so erring towards masking costs nothing.
_LEDGER_SECRET_MARKERS = (
    "password",
    "passwd",
    "passphrase",
    "psk",
    "secret",
    "token",
    "private",
    "credential",
    "community",
)


#: The Omada settings whose write takes the mark for "keep the stored one" (E255), so that
#: a form can send back what it read.
_KEEPS_WHAT_IS_MASKED = frozenset({"system.smtp", "monitoring.snmp"})


def _refuse_a_hidden_value(feature: str, payload: dict[str, Any], *, record: bool = False) -> None:
    """422 for a change that sends back the mark a read shows for a hidden value, FreeSDN's
    or the device's own asterisks: applied, it became the device's password or key (E1071).
    ``record``: the payload describes a write made elsewhere, which may have put asterisks
    in a secret's place itself (a phone's SIP password)."""
    from app.core.redaction import REDACTED_MARK, SETTINGS_MARK, hidden_value_sent
    from app.services.adapter_mikrotik_firewall import OPENED_FIELD

    marks = {REDACTED_MARK} if feature in _KEEPS_WHAT_IS_MASKED else {REDACTED_MARK, SETTINGS_MARK}
    # The rule as the page read it is compared, never sent.
    sent = {key: value for key, value in payload.items() if key != OPENED_FIELD}
    where = hidden_value_sent(sent, frozenset(marks), asterisks=not record)
    if where is not None:
        raise HTTPException(
            422,
            detail=(
                f"{where} was sent as the sign for a hidden value, which would become the value "
                "itself; nothing was changed. Send the value, or leave the field out."
            ),
        )


#: The changes that give somebody a login on a device, with the fields its password is in.
#: Not MikroTik's hotspot users: a guest's account without a password is a usual one.
_LOGIN_PASSWORDS: dict[str, tuple[str, ...]] = {
    "mikrotik.security.user": ("password",),
    "mikrotik.security.snmp.v3_user": ("authentication-password", "auth-password"),
    "mikrotik.ppp.secret": ("password",),
    "system.admin": ("password",),
    "hotspot.operator": ("password",),
    "vpn.openvpn.user": ("password",),
    "vpn.l2tp.user": ("password",),
    "vpn.pptp.user": ("password",),
    "vpn.sslvpn.user": ("password",),
    "unifi.radius.create_user": ("x_password",),
    "unifi.radius.update_user": ("x_password",),
    "unifi.hotspot.create_operator": ("x_password",),
}


def _refuse_an_empty_password(feature: str, operation: str, payload: dict[str, Any]) -> None:
    """422 for a login whose password is sent empty (E1570). A form sends its empty field
    for "not changed", and RouterOS takes that for a login without a password; whoever
    applied it saw the same asterisks as for a real one. A new user of the router that
    names none has none either."""
    data = payload.get("data")  # where a UniFi change may have its fields
    fields = data if isinstance(data, dict) else payload
    new = operation == "create"
    for name in _LOGIN_PASSWORDS.get(feature, ()):
        if name in fields and fields[name] in (None, ""):
            keep = "" if new else ", or leave the field out to keep the one it has"
            raise HTTPException(
                422,
                detail=(
                    f"{name} was sent empty, which would leave this login without one; "
                    f"nothing was changed. Send a value{keep}."
                ),
            )
    if new and feature == "mikrotik.security.user" and "password" not in fields:
        raise HTTPException(
            422,
            detail=(
                "A new user of the router needs a password: without one, anybody who knows "
                "the name could sign in. Nothing was changed."
            ),
        )


def redact_for_ledger(value: Any, _depth: int = 0) -> Any:
    """``redact_secrets``, plus any key whose name contains a secret marker."""
    from app.core.redaction import redact_secrets

    if _depth == 0:
        value = redact_secrets(value)
    if _depth > 20:
        return "***"
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key).lower()
            if any(marker in name for marker in _LEDGER_SECRET_MARKERS) and item not in (
                None,
                "",
            ):
                out[key] = "***"
            else:
                out[key] = redact_for_ledger(item, _depth + 1)
        return out
    if isinstance(value, list):
        return [redact_for_ledger(item, _depth + 1) for item in value]
    return value


def ledger_secrets(payload: Any) -> frozenset[str]:
    """The secrets a write sends, for the mask of the answer stored for it: every value
    under a secret's name (``secret_values``), and every text of ``SHORT_SECRET``
    characters or more that the ledger's copy hides (``redact_for_ledger``, whose
    markers are wider: a direct write's ``new_psk`` was hidden in the ledger and no
    secret's name to the mask). A shorter one hidden
    only by a marker is a flag ("yes", "1" under a ``private_`` name), and as a secret
    it would mask whole every text of the answer that holds it."""
    from app.core.redaction import SHORT_SECRET, secret_values

    found: set[str] = set(secret_values(payload))

    def walk(sent: Any, kept: Any, depth: int) -> None:
        if depth > 20:
            return
        if isinstance(sent, str):
            text = sent.strip()
            if kept != sent and len(text) >= SHORT_SECRET and text.strip("*"):
                found.add(text)
        elif isinstance(sent, dict) and isinstance(kept, dict):
            for key, item in sent.items():
                walk(item, kept.get(key), depth + 1)
        elif isinstance(sent, list) and isinstance(kept, list) and len(sent) == len(kept):
            for item, kept_item in zip(sent, kept, strict=True):
                walk(item, kept_item, depth + 1)

    walk(payload, redact_for_ledger(payload), 0)
    return frozenset(found)


def turn_holder(feature: str | None) -> str:
    """Who holds a device's turn while a change of ``feature`` is applied to it."""
    return f"a change ({feature})"


async def controller_slot_key_for(db: AsyncSession, controller_id: UUID | None) -> str | None:
    """The device slot (``app/core/device_slot.py``) of a controller row, or None."""
    if controller_id is None:
        return None
    from types import SimpleNamespace

    from app.core.device_slot import controller_slot_key
    from app.db.models import Controller

    # freesdn:include-deleted -- only the device's address is read, to name its
    # slot; whether the controller may be written to is decided elsewhere.
    row = (
        await db.execute(
            select(Controller.host, Controller.config).where(Controller.id == controller_id)
        )
    ).first()
    if row is None or not isinstance(row[0], str):
        return None
    config = row[1] if isinstance(row[1], dict) else {}
    if config.get("paired_from") == "voip.pbx":
        # The PBX has a row of its own, and only that one follows a new address. Reads and
        # direct writes take their turn by it (``pbx_slot_key``).
        from app.core.device_slot import pbx_slot_key
        from app.modules.voip.models import PBX

        # freesdn:include-deleted -- as above, only to name its slot.
        address = await db.scalar(select(PBX.ip_address).where(PBX.id == controller_id))
        return pbx_slot_key(SimpleNamespace(id=controller_id, ip_address=address))
    return controller_slot_key(
        SimpleNamespace(
            id=controller_id, host=row[0], connection_mode=config.get("connection_mode", "local")
        )
    )


@dataclass
class GroupMember:
    """One device's part of a change that spans several devices.

    ``preflight`` runs, for every member, before any member is applied; it
    returns a reason to refuse, or None. ``perform`` makes this member's
    device write. ``compensate(result)`` undoes an applied member's write when
    a later member fails; it is optional and runs through the chokepoint as
    its own ledger row.
    """

    key: str
    organization_id: UUID
    controller_id: UUID | None
    feature: str
    operation: str
    payload: dict[str, Any]
    perform: Callable[[], Awaitable[Any]]
    preflight: Callable[[], Awaitable[str | None]] | None = None
    compensate: Callable[[Any], Awaitable[Any]] | None = None
    site_id: UUID | None = None
    target_id: str | None = None
    #: The device's slot when the member has no controller row (see apply_change).
    slot_key: str | None = None
    #: What FreeSDN itself notes in the payload (``_OWN_PAYLOAD_KEYS``), and what a
    #: person confirmed for the change (``device_writes.yes_answers``).
    own_payload: dict[str, Any] | None = None


@dataclass
class MemberOutcome:
    key: str
    change_id: UUID | None
    #: applied | failed | not_applied | reconciliation_required | compensated
    status: str
    reason: str | None = None
    result: Any = None

    def __post_init__(self) -> None:
        # The reason can carry a device's text (an adapter's error), and it is stored:
        # a group step's detail, a closed member's failure, a distribution's results.
        if isinstance(self.reason, str):
            self.reason = storable_text(self.reason)


@dataclass
class GroupOutcome:
    group_id: UUID
    members: list[MemberOutcome] = field(default_factory=list)
    preflight_refused: bool = False
    #: Why this request stopped owning its group (``taken``, ``unrecorded``), or None.
    taken_over: str | None = None

    @property
    def applied(self) -> bool:
        """True only when every member's write was accepted (and not undone), and the
        group is not one the sweep closed as interrupted while its request was quiet."""
        return (
            bool(self.members)
            and self.taken_over is None
            and all(m.status == "applied" for m in self.members)
        )


#: How long apart a close of a row its request claimed and never sent
#: (``_fail_if_still_applying``) is tried again when the database fails it (row 26):
#: the renewal had failed already, and a row left ``applying`` is marked unknown by
#: the sweep five minutes on, although nothing reached the device.
UNSENT_CLOSE_RETRY_DELAYS: tuple[float, ...] = (0.5, 2.0, 5.0)

#: Applies that send a large file to the device (``LONG_APPLYING_TTL_SECONDS``).
LONG_APPLYING_FEATURES = ("proxmox.storage.upload",)

#: A change group's phases while its request is working on it (see AdapterChangeGroup).
GROUP_OPEN_PHASES = ("staged", "applying", "compensating")


class AdapterStagingService:
    """Centralised staging + apply for managed-controller writes."""

    # Maximum time a row may remain in ``applying`` before opportunistic
    # callers move it to ``reconciliation_required``. A successful apply
    # finishes in well
    # under this window even on slow controllers; anything that's been
    # in ``applying`` longer almost certainly hit a worker crash or a
    # network timeout that wasn't trapped.
    APPLYING_TTL_SECONDS: int = 300
    #: The same for an apply that sends a large file (``LONG_APPLYING_FEATURES``): a
    #: 4 GiB ISO to Proxmox stays ``applying`` far past five minutes, and was taken over
    #: while the device still received it (release gate 20, G20-1). A stopped one is
    #: still moved, after this long.
    LONG_APPLYING_TTL_SECONDS: int = 2 * 3600
    #: A change group whose request has not recorded a step for this long has stopped.
    #: A step is one member's apply, which the row's own limit above bounds; three
    #: times that leaves room for a slow device without mistaking a live group.
    GROUP_STALE_SECONDS: int = 900

    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        #: The outcome each apply committed for its change (failed or unknown), kept
        #: for a change group: the row can move on before the group reads it again.
        self._recorded: dict[UUID, str] = {}

    # ── Mode detection ──────────────────────────────────────────────────

    async def _recover_stale_applying(self, organization_id: UUID | None = None) -> int:
        """Move rows stuck in ``applying`` past the TTL to
        ``reconciliation_required`` so they don't poison the queue forever.

        NOT ``failed``. ``failed`` means "the controller rejected it" (see the
        lifecycle in :class:`AdapterPendingChange`), and that is precisely what
        we do NOT know here. ``apply_change`` commits ``applying`` *before*
        calling the remote applier, so a row that never reached a terminal state
        may have been: never sent, sent and rejected, or **sent and accepted**
        with the process dying before the terminal commit. The in-process error
        paths already make a best-effort second commit of ``applied`` when the
        device write demonstrably happened; what lands here is the residue —
        chiefly a worker killed mid-apply, where no ``except`` block ever ran.

        Calling that ``failed`` invites the operator to re-stage a
        non-idempotent create/delete/reboot that already took effect on the
        device. ``reconciliation_required`` says the honest thing: the outcome
        is unknown and the device must be checked. Both the apply and (unforced)
        discard guards refuse any non-``pending`` status, so such a row cannot
        be re-applied by the ordinary path; ``discard(force=True)`` is the
        operator's escape hatch once they have verified the device.

        Returns the number of rows moved. Best-effort: any DB error is swallowed
        because this is a maintenance hook attached to normal queue traffic, not
        an authoritative cleanup. A future scheduled task can replace this with a
        stricter sweep that performs an actual controller read-back.
        """
        now = datetime.now(UTC)
        cutoff = case(
            (
                AdapterPendingChange.feature.in_(LONG_APPLYING_FEATURES),
                now - timedelta(seconds=self.LONG_APPLYING_TTL_SECONDS),
            ),
            else_=now - timedelta(seconds=self.APPLYING_TTL_SECONDS),
        )
        stale = and_(
            AdapterPendingChange.status == "applying", AdapterPendingChange.updated_at < cutoff
        )
        under_way: list[UUID] = []
        with suppress(Exception):
            under_way = await self._still_under_way(stale)
        stmt = (
            update(AdapterPendingChange)
            .where(stale, AdapterPendingChange.id.not_in(under_way))
            .values(
                status=STATUS_RECONCILIATION_REQUIRED,
                failure_reason=case(
                    (
                        AdapterPendingChange.feature == "switch.port.bounce",
                        func.concat(
                            f"{APPLY_STOPPED}: port ",
                            AdapterPendingChange.payload["port_index"].astext,
                            " may be switched off. Look at the switch, and switch the port on "
                            "if it is off.",
                        ),
                    ),
                    else_=(
                        f"{APPLY_STOPPED}: the outcome on the "
                        "controller is UNKNOWN. Verify the device before re-staging - "
                        "the change may already have been applied."
                    ),
                ),
            )
        )
        if organization_id is not None:
            stmt = stmt.where(AdapterPendingChange.organization_id == organization_id)
        try:
            result = await self.db.execute(stmt)
            await self.db.commit()
            moved = int(cast(CursorResult[Any], result).rowcount or 0)
        except Exception:
            await self.db.rollback()
            moved = 0
        if organization_id is None:
            # The scheduled sweep (every minute, every tier): after the rows above,
            # so a stopped group's member left ``applying`` is already unresolved.
            await self._recover_stale_groups()
        return moved

    async def _still_under_way(self, stale: Any) -> list[UUID]:
        """The ``stale`` rows whose apply still holds its device's turn. A guarded OPNsense
        load waits for its answer, looks whether FreeSDN still gets in and puts back, and
        renews its turn all that time: taken over meanwhile, its outcome was lost. A worker
        that stopped loses the turn within a heartbeat, and a later sweep moves its row. A
        distribution's step counts too, but only while its group is not stale itself: then
        the row goes with it (``_recover_stale_groups``)."""
        from app.core.device_slot import device_slots, gateway_slot_key
        from app.modules.firewall.models import GatewayConnection

        cutoff = datetime.now(UTC) - timedelta(seconds=self.GROUP_STALE_SECONDS)
        going_on = select(AdapterChangeGroup.id).where(
            AdapterChangeGroup.phase.in_(GROUP_OPEN_PHASES),
            AdapterChangeGroup.updated_at >= cutoff,
        )
        found = await self.db.execute(
            select(
                AdapterPendingChange.id,
                AdapterPendingChange.feature,
                AdapterPendingChange.controller_id,
                AdapterPendingChange.payload["gateway_id"].astext,
            ).where(
                stale,
                or_(
                    AdapterPendingChange.group_id.is_(None),
                    AdapterPendingChange.group_id.in_(going_on),
                ),
            )
        )
        under_way: list[UUID] = []
        for change_id, feature, controller_id, gateway_id in found.all():
            key = await controller_slot_key_for(self.db, controller_id)
            # Only a same-request row's ``gateway_id`` is FreeSDN's own word.
            if key is None and gateway_id and feature.startswith(DIRECT_FEATURE_PREFIX):
                # freesdn:include-deleted -- only the device's address is read, to name
                # its slot.
                gateway = await self.db.get(GatewayConnection, UUID(gateway_id))
                key = gateway_slot_key(gateway) if gateway is not None else None
            holders = await asyncio.to_thread(device_slots.holders, key) if key else []
            if any(held.get("holder") == turn_holder(feature) for held in holders):
                under_way.append(change_id)
        return under_way

    async def _recover_stale_groups(self) -> int:
        """Account for every member of a change group whose request stopped.

        A group's request records each step on the group row (``updated_at``); an
        open group (staged, applying or compensating) with no step for
        ``GROUP_STALE_SECONDS`` was cut short: a worker restart, a lost database
        connection, a cancelled request. Its members still ``pending`` never reached
        their device and are closed as not applied; a member left ``applying`` has
        been moved to ``reconciliation_required`` by the row sweep; the group
        becomes ``interrupted`` with a count of its members' states. Nothing is
        retried and nothing is undone: an applied member stays applied for an
        operator to keep or remove, because undoing it without knowing what the
        rest of the group did could break a change that in fact went through.

        A same-request row outside any open group (no group, a group with no plan
        row because it was grouped before 27.01, or a group already closed) that is
        still ``pending`` that long is closed the same way: such a row is never
        applied from the queue.

        Every organization's groups, from the scheduled task only (a request's
        opportunistic sweep leaves them to it). Returns how many rows were closed.
        Best effort, like the row sweep.
        """
        cutoff = datetime.now(UTC) - timedelta(seconds=self.GROUP_STALE_SECONDS)
        closed = 0
        try:
            groups = (
                (
                    await self.db.execute(
                        select(AdapterChangeGroup)
                        .where(
                            AdapterChangeGroup.phase.in_(GROUP_OPEN_PHASES),
                            AdapterChangeGroup.updated_at < cutoff,
                        )
                        .order_by(AdapterChangeGroup.updated_at)
                        .limit(100)
                        .with_for_update(skip_locked=True)
                    )
                )
                .scalars()
                .all()
            )
            for group in groups:
                result = await self.db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.group_id == group.id,
                        AdapterPendingChange.status == "pending",
                    )
                    .values(
                        status="failed",
                        failure_reason=(
                            "not applied: the request making this change to several "
                            "devices stopped before it reached this device"
                        ),
                    )
                )
                closed += int(cast(CursorResult[Any], result).rowcount or 0)
                counts = (
                    await self.db.execute(
                        select(AdapterPendingChange.status, func.count())
                        .where(AdapterPendingChange.group_id == group.id)
                        .group_by(AdapterPendingChange.status)
                        .order_by(AdapterPendingChange.status)
                    )
                ).all()
                summary = ", ".join(f"{n} {s}" for s, n in counts) or "no rows"
                states = {state: int(n) for state, n in counts}
                if (
                    group.phase == "applying"
                    and set(states) == {"applied"}
                    and states["applied"] == group.member_count
                ):
                    # Every member applied and the request stopped before recording
                    # its last step: the change went through, as the request answered.
                    group.detail = (
                        f"every member applied ({summary}); its request stopped before "
                        "recording that"
                    )
                    group.phase = "finished"
                    continue
                group.detail = (
                    f"its request stopped while {group.phase} ({summary}); nothing was "
                    "retried or undone: check the devices of the applied and unresolved "
                    "members"
                )[:1000]
                group.phase = "interrupted"
            result = await self.db.execute(
                update(AdapterPendingChange)
                .where(
                    # No group, or no open group: a group with no plan row (grouped
                    # before 27.01), or one already closed when the row was written.
                    or_(
                        AdapterPendingChange.group_id.is_(None),
                        ~select(AdapterChangeGroup.id)
                        .where(
                            AdapterChangeGroup.id == AdapterPendingChange.group_id,
                            AdapterChangeGroup.phase.in_(GROUP_OPEN_PHASES),
                        )
                        .exists(),
                    ),
                    AdapterPendingChange.feature.startswith(DIRECT_FEATURE_PREFIX),
                    AdapterPendingChange.status == "pending",
                    AdapterPendingChange.updated_at < cutoff,
                )
                .values(
                    status="failed",
                    failure_reason=(
                        "not applied: the request that recorded this change stopped "
                        "before it reached the device"
                    ),
                )
            )
            closed += int(cast(CursorResult[Any], result).rowcount or 0)
            # An interrupted group whose every member is now applied (its last member
            # answered after the sweep, or its request could not record its end): the
            # change went through, as its request answered.
            applied_rows = (
                select(func.count())
                .where(
                    AdapterPendingChange.group_id == AdapterChangeGroup.id,
                    AdapterPendingChange.status == "applied",
                )
                .correlate(AdapterChangeGroup)
                .scalar_subquery()
            )
            other_rows = (
                select(AdapterPendingChange.id)
                .where(
                    AdapterPendingChange.group_id == AdapterChangeGroup.id,
                    AdapterPendingChange.status != "applied",
                )
                .correlate(AdapterChangeGroup)
                .exists()
            )
            await self.db.execute(
                update(AdapterChangeGroup)
                .where(
                    AdapterChangeGroup.phase == "interrupted",
                    AdapterChangeGroup.member_count == applied_rows,
                    ~other_rows,
                )
                .values(
                    phase="finished",
                    detail="every member applied after its request stopped; nothing is left to check",
                    updated_at=func.now(),
                )
                .execution_options(synchronize_session=False)
            )
            await self.db.commit()
        except Exception:
            _log.warning("could not sweep stopped change groups", exc_info=True)
            with suppress(Exception):
                await self.db.rollback()
            return 0
        if groups:
            _log.warning("closed %d stopped change group(s), %d row(s)", len(groups), closed)
        return closed

    @staticmethod
    def is_read_only() -> bool:
        """Returns True when controller writes are gated.

        A single, platform-wide flag: ``ADAPTER_READ_ONLY``. The legacy
        per-vendor ``OMADA_READ_ONLY`` is no longer OR'd in — one clear state
        (read-only ↔ read-write) governs every adapter, so an operator never
        has to reason about which of several flags is winning. The code default
        is fail-safe True; the shipped deployment default is read-write (see
        docker-compose ``ADAPTER_READ_ONLY``). Resolved at call time so the
        Settings-UI runtime toggle takes effect without a restart.
        """
        from app.core.runtime_flags import is_adapter_read_only

        return is_adapter_read_only()

    async def read_only_now(self) -> bool:
        """``is_read_only`` for a write gate, read off the event loop.

        On the event loop an expired cache is answered with the value this
        process last read while a background refresh runs, so a process that sat
        idle answers once with a value of any age: on the lab (2026-12-09) an
        apply was refused as read-only a minute after the switch was turned off,
        and the same window lets a write through just after it is turned on. The
        switch is read again first, Postgres included (``refresh_adapter_read_only``),
        so an apply acts on what it is now, in every process: not on the cache's few
        seconds, nor on a save another process made whose Valkey update was missed
        (RO-1).
        """
        from app.core.runtime_flags import refresh_adapter_read_only

        await refresh_adapter_read_only()
        return await asyncio.to_thread(self.is_read_only)

    # ── Stage ───────────────────────────────────────────────────────────

    async def _grant_site(self, site_id: UUID | None, controller_id: UUID | None) -> UUID | None:
        """The site a change acts on, for the per-user grant checks.

        Its own ``site_id``, else its controller's site. The per-gateway routes stage
        controller-scoped changes with ``site_id=None``, so every grant check keyed on
        ``change.site_id`` let them through: a read-only site grant could stage and
        apply on its site's gateway, and a site-limited user's pending list left out
        the changes they had just staged there (lab, 2026-12-10). A controller always
        belongs to a site (``core.controllers.site_id`` is NOT NULL), and the
        controller resolver already requires a grant for it, so this narrows nothing
        a site-limited user could reach before.
        """
        if site_id is not None or controller_id is None:
            return site_id
        # Only a site-limited user's checks depend on the site; skip the lookup for
        # everyone else (and in system context).
        if not getattr(current_user_var.get(), "is_site_limited", False):
            return site_id
        from app.db.models import Controller

        # freesdn:include-deleted -- a removed controller still names the site its
        # queued changes were for; dropping it would lift the grant check.
        return await self.db.scalar(
            select(Controller.site_id).where(Controller.id == controller_id)
        )

    async def stage_change(
        self,
        *,
        organization_id: UUID,
        controller_id: UUID | None,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        site_id: UUID | None = None,
        omada_site_id: str | None = None,
        target_id: str | None = None,
        notes: str | None = None,
        actor_id: UUID | None = None,
        change_id: UUID | None = None,
        group_id: UUID | None = None,
        _in_request: bool = False,
        _commit: bool = True,
        _own: dict[str, Any] | None = None,
    ) -> AdapterPendingChange:
        """Record a write intent. Does NOT touch the controller.

        Internal callers may supply a stable ID; a duplicate raises IntegrityError.
        This never updates or resets an existing operation. ``_commit=False``
        (a change group) flushes the row and leaves the commit, the stale-row
        sweep and the event to the caller, which writes every member at once.
        ``_own`` is what FreeSDN itself notes in the payload (``OWN_KEYS``): in
        ``payload`` such a key is a caller's, and is dropped.
        """
        is_direct = feature.startswith(DIRECT_FEATURE_PREFIX)
        if is_direct != _in_request:
            # A ``direct.`` row has no applier; only apply_now may write one, and
            # apply_now writes nothing else.
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail=f"feature {feature!r} cannot be staged here",
            )
        if feature.startswith("proxmox.sdn."):
            from app.adapters.proxmox.sdn import WRITE_BLOCKED

            raise HTTPException(409, detail=WRITE_BLOCKED)
        # Containment guard: controller_id may be NULL ONLY for the appliance-local
        # daemon families in CONTROLLERLESS_FEATURE_PREFIXES (the ``overlay.*`` VPN
        # plane today — no vendor controller). Every other feature MUST target a
        # controller, preserving the controller-bound write plane's "every staged
        # change has a controller" invariant despite the column now being nullable
        # (migration 004). Without this, a future non-overlay write staged with a NULL
        # controller would skip the controller-grant authz the apply path keys on
        # ``controller_id is not None``.
        if (
            controller_id is None
            and not is_direct
            and not feature.startswith(CONTROLLERLESS_FEATURE_PREFIXES)
        ):
            allowed = ", ".join(p + "*" for p in CONTROLLERLESS_FEATURE_PREFIXES)
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail=f"feature {feature!r} requires a controller_id (only {allowed} may be controllerless)",
            )
        if operation not in STAGED_OPERATIONS:
            # Caller/input error — surface as 400, not a bare ValueError that
            # the global handler would turn into an opaque 500.
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail=f"operation must be create|update|delete, got {operation!r}",
            )
        # Per-user site grant: a staged write targets ``site_id``;
        # a site-limited caller may only stage into sites they're granted.
        # This is the shared chokepoint — every per-domain stage endpoint
        # (bulk / mikrotik / pfsense / opnsense / ...) funnels through here,
        # so a single guard at this layer covers callers that never thread
        # ``current_user``. Reads the request-scoped contextvar; no-op for
        # super_admin / org_admin / grant-less users and in system context.
        grant_site = await self._grant_site(site_id, controller_id)
        assert_site_access_for_request(grant_site, detail="site not found")
        # A read-only site grant sees the site but may not change its devices.
        assert_site_write_for_request(grant_site)
        # Defense-in-depth: target_id and well-known URL-path payload
        # keys flow into Omada client URLs at apply time (the client
        # does NOT URL-encode path segments). Reject malformed values
        # here so they never reach the DB row, let alone the live
        # controller.
        from app.adapters.validation import validate_id

        if is_direct:
            # A same-request row is a record only: no applier ever builds a URL
            # from it, and the request already validated what it sent.
            if target_id is not None:
                target_id = str(target_id)[:128]
        else:
            if target_id is not None:
                validate_id(target_id, label="target_id")
            _validate_url_path_payload_keys(payload or {})
            from app.services.adapter_mikrotik_clears import (
                refuse_odd_names,
                refuse_other_ports,
                refuse_scripts,
            )

            refuse_odd_names(feature, payload or {}, staged=True)
            refuse_scripts(feature, payload or {}, staged=True)
            refuse_other_ports(feature, payload or {}, staged=True)

        # ``confirmed`` is a reserved APPLY-TIME control — the destructive-op
        # preflights read it, and apply_change overwrites it with the apply
        # request's flag. It is never durable staged data, so strip it here: a
        # direct-API caller must not be able to pre-seed a confirmation into the
        # stored payload (which would otherwise persist and ride into the applier
        # body). Confirmation is supplied by the sanctioned apply request only.
        # ``confirm_cut_off`` is the direct writes' flag of the same kind, kept in the record
        # as what a person said yes to (E782).
        # The same for what FreeSDN notes there about its own changes (``OWN_KEYS``): a
        # caller's would make up a load that cut FreeSDN off, a load FreeSDN may change
        # and discard, or a restart that was asked about; and for what it acts on later as
        # its own word (``_OWN_PAYLOAD_KEYS``). FreeSDN's own code gives them as ``_own``.
        from app.services.opnsense_waiting_loads import OWN_KEYS

        if (
            isinstance(payload, dict)
            and "guest_change_version" in payload
            and "guest_change_version" not in (_own or {})
        ):
            # Without the mark the plan is a payload no applier reads as one.
            raise HTTPException(
                400,
                detail=(
                    "guest_change_version marks a change of a Proxmox guest that was reviewed "
                    "on the guest's own page; only that page can stage one. Nothing was staged: "
                    "make the change there"
                ),
            )
        reserved = OWN_KEYS | _OWN_PAYLOAD_KEYS | {"confirmed", "confirm_cut_off"}
        if isinstance(payload, dict) and not reserved.isdisjoint(payload):
            payload = {k: v for k, v in payload.items() if k not in reserved}
        if not is_direct and operation != "delete":
            # A same-request row is the ledger's own masked copy (apply_now asked before it
            # was masked); a delete sends no values.
            _refuse_a_hidden_value(feature, payload or {})
            _refuse_an_empty_password(feature, operation, payload or {})
        if _own:
            payload = {**(payload or {}), **_own}
        from app.services.adapter_proxmox_payload import refuse_two_guests, refuse_unknown_keys

        refuse_two_guests(feature, payload or {}, target_id)
        refuse_unknown_keys(feature, payload or {}, staged=True)
        if feature == "proxmox.vm.guest_agent_exec":
            from app.services.adapter_proxmox_vm import mark_guest_command

            payload = mark_guest_command(payload)

        # Opportunistic recovery: any rows stuck in ``applying`` past
        # the TTL get flipped to ``failed`` so the queue stays clean.
        if _commit:
            await self._recover_stale_applying(organization_id)

        # DoS hygiene: bound the un-applied (pending) backlog per org so a runaway
        # Connection / API loop can't fill the queue + durable-artifact volume.
        # A same-request row leaves ``pending`` before the request returns, so it
        # never adds to the backlog and is not refused because of it.
        pending_count = (
            0
            if is_direct
            else (
                await self.db.execute(
                    select(func.count())
                    .select_from(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.organization_id == organization_id,
                        AdapterPendingChange.status == "pending",
                    )
                )
            ).scalar()
            or 0
        )
        if pending_count >= _MAX_PENDING_PER_ORG:
            # Legitimate quota/backpressure condition — surface as 429 (Too
            # Many Requests) so the caller can back off and apply/discard,
            # rather than a bare ValueError masquerading as a 500 server fault.
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"pending-change limit reached for this organization "
                    f"({_MAX_PENDING_PER_ORG}); apply or discard some before staging more"
                ),
            )

        change = AdapterPendingChange(
            organization_id=organization_id,
            controller_id=controller_id,
            site_id=site_id,
            omada_site_id=omada_site_id,
            feature=feature,
            operation=operation,
            target_id=target_id,
            payload=payload,
            status="pending",
            notes=notes,
            created_by=actor_id,
            group_id=group_id,
        )
        from app.services.hypervisor_firewall_operations import FEATURE as FIREWALL_FEATURE
        from app.services.hypervisor_firewall_operations import LEGACY_FEATURES as FIREWALL_LEGACY
        from app.services.hypervisor_firewall_operations import validated_plan as firewall_plan

        if feature in FIREWALL_LEGACY:
            raise HTTPException(400, detail="Use the reviewed firewall operation endpoint")
        if feature == FIREWALL_FEATURE:
            if change_id is None:
                raise HTTPException(400, detail="Use the reviewed firewall operation endpoint")
            change.id = change_id
            firewall_plan(change)
        from app.services.hypervisor_task_control import FEATURE as TASK_STOP_FEATURE
        from app.services.hypervisor_task_control import validated_plan as task_stop_plan

        if feature == TASK_STOP_FEATURE:
            if change_id is None:
                raise HTTPException(400, detail="Use the reviewed hypervisor task-stop endpoint")
            change.id = change_id
            task_stop_plan(change)
        from app.services.hypervisor_backup_jobs import FEATURE as BACKUP_JOB_FEATURE
        from app.services.hypervisor_backup_jobs import validated_plan as backup_job_plan

        if feature == BACKUP_JOB_FEATURE:
            if change_id is None:
                raise HTTPException(400, detail="Use the reviewed hypervisor backup job endpoint")
            change.id = change_id
            backup_job_plan(change)
        from app.services.hypervisor_storage_operations import FEATURES as STORAGE_FEATURES
        from app.services.hypervisor_storage_operations import validated_plan as storage_plan

        if feature in STORAGE_FEATURES:
            if change_id is None:
                raise HTTPException(400, detail="Use the reviewed hypervisor storage endpoint")
            change.id = change_id
            storage_plan(change)
        from app.services.hypervisor_certificates import FEATURES as CERTIFICATE_FEATURES
        from app.services.hypervisor_certificates import validated_plan as certificate_plan

        if feature in CERTIFICATE_FEATURES:
            if change_id is None:
                raise HTTPException(400, detail="Use the reviewed hypervisor certificate endpoint")
            change.id = change_id
            certificate_plan(change)
        from app.services.hypervisor_cluster_operations import FEATURES
        from app.services.hypervisor_cluster_operations import validated_plan as cluster_plan

        if feature in FEATURES:
            cluster_plan(change)
        if feature in {"proxmox.vm.create", "proxmox.container.create"}:
            from app.services.hypervisor_creation import validated_plan

            # Validate before add/flush so a generic staging client cannot
            # persist a plaintext root password, even in a rejected intent.
            if change_id is None:
                raise HTTPException(400, detail="Use the reviewed hypervisor creation endpoint")
            change.id = change_id
            validated_plan(change)
        if change_id is not None:
            change.id = change_id
            # Keep a duplicate stable ID from aborting the caller's outer
            # transaction (and expiring its authenticated principal/target).
            async with self.db.begin_nested():
                self.db.add(change)
                await self.db.flush()
        else:
            self.db.add(change)
        if not _commit:
            await self.db.flush()
            return change
        await self.db.commit()
        await self.db.refresh(change)
        await _publish_change_event(
            change,
            event_type="controller.change.staged",
            priority="normal",
            actor_id=actor_id,
        )
        return change

    # ── List / filter ───────────────────────────────────────────────────

    async def list_pending(
        self,
        *,
        organization_id: UUID,
        controller_id: UUID | None = None,
        site_id: UUID | None = None,
        feature_prefixes: list[str] | None = None,
        feature_prefix: str | None = None,
        status_filter: str | None = "pending",
        limit: int = 200,
    ) -> list[AdapterPendingChange]:
        """Return pending changes for the org, optionally narrowed.

        ``feature_prefixes`` (preferred) accepts multiple prefixes that
        are OR'd together (e.g. ``["bulk.", "site."]`` for the bulk page).
        ``feature_prefix`` (legacy single-value) is still honoured for
        callers that have only one prefix to filter on.
        """
        # Opportunistic recovery before listing — operators inspecting
        # the queue should see ``failed`` for stale rows, not the
        # misleading ``applying``.
        await self._recover_stale_applying(organization_id)
        stmt = select(AdapterPendingChange).where(
            AdapterPendingChange.organization_id == organization_id,
        )
        if controller_id is not None:
            stmt = stmt.where(AdapterPendingChange.controller_id == controller_id)
        if site_id is not None:
            stmt = stmt.where(AdapterPendingChange.site_id == site_id)
        # Per-user site grant: the per-domain ``/changes`` list
        # endpoints (mikrotik / pfsense / opnsense / bulk / by-gateway)
        # scope only on org + controller_id — a site-limited operator
        # listing a controller that spans sibling sites would otherwise
        # see staged rows for sites they don't hold a grant on. AND the
        # caller's granted-site predicate into the query at this shared
        # chokepoint. ``true()`` (no-op) for super_admin / org_admin /
        # grant-less users and in system context.
        request_user = current_user_var.get()
        scope = site_scope_filter(request_user, AdapterPendingChange.site_id)
        if getattr(request_user, "is_site_limited", False):
            # A controller-scoped change (no site of its own) counts as its controller's.
            from app.db.models import Controller

            # freesdn:include-deleted -- see _grant_site.
            granted_controllers = select(Controller.id).where(
                site_scope_filter(request_user, Controller.site_id)
            )
            scope = or_(
                scope,
                and_(
                    AdapterPendingChange.site_id.is_(None),
                    AdapterPendingChange.controller_id.in_(granted_controllers),
                ),
            )
        stmt = stmt.where(scope)
        prefixes = list(feature_prefixes or [])
        if feature_prefix is not None:
            prefixes.append(feature_prefix)
        # Drop empty strings to avoid "LIKE %" returning everything.
        prefixes = [p for p in prefixes if p]
        if prefixes:
            stmt = stmt.where(or_(*[AdapterPendingChange.feature.like(f"{p}%") for p in prefixes]))
        if status_filter is not None:
            stmt = stmt.where(AdapterPendingChange.status == status_filter)
        if status_filter is None:
            # Do not let a row the operator still has to act on (pending, applying,
            # awaiting reconciliation) or a long-running or unverified provider task
            # disappear behind hundreds of newer historical rows in the bounded
            # drawer: its Apply all applied only the pending rows it was shown.
            stmt = stmt.order_by(
                case(
                    (
                        AdapterPendingChange.status.in_(
                            ["pending", "applying", "reconciliation_required"]
                        ),
                        0,
                    ),
                    (
                        (AdapterPendingChange.status == "applied")
                        & AdapterPendingChange.provider_task["status"].astext.in_(
                            ["pending", "running", "unknown", "warnings", "failed"]
                        ),
                        0,
                    ),
                    else_=1,
                )
            )
        stmt = stmt.order_by(AdapterPendingChange.created_at.desc()).limit(limit)

        result = await self.db.execute(stmt)
        rows = list(result.scalars().all())
        if controller_id is not None and not rows:
            # Nothing waits for a gateway FreeSDN does not have, but an empty list said that
            # it is there (E1722). Changes of one that was deleted are still listed.
            await self.refuse_unknown_device(controller_id, organization_id, prefixes)
        return rows

    async def refuse_unknown_device(
        self, device_id: UUID, organization_id: UUID | None, prefixes: list[str]
    ) -> None:
        """404 unless ``device_id`` is a controller, gateway or phone system the caller sees."""
        from app.services.adapter_base import GatewayServiceBase
        from app.services.adapter_freepbx_base import FreePBXServiceBase

        of_a_pbx = bool(prefixes) and all(p.startswith("pbx.") for p in prefixes)
        if of_a_pbx and organization_id is not None:
            # A phone system has a controller row only once a change was staged for it.
            await FreePBXServiceBase(self.db)._load_pbx(device_id, organization_id)
            return
        await GatewayServiceBase(self.db)._resolve_controller_or_gateway(
            device_id,
            organization_id,
            is_superuser=getattr(current_user_var.get(), "is_superuser", False) is True,
        )

    async def get(self, change_id: UUID) -> AdapterPendingChange | None:
        change = await self.db.get(AdapterPendingChange, change_id)
        # Per-user site grant: a site-limited caller fetching a
        # staged change by id must not be able to read a sibling-site row
        # (the apply / discard endpoints fetch via this method before their
        # permission checks). 404 (not 403) to avoid an existence oracle —
        # the row's existence is itself information. No-op for super_admin /
        # org_admin / grant-less users and in system context.
        if change is not None:
            assert_site_access_for_request(
                await self._grant_site(change.site_id, change.controller_id),
                detail="pending change not found",
            )
        return change

    # ── Discard ─────────────────────────────────────────────────────────

    async def discard(
        self,
        change_id: UUID,
        *,
        organization_id: UUID,
        actor_id: UUID | None = None,
        force: bool = False,
    ) -> AdapterPendingChange:
        """Mark a pending change as discarded.

        Tenant-scoped: refuses to mutate a row that doesn't belong to
        ``organization_id``. The check happens BEFORE any state change
        so a cross-tenant UUID guess can't flip another org's row and
        only then 404 the caller.

        ``force`` allows discarding from ``"applying"`` state for
        operator recovery (when a previous apply crashed mid-call and
        left the row stuck). Without ``force``, only ``"pending"`` is
        discardable.
        """
        # STAGE-RACE-1: discard previously
        # used a plain ``self.get(change_id)`` followed by an
        # unconditional status flip. Concurrent apply + discard on the
        # same row could both see ``status="pending"`` in stale
        # snapshots, apply could win the SELECT FOR UPDATE race, commit
        # ``status="applied"``, and discard could then overwrite it
        # with ``status="discarded"`` — silently corrupting the audit
        # trail (applied write actually happened, but the FE sees
        # "discarded"). Fix: claim the row with the same
        # ``SELECT ... FOR UPDATE`` lock apply uses. The concurrent
        # discard now blocks behind apply's lock, then sees the new
        # status and 409s cleanly.
        claim_stmt = (
            select(AdapterPendingChange)
            .where(AdapterPendingChange.id == change_id)
            .with_for_update()
            # populate_existing is what makes the lock mean anything. Without
            # it, SQLAlchemy sees this row is already in the session's identity
            # map -- the endpoint loaded it moments earlier via staging.get() --
            # and returns THAT object with its ORIGINAL attribute values, never
            # overwriting them from the freshly-locked row. So the status
            # re-check below read a pre-lock snapshot: a racing request would
            # block on the lock exactly as designed, then wake up, consult its
            # own stale copy, still see "pending", and apply the same change to
            # the live device a second time.
            .execution_options(populate_existing=True)
        )
        change = (await self.db.execute(claim_stmt)).scalar_one_or_none()
        if change is None or change.organization_id != organization_id:
            raise HTTPException(404, detail="pending change not found")
        # Per-user site grant: block a site-limited operator from
        # discarding another site's queued change by id, BEFORE the status
        # mutation. Same 404 shape as the org check above. No-op for
        # super_admin / org_admin / grant-less users and in system context.
        assert_site_access_for_request(
            await self._grant_site(change.site_id, change.controller_id),
            detail="pending change not found",
        )
        allowed = (
            ("pending",) if not force else ("pending", "applying", STATUS_RECONCILIATION_REQUIRED)
        )
        # A followed Proxmox write with lost observation can be acknowledged
        # only after explicit operator verification. Preserve its receipt and
        # timestamps: this resolves uncertainty, never undoes a provider write.
        # Every followed change, as every one of them holds its guest or cluster back
        # while its outcome is unknown: a backup, restore, snapshot, clone or power
        # action could not be cleared, and its guest stayed held for good (E914).
        from app.services.proxmox_task_tracking import awaits_second_read, is_followed

        resolved_observation = (
            force
            and change.status == "applied"
            and is_followed(change.feature)
            and (change.provider_task or {}).get("status") == "unknown"
        )
        if change.status not in allowed and not resolved_observation:
            raise HTTPException(
                409,
                detail=(f"cannot discard a change with status={change.status!r}"),
            )
        if resolved_observation and awaits_second_read(change):
            raise HTTPException(
                409,
                detail=(
                    "The last read of this task failed, and it may still be running. Proxmox is "
                    "asked again within 5 minutes: resolve the change after that, if its "
                    "outcome is still unknown"
                ),
            )
        change.discarded_from = change.status
        change.status = "discarded"
        change.provider_task_next_poll_at = None
        if resolved_observation:
            change.provider_task = {
                **(change.provider_task or {}),
                "detail": "operator_resolved_unknown_outcome",
            }
        change.updated_by = actor_id
        # Prune any durable Fabric blob this staged write referenced — a
        # terminal row no longer needs a staging artifact. This does not
        # remove provider data or reverse an already acknowledged write.
        await self._cleanup_durable_artifact(change)
        await self.db.commit()
        await self.db.refresh(change)
        from app.services.hypervisor_upload_blobs import cleanup_committed

        await cleanup_committed(change)
        # emit an AuditLogRecord on
        # discard for the same reasons we audit on apply — a tenant
        # admin needs the full lifecycle (stage → apply OR discard) to
        # reconstruct who killed a queued operation and why. Without
        # this, an operator could silently drop another operator's
        # staged change with no DB trail. Audit-write failures are loud
        # but never fail the discard.
        try:
            from app.services.audit import AuditService

            audit = AuditService(self.db)
            await audit.log(
                action=f"discard:{change.feature}:{change.operation}",
                resource_type="controller",
                resource_id=change.controller_id,
                organization_id=change.organization_id,
                site_id=change.site_id,
                actor_id=actor_id,
                new_state={
                    "feature": change.feature,
                    "operation": change.operation,
                    "target_id": change.target_id,
                    "forced": force,
                    "resolved_provider_observation": resolved_observation,
                },
                extra_metadata={
                    "change_id": str(change.id),
                    "feature": change.feature,
                },
                tags=["staging", "discard"],
            )
        except Exception:
            import logging

            logging.getLogger(__name__).exception(
                "audit row for discard change=%s feature=%s could not be "
                "written; discard already succeeded",
                change_id,
                change.feature,
            )
        await _publish_change_event(
            change,
            event_type="controller.change.discarded",
            priority="low",
            actor_id=actor_id,
            extra={"forced": force},
        )
        return change

    async def _cleanup_durable_artifact(self, change: AdapterPendingChange) -> None:
        """Prune the durable Fabric blob a staged write referenced, once the
        change reaches a terminal state (applied/failed/discarded).

        A Fabric storage write (e.g. ``storage.store_blob``) carries its blob in
        the durable artifact store, referenced by ``payload._artifact``. The
        executor persists it at stage time so it survives sign-off latency; this
        prunes it the moment the change is terminal so the durable dir does not
        grow without bound on discards or failed applies. Best-effort: a cleanup
        failure must never affect the staging outcome.
        """
        payload = change.payload if isinstance(change.payload, dict) else {}
        art = payload.get("_artifact")
        token = art.get("durable_token") if isinstance(art, dict) else None
        if not token:
            return
        try:
            from app.core.fabric.durable_store import durable_store

            await durable_store.delete(str(token), change.organization_id)
        except Exception:
            import logging

            logging.getLogger(__name__).debug(
                "durable artifact cleanup skipped for change=%s", change.id, exc_info=True
            )

    # ── Apply ───────────────────────────────────────────────────────────

    async def _refuse_held_tunnel_service(self, change: AdapterPendingChange) -> None:
        """A staged WireGuard or OpenVPN change to a box a site-to-site tunnel's write
        holds (that write may have reached the box and has no settled outcome) is
        refused here, with the device's turn held and before the row is claimed: it
        stays pending, to be applied again once that write is settled, instead of being
        closed as failed and staged again (A5). The applier asks again right before the
        write, for a hold that began after this check (G10-20). A start or restart of
        such a service through the service changes waits the same way (A4)."""
        from app.services.adapter_opnsense_vpn import TUNNEL_SERVICE_FEATURES
        from app.services.vpn_orchestration import staged_start_of_a_tunnel_service

        feature = change.feature or ""
        if change.controller_id is None or not (
            feature.startswith(TUNNEL_SERVICE_FEATURES)
            or staged_start_of_a_tunnel_service(feature, change.target_id)
        ):
            return
        from app.db.models import Controller
        from app.services.vpn_orchestration import VPNOrchestrationService, side_identity

        ctrl = (
            await self.db.execute(
                select(Controller).where(
                    Controller.id == change.controller_id, Controller.deleted_at.is_(None)
                )
            )
        ).scalar_one_or_none()
        if ctrl is None:
            return
        reason = await VPNOrchestrationService(self.db).held_for_a_vpn_write(
            ctrl.id, side_identity(ctrl)
        )
        if reason is not None:
            raise HTTPException(
                409,
                detail=f"{reason}. Nothing was sent and the change stays pending: apply it "
                "again once that write is settled.",
            )

    async def _ask_before_cutting_off(
        self,
        change: AdapterPendingChange,
        *,
        confirmed: bool,
        actor_id: UUID | None,
        ask_first: Callable[[bool], Awaitable[None]] | None = None,
    ) -> None:
        """Vendor pre-flight, the part that reads the device. MikroTik: a rule, route,
        tunnel or service certificate change that could cut FreeSDN off asks for the
        confirmation a delete asks for. That it asked is kept nowhere: each apply that is
        not confirmed looks at the router as it is then, and the page goes by the refusal's
        type. Every other feature: ``ask_first`` (:meth:`apply_change`), when it has one.

        Called with the device's turn held and before anything else is. The reads may
        take half a minute, so the row's lock is let go for them, and the row claimed
        again after: by another request meanwhile, it is that request's to apply."""
        from app.services.adapter_mikrotik_reach import (
            NoLongerListedError,
            ask_before_cutting_off,
            looks_at_the_router,
        )

        looks = looks_at_the_router(change, confirmed=confirmed)
        if not looks and ask_first is None:
            return
        await self.db.commit()
        if ask_first is not None:
            await ask_first(confirmed)
        try:
            if looks:
                await ask_before_cutting_off(self.db, change, confirmed=confirmed)
        except NoLongerListedError as gone:
            # The router was read and the change can never be made: closed and announced
            # as when the applier finds that out.
            reason = reply_text(str(gone.detail))
            if await self._fail_if_still_pending(change.id, gone, actor_id, reason=reason):
                await self.db.refresh(change)
                await _publish_change_event(
                    change,
                    event_type="controller.change.failed",
                    priority="high",
                    actor_id=actor_id,
                    extra={
                        "failure_reason": change.failure_reason,
                        "http_status": gone.status_code,
                    },
                )
            raise
        # Not waited for: the request that holds it waits for the device's turn, held here.
        row = (
            await self.db.execute(
                select(AdapterPendingChange)
                .where(AdapterPendingChange.id == change.id)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if row is None or row.status != "pending":
            raise HTTPException(
                409,
                detail=(
                    "Another request took this change over, or closed it, while FreeSDN looked "
                    "at the device; this request sent nothing"
                ),
            )

    async def apply_change(
        self,
        change_id: UUID,
        *,
        force: bool = False,
        confirmed: bool = False,
        applier: Any | None = None,
        ask_first: Callable[[bool], Awaitable[None]] | None = None,
        actor_id: UUID | None = None,
        _in_request: bool = False,
        slot_key: str | None = None,
        _sent_secrets: frozenset[str] = frozenset(),
    ) -> AdapterPendingChange:
        """Push a staged change to the live controller.

        ``applier``: an awaitable ``async (change) -> dict`` that performs
        the actual API call. Each feature module (VPN, firmware, etc.)
        builds its own applier and passes it in. This keeps the staging
        service feature-agnostic. ``ask_first``: called with ``confirmed`` in the
        device's turn, before the row is claimed, it may refuse the apply with what the
        device shows now; the change stays pending. (Asked before the turn, a restart
        went out unasked after a load that cut FreeSDN off while it waited: E878.)

        True dual-gate, evaluated in order: while read-only mode is on (the
        switch in Settings, or ``ADAPTER_READ_ONLY=true`` in the environment)
        it refuses regardless of ``force`` (``force`` cannot bypass it). Only
        once that lock is open does the second gate apply: ``force`` must also
        be True. The intent is that operators must explicitly opt in twice
        (read-only mode off + force flag) to push to a live prod controller -
        no path applies a change accidentally.

        Concurrency: claims the row with ``SELECT ... FOR UPDATE`` and
        flips ``status`` to ``"applying"`` inside the same transaction
        before invoking the applier. A second concurrent apply call on
        the same change finds ``status != "pending"`` and 409s. This
        prevents a double-click from pushing a duplicate ``create``
        twice to the live controller.

        Device turn: just before the row is claimed, the write waits briefly
        for the device's slot (``app/core/device_slot.acquire_write_turn``) so
        it never lands on a device a poller or another write is talking to. A
        device that stays busy refuses the apply with 503 and the row is left
        as it was. ``slot_key`` names the device for a change with no
        controller row (a firewall gateway, a phone, a PBX); otherwise it is
        the change's controller.
        """
        # True dual-gate: both conditions are independent hard locks.
        # Gate 1: env lock — no API caller can bypass this regardless of
        # the force flag.  Operators must set ADAPTER_READ_ONLY=false in
        # the deployment environment before any apply is possible.
        if await self.read_only_now():
            from app.adapters.apply_context import FORCE_DOES_NOT_LIFT_READ_ONLY

            # The same words as the other gates: the switch is usually the Settings
            # one, and the old text named only the environment variable.
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail=(
                    "Read-only mode is on: device writes are refused."
                    + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else "")
                ),
            )
        # Gate 2: explicit intent — the caller must pass force=true to
        # confirm they understand this pushes directly to the live
        # controller.  This guard is only reached when the env lock is
        # already open (ADAPTER_READ_ONLY=false).
        if not force:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail=("force=true is required to apply a staged change"),
            )

        if applier is None:
            raise HTTPException(
                500,
                detail=(
                    "no applier provided — feature modules must pass an "
                    "applier callable that knows how to talk to the "
                    "controller for this feature"
                ),
            )

        # Atomic claim: lock the row, verify it's still pending, flip
        # to "applying" inside the same transaction. Anything else racing
        # us will block on the lock and find status != "pending".
        claim_stmt = (
            select(AdapterPendingChange)
            .where(AdapterPendingChange.id == change_id)
            .with_for_update()
            # populate_existing is what makes the lock mean anything. Without
            # it, SQLAlchemy sees this row is already in the session's identity
            # map -- the endpoint loaded it moments earlier via staging.get() --
            # and returns THAT object with its ORIGINAL attribute values, never
            # overwriting them from the freshly-locked row. So the status
            # re-check below read a pre-lock snapshot: a racing request would
            # block on the lock exactly as designed, then wake up, consult its
            # own stale copy, still see "pending", and apply the same change to
            # the live device a second time.
            .execution_options(populate_existing=True)
        )
        change = (await self.db.execute(claim_stmt)).scalar_one_or_none()
        if change is None:
            raise HTTPException(404, detail="pending change not found")
        # Per-user site grant: a site-limited operator must not be
        # able to push another site's staged change to the live device by
        # supplying its id. Enforced at the chokepoint BEFORE the row is
        # flipped to "applying" and BEFORE the applier touches the
        # controller. 404 to avoid an existence oracle. No-op for
        # super_admin / org_admin / grant-less users and in system context.
        grant_site = await self._grant_site(change.site_id, change.controller_id)
        assert_site_access_for_request(grant_site, detail="pending change not found")
        # Re-checked at apply: a grant reduced to read-only after staging refuses.
        assert_site_write_for_request(grant_site)
        if (change.feature or "").startswith(DIRECT_FEATURE_PREFIX) and not _in_request:
            raise HTTPException(
                409,
                detail=(
                    "this change was made directly by the request that recorded it; "
                    "it cannot be applied from the pending-change queue"
                ),
            )
        if change.status != "pending":
            raise HTTPException(
                409,
                detail=f"change is {change.status}, not pending",
            )
        # A secret in the payload is sealed in the database and opened on load
        # (app/core/staged_secrets.py). One that could not be opened (the encryption
        # key changed since it was staged) must never reach a device as its sealed
        # text, as a password or a key.
        from app.core.staged_secrets import has_unopened_secrets

        if has_unopened_secrets(change.payload):
            raise HTTPException(
                409,
                detail=(
                    "This change holds a secret that can no longer be opened (FreeSDN's "
                    "encryption key changed since it was staged). Discard it and stage "
                    "it again."
                ),
            )
        if change.operation != "delete" and not (change.feature or "").startswith(
            DIRECT_FEATURE_PREFIX
        ):
            # Asked at staging too, but not for a change that waits since an earlier version.
            _refuse_a_hidden_value(change.feature, change.payload or {})
            _refuse_an_empty_password(change.feature, change.operation, change.payload or {})
        # Apply-time confirmation (all vendors): the destructive-op pre-flights
        # below refuse unless the change carries ``confirmed=true``. Confirmation is
        # an apply-time decision made in the Pending-Changes drawer (the single
        # sanctioned apply path), where the operator reviews the diff and
        # acknowledges the destructive op — NOT durable staged data.
        #
        # The apply request's ``confirmed`` flag is therefore AUTHORITATIVE: it
        # unconditionally overwrites any ``confirmed`` already in the stored payload
        # in a LOCAL view used ONLY for the pre-flights. A direct-API caller (not the
        # UI) CAN stage ``payload.confirmed=true`` into the free-form payload; without
        # this override an unconfirmed apply would inherit that stored ``true`` and
        # sail through the catastrophic gate. Overwriting with the apply-request flag
        # (a typed ``bool``) means an unconfirmed apply always presents
        # ``confirmed=False`` regardless of what was staged — and the pre-flights
        # still evaluate it through the strict ``payload_confirmed`` helper. The
        # stored ``change.payload`` is never mutated here. Proxmox's appliers
        # need the authoritative flag for their second, device-aware preflight;
        # they receive a transient view after the claim, not a persisted flag.
        # Other vendors keep their unchanged, confirmation-free applier payload.
        preflight_payload = {**(change.payload or {}), "confirmed": confirmed}
        # Vendor pre-flight (OPNsense): block a catastrophic/irreversible op
        # — reboot/halt/firmware/backup_restore/backup_delete or ANY delete —
        # unless the staged payload carries confirmed=true. This is a second,
        # op-aware checkpoint beyond the dual-gate above: an operator who has
        # legitimately opened ADAPTER_READ_ONLY for a create-only firewall
        # change cannot, in the same session, blind-apply a staged reboot or a
        # rule/route/NAT delete. Runs at the single sanctioned apply chokepoint
        # (covers every opnsense.* feature, no per-applier wiring to forget) and
        # BEFORE the row flips to "applying" so a refusal leaves it pending.
        # No-op for non-opnsense features. (Proxmox enforces the equivalent
        # inside its own appliers.)
        from app.services.adapter_opnsense_preflight import enforce_opnsense_preflight

        enforce_opnsense_preflight(change.feature, change.operation, preflight_payload)
        # Vendor pre-flight (Omada): same op-aware checkpoint for the owner's
        # live production network core. Omada staged features are BARE (no
        # ``omada.`` prefix — a legacy of Omada being the original adapter), so
        # the gate cannot key on a feature prefix; it is scoped by the change's
        # controller type instead. A catastrophic Omada op (firmware flash,
        # device factory-reset/forget, controller backup-restore, or ANY delete)
        # is blocked unless the staged payload carries confirmed=true. No-op for
        # any non-Omada controller. One indexed PK lookup at the chokepoint.
        from app.db.models import Controller
        from app.services.adapter_omada_preflight import enforce_omada_preflight

        controller_type = (
            await self.db.execute(
                select(Controller.controller_type).where(Controller.id == change.controller_id)
            )
        ).scalar_one_or_none()
        enforce_omada_preflight(
            str(controller_type) if controller_type is not None else None,
            change.feature,
            change.operation,
            preflight_payload,
        )
        # Vendor pre-flight (pfSense + MikroTik): same op-aware checkpoint as
        # OPNsense/Omada above, closing the asymmetry where a prod firewall rule
        # delete / router reboot / firmware install could be blind-applied on a
        # single force toggle. Both vendors carry a ``<vendor>.`` feature prefix,
        # so each gate keys on that prefix and is a no-op for other features —
        # safe to sit unconditionally on this shared apply chokepoint. A
        # CATASTROPHIC op (reboot/halt/shutdown, firmware, backup/config restore,
        # package uninstall, or ANY delete) is blocked unless the staged payload
        # carries confirmed=true. Runs BEFORE the row flips to "applying" so a
        # refusal leaves it pending.
        from app.services.adapter_mikrotik_clears import (
            refuse_odd_names,
            refuse_other_ports,
            refuse_scripts,
        )
        from app.services.adapter_mikrotik_preflight import enforce_mikrotik_preflight
        from app.services.adapter_mikrotik_reach import asked_with_its_reason
        from app.services.adapter_pfsense_preflight import enforce_pfsense_preflight
        from app.services.adapter_proxmox_payload import refuse_unknown_keys

        # A change staged before the checks there; it stays pending, to be discarded.
        refuse_odd_names(change.feature or "", change.payload or {}, staged=False)
        refuse_scripts(change.feature or "", change.payload or {}, staged=False)
        refuse_other_ports(change.feature or "", change.payload or {}, staged=False)
        refuse_unknown_keys(change.feature or "", change.payload or {}, staged=False)
        enforce_pfsense_preflight(change.feature, change.operation, preflight_payload)
        # The delete of a rule, an address list entry or a route is asked about below, once
        # the router was read: the question then says what it could cut off (E1571).
        asks_with_the_reason = not confirmed and asked_with_its_reason(change)
        if not asks_with_the_reason:
            enforce_mikrotik_preflight(change.feature, change.operation, preflight_payload)
        # Vendor pre-flight (UniFi): same op-aware checkpoint. UniFi features carry
        # a ``unifi.`` prefix so the gate keys on it (no-op for others). Closes the
        # asymmetry where the devices applier (unifi.devices.restart/.disable)
        # applied with force=True and NO confirmation, unlike every other vendor.
        from app.services.adapter_unifi_preflight import enforce_unifi_preflight

        enforce_unifi_preflight(change.feature, change.operation, preflight_payload)
        # Vendor pre-flight (UniFi per-site grant): the new UniFi domains stage with
        # ``site_id=None`` and carry the upstream UniFi site as ``payload.site``, so
        # the generic ``assert_site_access_for_request(change.site_id)`` above cannot
        # see it. A site-limited operator who can reach the controller must still
        # only apply to the FreeSDN site the slug maps to (controller.site_mappings)
        # — enforced centrally here so EVERY unifi.* domain applier is covered at the
        # single chokepoint. No-op for non-UniFi features, the default site, and
        # unrestricted users.
        if (change.feature or "").startswith("unifi."):
            from app.services.adapter_unifi_common import enforce_unifi_site_grant

            unifi_ctrl = await self.db.get(Controller, change.controller_id)
            if unifi_ctrl is not None:
                enforce_unifi_site_grant(unifi_ctrl, (change.payload or {}).get("site"))
        # Vendor pre-flight (Proxmox): the SAME central chokepoint as the other
        # vendors. Proxmox previously relied solely on per-applier preflight_gate
        # calls (comment above said "Proxmox enforces the equivalent inside its own
        # appliers"). A per-applier gate can be omitted, so enforce it centrally at
        # this single chokepoint so no applier can ever skip it; the
        # per-applier gates remain as device-aware defense-in-depth. No device read
        # here (classification only), so no adapter is needed at the chokepoint.
        from app.services.adapter_proxmox_preflight import enforce_proxmox_preflight

        enforce_proxmox_preflight(change.feature, change.operation, preflight_payload)
        # Universal catastrophic-DELETE backstop (fail-closed). Every vendor pre-flight
        # above gates only ITS OWN feature prefix, but a vendor with no registered
        # pre-flight — openwrt.* / pbx.* (FreePBX) / storage.* (TrueNAS) today, and any
        # future adapter — would otherwise let a staged DELETE apply on a bare
        # ``force=true`` with NO confirmation, the exact asymmetry the per-vendor gates
        # were added over several waves to close (an operator who legitimately lowered
        # ADAPTER_READ_ONLY for a create could blind-apply a rule/NAT/extension delete
        # that cuts access). Enforce the project rule "ALL deletes require explicit
        # confirmation" once, centrally, so a newly-added vendor can never silently ship
        # a blind-applyable delete. Reads the authoritative ``preflight_payload`` (whose
        # ``confirmed`` is the apply-request flag), and is redundant/harmless for the
        # six covered vendors — they already 409'd above.
        # The same function answers ``requires_confirmation`` in the change's reply, which
        # the page goes by, and knows what a Proxmox applier refuses unconfirmed: refused
        # here, the change stays pending instead of failing (E573).
        # What only the device's rows raise is not known here: that check asks below.
        from app.services.adapter_preflight_common import (
            change_requires_confirmation,
            confirmation_required,
            payload_confirmed,
        )

        if (
            change_requires_confirmation(
                change.feature, change.operation, change.payload, change.target_id
            )
            and not payload_confirmed(preflight_payload)
            and not asks_with_the_reason
        ):
            raise confirmation_required(
                f"{change.feature} ({change.operation}) is a destructive operation; re-apply "
                "with confirmed=true (the Pending-Changes drawer's typed-APPLY step).",
                confirm_with="confirmed",
            )
        from app.services.hypervisor_cluster_operations import guard_cluster_conflicts
        from app.services.hypervisor_guest_changes import guard_guest_conflicts

        await guard_cluster_conflicts(self.db, change)
        await guard_guest_conflicts(self.db, change)
        await self._refuse_out_of_order(change)
        # The device's turn, taken before the row is claimed: a device that
        # stays busy refuses here and nothing has changed.
        from app.core.device_slot import acquire_write_turn

        turn: Any = await acquire_write_turn(
            slot_key or await controller_slot_key_for(self.db, change.controller_id),
            turn_holder(change.feature),
        )
        try:
            await self._ask_before_cutting_off(
                change, confirmed=confirmed, actor_id=actor_id, ask_first=ask_first
            )
            if asks_with_the_reason:
                # The router's rows gave no reason: the question every delete asks. By the
                # raise below no unconfirmed one gets past here.
                enforce_mikrotik_preflight(change.feature, change.operation, preflight_payload)
                raise confirmation_required(
                    f"{change.feature} ({change.operation}) is a destructive operation; "
                    "re-apply with confirmed=true (the Pending-Changes drawer's "
                    "typed-APPLY step).",
                    confirm_with="confirmed",
                )
        except BaseException:
            await turn.release()
            raise
        # Held with the turn, from the check below to the end of the send: read-only
        # mode turned on meanwhile waits for it (RO-2), every write's, a gateway's
        # included; and no change to how the controller is reached is saved (US-2).
        from app.core.controller_reach import hold_for_write

        try:
            hold: Any = await hold_for_write(change.controller_id, self.db.bind, self.db)
        except BaseException:
            await turn.release()
            raise
        if hold is not None:
            turn = _TurnAndHold(turn, hold)
        try:
            # Read-only mode as it is now, with the device's turn held: turned on while
            # this apply waited for the turn or the controller, the write is refused
            # before the row is claimed. Inside the apply window below the vendor gates
            # defer to this one (RO-1).
            if await self.read_only_now():
                from app.adapters.apply_context import FORCE_DOES_NOT_LIFT_READ_ONLY

                raise HTTPException(
                    status.HTTP_403_FORBIDDEN,
                    detail=(
                        "Read-only mode is on: device writes are refused."
                        + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else "")
                    ),
                )
            await self._refuse_stale_controller(change.controller_id)
            await self._refuse_held_tunnel_service(change)
            change.status = "applying"
            change.updated_by = actor_id
            await self.db.commit()
            await self.db.refresh(change)
        except BaseException:
            await turn.release()
            raise
        if change.status != "applying":
            # The stale-change sweep took the row over while this request was
            # quiet after claiming it; nothing is awaited from here to the call.
            await turn.release()
            raise HTTPException(
                409,
                detail=(
                    f"change is {change.status}: recovery took it over before it reached "
                    "the device, so nothing was sent"
                ),
            )
        if change.controller_id is not None and not getattr(hold, "holds_controller", False):
            # No hold was taken because the controller's lock was this operation's own
            # save, uncommitted (``hold_for_write``); the claim's commit above committed
            # it and released that lock. Held now, and checked again, before anything
            # is sent: another save could otherwise commit during the send.
            # A lock still held by the operation's own
            # save is then one in another session, uncommitted: refused, not sent
            # unheld (SORT row 128). Refused here, the claimed row is closed as
            # failed, nothing sent.
            # The switch is held already (the first hold).
            try:
                hold = await hold_for_write(
                    change.controller_id,
                    self.db.bind,
                    self.db,
                    switch=False,
                    refuse_own_save=True,
                )
                if hold is not None:
                    turn = _TurnAndHold(turn, hold)
                await self._refuse_stale_controller(change.controller_id)
            except BaseException as exc:
                await turn.release()
                if isinstance(exc, HTTPException):
                    await self._fail_if_still_applying(change_id, exc, actor_id)
                raise

        # The device's answer said what became of the change (``KNOWN_OUTCOME_CODES``).
        known_outcome = False
        # It refused a write of the change, so something was sent.
        refused_a_write = False
        # The secrets an applier opened to send them.
        opened: set[str] = set()
        feature = change.feature or ""
        try:
            # Open the approved staged-apply window so adapter clients that gate
            # direct writes on read-only mode (the Omada client) permit THIS
            # sanctioned write. We only reach here after the ADAPTER_READ_ONLY +
            # force gate above, so the operator has explicitly opted in.
            from app.adapters.apply_context import apply_window, counting_device_writes
            from app.core.redaction import collecting_sent_secrets

            with (
                apply_window(),
                counting_device_writes(change_id) as ledger,
                collecting_sent_secrets(ledger_secrets(change.payload) | _sent_secrets) as opened,
            ):
                # Proxmox repeats confirmation in its device-aware preflights.
                # Passing the persisted row loses that decision and incorrectly
                # fails an explicitly confirmed restore/rollback after claiming.
                # This local view cannot mutate the durable request payload.
                apply_change_view = (
                    _ProxmoxApplyView(change, confirmed)
                    if (change.feature or "").startswith("proxmox.")
                    else change
                )
                try:
                    claimed = _CLAIMED.set(
                        (self.db, change.id, change.group_id, self.read_only_now)
                    )
                    try:
                        with kept_with(self.db):
                            response = await applier(apply_change_view)
                    finally:
                        _CLAIMED.reset(claimed)
                except Exception as exc:
                    refused_a_write = ledger.refused > 0
                    # Between a load and the record of how it ended (E877).
                    ledger.load_unsettled |= isinstance(exc, SQLAlchemyError)
                    if (
                        ledger.took_any()
                        and not outcome_is_unknown(exc)
                        and not outcome_is_known(exc)
                    ):
                        # The device took part of this change before it failed:
                        # not a refusal, whatever the adapter made of it.
                        raise AdapterOutcomeUnknownError(
                            f"{type(exc).__name__} after {ledger.describe()}"
                        ) from exc
                    raise
                except BaseException:
                    # Stopped: what a load it sent did stays unknown.
                    ledger.load_unsettled = True
                    raise
                finally:
                    try:
                        try:
                            # The next write on this device may ask what this one saved.
                            await self._note_sent_to(change_id, feature, ledger)
                        finally:
                            await turn.release()
                    except Exception:  # noqa: BLE001 - the slot's TTL bounds an unreleased turn
                        # The device has answered: what became of this change is
                        # decided by that answer, never by the turn's bookkeeping.
                        _log.warning(
                            "device turn not released after change %s was sent",
                            change_id,
                            exc_info=True,
                        )
            # An applier may RETURN a failed AdapterResult (success=False) instead
            # of raising — e.g. the device/controller API rejected the write. Treat
            # that as a FAILED apply so the change is never recorded "applied"
            # against a device that never took it (the DB<->device consistency
            # invariant). Routed through the HTTPException handler below so the
            # real vendor cause lands in failure_reason and surfaces as 502 —
            # rather than a silent "applied" on a write the device refused.
            # Appliers may serialize AdapterResult before returning it. Its
            # failure flag must survive that boundary; a mapping is not an
            # implicit success merely because it lacks object attributes.
            # What the change sent under a secret's name: masked wherever its
            # answer quotes it (``_stored_applied_answer``, ``_kept_unknown_answer``).
            from app.core.redaction import secret_values

            # A change group's member is stored as a ledger copy, its secrets
            # masked; the secrets it sends come with it (``_sent_secrets``).
            # And a secret the applier opened to send (``note_sent_secret``): a
            # tunnel's private key, stored sealed.
            sent = secret_values(change.payload) | _sent_secrets | frozenset(opened)
            if adapter_result_field(response, "success") is False:
                _hide_what_was_sent(response, sent)
                from app.adapters.base import (
                    KNOWN_OUTCOME_CODES,
                    UNSETTLED_RESULT_CODES,
                    AdapterPartsResult,
                )

                code = adapter_result_field(response, "error_code")
                known_outcome = code in KNOWN_OUTCOME_CODES
                if code in UNSETTLED_RESULT_CODES or (ledger.took_any() and not known_outcome):
                    # The device changed in part, or its answer was lost: not a
                    # refusal. The ledger says so even where the adapter did not.
                    # The answer is kept with the change, under its own key: what it
                    # says was made (an OpenVPN instance whose create OPNsense
                    # confirmed before its apply failed) is on the device, and a later
                    # removal tells the side by it.
                    change.applied_response = _kept_unknown_answer(response, sent)
                    if isinstance(response, AdapterPartsResult):
                        raise AdapterPartlyDoneError(str(response.error or ""))
                    text = str(adapter_result_field(response, "error") or "")
                    unsettled = AdapterOutcomeUnknownError(text[:500])
                    if known_outcome:
                        # The change is still on the device, or may be; the text says
                        # what runs there and what to do: kept as the reason.
                        raise HTTPException(502, detail=text) from unsettled
                    raise unsettled
                if isinstance(response, AdapterPartsResult):
                    # Of parts that were right already a retry has to know.
                    change.applied_response = _stored_applied_answer({"data": response.data}, sent)
                raise HTTPException(
                    status_code=502,
                    detail=(
                        adapter_result_field(response, "error")
                        or adapter_result_field(response, "message")
                        or "adapter reported the write did not succeed"
                    ),
                )
            if ledger.lost:
                # The adapter reported success, but a write it sent went without an
                # answer (an OpenWrt network reload that timed out, say): what the
                # device now runs is not known. Never "applied" on the adapter's word.
                # Its answer is kept: the ids it names are on the device
                # (an acknowledged create's section id was lost).
                change.applied_response = _kept_unknown_answer(response, sent)
                raise AdapterOutcomeUnknownError(
                    f"the adapter reported success after {ledger.describe()}"
                )
            # The row as it is now, held: recovery or an operator may have decided it
            # while its write was out (moved to reconciliation, discarded). A late
            # answer never writes "applied" over that decision; the device took the
            # write after it, so the row asks for a check again.
            try:
                now_status = await self.db.scalar(
                    select(AdapterPendingChange.status)
                    .where(AdapterPendingChange.id == change.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            except Exception:  # noqa: BLE001 - unread: recorded as before; a broken
                # transaction fails the commit below, whose fallback holds the same rule.
                now_status = "applying"
            if now_status != "applying":
                change.applied_response = _kept_unknown_answer(response, sent)
                raise AdapterOutcomeUnknownError(
                    f"the device took the write after this change was {now_status}; "
                    "check the device before deciding it again"
                )
            change.status = "applied"
            change.applied_at = datetime.now(UTC)
            change.applied_response = _stored_applied_answer(response, sent)
            from app.services.proxmox_task_tracking import accepted_task

            change.provider_task = accepted_task(change.feature, change.applied_response)
            change.provider_task_next_poll_at = (
                change.applied_at if change.provider_task is not None else None
            )
            change.updated_by = actor_id
            # What the device accepted, as JSON-safe values taken before the audit: the
            # flush the audit makes of this row first can fail outside its savepoint,
            # which rolls the transaction back and expires the row. Read after that,
            # these values raised before the recovery below could record the write,
            # and a sweep later marked an applied write failed.
            # Losing the acknowledged UPID would also strand a trackable task.
            accepted_values = {
                "applied_at": change.applied_at,
                "applied_response": change.applied_response,
                "provider_task": change.provider_task,
                "provider_task_next_poll_at": change.provider_task_next_poll_at,
            }
            # The audit's own failure is logged with this, never read from the row: a
            # read of the expired row there raised past the recovery below.
            applied_feature = change.feature
            # emit an AuditLogRecord row on every successful
            # apply so a tenant admin can reconstruct exactly which
            # operator pushed which RouterOS / Omada / OPNsense /
            # pfSense / Proxmox mutation to the live controller. The
            # write is inside a savepoint (see ``AuditService._store_entry``)
            # so an audit-write failure won't roll back the apply
            # itself.
            try:
                from app.services.audit import AuditService

                audit = AuditService(self.db)
                payload_keys = (
                    sorted((change.payload or {}).keys())
                    if isinstance(change.payload, dict)
                    else []
                )
                await audit.log(
                    action=f"apply:{change.feature}:{change.operation}",
                    resource_type="controller",
                    resource_id=change.controller_id,
                    organization_id=change.organization_id,
                    site_id=change.site_id,
                    actor_id=actor_id,
                    new_state={
                        "feature": change.feature,
                        "operation": change.operation,
                        "target_id": change.target_id,
                        "payload_keys": payload_keys,
                    },
                    extra_metadata={
                        "change_id": str(change.id),
                        "feature": change.feature,
                    },
                    tags=["staging", "apply"],
                )
            except Exception:
                # Audit failures are loud but never fail the apply —
                # the action already happened on the live device.
                logging.getLogger(__name__).exception(
                    "audit row for change=%s feature=%s could not be "
                    "written; apply already succeeded",
                    change_id,
                    applied_feature,
                )
            # NOTE: the ``controller.change.applied`` success event is published
            # only AFTER the authoritative final commit below succeeds — see the
            # trailing block. Publishing it here (before the commit) would let a
            # final-commit failure roll the DB row back to a pre-applied state
            # while subscribers (automation, WebSocket, plugins) had already
            # been told the write was applied. The audit row above is written in
            # a savepoint and is also flushed by the same final commit.
        except ClaimUnconfirmed as exc:
            # The renewal could not reach the database: nothing was sent (a write the
            # device took first is an unknown outcome, raised above). A row no sweep
            # took over is still applying: closed as failed, as its group reports it.
            await self._fail_if_still_applying(change_id, exc, actor_id)
            raise
        except ClaimTakenOver:
            # Recovery took the row over while the write read the database before it
            # sent anything (``claim_renewed``): nothing was sent, and the row stays
            # as recovery left it.
            raise
        except HTTPException as exc:
            # An applier's HTTPException can wrap an outcome the device left unknown
            # (an OPNsense load whose answer was lost): that is no refusal, and a
            # change group does not undo the other side for it.
            unknown = outcome_is_unknown(exc)
            if unknown:
                # The request that applied a staged change (the pending-changes page,
                # the Omada VPN apply) answers it as unknown, as apply_now does (12-18
                # recheck of row 109). Marked before anything below can fail: an error
                # recording it is raised over it (12-18).
                mark_outcome_unknown(exc)
            change.status = STATUS_RECONCILIATION_REQUIRED if unknown else "failed"
            # The applier raises HTTPException(status, detail=<vendor/validation
            # message>) deliberately — e.g. the FreePBX GraphQL rejection
            # "Extension 200 already exists" or "field not found". Persist that
            # real cause so the drawer's failed rows are diagnosable instead of
            # the opaque "applier raised HTTPException". This detail is already
            # exposed in the re-raised 502 response below, so persisting it adds
            # no new leakage. (The generic-Exception branch below stays
            # sanitized to the class name, since those carry raw client errors.)
            # Without a secret of the change that the device repeats, there and here (E1838).
            from app.core.redaction import without_values

            secrets = ledger_secrets(change.payload) | _sent_secrets | frozenset(opened)
            if (hidden := without_values(exc.detail, secrets)) != exc.detail:
                exc.detail = hidden
            _detail = exc.detail
            # FreeSDN's own list of what to set by hand is kept whole (E587).
            whole = isinstance(_detail, JudgedText)
            change.failure_reason = (
                _failure_reason(_detail if isinstance(_detail, str) else str(_detail))
                if _detail
                else "applier raised HTTPException"
            )
            told = known_outcome or isinstance(exc.__cause__, AdapterPartlyDoneError)
            if unknown and not told:
                so_far = change.failure_reason[: None if whole else 800]
                change.failure_reason = (
                    f"{so_far} The outcome is UNKNOWN: verify the "
                    "device before re-staging - the change may already have been applied."
                )
            change.updated_by = actor_id
            # Captured before a rollback expires them, as below: an unknown outcome
            # whose commit fails is recorded by a second one (gate 10, tracked Medium:
            # this path left the row ``applying``).
            failed_values = {
                "status": change.status,
                "failure_reason": change.failure_reason,
                "applied_response": change.applied_response,
                "updated_by": actor_id,
            }
            # Terminal failure: the write won't be retried (apply claims only
            # 'pending'), so prune the durable blob it referenced.
            await self._cleanup_durable_artifact(change)
            await self._commit_failure(change_id, failed_values)
            self._recorded[change.id] = change.status
            await self.db.refresh(change)
            from app.services.hypervisor_upload_blobs import cleanup_committed

            await cleanup_committed(change)
            await _publish_change_event(
                change,
                event_type="controller.change.failed",
                priority="high",
                actor_id=actor_id,
                extra={
                    "failure_reason": change.failure_reason,
                    "http_status": exc.status_code,
                },
            )
            raise
        except Exception as exc:
            # Sanitize what the operator sees: ``repr(exc)`` and ``str(exc)``
            # for httpx / Omada client errors can include the controller's
            # internal URL, response headers, or echoed credential
            # fragments. Surface only the exception class to the user;
            # log the full repr server-side so operators can correlate
            # by request_id.
            secrets = ledger_secrets(change.payload) | _sent_secrets | frozenset(opened)
            if _in_request:
                # The request that made this write re-raises the exception
                # itself, and decides what to log; an adapter's message can
                # carry device diagnostics that must not reach the log here.
                logging.getLogger(__name__).warning(
                    "apply_change failed for change=%s feature=%s (%s)",
                    change_id,
                    change.feature,
                    type(exc).__name__,
                )
            else:
                logging.getLogger(__name__).error(
                    "apply_change failed for change=%s feature=%s\n%s",
                    change_id,
                    change.feature,
                    _traceback_without(secrets),
                )
            short = _said_or_name(exc, secrets)
            # A transport failure AFTER the request was sent (read timeout,
            # connection reset mid-response) does NOT mean the controller
            # rejected the change -- the device may have applied it and only the
            # acknowledgement was lost. Recording ``failed`` there asserts more
            # than we know and invites the operator to re-run a non-idempotent
            # write. Connect-phase failures and vendor rejections stay ``failed``.
            unknown = outcome_is_unknown(exc)
            if unknown:
                # Marked before its recording can fail: a database error then is raised
                # over it, and the API answered that a plain 500 (12-18).
                mark_outcome_unknown(exc)
            # An adapter's own reason says more.
            own_reason = isinstance(exc, AdapterRefusedError) or outcome_is_known(exc)
            says_more = unknown or own_reason or refused_a_write
            no_answer = not says_more and _lost_its_first_read(exc)
            if no_answer:
                short = _NOTHING_WAS_SENT
            change.status = STATUS_RECONCILIATION_REQUIRED if unknown else "failed"
            change.failure_reason = (
                f"{short}: the request reached the controller but no response was "
                "received, so the outcome is UNKNOWN. Verify the device before "
                "re-staging - the change may already have been applied."
                if unknown
                else short
            )
            if isinstance(exc, AdapterOutcomeUnknownError):
                change.failure_reason = (
                    "Write acknowledgement or readback did not verify the outcome. "
                    "It may already have taken effect. Reconcile the device before re-staging."
                )
                # A job that the device accepted and then ended with a reason ("no space
                # left"): the reason is the first thing to know (E1810).
                change.failure_reason += _words_of_its_cause(exc.__cause__, secrets)
            if isinstance(exc, AdapterPartlyDoneError):
                change.failure_reason = _failure_reason(exc)
            change.updated_by = actor_id
            # Captured before a rollback expires them: what the device answered (the
            # id of an instance it made) is kept when this commit fails.
            failed_values = {
                "status": change.status,
                "failure_reason": change.failure_reason,
                "applied_response": change.applied_response,
                "updated_by": actor_id,
            }
            # Terminal failure: prune the durable blob this write referenced.
            await self._cleanup_durable_artifact(change)
            await self._commit_failure(change_id, failed_values)
            self._recorded[change.id] = change.status
            await self.db.refresh(change)
            from app.services.hypervisor_upload_blobs import cleanup_committed

            await cleanup_committed(change)
            await _publish_change_event(
                change,
                event_type="controller.change.failed",
                priority="high",
                actor_id=actor_id,
                extra={"failure_reason": change.failure_reason},
            )
            answered = HTTPException(
                404 if not unknown and _names_nothing(exc) else 502,
                detail=(
                    reply_text(
                        change.failure_reason
                        if isinstance(exc, AdapterOutcomeUnknownError)
                        else f"the controller did not answer ({short}); the change may or may "
                        "not have been applied - verify the device"
                        if unknown
                        else short
                        if no_answer
                        else f"controller rejected the change ({short})"
                    )
                ),
            )
            if unknown:
                mark_outcome_unknown(answered)
            raise answered from exc
        except asyncio.CancelledError as exc:
            # Stopped while the device had the write. The sweep closes such a row with a
            # general text; what the adapter noted about its device is recorded here (E587).
            if notes := getattr(exc, "__notes__", None):
                await self._record_stopped(change_id, " ".join(notes), actor_id)
            raise

        # ``accepted_values`` was taken before the audit, while the row still held them.
        try:
            await self.db.commit()
            await self.db.refresh(change)
            from app.services.hypervisor_upload_blobs import cleanup_committed

            await cleanup_committed(change)
        except Exception:
            # Defensive: if the final
            # commit fails after a successful applier run, roll back
            # so the session doesn't carry uncommitted mutations into
            # the next request. The applier ALREADY ran on the live
            # controller — we can't undo that — but the DB state will
            # at least be coherent and the operator gets a clear 5xx.
            try:
                await self.db.rollback()
            except Exception:
                pass
            # The device write DID happen. If we simply roll back and return,
            # the row is left at ``applying`` and ``_recover_stale_applying``
            # will later flip it to ``failed`` after the TTL — mislabeling a
            # real, applied write as failed. Make a best-effort second commit
            # of the terminal ``applied`` state (in a fresh transaction) so the
            # bookkeeping reflects what actually happened on the device. This is
            # best-effort: if it too fails we still raise so the operator sees a
            # clear error, but we never claim the write didn't happen.
            try:
                recovered = await self.db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.id == change_id,
                        # Never over a decision made while the write was out.
                        AdapterPendingChange.status == "applying",
                    )
                    .values(
                        status="applied",
                        **accepted_values,
                        updated_by=actor_id,
                        failure_reason=(
                            "controller acknowledged the write but post-write bookkeeping "
                            "commit failed; recovered to 'applied'"
                        ),
                    )
                )
                kept = accepted_values["applied_response"]
                if not cast(CursorResult[Any], recovered).rowcount and kept is not None:
                    # Decided while this commit failed (the sweep, an operator): the
                    # decision stands and keeps the device's answer, which may name
                    # what the write made (it was lost,
                    # and a teardown could then match by description alone).
                    await self.db.execute(
                        update(AdapterPendingChange)
                        .where(
                            AdapterPendingChange.id == change_id,
                            or_(
                                AdapterPendingChange.applied_response.is_(None),
                                func.jsonb_typeof(AdapterPendingChange.applied_response) == "null",
                            ),
                        )
                        .values(applied_response=kept)
                        .execution_options(synchronize_session=False)
                    )
                await self.db.commit()
            except Exception:
                try:
                    await self.db.rollback()
                except Exception:
                    pass
            raise
        # Authoritative commit succeeded — only now is it safe to tell
        # subscribers the write was applied. Publishing AFTER the commit means
        # a final-commit failure (handled above) never emits a false "applied"
        # event. Catastrophic features escalate to CRITICAL so automation rules
        # can match "any critical apply on this tenant" for out-of-band notify.
        await _publish_change_event(
            change,
            event_type="controller.change.applied",
            priority=_event_priority_for(change.feature, "high"),
            actor_id=actor_id,
            extra={"provider_task": change.provider_task},
        )
        return change

    async def _note_sent_to(self, change_id: UUID, feature: str, sent: DeviceWriteLedger) -> None:
        """Keep with the change where its writes went, until now (``SENT_TO_KEY``), whatever
        becomes of it: for an OPNsense, whose history names that, also that there were none.
        Nor is its load under way any more (``LOAD_SENT_KEY``), unless how that ended is not
        on record. In a transaction of its own, and never waiting for the row: without it the
        saves of that time are taken for this change's, as before."""
        sent_to = sent.sent_to
        if not sent_to and not feature.startswith(("opnsense.", DIRECT_FEATURE_PREFIX)):
            return
        from app.services.device_writes import ledger_session
        from app.services.opnsense_waiting_loads import (
            LOAD_SENT_KEY,
            SENT_TO_KEY,
            goes_to_an_opnsense,
        )

        try:
            async with ledger_session(self.db) as ledger:
                row = await ledger.get(
                    AdapterPendingChange, change_id, with_for_update={"nowait": True}
                )
                if row is not None and (sent_to or await goes_to_an_opnsense(ledger, row)):
                    noted = {"paths": dict(sent_to), "until": datetime.now(UTC).isoformat()}
                    payload = {**(row.payload or {}), SENT_TO_KEY: noted}
                    if not sent.load_unsettled:
                        payload.pop(LOAD_SENT_KEY, None)
                    row.payload = payload
                    await ledger.commit()
        except Exception:  # noqa: BLE001 - the device has answered: that decides the change
            _log.warning("where change %s was sent was not kept", change_id, exc_info=True)

    async def _record_stopped(self, change_id: UUID, note: str, actor_id: UUID | None) -> None:
        """Close a row whose request is being stopped, with what the adapter ``note``d. Left
        to the sweep when that fails."""
        try:
            await self.db.execute(
                update(AdapterPendingChange)
                .where(
                    AdapterPendingChange.id == change_id,
                    AdapterPendingChange.status == "applying",
                )
                .values(
                    status=STATUS_RECONCILIATION_REQUIRED,
                    failure_reason=storable_text(
                        f"{note} The outcome is UNKNOWN: verify the device before "
                        "re-staging - the change may already have been applied."
                    ),
                    updated_by=actor_id,
                )
                .execution_options(synchronize_session=False)
            )
            await self.db.commit()
        except Exception:  # noqa: BLE001 - the stop goes on; the sweep closes the row
            _log.warning("could not record why change %s was stopped", change_id, exc_info=True)
            with suppress(Exception):
                await self.db.rollback()

    async def _commit_failure(self, change_id: UUID, failed_values: dict[str, Any]) -> None:
        """Commit a write's failed or unknown outcome.

        The device was asked. A row left ``applying`` lost its answer: the sweep marks
        it unresolved, and a teardown could no longer tell the side by the id the
        answer names. When the commit fails, a second one,
        in a fresh transaction, records the outcome with it, as for an applied answer;
        the first error is raised either way."""
        try:
            await self.db.commit()
        except Exception:
            with suppress(Exception):
                await self.db.rollback()
            try:
                recorded = await self.db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.id == change_id,
                        AdapterPendingChange.status == "applying",
                    )
                    .values(**failed_values)
                )
                answer = failed_values["applied_response"]
                if not cast(CursorResult[Any], recorded).rowcount and answer is not None:
                    # The row moved on before this retry (the sweep marked it
                    # unresolved, an operator discarded it): its decision stands, and
                    # the answer it lacks is kept with it (the
                    # retry matched nothing and saved nothing).
                    await self.db.execute(
                        update(AdapterPendingChange)
                        .where(
                            AdapterPendingChange.id == change_id,
                            or_(
                                AdapterPendingChange.applied_response.is_(None),
                                func.jsonb_typeof(AdapterPendingChange.applied_response) == "null",
                            ),
                        )
                        .values(applied_response=answer)
                        .execution_options(synchronize_session=False)
                    )
                await self.db.commit()
            except Exception:
                with suppress(Exception):
                    await self.db.rollback()
            raise

    # ── Stage and apply in one request (STAGING-MIGRATION option 2) ─────

    async def _refuse_stale_controller(self, controller_id: UUID | None) -> None:
        """Refuse (409) an apply whose controller was deleted, or changed how it is
        reached since its operation loaded it (US-2).
        The operation's adapter was built
        from the controller as it loaded it, in whichever session (the request's, not
        this ledger's); the revision it loaded is compared with the one stored now,
        read after the device's turn and under the controller's hold
        (``app/core/controller_reach.py``), so a change saved while the apply waited,
        or uncommitted when it loaded, is seen, and none is saved from here to the
        send. Nothing has been sent; the change stays pending and applies again with
        the current settings. An operation that loaded no controller is checked for
        the deletion only; code outside a request or a task (no operation) is not
        checked."""
        from app.core.controller_reach import STALE_CONTROLLER_DETAIL, operation_var

        operation = operation_var.get()
        if controller_id is None or operation is None:
            return
        from app.models.core import Controller

        seen = operation.seen.get(controller_id)
        row = (
            await self.db.execute(
                select(Controller.reach_revision).where(
                    Controller.id == controller_id, Controller.deleted_at.is_(None)
                )
            )
        ).one_or_none()
        if row is None or (seen is not None and row[0] != seen):
            raise HTTPException(409, detail=STALE_CONTROLLER_DETAIL)

    async def _refuse_out_of_order(self, change: AdapterPendingChange) -> None:
        """Refuse a queued change while an older change to the same object waits.

        Two edits of one object applied newest first leave the older values on the
        device: a Pending Changes drawer left open across the 26.12.0 upgrade still
        applies newest first, and "Apply all" reads only the latest 500 rows. The
        object is the controller's feature and target (and vendor site, and the node,
        guest or port of ``_TARGET_WITHIN``); an older row for it that is still
        pending, or is being applied, goes first. Rows staged in
        one transaction share ``created_at`` and are not ordered. Not held: a change
        with no target (a create), a controllerless ``overlay.*`` change, a direct
        write (recorded and made in one request, never queued), and a row not yet
        written (no ``created_at`` to order by). Raised before the row is claimed, so
        a refused change stays pending.
        """
        target_id = getattr(change, "target_id", None)
        created_at = getattr(change, "created_at", None)
        if (
            change.controller_id is None
            or not target_id
            or created_at is None
            or (change.feature or "").startswith(DIRECT_FEATURE_PREFIX)
        ):
            return
        same_parent = []
        if key := _TARGET_WITHIN.get(change.feature or ""):
            parent = (getattr(change, "payload", None) or {}).get(key)
            mine = "" if parent is None else str(parent)
            theirs = func.coalesce(AdapterPendingChange.payload[key].astext, "")
            if key not in _NUMBERS_WITHIN:
                same_parent.append(theirs == mine)
            elif re.fullmatch(_PLAIN_NUMBER, mine):
                same_parent.append(or_(theirs == mine, ~theirs.regexp_match(_PLAIN_NUMBER)))
        older = (
            await self.db.execute(
                select(AdapterPendingChange.id, AdapterPendingChange.status)
                .where(
                    *same_parent,
                    AdapterPendingChange.controller_id == change.controller_id,
                    AdapterPendingChange.feature == change.feature,
                    AdapterPendingChange.target_id == target_id,
                    AdapterPendingChange.omada_site_id.is_not_distinct_from(
                        getattr(change, "omada_site_id", None)
                    ),
                    AdapterPendingChange.id != change.id,
                    AdapterPendingChange.status.in_(("pending", "applying")),
                    AdapterPendingChange.created_at < created_at,
                )
                .order_by(AdapterPendingChange.created_at)
                .limit(1)
            )
        ).first()
        if older is None:
            return
        if older.status == "applying":
            what = "is being applied now; apply this one when it has finished"
        else:
            what = "is still waiting in Pending Changes; apply or discard it first"
        raise HTTPException(
            409,
            detail=(
                f"An older change to the same {change.feature} ({target_id}) {what}, "
                f"so changes reach the device in the order they were made (change {older.id})."
            ),
        )

    async def apply_now[T](
        self,
        *,
        organization_id: UUID,
        controller_id: UUID | None,
        feature: str,
        operation: str,
        payload: dict[str, Any],
        perform: Callable[[], Awaitable[T]],
        force: bool,
        actor_id: UUID | None,
        site_id: UUID | None = None,
        omada_site_id: str | None = None,
        target_id: str | None = None,
        notes: str | None = None,
        return_failed_result: bool = False,
        slot_key: str | None = None,
        answers: dict[str, bool] | None = None,
    ) -> T:
        """Record a configuration write in the ledger and make it, in this request.

        For an endpoint or service that writes to a device when it is called with
        ``force=true``. The write goes through the same chokepoint as a reviewed
        change: refused while read-only mode is on (``force`` does not lift it),
        refused without ``force``, then staged as a ``direct.*`` row and applied
        through :meth:`apply_change`, which records who, what, when and the
        result. ``perform`` makes the device call; its return value is returned
        unchanged, so the endpoint's response shape does not change.

        ``payload`` describes the write for the ledger. It is stored with
        secrets redacted: the write itself runs from ``perform`` in this request,
        so the stored row never needs the secret, and it can never be applied
        again from the queue. ``answers`` (what a person confirmed) is stored with
        it: a ``confirmed`` in ``payload`` is the caller's own, and is dropped.

        Errors keep the meaning they had: an exception from ``perform`` is
        recorded and then re-raised as it was, and a failed ``AdapterResult``
        is recorded as ``failed`` and raised through
        :func:`raise_for_adapter_result` (or, with ``return_failed_result``,
        returned to a caller that reports failures in its response body).
        A refusal before the device is contacted (a vendor preflight) is
        recorded as ``failed`` with the reason, never left ``pending``.
        """
        if await self.read_only_now():
            from app.adapters.apply_context import FORCE_DOES_NOT_LIFT_READ_ONLY

            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail=(
                    "Read-only mode is on: device writes are refused."
                    + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else "")
                ),
            )
        if not force:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail="force=true is required to write to the device",
            )
        if operation != "delete":
            # Before the ledger's own copy is masked: here the mark is the caller's.
            asked = feature.removeprefix(DIRECT_FEATURE_PREFIX)
            _refuse_a_hidden_value(asked, payload or {}, record=True)
        if not feature.startswith(DIRECT_FEATURE_PREFIX):
            feature = DIRECT_FEATURE_PREFIX + feature
        stored_payload = redact_for_ledger(dict(payload or {}))
        change = await self.stage_change(
            organization_id=organization_id,
            controller_id=controller_id,
            site_id=site_id,
            omada_site_id=omada_site_id,
            feature=feature,
            operation=operation,
            target_id=target_id,
            payload=stored_payload,
            notes=notes or "made by the request that recorded it (force=true)",
            actor_id=actor_id,
            _in_request=True,
            _own=answers,
        )
        change_id = change.id
        results: list[Any] = []
        raised: list[BaseException] = []

        async def _applier(_change: AdapterPendingChange) -> Any:
            try:
                result = await perform()
            except HTTPException:
                raise
            except Exception as exc:
                raised.append(exc)
                raise
            results.append(result)
            return result

        try:
            await self.apply_change(
                change_id,
                force=True,
                # The request's force=true is the operator's explicit intent,
                # as it was before this write was recorded here; the endpoints
                # that need a per-action confirmation ask for it themselves.
                confirmed=True,
                applier=_applier,
                actor_id=actor_id,
                _in_request=True,
                slot_key=slot_key,
                # The change holds the payload redacted; the answer is masked by what
                # the request sent.
                _sent_secrets=ledger_secrets(payload),
            )
        except HTTPException as exc:
            # Recorded unresolved, the device may have made it: answered as such (502,
            # type outcome_unknown), not as the error that stopped it (SORT row 109).
            unknown = self._recorded.pop(change_id, None) == STATUS_RECONCILIATION_REQUIRED
            if raised:
                if unknown:
                    mark_outcome_unknown(raised[0])
                raise raised[0] from None
            if results and adapter_result_field(results[0], "success") is False:
                # A caller that takes failed results back reads one as the device's no;
                # an unknown outcome is none (the VLAN route said "not created", the
                # gateway a plain failure: 12-18 recheck), so it is raised to them too.
                if unknown:
                    raise AdapterOutcomeUnknownError(
                        str(
                            adapter_result_field(results[0], "error")
                            or adapter_result_field(results[0], "message")
                            or "The device's answer left the change unsettled"
                        )
                    )
                if return_failed_result:
                    return cast("T", results[0])
                from app.core.adapter_result import raise_for_adapter_result

                raise_for_adapter_result(results[0])
            await self._fail_if_still_pending(change_id, exc, actor_id)
            if unknown:
                mark_outcome_unknown(exc)
            raise
        return cast("T", results[0])

    async def _fail_if_still_pending(
        self,
        change_id: UUID,
        exc: HTTPException,
        actor_id: UUID | None,
        *,
        reason: str | None = None,
    ) -> bool:
        """Close a row that was refused before it was sent; whether this closed it.
        ``reason``: what to record, for a row the device was read for."""
        try:
            closed = await self.db.execute(
                update(AdapterPendingChange)
                .where(
                    AdapterPendingChange.id == change_id,
                    AdapterPendingChange.status == "pending",
                )
                .values(
                    status="failed",
                    # The refusal can carry a device's text: a
                    # NUL in it failed this commit and its rollback expired the caller's
                    # objects.
                    failure_reason=_failure_reason(
                        reason or f"refused before the device was contacted: {exc.detail}"
                    ),
                    updated_by=actor_id,
                )
                .returning(AdapterPendingChange.id)
            )
            ended = closed.scalar_one_or_none() is not None
            await self.db.commit()
            return ended
        except Exception:  # pragma: no cover - bookkeeping must not mask the refusal
            import logging

            logging.getLogger(__name__).warning(
                "could not close same-request change %s after a refusal", change_id
            )
            try:
                await self.db.rollback()
            except Exception:
                pass
            return False

    async def _fail_if_still_applying(
        self, change_id: UUID, exc: HTTPException, actor_id: UUID | None
    ) -> None:
        """Close a row this request claimed and never sent (``ClaimUnconfirmed``), if
        no sweep took it over meanwhile (it is still ``applying``).

        The renewal failed on the database already, so the close is tried again,
        ``UNSENT_CLOSE_RETRY_DELAYS`` apart (row 26): one failed attempt left the row
        ``applying``, and the sweep marked a change that never reached the device as
        of unknown outcome. Only when every attempt fails is the row left to the
        sweep, as before."""
        for delay in (0.0, *UNSENT_CLOSE_RETRY_DELAYS):
            if delay:
                await asyncio.sleep(delay)
            try:
                await self.db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.id == change_id,
                        AdapterPendingChange.status == "applying",
                    )
                    .values(
                        status="failed",
                        failure_reason=_failure_reason(str(exc.detail)),
                        updated_by=actor_id,
                    )
                    .execution_options(synchronize_session=False)
                )
                await self.db.commit()
                return
            except Exception:  # noqa: BLE001 - bookkeeping must not mask the refusal
                with suppress(Exception):
                    await self.db.rollback()
        _log.warning(
            "could not close change %s after its claim went unconfirmed (%d attempts)",
            change_id,
            1 + len(UNSENT_CLOSE_RETRY_DELAYS),
        )

    # ── A change to several devices: one group, preflighted first ───────

    async def apply_group_now(
        self,
        members: list[GroupMember],
        *,
        force: bool,
        actor_id: UUID | None,
        notes: str | None = None,
        operation_key: str | None = None,
    ) -> GroupOutcome:
        """Stage one row per device under one group, preflight all, then apply.

        Read-only mode and ``force`` are checked first, as for
        :meth:`apply_now`. The group's plan (an :class:`AdapterChangeGroup` row)
        and one ``direct.*`` row per member are written in one transaction, so a
        member that cannot be staged leaves nothing behind. Every member is
        preflighted before any is applied; a refused preflight on any member
        applies nothing, and every row records why. Members are then applied in
        order through :meth:`apply_change`.

        The group records each step, and a step lands only while the group is
        still open: once the scheduled sweep has taken a quiet group over
        (:meth:`_recover_stale_groups`), this request stops where it is and
        undoes nothing. A group ends only with every member accounted for: its
        last step closes any member still pending.

        The first member that does not apply stops the group, and the members
        not yet attempted are closed as not applied. When that member's write
        was refused, the members already applied are undone where they say how;
        an undo whose own outcome is unknown leaves that member unresolved. When
        the stopping member's outcome is unknown, nothing is undone: the device
        may have taken it, the group may in fact stand, and undoing the others
        could break it. Both end ``needs_reconciliation`` for an operator.

        ``operation_key`` names the operation this group carries out (a Celery
        task's id, say): a second group for the same key is refused with 409, so a
        redelivered or retried task cannot repeat writes the first one made.
        """
        if await self.read_only_now():
            from app.adapters.apply_context import FORCE_DOES_NOT_LIFT_READ_ONLY

            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail=(
                    "Read-only mode is on: device writes are refused."
                    + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else "")
                ),
            )
        if not force:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail="force=true is required to write to the device",
            )
        group_id = uuid4()
        outcome = GroupOutcome(group_id=group_id)
        if not members:
            return outcome
        organization_id = members[0].organization_id
        if any(m.organization_id != organization_id for m in members):
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail="a change to several devices must belong to one organization",
            )
        keys = [m.key for m in members]
        if len(set(keys)) != len(keys):
            # Each member's outcome, undo and report is found by its key: two members
            # sharing one, the first undo marked both undone and the second's unknown
            # undo was not reported.
            repeated = sorted({key for key in keys if keys.count(key) > 1})
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                detail=(
                    "a change to several devices names each part once; repeated: "
                    + ", ".join(repeated)
                )[:300],
            )
        for member in members:
            # A tunnel's template can hold the sign as its key since an earlier version.
            if member.operation != "delete":
                asked = member.feature.removeprefix(DIRECT_FEATURE_PREFIX)
                _refuse_a_hidden_value(asked, member.payload or {})
        if operation_key is not None:
            await self._refuse_repeated_operation(operation_key)
        # Older rows stuck in ``applying`` first (their own commit), so the
        # transaction below holds this group's plan and rows only.
        await self._recover_stale_applying(organization_id)
        rows: list[AdapterPendingChange] = []
        try:
            self.db.add(
                AdapterChangeGroup(
                    id=group_id,
                    organization_id=organization_id,
                    phase="staged",
                    member_count=len(members),
                    notes=notes,
                    operation_key=operation_key,
                    created_by=actor_id,
                    updated_by=actor_id,
                )
            )
            await self.db.flush()
            for member in members:
                feature = member.feature
                if not feature.startswith(DIRECT_FEATURE_PREFIX):
                    feature = DIRECT_FEATURE_PREFIX + feature
                rows.append(
                    await self.stage_change(
                        organization_id=member.organization_id,
                        controller_id=member.controller_id,
                        site_id=member.site_id,
                        feature=feature,
                        operation=member.operation,
                        target_id=member.target_id,
                        payload=redact_for_ledger(dict(member.payload or {})),
                        _own=member.own_payload,
                        notes=notes or f"part {member.key} of a change to {len(members)} devices",
                        actor_id=actor_id,
                        group_id=group_id,
                        _in_request=True,
                        _commit=False,
                    )
                )
            await self.db.commit()
        except IntegrityError:
            with suppress(Exception):
                await self.db.rollback()
            if operation_key is None:
                raise
            # The same operation started at the same moment elsewhere.
            await self._refuse_repeated_operation(operation_key)
            raise
        except BaseException:
            with suppress(Exception):
                await self.db.rollback()
            raise
        row_ids = [row.id for row in rows]
        for row in rows:
            await _publish_change_event(
                row, event_type="controller.change.staged", priority="normal", actor_id=actor_id
            )

        refusals: dict[str, str] = {}
        for member in members:
            # A step before each preflight too: a slow preflight is not a stopped request.
            if (step := await self._record_group_step(group_id, "staged", actor_id)) != "landed":
                return self._taken_over(outcome, members, row_ids, step)
            if member.preflight is None:
                continue
            try:
                reason = await member.preflight()
            except Exception as exc:  # noqa: BLE001 - a preflight that cannot run refuses
                reason = f"preflight could not run ({failure_name(exc)})"
            if reason:
                refusals[member.key] = str(reason)
        if refusals:
            outcome.preflight_refused = True
            summary = "; ".join(f"{k}: {v}" for k, v in refusals.items())
            closing: list[tuple[UUID, str]] = []
            for member, row_id in zip(members, row_ids, strict=True):
                own = refusals.get(member.key)
                reason = (
                    f"preflight refused: {own}"
                    if own
                    else f"not applied: the preflight of another device refused ({summary})"
                )
                closing.append((row_id, reason))
                outcome.members.append(
                    MemberOutcome(member.key, row_id, "not_applied", reason=own or reason)
                )
            await self._record_group_step(
                group_id, "finished", actor_id, detail="preflight refused", close=closing
            )
            return outcome

        applied: list[tuple[GroupMember, Any]] = []
        stopped: MemberOutcome | None = None
        for member, row_id in zip(members, row_ids, strict=True):
            if stopped is not None:
                reason = (
                    f"not applied: the outcome on {stopped.key} is unknown"
                    if stopped.status == STATUS_RECONCILIATION_REQUIRED
                    else f"not applied: {stopped.key} failed first"
                )
                outcome.members.append(MemberOutcome(member.key, row_id, "not_applied", reason))
                continue
            if (step := await self._record_group_step(group_id, "applying", actor_id)) != "landed":
                return self._taken_over(outcome, members, row_ids, step)
            member_outcome = await self._apply_member(member, row_id, actor_id)
            outcome.members.append(member_outcome)
            if member_outcome.status == "applied":
                applied.append((member, member_outcome.result))
            else:
                stopped = member_outcome
        if stopped is None:
            step = await self._record_group_step(group_id, "finished", actor_id)
            if step != "landed" and not await self._finish_if_all_applied(
                group_id, len(members), actor_id
            ):
                # The last step did not land (the sweep closed the group while this
                # request was quiet, or the database refused it) and a member's row
                # is not applied: the group says to check it, and so does this
                # answer. It said completed where the group said interrupted.
                return self._taken_over(outcome, members, row_ids, step)
            return outcome

        not_attempted = [
            (m.change_id, m.reason or "not applied")
            for m in outcome.members
            if m.status == "not_applied" and m.change_id is not None
        ]
        if stopped.status == STATUS_RECONCILIATION_REQUIRED:
            for existing in outcome.members:
                if existing.status == "applied":
                    existing.reason = (
                        f"kept: the outcome on {stopped.key} is unknown; check that "
                        "device before undoing this one"
                    )
            await self._record_group_step(
                group_id,
                "needs_reconciliation",
                actor_id,
                detail=(
                    f"the outcome on {stopped.key} is unknown; nothing was undone"
                    + (f" ({', '.join(m.key for m, _ in applied)} applied)" if applied else "")
                ),
                close=not_attempted,
            )
            return outcome

        step = await self._record_group_step(
            group_id, "compensating", actor_id, close=not_attempted
        )
        if step != "landed":
            return self._taken_over(outcome, members, row_ids, step)
        still_applied: list[str] = []
        undo_unknown: list[str] = []
        # Last applied, first undone: a member made after another may depend on what
        # that one made (a VLAN interface on its VLAN), and the earlier one's undo
        # was refused while it stood.
        for member, result in reversed(applied):
            if member.compensate is None:
                still_applied.append(member.key)
                continue
            undone = await self._compensate_member(
                member, result, failed_key=stopped.key, group_id=group_id, actor_id=actor_id
            )
            if undone is None:
                return self._taken_over(outcome, members, row_ids, "taken")
            for existing in outcome.members:
                if existing.key != member.key or existing.status != "applied":
                    continue
                if undone.status == "applied":
                    existing.status = "compensated"
                    existing.reason = f"undone because {stopped.key} failed"
                elif undone.status == STATUS_RECONCILIATION_REQUIRED:
                    undo_unknown.append(member.key)
                    existing.status = STATUS_RECONCILIATION_REQUIRED
                    existing.reason = JudgedText(
                        f"undoing it after {stopped.key} failed has an unknown outcome "
                        f"({reply_text(undone.reason)}); verify the device"
                    )
                else:
                    still_applied.append(member.key)
                    existing.reason = JudgedText(
                        f"still applied: undoing it failed ({reply_text(undone.reason)}); "
                        "check the device and undo it there if needed"
                    )
            if (
                step := await self._record_group_step(group_id, "compensating", actor_id)
            ) != "landed":
                return self._taken_over(outcome, members, row_ids, step)
        left = [f"still applied: {', '.join(still_applied)}"] if still_applied else []
        if undo_unknown:
            left.append(f"undo outcome unknown: {', '.join(undo_unknown)}")
        if left:
            await self._record_group_step(
                group_id,
                "needs_reconciliation",
                actor_id,
                detail=f"{stopped.key} failed; {'; '.join(left)}",
            )
        else:
            await self._record_group_step(
                group_id, "finished", actor_id, detail=f"{stopped.key} failed; nothing left applied"
            )
        return outcome

    async def _finish_if_all_applied(
        self, group_id: UUID, member_count: int, actor_id: UUID | None
    ) -> bool:
        """The group's rows read again, after its last step did not land: True when
        every member's row is applied, and the group is then closed as finished, over
        the sweep's ``interrupted`` too (reached while a member was still applying, it
        no longer says what happened). An applied row is never moved by the sweep, so
        the rows are the truth: a caller retrying a change that went through would
        repeat its writes. True too when the rows cannot be read: each member's own
        apply recorded its row before it answered applied. False when a row is not
        applied."""
        try:
            counts = {
                str(state): int(n)
                for state, n in (
                    await self.db.execute(
                        select(AdapterPendingChange.status, func.count())
                        .where(AdapterPendingChange.group_id == group_id)
                        .group_by(AdapterPendingChange.status)
                    )
                ).all()
            }
        except Exception:  # noqa: BLE001 - unread: the members' own answers stand
            with suppress(Exception):
                await self.db.rollback()
            _log.warning("Change group %s: its rows could not be read again", group_id)
            return True
        if set(counts) != {"applied"} or counts["applied"] != member_count:
            return False
        try:
            await self.db.execute(
                update(AdapterChangeGroup)
                .where(
                    AdapterChangeGroup.id == group_id,
                    AdapterChangeGroup.phase.in_((*GROUP_OPEN_PHASES, "interrupted")),
                )
                .values(
                    phase="finished",
                    detail=(
                        f"every member applied ({member_count} applied); its request "
                        "recorded that late"
                    ),
                    updated_by=actor_id,
                    updated_at=func.now(),
                )
            )
            await self.db.commit()
        except Exception:  # noqa: BLE001 - the sweep finishes it (_recover_stale_groups)
            with suppress(Exception):
                await self.db.rollback()
        return True

    async def _refuse_repeated_operation(self, operation_key: str) -> None:
        """409 when ``operation_key`` already has a group: the operation ran before."""
        earlier = (
            await self.db.execute(
                select(AdapterChangeGroup.id, AdapterChangeGroup.phase).where(
                    AdapterChangeGroup.operation_key == operation_key
                )
            )
        ).first()
        if earlier is not None:
            raise RepeatedOperationError(
                f"this operation already ran as change group {earlier.id} "
                f"({earlier.phase}); check what it did before running it again"
            )

    @staticmethod
    def _taken_over(
        outcome: GroupOutcome, members: list[GroupMember], row_ids: list[UUID], why: str
    ) -> GroupOutcome:
        """This request no longer owns its group: report where it stands, change nothing.

        ``why`` is the step's answer: ``taken`` when the scheduled sweep closed the
        group while the request was quiet, ``unrecorded`` when the database refused
        the step (the group keeps its last step, and the sweep accounts for it).
        """
        outcome.taken_over = why
        if why == "taken":
            unsent = "not applied: recovery closed this change while its request was quiet"
            kept = "kept: recovery took this change over; nothing was undone"
        else:
            unsent = "not applied: this change's progress could not be recorded, so it stopped"
            kept = "kept: this change's progress could not be recorded; nothing was undone"
        reported = {m.key for m in outcome.members}
        for member, row_id in zip(members, row_ids, strict=True):
            if member.key not in reported:
                outcome.members.append(MemberOutcome(member.key, row_id, "not_applied", unsent))
        for existing in outcome.members:
            if existing.status == "applied":
                existing.reason = kept
        return outcome

    async def _compensate_member(
        self,
        member: GroupMember,
        result: Any,
        *,
        failed_key: str,
        group_id: UUID,
        actor_id: UUID | None,
    ) -> MemberOutcome | None:
        """Undo an applied member, as its own row in the group.

        The undo row is written in the same transaction that finds the group still
        open, under the group row's lock: the sweep (which skips a locked group)
        cannot close the group between that check and the insert. None when the
        group is no longer open: the request stops and undoes nothing. Once the
        row is written, a sweep that closes it first makes its apply refuse (the
        row is no longer pending).
        """
        undo = member.compensate
        assert undo is not None

        async def _undo() -> Any:
            return await undo(result)

        compensation = GroupMember(
            key=member.key,
            organization_id=member.organization_id,
            controller_id=member.controller_id,
            site_id=member.site_id,
            target_id=member.target_id,
            feature=f"{member.feature}.compensate",
            operation="delete" if member.operation == "create" else "update",
            # The hardware the member's own row recorded, for whoever reads where an
            # unsettled undo may have gone.
            payload={
                "undoes": member.key,
                **(
                    {"destination": member.payload["destination"]}
                    if isinstance(member.payload, dict) and "destination" in member.payload
                    else {}
                ),
            },
            perform=_undo,
            slot_key=member.slot_key,
        )
        try:
            phase = (
                await self.db.execute(
                    select(AdapterChangeGroup.phase)
                    .where(AdapterChangeGroup.id == group_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if phase not in GROUP_OPEN_PHASES:
                await self.db.rollback()
                return None
            staged = await self.stage_change(
                organization_id=compensation.organization_id,
                controller_id=compensation.controller_id,
                site_id=compensation.site_id,
                feature=DIRECT_FEATURE_PREFIX + compensation.feature
                if not compensation.feature.startswith(DIRECT_FEATURE_PREFIX)
                else compensation.feature,
                operation=compensation.operation,
                target_id=compensation.target_id,
                payload=compensation.payload,
                notes=f"undoes {member.key} because {failed_key} failed",
                actor_id=actor_id,
                group_id=group_id,
                _in_request=True,
                _commit=False,
            )
            await self.db.execute(
                update(AdapterChangeGroup)
                .where(AdapterChangeGroup.id == group_id)
                .values(updated_by=actor_id, updated_at=func.now())
            )
            await self.db.commit()
        except Exception as exc:  # noqa: BLE001 - reported on the member, which stays applied
            with suppress(Exception):
                await self.db.rollback()
            detail = exc.detail if isinstance(exc, HTTPException) else failure_name(exc)
            return MemberOutcome(
                member.key,
                None,
                "failed",
                reason=f"the undo could not be recorded: {reply_text(detail)}",
            )
        await _publish_change_event(
            staged, event_type="controller.change.staged", priority="normal", actor_id=actor_id
        )
        return await self._apply_member(compensation, staged.id, actor_id)

    async def _record_group_step(
        self,
        group_id: UUID,
        phase: str,
        actor_id: UUID | None,
        *,
        detail: str | None = None,
        close: Sequence[tuple[UUID, str]] = (),
    ) -> str:
        """Record a group's step, and close members it never applied, in one commit.

        ``landed``: the step is recorded and the request carries on. A step lands
        only while the group is open: ``taken`` means the scheduled sweep took the
        group over. ``unrecorded`` means the database refused the step, so whether
        this request still owns the group is not known. In both cases the request
        stops where it is and writes nothing more; the group keeps its last
        recorded step, and the sweep accounts for every member if no later step
        lands. A last step (any phase but an open one) also closes every member
        still pending, so a group never ends with a member left over.
        """
        try:
            result = await self.db.execute(
                update(AdapterChangeGroup)
                .where(
                    AdapterChangeGroup.id == group_id,
                    AdapterChangeGroup.phase.in_(GROUP_OPEN_PHASES),
                )
                .values(
                    phase=phase,
                    detail=detail[:1000] if detail else None,
                    updated_by=actor_id,
                    updated_at=func.now(),
                )
            )
            if not int(cast(CursorResult[Any], result).rowcount or 0):
                await self.db.rollback()
                return "taken"
            for change_id, reason in close:
                await self.db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.id == change_id,
                        AdapterPendingChange.status == "pending",
                    )
                    .values(
                        status="failed",
                        # A preflight's refusal is the device's text, as it said it.
                        failure_reason=_failure_reason(reason),
                        updated_by=actor_id,
                    )
                )
            if phase not in GROUP_OPEN_PHASES:
                await self.db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.group_id == group_id,
                        AdapterPendingChange.status == "pending",
                    )
                    .values(
                        status="failed",
                        failure_reason=(
                            "not applied: the change to several devices ended before it "
                            "reached this device"
                        ),
                        updated_by=actor_id,
                    )
                )
            await self.db.commit()
        except Exception:
            _log.warning(
                "could not record step %s of change group %s", phase, group_id, exc_info=True
            )
            with suppress(Exception):
                await self.db.rollback()
            return "unrecorded"
        return "landed"

    async def _apply_member(
        self, member: GroupMember, change_id: UUID, actor_id: UUID | None
    ) -> MemberOutcome:
        results: list[Any] = []
        raised: list[BaseException] = []
        perform = member.perform

        async def _applier(_change: AdapterPendingChange) -> Any:
            try:
                result = await perform()
            except HTTPException:
                raise
            except Exception as exc:
                raised.append(exc)
                raise
            results.append(result)
            return result

        self._recorded.pop(change_id, None)
        try:
            await self.apply_change(
                change_id,
                force=True,
                confirmed=True,
                applier=_applier,
                actor_id=actor_id,
                _in_request=True,
                slot_key=member.slot_key,
                # The member's own payload, not its stored ledger copy: an answer
                # that quotes a key it sent is masked.
                _sent_secrets=ledger_secrets(member.payload),
            )
        except HTTPException as exc:
            recorded = self._recorded.pop(change_id, None)
            await self._fail_if_still_pending(change_id, exc, actor_id)
            row = await self.db.get(AdapterPendingChange, change_id)
            if row is not None:
                await self.db.refresh(row)
            row_status = row.status if row is not None else "failed"
            if recorded == STATUS_RECONCILIATION_REQUIRED:
                # The apply committed an unknown outcome. The row may have moved on
                # since (an operator discarded it): the device may still have taken
                # this side, so the group never undoes the other side for it.
                row_status = recorded
            reason = (
                adapter_result_field(results[0], "error")
                if results
                else (_said_or_name(raised[0], ledger_secrets(member.payload)) if raised else None)
            ) or str(exc.detail)
            reason = reply_text(str(reason))
            if raised and row_status == "failed" and row is not None and row.failure_reason:
                # The row's own words: "the device did not answer; nothing was sent" was the
                # error's class name here (review of 12-29).
                reason = reply_text(row.failure_reason)
            if row_status == STATUS_RECONCILIATION_REQUIRED and row is not None:
                # Keep the instruction to verify the device, not just the error's name.
                # Each part is judged by itself: a ":" after the words "preshared key"
                # hid the whole of it (E1619).
                told = reply_text(row.failure_reason or "")
                if told.startswith(reason):
                    reason = told
                elif told:
                    reason = JudgedText(f"{reason}: {told}")
            return MemberOutcome(
                member.key,
                change_id,
                "reconciliation_required"
                if row_status == STATUS_RECONCILIATION_REQUIRED
                else "failed",
                reason=reply_text(JudgedText(reason[:500])),
                result=results[0] if results else None,
            )
        except Exception as exc:  # noqa: BLE001 - classified from the durable row below
            return await self._member_after_error(member, change_id, exc, results, actor_id)
        return MemberOutcome(member.key, change_id, "applied", result=results[0])

    async def _member_after_error(
        self,
        member: GroupMember,
        change_id: UUID,
        exc: Exception,
        results: list[Any],
        actor_id: UUID | None,
    ) -> MemberOutcome:
        """A member whose apply raised something other than a refusal.

        Mostly the database failing while the outcome was being recorded: after
        the device acknowledged the write, ``apply_change`` makes a second commit
        of ``applied`` and still raises the first error. The durable row says
        what happened: ``applied`` (that second commit held) is applied;
        ``pending`` was never sent (the row turns ``applying`` before the device
        is asked); ``failed`` is failed. A row left ``applying``, or one that
        cannot be read, is unresolved, even when the device answered: the record
        does not say so, and the row sweep will mark it unresolved too.
        """
        with suppress(Exception):
            await self.db.rollback()
        durable: str | None = None
        try:
            durable = await self.db.scalar(
                select(AdapterPendingChange.status).where(AdapterPendingChange.id == change_id)
            )
        except Exception:  # noqa: BLE001 - an unreadable row is unresolved
            with suppress(Exception):
                await self.db.rollback()
        name = type(exc).__name__
        result = results[0] if results else None
        if durable == "applied":
            return MemberOutcome(member.key, change_id, "applied", result=result)
        if durable == "pending":
            reason = f"not sent: {name} before the device was contacted"
            await self._close_unapplied(change_id, reason, actor_id)
            return MemberOutcome(member.key, change_id, "failed", reason=reason)
        if durable == "failed":
            return MemberOutcome(member.key, change_id, "failed", reason=name)
        accepted = bool(results) and adapter_result_field(results[0], "success") is not False
        return MemberOutcome(
            member.key,
            change_id,
            STATUS_RECONCILIATION_REQUIRED,
            reason=(
                f"the device accepted the change, but recording it failed ({name}); "
                "verify the device"
                if accepted
                else f"the outcome is unknown ({name}); verify the device"
            ),
            result=result,
        )

    async def _close_unapplied(self, change_id: UUID, reason: str, actor_id: UUID | None) -> None:
        """A grouped row that was never applied: nothing reached the device.

        Best effort: a row left pending is closed by the scheduled sweep.
        """
        try:
            await self.db.execute(
                update(AdapterPendingChange)
                .where(
                    AdapterPendingChange.id == change_id,
                    AdapterPendingChange.status == "pending",
                )
                .values(
                    status="failed",
                    failure_reason=_failure_reason(reason),
                    updated_by=actor_id,
                )
            )
            await self.db.commit()
        except Exception:
            _log.warning("could not close change %s", change_id, exc_info=True)
            with suppress(Exception):
                await self.db.rollback()


# Deprecated alias. The class was renamed from ``OmadaStagingService``
# in v2.7 once the staging pattern became adapter-agnostic in practice
# (MikroTik, UniFi, OPNsense, pfSense, Proxmox all stage through here).
# External code that imported the old name keeps working through the
# rename. New code MUST use ``AdapterStagingService``.
OmadaStagingService = AdapterStagingService


#: The staged write this task is making (its ledger session, its row, its group, and
#: the read-only gate its apply passed), for :func:`claim_renewed`.
_CLAIMED: ContextVar[
    tuple[AsyncSession, UUID, UUID | None, Callable[[], Awaitable[bool]] | None] | None
] = ContextVar("staged_write_claimed", default=None)


class ClaimTakenOver(HTTPException):
    """Recovery took a staged write's row over before the write reached its device
    (:func:`claim_renewed`): nothing was sent."""

    def __init__(self, detail: str) -> None:
        super().__init__(status_code=409, detail=detail)


class ClaimUnconfirmed(ClaimTakenOver):
    """The renewal could not reach the database (:func:`claim_renewed`): recovery may
    not have taken the row over at all. Nothing was sent; ``apply_change`` closes the
    row as failed if it is still applying, rather than leave it for the sweep to mark
    reconciliation-required."""


def claimed_change_id() -> UUID | None:
    """The row of the staged write this task is making; None outside one."""
    claimed = _CLAIMED.get()
    return claimed[1] if claimed is not None else None


async def claim_renewed() -> None:
    """Inside a staged write's call, right before it reaches the device: its row is
    still this request's (``applying``, its group still open) and is marked as just
    stepped, with its group, so neither sweep (``APPLYING_TTL_SECONDS``,
    ``GROUP_STALE_SECONDS``) takes it over before the device answers. A write that
    reads the database before it sends (a tunnel side's last checks, which can wait on
    other transactions) calls this after those reads: recovery took a claim over while
    such reads waited, and the write went on to the device and wrote its own outcome
    over recovery's. Raises :class:`ClaimTakenOver` when the
    row is no longer this request's (or cannot be confirmed): nothing is sent, and the
    row stays as recovery left it. Outside a staged write it does nothing.

    Dated by the database's clock (``clock_timestamp()``), not by the start of the
    ledger session's transaction (``now()``): that transaction can have been open
    since the claim, through the reads it renews after, and a renewal dated from its
    start left the claim a second of its time, or none.

    Read-only mode is read again here, after the renewal, with the gate the apply passed
    before its claim: turned on while the write's reads waited, the write is refused
    (403) and nothing is sent; the apply records it as failed.
    A gate that cannot answer refuses too."""
    claimed = _CLAIMED.get()
    if claimed is None:
        return
    db, change_id, group_id, read_only_now = claimed
    savepoint: AsyncSessionTransaction | None = None
    try:
        # In a SAVEPOINT: a renewal statement that fails (a lock wait cut short, a
        # statement error) is rolled back alone. A rollback of the whole session
        # expired every object of the request, and a distribution that read its record
        # after a failed renewal died (found with the logic review's Medium A2, gate 10 piece 10).
        savepoint = await db.begin_nested()
        open_group = True
        if group_id is not None:
            # The group's row first, as recovery holds it while it closes a group: a
            # group it closes meanwhile is read closed here.
            phase = (
                await db.execute(
                    select(AdapterChangeGroup.phase)
                    .where(AdapterChangeGroup.id == group_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            open_group = phase is None or phase in GROUP_OPEN_PHASES
        renewed = None
        if open_group:
            renewed = (
                await db.execute(
                    update(AdapterPendingChange)
                    .where(
                        AdapterPendingChange.id == change_id,
                        AdapterPendingChange.status == "applying",
                    )
                    .values(updated_at=func.clock_timestamp())
                    .returning(AdapterPendingChange.id)
                    .execution_options(synchronize_session=False)
                )
            ).first()
        if renewed is not None and group_id is not None:
            await db.execute(
                update(AdapterChangeGroup)
                .where(AdapterChangeGroup.id == group_id)
                .values(updated_at=func.clock_timestamp())
                .execution_options(synchronize_session=False)
            )
        await savepoint.commit()
        await db.commit()
    except Exception as exc:
        rolled_back = False
        if savepoint is not None and savepoint.is_active:
            with suppress(Exception):
                await savepoint.rollback()
                rolled_back = True
        if not rolled_back:
            # The savepoint could not be rolled back (the connection is gone), or the
            # commit failed: the whole session, as before.
            with suppress(Exception):
                await db.rollback()
        raise ClaimUnconfirmed(
            "FreeSDN could not confirm the change was still this request's before it "
            "reached the device, so nothing was sent"
        ) from exc
    if renewed is None:
        raise ClaimTakenOver(
            "recovery took the change over before it reached the device, so nothing was sent"
        )
    if read_only_now is not None:
        try:
            refused = await read_only_now()
        except Exception:  # noqa: BLE001 - unread is refused: nothing is sent
            _log.warning("read-only mode could not be read before a send", exc_info=True)
            refused = True
        if refused:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN,
                detail=(
                    "Read-only mode is on: device writes are refused. It was turned on "
                    "while this change waited, so nothing was sent."
                ),
            )
