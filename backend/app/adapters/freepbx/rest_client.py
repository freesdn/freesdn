# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - FreePBX REST API Client
=======================================

HTTP client for the FreePBX admin interface.

Uses two authentication strategies in priority order:

1. **Session / AJAX** – Log into the FreePBX admin web UI to obtain a
   ``PHPSESSID`` cookie, then call the internal AJAX endpoints
   (``/admin/ajax.php``) with the session cookie.  Works with every FreePBX
   version (15-17) without extra module configuration.

2. **OAuth2 REST** – ``POST /admin/api/api/token`` with
   ``client_credentials`` grant.  Requires an API client to be registered in
   FreePBX → Admin → API → Applications.  The adapter will attempt this first
   if ``api_client_id`` / ``api_client_secret`` are supplied.

The public surface (``list_extensions``, ``list_trunks``, …) is identical
regardless of which transport is active.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import json as _json
import logging
import re
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from html.parser import HTMLParser
from typing import Any

import aiohttp

from app.adapters import io_policy
from app.adapters.apply_context import (
    answered_as_refused,
    count_device_read,
    count_device_write,
    write_refused,
)
from app.adapters.exceptions import AdapterError
from app.core.controller_reach import REQUEST_SECONDS, request_time_left
from app.core.http_client import build_aiohttp_session, checked_connector
from app.core.transaction_keepalive import keep_alive
from app.core.url_host import url_host
from app.core.url_secrets import exception_text, reply_text

from .constants import (
    FREEPBX_AJAX_ENDPOINTS,
    FREEPBX_WEB_PORT,
    REST_MAX_RETRIES,
    REST_REQUEST_TIMEOUT,
    REST_RETRY_DELAY,
)
from .exceptions import (
    EXTENSION_NOT_CHANGED,
    USER_LOST_MARK,
    AMITimeoutError,
    FreePBXApiError,
    FreePBXAuthError,
    FreePBXConnectionError,
    FreePBXMayStillChangeError,
    FreePBXNotChangedError,
    FreePBXRefusedChangeError,
    FreePBXUnsettledWriteError,
    FreePBXUserLostError,
    FreePBXUserNotReadError,
)

logger = logging.getLogger("freesdn.adapters.freepbx.rest")

# Regex for extracting the CSRF token from the FreePBX login page
_CSRF_RE = re.compile(r'name="__csrf_token"\s+value="([^"]+)"')

# FreePBX's admin login form, and the first-run form that creates the first admin user:
# `<form id="loginform">` in views/login.php, `id='loginform'` in views/obe.php and
# views/oobe.php (FreePBX 17). An admin page served without a session is one of them.
_LOGIN_FORM_RE = re.compile(r"""id=["']loginform["']""")
# Form fields, feature codes and module rows on the admin pages, in either quote style.


class _FormFields(HTMLParser):
    """What an admin page's form holds, as a browser shows it and would submit it.

    A regex (``name=... value=...``) read these pages before: a yes/no radio group came
    out as its LAST button, checked or not (the lab PBX's strict RTP, RTP checksums, TLS
    verification and UDP transport all read "No"/"off" while on, and four parking
    options were wrong), every ``<select>`` and ``<textarea>`` was missed, so was an
    input whose value comes before its name, and a filled-in password field (the TURN
    password) would have been served as a setting.
    """

    #: Controls a browser never submits as a setting; a password is never read out.
    _SKIP_TYPES = frozenset({"submit", "button", "reset", "image", "file", "password"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.fields: dict[str, str] = {}
        self.options: dict[str, list[str]] = {}
        self._select: str | None = None
        self._multiple = False
        self._picked: list[str] = []
        self._first: str | None = None
        self._option: dict[str, str] | None = None
        self._option_text: list[str] = []
        self._textarea: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v if v is not None else "" for k, v in attrs}
        name = a.get("name")
        if tag == "input" and name:
            kind = a.get("type", "text").lower()
            if kind in self._SKIP_TYPES:
                return
            if kind in ("radio", "checkbox"):
                if "checked" in a:
                    self.fields[name] = a.get("value") or "on"
                return
            self.fields[name] = a.get("value", "")
        elif tag == "select" and name:
            self._close_option()
            self._select, self._multiple = name, "multiple" in a
            self._picked, self._first = [], None
            self.options[name] = []
        elif tag == "option" and self._select is not None:
            self._close_option()
            self._option, self._option_text = a, []
        elif tag == "textarea" and name:
            self._textarea, self._text = name, []

    def handle_data(self, data: str) -> None:
        if self._option is not None:
            self._option_text.append(data)
        if self._textarea is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "option":
            self._close_option()
        elif tag == "select" and self._select is not None:
            self._close_option()
            if self._multiple:
                picked = self._picked
            else:
                # The last selected option wins; none selected shows the first.
                picked = self._picked[-1:] or ([self._first] if self._first is not None else [])
            self.fields[self._select] = ",".join(picked)
            self._select = None
        elif tag == "textarea" and self._textarea is not None:
            self.fields[self._textarea] = "".join(self._text)
            self._textarea = None

    def _close_option(self) -> None:
        if self._option is None or self._select is None:
            self._option = None
            return
        value = self._option.get("value")
        if value is None:
            value = "".join(self._option_text).strip()
        self.options[self._select].append(value)
        if self._first is None:
            self._first = value
        if "selected" in self._option:
            self._picked.append(value)
        self._option = None


_GOTO_RE = re.compile(r"goto(\d+)")


def _form_fields(html: str, skip: set[str]) -> dict[str, str]:
    """The settings an admin page's form holds (see ``_FormFields``), empty ones left out.

    FreePBX's destination picker is a ``goto<N>`` select naming a category plus one
    ``<Category><N>`` select per category; only the named category's select is the
    destination, so the others are dropped.
    """
    parser = _FormFields()
    parser.feed(html)
    parser.close()
    fields = parser.fields
    for name in list(fields):
        match = _GOTO_RE.fullmatch(name)
        if match is None:
            continue
        for category in parser.options.get(name, []):
            if category and category != fields[name]:
                fields.pop(f"{category}{match.group(1)}", None)
    return {k: v for k, v in fields.items() if k not in skip and v}


_FEATURE_CODE_RE = re.compile(r"""value=["'](\*\d+)["']""")
_DATA_MODULE_RE = re.compile(r"""data-module=["']([^"']*)["']""")
# Only the first-run form asks for the new admin's password twice.
_FIRST_RUN_RE = re.compile(r"""name=["']password2["']""")
# After the admin user exists, a module's first-run step (FreePBX's setup wizard, such as
# Sound Languages) replaces every admin page until someone finishes it; its fields and
# button are named ``oobe...`` (soundlang views/oobe.php, FreePBX 17, lab 2026-12-07).
_WIZARD_STEP_RE = re.compile(r"""(?:id|name)=["'](?:submit)?oobe""", re.IGNORECASE)

# FreePBX's GraphQL answers a list with nothing in it with HTTP 400 and a message such
# as "Sorry unable to find the system recordings" (FreePBX 17.0.33, lab 2026-12-07).
_GQL_NOTHING_FOUND = "sorry unable to find"

#: Why a trunk, queue or IVR change cannot be applied: FreePBX 17's API (69 GraphQL
#: mutations, lab FreePBX 17.0.33) writes extensions, ring groups and inbound routes, not
#: these. The message used to ask for "the FreePBX REST API (OAuth2)" even with it set up.
NO_API_WRITE = (
    "FreePBX's API has no way to change {what} (it writes extensions, ring groups and "
    "inbound routes); change {what} on the PBX's own admin pages."
)

#: Why an extension's SIP secret cannot be staged: FreePBX 17's addExtensionInput has no
#: extPassword, and updateExtension, which has one, makes the whole extension again (E587).
#: FreePBX makes the secret when the extension is created; FreeSDN reads it for a push to a
#: phone.
EXT_SECRET_NOT_SETTABLE = (
    "FreeSDN does not set an extension's SIP secret: FreePBX makes one when the extension "
    "is created, and its API changes one only by making the extension again. Leave it out; to put "
    "it on a phone, push the phone's SIP settings without a secret and FreeSDN reads "
    "FreePBX's."
)

#: Why an extension is not switched off: FreePBX has no such switch, so nothing was sent
#: and only FreeSDN's row said "off" (E204).
EXTENSION_OFF_REFUSED = "FreeSDN cannot switch an extension off on the PBX; delete it instead"

#: Why a voicemail PIN alone is refused on an extension update: FreePBX sets the PIN
#: with ``enableVoiceMail``, which also turns voicemail on.
VM_PIN_NEEDS_VOICEMAIL_ON = (
    "FreePBX sets a voicemail PIN when it turns voicemail on: send voicemail on with the "
    "PIN. Nothing was sent."
)

#: Why voicemail on without a PIN is refused for an extension whose voicemail is off:
#: ``enableVoiceMailInput.password`` is required (lab FreePBX 17, 2026-12-21).
VM_ON_NEEDS_PIN = (
    "FreePBX turns voicemail on only with a PIN: send the voicemail PIN with voicemail "
    "on. Nothing was sent."
)


#: Why a new caller ID for an inbound route is refused without the one it has: a DID can
#: have one route per caller ID, and the change went to the route without one (E203).
ROUTE_NEEDS_ITS_CALLER_ID = (
    "To change an inbound route's caller ID, give the one it has now too (old_cidnum, "
    "blank if it has none): a DID can have a route for each caller ID. Nothing was sent "
    "to the PBX."
)

#: Why a change of an inbound route must name its destination (E580).
ROUTE_NEEDS_ITS_DESTINATION = (
    "FreePBX does not say where an inbound route goes in the form it takes, so a change "
    "must name the destination too (destination, for example from-did-direct,100,1). "
    "Nothing was sent to the PBX."
)

#: Why a change that blanks a route's number is refused (E580).
ROUTE_KEEPS_ITS_NUMBER = (
    "A blank number (extension) would make this inbound route take the calls to every number. "
    "If that is what you want, create a route without a number and delete this one. Nothing "
    "was sent to the PBX."
)


def blanks_the_number(did_id: str | None, data: dict[str, Any] | None) -> bool:
    """Whether a change of the route ``did_id`` ("did/cid" or the DID) takes its number away."""
    number = (data or {}).get("extension")
    has_one = bool(str(did_id or "").partition("/")[0].strip())
    return has_one and isinstance(number, str) and not number.strip()


#: Why an extension update that names another field is refused (E587): the only write that
#: sets it, ``updateExtension``, makes the extension again from what was sent.
EXTENSION_FIELD_NOT_CHANGEABLE = (
    "FreeSDN can change an extension's name, outbound caller ID and voicemail, not {fields}: "
    "FreePBX's API would reset the extension's other settings and its SIP secret. Change it "
    "in FreePBX. Nothing was sent to the PBX."
)

#: Why a name or caller ID is not changed when AMI cannot be used (E587).
EXTENSION_NEEDS_AMI = (
    "Changing an extension's name or caller ID makes FreePBX reset settings that only "
    "Asterisk's database holds. FreeSDN puts them back over AMI and could not: {why}. "
    'Its AMI user needs the write permission "system". Give it that, or make the change in '
    "FreePBX. Nothing was changed on the PBX."
)

#: Read only to refuse (E587): an extension that has an emergency caller ID on the PBX is not
#: changed. The value goes nowhere, and FreeSDN never sends the field.
_EMERGENCY_CID = "emergencyCid"
EXTENSION_HAS_EMERGENCY_CID = (
    "This extension has an emergency caller ID on the PBX, or FreeSDN could not read whether "
    "it has one. FreeSDN does not touch emergency settings, so it does not {what}. "
    "Nothing was sent to the PBX."
)
_NOT_CHANGED = "change this extension's name or caller ID. Make the change in FreePBX"
#: FreePBX removes the emergency caller ID with the extension.
_NOT_DELETED = "delete this extension. Delete it in FreePBX"

#: Why an extension with its own music on hold is not changed (E587).
EXTENSION_HAS_OWN_MUSIC = (
    "This extension has its own music on hold class, which FreePBX's API sets back to the "
    "default with any change of the name or caller ID. Make the change in FreePBX. Nothing "
    "was sent to the PBX."
)

#: Stands for the extension's own number in ``_ASTDB_USER_SETTINGS``.
EXTENSION_NUMBER = "{extension}"
#: Stands there for a value from FreePBX's Advanced Settings, which each PBX sets itself.
ADVANCED_SETTING = "{advanced setting}"

#: What ``updateCoreUser`` resets and FreePBX's API neither shows nor takes: the key under
#: ``AMPUSER/<extension>`` in Asterisk's database, and its name in FreePBX.
_ASTDB_USER_SETTINGS: dict[str, tuple[str, str | None]] = {
    "screen": ("call screening", None),
    "pinless": ("pinless dialing", None),
    "accountcode": ("account code", ""),
    "rvolume": ("ringer volume override", ""),
    "cwtone": ("call waiting tone", "disabled"),
    "answermode": ("internal auto answer", "disabled"),
    "intercom": ("intercom mode", "enabled"),
    "dialopts": ("Asterisk dial options", None),
    "concurrency_limit": ("outbound concurrency limit", ADVANCED_SETTING),
    "cfringtimer": ("call forward ring time", ADVANCED_SETTING),
    "cidnum": ("CID Num Alias", EXTENSION_NUMBER),
}

#: The same for a new voicemail PIN (``enableVoiceMail``): FreePBX's voicemail module writes
#: the mailbox as its own form would, with these blank.
_ASTDB_MAILBOX_SETTINGS: dict[str, tuple[str, str | None]] = {
    "novmpw": ("Require From Same Extension off", None),
    "novmstar": ("Disable (*) in Voicemail Menu", None),
}
for _mode in ("unavail", "busy", "temp"):
    _ASTDB_MAILBOX_SETTINGS[f"vmx/{_mode}/state"] = (f"VmX Locater, {_mode}", "blocked")
    for _part in ("ext", "context", "pri"):
        _ASTDB_MAILBOX_SETTINGS[f"vmx/{_mode}/0/{_part}"] = (
            f"VmX Locater press 0, {_mode} {_part}",
            None,
        )
_ASTDB_SETTINGS = _ASTDB_USER_SETTINGS | _ASTDB_MAILBOX_SETTINGS

#: The Advanced Setting behind each ``ADVANCED_SETTING``, and its value as FreePBX ships it.
_ADVANCED_SETTINGS = {
    "concurrency_limit": ("CONCURRENCYLIMITDEFAULT", "3"),
    "cfringtimer": ("CFRINGTIMERDEFAULT", "0"),
}
#: How long the PBX's own values of them are waited for once the other reads before a change
#: are answered. The change does not need them.
ADVANCED_SETTING_SECONDS = 2.0

#: Seconds before each read after a write whose answer was lost: FreePBX goes on with a
#: request nobody waits for any more (E587). A user that is gone by then, or could not be read,
#: is asked for further, at the last interval, until two reads in a row agree.
LOST_ANSWER_WAITS = (2, 3, 4)
#: The longest one read after a write is waited for. A PBX that takes longer for a read before
#: it is sent no write: FreeSDN could not see what became of it.
READ_SECONDS = 5.0
#: A write sent this long ago is taken to be over when the user is still gone, and the old
#: user is written again; that needs this much time.
WRITE_OVER_SECONDS = 20.0
WRITE_AGAIN_SECONDS = 8.0
#: The longest FreeSDN takes to put the settings back. Asterisk answers one in milliseconds.
PUT_BACK_SECONDS = 6.0
#: Kept free at the end of a request for the change's record and the answer.
ANSWER_SECONDS = 4.0
#: What may follow the sending of a write: its own time limit (15 s), the reads after a lost
#: answer, the user written again and the settings put back. No write is sent with less left.
AFTER_SENDING_SECONDS = 37.0
#: The same for a change of the voicemail alone, after which no user is written again.
AFTER_VOICEMAIL_SECONDS = 31.0
#: When the change under way must be over, on the event loop's clock.
_change_ends: ContextVar[float] = ContextVar("freepbx_change_ends")

PBX_TOO_SLOW = (
    "The PBX answers too slowly for this change: FreeSDN could not see in time what became of "
    "it. Nothing was sent to the PBX. Make the change in FreePBX, or here once the PBX answers "
    "faster."
)
_IN_THE_RECORD = "The change's record under Pending changes has this list too."
SETTINGS_NOT_PUT_BACK = (
    "FreeSDN could not put back settings FreePBX reset. Set them by hand on extension "
    "{number}: {settings}. " + _IN_THE_RECORD
)
SETTINGS_MAY_STILL_BE_RESET = (
    "FreePBX may reset settings of extension {number} after FreeSDN looked. Check them there: "
    "{settings}. " + _IN_THE_RECORD
)
#: For the change's record when FreeSDN is stopped in the middle of it (a restart, a time limit).
EXTENSION_NOT_CHECKED = (
    "FreeSDN was stopped while FreePBX had this change, and did not check the user of extension "
    "{number} after it. Look at the extension in FreePBX, and at these settings: {settings}."
)
SETTINGS_NOT_CHECKED = (
    "FreeSDN was stopped while it put back settings FreePBX reset. Check them on extension "
    "{number}: {settings}."
)
USER_LOST = (
    "The PBX removed the user of extension {number} and did not write it again. Look at the "
    "extension in FreePBX now."
)
USER_NOT_READ = (
    "A change of extension {number} was sent to FreePBX, and FreeSDN could not read the "
    "extension after it: its user may be missing. Look at the extension in FreePBX now."
)
#: enableVoiceMail writes the mailbox before it resets those settings.
PIN_PROBABLY_SET = (
    "FreePBX did not answer the new voicemail PIN of extension {number}, but then reset the "
    "settings it resets with one: the PIN was probably set. Check it: call *98 (Dial Voicemail) "
    "and log in to mailbox {number} with the new PIN."
)

#: Said when a route got another DID or caller ID (E580).
ROUTE_MOVED = (
    "Inbound route {old} is now {new}. Settings that other FreePBX modules keep for a route "
    "(caller ID lookup, fax detection, language, call recording) did not move with it: set "
    "them again in FreePBX."
)

#: Said with every new PIN of a mailbox that was there: FreePBX's API writes the mailbox's
#: options whole and shows four of them (``_mailbox_as_it_is``), so what else was set cannot
#: be known, kept or named (lab, 2026-12-22: ``nextaftercmd`` and ``maxmsg`` were gone).
MAILBOX_OPTIONS_RESET = "FreePBX resets other mailbox options such as the message limit."
#: Said on top of it when the PBX has no AMI set up, which alone reads and puts back
#: ``_ASTDB_MAILBOX_SETTINGS``.
MAILBOX_NEEDS_AMI = (
    "Without AMI, FreeSDN could not keep the settings Require From Same Extension, Disable (*) "
    "in Voicemail Menu and VmX Locater: check them in FreePBX."
)

#: Why a mailbox gets no new PIN while the AMI that is set up does not answer (E1573).
PIN_NEEDS_AMI = (
    "A new voicemail PIN makes FreePBX reset mailbox settings that only Asterisk's database "
    "holds: Require From Same Extension, Disable (*) in Voicemail Menu and VmX Locater. "
    "FreeSDN puts them back over AMI and could not read them now: {why}. Try again; if it "
    'stays so, look at the AMI user, which needs the write permission "system". Nothing was '
    "sent to the PBX."
)

#: The longest text FreePBX's tables hold (core's module.xml). It changes a row by deleting
#: it and adding it again: a longer text would lose the row.
_LONGEST_USER_TEXT = {"name": 50, "outboundcid": 50}
_LONGEST_ROUTE_TEXT = {
    "extension": 50,
    "cidnum": 50,
    "description": 100,
    "destination": 60,
    "alertinfo": 255,
    "mohclass": 80,
    "grppre": 80,
    "rvolume": 2,
    "pmmaxretries": 2,
    "pmminlength": 2,
}


def _time_left(kept: float = 0.0) -> float:
    """Seconds the change under way has left, with ``kept`` of them for what follows."""
    return _change_ends.get() - kept - asyncio.get_running_loop().time()


async def _within[T](ask: Awaitable[T], seconds: float = READ_SECONDS) -> T:
    """``ask``'s answer after a write, waited for at most ``seconds`` and never into the time
    the settings are put back in. None in time is a lost answer."""
    try:
        async with asyncio.timeout(min(seconds, _time_left(PUT_BACK_SECONDS))):
            return await ask
    except TimeoutError as exc:
        raise FreePBXConnectionError("FreePBX did not answer in time") from exc


async def _before_sending[T](
    read: Awaitable[T], seconds: float | None = None, kept: float = AFTER_SENDING_SECONDS
) -> T:
    """One of the reads before a write, waited for ``seconds``. When they took too long nothing
    is sent: what is left of the request (``kept``) would not do to check the write."""
    left = _time_left(kept)
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(left if seconds is None else min(seconds, left)):
            answer = await read
            if _time_left(kept) > 0:
                return answer
    raise FreePBXApiError(PBX_TOO_SLOW)


async def _at_once(
    kept: float, *reads: Awaitable[Any] | None, spare: Awaitable[Any] | None = None
) -> list[Any]:
    """The answers to ``reads`` and then to ``spare``, None for one that is not asked. Asked one
    after the other on a slow PBX they took the time of the whole change (E587). A read that
    fails is answered with its error, for the caller to raise in its turn (``_answer``).

    Each has ``READ_SECONDS`` from the answer before it: a PBX may work them off one by one.
    When one takes longer, or all of them the time that is ``kept`` for what follows, nothing
    is sent. ``spare`` holds nothing up: it is None when its answer does not come soon after
    the others.
    """
    asked = [None if read is None else asyncio.ensure_future(read) for read in (*reads, spare)]
    waiting = {read for read in asked if read is not None}
    try:
        while waiting - {asked[-1]}:
            limit = max(0.0, min(READ_SECONDS, _time_left(kept)))
            done, waiting = await asyncio.wait(
                waiting, timeout=limit, return_when=asyncio.FIRST_COMPLETED
            )
            if not done:
                raise FreePBXApiError(PBX_TOO_SLOW)
        if waiting:
            left = _time_left(kept) - ADVANCED_SETTING_SECONDS
            await asyncio.wait(waiting, timeout=max(0.0, min(ADVANCED_SETTING_SECONDS, left)))
    finally:
        for read in waiting:
            read.cancel()
        await asyncio.gather(*(read for read in asked if read is not None), return_exceptions=True)
    if _time_left(kept) <= 0:
        raise FreePBXApiError(PBX_TOO_SLOW)
    return [
        None if read is None or read.cancelled() else read.exception() or read.result()
        for read in asked
    ]


def _answer(answer: Any) -> Any:
    if isinstance(answer, BaseException):
        raise answer
    return answer


def _own_words[E: FreePBXUnsettledWriteError](error: E) -> E:
    """``error``, its text marked as FreeSDN's own: a reply shows it whole."""
    error.by_hand = str(error)
    return error


def _may_go_on(exc: AdapterError) -> bool:
    """Whether FreePBX may still be at a write that raised ``exc``: its answer was lost, or a
    proxy did not wait for it (502 to 504). Any other answer comes when FreePBX is done."""
    if isinstance(exc, FreePBXApiError):
        return exc.status_code in (502, 503, 504)
    return not write_refused(exc)


def _refuse_too_long(inp: dict[str, Any], longest: dict[str, int]) -> None:
    for field, most in longest.items():
        if len(str(inp.get(field, ""))) > most:
            raise FreePBXRefusedChangeError(
                f"FreePBX holds at most {most} characters of {field}. Nothing was sent to the PBX."
            )


def _same_setting(sent: Any, read: Any) -> bool:
    """Whether FreePBX reads back what was sent: it keeps no, 0 and nothing alike."""
    first, second = ("" if v in (None, False, 0, "0") else str(v).strip() for v in (sent, read))
    return first == second


def _as_written(field: str, value: Any) -> Any:
    """A user's field as ``updateCoreUser`` takes it (E587).

    FreePBX's Call Waiting module answers ``callwaiting`` as yes or no, and the write takes
    core's words: sent as it was read, the whole change is refused (lab, 2026-12-22). A PBX
    without the module answers the word.
    """
    if field == "callwaiting" and isinstance(value, bool):
        return "enabled" if value else "disabled"
    return value


#: Why a change that names an emergency calling setting is refused whole (E567).
EMERGENCY_REFUSED = (
    "FreeSDN never changes emergency calling settings: set them in FreePBX itself and "
    "leave them out here. Nothing was sent to the PBX."
)


def names_emergency_setting(data: Any) -> bool:
    """Whether a change names an emergency calling setting, in any spelling, at any depth.

    FreeSDN never touches those settings (project rule): the staging services and this
    client refuse such a change whole, so no part of it reads as applied.
    """
    if isinstance(data, dict):
        for key, value in data.items():
            name = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if "emergency" in name or "e911" in name or names_emergency_setting(value):
                return True
        return False
    return isinstance(data, (list, tuple)) and any(names_emergency_setting(v) for v in data)


#: The fields of FreePBX's write inputs that are not text, as its core, ringgroups and
#: voicemail modules declare them (source of the lab FreePBX 17.0.33, 2026-12-22). Its
#: GraphQL library converts nothing: a ring time of 20 instead of "20" is refused with
#: the whole change ("String cannot represent a non string value: 20").
_BOOLEAN_INPUTS = frozenset(
    {"umEnable", "vmEnable", "ringing", "pricid", "privacyman", "reversal", "fanswer"}
)
_NUMBER_INPUTS = frozenset({"delay_answer"})
_YES = frozenset({"true", "yes", "on", "1"})
_NO = frozenset({"false", "no", "off", "0"})


def _declared_input(inp: dict[str, Any]) -> dict[str, Any]:
    """A write input with every value in the type FreePBX declares for its field.

    Every extension, ring group and inbound route write passes here. A value that is not
    one of that type is refused before anything is sent; the message leaves it out, as it
    can be a PIN.
    """
    typed: dict[str, Any] = {}
    for field, value in inp.items():
        word = str(value).strip().lower() if isinstance(value, (str, int)) else ""
        if field in _BOOLEAN_INPUTS:
            wanted, fits = "yes or no", word in _YES or word in _NO
            typed[field] = word in _YES
        elif field in _NUMBER_INPUTS:
            wanted, fits = "a whole number", word.isascii() and word.isdecimal()
            typed[field] = int(word) if fits else None
        else:
            wanted = "text"
            fits = isinstance(value, (str, int)) and not isinstance(value, bool)
            typed[field] = str(value) if fits else None
        if not fits:
            raise FreePBXRefusedChangeError(
                f"{field} must be {wanted}. Nothing was sent to the PBX."
            )
    return typed


def _voicemail_of(user: Any) -> dict[str, bool]:
    """``voicemail_enabled`` from FreePBX's ``coreuser.voicemail``: ``novm`` without voicemail,
    its context (``default``) with it (lab FreePBX 17, 2026-12-21). Nothing when the row has
    no voicemail field, so the stored value is kept (SORT E101)."""
    value = (user or {}).get("voicemail") if isinstance(user, dict) else None
    if not isinstance(value, str) or not value:
        return {}
    return {"voicemail_enabled": value != "novm"}


def _outbound_cid_of(user: Any) -> dict[str, str]:
    """``outboundcid`` (the web grid's name) from FreePBX's ``coreuser.outboundCid``, blank
    when the extension has none. Nothing when the row has no such field, so the stored
    value is kept."""
    if not isinstance(user, dict) or "outboundCid" not in user:
        return {}
    return {"outboundcid": str(user["outboundCid"] or "")}


def _outbound_cid(name: str, number: str) -> str:
    """FreePBX's Outbound CID (``"Name" <number>``, the caller ID its extension reads back)
    from FreeSDN's caller ID name and number.

    Refused before anything is sent when it cannot be written as one value: a name
    without a number, or a name holding a quote or an angle bracket.
    """
    if not number:
        raise FreePBXRefusedChangeError(
            "FreePBX keeps an extension's caller ID as one value, name and number: send "
            "the caller ID number with the name, or both blank to clear it. Nothing was sent."
        )
    if any(ch in name for ch in '"<>'):
        raise FreePBXRefusedChangeError('A caller ID name cannot hold " < or >. Nothing was sent.')
    return f'"{name}" <{number}>' if name else f"<{number}>"


#: What a read that FreePBX offers only on its admin web pages answers when FreeSDN logs
#: in with the API application and no web password is saved for the PBX.
WEB_LOGIN_NEEDED = (
    "FreePBX offers this only on its admin web pages, which need the web login (admin "
    "user and password); the API application does not reach it. Save the web login for "
    "this PBX in FreeSDN to read it."
)

#: What a read of an admin web page answers while FreePBX's setup wizard is unfinished.
WIZARD_UNFINISHED = (
    "FreePBX's first-run setup is not finished, so its admin pages show the setup instead "
    "of the settings. Finish it in the FreePBX web interface, then read again."
)


def _is_login_page(html: str) -> bool:
    """The admin login form (or the first-run form) instead of the page asked for."""
    return bool(_LOGIN_FORM_RE.search(html)) or (
        'name="username"' in html and 'name="password"' in html
    )


def _flag(value: Any) -> str:
    """A GraphQL boolean in the "1"/"0" form FreePBX's AJAX grids use (the UI reads it)."""
    return "1" if value else "0"


class FreePBXRestClient:
    """
    Async HTTP client for FreePBX.

    Uses session-cookie authentication against the built-in admin AJAX
    endpoints, which avoids the need for OAuth2 client configuration.

    Usage::

        client = FreePBXRestClient(
            host="198.51.100.10", username="admin", password="<PASSWORD>",
        )
        await client.connect()
        extensions = await client.list_extensions()
        await client.disconnect()
    """

    def _shown(self, text: object) -> str:
        """Provider text for an error message, or a note that it was hidden.

        The PBX's own messages are kept (they explain most failures), but not
        one that contains a credential this client sent or looks like it
        holds one: these messages reach logs (found in review of 26.11.3).
        """
        from app.modules.voip.setting_secrets import shown_provider_text

        sent = [v for v in (self.password, self.api_client_secret) if v and len(str(v)) >= 4]
        # Plus every secret-named value sent recently (an extension password,
        # a voicemail PIN): a message may repeat one without its field name.
        return shown_provider_text(text, secrets=[*sent, *getattr(self, "_sent_secrets", ())])

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        *,
        port: int = FREEPBX_WEB_PORT,
        use_ssl: bool = True,
        # ``verify_ssl`` defaults to True. Brownfield FreePBX installs
        # that ship a self-signed cert must explicitly pass
        # ``verify_ssl=False`` AND the operator must set the
        # ``tls_verify_disabled_acknowledged`` flag on the PBX row.
        # That acknowledgement gate lives in the service layer
        # (``_adapter_from_pbx``); the bare client trusts whatever
        # value the caller supplies.
        verify_ssl: bool = True,
        # ── OAuth2 (FreePBX 16+ Admin API → Applications → M2M) ──
        # When BOTH ``api_client_id`` and ``api_client_secret`` are
        # supplied, the client uses the OAuth2 ``client_credentials``
        # flow against ``/admin/api/api/token`` and calls the modern
        # REST surface at ``/admin/api/api/rest/...``. When omitted,
        # falls back to web session login + the legacy AJAX
        # endpoints (works on every FreePBX version with no M2M setup).
        # Preferring OAuth2 is the contract route — closes the
        # ``api_client_id`` / ``api_client_secret`` gap described in
        # the top-of-file docstring.
        api_client_id: str | None = None,
        api_client_secret: str | None = None,
    ):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.use_ssl = use_ssl
        self.verify_ssl = verify_ssl
        self.api_client_id = api_client_id
        self.api_client_secret = api_client_secret
        # Secret-named values sent recently, so _shown can hide a provider
        # message that repeats one (bounded; more only hides more).
        self._sent_secrets: collections.deque[str] = collections.deque(maxlen=256)

        self._scheme = "https" if use_ssl else "http"
        self._base_url = f"{self._scheme}://{url_host(self.host)}:{self.port}"

        self._session: aiohttp.ClientSession | None = None
        self._connected = False
        self._api_available = False
        #: Why the last ``connect`` left no API or web session (AMI/ARI-only mode); None
        #: when it made one.
        self.last_connect_error: Exception | None = None
        # OAuth2 state — populated by ``_oauth2_login`` when M2M
        # credentials are configured. ``_oauth2_token`` is the active
        # Bearer; ``_oauth2_expires_at`` is the monotonic timestamp
        # at which it expires (we refresh ~60s early to avoid races).
        self._oauth2_token: str | None = None
        self._oauth2_expires_at: float = 0.0
        # Serialize token refresh: without it, N concurrent calls that all see
        # an expired token each fire _oauth2_login, hammering the token
        # endpoint and racing to overwrite _oauth2_token / _expires_at.
        self._oauth2_lock = asyncio.Lock()
        self._auth_mode: str = "session"  # "session" | "oauth2"
        # The admin web session (PHPSESSID). In OAuth2 mode it is made on the first read
        # that only the web pages offer, and only when a web password is saved.
        self._web_session = False
        self._web_login_lock = asyncio.Lock()

    # ── properties ─────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def api_available(self) -> bool:
        return self._api_available

    # ── lifecycle ──────────────────────────────────────────────────────

    async def connect(self) -> None:
        """Create HTTP session and authenticate.

        Auth priority:
            1. OAuth2 client_credentials when ``api_client_id`` +
               ``api_client_secret`` are configured. Uses the modern
               REST surface (``/admin/api/api/rest/...``) for FreePBX
               16+ Admin API.
            2. Web session login otherwise (legacy AJAX endpoints,
               works on every FreePBX 15-17 install).

        Either path being unreachable falls the client into AMI/ARI-
        only mode rather than failing — the AMI side of the adapter
        is independent. ``last_connect_error`` then holds the reason, and
        ``api_available``, not ``connected``, says whether there is a login.
        """
        if self._connected:
            return
        self.last_connect_error = None

        ssl_ctx: bool | None = None
        if self.use_ssl:
            ssl_ctx = self.verify_ssl  # False = skip verification

        connector = checked_connector(ssl=ssl_ctx)
        # sock_connect caps the TCP-connect phase so an unreachable PBX fails
        # fast (~8s) instead of hanging up to the (long) total request timeout.
        timeout = aiohttp.ClientTimeout(total=REST_REQUEST_TIMEOUT, sock_connect=8.0)
        # unsafe=True is required for IP-address-based hosts (no domain)
        jar = aiohttp.CookieJar(unsafe=True)
        self._session = build_aiohttp_session(
            connector=connector,
            timeout=timeout,
            cookie_jar=jar,
            # Credentials ride on these requests: never follow a redirect to
            # another host (26.11.3).
            same_host_redirects=True,
        )

        # OAuth2 preferred when configured.
        if self.api_client_id and self.api_client_secret:
            try:
                await self._oauth2_login()
                self._auth_mode = "oauth2"
                self._connected = True
                self._api_available = True
                logger.info(
                    "FreePBX OAuth2 connected to %s (M2M client_id=%s...)",
                    self.host,
                    self.api_client_id[:8],
                )
                return
            except FreePBXAuthError:
                # Bad creds — surface to the caller, don't silently fall back.
                raise
            except (TimeoutError, FreePBXConnectionError, FreePBXApiError, OSError) as exc:
                if not self.password:
                    # Nothing to log in to the web pages with. An empty password was sent
                    # all the same, and a PBX whose API was down for a moment read
                    # "invalid credentials" (E1504).
                    logger.warning(
                        "FreePBX OAuth2 failed (%s); adapter will run in AMI/ARI-only mode", exc
                    )
                    self._connected = True
                    self._api_available = False
                    self.last_connect_error = exc
                    return
                logger.warning(
                    "FreePBX OAuth2 sign-in failed (%s); trying the login of the web pages",
                    exc,
                )
                # Fall through to web login as a last resort.

        try:
            await self._web_login()
            self._auth_mode = "session"
            self._connected = True
            self._api_available = True
            logger.info("FreePBX session-auth connected to %s", self.host)
        except FreePBXAuthError:
            raise
        except (TimeoutError, FreePBXConnectionError, FreePBXApiError, OSError) as exc:
            logger.warning(
                "FreePBX web login failed (%s); adapter will run in AMI/ARI-only mode",
                exc,
            )
            self._connected = True
            self._api_available = False
            self.last_connect_error = exc

    async def disconnect(self) -> None:
        """Close the HTTP session."""
        self._connected = False
        self._api_available = False
        if self._session and not self._session.closed:
            await self._session.close()
        self._session = None
        logger.info("FreePBX REST client disconnected")

    async def close(self) -> None:
        """Alias for disconnect."""
        await self.disconnect()

    async def __aenter__(self) -> FreePBXRestClient:
        await self.connect()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.disconnect()

    # ── session authentication ─────────────────────────────────────────

    async def _web_login(self) -> None:
        """
        Authenticate by POSTing to the FreePBX admin login form.

        1. GET ``/admin/config.php`` to obtain the CSRF token.
        2. POST username + password + CSRF token.
        3. Validate the response contains a logged-in page.

        On success, ``self._session`` holds a ``PHPSESSID`` cookie that is
        automatically attached to subsequent requests.
        """
        assert self._session is not None
        login_url = f"{self._base_url}/admin/config.php"

        try:
            # Step 1 — fetch the login page
            async with self._session.get(login_url) as resp:
                if resp.status != 200:
                    raise FreePBXConnectionError(f"FreePBX login page returned HTTP {resp.status}")
                html = await resp.text()

            csrf_match = _CSRF_RE.search(html)
            csrf_token = csrf_match.group(1) if csrf_match else None

            # Step 2 — submit credentials
            form_data: dict[str, str] = {
                "username": self.username,
                "password": self.password,
            }
            if csrf_token:
                form_data["__csrf_token"] = csrf_token

            async with self._session.post(
                login_url,
                data=form_data,
                allow_redirects=True,
            ) as resp:
                body = await resp.text()

            # Step 3 - verify: after a good login FreePBX serves an admin page, which
            # has no login form. Single words prove nothing: FreePBX 17's login and
            # first-run pages both contain "dashboard" and "invalid" (lab, 2026-12-07),
            # so a check for "dashboard" passed every failed login. FreePBX's own
            # failed-login message (config.php) is still a failure on any page.
            if "invalid username or password" in body.lower():
                raise FreePBXAuthError("FreePBX web login failed: invalid credentials")
            if _is_login_page(body):
                if _FIRST_RUN_RE.search(body):
                    raise FreePBXAuthError(
                        "FreePBX web login failed: FreePBX has no admin user yet "
                        "(its first-run screen is showing)"
                    )
                raise FreePBXAuthError("FreePBX web login failed: still on the login page")
            self._web_session = True
            logger.debug("FreePBX web login succeeded for %s", self.username)

        except (TimeoutError, aiohttp.ClientError, OSError) as exc:
            raise FreePBXConnectionError(f"Cannot reach FreePBX at {self.host}: {exc}") from exc

    async def _ensure_web_session(self) -> None:
        """Log in to the admin web pages when the API application is the login in use.

        FreePBX 17's GraphQL has no query for trunks, queues, IVRs, outbound routes,
        paging, time conditions, AMI managers, feature codes, parking and more; its
        AJAX endpoints and admin pages take only the web session. With a web password
        saved next to the API application, log in once, on the first such read;
        without one, say so instead of passing on FreePBX's 401 or an empty list.
        """
        if self._auth_mode != "oauth2" or self._web_session:
            return
        if not self.password:
            raise FreePBXApiError(WEB_LOGIN_NEEDED)
        async with self._web_login_lock:
            if not self._web_session:
                await self._web_login()

    async def _admin_page(self, display: str) -> str:
        """GET ``/admin/config.php?display=<display>`` with the web session.

        Raises instead of returning a login page: the old scrapes parsed whatever came
        back and reported a login page as "no settings" or "no modules".
        """
        if not self._session:
            raise FreePBXConnectionError("FreePBX REST client not connected")
        if not self._api_available:
            raise FreePBXApiError("FreePBX REST API is not available on this system")
        await self._ensure_web_session()
        url = f"{self._base_url}/admin/config.php?display={display}"
        for attempt in (1, 2):
            try:
                async with self._session.get(url, headers=self._ajax_headers()) as resp:
                    status = resp.status
                    html = await resp.text()
            except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                raise FreePBXConnectionError(
                    f"FreePBX admin page {display!r} request failed: {exc}"
                ) from exc
            logged_out = status in (401, 403) or (status == 200 and _is_login_page(html))
            if logged_out and attempt == 1:
                # The session expired: log in again once.
                await self._web_login()
                continue
            if logged_out:
                raise FreePBXAuthError(
                    f"FreePBX admin page {display!r} still asks for the login after a fresh web login"
                )
            if status != 200:
                raise FreePBXApiError(
                    f"FreePBX admin page {display!r} returned HTTP {status}", status_code=status
                )
            if _WIZARD_STEP_RE.search(html):
                # The page is the wizard, not the settings: parsing it read as "no
                # settings" and "no feature codes" (lab FreePBX 17, 2026-12-07).
                raise FreePBXApiError(WIZARD_UNFINISHED)
            return html
        raise FreePBXAuthError(f"FreePBX admin page {display!r} needs the web login")

    # ── OAuth2 authentication + REST request helper ────────────────────

    async def _oauth2_login(self) -> None:
        """POST ``/admin/api/api/token`` with ``client_credentials``.

        Stores the access token + expiry in ``self._oauth2_token`` /
        ``self._oauth2_expires_at``. Raises :class:`FreePBXAuthError`
        on 401 (bad client_id / client_secret) so the caller doesn't
        silently fall through to session auth with wrong M2M creds.
        """
        assert self._session is not None
        token_url = f"{self._base_url}/admin/api/api/token"
        form = {
            "grant_type": "client_credentials",
            "client_id": self.api_client_id or "",
            "client_secret": self.api_client_secret or "",
        }
        try:
            async with self._session.post(token_url, data=form) as resp:
                body = await resp.text()
                if resp.status == 401:
                    raise FreePBXAuthError(
                        "FreePBX rejected the OAuth2 token request (invalid client_id or client_secret)"
                    )
                if resp.status != 200:
                    # Not the body: a token endpoint's error page can echo the
                    # submitted client secret, and this message reaches logs.
                    raise FreePBXApiError(
                        f"FreePBX OAuth2 token endpoint returned HTTP {resp.status}",
                        status_code=resp.status,
                    )
                try:
                    data = _json.loads(body)
                except _json.JSONDecodeError as exc:
                    raise FreePBXApiError(
                        f"FreePBX OAuth2 returned non-JSON ({len(body)} bytes; body not shown, it can hold credentials)"
                    ) from exc

                token = data.get("access_token")
                if not token:
                    raise FreePBXAuthError(
                        f"FreePBX OAuth2 response missing access_token ({len(body)} bytes; body not shown, it can hold credentials)"
                    )
                # Refresh ~60s before expiry to avoid mid-call expiry races.
                import time as _time

                expires_in = int(data.get("expires_in", 3600))
                self._oauth2_token = token
                self._oauth2_expires_at = _time.monotonic() + max(expires_in - 60, 60)
        except (TimeoutError, aiohttp.ClientError, OSError) as exc:
            # "token ...:" read as a credential and the reply hid the cause (12-19 review).
            raise FreePBXConnectionError(
                f"FreePBX could not be reached for its OAuth2 sign-in ({exc})"
            ) from exc

    async def _ensure_oauth2_token(self) -> str:
        """Return a valid OAuth2 token, refreshing if expired.

        Double-checked locking: the common path (valid cached token) takes no
        lock; only a refresh serializes through ``_oauth2_lock``, and the
        re-check inside the lock means concurrent callers that queued behind a
        refresh reuse the freshly-minted token instead of each re-logging in.
        """
        import time as _time

        if self._oauth2_token and _time.monotonic() < self._oauth2_expires_at:
            return self._oauth2_token
        async with self._oauth2_lock:
            if not self._oauth2_token or _time.monotonic() >= self._oauth2_expires_at:
                await self._oauth2_login()
        if not self._oauth2_token:
            raise FreePBXAuthError("FreePBX OAuth2 token unavailable after login attempt")
        return self._oauth2_token

    async def _graphql(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        *,
        operation_name: str | None = None,
        idempotent: bool = False,
    ) -> dict[str, Any]:
        """``_graphql_uncounted``, a mutation counted for the staged apply that sends
        it (``count_device_write``) and a query that fails before the apply sent any
        write marked as such (``count_device_read``): FreePBX writes were not counted,
        so an apply that failed after the PBX took a mutation (its ``doreload`` refused,
        say) was recorded failed (row 142). The token a mutation needs is fetched
        first, as a read: a login that fails sent nothing."""
        if not query.lstrip().startswith("mutation"):
            return await count_device_read(
                self._graphql_uncounted(
                    query, variables, operation_name=operation_name, idempotent=idempotent
                )
            )
        if self._session:
            await count_device_read(self._ensure_oauth2_token())
        return await count_device_write(
            self._graphql_uncounted(
                query, variables, operation_name=operation_name, idempotent=idempotent
            )
        )

    async def _graphql_uncounted(
        self,
        query: str,
        variables: dict[str, Any] | None = None,
        *,
        operation_name: str | None = None,
        idempotent: bool = False,
    ) -> dict[str, Any]:
        """POST ``/admin/api/api/gql`` with a GraphQL query/mutation.

        FreePBX 16+ exposes a much richer GraphQL surface than the
        sparse legacy REST endpoints (78 queries + 105 mutations on
        a stock install vs. ~4 REST endpoints). When OAuth2 is the
        active auth mode, this is the preferred transport for
        anything that has a GraphQL field — extensions, ring groups,
        inbound routes, callbacks, recordings, blacklist, followme,
        voicemail toggle, modules, firewall config, SSL certs, CDR
        search, system reload (``doreload``), and more.

        Returns the ``data`` block from the response on success.
        Raises:
            FreePBXAuthError on token rejection (after one re-login
                retry).
            FreePBXApiError on GraphQL ``errors`` array OR non-2xx
                HTTP. The error detail surfaces the first GraphQL
                error's message so the caller sees the actual cause
                (field not found, validation failure, etc.).
        """
        if not self._session:
            raise FreePBXConnectionError("FreePBX REST client not connected")

        url = f"{self._base_url}/admin/api/api/gql"
        body: dict[str, Any] = {"query": query}
        if variables:
            body["variables"] = variables
            from app.modules.voip.setting_secrets import secret_values

            if hasattr(self, "_sent_secrets"):
                self._sent_secrets.extend(secret_values(variables))
        if operation_name:
            body["operationName"] = operation_name

        async def _do_request(token: str) -> tuple[int, str]:
            async with self._session.post(
                url,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                },
                json=body,
            ) as resp:
                return resp.status, await resp.text()

        token = await self._ensure_oauth2_token()
        # Transient connection blips are retried with backoff ONLY for
        # idempotent calls (reads, and update/delete by stable key). Writes
        # default to a single attempt — auto-retrying a create could
        # double-write since addExtension/addInboundRoute aren't deduped
        # server-side. A FreePBXApiError (HTTP!=200 / GraphQL errors array) is
        # a definitive server response and is never retried.
        attempts = REST_MAX_RETRIES if idempotent else 1
        # A mutation answered with a server error, a redirect or a body that is not
        # JSON may have been made: only a 4xx or the PBX's own error refuses it (SORT
        # E80; ``http_answer_verdict``).
        writes = query.lstrip().startswith("mutation")
        for attempt in range(1, attempts + 1):
            try:
                status, text = await _do_request(token)
                if status == 401:
                    logger.debug("FreePBX GraphQL 401 — refreshing token")
                    async with self._oauth2_lock:
                        # Re-login only if another coroutine hasn't already
                        # refreshed the (now-rejected) token under the lock.
                        if self._oauth2_token == token:
                            await self._oauth2_login()
                    token = self._oauth2_token or ""
                    status, text = await _do_request(token)
                if status != 200:
                    unsettled = writes and not 400 <= status < 500
                    raise (FreePBXUnsettledWriteError if unsettled else FreePBXApiError)(
                        self._gql_http_error(status, text), status_code=status
                    )
                try:
                    payload = _json.loads(text)
                except _json.JSONDecodeError as exc:
                    raise (FreePBXUnsettledWriteError if writes else FreePBXApiError)(
                        f"FreePBX GraphQL returned non-JSON ({len(text)} bytes; body not shown, it can hold credentials)"
                    ) from exc

                # GraphQL transports errors in a top-level ``errors`` array
                # alongside (or instead of) ``data``. Surface the first
                # error message — it's almost always more useful than the
                # boilerplate.
                if payload.get("errors"):
                    first = payload["errors"][0]
                    msg = self._shown(first.get("message", first))
                    raise FreePBXApiError(
                        f"FreePBX GraphQL error: {msg}",
                        status_code=200,
                    )
                return payload.get("data") or {}
            except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                # io_policy: a timeout or refused connection is not retried.
                if attempt < attempts and io_policy.may_retry_exception(exc, idempotent=True):
                    logger.debug(
                        "FreePBX GraphQL transient error (attempt %d/%d): %s",
                        attempt,
                        attempts,
                        exc,
                    )
                    await asyncio.sleep(REST_RETRY_DELAY * attempt)
                    continue
                raise FreePBXConnectionError(f"FreePBX GraphQL request failed: {exc}") from exc
        # Unreachable: the loop either returns or raises on the final attempt.
        raise FreePBXConnectionError("FreePBX GraphQL request failed")

    def _gql_http_error(self, status: int, text: str) -> str:
        """The error for a GraphQL answer that is not HTTP 200.

        FreePBX sends its own GraphQL errors with HTTP 400 ("Sorry unable to find the
        system recordings"): show that message, through :meth:`_shown`. Anything else
        keeps only its length: a raw body can hold credentials.
        """
        try:
            payload = _json.loads(text)
        except ValueError:
            payload = None
        errors = payload.get("errors") if isinstance(payload, dict) else None
        first = errors[0] if isinstance(errors, list) and errors else None
        if isinstance(first, dict) and first.get("message"):
            return f"FreePBX GraphQL returned HTTP {status}: {self._shown(first['message'])}"
        return (
            f"FreePBX GraphQL returned HTTP {status} ({len(text)} bytes; body not shown, "
            "it can hold credentials)"
        )

    async def _gql_items(self, query: str, field: str, key: str) -> list[dict[str, Any]]:
        """The ``key`` list inside the ``field`` block of a GraphQL read.

        FreePBX answers "none" for some lists with HTTP 400 "Sorry unable to find ...":
        that is an empty list, not an error. The ring groups' wording has a comma
        ("Sorry, unable to find any ringgroup", FreePBX 17.0.33).
        """
        try:
            data = await self._graphql(query, idempotent=True)
        except FreePBXApiError as exc:
            said = str(exc).lower().replace(",", "")
            if exc.status_code == 400 and _GQL_NOTHING_FOUND in said:
                return []
            raise
        block = data.get(field) or {}
        items = block.get(key) if isinstance(block, dict) else None
        if not isinstance(items, list):
            return []
        return [item for item in items if isinstance(item, dict)]

    async def _rest_get(self, path: str) -> Any:
        """GET ``/admin/api/api/rest/<path>`` with Bearer auth.

        Used by methods that prefer the modern REST surface when
        OAuth2 is the active auth mode. Caller passes the path
        AFTER ``/admin/api/api/rest/`` (e.g. ``"core/users"``).

        Raises :class:`FreePBXApiError` on non-2xx,
        :class:`FreePBXAuthError` if the token gets rejected and
        re-login also fails.
        """
        if not self._session:
            raise FreePBXConnectionError("FreePBX REST client not connected")

        url = f"{self._base_url}/admin/api/api/rest/{path.lstrip('/')}"

        async def _do_request(token: str) -> tuple[int, str]:
            async with self._session.get(url, headers={"Authorization": f"Bearer {token}"}) as resp:
                return resp.status, await resp.text()

        token = await self._ensure_oauth2_token()
        try:
            status, body = await _do_request(token)
            # Token might have been rotated externally; re-login once.
            if status == 401:
                logger.debug("FreePBX REST 401 — refreshing OAuth2 token")
                async with self._oauth2_lock:
                    if self._oauth2_token == token:
                        await self._oauth2_login()
                token = self._oauth2_token or ""
                status, body = await _do_request(token)
            if status == 404:
                # The route isn't enabled for this M2M app's scopes
                # (or the underlying *_api module isn't installed).
                raise FreePBXApiError(
                    f"FreePBX REST {path!r} returned 404: endpoint "
                    "not enabled for this M2M client or required "
                    "*_api module not installed",
                    status_code=404,
                )
            if status != 200:
                raise FreePBXApiError(
                    f"FreePBX REST {path!r} returned HTTP {status} ({len(body)} bytes; body not shown, it can hold credentials)",
                    status_code=status,
                )
            try:
                return _json.loads(body)
            except _json.JSONDecodeError as exc:
                raise FreePBXApiError(
                    f"FreePBX REST {path!r} returned non-JSON ({len(body)} bytes; body not shown, it can hold credentials)"
                ) from exc
        except (TimeoutError, aiohttp.ClientError, OSError) as exc:
            raise FreePBXConnectionError(f"FreePBX REST {path!r} request failed: {exc}") from exc

    # ── AJAX request helper ────────────────────────────────────────────

    def _ajax_headers(self) -> dict[str, str]:
        """Standard headers required by FreePBX AJAX endpoints.

        FreePBX validates the ``Referer`` header against
        ``$_SERVER['HTTP_HOST']``, which omits default ports (443 for HTTPS,
        80 for HTTP).  We must therefore strip the port from the Referer /
        Origin when it matches the scheme default.
        """
        # Build origin without redundant default port
        default_port = 443 if self.use_ssl else 80
        if self.port == default_port:
            origin = f"{self._scheme}://{url_host(self.host)}"
        else:
            origin = f"{self._scheme}://{url_host(self.host)}:{self.port}"

        return {
            "Referer": f"{origin}/admin/config.php?display=extensions",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": origin,
            "Host": self.host,
        }

    async def _ajax_get(
        self,
        params: str,
        *,
        _retry: bool = True,
    ) -> Any:
        """
        GET ``/admin/ajax.php?<params>`` with session auth.

        Automatically re-authenticates on 403 / session-expired once.
        Returns the parsed JSON response.
        """
        if not self._session:
            raise FreePBXConnectionError("FreePBX REST client not connected")
        if not self._api_available:
            raise FreePBXApiError("FreePBX REST API is not available on this system")

        await self._ensure_web_session()
        url = f"{self._base_url}/admin/ajax.php?{params}"
        headers = self._ajax_headers()

        last_exc: Exception | None = None
        for attempt in range(1, REST_MAX_RETRIES + 1):
            try:
                async with self._session.get(
                    url,
                    headers=headers,
                ) as resp:
                    body_text = await resp.text()

                    # Session expired: re-login once. FreePBX 17 answers a request
                    # without a session with 401 (403 on older releases).
                    if resp.status in (401, 403) and _retry:
                        logger.debug("AJAX %s: re-authenticating", resp.status)
                        await self._web_login()
                        return await self._ajax_get(params, _retry=False)

                    if resp.status in (401, 403):
                        raise FreePBXAuthError(
                            "FreePBX AJAX request refused after a fresh web login"
                        )

                    if resp.status != 200:
                        raise FreePBXApiError(
                            f"FreePBX AJAX returned HTTP {resp.status} ({len(body_text)} bytes; body not shown, it can hold credentials)",
                            status_code=resp.status,
                        )

                    # Parse JSON
                    try:
                        data = _json.loads(body_text)
                    except _json.JSONDecodeError:
                        raise FreePBXApiError(
                            f"FreePBX AJAX returned non-JSON ({len(body_text)} bytes; body not shown, it can hold credentials)"
                        )

                    # FreePBX returns {"message": null} for empty results
                    if isinstance(data, dict) and data == {"message": None}:
                        return []

                    # Some endpoints return {"error": "..."}
                    if isinstance(data, dict) and "error" in data:
                        err = data["error"]
                        if isinstance(err, str) and "declined" in err.lower():
                            if _retry:
                                await self._web_login()
                                return await self._ajax_get(params, _retry=False)
                            raise FreePBXAuthError(f"FreePBX AJAX: {self._shown(err)}")
                        raise FreePBXApiError(
                            f"FreePBX AJAX error: {self._shown(err)}",
                            status_code=resp.status,
                        )

                    return data

            except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                last_exc = exc
                # io_policy: a timeout or refused connection is not retried.
                if attempt < REST_MAX_RETRIES and io_policy.may_retry_exception(
                    exc, idempotent=True
                ):
                    await asyncio.sleep(REST_RETRY_DELAY * attempt)
                    continue
                raise FreePBXConnectionError(
                    f"FreePBX AJAX request failed after {REST_MAX_RETRIES} retries: {exc}"
                ) from exc

        raise FreePBXConnectionError(f"FreePBX AJAX request exhausted retries: {last_exc}")

    # ═══════════════════════════════════════════════════════════════════
    # Check API availability
    # ═══════════════════════════════════════════════════════════════════

    async def check_availability(self) -> dict[str, bool]:
        """
        Probe which AJAX endpoints respond.

        Returns dict of module name → bool.
        """
        results: dict[str, bool] = {}
        for name, params in FREEPBX_AJAX_ENDPOINTS.items():
            try:
                data = await self._ajax_get(params)
                results[name] = data is not None
            except (FreePBXApiError, FreePBXConnectionError):
                results[name] = False
        return results

    # ═══════════════════════════════════════════════════════════════════
    # Extensions
    # ═══════════════════════════════════════════════════════════════════

    async def list_extensions(self) -> list[dict[str, Any]]:
        """List all extensions.

        Auth dispatch (priority order):
            1. GraphQL ``fetchAllExtensions`` — preferred under OAuth2.
               Returns the full ext list with extension/name/tech/email
               in one round-trip.
            2. REST ``GET /admin/api/api/rest/core/users`` — fallback
               under OAuth2 if GraphQL is unreachable for some reason.
            3. AJAX grid endpoint — session-auth fallback for installs
               without M2M configured.

        All three normalise to ``list[dict[str, Any]]`` so callers
        don't see the wire-format difference.
        """
        if self._auth_mode == "oauth2":
            try:
                data = await self._graphql(
                    "{ fetchAllExtensions { status message totalCount "
                    "extension { id extensionId user { name voicemail outboundCid } } } }"
                )
                wrapper = data.get("fetchAllExtensions") or {}
                items = wrapper.get("extension") or []
                # Normalise to the legacy shape callers expect.
                return [
                    {
                        "extension": e.get("extensionId") or e.get("id"),
                        "name": (e.get("user") or {}).get("name", ""),
                        **_voicemail_of(e.get("user")),
                        **_outbound_cid_of(e.get("user")),
                        **{k: v for k, v in e.items() if k != "user"},
                    }
                    for e in items
                    if isinstance(e, dict)
                ]
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug(
                    "fetchAllExtensions GraphQL failed (%s), trying REST",
                    exc,
                )
                # REST fallback: {"200": {"extension": "200", ...}, ...}
                try:
                    data = await self._rest_get("core/users")
                    if isinstance(data, dict):
                        return [
                            {**v, "extension": v.get("extension", k)}
                            if isinstance(v, dict)
                            else {"extension": k, "value": v}
                            for k, v in data.items()
                        ]
                    if isinstance(data, list):
                        return data
                    return []
                except FreePBXApiError:
                    pass

        # Session-auth fallback. Connection/auth failures here escape as
        # FreePBXConnectionError / FreePBXAuthError, which do NOT inherit from
        # FreePBXError (they extend the Adapter*Error bases), so the adapter's
        # ``except FreePBXError`` would miss them and surface a raw 500. Re-wrap
        # them as FreePBXApiError (a FreePBXError) so the adapter maps the
        # failure cleanly (middleware: conn -> 502, auth -> 401) instead of
        # leaking an unhandled exception.
        try:
            result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["extensions"])
        except (FreePBXConnectionError, FreePBXAuthError) as exc:
            raise FreePBXApiError(f"FreePBX extension listing failed: {exc}") from exc
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("extensions", []))
        return []

    async def get_extension(self, ext_number: str) -> dict[str, Any] | None:
        """Get a specific extension (from the full list)."""
        extensions = await self.list_extensions()
        for ext in extensions:
            if str(ext.get("extension", ext.get("id", ""))) == str(ext_number):
                return ext
        return None

    # GraphQL {add,update}ExtensionInput fields (camelCase, from live schema
    # introspection). Loose snake/lower payload keys are mapped onto these so
    # the staged payload doesn't have to know FreePBX's exact casing.
    _EXTENSION_INPUT_ALIASES = {
        "outboundcid": "outboundCid",
        "callerid": "callerID",
        "channelname": "channelName",
        "vmenable": "vmEnable",
        "vmpassword": "vmPassword",
        "extpassword": "extPassword",
        "umenable": "umEnable",
        "umgroups": "umGroups",
        "umpassword": "umPassword",
        "maxcontacts": "maxContacts",
        # FreeSDN's own API names (ExtensionCreate / ExtensionUpdate): none of them
        # matched before, so FreePBX got only the number while FreeSDN stored the rest
        # as set (12-21). The caller ID name and number become outboundCid below.
        "display_name": "name",
        "voicemail_enabled": "vmEnable",
        "voicemail_pin": "vmPassword",
        "password": "extPassword",
    }
    _EXTENSION_INPUT_FIELDS = {
        "tech",
        "channelName",
        "name",
        "outboundCid",
        "email",
        "umEnable",
        "umGroups",
        "vmEnable",
        "vmPassword",
        "callerID",
        "extPassword",
        "umPassword",
        "maxContacts",
    }

    @classmethod
    def _extension_input(
        cls, ext_number: str, data: dict[str, Any], *, update: bool = False
    ) -> dict[str, Any]:
        """Build a {add,update}ExtensionInput from a staged payload.

        Always sets ``extensionId``. Maps loose keys (e.g. ``outboundcid``) to
        the GraphQL field (``outboundCid``) and drops unknown / empty values so
        an update never clobbers a field the operator didn't set. The one blank an
        ``update`` sends is ``outboundCid``, by that exact name or as FreeSDN's caller ID
        number: it clears the caller ID, and used to be dropped while the change read
        applied (E439). A blank ``outboundcid`` stays dropped, as the page's form sent it
        with every rename (``FreePBXExtensionsService`` tells the two apart).
        """
        if names_emergency_setting(data):
            raise FreePBXRefusedChangeError(EMERGENCY_REFUSED)
        inp: dict[str, Any] = {"extensionId": str(ext_number)}
        for key, val in (data or {}).items():
            cleared = update and key == "outboundCid" and val == ""
            if val is None or (val == "" and not cleared):
                continue
            field = (
                key
                if key in cls._EXTENSION_INPUT_FIELDS
                else cls._EXTENSION_INPUT_ALIASES.get(key.lower())
            )
            if field:
                inp[field] = val
        cid_name = (data or {}).get("caller_id_name")
        cid_number = (data or {}).get("caller_id_number")
        if "outboundCid" not in inp:
            if update and not cid_name and cid_number == "":
                inp["outboundCid"] = ""
            elif cid_name or cid_number or (update and cid_name == ""):
                # A blank name alone is refused in there: its number is not known.
                inp["outboundCid"] = _outbound_cid(str(cid_name or ""), str(cid_number or ""))
        return _declared_input(inp)

    @classmethod
    def unchangeable_extension_fields(cls, data: dict[str, Any] | None) -> list[str]:
        """The fields of an extension update that FreeSDN cannot change without resetting
        the rest of the extension (``EXTENSION_FIELD_NOT_CHANGEABLE``)."""
        changeable = {"name", "outboundCid", "vmEnable", "vmPassword", "extPassword"}
        named = {
            key
            if key in cls._EXTENSION_INPUT_FIELDS
            else cls._EXTENSION_INPUT_ALIASES.get(str(key).lower())
            for key, value in (data or {}).items()
            if value not in (None, "")
        }
        return sorted(field for field in named if field and field not in changeable)

    async def _edit_row(
        self,
        query: str,
        inp: dict[str, Any],
        field: str,
        still_there: Callable[[], Awaitable[Any]],
        what: str,
    ) -> dict[str, Any]:
        """Send a change FreePBX makes by deleting the row and adding it again.

        An error answer does not mean the row is as it was: when it is gone, the change is
        not recorded as one the PBX refused (E580, E587)."""

        async def _edit() -> dict[str, Any]:
            try:
                result = await self._graphql(query, variables={"input": inp})
                return self._gql_write_result(result, field)
            except FreePBXUnsettledWriteError:
                raise
            except FreePBXApiError as exc:
                if await still_there():
                    raise
                raise FreePBXUnsettledWriteError(
                    f"FreePBX refused the change and no longer has {what}: look at it in "
                    f"FreePBX now. {exc}"
                ) from exc

        return await count_device_write(_edit())

    def _gql_write_result(self, data_block: dict[str, Any] | None, field: str) -> dict[str, Any]:
        """Unwrap a mutation payload, raising on ``status: false``."""
        payload = (data_block or {}).get(field) or {}
        if payload.get("status") is False:
            # The PBX's own answer to the mutation just sent: it made nothing (row 142).
            answered_as_refused()
            message = payload.get("message")
            raise FreePBXApiError(self._shown(message) if message else f"{field} failed")
        return payload

    async def create_extension(
        self, ext_number: str, data: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Create an extension via the FreePBX Admin API (GraphQL addExtension)."""
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Extension creation requires the FreePBX Admin API (OAuth2)")
        inp = self._extension_input(ext_number, data)
        # addExtension requires extensionId, name, email (all non-null) + a tech.
        inp.setdefault("tech", "pjsip")
        inp.setdefault("name", str(ext_number))
        inp.setdefault("email", "")
        # FreePBX 17's addExtensionInput has no extPassword: sent with the add,
        # GraphQL refused the whole create, and its message (which repeats the
        # input) was hidden. An update after the add would make the extension again
        # (E587). Refused before anything is sent.
        if "extPassword" in inp:
            raise FreePBXRefusedChangeError(EXT_SECRET_NOT_SETTABLE)
        # vmEnable without vmPassword is answered success and makes no voicemail (lab
        # FreePBX 17, 2026-12-21): voicemail on needs its PIN.
        if inp.get("vmEnable") is True and not inp.get("vmPassword"):
            raise FreePBXRefusedChangeError(VM_ON_NEEDS_PIN)
        result = await self._graphql(
            "mutation($input: addExtensionInput!){ addExtension(input:$input){ status message } }",
            variables={"input": inp},
        )
        return self._gql_write_result(result, "addExtension")

    #: What ``updateCoreUser`` writes: the name FreePBX's ``coreuser`` type shows each field
    #: by, and the one its input takes it by (core 17.0.19, lab PBX, 2026-12-22).
    _USER_FIELDS = {
        "password": "password",
        "name": "name",
        "voicemail": "voicemail",
        "ringtimer": "ringtimer",
        "noanswer": "noanswer",
        "recording": "recording",
        "outboundCid": "outboundcid",
        "sipname": "sipname",
        "noanswerCid": "noanswer_cid",
        "busyCid": "busy_cid",
        "chanunavailCid": "chanunavail_cid",
        "noanswerDestination": "noanswer_dest",
        "busyDestination": "busy_dest",
        "chanunavailDestination": "chanunavail_dest",
        "mohclass": "mohclass",
        "callwaiting": "callwaiting",
        "recording_in_external": "recording_in_external",
        "recording_out_external": "recording_out_external",
        "recording_in_internal": "recording_in_internal",
        "recording_out_internal": "recording_out_internal",
        "recording_ondemand": "recording_ondemand",
        "recording_priority": "recording_priority",
    }

    async def _refuse_with_an_emergency_cid(self, ext_number: str, what: str) -> None:
        """Refuse an extension that has an emergency caller ID on the PBX, or where that
        cannot be read (E587, ``EXTENSION_HAS_EMERGENCY_CID``), also when the read fails. One
        that is not there has none."""
        failed: AdapterError | None = None
        data: dict[str, Any] | None = None
        try:
            data = await self._graphql(
                "query($id: ID!){ fetchExtension(extensionId: $id){ status "
                f"coreDevice {{ {_EMERGENCY_CID} }} }} }}",
                variables={"id": str(ext_number)},
                idempotent=True,
            )
        except AdapterError as exc:
            failed = exc
            logger.warning(
                "Whether FreeSDN may change or delete extension %s could not be read (%s)",
                ext_number,
                type(exc).__name__,
            )
        device = ((data or {}).get("fetchExtension") or {}).get("coreDevice")
        if not isinstance(device, dict) or device.get(_EMERGENCY_CID, "unread"):
            raise FreePBXRefusedChangeError(
                EXTENSION_HAS_EMERGENCY_CID.format(what=what), error_code="CONFLICT"
            ) from failed

    async def _read_user(self, ext_number: str) -> dict[str, Any] | None:
        """Every field of ``_USER_FIELDS`` as FreePBX has it, None without such a user."""
        data = await self._graphql(
            "query($id: ID!){ fetchExtension(extensionId: $id){ status "
            f"user {{ {' '.join(self._USER_FIELDS)} }} }} }}",
            variables={"id": str(ext_number)},
            idempotent=True,
        )
        user = ((data or {}).get("fetchExtension") or {}).get("user")
        # FreePBX answers a user it does not have with every field empty.
        found = isinstance(user, dict) and any(value is not None for value in user.values())
        return user if found else None

    def _user_input(self, ext_number: str, user: dict[str, Any]) -> dict[str, Any]:
        """``user``, as ``_read_user`` gives it, as the input that writes it."""
        inp: dict[str, Any] = {"extension": ext_number}
        for shown, field in self._USER_FIELDS.items():
            inp[field] = "" if user.get(shown) is None else _as_written(field, user[shown])
        return inp

    def _user_differs(self, sent: dict[str, Any], user: dict[str, Any]) -> str:
        """The fields FreePBX reads back with another value than ``sent``. The user's PIN
        is not named."""
        return ", ".join(
            "a field FreeSDN does not show" if shown == "password" else shown
            for shown, field in self._USER_FIELDS.items()
            if not _same_setting(sent[field], _as_written(field, user.get(shown)))
        )

    async def _update_user(
        self,
        ext_number: str,
        change: dict[str, str],
        astdb: Any,
        read: Any,
        checked: Any,
        defaults: dict[str, str],
    ) -> None:
        """Change an extension's name or outbound caller ID, and nothing else (E587).

        ``updateExtension`` is never sent: FreePBX deletes the extension and its User
        Manager account and makes them again from what was sent, with a new SIP secret, no
        outbound caller ID and no emergency caller ID. ``updateCoreUser`` writes the user's
        row alone. It gives what was not sent its default too, so every field is read and
        sent as it is, with the change on top, and read back after. ``read`` and ``checked``
        are the answers of ``_read_user`` and ``_refuse_with_an_emergency_cid`` (``_at_once``),
        ``defaults`` that of ``_advanced_defaults``.
        """
        stored: dict[str, Any] | None = _answer(read)
        if stored is None:
            raise FreePBXRefusedChangeError(
                f"The PBX lists no user for extension {ext_number}. Nothing was sent to the PBX.",
                error_code="NOT_FOUND",
            )
        inp = self._user_input(ext_number, {**stored, **change})
        if not self._user_differs(inp, stored):
            # As the PBX has it. The write would only reset settings, and if its answer were
            # lost nothing would show whether it was made.
            return
        _answer(checked)
        if stored.get("mohclass") not in (None, "", "default"):
            raise FreePBXRefusedChangeError(EXTENSION_HAS_OWN_MUSIC, error_code="CONFLICT")
        _refuse_too_long(inp, _LONGEST_USER_TEXT)
        settings = await _before_sending(self._astdb_settings(ext_number, astdb))
        # FreePBX writes the user's row first and Asterisk's database after it: a new value
        # here shows that it has come to the settings. The name comes after the caller ID.
        renamed = not _same_setting(inp["name"], stored.get("name"))
        sign = f"{ext_number}/{'cidname' if renamed else 'outboundcid'}"
        old_sign = await _before_sending(astdb.database_get("AMPUSER", sign))

        async def _written() -> bool:
            return bool(await astdb.database_get("AMPUSER", sign) != old_sign)

        after = await count_device_write(
            self._put_back_after(
                self._write_user(inp, stored, _written), ext_number, settings, astdb, defaults
            )
        )
        if differs := self._user_differs(inp, after):
            raise FreePBXApiError(
                f"FreePBX changed extension {ext_number}, but reads back another value for "
                f"{differs}. Look at the extension in FreePBX."
            )

    async def _put_back_after(
        self,
        write: Awaitable[dict[str, Any]],
        ext_number: str,
        settings: dict[str, str | None],
        astdb: Any,
        defaults: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """``write``'s answer, with what it resets in Asterisk's database put back at once,
        also when it failed. What is not back is named, with the value it had."""
        from app.services.adapter_staging import never_sent

        after: dict[str, Any] = {}
        failed: AdapterError | None = None
        at_risk = self._what_a_reset_loses(ext_number, settings)
        sent = False
        try:
            try:
                after = await write
            except AdapterError as exc:
                if never_sent(exc):
                    raise  # FreePBX reset nothing
                failed = exc
            sent = True
            not_back = await self._put_astdb_back(ext_number, settings, astdb, defaults)
        except asyncio.CancelledError as exc:
            # No time to wait for FreePBX. The log has the names only, the record of the
            # change (``apply_change`` reads the notes) the values too.
            logger.warning(
                "Stopped during a change of extension %s: %s. Settings FreePBX may have reset: %s",
                ext_number,
                "its settings were not all put back" if sent else "its user was not checked",
                ", ".join(_ASTDB_SETTINGS[key][0] for key in at_risk) or "none",
            )
            if isinstance(failed, FreePBXUnsettledWriteError) and failed.by_hand:
                exc.add_note(failed.by_hand)
            if isinstance(failed, FreePBXUserLostError):
                setattr(exc, USER_LOST_MARK, True)
            note = SETTINGS_NOT_CHECKED if sent else EXTENSION_NOT_CHECKED
            exc.add_note(
                note.format(number=ext_number, settings=", ".join(at_risk.values()) or "none")
            )
            await self._put_astdb_back(ext_number, settings, astdb, defaults)
            raise
        unsettled = failed if isinstance(failed, FreePBXUnsettledWriteError) else None
        if unsettled is not None and unsettled.may_reset:
            by_hand = SETTINGS_MAY_STILL_BE_RESET.format(
                number=ext_number, settings=", ".join(at_risk.values())
            )
        elif not_back:
            by_hand = SETTINGS_NOT_PUT_BACK.format(number=ext_number, settings=not_back)
        elif failed is not None:
            raise failed
        else:
            return after
        failure = ""
        if unsettled is not None and unsettled.by_hand:
            by_hand = f"{unsettled.by_hand} {by_hand}"
        elif failed is not None:
            # Another error than FreePBX's own words can hold the login (``_safe_error``).
            said = isinstance(failed, FreePBXApiError)
            failure = str(failed) if said else "FreeSDN lost the PBX's answer."
        error = FreePBXUnsettledWriteError(f"{by_hand} {failure}".strip())
        error.error_code = getattr(failed, "error_code", None)
        error.by_hand, error.failure = by_hand, failure
        raise error from failed

    async def _made_after_all(
        self, made: Callable[[], Awaitable[bool]], clear: Callable[[], bool] = lambda: True
    ) -> bool:
        """Whether the PBX shows a write whose answer was lost, asked while the request has
        time and with the PBX's turn kept (E587). Put back before FreePBX was done, the
        settings were reset after it. After ``LOST_ANSWER_WAITS`` it goes on until ``clear``.
        """
        more = (LOST_ANSWER_WAITS[-1],) * 9
        async with keep_alive():
            for asked, wait in enumerate((*LOST_ANSWER_WAITS, *more)):
                if asked >= len(LOST_ANSWER_WAITS) and clear():
                    break
                if wait >= _time_left(PUT_BACK_SECONDS):
                    break
                await asyncio.sleep(wait)
                with contextlib.suppress(AdapterError):
                    if await _within(made()):
                        # The rest of Asterisk's database follows within milliseconds.
                        await asyncio.sleep(1)
                        return True
        return False

    async def _write_user(
        self,
        inp: dict[str, Any],
        stored: dict[str, Any],
        written: Callable[[], Awaitable[bool]],
    ) -> dict[str, Any]:
        """Send ``inp`` and return the user as read back.

        FreePBX deletes the row before it adds the new one: when the add failed the user is
        gone, whatever the answer was. ``stored`` is then written once, as it was. After a
        lost answer that waits until the user was gone at two reads in a row, the last of them
        answered, and the first write must be over: a second one while the first goes on leaves
        two rows. When there is no time for that the user counts as lost. ``written`` tells
        whether FreePBX has come to Asterisk's database, which it writes last.
        """
        from app.services.adapter_staging import never_sent

        ext_number = inp["extension"]
        write = (
            "mutation($input: updateCoreUserInput!){ updateCoreUser(input:$input)"
            "{ coreuser { name } } }"
        )
        before = self._user_input(ext_number, stored)
        clock = asyncio.get_running_loop().time
        sent_at = clock()
        # The user as the last read that was answered shows it, and how many of them in a
        # row found none. A read that fails says nothing about either: the last one did when
        # ``unread``.
        user: dict[str, Any] | None = stored
        gone = 0
        unread = True

        async def _look() -> dict[str, Any] | None:
            nonlocal user, gone, unread
            unread = True
            user = await self._read_user(ext_number)
            unread = False
            gone = gone + 1 if user is None else 0
            return user

        async def _answered() -> bool:
            await _look()
            return True

        async def _changed() -> bool:
            now = await _look()
            return now is not None and bool(self._user_differs(before, now)) and await written()

        async def _there() -> bool:
            return await _look() is not None

        def _clear() -> bool:
            return not unread and gone != 1 and clock() - sent_at >= WRITE_OVER_SECONDS

        try:
            failed: AdapterError | None = None
            try:
                await self._graphql(write, variables={"input": inp})
            except AdapterError as exc:
                if never_sent(exc):
                    raise  # the PBX is as it was, whatever the next read would say
                failed = exc
            going_on = failed is not None and _may_go_on(failed)
            if going_on:
                if await self._made_after_all(_changed, _clear) and user is not None:
                    return user
            else:
                with contextlib.suppress(AdapterError):
                    await _within(_look())
                if unread:
                    await self._made_after_all(_answered, _clear)
            if user is not None:
                differs = self._user_differs(before, user)
                if unread and not differs:
                    # Whether the user is there is not known: not for whoever asked alone.
                    not_read = FreePBXUserNotReadError(USER_NOT_READ.format(number=ext_number))
                    not_read.may_reset = going_on
                    raise _own_words(not_read) from failed
                if going_on:
                    raise _own_words(
                        FreePBXMayStillChangeError(
                            f"FreePBX made the change of extension {ext_number}, but had not "
                            "finished it when FreeSDN last looked."
                            if differs
                            else f"FreePBX did not answer the change of extension {ext_number}, "
                            "and FreeSDN did not see it made. FreePBX may still make this "
                            "change: look at the extension."
                        )
                    ) from failed
                if failed is not None:
                    raise failed
                return user
            if (going_on and not _clear()) or _time_left(PUT_BACK_SECONDS) < WRITE_AGAIN_SECONDS:
                # Not written again: FreePBX may still be about to, and then resets.
                lost = FreePBXUserLostError(USER_LOST.format(number=ext_number))
                lost.may_reset = going_on
                raise _own_words(lost) from failed

            unanswered = False
            try:
                # With time for a read after it.
                again = self._graphql(write, variables={"input": before})
                await _within(again, _time_left(PUT_BACK_SECONDS) - READ_SECONDS / 2)
            except AdapterError as exc:
                unanswered = _may_go_on(exc)
            with contextlib.suppress(AdapterError):
                await _within(_look())
            if user is None and (unanswered or unread):
                await self._made_after_all(_there)
        except asyncio.CancelledError as exc:
            if user is None:
                setattr(exc, USER_LOST_MARK, True)
                exc.add_note(USER_LOST.format(number=ext_number))
            raise
        after = user
        if after is None:
            lost = FreePBXUserLostError(USER_LOST.format(number=ext_number))
            lost.may_reset = unanswered
            raise _own_words(lost) from failed
        differs = self._user_differs(before, after)
        said = (
            f"FreePBX removed the user of extension {ext_number} instead of changing it. "
            f"FreeSDN wrote it again as it was, except {differs}. Look at the extension in "
            "FreePBX."
            if differs
            else f"FreePBX did not take the change of extension {ext_number} and removed its "
            "user. FreeSDN wrote the user again as it was: the extension is not changed."
        )
        if unanswered:
            # Nothing shows whether FreePBX has come to Asterisk's database this time.
            may_reset = FreePBXMayStillChangeError(said)
            may_reset.error_code = None if differs else EXTENSION_NOT_CHANGED
            raise _own_words(may_reset) from failed
        raise (FreePBXUnsettledWriteError if differs else FreePBXNotChangedError)(said) from failed

    async def _astdb_settings(self, ext_number: str, astdb: Any) -> dict[str, str | None]:
        """What a write to the user's row resets in Asterisk's database, None for no entry
        (E587).

        Refused unless it can be read and written over AMI: an entry is written as it is
        first, as only a write shows that the AMI user may write.
        """
        if astdb is None or not astdb.connected:
            why = "AMI is not connected"
        else:
            try:
                settings = {
                    key: await astdb.database_get("AMPUSER", f"{ext_number}/{key}")
                    for key in _ASTDB_USER_SETTINGS
                }
                there = {key: value for key, value in settings.items() if value is not None}
                if not there:
                    why = "it lists none of this extension's settings"
                elif any("\r" in value or "\n" in value for value in there.values()):
                    why = "one of them has a line break, which AMI cannot carry"
                else:
                    key, value = there.popitem()
                    await astdb.database_put("AMPUSER", f"{ext_number}/{key}", value)
                    return settings
            except AdapterError as exc:
                why = exception_text(exc)[:120]
        raise FreePBXRefusedChangeError(EXTENSION_NEEDS_AMI.format(why=why), error_code="CONFLICT")

    @staticmethod
    def _reset_value(ext_number: str, key: str) -> str | None:
        """What FreePBX resets this setting to, ``ADVANCED_SETTING`` where only the PBX knows."""
        reset = _ASTDB_SETTINGS[key][1]
        return ext_number if reset == EXTENSION_NUMBER else reset

    @staticmethod
    def _setting_said(value: str | None) -> str:
        """A setting's value for a reply. One that may hold a credential is not shown; judged
        alone, so that it hides neither its setting's name nor the other settings."""
        if value is None:
            return "not set"
        return f'"{value}"' if reply_text(value) == value else "a value that is not shown"

    def _what_a_reset_loses(
        self, ext_number: str, settings: dict[str, str | None]
    ) -> dict[str, str]:
        """The settings a reset by FreePBX changes, each with its name and its value now."""
        return {
            key: f"{_ASTDB_SETTINGS[key][0]} (was {self._setting_said(value)})"
            for key, value in settings.items()
            if value != self._reset_value(ext_number, key)
        }

    async def _put_astdb_back(
        self,
        ext_number: str,
        settings: dict[str, str | None],
        astdb: Any,
        defaults: dict[str, str] | None = None,
    ) -> str:
        """Put back what FreePBX reset, and read it back: "" when every setting is as it
        was, else what is not, with the value it had.

        A value that is neither the old one nor FreePBX's was set by somebody else in
        between: it stays, and is named. An entry that was not there is removed, not left
        empty: empty dial options are not the system's. When Asterisk stops answering, the rest
        is named. ``defaults`` is the answer of ``_advanced_defaults``.
        """
        left = self._what_a_reset_loses(ext_number, settings)
        with contextlib.suppress(TimeoutError, AMITimeoutError):
            async with asyncio.timeout(PUT_BACK_SECONDS):
                for key, before in settings.items():
                    try:
                        default = (defaults or {}).get(key)
                        said = await self._put_one_back(ext_number, key, before, astdb, default)
                    except AMITimeoutError:
                        raise  # the next question waits as long
                    except AdapterError:
                        continue
                    if said:
                        left[key] = said
                    else:
                        left.pop(key, None)
        return ", ".join(left.values())

    async def _put_one_back(
        self, ext_number: str, key: str, before: str | None, astdb: Any, default: str | None
    ) -> str:
        """One setting of ``_put_astdb_back``: "" when it is as it was, else what it is."""
        entry = f"{ext_number}/{key}"
        reset = self._reset_value(ext_number, key)
        was = f"{_ASTDB_SETTINGS[key][0]} (was {self._setting_said(before)}"
        now = await astdb.database_get("AMPUSER", entry)
        if now not in (before, reset) and not (
            reset == ADVANCED_SETTING and self._may_be_the_default(key, now, default)
        ):
            return f"{was}, is now {self._setting_said(now)})"
        if now != before:
            if before is None:
                await astdb.database_delete("AMPUSER", entry)
            else:
                await astdb.database_put("AMPUSER", entry, before)
            now = await astdb.database_get("AMPUSER", entry)
        return "" if now == before else f"{was})"

    @staticmethod
    def _may_be_the_default(key: str, value: str | None, default: str | None) -> bool:
        """Whether FreePBX may have reset one of ``_ADVANCED_SETTINGS`` to ``value``: to the
        default it ships, or to the one this PBX has.

        Also when ``default`` is not known: FreePBX resets the setting with every change
        FreeSDN makes, and that somebody sets the same one in the same seconds is rare. Left
        alone, an extension's own value was lost with each rename (E587).
        """
        return default is None or value in (None, _ADVANCED_SETTINGS[key][1], default)

    async def _advanced_defaults(self) -> dict[str, str]:
        """This PBX's own values of ``_ADVANCED_SETTINGS``, without one it does not say: its
        API application may not read them. Read before a change, as a slow PBX has no time for
        it while the settings are put back."""
        declared = ", ".join(f"${key}: String!" for key in _ADVANCED_SETTINGS)
        asked = " ".join(
            f"{key}: fetchAdvanceSetting(keyword: ${key}){{ value }}" for key in _ADVANCED_SETTINGS
        )
        try:
            data = await self._graphql(
                f"query({declared}){{ {asked} }}",
                variables={key: keyword for key, (keyword, _) in _ADVANCED_SETTINGS.items()},
                idempotent=True,
            )
        except AdapterError as exc:
            logger.info("FreePBX's Advanced Settings could not be read (%s)", type(exc).__name__)
            return {}
        found = {key: (data.get(key) or {}).get("value") for key in _ADVANCED_SETTINGS}
        return {key: str(value) for key, value in found.items() if value is not None}

    async def _mailbox_as_it_is(self, ext_number: str) -> dict[str, Any]:
        """The settings of the extension's mailbox, to send with a new PIN (E587).

        ``enableVoiceMail`` writes the mailbox whole: without them its e-mail address, its
        pager and its options were blank after a new PIN. Its other options are not shown
        and are lost (``MAILBOX_OPTIONS_RESET``). Asked only for an extension whose voicemail
        is on: without a mailbox FreePBX answers HTTP 400 and no reason (lab, 2026-12-22).
        """
        data = await self._graphql(
            "query($id: ID!){ fetchVoiceMail(extensionId: $id){ status context name email "
            "pager attach saycid envelope delete } }",
            variables={"id": str(ext_number)},
            idempotent=True,
        )
        box = (data or {}).get("fetchVoiceMail") or {}
        if not box.get("status"):
            raise FreePBXApiError(
                f"FreePBX did not show the mailbox of extension {ext_number}, so a new PIN "
                "could lose its settings. Nothing was sent to the PBX."
            )
        if box.get("context") not in (None, "", "default"):
            raise FreePBXRefusedChangeError(
                f"The mailbox of extension {ext_number} is not in FreePBX's default voicemail "
                "context, where its API writes. Change it in FreePBX. Nothing was sent to the PBX.",
                error_code="CONFLICT",
            )
        kept: dict[str, Any] = {k: box[k] for k in ("name", "email", "pager") if box.get(k)}
        for option in ("attach", "saycid", "envelope", "delete"):
            if box.get(option) is not None:
                kept[option] = str(box[option]).lower() == "yes"
        return kept

    @staticmethod
    async def _mailbox_settings(ext_number: str, astdb: Any) -> dict[str, str | None]:
        """What a new PIN resets in Asterisk's database, None for no entry (E587). Refused
        when it cannot be read: sent all the same, the settings were gone and the answer
        named them afterwards (E1573)."""

        async def _read() -> dict[str, str | None]:
            return {
                key: await astdb.database_get("AMPUSER", f"{ext_number}/{key}")
                for key in _ASTDB_MAILBOX_SETTINGS
            }

        why = "AMI is not connected"
        if astdb.connected:
            try:
                return await _within(_read())
            except AdapterError as exc:
                why = exception_text(exc)[:120]
        raise FreePBXRefusedChangeError(PIN_NEEDS_AMI.format(why=why), error_code="CONFLICT")

    async def _new_pin(
        self,
        ext_number: str,
        pin: Any,
        mailbox: dict[str, Any] | None,
        settings: dict[str, str | None],
        astdb: Any,
    ) -> str:
        """Turn voicemail on with ``pin``: what the reply says about it, "" for a mailbox that
        is new. ``mailbox`` holds the settings of the one that is there, sent with the PIN;
        ``settings`` what the write resets in Asterisk's database, which is put back over AMI
        (E587)."""
        notes: list[str] = []
        if mailbox is not None:
            notes.append(MAILBOX_OPTIONS_RESET)
            if astdb is None:
                notes.append(MAILBOX_NEEDS_AMI)

        at_risk = self._what_a_reset_loses(ext_number, settings)

        async def _reset() -> bool:
            for key in at_risk:
                if await astdb.database_get("AMPUSER", f"{ext_number}/{key}") != settings[key]:
                    return True
            return False

        async def _enable() -> dict[str, Any]:
            vm_input = {"extensionId": ext_number, **(mailbox or {}), "password": str(pin)}
            try:
                result = await self._graphql(
                    "mutation($input: enableVoiceMailInput!){ enableVoiceMail(input:$input)"
                    "{ status message } }",
                    variables={"input": vm_input},
                )
            except AdapterError as exc:
                if not (at_risk and _may_go_on(exc)):
                    raise
                if await self._made_after_all(_reset):
                    raise _own_words(
                        FreePBXUnsettledWriteError(PIN_PROBABLY_SET.format(number=ext_number))
                    ) from exc
                raise _own_words(
                    FreePBXMayStillChangeError(
                        f"FreePBX did not answer the new voicemail PIN of extension {ext_number}, "
                        "and FreeSDN did not see it set. FreePBX may still make this change: "
                        "look at the mailbox."
                    )
                ) from exc
            return self._gql_write_result(result, "enableVoiceMail")

        await self._put_back_after(_enable(), ext_number, settings, astdb)
        return " ".join(notes)

    async def update_extension(
        self, ext_number: str, data: dict[str, Any], *, astdb: Any = None
    ) -> dict[str, Any] | None:
        """Change an extension's name, outbound caller ID or voicemail, and nothing else.

        ``astdb`` is the PBX's AMI client, None when no AMI is set up: a name or caller ID
        needs it (``_update_user``).
        All of it ends inside the request it is made in (``REQUEST_SECONDS``).
        """
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Extension update requires the FreePBX Admin API (OAuth2)")
        left = request_time_left()
        left = REQUEST_SECONDS if left is None else left
        _change_ends.set(asyncio.get_running_loop().time() + left - ANSWER_SECONDS)
        ext_number = str(ext_number).strip()
        if not (ext_number.isascii() and ext_number.isdecimal()):
            raise FreePBXRefusedChangeError(
                "An extension number is digits only. Nothing was sent to the PBX."
            )
        inp = self._extension_input(ext_number, data, update=True)
        # Only FreePBX's own extension update takes a SIP secret, and FreeSDN never sends
        # that one (``_update_user``).
        if "extPassword" in inp:
            raise FreePBXRefusedChangeError(EXT_SECRET_NOT_SETTABLE)
        if others := self.unchangeable_extension_fields(data):
            raise FreePBXRefusedChangeError(
                EXTENSION_FIELD_NOT_CHANGEABLE.format(fields=", ".join(others))
            )
        # It also answers success to vmEnable false and keeps voicemail on (lab,
        # 2026-12-21): voicemail on and off are their own mutations, the PIN goes with on.
        voicemail = inp.pop("vmEnable", None)
        pin = inp.pop("vmPassword", None)
        asked_voicemail = voicemail is not None or pin is not None
        if pin is not None and voicemail is not True:
            raise FreePBXRefusedChangeError(VM_PIN_NEEDS_VOICEMAIL_ON)
        change = {field: inp[field] for field in ("name", "outboundCid") if field in inp}
        if not change and not asked_voicemail:
            raise FreePBXRefusedChangeError(
                "The change names nothing FreeSDN can change on an extension. Nothing was sent "
                "to the PBX."
            )
        # Read before anything is written, as a read that fails must leave nothing half done.
        kept = AFTER_SENDING_SECONDS if change else AFTER_VOICEMAIL_SECONDS
        on, user, checked, defaults = await _at_once(
            kept,
            self._voicemail_is_on(ext_number) if asked_voicemail else None,
            self._read_user(ext_number) if change else None,
            self._refuse_with_an_emergency_cid(ext_number, _NOT_CHANGED) if change else None,
            spare=self._advanced_defaults() if change else None,
        )
        is_on = _answer(on)
        mailbox: dict[str, Any] | None = None
        settings: dict[str, str | None] = {}
        if voicemail is True and pin is None:
            # enableVoiceMail requires a PIN: without one, only voicemail that is on
            # already can stay as it is.
            if not is_on:
                raise FreePBXRefusedChangeError(VM_ON_NEEDS_PIN)
            voicemail = None
        elif voicemail is True and is_on:
            mailbox = await _before_sending(self._mailbox_as_it_is(ext_number), READ_SECONDS, kept)
            if astdb is not None:
                settings = await self._mailbox_settings(ext_number, astdb)
        elif voicemail is False and is_on is False:
            # FreePBX refuses to turn off what is off, and the name was changed by then.
            voicemail = None
        note = ""
        if change:
            await self._update_user(
                ext_number, change, astdb, user, checked, _answer(defaults) or {}
            )
            if voicemail is not None and _time_left(AFTER_VOICEMAIL_SECONDS) <= 0:
                raise FreePBXApiError(
                    f"Extension {ext_number} has its new name or caller ID. The PBX answered too "
                    "slowly to change its voicemail in the same request: make that change again."
                )
        if voicemail is False:
            result = await self._graphql(
                "mutation($input: disableVoiceMailInput!){ disableVoiceMail(input:$input)"
                "{ status message } }",
                variables={"input": {"extensionId": str(ext_number)}},
            )
            self._gql_write_result(result, "disableVoiceMail")
        elif voicemail is True:
            note = await self._new_pin(ext_number, pin, mailbox, settings, astdb)
        elif not change:
            return None
        message = f"Extension {ext_number} updated"
        return {"status": True, "message": f"{message}. {note}" if note else message}

    async def _voicemail_is_on(self, ext_number: str) -> bool | None:
        """Whether the extension has voicemail: FreePBX's ``coreuser.voicemail`` reads
        ``novm`` without it and the voicemail context (``default``) with it (lab). None for
        an extension the PBX does not have."""
        data = await self._graphql(
            "query($id: ID!){ fetchExtension(extensionId: $id){ status user { voicemail } } }",
            variables={"id": str(ext_number)},
            idempotent=True,
        )
        user = ((data or {}).get("fetchExtension") or {}).get("user") or {}
        return _voicemail_of(user).get("voicemail_enabled")

    async def get_extension_secret(self, ext_number: str) -> str | None:
        """The extension's SIP secret as FreePBX holds it (``coreuser.extPassword``).

        Read only for a push to a phone (``VoIPService.push_sip_config_to_phone``):
        used once, server-side, never stored, logged or returned to a caller. The
        value matches what FreePBX stores for the PJSIP device (lab, 2026-12-08).
        """
        if self._auth_mode != "oauth2":
            raise FreePBXApiError(
                "Reading an extension's SIP secret requires the FreePBX Admin API (OAuth2)"
            )
        data = await self._graphql(
            "query($id: ID!){ fetchExtension(extensionId: $id){ status user { extPassword } } }",
            variables={"id": str(ext_number)},
            idempotent=True,
        )
        found = (data or {}).get("fetchExtension") or {}
        value = (found.get("user") or {}).get("extPassword")
        return value if isinstance(value, str) and value else None

    async def delete_extension(self, ext_number: str) -> None:
        """Delete an extension via the FreePBX Admin API (GraphQL deleteExtension). Refused
        for one with an emergency caller ID, which goes with it (project rule, E587)."""
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Extension deletion requires the FreePBX Admin API (OAuth2)")
        await self._refuse_with_an_emergency_cid(ext_number, _NOT_DELETED)
        result = await self._graphql(
            "mutation($input: deleteExtensionInput!){ deleteExtension(input:$input){ status message } }",
            variables={"input": {"extensionId": str(ext_number)}},
        )
        self._gql_write_result(result, "deleteExtension")

    # ═══════════════════════════════════════════════════════════════════
    # Trunks
    # ═══════════════════════════════════════════════════════════════════

    async def list_trunks(self) -> list[dict[str, Any]]:
        """List all SIP trunks."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["trunks"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("trunks", []))
        return []

    async def get_trunk(self, trunk_id: str) -> dict[str, Any] | None:
        """Get a specific trunk with full PJSIP detail.

        Merges grid-level data from ``allTrunks`` with the PJSIP
        configuration scraped from the trunk edit page HTML.
        """
        # Start with grid data
        trunks = await self.list_trunks()
        base: dict[str, Any] = {}
        for t in trunks:
            if str(t.get("trunkid", t.get("channelid", ""))) == str(trunk_id):
                base = dict(t)
                break
        if not base:
            return None

        # Scrape PJSIP settings from the trunk config page
        pjsip = await self.get_trunk_pjsip_settings(trunk_id)
        if pjsip:
            base.update(pjsip)
        # Derive status from config fields
        base["status"] = self._derive_trunk_status(base)
        return base

    async def get_trunk_pjsip_settings(self, trunk_id: str) -> dict[str, Any]:
        """Scrape PJSIP trunk settings from the FreePBX config page.

        The AJAX API only returns grid-level trunk data.  Full PJSIP
        configuration (host, transport, codecs, authentication, etc.)
        is only available via the trunk edit HTML form.
        """
        if not self._session:
            raise FreePBXConnectionError("FreePBX REST client not connected")

        url = f"{self._base_url}/admin/config.php?display=trunks&extdisplay={trunk_id}"
        try:
            async with self._session.get(url) as resp:
                if resp.status != 200:
                    logger.warning(
                        "Trunk config page returned %d for trunk %s",
                        resp.status,
                        trunk_id,
                    )
                    return {}
                html = await resp.text()
        except Exception as exc:
            logger.warning("Failed to fetch trunk config page: %s", exc)
            return {}

        return self._parse_trunk_html(html)

    @staticmethod
    def _parse_trunk_html(html: str) -> dict[str, Any]:
        """Extract form field values from a FreePBX trunk edit page."""
        settings: dict[str, Any] = {}

        # Identify radio-button field names (so we only keep the checked one)
        radio_names: set[str] = set()
        for m in re.finditer(
            r'<input[^>]*type=["\']radio["\'][^>]*name=["\']([^"\']+)["\']',
            html,
            re.I,
        ):
            radio_names.add(m.group(1))

        # ── non-radio <input> values ──
        for m in re.finditer(
            r'<input[^>]*\bname=["\']([^"\']+)["\'][^>]*\bvalue=["\']([^"\']*)["\']',
            html,
        ):
            name, val = m.group(1), m.group(2)
            if (
                name not in radio_names
                and val
                and val
                not in (
                    "Submit",
                    "Submit Changes",
                    "Delete",
                    "Duplicate",
                    "Reset",
                )
            ):
                settings[name] = val

        # ── checked radio buttons ──
        for m in re.finditer(
            r'<input[^>]*type=["\']radio["\'][^>]*checked[^>]*>',
            html,
            re.I,
        ):
            tag = m.group(0)
            nm = re.search(r'name=["\']([^"\']+)["\']', tag)
            vl = re.search(r'value=["\']([^"\']*)["\']', tag)
            if nm and vl:
                settings[nm.group(1)] = vl.group(1)

        # ── <select> with selected <option> ──
        for sel in re.finditer(
            r'<select[^>]*name=["\']([^"\']+)["\'][^>]*>(.*?)</select>',
            html,
            re.DOTALL | re.I,
        ):
            sel_name = sel.group(1)
            body = sel.group(2)
            opt = re.search(
                r'<option[^>]*selected[^>]*value=["\']([^"\']*)["\']',
                body,
            ) or re.search(
                r'<option[^>]*value=["\']([^"\']*)["\'][^>]*selected',
                body,
            )
            if opt:
                settings[sel_name] = opt.group(1)

        # ── codec priorities ──
        # Checked codecs have value="N" AND checked attribute.
        # value may appear before or after name in the tag.
        codecs: dict[str, int] = {}
        for m in re.finditer(
            r'<input[^>]*\bchecked\b[^>]*name=["\']codec\[([^\]]+)\]["\'][^>]*value=["\'](\d+)["\']'
            r'|<input[^>]*value=["\'](\d+)["\'][^>]*name=["\']codec\[([^\]]+)\]["\'][^>]*\bchecked\b',
            html,
        ):
            if m.group(1):
                codecs[m.group(1)] = int(m.group(2))
            else:
                codecs[m.group(4)] = int(m.group(3))
        if codecs:
            # Sort by priority (lowest number = highest priority)
            ordered = sorted(codecs.items(), key=lambda kv: kv[1])
            settings["codecs"] = ", ".join(c[0] for c in ordered)
            settings["codec_priorities"] = codecs

        # "user:secret@host" on chan_sip and IAX2 trunks. Nothing reads it, so the login at
        # the provider goes no further than here (E1506).
        if "register" in settings:
            settings["register"] = "***"

        # ── clean up noise ──
        skip = {
            "display",
            "action",
            "extdisplay",
            "sv_trunk_name",
            "sv_channelid",
            "delete",
            "duplicate",
            "reset",
            "__csrf_token",
            "hcid",
        }
        return {k: v for k, v in settings.items() if k not in skip and not k.startswith("fw_")}

    @staticmethod
    def _derive_trunk_status(trunk: dict[str, Any]) -> str:
        """``disabled`` or ``configured``: what a trunk's configuration can say.

        Never whether it is registered: FreeSDN does not read that (it needs AMI's
        ``PJSIPShowRegistrationsOutbound``). A trunk set to register was called
        "registered", and one set to receive "online", with the provider down (E438).
        """
        disabled = str(trunk.get("disabled", trunk.get("disabletrunk", "")))
        return "disabled" if disabled.lower() in ("on", "yes", "1", "true") else "configured"

    async def list_trunks_with_details(self) -> list[dict[str, Any]]:
        """List all trunks with full PJSIP detail (grid + config page).

        Fetches trunk config pages in parallel via asyncio.gather
        to avoid N+1 sequential HTTP requests.
        """
        import asyncio

        trunks = await self.list_trunks()
        if not trunks:
            return []

        trunk_ids = [str(t.get("trunkid", t.get("channelid", ""))) for t in trunks]

        # Parallel fetch all trunk config pages at once
        pjsip_results = await asyncio.gather(
            *(self.get_trunk_pjsip_settings(tid) for tid in trunk_ids),
            return_exceptions=True,
        )

        detailed: list[dict[str, Any]] = []
        for t, pjsip in zip(trunks, pjsip_results, strict=False):
            if isinstance(pjsip, Exception):
                pjsip = {}  # graceful fallback
            merged = {**t, **pjsip}
            merged["status"] = self._derive_trunk_status(merged)
            detailed.append(merged)
        return detailed

    async def create_trunk(self, data: dict[str, Any]) -> dict[str, Any] | None:
        """Create a SIP trunk: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="trunks"))

    async def update_trunk(self, trunk_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        """Update a SIP trunk: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="trunks"))

    async def delete_trunk(self, trunk_id: str) -> None:
        """Delete a SIP trunk: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="trunks"))

    # ═══════════════════════════════════════════════════════════════════
    # Ring Groups
    # ═══════════════════════════════════════════════════════════════════

    async def list_ring_groups(self) -> list[dict[str, Any]]:
        """List all ring groups.

        GraphQL path uses ``fetchAllRingGroups { ringgroups { ... } }`` —
        the sanctioned FreePBX 16+ surface. Session/AJAX fallback for
        installs without M2M.
        """
        if self._auth_mode == "oauth2":
            try:
                # No ring groups is HTTP 400 "Sorry, unable to find any ringgroup": it
                # fell back to the web pages and read as "needs the web login" (lab
                # FreePBX 17.0.33, 2026-12-07).
                return await self._gql_items(
                    "{ fetchAllRingGroups { ringgroups { id groupNumber "
                    "description groupList groupTime strategy callRecording "
                    "alertInfo ringingMusic } totalCount status message } }",
                    "fetchAllRingGroups",
                    "ringgroups",
                )
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug(
                    "fetchAllRingGroups GraphQL failed (%s); falling back to AJAX",
                    exc,
                )

        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["ring_groups"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("ringgroups", []))
        return []

    async def get_ring_group(self, grpnum: str) -> dict[str, Any] | None:
        """Get a specific ring group.

        The GraphQL list (API application) names the number ``groupNumber``; the AJAX
        grid (web login) ``grpnum``. Matching ``grpnum`` only, the single read never
        found a group over the API application (lab FreePBX 17.0.33, 2026-12-07).
        """
        groups = await self.list_ring_groups()
        for rg in groups:
            number = rg.get("grpnum", rg.get("groupNumber", ""))
            if number is not None and str(number) == str(grpnum):
                return rg
        return None

    # GraphQL {add,update}RingGroupInput camelCase fields (from live schema).
    _RINGGROUP_INPUT_ALIASES = {
        "grpnum": "groupNumber",
        "grplist": "extensionList",
        "extension_list": "extensionList",
        "ringtime": "ringTime",
        "grptime": "ringTime",
        "grppre": "groupPrefix",
        "group_prefix": "groupPrefix",
    }
    _RINGGROUP_INPUT_FIELDS = {
        "groupNumber",
        "description",
        "strategy",
        "extensionList",
        "ringTime",
        "groupPrefix",
        "alertInfo",
        "ringingMusic",
        "changecid",
        "fixedcid",
    }

    def _ringgroup_input(self, data: dict[str, Any], *, update: bool = False) -> dict[str, Any]:
        """The fields to send. A blank is left out, except the description of an
        ``update``: dropped, FreePBX kept the old one and the change read applied (E439)."""
        if names_emergency_setting(data):
            raise FreePBXRefusedChangeError(EMERGENCY_REFUSED)
        inp: dict[str, Any] = {}
        for key, val in (data or {}).items():
            if val is None or (val == "" and not (update and key == "description")):
                continue
            field = (
                key
                if key in self._RINGGROUP_INPUT_FIELDS
                else self._RINGGROUP_INPUT_ALIASES.get(key.lower())
            )
            if field:
                inp[field] = val
        return _declared_input(inp)

    async def create_ring_group(self, data: dict[str, Any]) -> dict[str, Any] | None:
        """Create a ring group via the FreePBX Admin API (GraphQL addRingGroup)."""
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Ring group creation requires the FreePBX Admin API (OAuth2)")
        inp = self._ringgroup_input(data)
        # Without one FreePBX's own code sets the prefix to "ringall", which then stands in
        # front of every caller's name (``$input['groupPrefix'] ?? 'ringall'``).
        inp.setdefault("groupPrefix", "")
        result = await self._graphql(
            "mutation($input: addRingGroupInput!){ addRingGroup(input:$input){ status message } }",
            variables={"input": inp},
        )
        return self._gql_write_result(result, "addRingGroup")

    async def update_ring_group(self, grpnum: str, data: dict[str, Any]) -> dict[str, Any] | None:
        """Update a ring group via the FreePBX Admin API (GraphQL updateRingGroup)."""
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Ring group update requires the FreePBX Admin API (OAuth2)")
        inp = self._ringgroup_input(data, update=True)
        inp["groupNumber"] = str(grpnum)
        result = await self._graphql(
            "mutation($input: updateRingGroupInput!){ updateRingGroup(input:$input){ status message } }",
            variables={"input": inp},
        )
        return self._gql_write_result(result, "updateRingGroup")

    async def delete_ring_group(self, grpnum: str) -> None:
        """Delete a ring group via the FreePBX Admin API (GraphQL deleteRingGroup).

        Unlike add and update (``groupNumber: ID``), FreePBX 17 types this input's
        ``groupNumber`` as ``Int!`` and refuses the string form ("Int cannot represent
        non-integer value", lab FreePBX 17.0.33, 2026-12-07).
        """
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Ring group deletion requires the FreePBX Admin API (OAuth2)")
        number = str(grpnum).strip()
        if not number.isdecimal() or not number.isascii():
            raise FreePBXApiError("A ring group number is digits only")
        result = await self._graphql(
            "mutation($input: DeleteRingGroupInput!){ deleteRingGroup(input:$input){ status message } }",
            variables={"input": {"groupNumber": int(number)}},
        )
        self._gql_write_result(result, "deleteRingGroup")

    # ═══════════════════════════════════════════════════════════════════
    # Queues
    # ═══════════════════════════════════════════════════════════════════

    async def list_queues(self) -> list[dict[str, Any]]:
        """List all call queues."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["queues"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("queues", []))
        return []

    async def get_queue(self, queue_ext: str) -> dict[str, Any] | None:
        """Get a specific queue."""
        queues = await self.list_queues()
        for q in queues:
            if str(q.get("extension", "")) == str(queue_ext):
                return q
        return None

    async def create_queue(self, data: dict[str, Any]) -> dict[str, Any] | None:
        """Create a queue: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="queues"))

    async def update_queue(self, queue_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        """Update a queue: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="queues"))

    async def delete_queue(self, queue_id: str) -> None:
        """Delete a queue: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="queues"))

    # ═══════════════════════════════════════════════════════════════════
    # IVR
    # ═══════════════════════════════════════════════════════════════════

    async def list_ivrs(self) -> list[dict[str, Any]]:
        """List all IVR menus."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["ivr"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("ivrs", []))
        return []

    async def get_ivr(self, ivr_id: str) -> dict[str, Any] | None:
        """Get a specific IVR menu."""
        ivrs = await self.list_ivrs()
        for ivr in ivrs:
            if str(ivr.get("id", "")) == str(ivr_id):
                return ivr
        return None

    async def create_ivr(self, data: dict[str, Any]) -> dict[str, Any] | None:
        """Create an IVR menu: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="IVR menus"))

    async def update_ivr(self, ivr_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        """Update an IVR menu: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="IVR menus"))

    async def delete_ivr(self, ivr_id: str) -> None:
        """Delete an IVR menu: FreePBX's API offers no such write."""
        raise FreePBXApiError(NO_API_WRITE.format(what="IVR menus"))

    # ═══════════════════════════════════════════════════════════════════
    # DIDs / Inbound Routes
    # ═══════════════════════════════════════════════════════════════════

    async def list_dids(self) -> list[dict[str, Any]]:
        """List all DIDs (inbound routes).

        GraphQL path: ``allInboundRoutes { inboundRoutes { ... } }``.
        AJAX fallback for legacy installs.
        """
        if self._auth_mode == "oauth2":
            try:
                try:
                    return await self._read_dids("destinationConnection")
                except FreePBXApiError:
                    # FreePBX's modules do not all declare this field alike (announcements:
                    # an object), and a query that does not fit is refused whole.
                    return await self._read_dids()
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug(
                    "allInboundRoutes GraphQL failed (%s); falling back to AJAX",
                    exc,
                )

        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["dids"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("dids", []))
        return []

    async def _read_dids(self, *more: str) -> list[dict[str, Any]]:
        """Every inbound route with every field FreePBX takes back, and ``more``. An update
        sends back what is read here (E580), so a read that fails raises."""
        fields = ["id", *sorted(self._DID_INPUT_FIELDS - {"destination"}), *more]
        data = await self._graphql(
            f"{{ allInboundRoutes {{ inboundRoutes {{ {' '.join(fields)} }} totalCount }} }}",
            idempotent=True,
        )
        return ((data or {}).get("allInboundRoutes") or {}).get("inboundRoutes") or []

    @staticmethod
    def _did_of(routes: list[dict[str, Any]], extension: str, cidnum: str) -> dict | None:
        """The route FreePBX keeps for this DID and caller ID, blank for any."""
        for route in routes:
            key = (str(route.get("extension") or ""), str(route.get("cidnum") or ""))
            if key == (extension, cidnum):
                return route
        return None

    # GraphQL {add,update}InboundRouteInput fields (snake/lower already match
    # the schema for most). Inbound routes are keyed by (extension, cidnum);
    # update therefore also needs oldExtension/oldCidnum to find the row.
    _DID_INPUT_FIELDS = {
        "extension",
        "cidnum",
        "description",
        "alertinfo",
        "ringing",
        "mohclass",
        "grppre",
        "delay_answer",
        "pmmaxretries",
        "pmminlength",
        "pricid",
        "privacyman",
        "reversal",
        "rvolume",
        "fanswer",
        "destination",
    }

    #: What FreePBX makes of a blank in these fields: sent so, it reads back the same.
    _DID_BLANKS: dict[str, Any] = {
        "pmmaxretries": "3",
        "pmminlength": "10",
        "delay_answer": 0,
        **dict.fromkeys(_BOOLEAN_INPUTS, False),
    }

    def _did_input(self, data: dict[str, Any], *, update: bool = False) -> dict[str, Any]:
        """The fields to send. A blank is left out of a new route. In an ``update`` it clears
        the field, as FreePBX's own page does: left out, the field stayed as it was and the
        change read as applied (E580)."""
        if names_emergency_setting(data):
            raise FreePBXRefusedChangeError(EMERGENCY_REFUSED)
        inp = _declared_input(
            {
                k: self._DID_BLANKS.get(k, "") if v == "" else v
                for k, v in (data or {}).items()
                if k in self._DID_INPUT_FIELDS and v is not None and (update or v != "")
            }
        )
        for field in ("extension", "cidnum"):
            if field in inp:
                inp[field] = inp[field].strip()
                if any(ch in inp[field] for ch in "/<>"):
                    # FreePBX drops < and >, and its id for a route ends at the second "/".
                    raise FreePBXRefusedChangeError(
                        f"{field} cannot hold / < or >. Nothing was sent to the PBX."
                    )
        _refuse_too_long(inp, _LONGEST_ROUTE_TEXT)
        return inp

    async def create_did(self, data: dict[str, Any]) -> dict[str, Any] | None:
        """Create an inbound route via the FreePBX Admin API (addInboundRoute)."""
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Inbound route creation requires the FreePBX Admin API (OAuth2)")
        return await self._add_did(self._did_input(data))

    async def _add_did(self, inp: dict[str, Any]) -> dict[str, Any]:
        result = await self._graphql(
            "mutation($input: addInboundRouteInput!){ addInboundRoute(input:$input){ status message } }",
            variables={"input": inp},
        )
        return self._gql_write_result(result, "addInboundRoute")

    async def update_did(self, did_id: str, data: dict[str, Any]) -> dict[str, Any] | None:
        """Change an inbound route and nothing else on it (updateInboundRoute, E580).

        Inbound routes have no surrogate id — they're keyed by
        (extension, cidnum). ``did_id`` is the current ``extension/cidnum``
        ("did/cid" form, or just the DID) and the payload carries the new
        values. FreePBX deletes the route and adds it again from what was sent,
        with its default for all that was not: the route is read first, sent back
        whole with the change on top, and read again after. Its destination cannot
        be read in the form FreePBX takes, so the payload must name it.
        """
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Inbound route update requires the FreePBX Admin API (OAuth2)")
        old_ext, named, old_cid = str(did_id).partition("/")
        if blanks_the_number(did_id, data):
            raise FreePBXRefusedChangeError(ROUTE_KEEPS_ITS_NUMBER)
        change = self._did_input(data, update=True)
        if change.get("cidnum") and not named:
            raise FreePBXRefusedChangeError(ROUTE_NEEDS_ITS_CALLER_ID)
        if not change.get("destination"):
            raise FreePBXRefusedChangeError(ROUTE_NEEDS_ITS_DESTINATION)
        routes = await self._read_dids()
        before = self._did_of(routes, old_ext, old_cid)
        if before is None:
            raise FreePBXRefusedChangeError(
                f"The PBX has no inbound route {old_ext}/{old_cid}. Nothing was sent to the PBX.",
                error_code="NOT_FOUND",
            )
        whole = {
            field: before.get(field) or self._DID_BLANKS.get(field, "")
            for field in self._DID_INPUT_FIELDS - {"destination"} - _BOOLEAN_INPUTS
        }
        whole.update({field: bool(before.get(field)) for field in _BOOLEAN_INPUTS & before.keys()})
        inp = {**_declared_input(whole), **change}
        pair = (inp["extension"], inp["cidnum"])
        if pair != (old_ext, old_cid):
            return await self._move_did(old_ext, old_cid, inp, routes)
        # The route as it is now. With the new caller ID here, FreePBX looked for a route
        # that does not exist yet when one was added to a route without (E203).
        answer = await self._edit_row(
            "mutation($input: updateInboundRouteInput!){ updateInboundRoute(input:$input){ status message } }",
            {**inp, "oldExtension": old_ext, "oldCidnum": old_cid},
            "updateInboundRoute",
            lambda: self._did_now(*pair),
            f"the inbound route {old_ext}/{old_cid}",
        )
        await self._confirm_did(inp)
        return answer

    async def _did_now(self, extension: str, cidnum: str) -> dict[str, Any] | None:
        return self._did_of(await self._read_dids(), extension, cidnum)

    async def _confirm_did(self, sent: dict[str, Any], note: str = "") -> None:
        """Read the route back and name what differs from what was sent (E580)."""
        name = f"{sent['extension']}/{sent['cidnum']}"
        now = await self._did_now(sent["extension"], sent["cidnum"])
        if now is None:
            raise FreePBXApiError(
                f"FreePBX answered that it wrote the inbound route {name}, but does not list "
                f"it.{note} Look at it in FreePBX."
            )
        differs = [k for k in sorted(sent) if k in now and not _same_setting(sent[k], now[k])]
        if differs:
            raise FreePBXApiError(
                f"FreePBX wrote the inbound route {name}, but reads back another value for "
                f"{', '.join(differs)}.{note} Look at it in FreePBX."
            )

    async def _move_did(
        self, old_ext: str, old_cid: str, inp: dict[str, Any], routes: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Give a route another DID or caller ID: add the new one, read it back, and only
        then remove the old one (E580).

        FreePBX's own update deletes the old route first. When another route has the new
        pair it adds nothing, and still answers success; and a route without a caller ID it
        cannot find by its old name at all.
        """
        old, new = f"{old_ext}/{old_cid}", f"{inp['extension']}/{inp['cidnum']}"
        if "/" in old_ext or "/" in old_cid:
            raise FreePBXRefusedChangeError(
                "FreePBX's API cannot remove an inbound route with a / in its DID or caller ID. "
                "Rename it in FreePBX. Nothing was sent to the PBX."
            )
        if self._did_of(routes, inp["extension"], inp["cidnum"]) is not None:
            raise FreePBXRefusedChangeError(
                f"The PBX has an inbound route {new} already. Nothing was sent to the PBX.",
                error_code="CONFLICT",
            )
        await self._add_did(inp)
        await self._confirm_did(inp, f" The route {old} was not removed.")
        try:
            await self.delete_did(old)
        except AdapterError as exc:
            raise FreePBXApiError(
                f"The inbound route {new} was made, but {old} could not be removed: both exist "
                f"now. Remove {old} in FreePBX."
            ) from exc
        return {"status": True, "message": ROUTE_MOVED.format(old=old, new=new)}

    async def delete_did(self, did_id: str) -> None:
        """Delete an inbound route via the FreePBX Admin API (removeInboundRoute, by id)."""
        if self._auth_mode != "oauth2":
            raise FreePBXApiError("Inbound route deletion requires the FreePBX Admin API (OAuth2)")
        if str(did_id).count("/") > 1:
            # FreePBX reads the id up to the second "/": it would delete another route.
            raise FreePBXRefusedChangeError(
                "FreePBX's API cannot name an inbound route with a / in its DID or caller ID. "
                "Delete it in FreePBX. Nothing was sent to the PBX."
            )
        result = await self._graphql(
            "mutation($input: removeInboundRouteInput!){ removeInboundRoute(input:$input){ status message } }",
            variables={"input": {"id": str(did_id)}},
        )
        self._gql_write_result(result, "removeInboundRoute")

    # ═══════════════════════════════════════════════════════════════════
    # Outbound Routes
    # ═══════════════════════════════════════════════════════════════════

    async def list_outbound_routes(self) -> list[dict[str, Any]]:
        """List all outbound routes."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["outbound_routes"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", result.get("routes", []))
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Follow Me
    # ═══════════════════════════════════════════════════════════════════

    async def list_followme(self) -> list[dict[str, Any]]:
        """List all Follow-Me / Find-Me-Follow-Me configs."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["followme"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Announcements
    # ═══════════════════════════════════════════════════════════════════

    async def list_announcements(self) -> list[dict[str, Any]]:
        """List all announcement recordings / destinations.

        OAuth2 path: GraphQL ``allAnnouncements``, in the AJAX grid's shape (its
        recording and destination are not in the GraphQL type). Session path: AJAX.
        """
        if self._auth_mode == "oauth2":
            try:
                rows = await self._gql_items(
                    "{ allAnnouncements { announcements { announcement_id description "
                    "allow_skip return_ivr noanswer repeat_msg } } }",
                    "allAnnouncements",
                    "announcements",
                )
                return [
                    {
                        "announcement_id": row.get("announcement_id"),
                        "description": row.get("description") or "",
                        "allow_skip": _flag(row.get("allow_skip")),
                        "return_ivr": _flag(row.get("return_ivr")),
                        "noanswer": _flag(row.get("noanswer")),
                        "repeat_msg": row.get("repeat_msg"),
                    }
                    for row in rows
                ]
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                if not self.password:
                    raise
                logger.debug("allAnnouncements GraphQL failed (%s); trying AJAX", exc)
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["announcements"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Paging Groups
    # ═══════════════════════════════════════════════════════════════════

    async def list_paging_groups(self) -> list[dict[str, Any]]:
        """List all paging / intercom groups."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["paging"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Day/Night Control
    # ═══════════════════════════════════════════════════════════════════

    async def list_daynight(self) -> list[dict[str, Any]]:
        """List all day/night toggle controls."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["daynight"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Blacklist
    # ═══════════════════════════════════════════════════════════════════

    async def list_blacklist(self) -> list[dict[str, Any]]:
        """List all blacklisted caller numbers.

        OAuth2 path: GraphQL ``allBlacklists { blacklists { ... } }``.
        Session path: legacy AJAX grid.
        """
        if self._auth_mode == "oauth2":
            try:
                data = await self._graphql(
                    "{ allBlacklists { blacklists { id number description } totalCount } }"
                )
                return (data.get("allBlacklists") or {}).get("blacklists") or []
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug("allBlacklists GraphQL failed (%s)", exc)

        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["blacklist"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # PIN Sets
    # ═══════════════════════════════════════════════════════════════════

    async def list_pinsets(self) -> list[dict[str, Any]]:
        """List all PIN sets."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["pinsets"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Misc Destinations
    # ═══════════════════════════════════════════════════════════════════

    async def list_misc_destinations(self) -> list[dict[str, Any]]:
        """List all miscellaneous destinations."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["misc_destinations"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Admin Users
    # ═══════════════════════════════════════════════════════════════════

    async def list_admin_users(self) -> list[dict[str, Any]]:
        """List FreePBX admin / operator accounts.

        Strips password hashes for security — only returns usernames,
        roles, extensions, and department info.
        """
        _ADMIN_STRIP = {"password_sha1", "password", "sha1", "actions"}
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["admin_users"])
        if isinstance(result, list):
            for u in result:
                for k in _ADMIN_STRIP:
                    u.pop(k, None)
            return result
        if isinstance(result, dict):
            items = result.get("data", [])
            for u in items:
                for k in _ADMIN_STRIP:
                    u.pop(k, None)
            return items
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Certificates
    # ═══════════════════════════════════════════════════════════════════

    async def list_certificates(self) -> list[dict[str, Any]]:
        """List all TLS/SSL certificates managed by Certificate Manager."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["certificates"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Time Conditions
    # ═══════════════════════════════════════════════════════════════════

    async def list_time_conditions(self) -> list[dict[str, Any]]:
        """List time conditions / time-based routing rules."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["time_conditions"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Contact Manager
    # ═══════════════════════════════════════════════════════════════════

    async def list_contacts(self) -> list[dict[str, Any]]:
        """List contacts from the FreePBX contact manager."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["contacts"])
        if isinstance(result, list):
            # Strip password hashes and HTML actions for security
            for c in result:
                c.pop("password", None)
                c.pop("actions", None)
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # System Recordings
    # ═══════════════════════════════════════════════════════════════════

    async def list_system_recordings(self) -> list[dict[str, Any]]:
        """List system recordings (prompts, greetings, etc.).

        OAuth2 path: GraphQL ``fetchAllRecordings``, in the AJAX grid's shape
        (``displayname``, ``filename``, ``languages``). Session path: AJAX.
        """
        if self._auth_mode == "oauth2":
            try:
                rows = await self._gql_items(
                    "{ fetchAllRecordings { recordings { id name description playback "
                    "languages } } }",
                    "fetchAllRecordings",
                    "recordings",
                )
                return [
                    {
                        "id": row.get("id"),
                        "displayname": row.get("name") or "",
                        "description": row.get("description") or "",
                        "filename": ", ".join(str(p) for p in row.get("playback") or []),
                        "languages": ", ".join(str(lang) for lang in row.get("languages") or []),
                    }
                    for row in rows
                ]
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                if not self.password:
                    raise
                logger.debug("fetchAllRecordings GraphQL failed (%s); trying AJAX", exc)
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["system_recordings"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Music on Hold
    # ═══════════════════════════════════════════════════════════════════

    async def list_music_on_hold(self) -> list[dict[str, Any]]:
        """List music-on-hold categories.

        OAuth2 path: GraphQL ``allMusiconholds { musiconholds { ... } }``.
        Session path: legacy AJAX grid.
        """
        if self._auth_mode == "oauth2":
            try:
                data = await self._graphql(
                    "{ allMusiconholds { musiconholds { id category type "
                    "application format } totalCount } }"
                )
                return (data.get("allMusiconholds") or {}).get("musiconholds") or []
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug("allMusiconholds GraphQL failed (%s)", exc)

        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["music_on_hold"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # AMI Managers
    # ═══════════════════════════════════════════════════════════════════

    async def list_ami_managers(self) -> list[dict[str, Any]]:
        """List Asterisk Manager Interface accounts.

        Strips secret/password fields for security — only returns
        names, permissions, and network ACLs.
        """
        _AMI_STRIP = {"secret", "password", "ha1", "md5secret", "Actions"}
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["ami_managers"])
        if isinstance(result, list):
            for m in result:
                for k in _AMI_STRIP:
                    m.pop(k, None)
            return result
        if isinstance(result, dict):
            items = result.get("data", [])
            for m in items:
                for k in _AMI_STRIP:
                    m.pop(k, None)
            return items
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Backup Jobs
    # ═══════════════════════════════════════════════════════════════════

    async def list_backup_jobs(self) -> list[dict[str, Any]]:
        """List configured backup jobs.

        OAuth2 path: GraphQL ``fetchAllBackupConfigurations``. Session path: AJAX.
        """
        if self._auth_mode == "oauth2":
            try:
                rows = await self._gql_items(
                    "{ fetchAllBackupConfigurations { backupConfigurations { id name "
                    "description } } }",
                    "fetchAllBackupConfigurations",
                    "backupConfigurations",
                )
                return [
                    {
                        "id": row.get("id"),
                        "name": row.get("name") or "",
                        "description": row.get("description") or "",
                    }
                    for row in rows
                ]
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                if not self.password:
                    raise
                logger.debug("fetchAllBackupConfigurations GraphQL failed (%s); trying AJAX", exc)
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["backup_jobs"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Callback
    # ═══════════════════════════════════════════════════════════════════

    async def list_callback(self) -> list[dict[str, Any]]:
        """List callback entries."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["callback"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # DISA (Direct Inward System Access)
    # ═══════════════════════════════════════════════════════════════════

    async def list_disa(self) -> list[dict[str, Any]]:
        """List DISA entries."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["disa"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Call Recording Modes
    # ═══════════════════════════════════════════════════════════════════

    async def list_call_recording_modes(self) -> list[dict[str, Any]]:
        """List call recording mode configurations."""
        result = await self._ajax_get(FREEPBX_AJAX_ENDPOINTS["call_recording_modes"])
        if isinstance(result, list):
            return result
        if isinstance(result, dict):
            return result.get("data", [])
        return []

    # ═══════════════════════════════════════════════════════════════════
    # SIP Settings (HTML scrape)
    # ═══════════════════════════════════════════════════════════════════

    async def get_sip_settings(self) -> dict[str, Any]:
        """Scrape SIP/PJSIP settings from the FreePBX settings page.

        Web pages only, in both modes: GraphQL's ``fetchSipNatNetworkSettings`` makes
        the PBX ask myip.freepbx.org for its address on every call (sipsettings
        Natget::getVisibleIP), which a read must not cause.
        """
        html = await self._admin_page("sipsettings")
        return _form_fields(html, {"Submit", "category", "__csrf_magic", "submit", "reset"})

    # ═══════════════════════════════════════════════════════════════════
    # Parking Lots (HTML scrape)
    # ═══════════════════════════════════════════════════════════════════

    async def get_parking_config(self) -> dict[str, Any]:
        """Scrape parking lot configuration from the settings page (web pages only)."""
        html = await self._admin_page("parking")
        return _form_fields(
            html, {"Submit", "display", "action", "__csrf_magic", "submit", "reset"}
        )

    # ═══════════════════════════════════════════════════════════════════
    # Feature Codes (HTML scrape)
    # ═══════════════════════════════════════════════════════════════════

    async def get_feature_codes(self) -> list[str]:
        """Scrape feature codes (star codes) from the admin page (web pages only)."""
        html = await self._admin_page("featurecodeadmin")
        return sorted(set(_FEATURE_CODE_RE.findall(html)))

    # ═══════════════════════════════════════════════════════════════════
    # Installed Modules (HTML scrape)
    # ═══════════════════════════════════════════════════════════════════

    async def get_installed_modules(self) -> list[str]:
        """The installed FreePBX modules, by raw name.

        OAuth2 path: GraphQL ``fetchInstalledModules`` (``fwconsole ma list``): its
        ``name`` is the raw name, and its ``rawname`` is always empty (FreePBX 17.0.33,
        lab 2026-12-07). Session path: the module admin page.
        """
        if self._auth_mode == "oauth2":
            try:
                rows = await self._gql_items(
                    "{ fetchInstalledModules { modules { name } } }",
                    "fetchInstalledModules",
                    "modules",
                )
                return sorted({str(row["name"]) for row in rows if row.get("name")})
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                if not self.password:
                    raise
                logger.debug("fetchInstalledModules GraphQL failed (%s); trying the web page", exc)
        html = await self._admin_page("modules")
        return sorted(set(_DATA_MODULE_RE.findall(html)))

    # ═══════════════════════════════════════════════════════════════════
    # CDR (Call Detail Records) — not available via AJAX
    # ═══════════════════════════════════════════════════════════════════

    async def search_cdr(
        self,
        *,
        start_date: str | None = None,
        end_date: str | None = None,
        src: str | None = None,
        dst: str | None = None,
        disposition: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Call detail records from the FreePBX Admin API (GraphQL ``fetchAllCdrs``).

        Only the OAuth2 Admin API exposes CDR; the AJAX web session has no CDR
        endpoint. This used to return ``[]`` in every mode, which every caller
        read as "no calls were made". It now raises ``FreePBXApiError`` when CDR
        cannot be read, so "unavailable" and "no calls" stay distinguishable.

        Arguments are inlined as validated literals (dates ``YYYY-MM-DD``, a
        bounded integer) rather than typed variables, so a schema that types an
        argument differently cannot reject the whole query.

        ``offset`` is the server's ``after``: a row offset within the date range,
        newest first (FreePBX 16 and 17 type it Int; read on the lab's FreePBX 17,
        2026-12-15, where ``endDate`` also counts its own day). ``src`` / ``dst`` /
        ``disposition`` filter client-side, so with any of them the offset is applied
        to the filtered rows, as before. A schema without these fields surfaces as
        ``FreePBXApiError``.
        """
        if self._auth_mode != "oauth2":
            raise FreePBXApiError(
                "Call records are only available through the FreePBX Admin API: "
                "add an OAuth2 API application to this PBX's connection"
            )
        skip = max(int(offset), 0)
        filtered = bool(src or dst or disposition)
        if filtered:
            args = [f"first: {max(1, min(int(limit) + skip, 5000))}"]
        else:
            # Release gate 09: a day with more calls than one request returned was cut
            # off at the cap; the server now pages it.
            args = [f"first: {max(1, min(int(limit), 5000))}"]
            if skip:
                args.append(f"after: {skip}")
        for name, value in (("startDate", start_date), ("endDate", end_date)):
            if value:
                if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    raise FreePBXApiError(f"{name} must be YYYY-MM-DD")
                args.append(f'{name}: "{value}"')
        # `calldate` is the PBX's local time with no zone (the lab PBX, US/Eastern, wrote
        # 01:25:12 for a call at 06:25:12 UTC); `timestamp` is MySQL's UNIX_TIMESTAMP of
        # it, the instant (FreePBX 15 to 17).
        data = await self._graphql(
            "{ fetchAllCdrs(" + ", ".join(args) + ") { cdrs { uniqueid calldate timestamp "
            "clid src dst disposition duration billsec recordingfile cnum } totalCount "
            "status message } }",
            idempotent=True,
        )
        wrapper = data.get("fetchAllCdrs") or {}
        if wrapper.get("status") is False:
            message = wrapper.get("message")
            raise FreePBXApiError(self._shown(message) if message else "fetchAllCdrs failed")
        rows = [r for r in (wrapper.get("cdrs") or []) if isinstance(r, dict)]
        if src:
            rows = [r for r in rows if src in str(r.get("src") or "")]
        if dst:
            rows = [r for r in rows if dst in str(r.get("dst") or "")]
        if disposition:
            rows = [
                r for r in rows if str(r.get("disposition") or "").lower() == disposition.lower()
            ]
        if not filtered:
            return rows[: int(limit)]
        return rows[skip : skip + int(limit)]

    # ═══════════════════════════════════════════════════════════════════
    # Voicemail — not available via AJAX
    # ═══════════════════════════════════════════════════════════════════

    async def list_voicemail_boxes(self) -> list[dict[str, Any]]:
        """List all voicemail boxes (not available via AJAX)."""
        logger.warning("Voicemail listing via AJAX is not supported; returning empty list")
        return []

    async def get_voicemail_box(self, mailbox: str) -> dict[str, Any] | None:
        """Get a voicemail box (not available via AJAX)."""
        return None

    # ═══════════════════════════════════════════════════════════════════
    # System
    # ═══════════════════════════════════════════════════════════════════

    async def apply_config(self) -> dict[str, Any] | None:
        """Apply staged config (``fwconsole reload``) via the FreePBX Admin API.

        OAuth2 path: the GraphQL ``doreload`` mutation commits all pending
        config to the running Asterisk (the GraphQL writes land in the DB
        immediately but only take effect on reload). Returns the payload.
        AJAX/session mode has no reload endpoint — logs + returns None.
        """
        if self._auth_mode != "oauth2":
            logger.warning("apply_config not available via AJAX session auth")
            return None
        result = await self._graphql(
            "mutation($input: doreloadInput!){ doreload(input:$input){ status message } }",
            variables={"input": {}},
        )
        return self._gql_write_result(result, "doreload")

    async def get_system_status(self) -> dict[str, Any] | None:
        """Get system status / Asterisk details.

        OAuth2 path: GraphQL ``fetchAsteriskDetails``: FreePBX and Asterisk
        versions, Asterisk and AMI status, pending reload.

        Not asked for: ``id``, which this resolver never fills, so FreePBX 17 failed
        the whole field with "Internal server error" and this always answered None;
        and ``dbStatus``, ``guiMode`` and the update flags, which only their own
        queries (``fetchDBStatus``, ``fetchGUIMode``, ``fetchAutomaticUpdate``) fill
        (lab FreePBX 17.0.33, 2026-12-07).

        Session path: returns None (no AJAX equivalent exists).
        """
        if self._auth_mode == "oauth2":
            try:
                data = await self._graphql(
                    "{ fetchAsteriskDetails { version engine needReload message status "
                    "asteriskStatus asteriskVersion amiStatus } }",
                    idempotent=True,
                )
                return data.get("fetchAsteriskDetails")
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug("fetchAsteriskDetails GraphQL failed (%s)", exc)
        return None

    # ═══════════════════════════════════════════════════════════════════
    # Modules (GraphQL-only)
    # ═══════════════════════════════════════════════════════════════════

    async def list_module_status(self) -> list[dict[str, Any]]:
        """List every installed FreePBX module + status.

        OAuth2 path: GraphQL ``fetchAllModuleStatus { modules { ... } }``.
        Returns name, displayname, version, state for each module.

        Powers an "installed modules" admin pane and informs the
        adapter which feature surfaces are usable (e.g. if
        ``ivr_api`` isn't in the list, IVR CRUD via REST will 404 —
        the staging service captures intent but apply will 501).

        Session path: returns an empty list (no AJAX equivalent; the
        legacy :meth:`get_installed_modules` HTML-scraping path
        remains for the old code path callers).
        """
        if self._auth_mode == "oauth2":
            try:
                data = await self._graphql(
                    "{ fetchAllModuleStatus { modules { name displayname "
                    "version state } totalCount } }"
                )
                return (data.get("fetchAllModuleStatus") or {}).get("modules") or []
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug("fetchAllModuleStatus GraphQL failed (%s)", exc)
        return []

    # ═══════════════════════════════════════════════════════════════════
    # Callbacks (GraphQL-only)
    # ═══════════════════════════════════════════════════════════════════

    async def list_callbacks(self) -> list[dict[str, Any]]:
        """List Callback destinations.

        OAuth2 path: GraphQL ``allCallbacks { callbacks { ... } }``.
        Session path: returns an empty list — no AJAX equivalent
        exists for the callback module.
        """
        if self._auth_mode == "oauth2":
            try:
                data = await self._graphql(
                    "{ allCallbacks { callbacks { id description callbacknum "
                    "destination sleep } totalCount } }"
                )
                return (data.get("allCallbacks") or {}).get("callbacks") or []
            except (FreePBXApiError, FreePBXConnectionError) as exc:
                logger.debug("allCallbacks GraphQL failed (%s)", exc)
        return []
