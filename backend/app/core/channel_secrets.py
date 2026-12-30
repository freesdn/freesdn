# SPDX-License-Identifier: AGPL-3.0-only
"""Notification channel settings as a reader sees them, and as an edit keeps them.

An alert rule's ``notification_channels`` hold what its editor typed: webhook and
Teams URLs (a URL that posts is itself the credential), a signing secret, custom
headers (``Authorization: Bearer ...``). Reading rules needs only ``alert:read``,
which a viewer holds, so the reply hides them (S9):

- a value under a key the central matcher calls sensitive (``app/core/redaction.py``),
  under a URL, key or header name (``url``, ``webhook_url``, any ``*_url``, any
  ``*_key`` but ``public_key``, ``headers``), or anywhere below one;
- any text holding a URL (``scheme://``) or what ``may_hold_credential`` takes for a
  credential (``app/core/url_secrets.py``), whatever its key.

Each is replaced WHOLE by its mask, ``***REDACTED:<tag>***``: the tag is a keyed hash
(``SECRET_KEY``) of the hidden value, its place in the settings and the record holding
it, so it tells nothing of the value, yet two different values mask differently. The
same value elsewhere masks differently too: a guess typed into another field or
another record cannot be compared with it. An editor's
conflict check compares what it opened with the stored settings masked the same way,
so a hidden setting replaced by another editor since it opened is a conflict, not a
silent overwrite. Empty values, ``true``/``false`` and ``null``
hide nothing and stay. An editor sends back what it opened for a setting it did not
change: ``restore_masked`` puts the stored value back only at the very place its mask
was shown (same channel, keys and list positions). A mask sent anywhere else, a target
moved, one after a removed target, a mask copied into another field or target, is
refused (``MaskMoved``): never another value put in its place,
never a hidden value carried into a field shown as it is.
A mask shown nowhere now (its value changed since it was opened) is a
conflict (``MaskStale``); the untagged ``MASK``, which no reply holds, is refused
(``MaskWithoutValue``); a mask is never stored. A rule being created has
nothing stored: ``holds_mask`` lets the caller refuse one; past the depth it walks,
any mask written anywhere counts. What an edit stores is held to the same 64 KiB as
what it sends (a restored value is longer than its mask).

Stored, each value a reader is shown masked is sealed with the field key
(:func:`seal_channels`, as outbound webhooks' URLs are since migration 066), so a
database dump or backup does not carry it: alert rules' since R20, and SLA policies',
correlation rules', agents' and agent schedules' since R22 (:func:`channels_for_storage`
seals what their edits store). It is opened where a notification is sent
(``dispatch_notifications``), and before it is masked or compared, so a mask is that of
the value as written: the masks a reader was shown before it was sealed still keep it.
A value stored before values were sealed is read as it is.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any

from app.core.redaction import _key_is_sensitive, _norm_key
from app.core.url_secrets import may_hold_credential

MASK = "***REDACTED***"
_MASK_FORM = re.compile(r"\*\*\*REDACTED(?::[0-9a-f]{12})?\*\*\*")
_MASK_MARK = "***REDACTED"

_MAX_DEPTH = 12
_ADDRESS_KEYS = frozenset({"url", "uri", "endpoint", "webhook_url", "headers", "header"})
_HEADER_KEYS = frozenset({"headers", "header"})
_HOLDS_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")


class MaskWithoutValue(ValueError):
    """A mask came back for a setting that has no stored value."""


class MaskStale(ValueError):
    """A mask came back for a value no longer stored: changed since it was opened."""


class MaskMoved(ValueError):
    """A mask came back at another place than the one it was shown at: moved or copied."""


class ChannelsTooLarge(ValueError):
    """The settings to store, hidden values restored, are past ``MAX_STORED_BYTES``."""


class SealedText(ValueError):
    """A request sent text that starts like a sealed value (:func:`holds_sealed_text`)."""


#: What notification settings may take, as each schema measures what is sent.
MAX_STORED_BYTES = 64 * 1024


def _hidden_key(key: object) -> bool:
    if not isinstance(key, str):
        return False
    norm = _norm_key(key)
    # A channel's own keys too: a routing, integration or service key posts as the rule.
    keyed = norm == "key" or (norm.endswith("_key") and norm != "public_key")
    return _key_is_sensitive(key) or norm in _ADDRESS_KEYS or norm.endswith("_url") or keyed


def _tag(value: Any, path: tuple[Any, ...], context: str) -> str:
    from app.core.config import settings

    key = hmac.new(
        settings.SECRET_KEY.encode(), b"freesdn notification channel mask", hashlib.sha256
    ).digest()
    body = json.dumps(
        [context, list(path), value], sort_keys=True, separators=(",", ":"), default=str
    )
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()[:12]


def mask_of(value: Any, *, path: tuple[Any, ...] = (), context: str = "") -> str:
    """The mask a reader sees for the hidden ``value`` at ``path`` in the settings of
    the record ``context`` (its id)."""
    return f"***REDACTED:{_tag(value, path, context)}***"


def is_mask(value: Any) -> bool:
    """Whether ``value`` is a mask (tagged, or the untagged ``MASK``)."""
    return isinstance(value, str) and _MASK_FORM.fullmatch(value) is not None


def _is_header_key(key: object) -> bool:
    return isinstance(key, str) and _norm_key(key) in _HEADER_KEYS


def _hides(value: Any, *, hidden: bool) -> bool:
    if value is None or isinstance(value, bool) or value == "":
        return False
    if hidden:
        return True
    return isinstance(value, str) and (
        is_sealed(value)
        or bool(_HOLDS_URL.search(value))
        or may_hold_credential(value, _key_is_sensitive)
    )


def mask_channels(
    value: Any,
    *,
    context: str = "",
    hidden: bool = False,
    depth: int = 0,
    path: tuple[Any, ...] = (),
) -> Any:
    """``value`` with every secret setting replaced by its mask (a new structure: the
    stored one is not changed); ``context`` names the record (its id). Past
    ``_MAX_DEPTH`` a container is hidden whole."""
    if isinstance(value, (dict, list)) and depth >= _MAX_DEPTH:
        return mask_of(value, path=path, context=context) if value else value
    if isinstance(value, dict):
        return {
            k: mask_channels(
                v,
                context=context,
                hidden=hidden or _hidden_key(k),
                depth=depth + 1,
                path=(*path, k),
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            mask_channels(item, context=context, hidden=hidden, depth=depth + 1, path=(*path, i))
            for i, item in enumerate(value)
        ]
    return mask_of(value, path=path, context=context) if _hides(value, hidden=hidden) else value


def holds_mask(value: Any, *, depth: int = 0) -> bool:
    """Whether a mask appears anywhere in ``value``. Past ``_MAX_DEPTH`` a container is
    not walked: any mask written anywhere in it counts."""
    if is_mask(value):
        return True
    if isinstance(value, (dict, list)):
        if depth >= _MAX_DEPTH:
            return _MASK_MARK in json.dumps(value, default=str)
        items = value.values() if isinstance(value, dict) else value
        return any(holds_mask(v, depth=depth + 1) for v in items)
    return False


HIDDEN_SETTING_UNKNOWN = (
    "A hidden notification setting was sent back with nothing stored behind it: type its value"
)
HIDDEN_SETTING_CHANGED = (
    "A hidden notification setting was changed since this was opened: reload it and save again"
)
HIDDEN_SETTING_MOVED = (
    "A hidden notification setting was sent back at another place than it was shown "
    "(moved, copied, or after a removed target): type its value there"
)
CHANNELS_TOO_LARGE = f"notification_channels exceeds {MAX_STORED_BYTES} bytes"
SEALED_TEXT_REFUSED = (
    'A setting cannot begin with "fernet:", the prefix FreeSDN gives a stored secret. '
    "Type the value itself."
)

_ABSENT = object()


def channels_to_store(
    incoming: Any, stored: Any, *, context: str = "", path: tuple[Any, ...] = ()
) -> Any:
    """What an edit of the record ``context`` stores for ``incoming``: each mask
    replaced by the stored value it hides. ``stored`` is ``None`` for a record being
    created, where any mask is refused. ``path`` is where in the record the reply showed
    these settings (:func:`mask_channels`). Raises ``SealedText``, ``MaskWithoutValue``,
    ``MaskMoved``, ``MaskStale`` or ``ChannelsTooLarge``."""
    if holds_sealed_text(incoming):
        raise SealedText
    if stored is None:
        if holds_mask(incoming):
            raise MaskWithoutValue
        result = incoming
    else:
        result = restore_masked(incoming, stored, context=context, path=path)
    if len(json.dumps(result, default=str).encode("utf-8")) > MAX_STORED_BYTES:
        raise ChannelsTooLarge
    return result


async def stored_channels_held(db: Any, model: Any, row_id: Any) -> Any:
    """A record's stored ``notification_channels`` as committed now, its row held until
    the edit commits. An edit compared the masks it sent with the copy its request had
    read: two editors that overlapped both passed, and the second put back the hidden
    value the first had replaced. Read under the row lock, the second waits for the
    first and its masks are checked against what that one stored (409; S9b)."""
    from sqlalchemy import select

    statement = select(model.notification_channels).where(model.id == row_id).with_for_update()
    return (await db.execute(statement)).scalar_one_or_none()


def channels_for_storage(incoming: Any, stored: Any, *, context: str = "") -> Any:
    """``channels_to_store`` for an API write, as it is stored: the untagged mask, a mask
    sent back at another place, or settings past the size limit answer 422; a mask of a
    value no longer stored answers 409. Nothing is stored then.

    ``stored`` is the record's value as read, sealed or not: it is opened first, so a
    mask sent back is compared with that of the value as written, the one its reader was
    shown. Each hidden value of what is returned is sealed (:func:`seal_channels`), so a
    database dump or backup does not carry it (R22)."""
    from fastapi import HTTPException

    try:
        kept = channels_to_store(
            incoming, None if stored is None else open_channels(stored), context=context
        )
    except MaskWithoutValue:
        raise HTTPException(status_code=422, detail=HIDDEN_SETTING_UNKNOWN) from None
    except MaskMoved:
        raise HTTPException(status_code=422, detail=HIDDEN_SETTING_MOVED) from None
    except MaskStale:
        raise HTTPException(status_code=409, detail=HIDDEN_SETTING_CHANGED) from None
    except ChannelsTooLarge:
        raise HTTPException(status_code=422, detail=CHANNELS_TOO_LARGE) from None
    except SealedText:
        raise HTTPException(status_code=422, detail=SEALED_TEXT_REFUSED) from None
    return seal_channels(kept)


def _shown_masks(stored: Any, shown: Any, found: set[str]) -> None:
    """Every mask a reader is shown for ``stored`` (``shown`` is ``mask_channels(stored)``,
    walked alongside)."""
    if is_mask(shown) and not is_mask(stored):
        found.add(shown)
    elif isinstance(stored, dict) and isinstance(shown, dict):
        for key, value in stored.items():
            _shown_masks(value, shown.get(key), found)
    elif isinstance(stored, list) and isinstance(shown, list):
        for value, seen in zip(stored, shown, strict=False):
            _shown_masks(value, seen, found)


def restore_masked(
    incoming: Any, stored: Any, *, context: str = "", path: tuple[Any, ...] = ()
) -> Any:
    """``incoming`` with each mask replaced by the stored value it hides, at the very
    place the reader was shown it: the mask there now is the one sent back. ``path`` is
    where in the record the reply showed these settings (:func:`mask_channels`). Raises
    ``MaskWithoutValue`` for the untagged mask, ``MaskMoved`` for a mask shown at
    another place (moved, copied, after a removed target), ``MaskStale`` for a mask
    shown nowhere now."""
    shown = mask_channels(stored, context=context, path=path) if stored is not None else None
    masks: set[str] = set()
    _shown_masks(stored, shown, masks)
    return _restored(incoming, stored, shown, masks, depth=0)


def _restored(incoming: Any, stored: Any, shown: Any, masks: set[str], *, depth: int) -> Any:
    if is_mask(incoming):
        if incoming == MASK:
            raise MaskWithoutValue
        if stored is not _ABSENT and not is_mask(stored) and incoming == shown:
            return stored
        raise MaskMoved if incoming in masks else MaskStale
    if depth >= _MAX_DEPTH:
        if holds_mask(incoming):
            raise MaskWithoutValue
        return incoming
    if isinstance(incoming, dict):
        held = stored if isinstance(stored, dict) else {}
        seen = shown if isinstance(shown, dict) else {}
        return {
            k: _restored(v, held.get(k, _ABSENT), seen.get(k), masks, depth=depth + 1)
            for k, v in incoming.items()
        }
    if isinstance(incoming, list):
        held_list = stored if isinstance(stored, list) else []
        seen_list = shown if isinstance(shown, list) else []
        return [
            _restored(
                v,
                held_list[i] if i < len(held_list) else _ABSENT,
                seen_list[i] if i < len(seen_list) else None,
                masks,
                depth=depth + 1,
            )
            for i, v in enumerate(incoming)
        ]
    return incoming


#: What a sealed value starts with: the field key's seal (``encrypt_field``).
SEALED_PREFIX = "fernet:"


def is_sealed(value: Any) -> bool:
    """Whether ``value`` is stored sealed (or is text typed with the seal's prefix)."""
    return isinstance(value, str) and value.startswith(SEALED_PREFIX)


def holds_sealed_text(value: Any, *, depth: int = 0) -> bool:
    """Whether text that starts like a sealed value appears anywhere in ``value``, as a
    request sent it. Such text was stored as it was (:func:`seal_value` keeps a sealed
    value) and opened with the field key on every read and every send: a secret sealed
    elsewhere with that key and copied from a database dump (an MFA seed, a bind
    password) came back in plain text in the reply, or went out in a webhook header to
    an address the sender chose (12-19 review). A reply never shows sealed text, so no
    editor sends it back. Past ``_MAX_DEPTH`` a container is not walked: the prefix
    written anywhere in it counts."""
    if is_sealed(value):
        return True
    if isinstance(value, (dict, list)):
        if depth >= _MAX_DEPTH:
            return SEALED_PREFIX in json.dumps(value, default=str)
        items = value.values() if isinstance(value, dict) else value
        return any(holds_sealed_text(v, depth=depth + 1) for v in items)
    return False


def seal_value(value: Any) -> Any:
    """``value`` as it is stored: sealed with the field key (``encrypt_field``), as JSON,
    so a number or a list opens as it was. Empty values, ``true``/``false`` and a value
    already sealed (or text typed with the seal's prefix) are kept as they are."""
    if value is None or value == "" or isinstance(value, bool) or is_sealed(value):
        return value
    from app.core.security_utils import encrypt_field

    return encrypt_field(json.dumps(value, separators=(",", ":"), default=str))


def open_value(value: Any) -> Any:
    """A stored value as it was written: a sealed one opened. Plain text (stored before
    values were sealed) is read as it is, and so is a value this key cannot open
    (another key's, or text typed with the seal's prefix): sent as it is, and shown
    only masked. The same for one that opens to no JSON: :func:`seal_value` did not write
    it. It is another secret of this server (an MFA seed, a bind password) that somebody
    copied out of the database into a setting before such text was refused (E1549)."""
    if not is_sealed(value):
        return value
    from app.core.security_utils import decrypt_field

    try:
        text = decrypt_field(value)
        return json.loads(text)
    except Exception:  # noqa: BLE001 - an unreadable value is kept, never echoed
        return value


def seal_channels(value: Any, *, hidden: bool = False, depth: int = 0) -> Any:
    """Notification settings as they are stored: each value a reader is shown masked
    (:func:`mask_channels`) sealed with :func:`seal_value`, the rest as it is. Past
    ``_MAX_DEPTH`` a container is sealed whole, as it is masked whole."""
    if isinstance(value, (dict, list)) and depth >= _MAX_DEPTH:
        return seal_value(value) if value else value
    if isinstance(value, dict):
        return {
            k: seal_channels(v, hidden=hidden or _hidden_key(k), depth=depth + 1)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [seal_channels(item, hidden=hidden, depth=depth + 1) for item in value]
    return seal_value(value) if _hides(value, hidden=hidden) else value


def open_channels(value: Any, *, depth: int = 0) -> Any:
    """Stored notification settings as they were written: each sealed value opened
    (:func:`open_value`), a new structure. Plain settings are read as they are."""
    if isinstance(value, str):
        return open_value(value)
    if isinstance(value, dict) and depth < _MAX_DEPTH:
        return {k: open_channels(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, list) and depth < _MAX_DEPTH:
        return [open_channels(item, depth=depth + 1) for item in value]
    return value


__all__ = [
    "CHANNELS_TOO_LARGE",
    "HIDDEN_SETTING_CHANGED",
    "HIDDEN_SETTING_MOVED",
    "HIDDEN_SETTING_UNKNOWN",
    "MASK",
    "MAX_STORED_BYTES",
    "SEALED_PREFIX",
    "SEALED_TEXT_REFUSED",
    "ChannelsTooLarge",
    "MaskMoved",
    "MaskStale",
    "MaskWithoutValue",
    "SealedText",
    "channels_for_storage",
    "channels_to_store",
    "holds_mask",
    "holds_sealed_text",
    "is_mask",
    "is_sealed",
    "mask_channels",
    "mask_of",
    "open_channels",
    "open_value",
    "restore_masked",
    "seal_channels",
    "seal_value",
]
