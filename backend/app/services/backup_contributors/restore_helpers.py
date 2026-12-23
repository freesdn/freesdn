# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Shared restore primitives for module contributors.

VoIP / Cameras / Firewall contributors all need the same insert-or-
update loop with tenant guards, FK-orphan guards, nullable-FK nulling,
and blocked-field stripping. This module factors that into one
``restore_records`` function so the per-module contributors stay small
and the tenant-isolation invariants live in exactly one place.

Guard model:

  - ``RejectGuard(field, valid, reason)`` — if the record's ``field``
    value is NOT in ``valid``, the record is REJECTED (skipped + a
    warning). Two reasons:
      * ``"cross-tenant"`` — the field references a resource outside
        the caller's org (e.g. a site_id / organization_id not in the
        org). This is the tenant-isolation boundary.
      * ``"orphan"`` — the field references a parent that wasn't
        restored (e.g. an extension whose pbx_id has no matching PBX).

  - ``NullableFK(field, valid)`` — if the record's ``field`` value is
    present but NOT in ``valid``, the field is set to None rather than
    rejecting the whole record (e.g. extension.user_id pointing at a
    user not in this org → null it, keep the extension).

  - ``force_org`` — when set, ``organization_id`` is forced to this
    value on every insert (defense-in-depth for models with a direct
    org column; mirrors the Core contributor's H4 invariant).

Returns the set of successfully-restored ids so a child table can
validate its FK against the parents restored in the same pass.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from itertools import takewhile
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from sqlalchemy import Uuid, inspect
from sqlalchemy.orm import Mapper

from app.core.config import settings
from app.core.crypto import decrypt_credential, decrypt_dict, is_encrypted
from app.core.device_slot import normalize_host
from app.core.url_secrets import reply_text
from app.models.core import (
    CONTROLLER_REACH_COLUMNS,
    CONTROLLER_REACH_CONFIG_KEYS,
    CONTROLLER_SECRET_CONFIG_KEYS,
)

from .left_out_secrets import keep_left_out
from .vault_settings import (
    MAX_NAMED,
    VAULT_LEFT_OUT,
    left_out_of_restore,
    listed,
    record_name,
    sealed_values,
)

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from .protocol import RestoreResult


# Always stripped — identity + soft-delete bookkeeping must never be
# overwritten by a restore (the id is preserved separately so child FKs
# resolve; timestamps are managed by the DB / mixins).
_BASE_BLOCKED = frozenset({"created_at", "updated_at", "deleted_at"})


@dataclass
class RejectGuard:
    field: str
    valid: set[str]
    reason: str  # "cross-tenant" | "orphan"


@dataclass
class NullableFK:
    field: str
    valid: set[str]


def controller_serves_site(home_site: Any, config: Any, site: Any) -> bool:
    """Whether a device in ``site`` may belong to this controller.

    A controller's devices are in its own site, or in one its ``site_mappings`` name:
    discovery puts each upstream site's devices in the FreeSDN site it is mapped to.
    """
    if str(home_site) == str(site):
        return True
    mappings = config.get("site_mappings") if isinstance(config, dict) else None
    return isinstance(mappings, dict) and str(site) in {
        str(target).lower() for target in mappings.values()
    }


@dataclass
class StoredLogin:
    """One login of a row that exists, which a backup restored over it does not have.

    ``secrets`` hold it, and ``goes_with`` is what it was entered for: address, port, TLS
    setting, type and user name. They stay together as they are now (E526): an older
    snapshot, or an edited one, names another address, and the next poll sent the login
    there. A name is a column, a key of a JSON column at any depth ("settings.web_username"),
    or as a secret a JSON column whole: whatever was left out of it.
    """

    goes_with: tuple[str, ...]
    secrets: tuple[str, ...]


#: A controller's login, in each of its forms, and all that says where it is sent.
CONTROLLER_LOGIN = StoredLogin(
    (
        *(column for column in CONTROLLER_REACH_COLUMNS if column != "site_id"),
        *(
            f"config.{key}"
            for key in CONTROLLER_REACH_CONFIG_KEYS
            if key not in CONTROLLER_SECRET_CONFIG_KEYS
        ),
    ),
    tuple(f"config.{key}" for key in CONTROLLER_SECRET_CONFIG_KEYS),
)

#: The side field of a record in the snapshot taken before a restore, and in no other
#: backup: a keyed hash of each of its logins (``login_fingerprint``).
LOGIN_FINGERPRINTS = "login_fingerprints"

#: Columns that hold a host, which has more than one spelling.
_HOSTS = ("ip_address", "host", "remote_address", "remote_ip")
_PORTS = {"http": 80, "https": 443, "rtsp": 554}


def _spelled(name: str, value: Any) -> Any:
    if isinstance(value, dict):
        return value
    text = "" if value is None else str(value).strip()
    if "://" in text:
        try:
            url = urlsplit(text)
            port = url.port or _PORTS.get(url.scheme)
        except ValueError:
            return text
        return url.scheme, normalize_host(url.hostname), port, url.path.rstrip("/"), url.query
    if name in _HOSTS:
        return normalize_host(text)
    return text.lower() if name == "vendor" else text


def _settings(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _at(value: Any, keys: Sequence[str]) -> Any:
    for key in keys:
        value = _settings(value).get(key)
    return value


def _with(blob: Any, keys: Sequence[str], stored: Any) -> dict[str, Any]:
    """``blob`` with what ``stored`` has at ``keys``: its value, or nothing."""
    key, *rest = keys
    blob, stored = _settings(blob), _settings(stored)
    if rest:
        part = _with(blob.get(key), rest, stored.get(key))
        return {**blob, key: part} if part or key in blob else blob
    without = {k: v for k, v in blob.items() if k != key}
    return {**without, key: stored[key]} if key in stored else without


def dropping(names: Collection[str]) -> Callable[[Any], Any]:
    """The redaction that takes these keys out of a JSON value, at any depth."""

    def redact(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: redact(v) for k, v in value.items() if k not in names}
        return [redact(v) for v in value] if isinstance(value, list) else value

    return redact


def _taken_out(value: Any, redact: Callable[[Any], Any]) -> Any:
    """What ``redact`` takes out of ``value``."""
    rest = redact(value)
    if rest == value:
        return None
    if isinstance(value, dict) and isinstance(rest, dict):
        return {
            k: _taken_out(v, redact) if k in rest else v
            for k, v in value.items()
            if k not in rest or rest[k] != v
        }
    if isinstance(value, str) and isinstance(rest, str):
        return urlsplit(value).netloc.rpartition("@")[0]  # typed into an address
    return value


def _with_typed_login(address: str, stored: str) -> str:
    """``address`` with the login that is typed into ``stored``."""
    url, login = urlsplit(address), urlsplit(stored).netloc.rpartition("@")[0]
    return urlunsplit(url._replace(netloc=f"{login}@{url.netloc}"))


def _opened(value: Any) -> Any:
    """``value`` with every sealed string in it opened. ValueError if one does not open."""
    if isinstance(value, dict):
        if "_encrypted" in value:
            return decrypt_dict(value)
        return {k: _opened(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_opened(v) for v in value]
    return decrypt_credential(value) if isinstance(value, str) and is_encrypted(value) else value


def _opens(value: Any) -> bool:
    """Whether there is anything in ``value`` that is not sealed under a key that this
    installation no longer has."""
    if isinstance(value, (dict, list)):
        return any(map(_opens, value.values() if isinstance(value, dict) else value))
    try:
        return bool(_opened(value))
    except ValueError:
        return False


def login_fingerprint(
    row: Any,
    login: StoredLogin,
    redacted: Mapping[str, Callable[[Any], Any]],
    snapshot: Mapping[str, Any] | None = None,
) -> str | None:
    """A keyed hash of one login of ``row`` and of what it goes with. None if the row does
    not have it, or a secret of it does not open here.

    The snapshot taken before a restore has it, so that the undo can tell that a login is
    still the one of that time. Then the address goes back too: it is the address that this
    login had. ``snapshot`` has what the login goes with as the undo will write it; the row
    has the rest.
    """
    written = snapshot or {}

    def goes_with(name: str) -> Any:
        column, *keys = name.split(".")
        redact = redacted.get(column, lambda value: value)
        stored = getattr(row, column)
        now = _at(redact(stored), keys)
        if now is None and (left_out := _at(stored, keys)) is not None:
            now = left_out  # in no snapshot, so it stays as it is
        elif column in written:
            now = _at(redact(written[column]), keys)
        return _spelled(name.rpartition(".")[2], now)

    def secret(name: str) -> Any:
        column, *keys = name.split(".")
        stored = getattr(row, column)
        whole = not keys and column in redacted
        return _opened(_taken_out(stored, redacted[column]) if whole else _at(stored, keys)) or None

    # Also what is left out of a column it goes with: a login typed into an address.
    typed = [name for name in login.goes_with if name in redacted]
    try:
        secrets = [secret(name) for name in (*login.secrets, *typed)]
    except ValueError:
        return None
    if not any(secrets):
        return None
    address = [goes_with(name) for name in login.goes_with]
    said = [type(row).__name__, str(row.id), login.goes_with, address, login.secrets, secrets]
    key = hmac.new(settings.SECRET_KEY.encode(), b"freesdn login fingerprint", hashlib.sha256)
    body = json.dumps(said, sort_keys=True, default=str).encode()
    return hmac.new(key.digest(), body, hashlib.sha256).hexdigest()


def add_login_fingerprints(
    records: Sequence[dict[str, Any]],
    rows: Sequence[Any],
    logins: Sequence[StoredLogin],
    redacted: Mapping[str, Callable[[Any], Any]] | None = None,
) -> None:
    """Add its fingerprints to each record of ``rows``, for the snapshot before a restore."""
    for record, row in zip(records, rows, strict=True):
        found = [login_fingerprint(row, login, redacted or {}) for login in logins]
        if prints := [one for one in found if one]:
            record[LOGIN_FINGERPRINTS] = prints


def _with_own_secrets(blob: Any, stored: Any) -> Any:
    """``blob`` with the sealed values of ``stored`` in place of its own."""
    names = {
        [step for step in path if isinstance(step, str)][-1]
        for value in (blob, stored)
        for path, _ in sealed_values(value)
    }
    redact = dropping(names)
    return keep_left_out(stored, redact(blob), redact)


def _as_marked(
    clean: dict[str, Any], marks: Any
) -> tuple[dict[str, Any], dict[str, Callable[[Any], Any]]]:
    """What a vault could not open and says so (``VAULT_LEFT_OUT``), as if it was redacted.

    A column is absent already. In a JSON column the name of the value counts. An entry of a
    list has none, so there the whole list stays as it is here.
    """
    names: dict[str, set[str]] = {}
    for column, *steps in marks if isinstance(marks, list) else ():
        if column not in clean:
            continue
        named = [step for step in steps if isinstance(step, str)]
        if not named:
            clean = {k: v for k, v in clean.items() if k != column}
            continue
        if named[-1] != steps[-1]:
            clean = {**clean, column: dropping({named[-1]})(clean[column])}
        names.setdefault(column, set()).add(named[-1])
    return clean, {column: dropping(found) for column, found in names.items()}


def _marked_places(marks: Any) -> set[str]:
    """The names of what a vault marks as left out, as ``StoredLogin`` has them."""
    return {
        ".".join([column, *takewhile(lambda step: isinstance(step, str), steps)])
        for column, *steps in (marks if isinstance(marks, list) else ())
    }


def _is_marked(login: StoredLogin, places: Collection[str]) -> bool:
    return any(
        place == secret or place.startswith(f"{secret}.")
        for secret in login.secrets
        for place in places
    )


def _unnamed_logins(logins: Sequence[StoredLogin], places: Collection[str]) -> list[StoredLogin]:
    """A login of its own for a value that a vault marks inside a JSON column and none of
    ``logins`` names. Nothing says where it is sent, so all of the row's address stays."""
    address = tuple(name for login in logins for name in login.goes_with)
    return [
        StoredLogin(address, (place,))
        for place in sorted(places)
        if "." in place and not any(_is_marked(login, (place,)) for login in logins)
    ]


def _was_not_set(written: Any, keys: Sequence[str]) -> bool:
    """Redaction keeps an emptied part. So a snapshot without the part that a secret is in says
    that it was not set then."""
    return bool(keys[1:]) and _at(written, keys[:-1]) is None


def _is_here(existing: Any, secret: str) -> bool:
    """One that does not open is no login to keep: it would keep out the good one."""
    column, *keys = secret.split(".")
    value = _at(getattr(existing, column), keys)
    if isinstance(value, (dict, list)):
        return any(_opens(sealed) for _, sealed in sealed_values(value))
    return _opens(value)


def keeps_a_login(
    existing: Any,
    record: Mapping[str, Any],
    logins: Sequence[StoredLogin],
    redacted: Mapping[str, Callable[[Any], Any]],
    include_secrets: bool,
) -> bool:
    """Whether a restore of ``record`` leaves one of these logins of ``existing`` as it is now.
    ``record`` is what the restore will write, empty for a row that it does not write."""
    places = _marked_places(record.get(VAULT_LEFT_OUT))
    fingerprints = record.get(LOGIN_FINGERPRINTS) or ()

    def goes(secret: str) -> bool:
        column, *keys = secret.split(".")
        return not include_secrets and column in record and _was_not_set(record[column], keys)

    def stays(login: StoredLogin) -> bool:
        here = [one for one in login.secrets if _is_here(existing, one) and not goes(one)]
        if not here:
            return False
        if include_secrets:
            without = any(secret.partition(".")[0] not in record for secret in here)
            return without or _is_marked(login, places)
        return login_fingerprint(existing, login, redacted, record) not in fingerprints

    return any(stays(login) for login in logins)


def with_kept_logins(
    existing: Any,
    clean: dict[str, Any],
    logins: Sequence[StoredLogin],
    redacted: Mapping[str, Callable[[Any], Any]],
    marks: Any = None,
    fingerprints: Any = None,
    used_elsewhere: Sequence[str] = (),
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """What to write over ``existing``: the backup's values, with each login it left out and
    what goes with that as they are now. What the backup has instead there, by name. And
    whether a login stays that a vault marks.

    A snapshot leaves out what ``redacted`` takes out and the secret columns. A vault leaves
    out only its ``marks``: a key it does not have was not set then, so it wins whole. The
    snapshot taken before a restore has ``fingerprints``: a login that is still the same goes
    back to the address it had. ``used_elsewhere`` is an address here that a login of another
    row is sent to, and that one stays.
    """
    clean, parts = _as_marked(clean, marks)
    # One set of names serves several models.
    parts.update({key: redact for key, redact in redacted.items() if hasattr(existing, key)})
    kept = {
        key: keep_left_out(getattr(existing, key), clean[key], redact)
        for key, redact in parts.items()
        if key in clean
    }
    # The login typed into an address goes back with it, if all of the login is the same.
    for login in logins if fingerprints else ():
        if login_fingerprint(existing, login, redacted, clean) in fingerprints:
            for name in kept.keys() & set(login.goes_with):
                if isinstance(clean[name], str) and kept[name] != clean[name]:
                    kept[name] = _with_typed_login(clean[name], kept[name])
    # An address with a login typed into it that is another one in the snapshot.
    another = {
        key: clean[key]
        for key, value in kept.items()
        if parts[key](value) != parts[key](clean[key])
    }
    values = clean | kept

    def left_out(secret: str) -> bool:
        column, *keys = secret.split(".")
        stored = getattr(existing, column)
        if column not in clean:
            return bool(_at(stored, keys))
        if column not in parts:
            return False
        if keys:
            if _was_not_set(clean[column], keys):
                return False
            now, then = _at(stored, keys), _at(clean[column], keys)
            return bool(now) and then is None and _at(parts[column](stored), keys) is None
        return bool(kept[column] != clean[column])

    places = _marked_places(marks)

    def opens(secret: str) -> bool:
        column, *keys = secret.split(".")
        stored = getattr(existing, column)
        whole = not keys and column in parts
        return _opens(_taken_out(stored, parts[column]) if whole else _at(stored, keys))

    def stays(login: StoredLogin) -> bool:
        # One that a vault marks and that does not open here either is lost on both sides.
        if any(left_out(secret) and (not marks or opens(secret)) for secret in login.secrets):
            same = login_fingerprint(existing, login, redacted, clean) if fingerprints else None
            return same is None or same not in fingerprints
        # One secret of it is lost: the others in the vault are no use without that one, and
        # those that are here would be gone.
        return _is_marked(login, places) and any(
            _is_here(existing, secret) for secret in login.secrets
        )

    def keep(login: StoredLogin) -> None:
        for name in (*login.goes_with, *login.secrets):
            column, *keys = name.split(".")
            if column not in clean:
                continue
            stored = getattr(existing, column)
            if name in login.goes_with:
                now = parts[column](stored) if column in parts else stored
                last, then = name.rpartition(".")[2], _at(clean[column], keys)
                if _spelled(last, _at(now, keys)) != _spelled(last, then):
                    another[name] = then
            if keys and column in values:
                values[column] = _with(values[column], keys, stored)
            elif name in login.goes_with or not isinstance(values.get(column), dict):
                values.pop(column, None)
            else:
                values[column] = _with_own_secrets(values[column], stored)

    unnamed = [login for login in _unnamed_logins(logins, places) if left_out(login.secrets[0])]
    waiting = [*logins, *unnamed]
    marked_stays = False
    keep(StoredLogin(tuple(used_elsewhere), ()))
    # A login that keeps another address than the backup's keeps it for every login that is
    # sent there: the backup's password would go to today's address.
    while staying := [
        login for login in waiting if stays(login) or not another.keys().isdisjoint(login.goes_with)
    ]:
        waiting = [login for login in waiting if login not in staying]
        for login in staying:
            keep(login)
            marked_stays = marked_stays or _is_marked(login, places)
    return values, another, marked_stays


#: How the report calls a part of the address in the backup. Of the others (a type, a TLS
#: setting, the recorder) it says only that they are not the same.
_SAID = {
    **dict.fromkeys(("ip_address", "host", "remote_address", "server"), "address"),
    **dict.fromkeys(("endpoint", "remote_ip"), "address"),
    **dict.fromkeys(("netbird_management_url", "api_url"), "address"),
    **dict.fromkeys(("port", "api_port"), "port"),
    "web_port": "web port",
    "outbound_proxy": "proxy",
    **dict.fromkeys(("rtsp_main_stream", "rtsp_sub_stream", "snapshot_url"), "stream address"),
    **dict.fromkeys(("username", "web_username", "api_username"), "user name"),
    **dict.fromkeys(("ami_username", "ari_username", "token_id", "client_id"), "user name"),
}


def another_address(another: Mapping[str, Any]) -> str:
    """What the file has instead of the address that a record kept, in words."""
    said: dict[str, str] = {}
    for name, value in another.items():
        label = _SAID.get(name.rpartition(".")[2])
        if label and value not in (None, ""):
            # Judged whole: a cut one no longer shows that there is a password in it.
            said.setdefault(label, reply_text(str(value))[:100])
    parts = ", ".join(f"{label} {value}" for label, value in said.items())
    return parts or "other connection settings"


def kept_login_note(
    resource: str,
    record: dict[str, Any],
    another: Mapping[str, Any],
    used_by: Sequence[str] = (),
) -> str:
    """For the restore report: this record kept its login, and what the backup has instead.
    ``used_by`` are the phones it was kept for.

    A reply hides a text with a word like "password" before a colon, and a name or an address
    may have a colon, so they come first.
    """
    why = (
        f"but phones that keep their login use the present one ({listed(list(used_by))}). To "
        "use that, change it on its page, and then each phone's own password."
        if used_by
        else "but not the password. To use that, change it on its page with the password."
    )
    return (
        f"{resource} {record.get('id')}: kept its present address and login. The backup has "
        f"{another_address(another)} for {record_name(record)}, {why}"
    )


def kept_login_notes(resource: str, notes: Sequence[str]) -> list[str]:
    """The first 20 of these notes, then how many more records it is."""
    more = len(notes) - MAX_NAMED
    rest = f"{resource}: and {more} more kept their present address and login."
    return [*notes[:MAX_NAMED], *([rest] if more > 0 else [])]


def _reject_warning(resource: str, pk: Any, guard: RejectGuard, value: Any) -> str:
    if guard.reason == "cross-tenant":
        return f"{resource} {pk}: {guard.field} not in this organization — rejected (cross-tenant)."
    # orphan
    return (
        f"{resource} {pk}: {guard.field} {value} not found among restored "
        f"parents — skipped (orphan)."
    )


async def restore_records(
    session: AsyncSession,
    *,
    model_cls: type,
    records: list[dict[str, Any]],
    result: RestoreResult,
    resource: str,
    dry_run: bool,
    overwrite: bool,
    force_org: UUID | None = None,
    reject_guards: list[RejectGuard] | None = None,
    nullable_fks: list[NullableFK] | None = None,
    blocked_fields: set[str] | None = None,
    preserve_id: bool = True,
    redacted: Mapping[str, Callable[[Any], Any]] | None = None,
    used_by: Mapping[str, Sequence[str]] | None = None,
    noted: Collection[str] = (),
    logins: Sequence[StoredLogin] = (),
    include_secrets: bool = False,
    used_elsewhere: Mapping[str, Sequence[str]] | None = None,
    port_of: Mapping[str, str] | None = None,
) -> set[str]:
    """Insert/update one resource's records into the DB.

    ``redacted`` names the JSON columns whose archived value went through a redaction, and
    that redaction: what it left out is kept on a row that exists (``keep_left_out``).
    ``used_by`` names, by the id of a row, the phones it keeps its address for. ``noted``
    are the rows that the caller itself says in the report that they kept or lack a login.
    ``logins`` are the row's own: one that is left out stays, with the address it is for. A
    row that does not exist comes back without a login. ``include_secrets`` says that the
    records are a vault's, which has the logins: only one that a record marks as left out
    (``VAULT_LEFT_OUT``, E614) stays. ``used_elsewhere`` names, by the id of a row, the
    address in it that a login of another row is sent to, where that login stays: it stays too.
    ``port_of`` names a port that older backups do not have, and the address it belongs to: at
    another address it goes back to its default.

    Mutates ``result`` in place (``result.created/updated/skipped[resource]``
    + ``result.warnings``). Returns the set of restored ids.
    """
    blocked = _BASE_BLOCKED | (blocked_fields or set())
    reject_guards = reject_guards or []
    nullable_fks = nullable_fks or []

    mapper: Mapper[Any] = inspect(model_cls)
    columns = {column.key: column for column in mapper.columns}
    uuid_fields = {
        key
        for key, column in columns.items()
        if isinstance(column.type, Uuid) and column.type.as_uuid
    }
    created = updated = skipped = 0
    restored_ids: set[str] = set()
    login_kept: list[str] = []
    login_missing: list[str] = []
    address_kept: list[str] = []
    default_port: dict[str, list[str]] = {}

    for archived in records:
        if not isinstance(archived, dict):
            skipped += 1
            result.status = "error"
            result.errors.append(f"{resource}: invalid archived record.")
            continue
        rec = dict(archived)
        try:
            for field in uuid_fields:
                value = rec.get(field)
                if value is not None and not isinstance(value, UUID):
                    if not isinstance(value, str):
                        raise ValueError("Invalid archived UUID")
                    rec[field] = UUID(value)
        except ValueError:
            skipped += 1
            result.status = "error"
            result.errors.append(f"{resource}: invalid archived identifier.")
            continue
        pk = rec.get("id")
        if not pk:
            skipped += 1
            continue

        if (
            force_org is not None
            and rec.get("organization_id") is not None
            and str(rec["organization_id"]) != str(force_org)
        ):
            skipped += 1
            result.warnings.append(
                f"{resource} {pk}: organization not in this organization — rejected (cross-tenant)."
            )
            continue

        # Reject guards (tenant + orphan).
        rejected = False
        for guard in reject_guards:
            if str(rec.get(guard.field)) not in guard.valid:
                skipped += 1
                result.warnings.append(
                    _reject_warning(resource, pk, guard, rec.get(guard.field)),
                )
                rejected = True
                break
        if rejected:
            continue

        # Build clean column set.
        clean = {k: v for k, v in rec.items() if k in columns and k not in blocked and k != "id"}

        # Nullable-FK validation: null dangling references.
        for nfk in nullable_fks:
            val = clean.get(nfk.field)
            if val is not None and str(val) not in nfk.valid:
                clean[nfk.field] = None

        # Force org on models with a direct organization_id column.
        if force_org is not None and "organization_id" in columns:
            clean["organization_id"] = force_org

        values = clean
        marks = rec.get(VAULT_LEFT_OUT) if include_secrets else None
        # The list this record is named in, if the backup lacks a secret of it.
        named = str(pk) in noted
        incomplete: list[str] | None = login_missing if marks and not named else None
        existing = await session.get(
            model_cls,
            pk,
            populate_existing=True,
            with_for_update=not dry_run,
        )
        if existing is not None:
            # Uploaded owner fields do not authorize replacing a row that is
            # currently owned elsewhere. Refresh its real owner before deciding.
            outside_scope = (
                force_org is not None
                and "organization_id" in columns
                and existing.organization_id != force_org
            ) or any(
                str(getattr(existing, guard.field, None)) not in guard.valid
                for guard in reject_guards
            )
            if not outside_scope and getattr(existing, "deleted_at", None) is not None:
                skipped += 1
                result.warnings.append(
                    f"{resource} {pk}: deleted on this system after the backup, and a "
                    f"restore does not bring a deleted record back (skipped)."
                )
                continue
            if outside_scope:
                skipped += 1
                result.warnings.append(
                    f"{resource} {pk}: existing record is outside the restore scope — rejected."
                )
                continue
            if overwrite:
                values, another, marked_stays = with_kept_logins(
                    existing,
                    clean,
                    logins,
                    redacted or {},
                    marks,
                    None if include_secrets else rec.get(LOGIN_FINGERPRINTS),
                    (used_elsewhere or {}).get(str(pk), ()),
                )
                if another and not named:
                    # Noted before the row is written, so that a dry run says it too.
                    phones = (used_by or {}).get(str(pk), ())
                    address_kept.append(kept_login_note(resource, rec, another, phones))
                    incomplete = None
                elif marked_stays and not named:
                    incomplete = login_kept
                for port, address in (port_of or {}).items():
                    if (
                        port not in rec
                        and address in values
                        and getattr(existing, port) is not None
                        and _spelled(address, values[address])
                        != _spelled(address, getattr(existing, address))
                    ):
                        values = {**values, port: None}
                        default_port.setdefault(port, []).append(record_name(rec))
            if not overwrite or dry_run:
                if overwrite and incomplete is not None:
                    incomplete.append(record_name(rec))
                skipped += 1
                restored_ids.add(str(pk))
                continue

        if dry_run:
            if incomplete is not None:
                incomplete.append(record_name(rec))
            created += 1
            restored_ids.add(str(pk))
            continue

        action = "update" if existing is not None else "insert"
        try:
            # A rejected row must not leave the session in failed-transaction
            # state. The dispatcher rolls back this contributor if errors remain.
            async with session.begin_nested():
                if existing is not None:
                    for key, value in values.items():
                        setattr(existing, key, value)
                else:
                    if preserve_id:
                        clean["id"] = pk
                    session.add(model_cls(**clean))
                await session.flush()
        except Exception as exc:  # noqa: BLE001
            if not session.is_active:
                raise
            skipped += 1
            message = f"{resource} {pk}: {action} failed ({type(exc).__name__})."
            result.warnings.append(message)
            result.status = "error"
            result.errors.append(message)
            continue
        if incomplete is not None:
            incomplete.append(record_name(rec))
        if existing is not None:
            updated += 1
        else:
            created += 1
        restored_ids.add(str(pk))

    result.warnings.extend(kept_login_notes(resource, address_kept))
    result.warnings.extend(
        f"{resource}: the backup has another address, but no {port.replace('_', ' ')}, for "
        f"{listed(names)}. So the default port is used there."
        for port, names in default_port.items()
    )
    if login_kept or login_missing:
        result.warnings.extend(left_out_of_restore(resource, login_kept, login_missing))
    result.created[resource] = created
    result.updated[resource] = updated
    result.skipped[resource] = skipped
    return restored_ids


__all__ = [
    "CONTROLLER_LOGIN",
    "LOGIN_FINGERPRINTS",
    "NullableFK",
    "RejectGuard",
    "StoredLogin",
    "add_login_fingerprints",
    "another_address",
    "controller_serves_site",
    "dropping",
    "keeps_a_login",
    "kept_login_note",
    "kept_login_notes",
    "login_fingerprint",
    "restore_records",
    "with_kept_logins",
]
