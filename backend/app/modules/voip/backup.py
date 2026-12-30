# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""VoIP backup contributor — PBX systems, extensions, ring groups,
config templates (NOT call logs / voicemail recordings).

This is the first MODULE-OWNED backup contributor (the Core one lives
centrally because it crosses module boundaries). It demonstrates the
full pattern module authors follow: a self-contained collect/restore
implementation registered via ``VoIPModule.get_backup_contributor()``.

Scope (the audit's "VoIP — PBX systems, extensions, ring groups,
voicemail config NOT recordings"):

  Included (portable configuration):
    - ``voip.pbx``             — PBX systems (secrets redacted)
    - ``voip.extensions``      — extensions incl. voicemail_enabled flag
    - ``voip.ring_groups``     — ring groups + membership
    - ``voip.config_templates`` — phone provisioning templates
    - ``voip.phones``          — managed phones; a vault carries their saved
                                  logins (a phone's login cannot be re-discovered)

  Excluded (transient / sensitive / instance-tied):
    - ``voip.call_logs``       — CDRs are operational telemetry, not config
    - ``voip.voicemail_messages`` — recordings, not config
    - PBX ``*_enc`` columns    — Fernet ciphertexts tied to this instance's
                                  SECRET_KEY; useless on restore elsewhere AND
                                  a credential-exfil risk in a portable archive
    - ``extensions.voicemail_pin`` — a credential
    - any secret-shaped key inside the ``settings`` JSONB blobs

Tenant scoping: PBX + ConfigTemplate carry ``site_id`` (→ core.sites →
organization_id). Extensions + RingGroups FK to ``pbx_id``. Every
collect query filters to the caller's org via the site join; every
restore verifies the target site / pbx belongs to the caller's org
before writing (mirrors the Core contributor's tenant-isolation
invariants).

Restore order (FK dependency): PBX first (needs a Site, restored by the
``core`` contributor via ``depends_on=("core",)``), THEN extensions +
ring groups (need a PBX), THEN config templates (need a Site), THEN phones
(need a Site; a PBX, extension, controller or template not restored is nulled).
"""

from __future__ import annotations

import time
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any
from uuid import UUID

from sqlalchemy import String, cast, or_, select

from app.adapters.grandstream.constants import (
    MAX_SIP_ACCOUNT,
    P_AUTH_PASSWORD,
    P_OUTBOUND_PROXY,
    P_SIP_SERVER,
    P_SIP_TRANSPORT,
    sip_account_p_values,
)
from app.core.url_host import url_host
from app.core.url_secrets import reply_text
from app.services.backup_contributors import (
    ContributorPayload,
    NullableFK,
    RejectGuard,
    RestoreResult,
    StoredLogin,
    restore_records,
)
from app.services.backup_contributors.restore_helpers import (
    LOGIN_FINGERPRINTS,
    add_login_fingerprints,
    dropping,
    keeps_a_login,
    login_fingerprint,
    with_kept_logins,
)
from app.services.backup_contributors.vault_settings import (
    VAULT_LEFT_OUT,
    VaultSecrets,
    listed,
    record_name,
    reseal_record_secrets,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Iterable, Mapping, Sequence

    from sqlalchemy.ext.asyncio import AsyncSession


# Secret-shaped keys stripped from every settings/feature JSONB blob
# before it enters the archive. Superset of the VoIP service's own
# ``_SENSITIVE_SETTINGS_KEYS`` / ``_GENERIC_SENSITIVE_CACHE_KEYS`` so a
# new secret key added to settings can't silently leak into a backup.
_SECRET_SETTINGS_KEYS = frozenset(
    {
        "api_password",
        "api_key",
        "ami_secret",
        "ami_password",
        "ari_password",
        "web_password",
        "sip_password",
        "sip_secret",
        "secret",
        "password",
        "passwd",
        "ha1",
        "md5secret",
        "auth_password",
        "admin_password",
        "xml_password",
        "pjsip_password",
        "pjsip_secret",
        "authpassword",
        "api_client_secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "private_key",
        # A trunk's "user:secret@host", in the copy an earlier sync kept (E1506)
        "register",
    }
)


def _redact(blob: Any, *, pvalues: bool = False) -> Any:
    """Recursively drop secret-shaped keys from a JSONB value.

    Lists are walked element-wise (PBX/template settings nest dicts in
    lists — e.g. ``admin_users``, ``line_key_settings``). Non-container
    values pass through. Keys are matched case-insensitively against
    ``_SECRET_SETTINGS_KEYS``; the value is DROPPED (not masked) so the
    archive carries no trace of the secret's length or presence.
    """
    if isinstance(blob, dict):
        # ``pvalues`` also drops the Grandstream password P-values (P2, P34,
        # ...) a template carries in raw_overrides, which no name in
        # _SECRET_SETTINGS_KEYS matches (found in review of 26.11.3). A vault
        # (include_secrets) keeps them, or its restore would lose them.
        from app.core.url_secrets import may_hold_credential
        from app.modules.voip.setting_secrets import is_secret_setting

        return {
            k: _redact(v, pvalues=pvalues)
            for k, v in blob.items()
            if k.lower() not in _SECRET_SETTINGS_KEYS
            and not (
                pvalues
                and (
                    is_secret_setting(k)  # P-value passwords, sippasswd, ...
                    # a server URL with a login in it (server_url, P237)
                    or (isinstance(v, str) and may_hold_credential(v, is_secret_setting))
                )
            )
        }
    if isinstance(blob, list):
        from app.core.url_secrets import may_hold_credential
        from app.modules.voip.setting_secrets import is_secret_setting

        return [
            _redact(v, pvalues=pvalues)
            for v in blob
            if not (pvalues and isinstance(v, str) and may_hold_credential(v, is_secret_setting))
        ]
    return blob


# PBX secret columns, each encrypted INDIVIDUALLY via encrypt_credential (models.py).
# Excluded from a config snapshot; for a vault they're decrypted into the
# passphrase-sealed payload and re-encrypted under the target key at restore.
_PBX_SECRET_ENC_FIELDS = (
    "sip_password_enc",
    "admin_password_enc",
    "xml_password_enc",
    "ami_secret_enc",
    "ari_password_enc",
    "web_password_enc",
    "api_client_secret_enc",
)


# A phone's own secret columns (encrypt_credential each), handled like the PBX ones.
_PHONE_SECRET_ENC_FIELDS = ("sip_password_enc", "admin_password_enc", "xml_password_enc")

# Template fields a vault keeps as stored (so encrypted values in them are opened too).
_TEMPLATE_FIELDS = (
    "sip_settings",
    "network_settings",
    "provisioning_settings",
    "feature_settings",
    "line_key_settings",
    "raw_overrides",
)

#: What each login was entered for: a snapshot leaves the login out, and restored over a row
#: that exists it changes neither (``StoredLogin``).
_PBX_ADDRESS = ("ip_address", "pbx_type", "tls_verify_disabled_acknowledged")
_PBX_LOGINS = (
    StoredLogin(
        (*_PBX_ADDRESS, "api_port", "settings.api_username"),
        (
            *("web_password_enc", "settings.web_password"),
            *("settings.api_password", "settings.api_key"),
        ),
    ),
    StoredLogin((*_PBX_ADDRESS, "api_port", "api_client_id"), ("api_client_secret_enc",)),
    StoredLogin(
        (*_PBX_ADDRESS, "settings.ami_username"),
        ("ami_secret_enc", "settings.ami_secret", "settings.ami_password"),
    ),
    StoredLogin(
        (*_PBX_ADDRESS, "settings.ari_username"), ("ari_password_enc", "settings.ari_password")
    ),
)
#: A phone's own page. Its address comes from DHCP and is often another one by now.
_PHONE_ADMIN_LOGIN = StoredLogin(
    (
        *("ip_address", "use_ssl", "acknowledge_plaintext", "vendor"),
        *("settings.web_username", "settings.username"),
    ),
    (
        *("admin_password_enc", "xml_password_enc"),
        *("settings.web_password", "settings.password"),
    ),
)

#: The P-values of each SIP account: as FreeSDN writes them, and in the other numbering, where
#: each account has a hundred more than the one before (its passwords: ``CREDENTIAL_PVALUES``).
_ACCOUNT_P_VALUES = (
    *(sip_account_p_values(n) for n in range(1, MAX_SIP_ACCOUNT + 1)),
    *(
        {key: f"P{100 * n + int(p[1:])}" for key, p in sip_account_p_values(1).items()}
        for n in (1, 2, *range(4, 17))
    ),
)


def _sip_logins(p_values: str, first: StoredLogin, *every: str) -> tuple[StoredLogin, ...]:
    """The SIP accounts in these P-values, each with the server it registers on. A P-value
    wins over what account 1 has in fields of its own, which is ``first``. ``every`` is what
    all of them go with."""
    logins: list[StoredLogin] = []
    for at in ({key: f"{p_values}.{p}" for key, p in of.items()} for of in _ACCOUNT_P_VALUES):
        also = StoredLogin((), ()) if logins else first
        logins.append(
            StoredLogin(
                (
                    *every,
                    *also.goes_with,
                    *(at[key] for key in ("server", "outbound_proxy", "user_id", "auth_id")),
                ),
                (*also.secrets, at["password"]),
            )
        )
    return tuple(logins)


_PHONE_SIP_LOGINS = _sip_logins(
    "settings.p_values",
    StoredLogin(
        ("pbx_id", "extension_id", f"settings.p_values.{P_SIP_TRANSPORT}"), ("sip_password_enc",)
    ),
    "config_template_id",  # it says the server where the phone does not
)
_PHONE_LOGINS = (_PHONE_ADMIN_LOGIN, *_PHONE_SIP_LOGINS)
#: An extension's own password is for its PBX.
_EXTENSION_LOGINS = (StoredLogin(("pbx_id",), ("settings",)),)
#: The accounts a template gives its phones.
_TEMPLATE_SIP_LOGINS = _sip_logins(
    "raw_overrides",
    StoredLogin(
        (
            *("sip_settings.server", "sip_settings.port", "sip_settings.transport"),
            *("sip_settings.outbound_proxy", f"raw_overrides.{P_SIP_TRANSPORT}"),
        ),
        ("sip_settings",),
    ),
)
#: The name in a template of the server of each account.
_TEMPLATE_SERVERS = tuple(f"raw_overrides.{at['server']}" for at in _ACCOUNT_P_VALUES)
#: The accounts by their place in ``_PHONE_SIP_LOGINS`` and ``_TEMPLATE_SIP_LOGINS``.
_ACCOUNTS = range(len(_PHONE_SIP_LOGINS))
#: The P-value that a phone gets a field of its template in.
_FIELD_P_VALUES = {
    "sip_settings.server": P_SIP_SERVER,
    "sip_settings.port": P_SIP_SERVER,
    "sip_settings.transport": P_SIP_TRANSPORT,
    "sip_settings.outbound_proxy": P_OUTBOUND_PROXY,
}


def _own_p_values(settings: Any) -> dict[str, Any]:
    found = settings.get("p_values") if isinstance(settings, dict) else None
    return found if isinstance(found, dict) else {}


def _each_print(
    row: Any, secrets: Iterable[str], redacted: Mapping[str, Callable[[Any], Any]]
) -> list[str | None]:
    """The fingerprint of each secret by itself: one of them that does not open here says
    nothing of the others."""
    return [login_fingerprint(row, StoredLogin((), (one,)), redacted) for one in secrets]


def _from_template(settings: Any, account: int) -> set[str]:
    """What a phone with these settings has from its template for this SIP account: the server
    and what goes with it. The phone's own P-values come first."""
    own = _own_p_values(settings)
    return {
        name
        for name in _TEMPLATE_SIP_LOGINS[account].goes_with
        if _FIELD_P_VALUES.get(name, name.rpartition(".")[2]) not in own
    }


def _spelled(address: Any) -> str:
    return str(address or "").strip().lower()


def _is_at(server: str, address: str) -> bool:
    """Whether a server, which may have a port, is the phone system at this address."""
    return bool(address) and (server == address or server.startswith(f"{url_host(address)}:"))


def _registers_at(settings: Any, template: Mapping[str, Any]) -> tuple[str, str]:
    """The server and the outbound proxy of the first account, as Provision writes them."""
    sip, raw = template.get("sip_settings"), template.get("raw_overrides")
    sip, raw = sip if isinstance(sip, dict) else {}, raw if isinstance(raw, dict) else {}
    server, port = sip.get("server"), str(sip.get("port") or 5060)
    if server and port != "5060":
        server = f"{url_host(str(server))}:{port}"
    given = {P_SIP_SERVER: server, P_OUTBOUND_PROXY: sip.get("outbound_proxy")}
    given |= raw | _own_p_values(settings)
    return _spelled(given[P_SIP_SERVER]), _spelled(given[P_OUTBOUND_PROXY])


def _has_password(rec: dict[str, Any], account: int) -> bool:
    own = _own_p_values(rec.get("settings"))
    paths = [name.rpartition(".")[2] for name in _PHONE_SIP_LOGINS[account].secrets]
    return any(rec.get(name) or own.get(name) for name in paths)


def _without_passwords(rec: dict[str, Any], accounts: Collection[int]) -> dict[str, Any]:
    """A phone of a full backup, as if the passwords of these accounts could not be opened
    there."""
    lost = [name.split(".") for n in accounts for name in _PHONE_SIP_LOGINS[n].secrets]
    names = {path[-1] for path in lost}
    return {
        **{key: value for key, value in rec.items() if key not in names},
        "settings": dropping(names)(rec.get("settings")),
        VAULT_LEFT_OUT: [*(rec.get(VAULT_LEFT_OUT) or ()), *lost],
    }


#: What a phone refers to and gets only if that is restored too.
_PHONE_REFERS = ("pbx_id", "extension_id", "config_template_id")
#: Seconds. A change of a row is dated by the database, when it begins, and a snapshot by
#: FreeSDN, when it is finished. A change this close before a snapshot may not be in it.
_CLOCKS_APART = 300
#: What says where Provision reads a phone's password, and where it sends it.
_PHONE_USES = ("vendor", "sip_password_enc", "settings", "extension_id", "config_template_id")


class _KeptTogether:
    """What a restore leaves as it is, so that a SIP password stays with its server (E614).

    Provisioning writes the password of a phone beside the server that its template names. The
    password is the phone's own, or FreePBX's, read there with the login of its phone system.

    - A phone that keeps its own password, for example one that the backup does not have,
      keeps the server in its template.
    - Where a template keeps another server than the backup's, or does not come back, a phone
      that the backup has on it does not get the backup's password, which is for the backup's
      server. It keeps its own, with the template it uses now.
    - A phone without a password of its own uses the one that its phone system has. So the
      phone system and the server that it will really have must belong together (``_fits``). If
      not, it stays as it is now, or it comes back without its extension.
    - A phone whose extension, template or phone system does not come back keeps the one it
      has here, wherever its password is from. Then all of it stays: its logins, and the
      server and the phone system that it uses.

    Each of them can hold another one, so this goes on until nothing is added. The SIP accounts
    of a phone count one by one: the template can name another server for each.
    """

    def __init__(
        self,
        data: dict[str, Any],
        phones: list[dict[str, Any]],
        *,
        overwrite: bool,
        include_secrets: bool,
        captured_at: Any,
    ) -> None:
        self.overwrite, self.include_secrets = overwrite, include_secrets
        self.records = phones
        self.captured_at = captured_at if isinstance(captured_at, (int, float)) else 0

        def by_id(records: Any) -> dict[str, dict[str, Any]]:
            return {str(rec.get("id")): rec for rec in records or () if isinstance(rec, dict)}

        self.old_phones, self.old_extensions = by_id(phones), by_id(data.get("extensions"))
        self.old_templates = by_id(data.get("config_templates"))
        self.old_systems = by_id(data.get("pbx"))
        #: By the id of a phone system, a template or a phone: what stays of it, by name.
        self.held: dict[str, set[str]] = {}
        #: By the same id, the names of the phones that need that.
        self.used_by: dict[str, set[str]] = {}
        #: The phones here that keep a password of their own, each with the account.
        self.staying: set[tuple[str, int]] = set()
        #: The phones here that stay as they are, with their extension and template.
        self.borrowing: set[str] = set()
        #: Of these, the ones that keep a login by itself. The restore of the phones names them.
        self.named_there: set[str] = set()
        #: The phones here whose own password stays, as they would get FreePBX's for another
        #: server.
        self.unfit: set[str] = set()
        #: The phones that come back without their extension.
        self.apart: set[str] = set()
        #: A phone system and a server that only phones of today have together, while another
        #: phone system has no phones: the name may be of that one (E767).
        self.unsure: set[tuple[str, tuple[str, str]]] = set()
        #: By the same two, the phones that the restore brings there.
        self.to_check: dict[tuple[str, tuple[str, str]], list[str]] = {}
        #: The accounts in the backup that do not get the server that their password is for.
        self.waiting: set[tuple[str, int]] = set()
        #: What the report says of the phones, and which phones it says that of.
        self.notes: list[str] = []
        self.noted: set[str] = set()

    async def load(self, session: AsyncSession, sites: set[str]) -> None:
        from app.modules.voip.models import PBX, ConfigTemplate, Extension, Phone

        def among(column: Any, ids: Collection[str]) -> Any:
            return cast(column, String).in_(list(ids))

        async def rows(model: Any, *where: Any) -> dict[str, Any]:
            found = (await session.execute(select(model).where(or_(*where)))).scalars().all()
            return {str(row.id): row for row in found}

        def restored(
            old: dict[str, Any], here: dict[str, Any], of: str, valid: set[str]
        ) -> set[str]:
            """The records that ``restore_records`` restores. They belong to one ``of`` these."""
            return {
                i
                for i, rec in old.items()
                if str(rec.get(of)) in valid
                and (
                    i not in here
                    or (here[i].deleted_at is None and str(getattr(here[i], of)) in valid)
                )
            }

        on_a_system = select(Extension.id).where(among(Extension.pbx_id, self.old_systems))
        known = await rows(
            Phone,
            among(Phone.id, self.old_phones),
            among(Phone.config_template_id, self.old_templates),
            among(Phone.extension_id, self.old_extensions),
            Phone.extension_id.in_(on_a_system),
            among(Phone.site_id, sites),  # they say which servers their phone systems have
        )
        self.live = {i: phone for i, phone in known.items() if phone.deleted_at is None}
        ids = {str(phone.extension_id) for phone in self.live.values()}
        self.extensions = await rows(Extension, among(Extension.id, ids | set(self.old_extensions)))
        ids = {str(extension.pbx_id) for extension in self.extensions.values()}
        self.systems = await rows(
            PBX, among(PBX.id, ids | set(self.old_systems)), among(PBX.site_id, sites)
        )
        ids = {str(phone.config_template_id) for phone in self.live.values()}
        self.templates = await rows(
            ConfigTemplate, among(ConfigTemplate.id, ids | set(self.old_templates))
        )

        self.new_systems = restored(self.old_systems, self.systems, "site_id", sites)
        self.new_templates = restored(self.old_templates, self.templates, "site_id", sites)
        self.new_extensions = restored(
            self.old_extensions, self.extensions, "pbx_id", self.new_systems
        )
        refers = {
            "pbx_id": self.new_systems,
            "extension_id": self.new_extensions,
            "config_template_id": self.new_templates,
        }

        def live(here: dict[str, Any], of: str, valid: set[str]) -> set[str]:
            return {
                i
                for i, row in here.items()
                if row.deleted_at is None and str(getattr(row, of)) in valid
            }

        #: What there is here that a phone can refer to, of the sites of this organization only.
        usable = live(self.systems, "site_id", sites)
        self.usable = {
            "pbx_id": usable,
            "extension_id": live(self.extensions, "pbx_id", usable),
            "config_template_id": live(self.templates, "site_id", sites),
        }

        def referred(i: str, name: str) -> Any:
            """What the phone will refer to: what is restored, or what it has here already and
            the backup of one site does not have. The phone system alone is only shown."""
            then, here = self.old_phones[i].get(name), getattr(self.live.get(i), name, None)
            if then is None or str(then) in refers[name]:
                return then
            stays = str(here) == str(then) or name == "pbx_id"
            return str(here) if stays and str(here) in self.usable[name] else None

        # Each phone as it will be written: without a reference to what is not there.
        back = restored(self.old_phones, known, "site_id", sites)
        self.written = {
            i: {**rec, **{name: referred(i, name) for name in refers}}
            for i, rec in self.old_phones.items()
            if i in back and (self.overwrite or i not in self.live)
        }
        #: What belongs together: a phone system, its address, and the server and proxy where
        #: its phones register, as phones have it here now and as they had it in the backup.
        self.pairs: set[tuple[str, str, tuple[str, str]]] = set()
        rows_now = {i: row for i, row in self.systems.items() if row.deleted_at is None}
        now = {i: _spelled(row.ip_address) for i, row in rows_now.items()}
        then = {i: _spelled(rec.get("ip_address")) for i, rec in self.old_systems.items()}

        def users(phones: Iterable[tuple[str, tuple[str, str]]]) -> dict[str, set[str]]:
            """By the name of a server, the phone systems whose phones use it."""
            used: dict[str, set[str]] = {}
            for system, server in phones:
                used.setdefault(server[0] or server[1], set()).add(system)
            return used

        had: set[tuple[str, tuple[str, str]]] = set()
        for rec in self.old_phones.values():
            old = self.old_extensions.get(str(rec.get("extension_id")), {})
            if (system := str(old.get("pbx_id"))) in then:
                had.add((system, self._server_then(rec)))
        theirs = {i: self.extensions.get(str(row.extension_id)) for i, row in self.live.items()}
        have = {
            (str(extension.pbx_id), self._server_now(i))
            for i, extension in theirs.items()
            if extension is not None and str(extension.pbx_id) in now
        }
        #: Of either time: what was a mistake then may be right for the other system now.
        ever = users(had | have)
        for system, server in had:
            self._belongs(system, server, then, now, ever)
        used = users(have)
        #: The phone systems here that no phone uses, so nothing shows what name they have.
        self.idle = self.usable["pbx_id"] - {system for system, _ in have}
        for i in self.live:
            if not (here := self._system_now(i)):
                continue
            server = self._server_now(i)
            # A name says nothing of whose it is. Phones of two systems there: one is wrong.
            shared = len(used.get(server[0] or server[1], ())) > 1
            proven = (here, server) in had or _is_at(server[0], now.get(here, ""))
            if not shared or proven:
                self._belongs(here, server, now, then, ever)
            if self.idle and any(server) and not proven:
                self.unsure.add((here, server))

    def _belongs(
        self,
        system: str,
        server: tuple[str, str],
        at: dict[str, str],
        also: dict[str, str],
        used: dict[str, set[str]],
    ) -> None:
        """A phone of this system registers there, with the addresses ``at`` that time. At the
        address of another phone system, now or then, that is a mistake of the phone, and no
        phone may get the same.

        Its own server may be reached through another phone system, so the proxy counts only
        without a server, or where phones of another system use that name too, now or then
        (``used``). Where none does, the name of the other system passes for this one's own."""
        own = at.get(system, "")
        others = {a for known in (at, also) for i, a in known.items() if i != system} - {own}
        name, proxy = server
        theirs = not _is_at(name, own) and used.get(name, set()) - {system}
        places = (name, proxy) if theirs or not name else (name,)
        if not any(_is_at(place, address) for place in places for address in others):
            self.pairs.add((system, own, server))

    def _is_as_here(self, i: str, n: int) -> bool:
        """Whether the backup has this account as the phone has it now. A snapshot does not say
        which password it was, and leaves the one of now."""
        login, rec = _PHONE_SIP_LOGINS[n], self.written[i]
        if i not in self.live or self._another(self.live[i], rec, (), login.goes_with)[1]:
            return False
        if not self.include_secrets:
            return True
        columns = {name.partition(".")[0] for name in login.secrets}
        now = {name: getattr(self.live[i], name) for name in ("id", *columns)}
        then = {**now, **{name: rec[name] for name in columns if name in rec}}
        here, had = (
            _each_print(SimpleNamespace(**of), login.secrets, _REDACTED) for of in (now, then)
        )
        return here == had

    def _keeps(self, i: str, rec: dict[str, Any], *accounts: int) -> bool:
        logins = [_PHONE_SIP_LOGINS[n] for n in accounts]
        return keeps_a_login(self.live[i], rec, logins, _REDACTED, self.include_secrets)

    def _another(
        self, row: Any, rec: dict[str, Any], logins: Sequence[StoredLogin], held: Sequence[str]
    ) -> tuple[dict[str, Any], set[str]]:
        """What a restore of ``rec`` writes over ``row``, and the names of what it leaves there
        and is another one in the backup."""
        vault, redacted = self.include_secrets, _REDACTED
        if logins is _TEMPLATE_SIP_LOGINS:
            redacted = _TEMPLATE_REDACTED
        values, another, _ = with_kept_logins(
            row,
            rec,
            logins,
            {} if vault else redacted,
            rec.get(VAULT_LEFT_OUT) if vault else None,
            None if vault else rec.get(LOGIN_FINGERPRINTS),
            held,
        )
        return values, set(another)

    def stays_of(self, i: str) -> tuple[str, ...]:
        """What stays of this record for a phone, in the order in which the report says it."""
        if i in self.borrowing:
            # Nothing else keeps a login that the backup says was not set.
            typed = [_PHONE_LOGINS[n] for n in sorted(self.typed.get(i, ()))]
            theirs = [name for login in typed for name in (*login.goes_with, *login.secrets)]
            return tuple(dict.fromkeys(("vendor", *_PHONE_SIP_LOGINS[0].goes_with, *theirs)))
        logins = _PHONE_SIP_LOGINS
        if i in self.old_systems:
            logins = _PBX_LOGINS
        elif i in self.old_extensions:
            logins = _EXTENSION_LOGINS
        elif i in self.old_templates:
            logins = _TEMPLATE_SIP_LOGINS
        names = dict.fromkeys(name for login in logins for name in login.goes_with)
        return tuple(n for n in names if not self.overwrite or n in self.held.get(i, ()))

    def _lends(self, vendor: str | None, system: str) -> str | None:
        """``system``, if Provision can read the passwords of its phones there."""
        row = self.systems.get(system)
        fields = ("pbx_type", "api_client_id", "api_client_secret_enc")
        now = [getattr(row, name) for name in fields] if row and row.deleted_at is None else [None]
        rec = self.old_systems[system] if system in self.new_systems else {}
        for kind, *login in (now, [rec.get(name) for name in fields]):
            if kind == "freepbx" and login and all(login):
                return system if str(vendor or "grandstream").lower() == "grandstream" else None
        return None

    def _system_now(self, i: str) -> str | None:
        """The phone system that has the password of this phone here."""
        phone = self.live[i]
        extension = self.extensions.get(str(phone.extension_id))
        own = phone.sip_password_enc or P_AUTH_PASSWORD in _own_p_values(phone.settings)
        return None if own or not extension else self._lends(phone.vendor, str(extension.pbx_id))

    def _server_now(self, i: str) -> tuple[str, str]:
        phone = self.live[i]
        template = self.templates.get(str(phone.config_template_id))
        fields = {}
        if template is not None and template.deleted_at is None:
            fields = {f: getattr(template, f) for f in ("sip_settings", "raw_overrides")}
        return _registers_at(phone.settings, fields)

    def _server_then(self, rec: dict[str, Any]) -> tuple[str, str]:
        """Where this phone in the backup registered. A snapshot has no raw P-values of its
        template. They are the ones of now if nobody changed the template since."""
        i = str(rec.get("config_template_id"))
        template, row = self.old_templates.get(i, {}), self.templates.get(i)
        if template and row is not None and not self.include_secrets:
            if row.updated_at.timestamp() + _CLOCKS_APART <= self.captured_at:
                template = {**template, "raw_overrides": row.raw_overrides}
        return _registers_at(rec.get("settings"), template)

    def _gone(self, i: str) -> list[str]:
        """What the backup has for this phone and does not come back."""
        rec, old = self.written[i], self.old_phones[i]
        return [name for name in _PHONE_REFERS if rec[name] is None and old.get(name)]

    def _lost(
        self, row: Any, values: Mapping[str, Any], logins: Sequence[StoredLogin] = _PHONE_LOGINS
    ) -> set[int]:
        """Which of ``logins`` are in ``row`` and are taken out if ``values`` are written. A full
        backup may have the password of a login in another field, a snapshot has none."""
        redacted = _TEMPLATE_REDACTED if logins is _TEMPLATE_SIP_LOGINS else _REDACTED
        columns = {name.partition(".")[0] for login in logins for name in login.secrets}
        now = {name: getattr(row, name) for name in ("id", *columns)}
        after = SimpleNamespace(**{name: values.get(name, now[name]) for name in now})

        def goes(secrets: tuple[str, ...]) -> bool:
            has, had = (any(_each_print(of, secrets, redacted)) for of in (after, row))
            return had and not has

        found: set[int] = set()
        for n, login in enumerate(logins):
            one_by_one = [(secret,) for secret in login.secrets]
            if goes(login.secrets) if self.include_secrets else any(map(goes, one_by_one)):
                found.add(n)
        return found

    def _record(self, i: str) -> dict[str, Any]:
        """This phone in the backup, without the passwords that it does not get back."""
        rec = self.written[i]
        accounts = {n for n in _ACCOUNTS if (i, n) in self.waiting}
        own = {n for n in accounts if (i, n) in self.own}
        if self.include_secrets:
            lost = {n for n in accounts if n in own or _has_password(rec, n)}
            return _without_passwords(rec, lost) if lost else rec
        if not own:
            return rec
        sip = [_PHONE_SIP_LOGINS[n] for n in own]
        these = {login_fingerprint(self.live[i], one, _REDACTED, rec) for one in sip}
        prints = [one for one in rec.get(LOGIN_FINGERPRINTS) or () if one not in these]
        return {**rec, LOGIN_FINGERPRINTS: prints}

    def settle(self) -> None:
        """Find what stays, before anything is written."""
        #: The accounts with a password here. ``own`` is without those that a snapshot takes
        #: out, as it says that they had none.
        self.here = {(i, n) for i in self.live for n in _ACCOUNTS if self._keeps(i, {}, n)}
        self.own: set[tuple[str, int]] = set()
        for i in self.live:
            rec = {} if self.include_secrets else self.written.get(i, {})
            rec = {key: value for key, value in rec.items() if key != LOGIN_FINGERPRINTS}
            self.own |= {(i, n) for n in _ACCOUNTS if self._keeps(i, rec, n)}
        #: By phone, which of ``_PHONE_LOGINS`` were entered since: the backup takes them out.
        self.typed: dict[str, set[int]] = {}
        for i in self.live.keys() & self.written.keys():
            values, _ = self._another(self.live[i], self.written[i], _PHONE_LOGINS, ())
            self.typed[i] = self._lost(self.live[i], values)
        self.by_itself = {
            (i, n)
            for i, n in self.own
            if i not in self.written or self._keeps(i, self.written[i], n)
        }
        self.staying |= self.by_itself
        self.borrowing |= {i for i in self.live if i not in self.written and self._system_now(i)}
        before = -1
        while before != (before := self._size()):
            self._compare()
            self._hold_phones()
            self._hold_servers()
            # Last, as what other phones hold may already keep a phone's two sides together.
            if before == self._size():
                self._check_every_phone()

    def _size(self) -> int:
        phones = len(self.staying) + len(self.borrowing) + len(self.unfit)
        return phones + sum(map(len, self.held.values()))

    def _compare(self) -> None:
        """How each record will be, and what it keeps that is another one in the backup."""
        self.after: dict[str, dict[str, Any]] = {}
        self.other: dict[str, set[str]] = {}
        templates = ("sip_settings", "raw_overrides")
        for ids, here, old, logins, fields in (
            (self.new_systems, self.systems, self.old_systems, _PBX_LOGINS, ("ip_address",)),
            (
                *(self.new_extensions, self.extensions, self.old_extensions),
                *(_EXTENSION_LOGINS, ("pbx_id",)),
            ),
            (
                *(self.new_templates, self.templates, self.old_templates),
                *(_TEMPLATE_SIP_LOGINS, templates),
            ),
        ):
            for i in ids - here.keys():
                self.after[i] = {field: old[i].get(field) for field in fields}
            for i, row in here.items():
                values: dict[str, Any] = {}
                if i in ids:
                    values, self.other[i] = self._another(row, old[i], logins, self.stays_of(i))
                if not self.overwrite:
                    values = {}
                self.after[i] = {field: values.get(field, getattr(row, field)) for field in fields}

    def _hold_phones(self) -> None:
        """A phone stays where the server that its password is for does not come back."""
        self.waiting = set()
        for i, rec in self.written.items():
            then = rec["config_template_id"]
            # Not in the backup either, if that is of another site: its server then is not known.
            # A phone that is as it was then gets nothing for another server from that.
            was = self.old_phones[i].get("config_template_id")
            gone = was is not None and str(was) not in self.new_templates
            stays = self.other.get(str(then), set())
            for n in _ACCOUNTS:
                names = _from_template(rec.get("settings"), n)
                unknown = gone and _TEMPLATE_SERVERS[n] in names
                if names & stays or (unknown and not self._is_as_here(i, n)):
                    self.waiting.add((i, n))
            if i in self.unfit:
                self.waiting.add((i, 0))
            if i not in self.live:
                continue
            # That does not come back, and it has another one here that is not deleted.
            if any(str(getattr(self.live[i], f)) in self.usable[f] for f in self._gone(i)):
                self.borrowing.add(i)
            as_now = i in self.borrowing
            own = {(i, n) for n in _ACCOUNTS} & (self.here if as_now else self.own)
            also = {(i, 0), *((i, n - 1) for n in self.typed.get(i, ()))} if as_now else set()
            self.staying |= own & (self.waiting | also)
            # The accounts have one template, so with another one they all stay.
            elsewhere = str(then) != str(self.live[i].config_template_id)
            if elsewhere and (own & self.staying or as_now):
                self.staying |= own

    def _phone_name(self, i: str) -> str:
        here, rec = self.live.get(i), self.old_phones.get(i, {})
        return record_name({"id": i, "name": here.name if here is not None else rec.get("name")})

    def _hold(self, i: str, names: Collection[str], phone: str, *, because: bool) -> None:
        self.held.setdefault(i, set()).update(names)
        if because:
            self.used_by.setdefault(i, set()).add(self._phone_name(phone))

    def _hold_servers(self) -> None:
        """A template and a phone system keep the address that a password goes to."""
        for i, n in self.staying:
            phone = self.live[i]
            template = str(phone.config_template_id)
            # A phone that stays only because this template does is not the reason for it.
            because = (
                (i, n) in self.by_itself
                or i in self.unfit
                or i in self.borrowing
                or str(self.written[i]["config_template_id"]) != template
            )
            self._hold(template, _from_template(phone.settings, n), i, because=because)

    def _fits(self, system: str, server: tuple[str, str], was: tuple[str, str]) -> bool:
        """Whether the password in ``system`` may go to this server, after the restore. Without
        a server the phone keeps the one it has, if that was so before."""
        if not any(server):
            return not any(was)
        address = _spelled(self.after[system]["ip_address"])
        at_it = not server[1] and _is_at(server[0], address)
        return at_it or (system, address, server) in self.pairs

    def _check_every_phone(self) -> None:
        """Every phone that gets its password from a phone system after the restore: that system
        and the server that the phone will really have then, whatever led to them."""
        self.apart, self.to_check = set(), {}
        for i in self.live.keys() | self.written.keys():
            phone, rec = self.live.get(i), self._record(i) if i in self.written else {}
            stays = phone is not None and (i not in self.written or i in self.borrowing)
            anything = False
            if phone is not None:
                values = rec
                if i in self.written:
                    values, another = self._another(phone, rec, _PHONE_LOGINS, self.stays_of(i))
                    if stays:
                        self._hold_all(i)
                    lost = self._lost(phone, values)
                    keeps = any((i, n) in self.waiting and (i, n) in self.own for n in _ACCOUNTS)
                    # The report would say two things of it, so all of it stays. Its phone system
                    # is no reason for that: Provision reads the one of the extension.
                    gone = set(self._gone(i)) - {"pbx_id"}
                    if not stays and sum(map(bool, (lost, another or keeps, gone))) > 1:
                        self.borrowing.add(i)
                        if not keeps and not gone:
                            self.named_there.add(i)
                        continue
                    has_one = any((i, n) in self.here for n in _ACCOUNTS)
                    has_one = has_one or str(phone.extension_id) in self.usable["extension_id"]
                    anything = bool(lost or another or has_one)
                rec = {name: values.get(name, getattr(phone, name)) for name in _PHONE_USES}
            settings, extension = rec.get("settings"), self.after.get(str(rec.get("extension_id")))
            own = rec.get("sip_password_enc") or P_AUTH_PASSWORD in _own_p_values(settings)
            if own or extension is None:
                continue
            system = self._lends(rec.get("vendor"), str(extension["pbx_id"]))
            was = self._server_now(i) if stays else self._server_then(self.old_phones[i])
            server = _registers_at(settings, self._template_after(str(rec["config_template_id"])))
            if system is None:
                continue
            if self._fits(system, server, was):
                as_now = phone and (self._system_now(i), self._server_now(i)) == (system, server)
                if (system, server) in self.unsure and not as_now:
                    self.to_check.setdefault((system, server), []).append(i)
                continue
            if stays:
                self._hold_all(i)
            elif (i, 0) in self.own:
                self.unfit.add(i)
            elif anything:
                self.borrowing.add(i)
            else:
                self.apart.add(i)

    def _hold_all(self, i: str) -> None:
        """This phone stays as it is, so the server and the phone system it uses do too."""
        phone, system = self.live[i], self._system_now(i)
        template, names = str(phone.config_template_id), _from_template(phone.settings, 0)
        because = names.isdisjoint(self.other.get(template, ()))
        self._hold(template, names, i, because=because)
        self._hold(str(phone.extension_id), ("pbx_id",), i, because=True)
        if system is not None:
            because = "ip_address" not in self.other.get(system, ())
            self._hold(system, ("ip_address",), i, because=because)

    def _template_after(self, template: str) -> dict[str, Any]:
        row = self.templates.get(template)
        return {} if row is not None and row.deleted_at else self.after.get(template, {})

    def finish(self) -> None:
        """The records of the phones as they are to be restored, and what the report says."""
        changed: dict[str, dict[str, Any]] = {}
        why = (
            "The template, extension or phone system that the backup has for them keeps its "
            "present server or does not come back"
        )
        kept: list[str] = []
        #: By what the report says of them, each phone once.
        incomplete: dict[str, list[str]] = {}
        typed = self._taken_out()
        for i, rec in self.written.items():
            own = {n for n in _ACCOUNTS if (i, n) in self.own}
            by_itself = {n for n in own if (i, n) in self.by_itself}
            waiting = {n for n in _ACCOUNTS if (i, n) in self.waiting}
            stays = lacks = False
            if (record := self._record(i)) is not rec:
                changed[i] = record
            if self.include_secrets:
                stays = bool(waiting & own - by_itself)
                lacks = any(_has_password(rec, n) for n in waiting - own)
            elif waiting & own:
                # A phone that is as it was then has nothing to say.
                prints = {LOGIN_FINGERPRINTS: rec.get(LOGIN_FINGERPRINTS) or ()}
                stays = self._keeps(i, prints, *(waiting & own - by_itself))
            as_now = i in self.borrowing
            if as_now:
                self.held[i] = set(self.stays_of(i))
                another = self._another(self.live[i], rec, (), self.stays_of(i))[1]
                stays, lacks = stays or (bool(another) and i not in self.named_there), False
            elif i in self.apart:
                changed[i] = {**record, "extension_id": None}
            said = ""
            if stays:
                kept.append(record_name(rec))
            elif not as_now and self._gone(i):
                said = (
                    "The template, extension or phone system that the backup has for them does "
                    "not come back. Choose the template and the extension of each again."
                )
            elif i in self.apart:
                said = (
                    "They would register at another server than the one of their phone system, "
                    "so they came back without their extension. Choose the template and the "
                    "extension of each again."
                )
            elif lacks:
                said = (
                    f"{why}, and their password in the backup is for another one, so enter the "
                    "password of each again."
                )
            if i in self.live:
                values, _ = self._another(self.live[i], record, _PHONE_LOGINS, self.stays_of(i))
                if self._lost(self.live[i], values):
                    typed.append(record_name(rec))
            if said and lacks and why not in said:
                said += (
                    " The password of their own in the backup was left out too, so enter it again."
                )
            if said:
                incomplete.setdefault(said, []).append(record_name(rec))
            # What else it keeps, the restore of the phones says, with the reason of that.
            admin = i in self.live and keeps_a_login(
                self.live[i], rec, (_PHONE_ADMIN_LOGIN,), _REDACTED, self.include_secrets
            )
            also_said = rec.get(VAULT_LEFT_OUT) or by_itself or admin
            if (stays and as_now) or ((stays or said) and not also_said):
                self.noted.add(i)
        changed = {**self.written, **changed}
        self.records = [changed.get(str(rec.get("id")), rec) for rec in self.records]
        if kept:
            self.notes.append(
                f"These phones keep the address and login they have on this system: "
                f"{listed(kept)}. {why}, and a password goes only to the server it is for."
            )
        for text, names in incomplete.items():
            self.notes.append(f"These phones came back incomplete: {listed(names)}. {text}")
        for (system, server), ids in self.to_check.items():
            # Every name comes first: a reply hides a text with "password" before a colon.
            of, *idle = (
                record_name({"id": one, "name": self.systems[one].name})
                for one in (system, *sorted(self.idle))
            )
            self.notes.append(
                f"Check these phones before you provision them: "
                f"{listed(sorted(map(self._phone_name, ids)))}. They will register at "
                f"{reply_text(server[0] or server[1])[:100]}. That may be the server of "
                f"{listed(idle)}, which no phone here uses, and not the one of {of}, where their "
                "password is from. If so, choose the extension of each phone again."
            )
        if typed:
            self.notes.append(
                f"These came back as in the backup: {listed(typed)}. A login that was entered "
                "since is not in it, so that was taken out."
            )

    def _taken_out(self) -> list[str]:
        """The phone systems and templates with a login that the backup says was not set. One
        that keeps something else is named for that as well."""
        found: list[str] = []
        for new, here, old, logins in (
            (self.new_systems, self.systems, self.old_systems, _PBX_LOGINS),
            (self.new_templates, self.templates, self.old_templates, _TEMPLATE_SIP_LOGINS),
        ):
            for i, rec in old.items():
                if self.overwrite and i in new and i in here:
                    values, _ = self._another(here[i], rec, logins, self.stays_of(i))
                    if self._lost(here[i], values, logins):
                        found.append(record_name(rec))
        return found


async def _without_a_second_mac(
    session: AsyncSession, phones: list[dict[str, Any]], result: RestoreResult
) -> list[dict[str, Any]]:
    """The phones in the backup that can be restored. One live phone per MAC on the instance
    (ix_phones_mac_address): a phone whose MAC another live phone already holds is skipped
    with a warning, as a failed row would roll back this contributor's whole restore."""
    from app.modules.voip.models import Phone

    macs = {
        str(r["mac_address"]) for r in phones if r.get("mac_address") and not r.get("mac_review")
    }
    holders: dict[str, str] = {}
    if macs:
        rows = await session.execute(
            select(Phone.id, Phone.mac_address).where(
                Phone.mac_address.in_(macs),
                Phone.deleted_at.is_(None),
                Phone.mac_review.is_(None),
            )
        )
        holders = {str(mac): str(pid) for pid, mac in rows.all()}
    kept = []
    for rec in phones:
        holder = holders.get(str(rec.get("mac_address")))
        if holder is not None and holder != str(rec.get("id")) and not rec.get("mac_review"):
            result.warnings.append(
                f"phones {rec.get('id')}: another phone already has this MAC address: skipped."
            )
            continue
        kept.append(rec)
    return kept


def _redact_all(blob: Any) -> Any:
    """How a config snapshot redacts settings and the fields of a template."""
    return _redact(blob, pvalues=True)


#: What a config snapshot carries without its secrets. A template's raw overrides are left
#: out whole.
_REDACTED: dict[str, Callable[[Any], Any]] = {"settings": _redact_all}
_TEMPLATE_REDACTED: dict[str, Callable[[Any], Any]] = {
    **dict.fromkeys(_TEMPLATE_FIELDS, _redact_all),
    "raw_overrides": lambda _: {},
}


def _template_field(blob: Any, include_secrets: bool) -> Any:
    """Vault keeps a template field intact; a config snapshot drops credentials."""
    return blob if include_secrets else _redact(blob, pvalues=True)


def _without_import_state(settings: Any) -> Any:
    """PBX settings without ``cdr_sync``, the call import's state on this controller.

    Release gate 09: a backup does not carry call history, so the import's checkpoint
    restored with its PBX onto a controller without that history skipped the first
    import's backfill. Without it the next import resumes from the stored calls."""
    if not isinstance(settings, dict) or "cdr_sync" not in settings:
        return settings
    return {k: v for k, v in settings.items() if k != "cdr_sync"}


def _settings_for(blob: Any, include_secrets: bool) -> Any:
    """Vault keeps settings intact (sealed); config snapshot redacts secret keys."""
    return (blob or {}) if include_secrets else _redact(blob or {}, pvalues=True)


class VoipBackupContributor:
    """Backup/restore for the VoIP module's portable configuration."""

    contributor_id: str = "voip"
    # 1.1.0: phones, and the vault side field for encrypted settings values (additive).
    schema_version: str = "1.1.0"
    # Extensions / config templates reference sites + the core contributor
    # restores sites first. PBX rows also reference sites.
    depends_on: tuple[str, ...] = ("core",)
    default_included: bool = True

    # ── collect ────────────────────────────────────────────────────────

    async def collect(
        self,
        session: AsyncSession,
        organization_id: UUID,
        options: dict[str, Any],
    ) -> ContributorPayload:
        from app.models.core import Site
        from app.modules.voip.models import (
            PBX,
            ConfigTemplate,
            Extension,
            Phone,
            RingGroup,
        )

        site_filter = options.get("site_id")
        include_secrets = bool(options.get("include_secrets", False))
        # The organization's live sites, shared by the PBX, template and phone queries.
        org_sites = select(Site.id).where(
            Site.organization_id == organization_id, Site.deleted_at.is_(None)
        )

        # --- PBX (org-scoped via the org's sites) ---
        pbx_q = select(PBX).where(PBX.site_id.in_(org_sites), PBX.deleted_at.is_(None))
        if site_filter:
            pbx_q = pbx_q.where(PBX.site_id == site_filter)
        pbx_rows = (await session.execute(pbx_q)).scalars().all()
        pbx_ids = [p.id for p in pbx_rows]

        pbx_data = [
            {
                "id": str(p.id),
                "site_id": str(p.site_id),
                "name": p.name,
                "description": p.description,
                "pbx_type": p.pbx_type,
                "ip_address": p.ip_address,
                "api_port": p.api_port,
                "sip_port": p.sip_port,
                "is_active": p.is_active,
                # api_client_id is opaque-but-not-secret (like a username);
                # safe to carry so the restored PBX keeps its OAuth app id.
                "api_client_id": p.api_client_id,
                "tls_verify_disabled_acknowledged": p.tls_verify_disabled_acknowledged,
                # The *_enc secrets are not here: a config snapshot has none (operator
                # re-enters), a vault gets them below.
                "settings": _settings_for(_without_import_state(p.settings), include_secrets),
            }
            for p in pbx_rows
        ]

        # --- Extensions (scoped via pbx_id IN org's PBXes) ---
        ext_data: list[dict[str, Any]] = []
        if pbx_ids:
            ext_rows = (
                (
                    await session.execute(
                        select(Extension).where(
                            Extension.pbx_id.in_(pbx_ids),
                            Extension.deleted_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            ext_data = [
                {
                    "id": str(e.id),
                    "pbx_id": str(e.pbx_id),
                    # user_id is carried but verified on restore (the user
                    # must exist in the target org or it's nulled).
                    "user_id": str(e.user_id) if e.user_id else None,
                    "extension_number": e.extension_number,
                    "display_name": e.display_name,
                    "caller_id_name": e.caller_id_name,
                    "caller_id_number": e.caller_id_number,
                    # voicemail_enabled is config; voicemail_pin is a credential —
                    # excluded from a config snapshot, included (plaintext) in a vault.
                    "voicemail_enabled": e.voicemail_enabled,
                    **({"voicemail_pin": e.voicemail_pin} if include_secrets else {}),
                    "is_active": e.is_active,
                    "settings": _settings_for(e.settings, include_secrets),
                }
                for e in ext_rows
            ]
            if options.get("for_undo"):
                add_login_fingerprints(ext_data, ext_rows, _EXTENSION_LOGINS, _REDACTED)

        # --- Ring groups (scoped via pbx_id) ---
        rg_data: list[dict[str, Any]] = []
        if pbx_ids:
            rg_rows = (
                (
                    await session.execute(
                        select(RingGroup).where(
                            RingGroup.pbx_id.in_(pbx_ids),
                            RingGroup.deleted_at.is_(None),
                        )
                    )
                )
                .scalars()
                .all()
            )
            rg_data = [
                {
                    "id": str(r.id),
                    "pbx_id": str(r.pbx_id),
                    "name": r.name,
                    "description": r.description,
                    "group_number": r.group_number,
                    "ring_strategy": r.ring_strategy,
                    "ring_time": r.ring_time,
                    "members": r.members or [],
                    "is_active": r.is_active,
                    "settings": _redact(r.settings or {}, pvalues=True),
                }
                for r in rg_rows
            ]

        # --- Config templates (org-scoped via the org's sites) ---
        ct_q = select(ConfigTemplate).where(
            ConfigTemplate.site_id.in_(org_sites), ConfigTemplate.deleted_at.is_(None)
        )
        if site_filter:
            ct_q = ct_q.where(ConfigTemplate.site_id == site_filter)
        ct_rows = (await session.execute(ct_q)).scalars().all()
        ct_data = [
            {
                "id": str(c.id),
                "site_id": str(c.site_id),
                "name": c.name,
                "description": c.description,
                "vendor": c.vendor,
                "model_pattern": c.model_pattern,
                "is_default": c.is_default,
                # A vault (include_secrets) keeps templates exactly as stored, so
                # a restore loses nothing; a config-only snapshot drops every
                # recognized credential and ALL raw P-value overrides, since a
                # Grandstream password can sit under a P-value no list names
                # (found in review of 26.11.3).
                "sip_settings": _template_field(c.sip_settings or {}, include_secrets),
                "network_settings": _template_field(c.network_settings or {}, include_secrets),
                "provisioning_settings": _template_field(
                    c.provisioning_settings or {}, include_secrets
                ),
                "feature_settings": _template_field(c.feature_settings or {}, include_secrets),
                "line_key_settings": _template_field(c.line_key_settings or [], include_secrets),
                "raw_overrides": (c.raw_overrides or {}) if include_secrets else {},
                "firmware_version": c.firmware_version,
            }
            for c in ct_rows
        ]

        # --- Phones (org-scoped via the org's sites) ---
        # A vault carries a phone's saved logins (its *_enc columns and the admin
        # login in settings); a config snapshot drops them like every other secret.
        # An open provisioning window is never carried.
        phone_q = select(Phone).where(Phone.site_id.in_(org_sites), Phone.deleted_at.is_(None))
        if site_filter:
            phone_q = phone_q.where(Phone.site_id == site_filter)
        phone_rows = (await session.execute(phone_q)).scalars().all()
        phone_data = [
            {
                "id": str(ph.id),
                "site_id": str(ph.site_id),
                "pbx_id": str(ph.pbx_id) if ph.pbx_id else None,
                "extension_id": str(ph.extension_id) if ph.extension_id else None,
                "controller_id": str(ph.controller_id) if ph.controller_id else None,
                "config_template_id": (
                    str(ph.config_template_id) if ph.config_template_id else None
                ),
                "name": ph.name,
                "description": ph.description,
                "ip_address": ph.ip_address,
                "mac_address": ph.mac_address,
                "mac_review": ph.mac_review,
                "vendor": ph.vendor,
                "model": ph.model,
                "firmware_version": ph.firmware_version,
                "serial_number": ph.serial_number,
                "lifecycle_state": ph.lifecycle_state,
                "discovery_method": ph.discovery_method,
                "subnet": ph.subnet,
                "vlan_id": ph.vlan_id,
                "location": ph.location,
                "tags": ph.tags,
                "use_ssl": ph.use_ssl,
                "acknowledge_plaintext": ph.acknowledge_plaintext,
                "settings": _settings_for(ph.settings, include_secrets),
            }
            for ph in phone_rows
        ]

        secrets = VaultSecrets()
        if include_secrets:
            # The *_enc columns, and encrypted values inside the blobs a vault keeps as
            # stored: opened into the sealed payload, encrypted again under the target's
            # key at restore.
            for pbx_rec, p in zip(pbx_data, pbx_rows, strict=True):
                sealed = {f: getattr(p, f, None) for f in _PBX_SECRET_ENC_FIELDS}
                secrets.columns(pbx_rec, sealed, "pbx")
            for phone_rec, ph in zip(phone_data, phone_rows, strict=True):
                sealed = {f: getattr(ph, f, None) for f in _PHONE_SECRET_ENC_FIELDS}
                secrets.columns(phone_rec, sealed, "phones")
            for kind, records, fields in (
                ("pbx", pbx_data, ("settings",)),
                ("extensions", ext_data, ("settings",)),
                ("phones", phone_data, ("settings",)),
                ("config_templates", ct_data, _TEMPLATE_FIELDS),
            ):
                for rec in records:
                    secrets.settings(rec, fields, kind)
        elif options.get("for_undo"):
            add_login_fingerprints(pbx_data, pbx_rows, _PBX_LOGINS, _REDACTED)
            add_login_fingerprints(phone_data, phone_rows, _PHONE_LOGINS, _REDACTED)
            add_login_fingerprints(ct_data, ct_rows, _TEMPLATE_SIP_LOGINS, _TEMPLATE_REDACTED)

        data = {
            "pbx": pbx_data,
            "extensions": ext_data,
            "ring_groups": rg_data,
            "config_templates": ct_data,
            "phones": phone_data,
        }
        counts = {k: len(v) for k, v in data.items()}

        return ContributorPayload(
            schema_version=self.schema_version,
            counts=counts,
            data=data,
            metadata={
                "captured_at": time.time(),
                "source": "voip_contributor.collect",
                "secrets_excluded": True,
                **secrets.metadata(),
            },
        )

    # ── restore ────────────────────────────────────────────────────────

    async def restore(
        self,
        session: AsyncSession,
        organization_id: UUID,
        payload: ContributorPayload,
        *,
        dry_run: bool,
        options: dict[str, Any],
    ) -> RestoreResult:
        from app.models.core import Controller, Site, User
        from app.modules.voip.models import (
            PBX,
            ConfigTemplate,
            Extension,
            Phone,
            RingGroup,
        )

        start = time.monotonic()
        result = RestoreResult(
            contributor_id=self.contributor_id,
            status="dry_run_ok" if dry_run else "ok",
        )
        overwrite = options.get("overwrite_existing", False)
        include_secrets = bool(options.get("include_secrets", False))
        data = payload.data
        # Archives from before release gate 09 carry the call import's state.
        for rec in data.get("pbx", []):
            if isinstance(rec, dict) and "settings" in rec:
                rec["settings"] = _without_import_state(rec["settings"])

        # Vault restore: the PBX *_enc fields arrived DECRYPTED in the passphrase-sealed
        # payload. Re-encrypt them under THIS instance's key before they touch the DB.
        if include_secrets:
            from app.core.crypto import encrypt_credential, is_encrypted

            for rec in data.get("pbx", []):
                for f in _PBX_SECRET_ENC_FIELDS:
                    v = rec.get(f)
                    if isinstance(v, str) and v and not is_encrypted(v):
                        rec[f] = encrypt_credential(v)
            for rec in data.get("phones", []):
                if not isinstance(rec, dict):
                    continue
                for f in _PHONE_SECRET_ENC_FIELDS:
                    v = rec.get(f)
                    if isinstance(v, str) and v and not is_encrypted(v):
                        rec[f] = encrypt_credential(v)
            for key in ("pbx", "extensions", "config_templates", "phones"):
                for rec in data.get(key, []):
                    if isinstance(rec, dict):
                        reseal_record_secrets(rec)

        # Pre-load the set of site ids that belong to this org — every
        # PBX / ConfigTemplate restore must reference one of these or
        # it's rejected as cross-tenant.
        org_site_ids = {
            str(s)
            for s in (
                await session.execute(
                    select(Site.id).where(
                        Site.organization_id == organization_id,
                        Site.deleted_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        }
        # User ids (for nulling dangling extension.user_id references).
        valid_user_ids = {
            str(u)
            for u in (
                await session.execute(
                    select(User.id).where(
                        User.organization_id == organization_id, User.deleted_at.is_(None)
                    )
                )
            )
            .scalars()
            .all()
        }

        redacted = {} if include_secrets else _REDACTED

        # What stays for a password is found before anything is written.
        phones = await _without_a_second_mac(
            session, [r for r in data.get("phones", []) if isinstance(r, dict)], result
        )
        kept = _KeptTogether(
            data,
            phones,
            overwrite=overwrite,
            include_secrets=include_secrets,
            captured_at=payload.metadata.get("captured_at"),
        )
        await kept.load(session, org_site_ids)
        kept.settle()
        kept.finish()
        result.warnings.extend(kept.notes)
        used_elsewhere = {i: kept.stays_of(i) for i in kept.held}
        used_by = {i: sorted(names) for i, names in kept.used_by.items()}

        # --- PBX first (FK target for extensions + ring groups) ---
        # blocked_fields mirrors the Core contributor's policy: never let
        # a restore overwrite identity / encrypted columns. PBX secrets
        # are already absent from the archive; this is belt-and-braces.
        restored_pbx_ids = await restore_records(
            session,
            model_cls=PBX,
            records=data.get("pbx", []),
            result=result,
            resource="pbx",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
            # Config snapshot blocks the *_enc secrets (belt-and-braces; they aren't in
            # the archive anyway). Vault restores them (re-encrypted above).
            blocked_fields=(
                set()
                if include_secrets
                else {
                    "ami_secret_enc",
                    "ari_password_enc",
                    "web_password_enc",
                    "api_client_secret_enc",
                }
            ),
            redacted=redacted,
            logins=_PBX_LOGINS,
            include_secrets=include_secrets,
            used_elsewhere=used_elsewhere,
            used_by=used_by,
        )

        # --- Extensions (need a valid pbx_id; null dangling user_id) ---
        restored_ext_ids = await restore_records(
            session,
            model_cls=Extension,
            records=data.get("extensions", []),
            result=result,
            resource="extensions",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("pbx_id", restored_pbx_ids, "orphan")],
            nullable_fks=[NullableFK("user_id", valid_user_ids)],
            blocked_fields=(set() if include_secrets else {"voicemail_pin"}),
            redacted=redacted,
            logins=_EXTENSION_LOGINS,
            include_secrets=include_secrets,
            used_elsewhere=used_elsewhere,
            used_by=used_by,
        )

        # --- Ring groups (need a valid pbx_id) ---
        await restore_records(
            session,
            model_cls=RingGroup,
            records=data.get("ring_groups", []),
            result=result,
            resource="ring_groups",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("pbx_id", restored_pbx_ids, "orphan")],
            redacted={"settings": _redact_all},  # redacted in a vault too
        )

        # --- Config templates (org-scoped via site_id) ---
        restored_ct_ids = await restore_records(
            session,
            model_cls=ConfigTemplate,
            records=data.get("config_templates", []),
            result=result,
            resource="config_templates",
            dry_run=dry_run,
            overwrite=overwrite,
            reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
            redacted={} if include_secrets else _TEMPLATE_REDACTED,
            logins=_TEMPLATE_SIP_LOGINS,
            include_secrets=include_secrets,
            used_elsewhere=used_elsewhere,
            used_by=used_by,
        )

        # --- Phones last (a site of this org; other references are nulled if absent) ---
        if data.get("phones"):
            org_controller_ids = (
                {
                    str(c)
                    for c in (
                        await session.execute(
                            select(Controller.id).where(
                                Controller.site_id.in_([UUID(s) for s in org_site_ids]),
                                Controller.deleted_at.is_(None),
                            )
                        )
                    )
                    .scalars()
                    .all()
                }
                if org_site_ids
                else set()
            )
            await restore_records(
                session,
                model_cls=Phone,
                records=kept.records,
                noted=kept.noted,
                result=result,
                resource="phones",
                dry_run=dry_run,
                overwrite=overwrite,
                reject_guards=[RejectGuard("site_id", org_site_ids, "cross-tenant")],
                nullable_fks=[
                    # Or what the phone has here already (``_KeptTogether``).
                    NullableFK("pbx_id", restored_pbx_ids | kept.usable["pbx_id"]),
                    NullableFK("extension_id", restored_ext_ids | kept.usable["extension_id"]),
                    NullableFK("controller_id", org_controller_ids),
                    NullableFK(
                        "config_template_id",
                        restored_ct_ids | kept.usable["config_template_id"],
                    ),
                ],
                # An archive never reopens an unsigned provisioning window; a config
                # snapshot carries no phone secrets (belt-and-braces).
                blocked_fields={"provisioning_open_until"}
                | (set() if include_secrets else set(_PHONE_SECRET_ENC_FIELDS)),
                redacted=redacted,
                logins=_PHONE_LOGINS,
                include_secrets=include_secrets,
                used_elsewhere=used_elsewhere,
            )

        if not dry_run:
            await session.flush()
        result.duration_sec = time.monotonic() - start
        return result


__all__ = ["VoipBackupContributor"]
