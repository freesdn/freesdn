# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — Adapter secret redaction
==================================

Shared helper that strips sensitive fields from controller responses
before they reach API consumers. Every adapter (Omada, OPNsense,
pfSense, Proxmox, MikroTik, ...) leaks vendor-specific secret material
in different field names; centralising the strip-list keeps each
service free of vendor minutiae and makes it cheap to add new fields
when a new vendor lands.

Lives under ``app.core`` (not ``app.services``) because adapter
modules import it at module load time, and the ``app.services``
package init eagerly imports ``discovery`` which transitively
imports adapters — that creates a circular-import deadlock at
startup. ``app.core`` has no such transitive load chain.

Read-path responses MUST pass through :func:`redact_secrets` before
being returned. The function is recursion-bounded (depth cap) so a
hostile / malformed controller response cannot blow the stack.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

# Master strip-list. Lower-cased; matched against the *normalised*
# key (``key.lower().replace("-", "_")``) so RouterOS-style
# hyphenated keys (``private-key``, ``pre-shared-key``,
# ``radius-secret``, ``auth-key``) collapse to the same underscored
# entries as Proxmox/OPNsense JSON. Each grouping documents which
# adapter contributes the field name so it's clear why the entry
# exists.
_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        # Generic auth credentials — apply across every adapter.
        "password",
        "hashed_password",
        "secret",
        "api_key",
        "apikey",  # no-underscore spelling (won't normalize to api_key)
        "api_secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "credential",  # singular (the divergent VPN redactor caught this)
        "credentials",
        "setup_key",  # Tailscale/VPN provider auth key
        "cookie",
        "session_token",
        "encryption_key",
        "passphrase",
        "passwd",
        # Written as one word, or as a hash: names the Omada settings read hid by a list of
        # its own (E1364).
        "password_hash",
        "passwordhash",
        "accesstoken",
        "refreshtoken",
        "sshkey",
        "pin",
        # Cryptographic material — VPN / certificates / SSH.
        "private_key",
        "privkey",
        "privatekey",  # pfREST's WireGuard tunnel field (it does not return it today)
        "priv_key",
        # NOTE: ``public_key`` is intentionally NOT redacted — the
        # whole point of a public key is that it's public, and the
        # UI uses it as the stable identifier on WireGuard peer rows
        # (the row .id rotates; the public key doesn't). Masking it
        # broke per-peer update/delete dialog matching.
        "ssh_key",
        "sshkeys",  # Proxmox cloud-init
        "psk",  # OPNsense / pfSense WireGuard / IPsec
        "pre_shared_key",
        "preshared_key",  # WireGuard
        "tls_key",  # OpenVPN
        "tls_auth",
        "tls_crypt",
        "shared_key",
        "ca_key",
        "auth_key",  # RouterOS OSPF/BGP authentication-key
        "key_passphrase",  # RouterOS certificate sign
        "private_key_passphrase",  # RouterOS cert import passphrase
        # Omada's TLS certificate upload: the PEM of the private key (E1364).
        "key_pem",
        "keypem",
        # Certificate / chain material — redacted because
        # certificate bodies frequently include the issuer's full
        # PEM (and OPNsense / pfSense ship them inline on read);
        # masking the public certs keeps response shape consistent
        # with the masked private keys in the same row.
        "cert",
        "certificate",
        "ca",
        "ca_chain",
        "crl",
        "dh",  # Diffie-Hellman params (large, slow, secret-adjacent)
        "tls_certificate",  # RouterOS / CAPsMAN
        # Cloud-init / VM provisioning that ships secrets in the body.
        "cipassword",  # Proxmox cloud-init password
        "args",  # Proxmox VM args (often contains creds)
        "hookscript",  # Proxmox hook script path (may leak intent)
        # Proxmox remote migration: "apitoken=PVEAPIToken=user@realm!id=SECRET,host=..."
        # carries the target cluster's API token, so the whole value is hidden (a
        # staged migration's row kept it in clear and every read returned it).
        "target_endpoint",
        # Hotspot / PPP / RADIUS / SNMP — RouterOS surfaces these as
        # plain top-level keys on read.
        "auth_user_pass",
        "radius_secret",  # underscore form
        "snmp_community",
        "community",  # RouterOS /snmp/community 'name' field is
        # the actual community string — redact via this alias rather
        # than walking 'name' globally
        # Omada 6.3's SNMP settings (``communityString``): the settings read hid it, the
        # list of changes showed it (E1364).
        "community_string",
        "communitystring",
        "trap_community",  # RouterOS /snmp 'trap-community': the community the
        # router's traps carry. The community list masked it and the SNMP
        # settings read showed it in clear (lab, 2026-12-10).
        # SNMPv3 — RouterOS surfaces SNMPv3 user secrets in plaintext on
        # the /snmp/users row. The hyphen-to-underscore normalisation
        # collapses RouterOS' ``auth-password`` / ``encryption-password``
        # to the underscored form below. Both the short (``auth-password``)
        # and the long (``authentication-password``, ``encryption-password``)
        # SNMPv3 keys are listed because the FE submits the long forms via
        # ``MikroTikSnmpTab.tsx`` while reads surface the short forms — the
        # drawer renders staged payloads verbatim, so both shapes must be
        # masked.
        "auth_password",
        "authentication_password",
        "encryption_password",
        "mschapv2_password",  # RADIUS / PEAP-MSCHAPv2 echoes
        # RouterOS-specific keys formerly redacted by per-service
        # ``_mask_routeros`` helpers. Centralising here closes the
        # double-walk perf hit and prevents per-service drift.
        "shared_secret",  # IPsec / RADIUS shared secret
        "ipsec_secret",  # RouterOS /ip/ipsec preshared
        "private_key_file",  # RouterOS cert file reference
        "auth_secret",  # RouterOS routing auth
        # Two-factor / OTP material.
        "mfa_secret",
        "mfa_backup_codes",
        "otp_secret",
        # UniFi-specific. UniFi WLAN objects
        # expose ``x_passphrase`` as the live PSK and ``x_iapp_key`` as
        # the Inter-AP protocol shared key — both flow through every
        # ``GET /rest/wlanconf`` response and would otherwise reach
        # the FE in plain text.
        "x_passphrase",
        "x_iapp_key",
        "x_xstauthkey",  # 802.1X EAP key occasionally surfaced
        "x_xstcrypt",  # legacy cipher material
        # x_password is the RADIUS account secret returned verbatim by UniFi's
        # GET /rest/account (surfaced via adapter.list_radius_users); x_authkey is
        # a sibling x_* secret. Neither normalizes to a base key (no camelCase
        # boundary, x_authkey != auth_key), so they need explicit entries.
        "x_password",
        "x_authkey",
        # x_ssh_password is the plaintext device SSH login password UniFi pushes to
        # adopted APs/switches/gateways (grants an interactive shell), and x_vwirekey
        # is the wireless-uplink/mesh pre-shared key — both ship inline on
        # GET /stat/device // /rest/device (adapter.list_devices) and neither
        # normalizes to a base key (x_ssh_password != password, no camelCase
        # boundary, x_vwirekey has no matching suffix), so they need explicit
        # entries. ``ssh_password`` (generic) covers the non-x_ form on other
        # adapters.
        "x_ssh_password",
        "ssh_password",
        "x_vwirekey",
        # IPsec session keys. OPNsense's ``GET /api/ipsec/sad/search`` (``setkey
        # -D``) ships each installed ESP SA's encryption and authentication keys
        # as hex words under ``m_enc`` / ``m_auth`` (lab OPNsense 26.7 with a live
        # tunnel, 2026-12-05): with them, captured tunnel traffic can be read.
        # Neither name says "key", so they need explicit entries.
        "m_enc",
        "m_auth",
        # OPNsense / pfSense WireGuard / IPsec inline fields that the
        # vendor API ships with the rule body.
        "wpa_psk",  # UniFi/OpenWrt wireless PSK alias
        "wireguard_private_key",
        "wireguard_psk",
        # Proxmox-specific. Cloud-init user-data and
        # boot commands embed passwords / secrets verbatim; the proxy
        # tickets are short-lived but should never reach the FE; and
        # backup/replication targets ship credentials with the job.
        "ciuserdata",  # cloud-init user-data (raw YAML with creds)
        "cinetuserdata",  # cloud-init network user-data
        "cibootcmd",  # cloud-init boot commands
        "ciupgrade",  # cloud-init upgrade payload
        "vncticket",  # QEMU VNC proxy ticket
        "ticket",  # generic Proxmox proxy ticket
        "csrf_prevention_token",  # Proxmox CSRF token
        "target_password",  # replication / migration target creds
        "acme_account_key",  # ACME / Let's Encrypt account keypair
        # UniFi Protect: the alias in a camera's RTSP address and the link of a shared
        # stream open the picture without any login.
        "rtsp_alias",
        "share_link",
        "registration_password",  # SDN controller registration auth
        "bindpw",  # LDAP realm bind password
        # LDAP bind password — Omada ships it as camelCase ``bindPassword``,
        # which the camelCase-aware _norm_key collapses to ``bind_password``;
        # the underscore-less ``bindpassword`` covers an already-lowercased
        # source.
        "bind_password",
        "bindpassword",
        # WLAN PSK — Omada SSID payloads ship the live key as camelCase
        # ``pskSetting.securityKey`` -> ``security_key``.
        "security_key",
        "securitykey",
        # WireGuard/IPsec PSK already-lowercased collapsed form:
        # ``presharedKey``.lower() == ``presharedkey`` with no underscore.
        "presharedkey",
        # FreePBX trunk secret (HTML-scraped ``sipSecret`` -> ``sip_secret``).
        "sip_secret",
        # The registration of a chan_sip or IAX2 trunk, "user:secret@host": the login at
        # the provider, under a name that does not say so (E1506).
        "register",
        "client_key",  # TLS client key
        "owner_password",  # generic owner credential pattern
        # Proxmox backup pre/post scripts leak operator filesystem
        # layout — not a credential, but reconnaissance-grade info.
        "prescript",
        "postscript",
    }
)

# Prefix-match patterns for keys that vary by index/suffix. Proxmox
# emits ``ipconfig0``..``ipconfig31`` for cloud-init NICs and these
# strings often carry inline passwords (``ip=...,gw=...,user=root,
# password=hunter2`` for some image flavours). Exact-key matching
# misses the index suffix; the prefix walk below catches them.
_SENSITIVE_PREFIXES: tuple[str, ...] = (
    "ipconfig",  # Proxmox cloud-init per-NIC config strings
)

# Suffix patterns: a key ENDING in one of these is sensitive regardless of its
# provider prefix. Catches the VPN write-only fields a user could smuggle into
# free-form extra_data (e.g. ``netbird_setup_key``, ``openvpn_config_content``,
# ``wireguard_config_content``, ``config_content``) which the exact strip-list
# missed — so a vpn:read user couldn't read them back out of extra_data.
_SENSITIVE_SUFFIXES: tuple[str, ...] = (
    "setup_key",
    "config_content",
    "private_key",
    # UniFi VPN networkconf ships PSK/secret material on read under x_-prefixed
    # compound names that don't collapse to an exact strip-list entry
    # (x_ipsec_pre_shared_key, x_wireguard_preshared_key, x_radius_secret,
    # x_*_shared_secret). Suffix-match them generically, exactly like
    # ``private_key`` already saves x_wireguard_private_key (audit #3 F1).
    "pre_shared_key",
    "preshared_key",
    "radius_secret",
    "shared_secret",
    # Any key that ENDS in a password word holds one, whatever the vendor's
    # prefix: FreePBX ``extPassword`` / ``vmPassword`` (ext_password,
    # vm_password) and ``sippasswd`` passed the exact list, so a Viewer read
    # SIP and voicemail passwords from extension details and staged changes
    # (found in review of 26.11.3). A boolean under such a key (``has_password``)
    # holds no secret and is left alone (see redact_secrets).
    "password",
    "passwd",
    # Omada 6.3 RADIUS profiles read their shared secrets back in clear as
    # ``radiusPwd`` and ``accountingServerPwd`` (radius_pwd, accounting_server_pwd).
    "pwd",
    "secret",
    # RouterOS names what a CAPsMAN configuration sets inline by its menu:
    # ``security.passphrase`` (E1370).
    "passphrase",
    # A token that lets somebody in. Not every ``_token``: ONVIF's profile, source and
    # recording tokens only name something.
    "auth_token",
    "api_token",
    "webhook_token",
    "bearer_token",
    # PIN codes: the FreePBX extension API's voicemail_pin was copied into the
    # staged-change payload and survived its redaction (26.11.3).
    "_pin",
)


# Insert an underscore at camelCase / PascalCase boundaries so vendor keys
# like ``preSharedKey`` / ``securityKey`` / ``apiSecret`` / ``APIKey`` collapse
# onto the underscored strip-list entries. Two alternatives:
#   lower|digit -> Upper      (preShared -> pre_Shared)
#   Upper -> Upper+lower      (APIKey   -> API_Key, handles acronym runs)
_CAMEL_BOUNDARY_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _norm_key(key: str) -> str:
    """Normalise a JSON key for sensitive-key matching.

    Splits camelCase/PascalCase boundaries, then lower-cases and converts
    hyphens and dots to underscores, so RouterOS ``private-key``, Proxmox
    ``private_key``, and Omada ``privateKey`` all collapse to the same
    strip-list entry. Without the camelCase split, camelCase
    vendor secret keys like ``preSharedKey`` / ``securityKey`` / ``apiSecret``
    silently passed the redactor unmasked.

    NOTE: ``publicKey`` -> ``public_key`` which is intentionally absent from
    the strip-list, so the WireGuard public-key carve-out is preserved.
    """
    return _CAMEL_BOUNDARY_RE.sub("_", key).lower().replace("-", "_").replace(".", "_")


# Maximum depth the recursive walk will descend. Bounded so a
# self-referential or pathologically nested controller response
# can't blow the Python stack (default recursion limit ~1000).
_MAX_DEPTH = 16

_REDACTED = "***"


def _key_is_sensitive(key: str) -> bool:
    """Match a key against the strip-list AND the prefix-match patterns.

    Exact match wins fast; otherwise we test prefix patterns where the
    sensitive key is followed by digits (covers Proxmox cloud-init's
    ``ipconfig0``..``ipconfig31``). New cases get added to
    ``_SENSITIVE_KEYS`` or ``_SENSITIVE_PREFIXES`` — this helper is
    the single chokepoint.
    """
    norm = _norm_key(key)
    if norm in _SENSITIVE_KEYS:
        return True
    for prefix in _SENSITIVE_PREFIXES:
        if norm.startswith(prefix) and len(norm) > len(prefix) and norm[len(prefix) :].isdigit():
            return True
    # ``publicKey`` -> ``public_key`` must stay UNmasked (WireGuard pubkey carve-
    # out), so only suffix-match keys that aren't the public-key case.
    if norm != "public_key":
        for suffix in _SENSITIVE_SUFFIXES:
            if norm.endswith(suffix):
                return True
    return False


def key_is_sensitive(key: str) -> bool:
    """Whether a value under ``key`` is one :func:`redact_secrets` masks."""
    return _key_is_sensitive(key)


def hidden_beside(payload: dict[Any, Any]) -> frozenset[str]:
    """The keys whose values are hidden for what stands beside them, not for their name:
    the input of a command and the content of a file that a staged change writes into a
    guest. A password for ``chpasswd`` or a key file is what they are used for (E1393)."""
    names = set()
    if "command" in payload:
        names.add("input_data")
    if "file" in payload:
        names.add("content")
    return frozenset(names)


def redact_secrets(payload: Any, *, depth: int = 0) -> Any:
    """Return ``payload`` with sensitive keys masked as ``"***"``.

    Walks dicts and lists recursively, replacing the *value* of any
    key that matches the strip-list with the string ``"***"`` (rather
    than dropping it — keeping the key shape lets the UI render
    redacted-field markers without conditional logic).

    Stops descending at :data:`_MAX_DEPTH`; deeper structures are
    returned unchanged. Non-container leaves are returned as-is.

    Args:
        payload: Any value — typically a dict or list of dicts that
            came back from a controller.
        depth: Internal recursion counter. Callers pass nothing.

    Returns:
        A new structure with redactions applied. Original payload is
        not mutated.
    """
    if depth >= _MAX_DEPTH:
        # do NOT return a nested container unchanged at the
        # depth cap — a secret-keyed subtree beyond the limit would leak
        # un-redacted. Mask any remaining container wholesale; scalar leaves
        # carry no nested secret and are safe to pass through.
        return _REDACTED if isinstance(payload, (dict, list, tuple)) else payload
    if isinstance(payload, dict):
        beside = hidden_beside(payload)
        return {
            k: (
                _REDACTED
                if isinstance(k, str)
                and not isinstance(v, bool)
                and (_key_is_sensitive(k) or (k in beside and v not in (None, "")))
                else redact_secrets(v, depth=depth + 1)
            )
            for k, v in payload.items()
        }
    if isinstance(payload, list):
        return [redact_secrets(item, depth=depth + 1) for item in payload]
    if isinstance(payload, tuple):
        return tuple(redact_secrets(item, depth=depth + 1) for item in payload)
    return payload


#: How deep :func:`mask_config` looks; anything nested deeper is hidden whole.
CONFIG_MASK_DEPTH = 12


def mask_config(value: Any, mask: str, *, depth: int = 0) -> Any:
    """A stored configuration as a reader sees it.

    Hidden whole, each replaced by ``mask``: the value of a key the central matcher
    calls sensitive (an empty value, ``None`` and a boolean hide nothing and stay),
    any text that may hold a credential (a URL login, a credential-named parameter:
    ``app/core/url_secrets.py``) whatever its key, and any container nested deeper than
    :data:`CONFIG_MASK_DEPTH`, which is not looked into. A walk that stopped at its
    depth cap and returned the rest as it was showed what sat below it, and a reply
    that read only top-level keys showed a nested one (security review 2026-12-12).
    """
    from app.core.url_secrets import may_hold_credential

    if isinstance(value, str):
        return mask if may_hold_credential(value, _key_is_sensitive) else value
    if isinstance(value, (dict, list, tuple)) and depth > CONFIG_MASK_DEPTH:
        return mask
    if isinstance(value, dict):
        return {
            key: (
                mask
                if isinstance(key, str)
                and _key_is_sensitive(key)
                and item not in (None, "")
                and not isinstance(item, bool)
                else mask_config(item, mask, depth=depth + 1)
            )
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [mask_config(item, mask, depth=depth + 1) for item in value]
    return value


def mask_shown_config(value: Any) -> Any:
    """A device configuration for somebody who reads it and does not edit it: what
    :func:`redact_secrets` hides, and any text that may hold a credential (E1684: the
    login in ``https://user:password@host`` was readable, its key names no secret). The
    name of an entry can be such an address too."""
    from app.core.url_secrets import mask_url_credentials_in

    shown = mask_config(redact_secrets(value), _REDACTED)
    return mask_url_credentials_in(shown, lambda _text: _REDACTED, _key_is_sensitive)


#: What a comparison shows for a hidden value that is another one than before.
HIDDEN_CHANGED = f"{_REDACTED} (changed)"


def tell_hidden_changes(old: Any, new: Any, shown_old: Any, shown_new: Any) -> Any:
    """``shown_new`` with :data:`HIDDEN_CHANGED` wherever both versions show the same and
    the stored values differ (E1684: two versions with another login each compared as
    "no changes"). ``shown_*`` is what :func:`mask_shown_config` made of ``old`` and
    ``new``: it keeps the order of the entries, and may show another name for one."""
    if old == new:
        return shown_new
    if isinstance(shown_old, dict) and isinstance(shown_new, dict):
        before = dict(zip(shown_old, old.items(), strict=True))
        told = {}
        for (shown_key, shown), (key, value) in zip(shown_new.items(), new.items(), strict=True):
            if shown_key not in before:
                told[shown_key] = shown
                continue
            old_key, old_value = before[shown_key]
            told[shown_key] = (
                tell_hidden_changes(old_value, value, shown_old[shown_key], shown)
                if key == old_key
                else HIDDEN_CHANGED
            )
        return told
    if isinstance(shown_old, list) and isinstance(shown_new, list):
        told_items = []
        for index, (item, shown) in enumerate(zip(new, shown_new, strict=True)):
            # The entry it is compared with: at its place, or in a list that got longer or
            # shorter the first gone one that looks the same. A moved one did not change.
            place: int | None = index
            if len(old) != len(new):
                gone = (i for i, s in enumerate(shown_old) if s == shown and old[i] not in new)
                place = next(gone, None)
            if place is None or (item in old and shown_old != shown_new):
                told_items.append(shown)
            else:
                told_items.append(tell_hidden_changes(old[place], item, shown_old[place], shown))
        return told_items
    return HIDDEN_CHANGED if shown_old == shown_new else shown_new


def redact_list(items: list[Any]) -> list[Any]:
    """Convenience wrapper for the common list-of-dicts response shape."""
    return [redact_secrets(item) for item in items]


def holds_redaction_mark(payload: Any, *, depth: int = 0) -> bool:
    """Whether a body sends back the mask a read showed for a secret.

    A client that reads a configuration (its secrets masked by
    :func:`redact_secrets`) and writes it back would set each secret to ``"***"``.
    """
    if depth >= _MAX_DEPTH:
        return False
    if isinstance(payload, dict):
        return any(
            (isinstance(k, str) and _key_is_sensitive(k) and v == _REDACTED)
            or holds_redaction_mark(v, depth=depth + 1)
            for k, v in payload.items()
        )
    if isinstance(payload, (list, tuple)):
        return any(holds_redaction_mark(item, depth=depth + 1) for item in payload)
    return False


__all__ = ["holds_redaction_mark", "redact_secrets", "redact_list"]


#: What a masked value reads as.
REDACTED_MARK = _REDACTED
#: What FreeSDN's reads of Omada's own settings show in its place
#: (``services/adapter_omada_system``).
SETTINGS_MARK = "***redacted***"


def only_asterisks(text: str) -> bool:
    """Whether ``text`` is how a device shows a hidden value: three asterisks or more and
    nothing else (one is a wildcard)."""
    return len(text) >= 3 and not text.strip("*")


def hidden_value_sent(
    payload: Any,
    marks: frozenset[str],
    *,
    asterisks: bool = False,
    path: str = "",
    depth: int = 0,
) -> str | None:
    """Where ``payload`` holds one of ``marks`` as a whole value, else None. The name it
    stands under does not matter: a read hides more than the secrets' own names (a text
    with a login in it, a vendor's name for a key). ``asterisks``: a device's own sign
    (:func:`only_asterisks`) counts too."""
    if isinstance(payload, str):
        return path if payload in marks or (asterisks and only_asterisks(payload)) else None
    if depth > 32:
        return None
    if isinstance(payload, dict):
        items = [(f"{path}.{key}" if path else str(key), item) for key, item in payload.items()]
    elif isinstance(payload, (list, tuple)):
        items = [(f"{path}[{index}]", item) for index, item in enumerate(payload)]
    else:
        return None
    for name, item in items:
        found = hidden_value_sent(item, marks, asterisks=asterisks, path=name, depth=depth + 1)
        if found is not None:
            return found
    return None


#: A secret shorter than this is not masked where it stands in a text: the whole text
#: is (masking "ab" alone would take every other "ab" and still leave the text a clue).
SHORT_SECRET = 8


def secret_values(payload: Any, *, depth: int = 0) -> frozenset[str]:
    """Every text ``payload`` holds under a secret's name (``_key_is_sensitive``), as
    sent: what a device's answer or error may quote back. A secret's name redacts a
    value where the name stands, never the same value quoted inside another text
    (``{"message": "saved <key>"}``)."""
    if depth > 32:
        return frozenset()
    found: set[str] = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(key, str) and isinstance(value, str) and _key_is_sensitive(key):
                # A value masked already ("***", a ledger's copy) is no secret: as a
                # short one it would take every text that says "***".
                if value.strip().strip("*"):
                    found.add(value.strip())
            else:
                found |= secret_values(value, depth=depth + 1)
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            found |= secret_values(item, depth=depth + 1)
    return frozenset(found)


def without_values(value: Any, secrets: frozenset[str], *, depth: int = 0) -> Any:
    """``value`` with every one of ``secrets`` masked in its texts: a text that holds a
    short one (``SHORT_SECRET``) is masked whole, as is anything nested past the
    bound."""
    if not secrets:
        return value
    if isinstance(value, str):
        for secret in sorted(secrets, key=len, reverse=True):
            if secret in value:
                if len(secret) < SHORT_SECRET:
                    return REDACTED_MARK
                value = value.replace(secret, REDACTED_MARK)
        return value
    if depth > 32:
        return REDACTED_MARK
    if isinstance(value, dict):
        return {key: without_values(item, secrets, depth=depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [without_values(item, secrets, depth=depth + 1) for item in value]
    return value


def without_values_by_line(text: str, secrets: frozenset[str]) -> str:
    """``text`` of the server log without ``secrets``: a short one takes its line with it,
    not the whole traceback."""
    long = frozenset(secret for secret in secrets if len(secret) >= SHORT_SECRET)
    text = str(without_values(text, long))
    if not (short := secrets - long):
        return text
    return "\n".join(str(without_values(line, short)) for line in text.splitlines())


#: The secrets opened during the staged apply that runs now (``collecting_sent_secrets``).
_OPENED: ContextVar[set[str] | None] = ContextVar("opened_secrets", default=None)

#: And those of its payload, for the log lines that are written meanwhile.
_OF_PAYLOAD: ContextVar[frozenset[str]] = ContextVar("payload_secrets", default=frozenset())


def note_sent_secret(value: Any) -> None:
    """A secret opened only to be sent (a private key stored sealed, decrypted for the
    push): the change's stored copy holds it sealed, so the mask of the apply's answer
    would not know it."""
    opened = _OPENED.get()
    if opened is not None and isinstance(value, str) and value.strip().strip("*"):
        opened.add(value.strip())


@contextmanager
def collecting_sent_secrets(of_payload: frozenset[str] = frozenset()) -> Iterator[set[str]]:
    """The secrets ``note_sent_secret`` is told of while the block runs. With those
    ``of_payload`` they are masked in every line that is logged meanwhile."""
    opened: set[str] = set()
    token, payload_token = _OPENED.set(opened), _OF_PAYLOAD.set(of_payload)
    try:
        yield opened
    finally:
        _OPENED.reset(token)
        _OF_PAYLOAD.reset(payload_token)


def without_sent_secrets(text: str) -> str:
    """``text`` for the log without the secrets that the running apply sends: an adapter
    logs why a device refused a change, and the device can repeat them there (E1853)."""
    secrets = _OF_PAYLOAD.get() | (_OPENED.get() or set())
    return without_values_by_line(text, frozenset(secrets)) if secrets else text
