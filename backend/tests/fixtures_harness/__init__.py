# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Recorded-fixture (cassette) harness for vendor-adapter tests.

WHY THIS EXISTS
---------------
Every adapter test mocks the HTTP boundary with hand-written canned payloads. The
risk is that the canned payload does not match what the real device returns, so a
vendor firmware/API change (a renamed field, a restructured list) ships undetected:
the mock keeps passing while the adapter's parsing/normalization silently breaks.

This harness closes that gap. It lets you RECORD the real request/response pairs once
against real hardware in your lab and REPLAY them in tests, so the adapter's parsing is
exercised against *real captured payloads*. When a vendor changes their API, you
re-record, the diff shows the change, and the replay tests catch any normalization break.

USAGE
-----
Replay (default — CI/dev, no hardware needed)::

    async def test_omada_parses_site_list(omada_client_factory):
        with use_cassette("omada/sites_list"):
            client = omada_client_factory()       # any code that builds httpx.AsyncClient
            sites = await client.list_sites()
            assert sites[0].name == "HQ"           # asserts parsing of the REAL payload

Record (run in your lab against real hardware; recordings go OFF-REPO)::

    FREESDN_RECORD_FIXTURES=1 FREESDN_CASSETTE_DIR=~/freesdn-cassettes \
    FREESDN_RECORD_HOST=... FREESDN_RECORD_USERNAME=... FREESDN_RECORD_PASSWORD=... \
    python -m pytest tests/adapters/test_opnsense_cassette.py

The cassette is JSON (human-reviewable). Bodies are stored as text when decodable,
else base64. A request is served the first unused interaction with the same (METHOD,
path), preferring one whose recorded body matches: repeated calls to one path replay in
recorded order, and requests the adapter sends concurrently (``asyncio.gather``) may
arrive in another order than they were recorded. A write's query string is compared
too (pfSense names the object to delete with ``?id=N``).

WRITES
------
A write cassette is only evidence if replay proves the adapter still SENDS what the
device accepted. So the recorder also stores each request's body, and replay compares
the adapter's body with the recorded one (JSON compared as data, other bodies as text)
and fails on a difference. Values that change on every run (a generated description,
a timestamp) can be left out of the comparison with ``ignore_body_keys``; ``username``
never is compared (a recording logs in with the lab's account, a replay with dummy
parameters). Cassettes recorded before request bodies were stored replay as before.

SANITIZING
----------
What is written to disk is sanitized: values of secret-named fields (passwords, API
keys and secrets, tokens, pre-shared keys, private keys, SNMP communities) in JSON,
form and query data and in XML tags, PEM private-key blocks, OpenVPN static keys and
crypt-style password hashes anywhere in text become ``REDACTED``. The live adapter still receives the real
replies while recording; only the stored copy is redacted, and the replayed request
body is redacted the same way before the comparison. A password inside a URL
(``rtsp://user:password@host``) is redacted wherever it appears. The recording's own
login (``FREESDN_RECORD_USERNAME`` / ``_PASSWORD``, the peer's for two-box recordings,
the web login's ``FREESDN_RECORD_WEB_USERNAME`` / ``_PASSWORD`` where a box has one next
to its API login, and any value passed to ``register_login_value``) is replaced wherever
its exact value turns up in what is saved (also percent-encoded, as a URL query carries
it), under any field name: an NVR names the account that logged in in its log search and
online-user lists. It is replaced inside longer strings too, so name lab objects
``fsdn-...``: a name that contains the recording's login (the lab's is ``freesdn``) is
saved as REDACTED and its replay no longer matches. A default account name (``root``, ``admin``) is not
scrubbed: it is no secret, and OpenWrt reports rootfs usage under a ``root`` key. A
session id a reply hands out (OpenWrt's ``ubus_rpc_session``, which every later call
carries as its first positional parameter) is scrubbed like a login, so it replays as
``REDACTED`` in the reply and in each request. Cassettes still hold lab
fingerprints (MACs, IPs, serials), which is why they stay outside the repo.

NOTE: adapters MUST construct the client module-qualified as ``httpx.AsyncClient(...)``
(all current httpx adapters do) so the transport injection below takes effect. The
aiohttp adapters (FreePBX, Grandstream) are covered by patching
``aiohttp.ClientSession._request`` for the same span: each call becomes an
``httpx.Request`` for the cassette (same storage, sanitizing and body checks), and a
replayed reply is served as the part of ``aiohttp.ClientResponse`` they use. The ONVIF
adapter's SOAP goes through onvif-zeep's ``requests`` session, so
``requests.Session.send`` is covered the same way; a SOAP request's WS-Security header is
dropped before it is stored or compared (its nonce and timestamp change on every call,
and its password digest is a function of the password).
"""

from __future__ import annotations

import base64
import http.cookies
import json
import os
import re
import urllib.parse
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

# Real-device cassettes are recorded in the maintainer's lab and contain device
# fingerprints (MACs, IPs, serials, hostnames), so they are kept OUTSIDE the repo:
# set FREESDN_CASSETTE_DIR to a folder away from git. RECORDING REQUIRES it — a
# real-device capture can therefore never land in the repo by accident. REPLAY
# looks there first, then falls back to the small scrubbed in-repo sample set;
# a missing cassette SKIPS the test (public CI / contributors have no lab) — it
# never fails. The in-repo ``cassettes/`` dir holds only reviewed, scrubbed
# samples that are safe to ship.
IN_REPO_CASSETTE_DIR = Path(__file__).parent / "cassettes"
_RECORD_ENV = "FREESDN_RECORD_FIXTURES"
_DIR_ENV = "FREESDN_CASSETTE_DIR"

# 2: request bodies stored (and checked on replay), stored data sanitized.
CASSETTE_FORMAT = 2
REDACTED = "REDACTED"

# A field is secret when its name, lowercased with "-", "_" and "." removed, contains
# one of these parts or equals one of the exact names. "key" alone is too common a
# field name (list keys, sort keys) to redact; key material is caught by the parts.
_SECRET_NAME_PARTS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "privkey",
    "presharedkey",
    "psk",
    "community",
    "authkey",
    "sharedkey",
    # Omada 6.3's RADIUS secrets (radiusPwd, accountingServerPwd, coaPwd), read back in clear.
    "pwd",
)
# m_enc / m_auth: an IPsec SA's keys in OPNsense's SAD read (``setkey -D``).
# prv / prv_payload: a certificate's private key in OPNsense's trust store rows.
# register: a FreePBX trunk's registration, "user:secret@host" (E1506).
_SECRET_EXACT_NAMES = frozenset(
    {"prv", "prvpayload", "pass", "pwd", "pin", "otp", "totp", "menc", "mauth", "register"}
)
# A Grandstream phone's passwords by P-number (with or without the "P"): the admin and
# user logins (P2, P196), the six SIP accounts' (P34, P406 ... P806) and the provisioning
# file's (P1359). A config write sends them under a "pvalue" map with no other name.
_GRANDSTREAM_SECRET_PVALUES = frozenset(
    {"2", "196", "34", "406", "506", "606", "706", "806", "1359"}
)

# Never compared on replay: a recording logs in with the lab's real account, a replay
# with dummy parameters.
_ALWAYS_IGNORED = frozenset({"username"})

# OpenVPN's static (tls-auth / tls-crypt) key is a PEM-like block under a field named
# "tls" (pfSense REST API) or "key" (OPNsense): neither name says secret.
_PEM_PRIVATE_RE = re.compile(
    r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY|OpenVPN Static key V\d)-----.*?-----END \1-----",
    re.DOTALL,
)
# crypt(3) hashes: $1$ (md5), $2a/b/y$ (bcrypt), $5$/$6$ (sha), $y$ (yescrypt), argon2.
_CRYPT_HASH_RE = re.compile(r"\$(?:1|2[aby]|5|6|y|gy|7|argon2(?:id|i|d))\$[A-Za-z0-9./=$,+-]{8,}")
_XML_ELEMENT_RE = re.compile(r"<([A-Za-z_][\w.-]*)(\s[^<>]*)?>([^<]*)</\1>")
# A filled field of a web page's form: FreePBX's trunk page is only readable as HTML.
_HTML_INPUT_RE = re.compile(r"""<input\b(?:[^>"']|"[^"]*"|'[^']*')*>""", re.IGNORECASE)
_HTML_NAME_RE = re.compile(r"""\sname\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_HTML_VALUE_RE = re.compile(r"""(\svalue\s*=\s*)("[^"]+"|'[^']+')""", re.IGNORECASE)
# A password in a URL's userinfo: ``scheme://user:password@host`` (RTSP stream URLs).
_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^\s/:@'\"<>]*):([^\s/@'\"<>]+)@")

# The recording's own login. Wherever its exact value turns up in a cassette being
# saved, under any field name, it becomes REDACTED: an NVR names the account that
# logged in in its log search and online-user lists, which no field-name rule catches.
_LOGIN_ENVS = (
    "FREESDN_RECORD_USERNAME",
    "FREESDN_RECORD_PASSWORD",
    "FREESDN_RECORD_PEER_USERNAME",
    "FREESDN_RECORD_PEER_PASSWORD",
    "FREESDN_RECORD_WEB_USERNAME",
    "FREESDN_RECORD_WEB_PASSWORD",
    # A SIP account's secret a recording pushes to a phone (read from the lab PBX).
    "FREESDN_RECORD_SIP_SECRET",
)
_registered_login_values: set[str] = set()

# Response headers a cassette keeps; every other header is dropped when recording.
_KEPT_RESPONSE_HEADERS = frozenset({"content-type", "www-authenticate"})
# The default account every such box has. Not a secret, and scrubbing it as text would
# rewrite unrelated data: OpenWrt's ``system info`` reports rootfs usage under ``root``,
# paths hold ``/root``, words hold "admin". A password is scrubbed whatever it is.
_PUBLIC_ACCOUNT_NAMES = frozenset({"root", "admin"})
# A session id the device hands out in a reply (normalized like a secret name), then
# expects back where no field name says so: ubus takes it as the first positional
# ``params`` entry of every call. Its value is scrubbed like a login.
_SESSION_ID_NAMES = frozenset({"ubusrpcsession"})
_NO_SESSION = "0" * 32  # ubus's anonymous session, used for the login call itself


def register_login_value(value: str | None) -> None:
    """Scrub ``value`` from every cassette saved after this: a login that does not
    come from the recording environment (a controller row's, for one)."""
    if value:
        _registered_login_values.add(value)


def _register_session_ids(value: Any) -> None:
    """Register every session id a recorded reply hands out (see ``_SESSION_ID_NAMES``)."""
    if isinstance(value, dict):
        for k, v in value.items():
            norm = re.sub(r"[-_.\s]", "", str(k).lower())
            if norm in _SESSION_ID_NAMES and isinstance(v, str) and v and v != _NO_SESSION:
                register_login_value(v)
            else:
                _register_session_ids(v)
    elif isinstance(value, list):
        for v in value:
            _register_session_ids(v)


def _login_values() -> list[str]:
    values = {
        value
        for name in _LOGIN_ENVS
        if (value := os.environ.get(name, ""))
        and not (name.endswith("USERNAME") and value in _PUBLIC_ACCOUNT_NAMES)
    } | _registered_login_values
    # Also as a URL query or a form carries it (``!`` and ``#`` percent-encoded).
    values |= {urllib.parse.quote(v, safe="") for v in values}
    values |= {urllib.parse.quote_plus(v, safe="") for v in values}
    # Longest first, so a value that contains another one is replaced whole.
    return sorted((v for v in values if v), key=len, reverse=True)


def scrub_login(value: Any, logins: list[str]) -> Any:
    """Every occurrence of a login value becomes REDACTED: in strings, in keys, and in
    stored binary bodies (``{"b64": ...}``)."""
    if not logins:
        return value
    if isinstance(value, str):
        for login in logins:
            value = value.replace(login, REDACTED)
        return value
    if isinstance(value, dict):
        if set(value) == {"b64"} and isinstance(value["b64"], str):
            raw = base64.b64decode(value["b64"])
            for login in logins:
                raw = raw.replace(login.encode("utf-8"), REDACTED.encode("ascii"))
            return {"b64": base64.b64encode(raw).decode("ascii")}
        return {scrub_login(k, logins): scrub_login(v, logins) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_login(v, logins) for v in value]
    return value


def recording_enabled() -> bool:
    return os.environ.get(_RECORD_ENV, "").strip().lower() in {"1", "true", "yes"}


def external_cassette_dir() -> Path | None:
    """The off-repo cassette folder (``FREESDN_CASSETTE_DIR``), or None if unset."""
    raw = os.environ.get(_DIR_ENV, "").strip()
    return Path(raw) if raw else None


def is_secret_name(name: str) -> bool:
    """True when a field/parameter/tag name holds a secret value."""
    norm = re.sub(r"[-_.\s]", "", str(name).lower())
    return norm in _SECRET_EXACT_NAMES or any(part in norm for part in _SECRET_NAME_PARTS)


def sanitize_text(text: str) -> str:
    """Redact private keys, password hashes, secret-named XML elements and the values of
    secret-named fields of a web page in text."""
    text = _PEM_PRIVATE_RE.sub(lambda m: f"-----BEGIN {m.group(1)}-----{REDACTED}", text)
    text = _CRYPT_HASH_RE.sub(REDACTED, text)
    text = _URL_USERINFO_RE.sub(rf"\1:{REDACTED}@", text)

    def _element(m: re.Match[str]) -> str:
        if not is_secret_name(m.group(1)) or not m.group(3).strip():
            return m.group(0)
        return f"<{m.group(1)}{m.group(2) or ''}>{REDACTED}</{m.group(1)}>"

    def _input(m: re.Match[str]) -> str:
        name = _HTML_NAME_RE.search(m.group(0))
        # A form's CSRF token is sent back as read, and is worth nothing later.
        if not name or not is_secret_name(name.group(1)) or "csrf" in name.group(1).lower():
            return m.group(0)
        return _HTML_VALUE_RE.sub(rf'\1"{REDACTED}"', m.group(0))

    return _HTML_INPUT_RE.sub(_input, _XML_ELEMENT_RE.sub(_element, text))


def sanitize_data(value: Any, ignore_keys: frozenset[str] = frozenset()) -> Any:
    """Redact secret-named fields in decoded JSON; keys in ``ignore_keys`` become a
    placeholder too (used to drop volatile values from a replay comparison)."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        # A row that names its own field: a Grandstream phone's config_get answers
        # {alias, pvalue, value}, and a password's row is known by its alias alone.
        alias = value.get("alias")
        named_secret = isinstance(alias, str) and is_secret_name(alias)
        for k, v in value.items():
            if k in ignore_keys:
                out[k] = "IGNORED"
            elif named_secret and k == "value" and isinstance(v, str) and v:
                out[k] = REDACTED
            elif k == "pvalue" and isinstance(v, dict):
                out[k] = {
                    pk: REDACTED
                    if str(pk).removeprefix("P") in _GRANDSTREAM_SECRET_PVALUES
                    and isinstance(pv, str)
                    and pv
                    else sanitize_data(pv, ignore_keys)
                    for pk, pv in v.items()
                }
            elif is_secret_name(k) and isinstance(v, (dict, list)):
                out[k] = _redact_all(v)
            elif is_secret_name(k) and isinstance(v, str) and v:
                # Only text: a flag or a count under a secret-like name ("psk_enabled",
                # "token_ttl") holds no secret, and the adapter parses its type.
                out[k] = REDACTED
            else:
                out[k] = sanitize_data(v, ignore_keys)
        return out
    if isinstance(value, list):
        return [sanitize_data(v, ignore_keys) for v in value]
    if isinstance(value, str):
        return sanitize_text(value)
    return value


def _sent_secrets(content: bytes, content_type: str = "") -> frozenset[str]:
    """Every text a request body sends under a secret's name (JSON or a form): what the
    device's answer may quote back, a refusal's message naming the value it refused."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return frozenset()
    found: set[str] = set()

    def walk(value: Any, named: bool) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                walk(item, named or (isinstance(key, str) and is_secret_name(key)))
        elif isinstance(value, list):
            for item in value:
                walk(item, named)
        # Four characters at least: a shorter value would take ordinary text with it.
        elif named and isinstance(value, str) and len(value) >= 4 and value != REDACTED:
            found.add(value)

    if _is_form(content_type):
        for key, value in urllib.parse.parse_qsl(text, keep_blank_values=True):
            walk(value, is_secret_name(key))
    else:
        try:
            walk(json.loads(text), False)
        except ValueError:
            pass
    return frozenset(found)


def _sent_forms(sent: frozenset[str]) -> list[str]:
    """Each sent secret as an answer may quote it: as sent, and percent-encoded (an
    answer that is a form, or echoes a URL), longest first."""
    forms = set(sent)
    for secret in sent:
        forms.add(urllib.parse.quote(secret, safe=""))
        forms.add(urllib.parse.quote_plus(secret, safe=""))
    return sorted(forms, key=len, reverse=True)


def _without_sent(value: Any, sent: frozenset[str] | list[str]) -> Any:
    """``value`` with every quoted ``sent`` secret replaced by REDACTED, in keys and
    values, as sent or percent-encoded, longest first."""
    forms = _sent_forms(sent) if isinstance(sent, frozenset) else sent
    if not forms:
        return value
    if isinstance(value, dict):
        return {_without_sent(k, forms): _without_sent(v, forms) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_sent(v, forms) for v in value]
    if isinstance(value, str):
        for secret in forms:
            value = value.replace(secret, REDACTED)
    return value


def _redact_all(value: Any) -> Any:
    """Every text leaf of a secret-named container becomes REDACTED (structure kept)."""
    if isinstance(value, dict):
        return {k: _redact_all(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_all(v) for v in value]
    return REDACTED if isinstance(value, str) and value else value


def sanitize_query(query: str) -> str:
    if not query:
        return ""
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
    # A value under any name gets the text rules too, as a JSON string does: a PEM private
    # key in a form field named "key" (Proxmox's certificate upload) was stored whole.
    return urllib.parse.urlencode(
        [(k, REDACTED if is_secret_name(k) else sanitize_text(v)) for k, v in pairs]
    )


def _is_form(content_type: str) -> bool:
    return "application/x-www-form-urlencoded" in content_type.lower()


_BOUNDARY_RE = re.compile(r'boundary="?([^";]+)"?', re.IGNORECASE)
_DISPOSITION_PARAM_RE = re.compile(r'\b(name|filename)="([^"]*)"')


def _multipart_parts(raw: bytes, content_type: str) -> list[dict[str, Any]] | None:
    """A ``multipart/form-data`` body as its parts (name, filename, content type and
    the part's own sanitized body), without the boundary, which is random per request
    (TrueNAS's ``/_upload``). None when it does not parse as one."""
    if "multipart/form-data" not in content_type.lower():
        return None
    m = _BOUNDARY_RE.search(content_type)
    if not m:
        return None
    parts: list[dict[str, Any]] = []
    for chunk in raw.split(b"--" + m.group(1).encode())[1:]:
        if chunk.startswith(b"--"):
            return parts
        head, sep, body = chunk.removeprefix(b"\r\n").partition(b"\r\n\r\n")
        if not sep:
            return None
        headers: dict[str, str] = {}
        for line in head.decode("latin-1").split("\r\n"):
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()
        params = dict(_DISPOSITION_PARAM_RE.findall(headers.get("content-disposition", "")))
        part_type = headers.get("content-type", "")
        parts.append(
            {
                "name": params.get("name", ""),
                "filename": params.get("filename"),
                "content_type": part_type,
                "body": sanitize_body(body.removesuffix(b"\r\n"), part_type),
            }
        )
    return None


def sanitize_body(raw: bytes, content_type: str = "") -> dict[str, Any]:
    """The stored (sanitized) form of a request or response body."""
    parts = _multipart_parts(raw, content_type)
    if parts is not None:
        return {"multipart": parts}
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"b64": base64.b64encode(raw).decode("ascii")}
    if _is_form(content_type):
        return {"form": sanitize_query(text)}
    stripped = text.strip()
    if stripped[:1] in ("{", "["):
        try:
            return {"json": sanitize_data(json.loads(stripped))}
        except ValueError:
            pass
    return {"text": sanitize_text(text)}


def _decode_body(stored: dict[str, Any]) -> bytes:
    if "json" in stored:
        return json.dumps(stored["json"]).encode("utf-8")
    if "form" in stored:
        return str(stored["form"]).encode("utf-8")
    if "text" in stored:
        return str(stored["text"]).encode("utf-8")
    return base64.b64decode(stored.get("b64", ""))


def _comparable(stored: dict[str, Any], ignore_keys: frozenset[str]) -> Any:
    """A stored body in a form two recordings can be compared in."""
    if "multipart" in stored:
        return (
            "multipart",
            [
                (
                    p["name"],
                    p.get("filename"),
                    p.get("content_type"),
                    _comparable(p["body"], ignore_keys),
                )
                for p in stored["multipart"]
            ],
        )
    if "json" in stored:
        return ("json", sanitize_data(stored["json"], ignore_keys))
    if "form" in stored:
        pairs = urllib.parse.parse_qsl(str(stored["form"]), keep_blank_values=True)
        return ("form", sorted((k, "IGNORED" if k in ignore_keys else v) for k, v in pairs))
    if "text" in stored:
        return ("text", stored["text"])
    return ("b64", stored.get("b64", ""))


def _first_difference(expected: Any, got: Any, path: str = "$") -> str:
    """Where two comparable bodies first differ (a path, not the values)."""
    if type(expected) is not type(got):
        return f"{path}: {type(expected).__name__} recorded, {type(got).__name__} sent"
    if isinstance(expected, dict):
        for key in sorted(set(expected) | set(got), key=str):
            if key not in got:
                return f"{path}.{key}: recorded, not sent"
            if key not in expected:
                return f"{path}.{key}: sent, not recorded"
            if expected[key] != got[key]:
                return _first_difference(expected[key], got[key], f"{path}.{key}")
    if isinstance(expected, (list, tuple)):
        if len(expected) != len(got):
            return f"{path}: {len(expected)} items recorded, {len(got)} sent"
        for idx, (e, g) in enumerate(zip(expected, got, strict=True)):
            if e != g:
                return _first_difference(e, g, f"{path}[{idx}]")
    return f"{path}: value differs"


class CassetteNotReplaced(RuntimeError):
    """A recording got no successful answer and left the cassette on disk as it was."""


def _answered(interactions: Iterable[Any]) -> int:
    """How many recorded requests the device answered with a 2xx status."""
    count = 0
    for it in interactions:
        status = it.get("response", {}).get("status") if isinstance(it, dict) else None
        if isinstance(status, int) and 200 <= status < 300:
            count += 1
    return count


class Cassette:
    """A recorded list of (request -> response) interactions on disk."""

    def __init__(self, name: str, *, ignore_body_keys: Iterable[str] = ()) -> None:
        self.name = name
        self.interactions: list[dict[str, Any]] = []
        self.ignore_body_keys = frozenset(ignore_body_keys) | _ALWAYS_IGNORED
        self._used: set[int] = set()
        ext = external_cassette_dir()
        # Save target: the external lab dir when set (recording enforces it), else
        # the in-repo dir (only the shipped scrubbed samples are written there).
        self.save_path = (ext or IN_REPO_CASSETTE_DIR) / f"{name}.json"
        # Load order: the lab's private recordings first, then the in-repo sample.
        candidates = [p / f"{name}.json" for p in (ext, IN_REPO_CASSETTE_DIR) if p is not None]
        self.load_path: Path | None = next((p for p in candidates if p.exists()), None)

    def load(self) -> None:
        if self.load_path is None:
            raise FileNotFoundError(
                f"No cassette '{self.name}'. Record it against real hardware with "
                f"{_RECORD_ENV}=1 + {_DIR_ENV}=<off-repo folder>, or point {_DIR_ENV} "
                f"at an existing recordings folder."
            )
        self.interactions = json.loads(self.load_path.read_text(encoding="utf-8")).get(
            "interactions", []
        )
        self._used = set()

    def save(self) -> None:
        # A recording pointed at the wrong device (or none) gets refusals only; it must not
        # replace real answers. On 2026-12-09 a lab run started without a test selection
        # sent every vendor's recordings to one router and replaced 194 cassettes with its
        # 404s. A first recording of a refusal, or a re-recording with one real answer,
        # still saves.
        if self.save_path.exists() and not _answered(self.interactions):
            try:
                kept = _answered(
                    json.loads(self.save_path.read_text(encoding="utf-8")).get("interactions", [])
                )
            except (OSError, ValueError, AttributeError):
                kept = 0
            if kept:
                raise CassetteNotReplaced(
                    f"Recording '{self.name}' got no successful (2xx) answer in "
                    f"{len(self.interactions)} requests, so the cassette on disk ({kept} "
                    "successful answers) was kept. Check that the recording points at the "
                    "right device."
                )
        self.save_path.parent.mkdir(parents=True, exist_ok=True)
        meta = {
            "format": CASSETTE_FORMAT,
            "recorded_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sanitized": True,
            "login_scrubbed": True,
        }
        interactions = scrub_login(self.interactions, _login_values())
        self.save_path.write_text(
            json.dumps({"meta": meta, "interactions": interactions}, indent=2) + "\n",
            encoding="utf-8",
        )

    # ---- replay -----------------------------------------------------------
    def next_for(self, request: httpx.Request) -> httpx.Response:
        want = (request.method.upper(), request.url.path)
        candidates = [
            idx
            for idx, it in enumerate(self.interactions)
            if idx not in self._used and (it["request"]["method"], it["request"]["path"]) == want
        ]
        if not candidates:
            raise AssertionError(
                f"Cassette '{self.name}' has no recorded interaction for {want[0]} {want[1]} "
                f"(consumed {len(self._used)}/{len(self.interactions)}). The adapter made a "
                f"call the recording does not cover. Re-record against real hardware "
                f"({_RECORD_ENV}=1)."
            )
        chosen = next(
            (
                i
                for i in candidates
                if self._body_problem(self.interactions[i]["request"], request) is None
            ),
            candidates[0],
        )
        self._used.add(chosen)
        recorded = self.interactions[chosen]["request"]
        problem = self._body_problem(recorded, request)
        if problem is not None:
            raise AssertionError(
                f"Cassette '{self.name}' interaction {chosen} ({recorded['method']} "
                f"{recorded['path']}): the request body differs from the recorded one "
                f"({problem}). The adapter now sends something the device never accepted: "
                f"re-record against real hardware ({_RECORD_ENV}=1), or list volatile "
                f"fields in ignore_body_keys."
            )
        resp = self.interactions[chosen]["response"]
        return httpx.Response(
            resp["status"],
            headers=resp.get("headers", {}),
            content=_decode_body(resp["body"]),
            request=request,
            extensions={"reason_phrase": resp["reason"].encode("latin-1")}
            if resp.get("reason")
            else {},
        )

    def _body_problem(self, recorded: dict[str, Any], request: httpx.Request) -> str | None:
        """Where the request body (or a write's query) differs from the recorded one, or
        None when it matches (or the cassette predates stored request bodies)."""
        if "body" not in recorded:
            return None
        if recorded["method"] not in ("GET", "HEAD"):
            # A write's query names its target (pfSense deletes by ?id=N).
            def pairs(query: str) -> list[tuple[str, str]]:
                parsed = urllib.parse.parse_qsl(query, keep_blank_values=True)
                return sorted(
                    (k, "IGNORED" if k in self.ignore_body_keys else v) for k, v in parsed
                )

            sent_query = sanitize_query(request.url.query.decode() if request.url.query else "")
            if pairs(recorded.get("query", "")) != pairs(sent_query):
                return "query differs (a write's target)"
        sent = sanitize_body(request.content, request.headers.get("content-type", ""))
        expected = _comparable(recorded["body"], self.ignore_body_keys)
        got = _comparable(sent, self.ignore_body_keys)
        if expected == got:
            return None
        if expected[0] != got[0]:
            return f"$: {expected[0]} body recorded, {got[0]} body sent"
        return _first_difference(expected[1], got[1])

    # ---- record -----------------------------------------------------------
    def record(
        self,
        request: httpx.Request,
        status: int,
        headers: dict[str, str],
        body: bytes,
        reason: str = "",
    ) -> None:
        stored_request: dict[str, Any] = {
            "method": request.method.upper(),
            "path": request.url.path,
            "query": sanitize_query(request.url.query.decode() if request.url.query else ""),
        }
        # Every non-GET body is kept, an empty one too, so a write that starts sending
        # a body (or stops) fails its replay.
        if request.content or request.method.upper() not in ("GET", "HEAD"):
            stored_request["body"] = sanitize_body(
                request.content, request.headers.get("content-type", "")
            )
        content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        try:
            _register_session_ids(json.loads(body))
        except ValueError:
            pass
        # A secret's name masks it where it stands; a device's answer can still quote the
        # value sent (a refusal naming it), so what was sent is masked in the answer too.
        sent = _sent_secrets(request.content, request.headers.get("content-type", ""))
        stored_body = _without_sent(sanitize_body(body, content_type), sent)
        reason = _without_sent(reason, sent)
        self.interactions.append(
            {
                "request": stored_request,
                "response": {
                    "status": status,
                    # Drop hop-by-hop / volatile headers; keep content-type for realism and a
                    # 401's digest challenge (realm, nonce, qop: no credential), without
                    # which a digest-auth device (Hikvision, Grandstream, ONVIF) cannot replay.
                    "headers": {
                        k: _without_sent(v, sent)
                        for k, v in headers.items()
                        if k.lower() in _KEPT_RESPONSE_HEADERS
                    },
                    "body": stored_body,
                },
            }
        )
        if status >= 400 and reason:
            # A refusal's status line can be the only place a device says why: Proxmox
            # answers "403 Permission check failed (/, Sys.Console)" and FreeSDN names the
            # missing privilege from it (lab VE 9.3.1, 2026-12-08).
            self.interactions[-1]["response"]["reason"] = reason[:200]


class _RecordTransport(httpx.AsyncBaseTransport):
    """Forwards to real hardware, buffers + records each response into the cassette."""

    def __init__(self, cassette: Cassette, inner: httpx.AsyncBaseTransport) -> None:
        self._cassette = cassette
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await request.aread()  # keep the body for the recording
        resp = await self._inner.handle_async_request(request)
        body = await resp.aread()  # decoded: gzip/deflate already undone
        await resp.aclose()
        reason = resp.extensions.get("reason_phrase", b"")
        self._cassette.record(
            request, resp.status_code, dict(resp.headers), body, reason.decode("latin-1")
        )
        # The body is plain now, so its encoding and length headers no longer
        # describe it (pfSense's nginx gzips JSON; kept, the client decoded the
        # plain body again and failed with a zlib error).
        headers = [
            (k, v)
            for k, v in resp.headers.multi_items()
            if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")
        ]
        return httpx.Response(
            resp.status_code,
            headers=headers,
            content=body,
            request=request,
            extensions={"reason_phrase": reason} if reason else {},
        )


_JSON_CONTENT_TYPE = re.compile(r"^application/(?:[\w.+-]+?\+)?json")


class _AiohttpReplayResponse:
    """A recorded reply in the shape of the ``aiohttp.ClientResponse`` parts the aiohttp
    adapters use: status, headers, ``read``/``text``/``json`` (with aiohttp's content-type
    check), ``raise_for_status`` and the context-manager protocol."""

    def __init__(self, method: str, url: Any, resp: httpx.Response) -> None:
        import aiohttp
        from multidict import CIMultiDict, CIMultiDictProxy
        from yarl import URL

        self.method = method
        self.url = self.real_url = URL(str(url))
        self.status = resp.status_code
        self.reason = resp.reason_phrase
        self.headers = CIMultiDictProxy(CIMultiDict(resp.headers.multi_items()))
        self.history: tuple[Any, ...] = ()
        self.cookies: http.cookies.SimpleCookie = http.cookies.SimpleCookie()
        self.request_info = aiohttp.RequestInfo(
            self.url, method, CIMultiDictProxy(CIMultiDict()), self.url
        )
        self.closed = False
        self._body = resp.content

    @property
    def ok(self) -> bool:
        return self.status < 400

    @property
    def content_type(self) -> str:
        raw = self.headers.get("Content-Type", "application/octet-stream")
        return raw.split(";", 1)[0].strip().lower()

    @property
    def charset(self) -> str | None:
        found = re.search(r"charset=([^;\s]+)", self.headers.get("Content-Type", ""), re.I)
        return found.group(1).strip('"') if found else None

    async def read(self) -> bytes:
        return self._body

    async def text(self, encoding: str | None = None, errors: str = "strict") -> str:
        return self._body.decode(encoding or self.charset or "utf-8", errors)

    async def json(
        self,
        *,
        encoding: str | None = None,
        loads: Any = json.loads,
        content_type: str | None = "application/json",
    ) -> Any:
        import aiohttp

        if content_type:
            expected = (
                bool(_JSON_CONTENT_TYPE.match(self.content_type))
                if content_type == "application/json"
                else content_type in self.content_type
            )
            if not expected:
                raise aiohttp.ContentTypeError(
                    self.request_info,
                    self.history,
                    status=self.status,
                    message=f"Attempt to decode JSON with unexpected mimetype: {self.content_type}",
                    headers=self.headers,
                )
        if not self._body.strip():
            return None
        return loads(self._body.decode(encoding or self.charset or "utf-8"))

    def raise_for_status(self) -> None:
        import aiohttp

        if not self.ok:
            raise aiohttp.ClientResponseError(
                self.request_info,
                self.history,
                status=self.status,
                message=self.reason or "",
                headers=self.headers,
            )

    def release(self) -> None:
        self.closed = True

    def close(self) -> None:
        self.closed = True

    async def wait_for_close(self) -> None:
        return None

    async def __aenter__(self) -> _AiohttpReplayResponse:
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.release()


def _as_httpx_request(method: str, url: Any, kwargs: Mapping[str, Any]) -> httpx.Request:
    """The ``httpx.Request`` an aiohttp call stands for (for storage and body checks)."""
    headers = httpx.Headers(dict(kwargs.get("headers") or {}))
    params = kwargs.get("params")
    data, body = kwargs.get("data"), kwargs.get("json")
    if body is not None:
        return httpx.Request(method, str(url), params=params, headers=headers, json=body)
    content: bytes | str | None = None
    if isinstance(data, (bytes, str)):
        content = data
    elif isinstance(data, (Mapping, list, tuple)):
        pairs = list(data.items()) if isinstance(data, Mapping) else list(data)
        content = urllib.parse.urlencode(pairs, doseq=True)
        if "content-type" not in headers:
            headers["content-type"] = "application/x-www-form-urlencoded"
    elif data is not None:
        raise NotImplementedError(
            f"the cassette harness does not store an aiohttp {type(data).__name__} body"
        )
    return httpx.Request(method, str(url), params=params, headers=headers, content=content)


def _aiohttp_request(cassette: Cassette, record: bool) -> Any:
    """A stand-in for ``aiohttp.ClientSession._request`` that records or replays."""
    import aiohttp

    original = aiohttp.ClientSession._request

    async def _request(session: Any, method: str, str_or_url: Any, **kwargs: Any) -> Any:
        url = session._build_url(str_or_url)
        request = _as_httpx_request(method, url, kwargs)
        if record:
            resp = await original(session, method, str_or_url, **kwargs)
            body = await resp.read()  # aiohttp keeps it: the caller still reads it
            cassette.record(request, resp.status, dict(resp.headers), body)
            return resp
        replayed = _AiohttpReplayResponse(method.upper(), url, cassette.next_for(request))
        wanted = kwargs.get("raise_for_status")
        if wanted is True or (wanted is None and session._raise_for_status is True):
            replayed.raise_for_status()
        return replayed

    return _request


# A SOAP request's WS-Security header (any namespace prefix, empty one included).
_WS_SECURITY_RE = re.compile(
    rb"<(?P<prefix>(?:[\w.-]+:)?)Security\b[^>]*?(?:/>|>.*?</(?P=prefix)Security\s*>)", re.S
)


def _without_ws_security(body: bytes) -> bytes:
    """A SOAP request body without its WS-Security header: the nonce and timestamp in it
    change on every call, and its password digest must never be stored."""
    return _WS_SECURITY_RE.sub(b"", body)


def _requests_send(cassette: Cassette, record: bool) -> Any:
    """A stand-in for ``requests.Session.send`` that records or replays (ONVIF's zeep)."""
    import requests

    original = requests.Session.send

    def send(session: Any, request: Any, **kwargs: Any) -> Any:
        body = request.body
        raw = body.encode("utf-8") if isinstance(body, str) else (body or b"")
        content_type = request.headers.get("Content-Type", "")
        stand_in = httpx.Request(
            (request.method or "GET").upper(),
            request.url,
            headers={"content-type": content_type} if content_type else {},
            content=_without_ws_security(raw),
        )
        if record:
            resp = original(session, request, **kwargs)
            cassette.record(
                stand_in, resp.status_code, dict(resp.headers), resp.content, resp.reason or ""
            )
            return resp
        replayed = cassette.next_for(stand_in)
        out = requests.Response()
        out.status_code = replayed.status_code
        out.headers = requests.structures.CaseInsensitiveDict(replayed.headers)
        out._content = replayed.content
        out._content_consumed = True
        out.url = request.url
        out.request = request
        out.reason = replayed.reason_phrase
        out.encoding = requests.utils.get_encoding_from_headers(out.headers)
        return out

    return send


@contextmanager
def use_cassette(
    name: str, *, verify_ssl: bool = False, ignore_body_keys: Iterable[str] = ()
) -> Iterator[Cassette]:
    """Inject a record-or-replay transport into every ``httpx.AsyncClient`` built inside
    (and into every ``aiohttp.ClientSession`` call and ``requests.Session.send`` made
    inside).

    Replay (default): serves recorded responses and checks recorded request bodies; no
    hardware needed; safe in CI. Record (``FREESDN_RECORD_FIXTURES=1``): forwards to real
    hardware and writes the sanitized cassette. ``ignore_body_keys`` names JSON/form
    fields whose values are not compared on replay (values that change every run);
    ``username`` is never compared (recordings log in with the lab's account).
    """
    cassette = Cassette(name, ignore_body_keys=ignore_body_keys)
    record = recording_enabled()
    if record:
        # Recording captures REAL device responses (lab fingerprints) — force it
        # to a folder outside the repo so a capture can never be committed.
        if external_cassette_dir() is None:
            raise RuntimeError(
                f"Recording requires {_DIR_ENV} set to a folder OUTSIDE the repo. "
                "Real-device cassettes contain lab fingerprints (MACs/IPs/serials) "
                "and must not land in git."
            )
        transport: httpx.AsyncBaseTransport = _RecordTransport(
            cassette, httpx.AsyncHTTPTransport(verify=verify_ssl)
        )
    else:
        try:
            cassette.load()
        except FileNotFoundError:
            # No lab recording available (public CI / contributor): skip, never fail.
            import pytest

            pytest.skip(
                f"no cassette '{name}' — set {_DIR_ENV} to your recordings folder, "
                f"or record with {_RECORD_ENV}=1 (in your lab)."
            )
        transport = httpx.MockTransport(cassette.next_for)

    original = httpx.AsyncClient

    def _patched(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = transport
        # `verify`/`cert`/`proxies` only apply to the default transport, which we override.
        kwargs.pop("verify", None)
        return original(*args, **kwargs)

    httpx.AsyncClient = _patched  # type: ignore[misc,assignment]
    try:
        import aiohttp
    except ImportError:  # pragma: no cover - aiohttp is a runtime dependency
        aiohttp = None  # type: ignore[assignment]
    original_request = aiohttp.ClientSession._request if aiohttp else None
    if aiohttp is not None:
        aiohttp.ClientSession._request = _aiohttp_request(cassette, record)  # type: ignore[method-assign]
    import requests

    original_send = requests.Session.send
    requests.Session.send = _requests_send(cassette, record)  # type: ignore[method-assign]
    try:
        yield cassette
    finally:
        httpx.AsyncClient = original  # type: ignore[misc,assignment]
        if aiohttp is not None:
            aiohttp.ClientSession._request = original_request  # type: ignore[method-assign]
        requests.Session.send = original_send  # type: ignore[method-assign]
        if record:
            cassette.save()
