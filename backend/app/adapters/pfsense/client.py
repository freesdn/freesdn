# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - pfSense API Client
==================================

Low-level async HTTP client for the pfSense REST API package v2 (pfrest,
``pfSense-pkg-RESTAPI`` 2.x), written against the package's OpenAPI spec for
release 2.11.1 on pfSense CE 2.8.1+. Every request goes to ``/api/v2/...``;
the retired v1 package is not supported.

The v2 contract this client follows
-----------------------------------
* **Auth.** ``X-API-Key: <key>`` (KeyAuth) or HTTP Basic with a local pfSense
  user (BasicAuth); JWT is not used. v1's ``Authorization: <id> <token>``
  header is gone and v2 keys have no secret. The firewall decides which
  methods it accepts (REST API settings ``auth_methods``; the package default
  is BasicAuth only, KeyAuth must be enabled there).
* **Envelope.** Success and error alike: ``{code, status, response_id,
  message, data, _links}``. ``data`` is returned; an error raises
  :class:`PfSenseAPIError` carrying ``status_code`` and ``response_id``.
* **Plural vs singular.** Plural paths list (``GET /firewall/rules``).
  Singular paths create (``POST``), update (``PATCH``, ``id`` in the JSON
  body) and read or delete one object (``GET``/``DELETE``, ``id`` as a query
  parameter). ``PUT`` on a plural path REPLACES EVERY OBJECT of that kind and
  a plural ``DELETE`` deletes everything a query matches: the client refuses
  ``PUT`` outright and refuses any ``DELETE`` that does not name one ``id``.
* **Ids are positions.** An object ``id`` is its index in the config array:
  deleting or reordering an earlier object shifts it. Every update and delete
  re-reads the list right before writing, resolves the current id from a
  stable key (rule ``tracker``, alias ``name``, VLAN ``if`` + ``tag``, static
  mapping MAC, host override host + domain, service ``name``), refuses when
  the key matches nothing or several objects, and checks the object pfSense
  reports back. Interface and DHCP-server ids are config keys (``lan``,
  ``opt1``), which do not shift.
* **Pending changes.** Firewall (rules, aliases, NAT), DHCP server, DNS
  resolver and interface changes stay pending until their subsystem is
  applied (``/firewall/apply``, ``/services/dhcp_server/apply``,
  ``/services/dns_resolver/apply``, ``/interface/apply``). VLAN changes apply
  immediately. Each write method documents who applies: the caller (the
  staged appliers and the adapter apply firewall rules, aliases and DNS
  overrides themselves) or the method (``apply=True`` default) where no
  caller does.
* **Not in v2.** ``/system/firmware``, ``/diagnostics/traceroute`` and
  ``/diagnostics/dns_lookup`` do not exist; those methods raise
  :class:`CapabilityNotSupportedError` before any request.
"""

import asyncio
import base64
import contextlib
import hashlib
import logging
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from http import HTTPStatus
from typing import Any

import httpx

from app.adapters.apply_context import (
    FORCE_DOES_NOT_LIFT_READ_ONLY,
    count_device_read,
    count_device_write,
    read_only_refuses_write,
)
from app.adapters.base import kept_kind_reason
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterReadOnlyError,
    AdapterRefusedError,
    AdapterTimeoutError,
    CapabilityNotSupportedError,
)
from app.adapters.http_utils import CircuitBreaker
from app.adapters.pfsense import refs
from app.adapters.route_gateway import as_address, family_of, named_by_address, why_not_named
from app.adapters.sent_secrets import own_secrets, without_sent_secrets
from app.adapters.validation import validate_id
from app.core.http_client import build_async_client
from app.core.redaction import secret_values
from app.core.url_host import url_host

logger = logging.getLogger(__name__)

#: The only REST API package major version this client implements.
SUPPORTED_API_VERSION = "v2"


# pfSense API paths follow ``/api/v2/<section>/...``. Reject anything
# outside the safe-path regex before httpx sees it — this single
# chokepoint covers every interpolation site in the adapter.
#
# This regex is DELIBERATELY tight. ``?``/``=``/``&``/``%`` are NOT
# permitted: every query param MUST flow through httpx's ``params=``
# kwarg so a caller-supplied value (e.g. an alias name carrying
# ``foo&id=99``) cannot smuggle additional selectors into the URL.
# Mirrors the OPNsense client's pattern.
_SAFE_PATH_RE = re.compile(r"^/?[A-Za-z0-9_./\-:]+/?$")


def _validate_path(path: str) -> None:
    """Reject paths that contain traversal payloads or control chars."""
    if not path or not _SAFE_PATH_RE.match(path):
        raise AdapterError(
            f"unsafe pfSense API path: {path!r}",
            adapter_id="pfsense",
        )
    # A lone "." is taken out by the HTTP client: the path then names the collection (E1916).
    if ".." in path or "." in path.split("/"):
        raise AdapterError(
            f"path traversal segment in pfSense API path: {path!r}",
            adapter_id="pfsense",
        )


# HTTP methods that mutate state — subject to the dual-gate.
_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# The REST package runs ping as a POST, but it changes nothing on the
# firewall. Classified as a read so it works in read-only mode without
# borrowing ``force`` (which no longer lifts the read-only lock).
#
# ``traceroute`` and ``dns_lookup`` do not exist in REST API v2: the client
# methods for them raise CapabilityNotSupportedError before any request. The
# names stay exempt because they are non-mutating by name and an exact-path
# exemption can never cover a write (tests/adapters/test_read_only_hard_lock.py
# still pins them).
_READ_POST_PATHS: frozenset[str] = frozenset(
    {"/diagnostics/ping", "/diagnostics/traceroute", "/diagnostics/dns_lookup"}
)


def _is_adapter_read_only() -> bool:
    """Returns True (default-safe) unless ``ADAPTER_READ_ONLY=false``.

    pfSense respects ONLY ``ADAPTER_READ_ONLY``. The Omada-era
    ``OMADA_READ_ONLY`` flag is intentionally NOT consulted here — the
    previous OR-fallback meant an operator who wanted writes on pfSense
    while keeping Omada locked could not get them: any environment with
    ``OMADA_READ_ONLY=true`` (the default for fleets that haven't
    deliberately opened it) would force pfSense closed too. Each
    adapter now respects its own flag; cross-adapter read-only is
    expressed via ``ADAPTER_READ_ONLY``.
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


_ERROR_MESSAGE_MAX = 200
_SECRETY_TOKENS: tuple[str, ...] = ("password", "secret", "passwd", "token", "key")


def _sanitize_error_message(msg: str) -> str:
    """Strip secret-looking tokens, then truncate.

    pfSense controllers echo offending request payloads back inside
    error messages — including, sometimes, partial password material
    when an auth submission was malformed. Strip FIRST so a long
    secret token straddling the 200-char boundary gets fully masked,
    THEN truncate to bound message length. Reversing the order leaks
    the head of long secrets through the truncation cut.
    """
    if not msg:
        return msg
    out_parts: list[str] = []
    # Split on whitespace to evaluate each token; keep it simple so the
    # operator still gets enough context to debug a real error.
    for token in msg.split():
        lower = token.lower()
        if any(t in lower for t in _SECRETY_TOKENS):
            out_parts.append("***")
        else:
            out_parts.append(token)
    sanitized = " ".join(out_parts)
    return sanitized[:_ERROR_MESSAGE_MAX]


def _record_request_metric(method: str, outcome: str) -> None:
    try:
        from app.core.metrics import adapter_requests_total

        adapter_requests_total.labels(adapter="pfsense", method=method, outcome=outcome).inc()
    except Exception:
        pass


def _record_latency(method: str, latency_seconds: float) -> None:
    try:
        from app.core.metrics import adapter_request_duration

        adapter_request_duration.labels(adapter="pfsense", method=method).observe(latency_seconds)
    except Exception:
        pass


def _record_error(error_type: str) -> None:
    try:
        from app.core.metrics import adapter_errors_total

        adapter_errors_total.labels(adapter="pfsense", error_type=error_type).inc()
    except Exception:
        pass


#: Sent with every request. No Content-Type: pfREST takes a request's parameters
#: from its JSON body whenever the type says JSON, so a GET or DELETE carrying it
#: lost its query string (every delete failed with MODEL_ID_REQUIRED_FOR_REFRESH,
#: every limit and filter was ignored; found on the 27.01 lab pfSense CE 2.8.1
#: with pfREST 2.11.1). httpx sets it itself on a request with a ``json=`` body.
DEFAULT_HEADERS = {"Accept": "application/json"}

#: How long an interface apply may take, and how often to ask (seconds).
INTERFACE_APPLY_WAIT_SECONDS = 60.0
INTERFACE_APPLY_POLL_SECONDS = 1.0


class PfSenseAPIError(AdapterError):
    """pfSense API error with HTTP context.

    An AdapterError like the other vendors' ``*APIError``: one that escapes an
    endpoint answers 502, or the device's own 4xx, instead of a 500.
    """

    def __init__(
        self,
        message: str,
        status_code: int | None = None,
        response: dict | None = None,
        response_id: str | None = None,
    ):
        super().__init__(message, adapter_id="pfsense")
        self.status_code = status_code
        self.response = response
        self.response_id = response_id


def _acknowledged(answer: dict[str, Any]) -> bool:
    """pfREST's success envelope: ``status`` "ok" or a 2xx ``code`` (v2 sends both).
    A ``code`` of 202 is accepted, not done, one of 206 part of an answer, and one that
    is not a number says nothing: none acknowledges a change (``206.0`` is 206).
    """
    status = answer.get("status")
    present, code = _envelope_code(answer)
    if present and (code is None or code in (202, 206)):
        return False
    return (isinstance(status, str) and status.strip().lower() == "ok") or (
        code is not None and 200 <= code < 300
    )


def _envelope_code(answer: dict[str, Any]) -> tuple[bool, int | None]:
    """Whether pfREST's envelope carries a ``code``, and the code as a number: an
    integer, its digits, or a float without a fraction (``206.0`` is 206). A code that
    is there and is none of those, ``null`` included, is ``(True, None)``: it says
    nothing either way (a null code read as no code let ``ok`` acknowledge a write).
    """
    if "code" not in answer:
        return False, None
    raw = answer["code"]
    if raw is None:
        return True, None
    if isinstance(raw, bool):
        return True, None
    if isinstance(raw, int):
        return True, raw
    if isinstance(raw, float) and raw.is_integer():
        return True, int(raw)
    if isinstance(raw, str) and raw.strip().isascii() and raw.strip().isdigit():
        return True, int(raw.strip())
    return True, None


def _envelope_status(answer: dict[str, Any]) -> tuple[bool, str | None]:
    """Whether pfREST's envelope carries a ``status``, and the status as it reads it:
    its text, without spaces around it, in lower case; None for one that is not text."""
    if "status" not in answer:
        return False, None
    raw = answer["status"]
    return True, raw.strip().lower() if isinstance(raw, str) else None


def _unclear_envelope(
    status: str | None, present: bool, code: int | None, *, status_present: bool = False
) -> str | None:
    """Why an envelope is neither a whole answer nor a refusal, or None: a code that is
    not a number, one of 206 (part of an answer) or 202 (accepted, not done), a status
    and a code that disagree (``{"status":"error","code":206}`` was read as a refusal
    and a group undid its other members after a write pfSense may have made in part),
    or a status that is neither ``ok`` nor
    ``error`` (``status_present``): ``"pending"`` beside a code of 200 says the change
    is not done, and a status that is not text says nothing.
    """
    if status_present and status not in ("ok", "error"):
        return "a status that is neither ok nor error"
    if present and code is None:
        return "a code that is not a number"
    if code == 206:
        return "part of its answer (code 206)"
    if code == 202:
        return "an answer it accepted and did not finish (code 202)"
    if code is not None and (code < 200 or 300 <= code < 400):
        # Neither done nor refused: an informational or a redirect code (pfREST
        # repeats the HTTP status, and this client follows no redirect).
        return f"a code of {code}, neither a success nor a refusal"
    if code is not None and status in ("ok", "error") and (status == "error") != (code >= 400):
        return f"a status of {status} and a code of {code}"
    return None


def _body_disagrees(response: Any) -> bool:
    """``_envelope_disagrees`` for an error response's JSON body; False for a body that
    is not a JSON object."""
    try:
        body = response.json()
    except ValueError:
        return False
    return isinstance(body, dict) and _envelope_disagrees(body, response.status_code)


#: pfREST's ``status`` in a refusal: the reason of the 4xx it repeats ("bad request",
#: "unauthorized", "not found", ...) or "error". A server error's reason ("server
#: error", "gateway timeout") under a 4xx is no refusal: a write so answered may have been
#: made.
_REFUSAL_STATUSES = frozenset(
    {each.phrase.lower() for each in HTTPStatus if 400 <= each.value < 500}
    | {"error", "unprocessable content", "unprocessable entity"}
)


def _envelope_disagrees(answer: dict[str, Any], http_status: int) -> bool:
    """Whether an error answer's envelope says something its HTTP status does not:
        a status that is no error (``ok``, ``pending``, a null), or a code that is not the
        HTTP status (pfREST repeats it), a code that is not a number included.
        ``{"status":"ok","code":202}`` under an HTTP 400 was read as a refusal,
        and so was ``{"status":"pending","code":401}`` under a 401
    : a write so answered may have been made."""
    if "status" in answer:
        status = answer["status"]
        if not (isinstance(status, str) and status.strip().lower() in _REFUSAL_STATUSES):
            return True
    present, code = _envelope_code(answer)
    return present and code != http_status


class PfSenseRefusedError(PfSenseAPIError, AdapterRefusedError):
    """pfSense refused a write and said why ("An alias with this name already exists"), or
    FreeSDN refused it from what pfSense listed (nothing there by that name, two that are
    the same). Nothing was changed. The text is for the person who asked: a staged change
    that failed keeps it as its reason, where it said only ``PfSenseAPIError`` (E1601)."""


def _error_type(code: int | None, response_id: Any, *, is_write: bool) -> type[PfSenseAPIError]:
    """What a 4xx answer to a request is. pfREST gives each of its own refusals a
    ``response_id``; a proxy's page or a bare text has none. Too slow (408) or too many
    requests (429) says nothing about the change."""
    refused = is_write and isinstance(response_id, str) and response_id
    if refused and code is not None and 400 <= code < 500 and code not in (408, 429):
        return PfSenseRefusedError
    return PfSenseAPIError


class PfSenseReferenceError(AdapterError):
    """The caller named an object in a way that can name none (a VLAN tag of 5000): refused
    before any request, so it is their input and not a fault of the firewall (E1711)."""

    status_code = 422


class PfSenseOtherObjectError(PfSenseAPIError):
    """pfSense says that a write changed another object than the one it was meant for: the
    list moved between the lookup and the write (``_confirm_identity``)."""


class PfSenseUnreadableWriteError(PfSenseAPIError, AdapterOutcomeUnknownError):
    """A write that pfSense answered with something other than JSON: it may have
    been made, so the staging chokepoint keeps it for reconciliation."""


# ── stable-key helpers ───────────────────────────────────────────────────

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}$")
_VLANIF_RE = re.compile(r"^([A-Za-z0-9_]+)\.(\d{1,4})$")

# pfSense v1 field names that FreeSDN callers still send (the firewall
# module's rule translation, older staged payloads) mapped to their v2
# names. Applied only when the v2 name is absent.
_V1_RULE_KEYS: dict[str, str] = {
    "src": "source",
    "dst": "destination",
    "srcport": "source_port",
    "dstport": "destination_port",
}
_V1_PORT_FORWARD_KEYS: dict[str, str] = {
    **_V1_RULE_KEYS,
    "local-port": "local_port",
}


def _norm(value: Any) -> Any:
    """Comparable form of a field value (identity checks, generic matches)."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return value.strip().lower()
    if isinstance(value, (list, tuple)):
        return tuple(_norm(v) for v in value)
    return value


def _same(a: Any, b: Any) -> bool:
    return _norm(a) == _norm(b)


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _norm_mac(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", ":")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _tracker_ref(value: Any) -> int:
    """A firewall rule reference: its ``tracker``, never its list position."""
    ref = _int_or_none(value)
    if ref is None or ref < 0:
        raise PfSenseReferenceError(
            "a pfSense firewall rule is addressed by its tracker (a non-negative "
            "integer); REST API v2 ids are list positions that shift",
            adapter_id="pfsense",
        )
    return ref


def _rule_key(value: Any) -> dict[str, Any]:
    """The fields that pick one firewall rule: its ``tracker`` and, for a rule
    whose tracker another rule shares, that rule's own fields (the fields of a
    gateway page ``rule_ref``, see ``refs.ROW_KEYS["firewall_rules"]``)."""
    if isinstance(value, Mapping):
        fields = _mapping_ref(
            value, "firewall rule", "{'tracker': 1700000000, 'destination_port': '22'}"
        )
        return {**fields, "tracker": _tracker_ref(fields.get("tracker"))}
    return {"tracker": _tracker_ref(value)}


def _rule_matches(row: Mapping[str, Any], key: Mapping[str, Any]) -> bool:
    # Both sides as a reference carries them: a floating rule on several
    # interfaces is one text there, not a list.
    return _int_or_none(row.get("tracker")) == key["tracker"] and all(
        _same(refs.scalar(row.get(k)), refs.scalar(v)) for k, v in key.items() if k != "tracker"
    )


def _rule_what(key: Mapping[str, Any]) -> str:
    others = ", ".join(f"{k}={v!r}" for k, v in key.items() if k != "tracker")
    return f"firewall rule with tracker {key['tracker']}" + (f" ({others})" if others else "")


# Several rules on one tracker: pfSense makes a tracker from the clock in seconds.
_SHARED_TRACKER = (
    "pfSense gave these rules one tracker (rules made in the same second, as "
    "EasyRule does, share it). Reload the rules: FreeSDN then addresses each of "
    "them by its own fields as well."
)


def _mapping_ref(ref: Any, what: str, example: str) -> dict[str, Any]:
    """A field-match reference for objects that have no stable scalar key."""
    if not isinstance(ref, Mapping) or not ref:
        raise PfSenseReferenceError(
            f"a pfSense {what} has no stable numeric id in REST API v2 (ids are "
            f"list positions that shift); address it by its fields, e.g. {example}",
            adapter_id="pfsense",
        )
    if "id" in ref:
        raise PfSenseReferenceError(
            f"a pfSense {what} reference must not carry 'id': REST API v2 ids are "
            "list positions, not identities",
            adapter_id="pfsense",
        )
    return {str(k): v for k, v in ref.items()}


def _vlan_ref(ref: Any) -> tuple[str | None, int]:
    """``(parent interface or None, tag)`` from a tag, ``igb0.100`` or a mapping."""
    parent: Any = None
    tag: Any = ref
    if isinstance(ref, Mapping):
        parent = ref.get("if") or ref.get("parent") or ref.get("parent_if")
        tag = ref.get("tag")
    elif isinstance(ref, str) and _VLANIF_RE.match(ref.strip()):
        m = _VLANIF_RE.match(ref.strip())
        parent, tag = m.group(1), m.group(2)
    tag_int = _int_or_none(tag)
    if tag_int is None or not 1 <= tag_int <= 4094:
        raise PfSenseReferenceError(
            "a pfSense VLAN is addressed by its tag (1-4094), optionally with its "
            "parent interface; REST API v2 ids are list positions that shift",
            adapter_id="pfsense",
        )
    if parent is not None:
        validate_id(str(parent), label="interface")
        parent = str(parent)
    return parent, tag_int


def _static_mapping_ref(ref: Any, interface: str | None) -> tuple[str, str | None]:
    """``(normalized MAC, parent interface or None)`` for a DHCP static mapping."""
    parent: Any = interface
    mac: Any = ref
    if isinstance(ref, Mapping):
        mac = ref.get("mac")
        parent = parent or ref.get("parent_id") or ref.get("interface")
    if isinstance(mac, bool) or not isinstance(mac, str) or not _MAC_RE.match(mac.strip()):
        raise PfSenseReferenceError(
            "a pfSense DHCP static mapping is addressed by its MAC address (and "
            "optionally its interface); REST API v2 ids are list positions that shift",
            adapter_id="pfsense",
        )
    if parent is not None:
        validate_id(str(parent), label="interface")
        parent = str(parent)
    return _norm_mac(mac), parent


def service_ref(service: dict[str, Any]) -> str | None:
    """What a service is addressed by when pfSense lists several of its name (every
    OpenVPN instance is ``openvpn``; E543): the name and a short digest of its
    description, the only other thing the list says about it. None without one. Its
    ``id`` is a place in the list, which another instance can have a moment later."""
    name, description = service.get("name"), service.get("description")
    if not name or not description:
        return None
    return f"{name}.{hashlib.sha256(str(description).encode()).hexdigest()[:10]}"


def _told_apart(services: list[dict[str, Any]]) -> str:
    """How to name one of several services of the same name, or that nothing does."""
    refs = [service_ref(s) for s in services]
    if None in refs or len(set(refs)) != len(refs):
        return (
            "pfSense describes them alike, so nothing tells them apart: give each instance "
            "its own description in pfSense first"
        )
    return "Name one of them: " + ", ".join(
        f"{ref} ({s['description']})" for ref, s in zip(refs, services, strict=True)
    )


def _host_override_ref(ref: Any) -> tuple[str, str]:
    """``(host, domain)``, lower-cased, for a DNS resolver host override."""
    host: Any = None
    domain: Any = None
    if isinstance(ref, Mapping):
        host, domain = ref.get("host"), ref.get("domain")
    elif isinstance(ref, (tuple, list)) and len(ref) == 2:
        host, domain = ref
    if not isinstance(host, str) or not isinstance(domain, str) or not domain.strip():
        raise PfSenseReferenceError(
            "a pfSense DNS host override is addressed by host and domain, e.g. "
            "{'host': 'www', 'domain': 'example.com'}; REST API v2 ids are list "
            "positions that shift",
            adapter_id="pfsense",
        )
    return host.strip().lower(), domain.strip().lower()


def _one(value: Any) -> Any:
    """A single-entry list as its entry (v2 lists some scalar fields)."""
    if isinstance(value, (list, tuple)) and len(value) == 1:
        return value[0]
    return value


def _fields_match(row: Mapping[str, Any], key: Mapping[str, Any]) -> bool:
    return all(_same(_one(row.get(k)), _one(v)) for k, v in key.items())


def _after(key: Mapping[str, Any], payload: Mapping[str, Any]) -> dict[str, Any]:
    """The identifying fields an object will have once ``payload`` is written."""
    return {k: payload.get(k, v) for k, v in key.items()}


def _told_alike(a: Mapping[str, Any], b: Mapping[str, Any], keys: tuple[str, ...]) -> bool:
    """Whether two rows have the same in each of ``keys`` (unset and empty are one)."""
    return all((_norm(_one(a.get(k))) or None) == (_norm(_one(b.get(k))) or None) for k in keys)


def _the_object(row: Mapping[str, Any]) -> dict[str, Any]:
    """``row`` without what is not the object's own (``refs.NOT_THE_OBJECT``)."""
    return {k: v for k, v in row.items() if k not in refs.NOT_THE_OBJECT}


def _differing(rows: list[dict[str, Any]]) -> list[str]:
    """The fields in which ``rows`` of one table differ, beside their place in the list and
    when they were saved. A port forward's own firewall rule goes along with it, so its id
    may differ; one that has no such rule, or shares it, is not the same as one that has."""
    fields = {key for row in rows for key in row} - refs.NOT_THE_OBJECT - {"associated_rule_id"}
    differ = {key for key in fields if any(row.get(key) != rows[0].get(key) for row in rows)}
    rules = [row.get("associated_rule_id") or "" for row in rows]
    own = len(set(rules)) == len(rules) and not {"", "pass"} & set(rules)
    if not own and set(rules) not in ({""}, {"pass"}):
        differ.add("associated_rule_id")
    return sorted(differ)


def _several_alike(rows: list[dict[str, Any]]) -> str:
    """What to do about several rows that answer to one address."""
    if differ := _differing(rows):
        return (
            f"They differ in {', '.join(differ)}: change or delete one of them on pfSense "
            "itself, then reload"
        )
    return "They are the same in every field: delete one of them first, no matter which"


def _descriptions_kept(rows: list[dict[str, Any]], held: Any) -> list[dict[str, Any]]:
    """``rows`` of addresses with the descriptions of the ones in ``held``. pfREST writes
    the list anew, and an address sent without its description lost it."""
    notes = {
        (str(row.get("address")).lower(), str(row.get("mask"))): row["descr"]
        for row in held or []
        if isinstance(row, dict) and row.get("descr")
    }
    return [
        {"descr": note, **row}
        if (note := notes.get((str(row.get("address")).lower(), str(row.get("mask")))))
        else row
        for row in rows
    ]


def _renamed(payload: Mapping[str, Any], renames: Mapping[str, str]) -> dict[str, Any]:
    out = dict(payload)
    for old, new in renames.items():
        if old in out and new not in out:
            out[new] = out.pop(old)
    return out


def _v2_rule_payload(rule: Mapping[str, Any]) -> dict[str, Any]:
    """Firewall rule body in v2 shape (v1 names renamed, ``interface`` a list)."""
    payload = _renamed(rule, _V1_RULE_KEYS)
    payload.pop("id", None)
    if isinstance(payload.get("interface"), str):
        payload["interface"] = [payload["interface"]]
    # v2 has no "any" protocol: null means any.
    if isinstance(payload.get("protocol"), str) and payload["protocol"].lower() == "any":
        payload["protocol"] = None
    return payload


def _refuse_mixed_versions(rule: Mapping[str, Any]) -> None:
    """Refuse a rule, or a port forward, with an address of another IP version than its own.

    pfSense stores it and says "applied", but then loads no change of its rules: those of before
    stay in force and no later change takes effect until the row is gone (lab pfSense 2.8.1,
    E2000). A row that is switched off is not loaded. An alias says no version here. A forward
    for both versions is loaded as an IPv4 one, but a firewall rule of its own is not: that one
    gets the source and the target of the forward.
    """
    if rule.get("disabled") is True:
        return
    version = str(rule.get("ipprotocol") or "inet")
    own_rule = rule.get("associated_rule_id") not in (None, "", "pass")
    for side in ("source", "destination", "target"):
        said = str(rule.get(side) or "").strip().removeprefix("!").strip()
        address = as_address(said.split("/", 1)[0])
        if address is not None and family_of(address) != version:
            if version == "inet46" and address.version == 4 and rule.get("target"):
                if side == "destination" or not own_rule:
                    continue
            what = "port forward" if rule.get("target") else "rule"
            only = {"inet": "IPv4 only", "inet6": "IPv6 only"}.get(version, "IPv4 and IPv6")
            raise PfSenseRefusedError(
                f"{said} is an IPv{address.version} address and this {what} is for {only}. "
                "pfSense would store it and then load no change of its rules. Nothing was "
                f"written: this address needs a {what} of its own",
                status_code=409,
            )


def _refuse_last_backslash(rule: Mapping[str, Any]) -> None:
    """Refuse a firewall rule whose description ends in a backslash: pfSense writes it into its
    rules as it is, where it hides the quote after it, and then loads no change of them (lab
    pfSense 2.8.1). One inside the text does no harm, and the text of a port forward is not in
    the rules."""
    if rule.get("disabled") is True or not str(rule.get("descr") or "").rstrip().endswith("\\"):
        return
    raise PfSenseRefusedError(
        "The description ends in a backslash. pfSense would store it and then load no change of "
        "its rules. Nothing was written: leave the last backslash out",
        status_code=409,
    )


#: ICMP types that pfSense offers for every rule and pf knows for IPv4 only (lab 2.8.1).
_ICMP_IPV4_ONLY_TEXT = (
    "althost dataconv inforep inforeq ipv6-here ipv6-where maskrep maskreq mobredir "
    "mobregrep mobregreq photuris squench timerep timereq trace"
)
_ICMP_IPV4_ONLY = frozenset(_ICMP_IPV4_ONLY_TEXT.split())


def _refuse_icmp_type(rule: Mapping[str, Any]) -> None:
    """Refuse a rule for IPv6 with an ICMP type of IPv4: pfSense stores it, and then loads no
    change of its rules until it is gone (lab pfSense 2.8.1). One switched off is not loaded."""
    if rule.get("disabled") is True or str(rule.get("protocol") or "").lower() != "icmp":
        return
    said = rule.get("icmptype")
    types = said if isinstance(said, list) else str(said or "").split(",")
    wrong = sorted({str(t).strip() for t in types} & _ICMP_IPV4_ONLY)
    if wrong and str(rule.get("ipprotocol") or "inet") != "inet":
        raise PfSenseRefusedError(
            f"The ICMP type {', '.join(wrong)} is for IPv4 only, and this rule is for IPv6 too. "
            "pfSense would store it and then load no change of its rules. Nothing was written: "
            "such a type needs a rule for IPv4 only",
            status_code=409,
        )


def _holds_no_port(alias: Mapping[str, Any]) -> bool:
    """Whether this is a port alias without a port. pfSense stores one. A port forward that
    names it keeps every change of its rules from being loaded, and a rule that names it is
    left out of them (lab 2.8.1)."""
    said = alias.get("address")
    ports = said if isinstance(said, list) else str(said or "").split()
    return alias.get("type") == "port" and not any(str(port).strip() for port in ports)


def _ports_of(
    name: str, aliases: Mapping[str, Mapping[str, Any]], seen: frozenset[str] = frozenset()
) -> list[str]:
    """The ports of an alias, with those of the aliases it holds."""
    said, seen = aliases[name].get("address"), seen | {name}
    found: list[str] = []
    for port in said if isinstance(said, list) else str(said or "").split():
        entry = str(port).strip()
        if entry in aliases:
            found += [] if entry in seen else _ports_of(entry, aliases, seen)
        elif entry:
            found.append(entry)
    return found


def _refuse_ports_past_the_end(forward: Mapping[str, Any]) -> None:
    """Refuse a port forward of a range whose last port at the target would be above 65535:
    pfSense stores it, and then loads no change of its rules until it is gone (lab 2.8.1)."""
    first, _, last = str(forward.get("destination_port") or "").replace("-", ":").partition(":")
    start = str(forward.get("local_port") or "")
    # Left empty, the target has the ports of the outside; the ports of an alias are not added.
    if forward.get("disabled") is True or not all(p.isdecimal() for p in (first, last, start)):
        return
    end = int(start) + int(last) - int(first)
    if end > 65535:
        raise PfSenseRefusedError(
            f"The range {first} to {last} from port {start} on would end at port {end}, above "
            "65535. pfSense would store this forward and then load no change of its rules. Nothing "
            "was written",
            status_code=409,
        )


def _refuse_empty_ports(alias: Mapping[str, Any]) -> None:
    """Refuse to take the last port out of a port alias, which may be in use. A new one without
    a port harms nothing: a rule or port forward that names it is refused."""
    if _holds_no_port(alias):
        raise PfSenseRefusedError(
            "A port alias needs at least one port. With an empty one in a port forward, pfSense "
            "loads no change of its rules, and a rule with it is left out. Nothing was written",
            status_code=409,
        )


def _usable_id(row_id: Any) -> bool:
    """A pfREST row id a removal can delete by: a whole number from 0 (its list
    position) or a non-blank text. ``True`` is no id."""
    if type(row_id) is int:  # noqa: E721 - True is no id
        return row_id >= 0
    return isinstance(row_id, str) and bool(row_id.strip())


class PfSenseClient:
    """
    Async HTTP client for the pfSense REST API package v2.

    Authenticates with ``X-API-Key`` when given an API key, or with HTTP
    Basic when given a local user's ``username`` and ``password`` (those win
    when both are present). ``api_secret`` is accepted for backward
    compatibility and never sent: v2 keys have no secret. Response data is
    unwrapped from the ``data`` envelope.

    Example::

        async with PfSenseClient("192.168.1.1", api_key="…") as c:
            rules = await c.get_firewall_rules()
    """

    def __init__(
        self,
        host: str,
        api_key: str = "",
        api_secret: str = "",
        *,
        username: str = "",
        password: str = "",
        port: int = 443,
        use_ssl: bool = True,
        verify_ssl: bool = False,
        timeout: int = 30,
        api_version: str = SUPPORTED_API_VERSION,
    ):
        self.host = host
        self.port = port
        self.api_key = api_key or ""
        # Kept so existing callers can still pass it; v2 has no API secret,
        # so it is never sent.
        self.api_secret = api_secret or ""
        self._username = username or ""
        self._password = password or ""
        if self._username and self._password:
            self.auth_mode = "basic"
        elif self.api_key:
            self.auth_mode = "api_key"
        else:
            self.auth_mode = "none"
        if verify_ssl and not use_ssl:
            raise ValueError("Certificate verification requires HTTPS")
        self.use_ssl = use_ssl
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.api_version = api_version
        scheme = "https" if use_ssl else "http"
        self.base_url = f"{scheme}://{url_host(host)}:{port}"
        self._client: httpx.AsyncClient | None = None
        # Tagged breaker so dashboards graph pfSense alongside OPNsense
        # via ``freesdn_adapter_circuit_state{adapter,host}``.
        #
        # NOTE: the breaker is per-client-instance. Because the client
        # is rebuilt per request (the adapter is created freshly inside
        # each service call), breaker state effectively resets between
        # requests — it acts as a per-request short-circuit only,
        # detecting cascading failures within a single call's chained
        # API hits rather than across requests. This is the intentional
        # trade-off (matches OPNsense). Promoting the breaker to a
        # module-level cache keyed by ``(name, host)`` is a follow-up
        # if cross-request memory of failures becomes useful — at which
        # point the dashboards keyed by ``host`` will start to reflect
        # multi-request state.
        self._breaker = CircuitBreaker(
            failure_threshold=5,
            reset_timeout=60.0,
            name="pfsense",
            host=self.base_url,
        )

    # ── lifecycle ────────────────────────────────────────────────────────

    async def connect(self) -> None:
        if self._client is None or self._client.is_closed:
            # Credentials are NOT baked into the client: ``_request`` adds
            # them per request, so no default header carries a secret.
            self._client = build_async_client(
                base_url=self.base_url,
                verify=self.verify_ssl,
                timeout=self.timeout,
                headers=DEFAULT_HEADERS,
            )

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> "PfSenseClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    # ── auth ─────────────────────────────────────────────────────────────

    def _auth_headers(self) -> dict[str, str]:
        """The credential header for one request (never logged)."""
        if self.auth_mode == "basic":
            raw = f"{self._username}:{self._password}".encode()
            return {"Authorization": "Basic " + base64.b64encode(raw).decode("ascii")}
        if self.auth_mode == "api_key":
            return {"X-API-Key": self.api_key}
        raise AdapterAuthenticationError(
            "pfSense credentials are not configured. Set a REST API key, or a "
            "local pfSense username and password",
            adapter_id="pfsense",
        )

    # ── low-level HTTP ───────────────────────────────────────────────────

    def _gate_write(self, method: str, path: str, *, force: bool = False) -> None:
        """Read-only gate. Called by ``_request`` and, before any lookup
        read, by every write method, so a refused write contacts nothing."""
        method_upper = method.upper()
        is_write = method_upper in _WRITE_METHODS and not (
            method_upper == "POST" and path in _READ_POST_PATHS
        )
        if is_write and read_only_refuses_write(_is_adapter_read_only()):
            _record_request_metric(method_upper, "read_only_blocked")
            # The canonical read-only type (an AdapterError subclass): the API
            # answers 403 for it, and staging records the write as never sent.
            raise AdapterReadOnlyError(
                "ADAPTER_READ_ONLY is set — pfSense write refused. Set "
                "ADAPTER_READ_ONLY=false in the environment AND pass "
                "force=true to override. Both safeties must be down "
                "before a write reaches the firewall."
                + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else ""),
                adapter_id="pfsense",
            )

    async def _request(
        self, method: str, path: str, *args: Any, **kwargs: Any
    ) -> dict[str, Any] | list[Any]:
        """``_request_uncounted``, each write counted for the staged apply that sends
        it (``count_device_write``), and every value it sent under a secret's name
        masked in the error it raises and the answer it returns, its own API key or
        password included (``without_sent_secrets``): a pfSense error that quoted a
        tunnel's private key went as it came into the adapter's log, as
        ``_sanitize_error_message`` masks only a word that looks like a secret's name
        (gate 10 evening). A read that fails before the apply
        sent any write is marked as such (``count_device_read``, E1148)."""
        sent = secret_values(args[0] if args else kwargs.get("data")) | own_secrets(
            getattr(self, "api_key", None), getattr(self, "_password", None)
        )
        send = without_sent_secrets(
            self._request_uncounted(method, path, *args, **kwargs), sent, "pfSense"
        )
        if not (
            method.upper() in _WRITE_METHODS
            and not (method.upper() == "POST" and path in _READ_POST_PATHS)
        ):
            return await count_device_read(send)
        return await count_device_write(send)

    async def _request_uncounted(
        self,
        method: str,
        path: str,
        data: dict | None = None,
        params: dict | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any] | list[Any]:
        method_upper = method.upper()
        # Decided on the path as the caller named it: below it gains the /api/v2 prefix,
        # and the diagnostic POSTs are reads under their short names.
        is_write = method_upper in _WRITE_METHODS and not (
            method_upper == "POST" and path in _READ_POST_PATHS
        )

        # Path-traversal guard — single chokepoint.
        _validate_path(path)

        # Universal read-only gate. Default-on; refuses writes outside an
        # approved staged apply. Same shape Omada / OPNsense / Proxmox use.
        self._gate_write(method_upper, path, force=force)

        # PUT exists only on plural v2 paths and replaces EVERY object of
        # that kind with the body. No FreeSDN operation needs that.
        if method_upper == "PUT":
            _record_request_metric(method_upper, "refused")
            raise AdapterError(
                "PUT is refused for pfSense: in REST API v2 it replaces every "
                "object of that kind. Use PATCH on the singular path.",
                adapter_id="pfsense",
            )
        # A plural DELETE deletes everything its query matches. Every
        # FreeSDN delete names exactly one object by its resolved id.
        if method_upper == "DELETE" and (not params or params.get("id") in (None, "")):
            _record_request_metric(method_upper, "refused")
            raise AdapterError(
                "pfSense DELETE refused: it must name one object by id",
                adapter_id="pfsense",
            )

        if self.api_version != SUPPORTED_API_VERSION:
            raise CapabilityNotSupportedError(
                "The configured pfSense REST API version is not supported: FreeSDN "
                "speaks the REST API package v2 (pfrest 2.x) only.",
                adapter_id="pfsense",
                capability="api_version",
            )

        headers = self._auth_headers()

        if self._client is None or self._client.is_closed:
            await self.connect()
        assert self._client is not None

        if not self._breaker.allow_request():
            _record_request_metric(method_upper, "circuit_open")
            raise AdapterConnectionError(
                "Circuit breaker OPEN — too many recent failures",
                adapter_id="pfsense",
            )

        # auto-prefix /api/v2
        if not path.startswith("/api/"):
            path = f"/api/{SUPPORTED_API_VERSION}{path if path.startswith('/') else '/' + path}"

        request_start = time.monotonic()
        try:
            kw: dict[str, Any] = {"params": params, "headers": headers}
            if method_upper in ("POST", "PATCH"):
                # v2 action endpoints (apply, reboot, halt) take an empty
                # JSON object, not an empty body.
                kw["json"] = data if data is not None else {}

            response = await self._client.request(method_upper, path, **kw)
            from app.adapters._response_limits import check_response_size

            check_response_size(response)  # bound device body before read

            if response.status_code == 401:
                self._breaker.record_failure()
                _record_request_metric(method_upper, "http_401")
                _record_error("auth")
                if is_write and _body_disagrees(response):
                    # Refused as unauthenticated, in an envelope that says otherwise
                    # (``ok``, or another code): the write may have been made, as one
                    # so answered under any other error status
                    # (a 401 was taken for a refusal before the envelope was read).
                    raise PfSenseUnreadableWriteError(
                        "pfSense refused the request as unauthenticated in an answer "
                        "that says otherwise; the change may have been made, check the "
                        "device",
                        status_code=401,
                    )
                raise AdapterAuthenticationError(
                    "pfSense authentication failed – check the API key or the "
                    "username/password, and that the REST API's authentication "
                    "methods allow it",
                    adapter_id="pfsense",
                )

            if response.status_code >= 400:
                msg = f"pfSense API {response.status_code}"
                response_id = None
                disagrees = False
                try:
                    body = response.json()
                    if isinstance(body, dict):
                        msg = body.get("message") or body.get("error") or msg
                        response_id = body.get("response_id")
                        disagrees = _envelope_disagrees(body, response.status_code)
                except (ValueError, KeyError):
                    msg = response.text or msg
                if response_id and isinstance(response_id, str):
                    msg = f"{msg} ({response_id})"
                # Sanitize: pfSense error messages can echo offending
                # request payloads back, which sometimes contain partial
                # password material if the operator submitted bad creds.
                # Truncate hard and strip any line referencing secrets.
                msg = _sanitize_error_message(str(msg))
                # Don't trip breaker on 4xx — controller is reachable,
                # just rejected. 5xx counts as a controller-health
                # failure.
                if response.status_code >= 500:
                    self._breaker.record_failure()
                _record_request_metric(method_upper, f"http_{response.status_code}")
                _record_error(f"http_{response.status_code}")
                # A write answered with a server error may have been made, and so
                # may one whose envelope says other than its HTTP status.
                unsettled = is_write and (response.status_code >= 500 or disagrees)
                error = _error_type(response.status_code, response_id, is_write=is_write)
                raise (PfSenseUnreadableWriteError if unsettled else error)(
                    msg
                    + ("; the change may have been made, check the device" if unsettled else ""),
                    status_code=response.status_code,
                    response_id=response_id if isinstance(response_id, str) else None,
                )

            if not 200 <= response.status_code < 300:
                # The client follows no redirect: a 1xx or 3xx is no answer to the
                # request (a write it carried may or may not have been made).
                _record_request_metric(method_upper, f"http_{response.status_code}")
                _record_error(f"http_{response.status_code}")
                raise (PfSenseUnreadableWriteError if is_write else PfSenseAPIError)(
                    f"pfSense answered {path} with HTTP {response.status_code}"
                    + ("; the change may have been made, check the device" if is_write else ""),
                    status_code=response.status_code,
                )

            if response.status_code == 206:
                # Part of an answer: a listing answered so is not every row there is
                # (a removal would read a side left out as gone), and a write answered
                # so is not one pfSense said it finished.
                _record_request_metric(method_upper, "partial")
                _record_error("partial")
                raise (PfSenseUnreadableWriteError if is_write else PfSenseAPIError)(
                    f"pfSense answered {path} with part of its answer (HTTP 206)"
                    + ("; the change may have been made, check the device" if is_write else ""),
                    status_code=response.status_code,
                )

            if response.status_code == 202:
                # Accepted, not done: the change may or may not take effect, and a
                # listing so answered is not one pfSense finished (a removal would read
                # a side left out as gone).
                _record_request_metric(method_upper, "accepted_only")
                _record_error("accepted_only")
                if is_write:
                    raise PfSenseUnreadableWriteError(
                        f"pfSense accepted {path} (HTTP 202) without saying it was done; "
                        "the change may have been made, check the device",
                        status_code=response.status_code,
                    )
                raise PfSenseAPIError(
                    f"pfSense accepted {path} (HTTP 202) without its answer",
                    status_code=response.status_code,
                )

            # Success path.
            _record_latency(method_upper, time.monotonic() - request_start)

            if not response.text:
                if is_write:
                    # pfREST answers every write with its envelope: an empty one does
                    # not say the write was made, or that it was not.
                    _record_request_metric(method_upper, "empty_write_answer")
                    _record_error("empty_write_answer")
                    raise PfSenseUnreadableWriteError(
                        f"pfSense answered {path} with nothing; the change may have been "
                        "made, check the device",
                        status_code=response.status_code,
                    )
                self._breaker.record_success()
                _record_request_metric(method_upper, "success")
                return {}

            try:
                result = response.json()
            except ValueError as exc:
                # PHP warnings can come ahead of the JSON: pfREST 2.11.1 on the lab
                # pfSense 2.8.1 answered GET /status/ipsec/sas with "VICI connection
                # failed: Connection refused" and then an empty list while strongSwan
                # restarted. Not an empty list, and not a bare JSONDecodeError either
                # (an endpoint would 500 on it).
                _record_request_metric(method_upper, "invalid_body")
                _record_error("invalid_body")
                lines = response.text.strip().splitlines()
                first = _sanitize_error_message(lines[0][:160]) if lines else "an empty line"
                msg = f"pfSense answered with something other than JSON ({first})"
                if is_write:
                    msg += "; the change may have been made, check the device"
                    raise PfSenseUnreadableWriteError(
                        msg, status_code=response.status_code
                    ) from exc
                raise PfSenseAPIError(msg, status_code=response.status_code) from exc
            # The v2 envelope repeats the HTTP status in ``code``. A 2xx
            # transport carrying an error envelope (or the v1-era
            # ``status: error``) is a failure: the staging applier must
            # surface it instead of marking a write that never landed
            # as applied.
            if isinstance(result, dict):
                # The status as the error branch reads it: without spaces around it
                # (``" error "`` beside a code of 200 was applied).
                status_present, status = _envelope_status(result)
                has_code, body_code = _envelope_code(result)
                unclear = _unclear_envelope(
                    status, has_code, body_code, status_present=status_present
                )
                if unclear:
                    # Neither a whole answer nor a refusal: a write so answered may
                    # have been made (in part), and a listing is not every row there is.
                    outcome = {206: "partial", 202: "accepted_only"}.get(
                        body_code or 0, "unacknowledged"
                    )
                    _record_request_metric(method_upper, outcome)
                    _record_error(outcome)
                    raise (PfSenseUnreadableWriteError if is_write else PfSenseAPIError)(
                        f"pfSense answered {path} with {unclear}"
                        + ("; the change may have been made, check the device" if is_write else ""),
                        status_code=response.status_code,
                    )
                if status == "error" or (body_code is not None and body_code >= 400):
                    response_id = result.get("response_id")
                    err_msg = _sanitize_error_message(
                        str(
                            result.get("message")
                            or result.get("error")
                            or "pfSense returned an error envelope"
                        )
                    )
                    self._breaker.record_failure()
                    _record_request_metric(method_upper, "body_error")
                    _record_error("body_error")
                    # An envelope reporting a server error to a write may follow a
                    # change that was made, as an HTTP 5xx may.
                    unsettled = body_code is not None and body_code >= 500 and is_write
                    error = _error_type(body_code, response_id, is_write=is_write)
                    raise (PfSenseUnreadableWriteError if unsettled else error)(
                        err_msg
                        + (
                            "; the change may have been made, check the device" if unsettled else ""
                        ),
                        status_code=body_code or response.status_code,
                        response=result,
                        response_id=response_id if isinstance(response_id, str) else None,
                    )
                if is_write and not _acknowledged(result):
                    _record_request_metric(method_upper, "unacknowledged")
                    _record_error("unacknowledged")
                    raise PfSenseUnreadableWriteError(
                        f"pfSense answered {path} without its acknowledgement; the change "
                        "may have been made, check the device",
                        status_code=response.status_code,
                    )
                # The REST API wraps payloads in the "data" key.
                if "data" in result:
                    self._breaker.record_success()
                    _record_request_metric(method_upper, "success")
                    return result["data"]
            if is_write and not isinstance(result, dict):
                # Not even an object (``null``, a list): no acknowledgement.
                _record_request_metric(method_upper, "unacknowledged")
                _record_error("unacknowledged")
                raise PfSenseUnreadableWriteError(
                    f"pfSense answered {path} without its acknowledgement; the change may "
                    "have been made, check the device",
                    status_code=response.status_code,
                )
            self._breaker.record_success()
            _record_request_metric(method_upper, "success")
            return result

        except httpx.TimeoutException as exc:
            self._breaker.record_failure()
            _record_request_metric(method_upper, "timeout")
            _record_error("timeout")
            raise AdapterTimeoutError(
                f"pfSense request timed out: {path}",
            ) from exc
        except httpx.RequestError as exc:
            self._breaker.record_failure()
            raise AdapterConnectionError(
                f"pfSense connection error: {exc}",
                adapter_id="pfsense",
            ) from exc

    async def get(  # noqa: D401
        self, path: str, params: dict | None = None
    ) -> Any:
        return await self._request("GET", path, params=params)

    async def post(
        self,
        path: str,
        data: dict | None = None,
        *,
        force: bool = False,
    ) -> Any:
        """POST. ``force`` propagates to the read-only gate; the
        staging applier is the only sanctioned caller that passes
        ``force=True``."""
        return await self._request("POST", path, data=data, force=force)

    async def patch(
        self,
        path: str,
        data: dict | None = None,
        *,
        force: bool = False,
    ) -> Any:
        return await self._request("PATCH", path, data=data, force=force)

    async def delete(
        self,
        path: str,
        params: dict | None = None,
        *,
        force: bool = False,
    ) -> Any:
        return await self._request("DELETE", path, params=params, force=force)

    # ── list reads and stable-key resolution ─────────────────────────────

    async def _list(
        self, path: str, params: dict | None = None, *, strict: bool = False
    ) -> list[dict[str, Any]]:
        """GET a plural endpoint and return its objects. ``strict``: a listing a
        removal relies on, where an empty answer or a row without its id is not
        "none left"."""
        data = await self.get(path, params=params)
        if strict and not (
            isinstance(data, list)
            and all(isinstance(item, dict) and _usable_id(item.get("id")) for item in data)
        ):
            raise PfSenseAPIError(f"pfSense answered {path} without its rows")
        if strict and len({str(item["id"]).strip() for item in data}) != len(data):
            # One id named twice does not say which row a delete by that id removes.
            raise PfSenseAPIError(f"pfSense answered {path} with one id twice")
        if data is None or data == {} or data == "":
            return []
        if not isinstance(data, list):
            raise PfSenseAPIError(f"pfSense returned an unexpected shape for {path} (not a list)")
        return [item for item in data if isinstance(item, dict)]

    async def _resolve(
        self,
        list_path: str,
        matches: Callable[[dict[str, Any]], bool],
        what: str,
        *,
        several: str | Callable[[list[dict[str, Any]]], str] = "",
    ) -> dict[str, Any]:
        """Re-read ``list_path`` and return the one object ``matches`` selects.

        Refuses (404) when nothing matches and (409) when several objects
        match: a stable key that is not unique cannot pick the object to
        change, and guessing would change the wrong one. ``several`` (a text, or
        one made from those objects) is added to that refusal.
        """
        hits = [item for item in await self._list(list_path) if matches(item)]
        return self._the_one(hits, what, several)

    @staticmethod
    def _the_one(
        hits: list[dict[str, Any]],
        what: str,
        several: str | Callable[[list[dict[str, Any]]], str] = "",
    ) -> dict[str, Any]:
        if not hits:
            raise PfSenseRefusedError(f"{what} not found on the pfSense box", status_code=404)
        if len(hits) > 1:
            several = several if isinstance(several, str) else several(hits)
            raise PfSenseRefusedError(
                f"{what} matches {len(hits)} objects on the pfSense box; refusing to "
                "guess which one to change" + (f". {several}" if several else ""),
                status_code=409,
            )
        target = hits[0]
        oid = target.get("id")
        if oid is None or isinstance(oid, bool) or oid == "":
            raise PfSenseAPIError(f"{what}: pfSense listed it without an object id")
        return target

    async def _one_to_delete(
        self, path: str, key: Mapping[str, Any], what: str
    ) -> tuple[dict[str, Any], int]:
        """The row of ``{path}s`` that a delete by ``key`` takes. Of several that are the same
        in every field it is the last one: it does not matter which, none of the others
        moves, and refusing left them there for good (E1600). With it, how many stay.
        Several that differ are refused, as :meth:`_resolve` does."""
        hits = [row for row in await self._list(f"{path}s") if _fields_match(row, key)]
        left = len(hits) - 1 if len(hits) > 1 and not _differing(hits) else 0
        return self._the_one(hits[-1:] if left else hits, what, _several_alike), left

    async def _delete_one(
        self, path: str, key: Mapping[str, Any], what: str, *, force: bool
    ) -> Any:
        """Delete that row. ``identical_left`` in the answer: how many of the same stay."""
        target, left = await self._one_to_delete(path, key, what)
        result = await self.delete(path, params={"id": target["id"]}, force=force)
        self._confirm_identity(result, key, what)
        return {**result, "identical_left": left} if left and isinstance(result, dict) else result

    async def _delete_this(
        self, path: str, row: Mapping[str, Any], what: str, *, force: bool
    ) -> Any:
        """Delete the row of ``{path}s`` that holds what ``row`` held when it was read,
        wherever it stands by now: an id is a place in the list, and each row behind one that
        somebody else removes moves up."""
        held = _the_object(row)
        try:
            rows = await self._list(f"{path}s", strict=True)
        except AdapterError as exc:
            raise PfSenseRefusedError(f"{what} was not deleted: {exc}") from exc
        same = [r for r in rows if _the_object(r) == held]
        if not same:
            raise PfSenseRefusedError(
                f"{what} was changed or deleted on pfSense in the meantime: reload, then try again",
                status_code=409,
            )
        gone = await self.delete(path, params={"id": same[-1]["id"]}, force=force)
        self._confirm_identity(gone, held, what)
        return gone

    async def _refuse_a_twin(
        self, table: str, path: str, row: Mapping[str, Any], *, was: Mapping[str, Any] | None = None
    ) -> None:
        """Refuse to write a row that pfSense already has: the same in every field by which
        FreeSDN tells the rows of ``table`` apart. pfSense takes it, and then nothing could
        change either of the two (E1600). ``was``: the row an edit changes, as it is."""
        keys = refs.ROW_KEYS[table]
        if was is not None and _told_alike(was, row, keys):
            return
        for there in await self._list(f"{path}s"):
            if _told_alike(there, row, keys):
                name = there.get("descr")
                says = ", ".join(f"{k} {there[k]}" for k in keys if there.get(k) not in (None, ""))
                raise PfSenseRefusedError(
                    f"pfSense already has this {table[:-1].replace('_', ' ')}"
                    + (f', "{name}"' if name else "")
                    + (", switched off" if there.get("disabled") is True else "")
                    + f" ({says}). Nothing was written: change that one, or delete it first",
                    status_code=409,
                )

    @staticmethod
    def _confirm_identity(result: Any, expected: Mapping[str, Any], what: str) -> None:
        """Check the object pfSense reports back is the one we meant.

        The id was resolved from a fresh list immediately before the write,
        but nothing stops another admin from shifting the list in between.
        This cannot undo such a write; it makes sure it is reported as a
        failure instead of a success.
        """
        if not isinstance(result, dict):
            return
        for key, want in expected.items():
            if key not in result:
                continue
            same = (
                _norm_mac(result[key]) == _norm_mac(want)
                if key == "mac"
                else _same(result[key], want)
            )
            if not same:
                raise PfSenseOtherObjectError(
                    f"{what}: pfSense reports it changed a different object ({key} "
                    "does not match). Object ids shifted between the lookup and the "
                    "write; check the firewall configuration.",
                    status_code=409,
                )

    # ═══════════════════════════════════════════════════════════════════════
    # System
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_status(self) -> dict[str, Any]:
        return await self.get("/status/system")

    async def get_system_info(self) -> dict[str, Any]:
        """``{hostname, domain}`` from ``/system/hostname``."""
        return await self.get("/system/hostname")

    async def get_system_version(self) -> dict[str, Any]:
        """``{version, base, patch, buildtime}`` from ``/system/version``."""
        return await self.get("/system/version")

    async def get_states(self, limit: int) -> list[dict[str, Any]]:
        """The PF state table, one row per state, at most ``limit`` rows."""
        return await self._list("/firewall/states", params={"limit": limit})

    async def get_state_table_size(self) -> dict[str, Any]:
        """``{currentstates, maximumstates, defaultmaximumstates}``."""
        return await self.get("/firewall/states/size")

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces
    # ═══════════════════════════════════════════════════════════════════════

    async def get_interfaces(self) -> Any:
        return await self._list("/interfaces")

    async def get_interface(self, iface: str) -> Any:
        validate_id(iface, label="interface")
        return await self.get("/interface", params={"id": iface})

    async def get_interface_stats(self) -> Any:
        return await self._list("/status/interfaces")

    async def get_arp_table(self) -> Any:
        return await self._list("/diagnostics/arp_table")

    async def pending_interfaces(self) -> list[str]:
        """The interfaces with saved changes that wait for an apply (``opt1``)."""
        state = await self.get("/interface/apply")
        return [str(i) for i in _as_list(state.get("pending_interfaces"))]

    async def apply_interface_changes(self, *, force: bool = False) -> Any:
        """Apply pending interface changes and wait until pfSense has applied them.

        pfREST applies in the background. A change made before that finishes
        breaks the next apply: deleting an interface whose assignment was
        still being applied left it in the pending list, and the next apply
        was refused (``pending_interfaces`` FIELD_INVALID_CHOICE; lab pfSense
        CE 2.8.1, pfREST 2.11.1, 2026-12-04). Waiting also means a read after
        the apply sees the change live.
        """
        result = await self.post("/interface/apply", force=force)
        await self._wait_until_applied("interface")
        return result

    async def _wait_until_applied(self, kind: str) -> None:
        deadline = time.monotonic() + INTERFACE_APPLY_WAIT_SECONDS
        while True:
            state = await self.get(f"/{kind}/apply")
            if not isinstance(state, dict) or state.get("applied") is not False:
                return
            if time.monotonic() >= deadline:
                raise PfSenseAPIError(
                    f"pfSense is still applying {kind} changes; check them on the "
                    f"device before the next {kind} change"
                )
            await asyncio.sleep(INTERFACE_APPLY_POLL_SECONDS)

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Rules (addressed by ``tracker``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firewall_rules(self, interface: str | None = None) -> Any:
        if interface is not None:
            validate_id(interface, label="interface")
        rules = await self._list("/firewall/rules")
        if not interface:
            return rules
        wanted = interface.lower()
        return [
            r for r in rules if wanted in {str(i).lower() for i in _as_list(r.get("interface"))}
        ]

    async def get_firewall_rule(self, rule_id: Any) -> Any:
        """The rule whose ``tracker`` is ``rule_id``, or that a mapping of its
        tracker and fields picks (a rule sharing its tracker, see :func:`_rule_key`)."""
        key = _rule_key(rule_id)
        only_tracker = len(key) == 1
        return await self._resolve(
            "/firewall/rules",
            lambda r: _rule_matches(r, key),
            _rule_what(key),
            several=_SHARED_TRACKER if only_tracker else "",
        )

    async def add_firewall_rule(
        self, rule: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """POST /firewall/rule. Pending until applied: callers apply."""
        if rule is None:
            raise AdapterError("add_firewall_rule requires rule payload", adapter_id="pfsense")
        self._gate_write("POST", "/firewall/rule", force=force)
        payload = _v2_rule_payload(rule)
        _refuse_mixed_versions(payload)
        _refuse_last_backslash(payload)
        _refuse_icmp_type(payload)
        await self._refuse_gateway_version(payload)
        await self._refuse_port_alias(payload)
        result = await self.post("/firewall/rule", data=payload, force=force)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def update_firewall_rule(
        self,
        rule_id: Any,
        rule: dict[str, Any],
        *,
        force: bool = False,
        apply: bool = False,
    ) -> Any:
        """PATCH the rule whose ``tracker`` is ``rule_id``."""
        if rule_id is None:
            raise AdapterError("update_firewall_rule requires rule_id", adapter_id="pfsense")
        if rule is None:
            raise AdapterError(
                "update_firewall_rule requires rule payload",
                adapter_id="pfsense",
            )
        key = _rule_key(rule_id)
        ref = key["tracker"]
        # Copy: never mutate the caller-supplied dict — the staging
        # applier may inspect the original payload after this call
        # returns.
        payload = _v2_rule_payload(rule)
        if "tracker" in payload:
            if _int_or_none(payload["tracker"]) != ref:
                raise AdapterError(
                    "changing a pfSense rule's tracker is refused: it is the rule's "
                    "stable identity",
                    adapter_id="pfsense",
                )
            payload.pop("tracker")
        self._gate_write("PATCH", "/firewall/rule", force=force)
        what = _rule_what(key)
        target = await self.get_firewall_rule(key)
        _refuse_mixed_versions({**target, **payload})
        _refuse_last_backslash({**target, **payload})
        _refuse_icmp_type({**target, **payload})
        await self._refuse_gateway_version({**target, **payload})
        await self._refuse_port_alias({**target, **payload})
        result = await self.patch(
            "/firewall/rule", data={**payload, "id": target["id"]}, force=force
        )
        self._confirm_identity(result, {"tracker": ref}, what)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def delete_firewall_rule(
        self, rule_id: Any, *, force: bool = False, apply: bool = False
    ) -> Any:
        """DELETE the rule whose ``tracker`` is ``rule_id`` (or that a mapping of
        its tracker and fields picks, see :func:`_rule_key`)."""
        if rule_id is None:
            raise AdapterError("delete_firewall_rule requires rule_id", adapter_id="pfsense")
        key = _rule_key(rule_id)
        ref = key["tracker"]
        self._gate_write("DELETE", "/firewall/rule", force=force)
        what = _rule_what(key)
        target = await self.get_firewall_rule(key)
        result = await self.delete("/firewall/rule", params={"id": target["id"]}, force=force)
        self._confirm_identity(result, {"tracker": ref}, what)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def apply_firewall_changes(self, *, force: bool = False) -> Any:
        """POST /firewall/apply: reload the filter (rules, aliases, NAT)."""
        return await self.post("/firewall/apply", force=force)

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Aliases (addressed by ``name``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_aliases(self) -> Any:
        return await self._list("/firewall/aliases")

    async def get_alias(self, name: str) -> Any:
        validate_id(name, label="alias_name")
        return await self._resolve(
            "/firewall/aliases", lambda a: a.get("name") == name, f"firewall alias {name!r}"
        )

    async def _refuse_gateway_version(self, rule: Mapping[str, Any]) -> None:
        """Refuse a rule whose gateway, or group of gateways, is of another IP version than the
        rule: pfSense stores it, and then loads no change of its rules until it is gone (lab
        pfSense 2.8.1). A gateway that came by DHCP stands only in the status, with its
        address. What cannot be read is not checked."""
        name = str(rule.get("gateway") or "")
        if rule.get("disabled") is True or not name:
            return
        its = ""
        for path in ("/routing/gateways", "/routing/gateway/groups", "/status/gateways"):
            try:
                rows = await self._list(path)
            except PfSenseAPIError as exc:
                logger.info("pfSense: its gateways could not be read (%s)", exc.status_code)
                continue
            for row in rows:
                if row.get("name") == name and not its:
                    address = as_address(row.get("srcip"))
                    its = str(row.get("ipprotocol") or (family_of(address) if address else ""))
            if its:
                break
        words = {"inet": "IPv4", "inet6": "IPv6"}
        version = str(rule.get("ipprotocol") or "inet")
        if its in words and its != version:
            raise PfSenseRefusedError(
                f"The gateway {name} is for {words[its]}, and this rule is for "
                f"{words.get(version, 'IPv4 and IPv6')}. pfSense would store it and then load no "
                "change of its rules. Nothing was written: a rule needs the IP version of its "
                "gateway",
                status_code=409,
            )

    async def _refuse_port_alias(self, rule: Mapping[str, Any]) -> None:
        """Refuse a rule or port forward that names a port alias pfSense cannot load there: one
        without a port, also in the aliases it holds, and one that begins with the name of a
        service as the target port of a forward with NAT reflection in proxy mode (lab 2.8.1).
        What cannot be read is not checked."""
        said = {str(rule.get(k) or "") for k in ("source_port", "destination_port", "local_port")}
        names = sorted(port for port in said if port and not port.replace(":", "").isdigit())
        if rule.get("disabled") is True or not names:
            return
        try:
            aliases = {str(row.get("name")): row for row in await self.get_aliases()}
        except PfSenseAPIError as exc:
            logger.info("pfSense: its aliases could not be read (%s)", exc.status_code)
            return
        why = ""
        for name in names:
            if name not in aliases or aliases[name].get("type") != "port":
                continue
            ports = _ports_of(name, aliases)
            if not ports and name in (rule.get("source_port"), rule.get("destination_port")):
                why = f"The port alias {name} holds no port"
            elif (
                ports
                and name == rule.get("local_port")
                and rule.get("natreflection") == "enable"
                and not ports[0].replace(":", "").isdigit()
            ):
                why = (
                    f"The port alias {name} begins with the name of a service ({ports[0]}), and "
                    "NAT reflection in proxy mode needs a number there"
                )
        if why:
            then = "load no change of" if rule.get("target") else "leave this rule out of"
            raise PfSenseRefusedError(
                f"{why}. pfSense would store this and then {then} its rules. Nothing was "
                "written: change the alias first",
                status_code=409,
            )

    async def _refuse_own_name(self, name: str) -> None:
        """Refuse an alias with a name that pfSense gives to something of its own in its rules:
        ``loopback``, an interface by its description in capitals, and ``GW`` with the name of
        a gateway. It stores such an alias, and then loads no change of its rules (lab pfSense
        2.8.1). Other names it keeps, such as ``pass`` or ``WAN``, it refuses itself. What
        cannot be read is not checked."""
        whose = "itself" if name == "loopback" else ""
        try:
            if not whose and name == name.upper():
                for row in await self.get_interfaces():
                    if str(row.get("descr") or "").upper() == name:
                        whose = f"its interface {row.get('descr')}"
            if not whose and name.startswith("GW"):
                for row in await self.get_gateways():
                    if f"GW{row.get('name')}" == name:
                        whose = f"its gateway {row.get('name')}"
        except PfSenseAPIError as exc:
            logger.info("pfSense: the names it uses could not be read (%s)", exc.status_code)
        if whose:
            raise PfSenseRefusedError(
                f"pfSense uses the name {name} in its rules for {whose}. It would store the alias "
                "and then load no change of its rules. Nothing was written: choose another name",
                status_code=409,
            )

    async def refuse_name_of_an_alias(self, descr: str) -> None:
        """Refuse a name for an interface that an alias has: pfSense writes an interface into its
        rules by its name in capitals. It refuses only the same letters itself, and with
        ``guests`` beside an alias ``GUESTS`` it loads no change of its rules (lab pfSense
        2.8.1). What cannot be read is not checked."""
        try:
            names = {str(row.get("name") or "") for row in await self.get_aliases()}
        except PfSenseAPIError as exc:
            logger.info("pfSense: its aliases could not be read (%s)", exc.status_code)
            return
        if taken := next((n for n in (descr, descr.upper()) if n and n in names), ""):
            raise PfSenseRefusedError(
                f"This pfSense has an alias named {taken}, and an interface named {descr} would "
                "have the same name in its rules. pfSense would then load no change of them. "
                "Nothing was written: choose another name",
                status_code=409,
            )

    async def add_alias(
        self, alias: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """POST /firewall/alias. Pending until applied: callers apply."""
        if alias is None:
            raise AdapterError("add_alias requires alias payload", adapter_id="pfsense")
        self._gate_write("POST", "/firewall/alias", force=force)
        payload = {k: v for k, v in alias.items() if k != "id"}
        await self._refuse_own_name(str(payload.get("name") or ""))
        result = await self.post("/firewall/alias", data=payload, force=force)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def update_alias(
        self,
        name: str,
        alias: dict[str, Any],
        *,
        force: bool = False,
        apply: bool = False,
    ) -> Any:
        """PATCH the alias called ``name``. Renaming is refused."""
        if name is None:
            raise AdapterError("update_alias requires name", adapter_id="pfsense")
        if alias is None:
            raise AdapterError("update_alias requires alias payload", adapter_id="pfsense")
        validate_id(name, label="alias_name")
        # Copy: never mutate the caller-supplied dict.
        payload = {k: v for k, v in alias.items() if k != "id"}
        if "name" in payload:
            if payload["name"] != name:
                raise AdapterError(
                    "renaming a pfSense alias through update_alias is refused",
                    adapter_id="pfsense",
                )
            payload.pop("name")
        self._gate_write("PATCH", "/firewall/alias", force=force)
        what = f"firewall alias {name!r}"
        target = await self.get_alias(name)
        # "port", "url_ports" and "urltable_ports" hold ports. pfSense takes the change, and
        # a rule that names the alias where the other kind belongs is none pf can read.
        was, wanted = (str(each.get("type") or "") for each in (target, payload))
        ports = "port" in was
        if was and wanted and ports != ("port" in wanted):
            raise PfSenseRefusedError(kept_kind_reason("pfSense", ports), status_code=409)
        if not _holds_no_port(target):
            _refuse_empty_ports({**target, **payload})
        result = await self.patch(
            "/firewall/alias", data={**payload, "id": target["id"]}, force=force
        )
        self._confirm_identity(result, {"name": name}, what)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def delete_alias(self, name: str, *, force: bool = False, apply: bool = False) -> Any:
        if name is None:
            raise AdapterError("delete_alias requires name", adapter_id="pfsense")
        validate_id(name, label="alias_name")
        self._gate_write("DELETE", "/firewall/alias", force=force)
        what = f"firewall alias {name!r}"
        target = await self.get_alias(name)
        result = await self.delete("/firewall/alias", params={"id": target["id"]}, force=force)
        self._confirm_identity(result, {"name": name}, what)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # NAT
    # ═══════════════════════════════════════════════════════════════════════

    async def get_nat_rules(self) -> Any:
        """Outbound NAT mappings."""
        return await self._list("/firewall/nat/outbound/mappings")

    async def get_port_forwards(self) -> Any:
        return await self._list("/firewall/nat/port_forwards")

    @staticmethod
    def _port_forward_key(ref: Any) -> tuple[dict[str, Any], str]:
        key = _mapping_ref(
            ref,
            "port forward",
            "{'interface': 'wan', 'protocol': 'tcp', 'destination_port': '443'}",
        )
        return key, "port forward matching " + ", ".join(f"{k}={v!r}" for k, v in key.items())

    async def get_port_forward(self, ref: Any) -> dict[str, Any]:
        """The port forward :meth:`delete_port_forward` takes for ``ref``."""
        key, what = self._port_forward_key(ref)
        return (await self._one_to_delete("/firewall/nat/port_forward", key, what))[0]

    async def add_port_forward(
        self, rule: dict[str, Any], *, force: bool = False, apply: bool = True
    ) -> Any:
        """POST /firewall/nat/port_forward, then apply the filter.

        Applies by default: the staged NAT applier has no apply step of its
        own, so without it a port forward marked "applied" would not be live.
        """
        if rule is None:
            raise AdapterError("add_port_forward requires rule payload", adapter_id="pfsense")
        self._gate_write("POST", "/firewall/nat/port_forward", force=force)
        payload = _renamed(rule, _V1_PORT_FORWARD_KEYS)
        payload.pop("id", None)
        _refuse_mixed_versions(payload)
        _refuse_ports_past_the_end(payload)
        await self._refuse_port_alias(payload)
        await self._refuse_a_twin(
            "port_forwards", "/firewall/nat/port_forward", {"ipprotocol": "inet", **payload}
        )
        result = await self.post("/firewall/nat/port_forward", data=payload, force=force)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def delete_port_forward(
        self, rule_id: Any, *, force: bool = False, apply: bool = True
    ) -> Any:
        """DELETE the one port forward whose fields match ``rule_id``.

        ``rule_id`` is a mapping of identifying fields, e.g.
        ``{"interface": "wan", "protocol": "tcp", "destination_port": "443"}``:
        a port forward has no stable scalar key in v2 and a bare number would
        be a list position. Applies the filter by default (see
        :meth:`add_port_forward`).
        """
        if rule_id is None:
            raise AdapterError("delete_port_forward requires rule_id", adapter_id="pfsense")
        key, what = self._port_forward_key(rule_id)
        self._gate_write("DELETE", "/firewall/nat/port_forward", force=force)
        result = await self._delete_one("/firewall/nat/port_forward", key, what, force=force)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def update_port_forward(
        self, rule_id: Any, rule: dict[str, Any], *, force: bool = False, apply: bool = True
    ) -> Any:
        """PATCH the one port forward whose fields match ``rule_id`` (see
        :meth:`delete_port_forward`), then apply the filter."""
        if rule is None:
            raise AdapterError("update_port_forward requires rule payload", adapter_id="pfsense")
        key, what = self._port_forward_key(rule_id)
        payload = _renamed(rule, _V1_PORT_FORWARD_KEYS)
        payload.pop("id", None)
        # "new" asks pfSense to add a linked rule on create. On a PATCH the REST
        # API stores the word itself (lab pfSense 2.8), which unlinks the
        # forward from its rule and leaves that rule behind. An edit keeps the
        # link it has.
        if payload.get("associated_rule_id") == "new":
            del payload["associated_rule_id"]
        self._gate_write("PATCH", "/firewall/nat/port_forward", force=force)
        target = await self._resolve(
            "/firewall/nat/port_forwards",
            lambda r: _fields_match(r, key),
            what,
            several=_several_alike,
        )
        _refuse_mixed_versions({**target, **payload})
        _refuse_ports_past_the_end({**target, **payload})
        await self._refuse_port_alias({**target, **payload})
        await self._refuse_a_twin(
            "port_forwards", "/firewall/nat/port_forward", {**target, **payload}, was=target
        )
        result = await self.patch(
            "/firewall/nat/port_forward", data={**payload, "id": target["id"]}, force=force
        )
        self._confirm_identity(result, _after(key, payload), what)
        if apply:
            await self.apply_firewall_changes(force=force)
        return result

    async def get_nat_1to1(self) -> Any:
        return await self._list("/firewall/nat/one_to_one/mappings")

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP (ISC/Kea DHCP server; static mappings are children of a server)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_servers(self) -> Any:
        return await self._list("/services/dhcp_servers")

    async def get_dhcp_server(self, interface: str) -> dict[str, Any]:
        """The DHCP server of ``interface`` (its id: ``lan``, ``opt1``)."""
        validate_id(interface, label="interface")
        return await self._resolve(
            "/services/dhcp_servers",
            lambda s: str(s.get("id", "")).lower() == interface.lower(),
            f"DHCP server of {interface}",
        )

    async def get_dhcp_leases(self) -> Any:
        return await self._list("/status/dhcp_server/leases")

    async def get_dhcp_static_mappings(self, interface: str | None = None) -> Any:
        """Static mappings of every DHCP server, or of one (``parent_id`` = its
        interface id). pfREST lists them all in one call; the default used to
        be ``lan``, so the gateway page never showed a mapping on another
        interface."""
        mappings = await self._list("/services/dhcp_server/static_mappings")
        if interface is None:
            return mappings
        validate_id(interface, label="interface")
        wanted = interface.lower()
        return [m for m in mappings if str(m.get("parent_id", "")).lower() == wanted]

    async def get_dhcp_static_mapping(
        self, mapping_id: Any, *, interface: str | None = None
    ) -> dict[str, Any]:
        """The static mapping for a MAC (see :meth:`delete_dhcp_static_mapping`)."""
        mac, parent = _static_mapping_ref(mapping_id, interface)
        return await self._resolve(
            "/services/dhcp_server/static_mappings",
            lambda m: (
                _norm_mac(m.get("mac")) == mac
                and (parent is None or str(m.get("parent_id", "")).lower() == parent.lower())
            ),
            f"DHCP static mapping for {mac}" + (f" on {parent}" if parent else ""),
        )

    async def apply_dhcp_changes(self, *, force: bool = False) -> Any:
        return await self.post("/services/dhcp_server/apply", force=force)

    async def add_dhcp_static_mapping(
        self,
        mapping: dict[str, Any],
        *,
        interface: str | None = None,
        force: bool = False,
        apply: bool = True,
    ) -> Any:
        """POST /services/dhcp_server/static_mapping, then apply DHCP.

        The parent DHCP server comes from ``interface`` or the payload's
        ``parent_id`` / ``interface``; it is required (no silent default).
        Applies by default: no staged applier applies DHCP.
        """
        if mapping is None:
            raise AdapterError(
                "add_dhcp_static_mapping requires mapping payload",
                adapter_id="pfsense",
            )
        payload = {k: v for k, v in mapping.items() if k != "id"}
        named = [
            str(v)
            for v in (payload.pop("parent_id", None), payload.pop("interface", None))
            if v not in (None, "")
        ]
        candidates = {v.lower() for v in named + ([interface] if interface else [])}
        if not candidates:
            raise AdapterError(
                "a pfSense DHCP static mapping needs its DHCP server interface "
                "(parent_id, e.g. 'lan')",
                adapter_id="pfsense",
            )
        if len(candidates) > 1:
            raise AdapterError(
                "conflicting interfaces for a pfSense DHCP static mapping",
                adapter_id="pfsense",
            )
        parent = interface or named[0]
        validate_id(parent, label="interface")
        self._gate_write("POST", "/services/dhcp_server/static_mapping", force=force)
        result = await self.post(
            "/services/dhcp_server/static_mapping",
            data={**payload, "parent_id": parent},
            force=force,
        )
        if apply:
            await self.apply_dhcp_changes(force=force)
        return result

    async def delete_dhcp_static_mapping(
        self,
        mapping_id: Any,
        *,
        interface: str | None = None,
        force: bool = False,
        apply: bool = True,
    ) -> Any:
        """DELETE the static mapping for a MAC, then apply DHCP.

        ``mapping_id`` is the MAC (``"aa:bb:cc:dd:ee:ff"``) or a mapping
        ``{"mac": ..., "parent_id": "lan"}``. Without an interface the MAC
        must be unique across all DHCP servers.
        """
        if mapping_id is None:
            raise AdapterError(
                "delete_dhcp_static_mapping requires mapping_id",
                adapter_id="pfsense",
            )
        mac, parent = _static_mapping_ref(mapping_id, interface)
        self._gate_write("DELETE", "/services/dhcp_server/static_mapping", force=force)
        what = f"DHCP static mapping for {mac}" + (f" on {parent}" if parent else "")
        target = await self.get_dhcp_static_mapping(mapping_id, interface=interface)
        parent_id = target.get("parent_id") or parent
        if not parent_id:
            raise PfSenseAPIError(f"{what}: pfSense listed it without its parent DHCP server")
        result = await self.delete(
            "/services/dhcp_server/static_mapping",
            params={"parent_id": parent_id, "id": target["id"]},
            force=force,
        )
        self._confirm_identity(result, {"mac": mac}, what)
        if apply:
            await self.apply_dhcp_changes(force=force)
        return result

    async def update_dhcp_static_mapping(
        self,
        mapping_id: Any,
        mapping: dict[str, Any],
        *,
        interface: str | None = None,
        force: bool = False,
        apply: bool = True,
    ) -> Any:
        """PATCH the static mapping for a MAC (see :meth:`delete_dhcp_static_mapping`).

        A mapping stays on its DHCP server: moving it to another interface is
        refused (delete it and create it there).
        """
        if mapping is None:
            raise AdapterError(
                "update_dhcp_static_mapping requires mapping payload", adapter_id="pfsense"
            )
        mac, parent = _static_mapping_ref(mapping_id, interface)
        payload = {k: v for k, v in mapping.items() if k not in ("id", "interface")}
        moved = payload.pop("parent_id", None)
        self._gate_write("PATCH", "/services/dhcp_server/static_mapping", force=force)
        what = f"DHCP static mapping for {mac}" + (f" on {parent}" if parent else "")
        target = await self.get_dhcp_static_mapping(mapping_id, interface=interface)
        parent_id = target.get("parent_id") or parent
        if not parent_id:
            raise PfSenseAPIError(f"{what}: pfSense listed it without its parent DHCP server")
        if moved not in (None, "") and str(moved).lower() != str(parent_id).lower():
            raise AdapterError(
                f"{what}: moving a static mapping to another DHCP server is refused; "
                "delete it and create it on the other interface",
                adapter_id="pfsense",
            )
        result = await self.patch(
            "/services/dhcp_server/static_mapping",
            data={**payload, "parent_id": parent_id, "id": target["id"]},
            force=force,
        )
        self._confirm_identity(result, {"mac": payload.get("mac", mac)}, what)
        if apply:
            await self.apply_dhcp_changes(force=force)
        return result

    async def add_dhcp_server(
        self,
        interface: str,
        config: dict[str, Any],
        *,
        force: bool = False,
        apply: bool = True,
    ) -> Any:
        """POST /services/dhcp_server for an interface that has none yet."""
        if interface is None:
            raise AdapterError("add_dhcp_server requires interface", adapter_id="pfsense")
        if config is None:
            raise AdapterError("add_dhcp_server requires config payload", adapter_id="pfsense")
        validate_id(interface, label="interface")
        self._gate_write("POST", "/services/dhcp_server", force=force)
        payload = {k: v for k, v in config.items() if k not in ("id", "interface")}
        result = await self.post(
            "/services/dhcp_server", data={**payload, "interface": interface}, force=force
        )
        if apply:
            await self.apply_dhcp_changes(force=force)
        return result

    async def update_dhcp_server(
        self,
        interface: str,
        config: dict[str, Any],
        *,
        force: bool = False,
        apply: bool = True,
    ) -> Any:
        """PATCH the DHCP server of ``interface`` (its id), then apply DHCP.

        Its id is the interface id (``lan``, ``opt1``), a config key that does
        not shift. ``interface`` in the body would MOVE the server to another
        interface in v2, so it is dropped when it names the same interface and
        refused otherwise. Applies by default: no staged applier applies DHCP.
        """
        if interface is None:
            raise AdapterError("update_dhcp_server requires interface", adapter_id="pfsense")
        if config is None:
            raise AdapterError(
                "update_dhcp_server requires config payload",
                adapter_id="pfsense",
            )
        validate_id(interface, label="interface")
        # Copy: never mutate the caller-supplied dict.
        payload = {k: v for k, v in config.items() if k != "id"}
        if "interface" in payload:
            if str(payload["interface"]).lower() != interface.lower():
                raise AdapterError(
                    "moving a pfSense DHCP server to another interface is refused",
                    adapter_id="pfsense",
                )
            payload.pop("interface")
        self._gate_write("PATCH", "/services/dhcp_server", force=force)
        result = await self.patch(
            "/services/dhcp_server", data={**payload, "id": interface}, force=force
        )
        if apply:
            await self.apply_dhcp_changes(force=force)
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # DNS Resolver (Unbound) host overrides (addressed by host + domain)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_host_overrides(self) -> Any:
        return await self._list("/services/dns_resolver/host_overrides")

    async def get_dns_host_override(self, host_id: Any) -> dict[str, Any]:
        """The override for ``{"host": ..., "domain": ...}``."""
        host, domain = _host_override_ref(host_id)
        return await self._resolve(
            "/services/dns_resolver/host_overrides",
            lambda o: (
                str(o.get("host") or "").strip().lower() == host
                and str(o.get("domain") or "").strip().lower() == domain
            ),
            f"DNS host override {host + '.' if host else ''}{domain}",
        )

    async def add_dns_host_override(
        self, override: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """POST /services/dns_resolver/host_override.

        Pending until applied: the staged flow applies through its own
        ``pfsense.dns.apply`` change, the adapter right after. The v1-era
        ``apply_immediately`` key is honoured as ``apply=True``.
        """
        if override is None:
            raise AdapterError(
                "add_dns_host_override requires override payload",
                adapter_id="pfsense",
            )
        payload = {k: v for k, v in override.items() if k != "id"}
        apply = bool(payload.pop("apply_immediately", False)) or apply
        if isinstance(payload.get("ip"), str):
            payload["ip"] = [payload["ip"]]  # v2: a list of addresses
        self._gate_write("POST", "/services/dns_resolver/host_override", force=force)
        result = await self.post("/services/dns_resolver/host_override", data=payload, force=force)
        if apply:
            await self.apply_dns_changes(force=force)
        return result

    async def delete_dns_host_override(
        self, host_id: Any, *, force: bool = False, apply: bool = False
    ) -> Any:
        """DELETE the override for ``{"host": ..., "domain": ...}``.

        Pending until applied (see :meth:`add_dns_host_override`).
        """
        if host_id is None:
            raise AdapterError(
                "delete_dns_host_override requires host_id",
                adapter_id="pfsense",
            )
        host, domain = _host_override_ref(host_id)
        self._gate_write("DELETE", "/services/dns_resolver/host_override", force=force)
        what = f"DNS host override {host + '.' if host else ''}{domain}"
        target = await self.get_dns_host_override(host_id)
        result = await self.delete(
            "/services/dns_resolver/host_override",
            params={"id": target["id"]},
            force=force,
        )
        self._confirm_identity(result, {"host": host, "domain": domain}, what)
        if apply:
            await self.apply_dns_changes(force=force)
        return result

    async def update_dns_host_override(
        self, host_id: Any, override: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """PATCH the override for ``{"host": ..., "domain": ...}``.

        ``ip`` as a list is the whole list. One address as text takes the place of the
        first and the others stay: the gateway page shows and edits only the first, and
        an override with an IPv4 and an IPv6 address lost the second on any edit (E209).
        """
        if override is None:
            raise AdapterError(
                "update_dns_host_override requires override payload", adapter_id="pfsense"
            )
        host, domain = _host_override_ref(host_id)
        payload = {k: v for k, v in override.items() if k != "id"}
        self._gate_write("PATCH", "/services/dns_resolver/host_override", force=force)
        what = f"DNS host override {host + '.' if host else ''}{domain}"
        target = await self.get_dns_host_override(host_id)
        if isinstance(payload.get("ip"), str):
            first = payload.pop("ip")
            held = target.get("ip") or []
            held = held if isinstance(held, list) else [held]
            if held[:1] != [first]:
                payload["ip"] = [first, *(a for a in held[1:] if a != first)]
        result = await self.patch(
            "/services/dns_resolver/host_override",
            data={**payload, "id": target["id"]},
            force=force,
        )
        self._confirm_identity(result, _after({"host": host, "domain": domain}, payload), what)
        if apply:
            await self.apply_dns_changes(force=force)
        return result

    async def get_dns_domain_overrides(self) -> Any:
        return await self._list("/services/dns_resolver/domain_overrides")

    async def add_dns_domain_override(
        self, override: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """POST /services/dns_resolver/domain_override (``ip`` may be ``ip@port``)."""
        if override is None:
            raise AdapterError(
                "add_dns_domain_override requires override payload", adapter_id="pfsense"
            )
        payload = {k: v for k, v in override.items() if k != "id"}
        self._gate_write("POST", "/services/dns_resolver/domain_override", force=force)
        await self._refuse_a_twin(
            "domain_overrides", "/services/dns_resolver/domain_override", payload
        )
        result = await self.post(
            "/services/dns_resolver/domain_override", data=payload, force=force
        )
        if apply:
            await self.apply_dns_changes(force=force)
        return result

    @staticmethod
    def _domain_override_key(ref: Any) -> dict[str, Any]:
        key = _mapping_ref(
            ref, "DNS domain override", "{'domain': 'corp.example', 'ip': '192.0.2.53'}"
        )
        if not str(key.get("domain") or "").strip():
            raise AdapterError(
                "a pfSense DNS domain override is addressed by its domain", adapter_id="pfsense"
            )
        return key

    async def update_dns_domain_override(
        self, ref: Any, override: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """PATCH the domain override matching ``{"domain": ..., "ip": ...}``."""
        if override is None:
            raise AdapterError(
                "update_dns_domain_override requires override payload", adapter_id="pfsense"
            )
        payload = {k: v for k, v in override.items() if k != "id"}
        self._gate_write("PATCH", "/services/dns_resolver/domain_override", force=force)
        key = self._domain_override_key(ref)
        target = await self._resolve(
            "/services/dns_resolver/domain_overrides",
            lambda o: _fields_match(o, key),
            "DNS domain override " + ", ".join(f"{k}={v!r}" for k, v in key.items()),
            several=_several_alike,
        )
        await self._refuse_a_twin(
            "domain_overrides",
            "/services/dns_resolver/domain_override",
            {**target, **payload},
            was=target,
        )
        result = await self.patch(
            "/services/dns_resolver/domain_override",
            data={**payload, "id": target["id"]},
            force=force,
        )
        self._confirm_identity(result, _after(key, payload), f"DNS domain override {key}")
        if apply:
            await self.apply_dns_changes(force=force)
        return result

    async def delete_dns_domain_override(
        self, ref: Any, *, force: bool = False, apply: bool = False
    ) -> Any:
        self._gate_write("DELETE", "/services/dns_resolver/domain_override", force=force)
        key = self._domain_override_key(ref)
        what = "DNS domain override " + ", ".join(f"{k}={v!r}" for k, v in key.items())
        result = await self._delete_one(
            "/services/dns_resolver/domain_override", key, what, force=force
        )
        if apply:
            await self.apply_dns_changes(force=force)
        return result

    async def apply_dns_changes(self, *, force: bool = False) -> Any:
        return await self.post("/services/dns_resolver/apply", force=force)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN – OpenVPN
    # ═══════════════════════════════════════════════════════════════════════

    async def get_openvpn_servers(self) -> Any:
        return await self._list("/vpn/openvpn/servers")

    async def get_openvpn_clients(self) -> Any:
        return await self._list("/vpn/openvpn/clients")

    async def get_openvpn_server_status(self) -> Any:
        """Each server with its connected clients (``conns``)."""
        return await self._list("/status/openvpn/servers")

    async def get_openvpn_status(self) -> Any:
        """``{"servers": [...], "clients": [...]}`` from ``/status/openvpn/*``."""
        return {
            "servers": await self._list("/status/openvpn/servers"),
            "clients": await self._list("/status/openvpn/clients"),
        }

    # ═══════════════════════════════════════════════════════════════════════
    # VPN – WireGuard (needs the pfSense-pkg-WireGuard package)
    # ═══════════════════════════════════════════════════════════════════════

    async def _wireguard_list(self, path: str, *, strict: bool = False) -> Any:
        # The REST API answers 424 (failed dependency) when the WireGuard
        # package is not installed: a legitimate "no tunnels". 404 is kept
        # for builds that do not register the route at all. 401/403/5xx are
        # auth or controller-health failures the operator MUST see —
        # swallowing them would report "no tunnels" during an outage.
        try:
            return await self._list(path, strict=strict)
        except PfSenseAPIError as exc:
            # A strict read (a removal's) is not "none": the removal reads the
            # package's settings to learn it is not installed.
            if exc.status_code in (404, 424) and not strict:
                return []
            raise

    async def get_wireguard_tunnels(self, *, strict: bool = False) -> Any:
        return await self._wireguard_list("/vpn/wireguard/tunnels", strict=strict)

    async def get_wireguard_peers(self, *, strict: bool = False) -> Any:
        return await self._wireguard_list("/vpn/wireguard/peers", strict=strict)

    async def get_wireguard_tunnel_status(self, *, strict: bool = False) -> Any:
        """Live tunnels; empty while WireGuard's global switch is off."""
        return await self._wireguard_list("/status/wireguard/tunnels", strict=strict)

    async def get_wireguard_peer_status(self, *, strict: bool = False) -> Any:
        """Live peers (handshake, transfer); empty while WireGuard is off."""
        return await self._wireguard_list("/status/wireguard/peers", strict=strict)

    async def get_wireguard_settings(self) -> dict[str, Any] | None:
        """WireGuard's settings (``enable`` is its global switch); None when the
        package is not installed (404, 424)."""
        try:
            data = await self.get("/vpn/wireguard/settings")
        except PfSenseAPIError as exc:
            if exc.status_code in (404, 424):
                return None
            raise
        return data if isinstance(data, dict) else {}

    async def wireguard_package_installed(self) -> bool:
        """Whether the installed packages list WireGuard's. A 404 or 424 from its
        settings also comes from a build that does not register the route: a
        removal takes the package for absent only when this agrees."""
        rows = await self._list("/system/packages", strict=True)
        names = [
            " ".join(
                value for value in (row.get("name"), row.get("shortname")) if isinstance(value, str)
            ).strip()
            for row in rows
        ]
        if not all(names):
            # A row without its name may be WireGuard's.
            raise PfSenseAPIError("pfSense listed installed packages without their names")
        return any("wireguard" in name.lower() for name in names)

    # The site-to-site push (adapter ``push_vpn_config``/``remove_vpn_config``).
    async def add_wireguard_tunnel(self, tunnel: dict[str, Any], *, force: bool = False) -> Any:
        return await self.post("/vpn/wireguard/tunnel", data=tunnel, force=force)

    async def add_wireguard_peer(self, peer: dict[str, Any], *, force: bool = False) -> Any:
        return await self.post("/vpn/wireguard/peer", data=peer, force=force)

    async def delete_wireguard_tunnel(self, item_id: int, *, force: bool = False) -> Any:
        return await self.delete("/vpn/wireguard/tunnel", params={"id": item_id}, force=force)

    async def delete_wireguard_peer(self, item_id: int, *, force: bool = False) -> Any:
        return await self.delete("/vpn/wireguard/peer", params={"id": item_id}, force=force)

    async def apply_wireguard_changes(self, *, force: bool = False) -> Any:
        return await self.post("/vpn/wireguard/apply", data={}, force=force)

    # The gateway page's WireGuard edits and deletes, by the object's own fields
    # (``kind`` "tunnel": ``{"name": "tun_wg0"}``; "peer": its ``tun`` and
    # ``publickey``), resolved from a fresh list just before the write.
    async def _resolve_wireguard(self, kind: str, key: Mapping[str, Any]) -> dict[str, Any]:
        what = f"WireGuard {kind} " + ", ".join(f"{k}={v!r}" for k, v in key.items())
        return await self._resolve(f"/vpn/wireguard/{kind}s", lambda o: _fields_match(o, key), what)

    async def update_wireguard_item(
        self, kind: str, key: Mapping[str, Any], body: dict[str, Any], *, force: bool = False
    ) -> Any:
        path = f"/vpn/wireguard/{kind}"
        payload = {k: v for k, v in body.items() if k != "id"}
        self._gate_write("PATCH", path, force=force)
        target = await self._resolve_wireguard(kind, key)
        for field in ("addresses", "allowedips"):
            if payload.get(field):
                payload[field] = _descriptions_kept(payload[field], target.get(field))
        result = await self.patch(path, data={**payload, "id": target["id"]}, force=force)
        self._confirm_identity(result, _after(key, payload), f"WireGuard {kind}")
        return result

    async def delete_wireguard_item(
        self, kind: str, key: Mapping[str, Any], *, force: bool = False
    ) -> Any:
        path = f"/vpn/wireguard/{kind}"
        self._gate_write("DELETE", path, force=force)
        target = await self._resolve_wireguard(kind, key)
        result = await self.delete(path, params={"id": target["id"]}, force=force)
        self._confirm_identity(result, key, f"WireGuard {kind}")
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # VPN – OpenVPN instances (``role``: server or client), addressed by ``vpnid``
    # ═══════════════════════════════════════════════════════════════════════

    async def add_openvpn_instance(
        self, role: str, body: dict[str, Any], *, force: bool = False
    ) -> Any:
        return await self.post(f"/vpn/openvpn/{role}", data=body, force=force)

    async def update_openvpn_instance(
        self, role: str, vpnid: int, body: dict[str, Any], *, force: bool = False
    ) -> Any:
        path = f"/vpn/openvpn/{role}"
        payload = {k: v for k, v in body.items() if k not in ("id", "vpnid", "vpnif")}
        self._gate_write("PATCH", path, force=force)
        target = await self._resolve(
            f"{path}s", lambda o: _fields_match(o, {"vpnid": vpnid}), f"OpenVPN {role} {vpnid}"
        )
        result = await self.patch(path, data={**payload, "id": target["id"]}, force=force)
        self._confirm_identity(result, {"vpnid": vpnid}, f"OpenVPN {role}")
        return result

    async def delete_openvpn_instance(self, role: str, vpnid: int, *, force: bool = False) -> Any:
        path = f"/vpn/openvpn/{role}"
        self._gate_write("DELETE", path, force=force)
        target = await self._resolve(
            f"{path}s", lambda o: _fields_match(o, {"vpnid": vpnid}), f"OpenVPN {role} {vpnid}"
        )
        result = await self.delete(path, params={"id": target["id"]}, force=force)
        self._confirm_identity(result, {"vpnid": vpnid}, f"OpenVPN {role}")
        return result

    async def end_openvpn_session(
        self, vpnid: int, client_id: int, remote_host: str, *, force: bool = False
    ) -> Any:
        """End a client connected to OpenVPN server ``vpnid``. pfREST tells the client
        to halt (lab 2.8.1: ``server-pushed-halt``) and the session leaves the status
        list some seconds later. pfREST names the connection by two list positions,
        so both are read from the status right before the kill, and the connection
        pfSense reports ending is checked against the one asked for."""
        path = "/status/openvpn/server/connection"
        self._gate_write("DELETE", path, force=force)
        what = f"OpenVPN session {client_id} ({remote_host}) on server {vpnid}"
        server = await self._resolve(
            "/status/openvpn/servers",
            lambda o: _fields_match(o, {"vpnid": vpnid}),
            f"OpenVPN server {vpnid}",
        )
        conns = [c for c in server.get("conns") or [] if isinstance(c, dict)]
        hits = [
            (pos, c)
            for pos, c in enumerate(conns)
            if _same(c.get("client_id"), client_id) and str(c.get("remote_host")) == remote_host
        ]
        if not hits:
            raise PfSenseAPIError(f"{what} is not connected", status_code=404)
        pos, conn = hits[0]
        cid = conn.get("id", pos)
        result = await self.delete(path, params={"parent_id": server["id"], "id": cid}, force=force)
        self._confirm_identity(result, {"client_id": client_id, "remote_host": remote_host}, what)
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # VPN – IPsec
    # ═══════════════════════════════════════════════════════════════════════

    async def get_ipsec_tunnels(self) -> Any:
        return await self._list("/vpn/ipsec/phase1s")

    async def get_ipsec_phase2s(self) -> Any:
        return await self._list("/vpn/ipsec/phase2s")

    async def get_ipsec_status(self) -> Any:
        return await self._list("/status/ipsec/sas")

    # ═══════════════════════════════════════════════════════════════════════
    # Gateway page tables (shaped for the page in ``gateway_reads.py``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_installed_packages(self) -> Any:
        return await self._list("/system/packages")

    async def get_cron_jobs(self) -> Any:
        return await self._list("/services/cron/jobs")

    async def get_laggs(self) -> Any:
        return await self._list("/interface/laggs")

    async def get_virtual_ips(self) -> Any:
        return await self._list("/firewall/virtual_ips")

    async def get_bridges(self) -> Any:
        return await self._list("/interface/bridges")

    async def get_dhcp_relay(self) -> Any:
        """The DHCP relay settings (one object)."""
        return await self.get("/services/dhcp_relay")

    async def get_log_settings(self) -> Any:
        """Log settings, remote syslog servers included (one object)."""
        return await self.get("/status/logs/settings")

    async def get_certificates(self) -> Any:
        return await self._list("/system/certificates")

    async def get_certificate_authorities(self) -> Any:
        return await self._list("/system/certificate_authorities")

    async def get_crls(self) -> Any:
        return await self._list("/system/crls")

    # ═══════════════════════════════════════════════════════════════════════
    # Gateway / Routing
    # ═══════════════════════════════════════════════════════════════════════

    async def get_gateways(self) -> Any:
        return await self._list("/routing/gateways")

    async def get_gateway_status(self) -> Any:
        return await self._list("/status/gateways")

    async def get_default_gateway(self) -> Any:
        """``{defaultgw4, defaultgw6}`` (a gateway name, "" automatic, "-" none)."""
        return await self.get("/routing/gateway/default")

    async def get_static_routes(self) -> Any:
        return await self._list("/routing/static_routes")

    async def apply_routing_changes(self, *, force: bool = False) -> Any:
        return await self.post("/routing/apply", force=force)

    async def _by_gateway_name(self, route: dict[str, Any]) -> dict[str, Any]:
        """``route`` with the name of the gateway whose address it was given: pfREST takes
        only names there (E1052). One given by name, or without a gateway, stays as it is. So
        does one where the gateways cannot be read: pfREST then says itself what it takes."""
        if (address := as_address(route.get("gateway"))) is None:
            return route
        try:
            listed = await self.get_gateways()
        except PfSenseAPIError as exc:
            logger.info("pfSense: its gateways could not be read (%s)", exc.status_code)
            return route
        rows = [
            row
            for row in listed
            if row.get("ipprotocol") in (family_of(address), "", None) and not row.get("disabled")
        ]
        gateways = {str(row.get("name")): row.get("gateway") for row in rows}
        # pfSense lists one by DHCP as "dynamic", and pings its address of the moment unless
        # another one is entered for that.
        moving = {
            str(row.get("name"))
            for row in rows
            if as_address(row.get("gateway")) is None and not row.get("monitor")
        }
        if moving:
            with contextlib.suppress(PfSenseAPIError):
                for state in await self.get_gateway_status():
                    if (name := str(state.get("name"))) in moving:
                        gateways[name] = state.get("monitorip")
        if (named := named_by_address(address, gateways)) is None:
            raise PfSenseRefusedError(why_not_named(address, gateways), status_code=409)
        return {**route, "gateway": named}

    async def add_static_route(
        self, route: dict[str, Any], *, force: bool = False, apply: bool = True
    ) -> Any:
        """POST /routing/static_route (``gateway`` is a gateway name), then apply."""
        if route is None:
            raise AdapterError("add_static_route requires route payload", adapter_id="pfsense")
        payload = {k: v for k, v in route.items() if k != "id"}
        self._gate_write("POST", "/routing/static_route", force=force)
        payload = await self._by_gateway_name(payload)
        await self._refuse_a_twin("routes", "/routing/static_route", payload)
        result = await self.post("/routing/static_route", data=payload, force=force)
        if apply:
            await self.apply_routing_changes(force=force)
        return result

    @staticmethod
    def _static_route_key(ref: Any) -> dict[str, Any]:
        key = _mapping_ref(
            ref, "static route", "{'network': '198.51.100.0/24', 'gateway': 'LAN_GW'}"
        )
        if not str(key.get("network") or "").strip():
            raise AdapterError(
                "a pfSense static route is addressed by its network", adapter_id="pfsense"
            )
        return key

    async def update_static_route(
        self, ref: Any, route: dict[str, Any], *, force: bool = False, apply: bool = True
    ) -> Any:
        """PATCH the one route whose fields match ``ref``, then apply. One that is off after
        the edit is made anew instead (:meth:`_off_route`)."""
        if route is None:
            raise AdapterError("update_static_route requires route payload", adapter_id="pfsense")
        payload = {k: v for k, v in route.items() if k != "id"}
        self._gate_write("PATCH", "/routing/static_route", force=force)
        key = self._static_route_key(ref)
        what = "static route " + ", ".join(f"{k}={v!r}" for k, v in key.items())
        target = await self._resolve(
            "/routing/static_routes",
            lambda r: _fields_match(r, key),
            what,
            several=_several_alike,
        )
        payload = await self._by_gateway_name(payload)
        after = {**target, **payload}
        await self._refuse_a_twin("routes", "/routing/static_route", after, was=target)
        if after.get("disabled") is True:
            return await self._off_route(target, after, what, force=force, apply=apply)
        result = await self.patch(
            "/routing/static_route", data={**payload, "id": target["id"]}, force=force
        )
        self._confirm_identity(result, _after(key, payload), what)
        if apply:
            await self.apply_routing_changes(force=force)
        return result

    async def _off_route(
        self,
        target: dict[str, Any],
        after: dict[str, Any],
        what: str,
        *,
        force: bool,
        apply: bool,
    ) -> Any:
        """``target`` made anew as ``after``, a route that is off. pfSense takes a route out
        of its routing table only when it is deleted or gets another network: one switched
        off by a PATCH read "off" and went on carrying traffic (lab pfSense CE 2.8.1, pfREST
        2.11.1; E1597). The copy comes first: were it refused, the route is still there. Which
        of the two goes is told by all they hold: their network and gateway are the same."""
        path = "/routing/static_route"
        result = await self.post(path, data=_the_object(after), force=force)
        try:
            await self._delete_this(path, target, what, force=force)
        except PfSenseRefusedError as exc:
            # The route is there as it was, or as somebody else left it: its copy goes again.
            try:
                await self._delete_this(path, {**after, **result}, what, force=force)
            except (PfSenseRefusedError, TypeError):
                raise PfSenseAPIError(
                    f"{what}: pfSense made a copy of it that is off, but the route itself was "
                    f"not deleted ({exc}). Delete one of the two on pfSense"
                ) from exc
            raise
        if apply:
            await self.apply_routing_changes(force=force)
            # "Off" is said once pfSense has done it.
            await self._wait_until_applied("routing")
        return result

    async def delete_static_route(
        self, ref: Any, *, force: bool = False, apply: bool = True
    ) -> Any:
        self._gate_write("DELETE", "/routing/static_route", force=force)
        key = self._static_route_key(ref)
        what = "static route " + ", ".join(f"{k}={v!r}" for k, v in key.items())
        result = await self._delete_one("/routing/static_route", key, what, force=force)
        if apply:
            await self.apply_routing_changes(force=force)
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # Services (addressed by ``name``)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> Any:
        """The services. Of several with one name (OpenVPN instances), each is listed
        under the name an action on it takes (``service_ref``): by the shared one none
        could be started, stopped or restarted (E543)."""
        services = await self._list("/status/services")
        names = Counter(s.get("name") for s in services)
        refs = Counter(service_ref(s) for s in services)
        return [
            {**s, "name": ref}
            if names[s.get("name")] > 1 and (ref := service_ref(s)) and refs[ref] == 1
            else s
            for s in services
        ]

    async def _service_action(self, service: str, action: str, *, force: bool) -> Any:
        # ``service`` is matched against the service list, never put in a
        # URL; still validate it at the entry point so only service-shaped
        # names are accepted.
        validate_id(service, label="service")
        self._gate_write("POST", "/status/service", force=force)
        what = f"service {service!r}"
        target = await self._resolve(
            "/status/services",
            lambda s: service in (s.get("name"), service_ref(s)),
            what,
            several=_told_apart,
        )
        result = await self.post(
            "/status/service", data={"id": target["id"], "action": action}, force=force
        )
        told_by = ("name",) if service == target["name"] else ("name", "description")
        self._confirm_identity(result, {key: target[key] for key in told_by}, what)
        return result

    async def restart_service(self, service: str, *, force: bool = False) -> Any:
        return await self._service_action(service, "restart", force=force)

    async def stop_service(self, service: str, *, force: bool = False) -> Any:
        return await self._service_action(service, "stop", force=force)

    async def start_service(self, service: str, *, force: bool = False) -> Any:
        return await self._service_action(service, "start", force=force)

    # ═══════════════════════════════════════════════════════════════════════
    # Logs
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_log(self, count: int = 100) -> Any:
        return await self._newest_lines("/status/logs/system", count)

    async def get_firewall_log(self, count: int = 100) -> Any:
        return await self._newest_lines("/status/logs/firewall", count)

    async def _newest_lines(self, path: str, count: int) -> Any:
        """The log's newest ``count`` lines (at most 5,000, as OPNsense's), newest first as
        OPNsense gives them. pfREST's ``limit`` takes the end of the log but lists it
        oldest first (lab box, 2026-12-06), so the page showed the newest line last."""
        rows = await self._list(path, params={"limit": max(1, min(int(count), 5000))})
        return list(reversed(rows)) if isinstance(rows, list) else rows

    # ═══════════════════════════════════════════════════════════════════════
    # VLANs (addressed by parent ``if`` + ``tag``; apply immediately)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vlans(self) -> Any:
        return await self._list("/interface/vlans")

    async def get_vlan(self, vlan_id: Any) -> dict[str, Any]:
        """The VLAN with tag ``vlan_id`` (same forms as :meth:`update_vlan`)."""
        return (await self._resolve_vlan(vlan_id))[0]

    async def _resolve_vlan(self, vlan_id: Any) -> tuple[dict[str, Any], str | None, int, str]:
        parent, tag = _vlan_ref(vlan_id)
        what = f"VLAN {tag}" + (f" on {parent}" if parent else "")
        target = await self._resolve(
            "/interface/vlans",
            lambda v: (
                _int_or_none(v.get("tag")) == tag
                and (parent is None or str(v.get("if", "")) == parent)
            ),
            what,
        )
        return target, parent, tag, what

    async def add_vlan(self, vlan: dict[str, Any], *, force: bool = False) -> Any:
        """POST /interface/vlan (VLAN changes apply immediately)."""
        if vlan is None:
            raise AdapterError("add_vlan requires vlan payload", adapter_id="pfsense")
        self._gate_write("POST", "/interface/vlan", force=force)
        payload = {k: v for k, v in vlan.items() if k != "id"}
        return await self.post("/interface/vlan", data=payload, force=force)

    async def update_vlan(
        self,
        vlan_id: Any,
        vlan: dict[str, Any],
        *,
        force: bool = False,
    ) -> Any:
        """PATCH the VLAN with tag ``vlan_id`` (int tag, ``"igb0.100"`` or
        ``{"if": "igb0", "tag": 100}``). A tag on several parents is refused
        unless the parent is named."""
        if vlan_id is None:
            raise AdapterError("update_vlan requires vlan_id", adapter_id="pfsense")
        if vlan is None:
            raise AdapterError("update_vlan requires vlan payload", adapter_id="pfsense")
        _vlan_ref(vlan_id)  # validate before any request
        self._gate_write("PATCH", "/interface/vlan", force=force)
        # Copy: never mutate the caller-supplied dict.
        payload = {k: v for k, v in vlan.items() if k != "id"}
        target, _parent, tag, what = await self._resolve_vlan(vlan_id)
        result = await self.patch(
            "/interface/vlan", data={**payload, "id": target["id"]}, force=force
        )
        self._confirm_identity(
            result,
            {"tag": payload.get("tag", tag), "if": payload.get("if", target.get("if"))},
            what,
        )
        return result

    async def delete_vlan(self, vlan_id: Any, *, force: bool = False) -> Any:
        """DELETE the VLAN with tag ``vlan_id`` (same forms as update_vlan)."""
        if vlan_id is None:
            raise AdapterError("delete_vlan requires vlan_id", adapter_id="pfsense")
        _vlan_ref(vlan_id)  # validate before any request
        self._gate_write("DELETE", "/interface/vlan", force=force)
        target, _parent, tag, what = await self._resolve_vlan(vlan_id)
        result = await self.delete("/interface/vlan", params={"id": target["id"]}, force=force)
        self._confirm_identity(result, {"tag": tag, "if": target.get("if")}, what)
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # Interface assignments (ids are config keys: wan, lan, optN)
    # ═══════════════════════════════════════════════════════════════════════

    async def assign_interface(
        self, interface: dict[str, Any], *, force: bool = False, apply: bool = False
    ) -> Any:
        """POST /interface: assign a logical interface (e.g. OPT1 → igb0.100).

        Pending until applied: callers run :meth:`apply_interface_changes`.
        """
        if interface is None:
            raise AdapterError(
                "assign_interface requires interface payload",
                adapter_id="pfsense",
            )
        self._gate_write("POST", "/interface", force=force)
        payload = {k: v for k, v in interface.items() if k != "id"}
        result = await self.post("/interface", data=payload, force=force)
        if apply:
            await self.apply_interface_changes(force=force)
        return result

    async def update_interface(
        self,
        iface_id: str,
        data: dict[str, Any],
        *,
        force: bool = False,
        apply: bool = False,
    ) -> Any:
        """PATCH /interface (IP, enable, ...). ``if`` in v2 is the PHYSICAL
        interface, so the id goes in ``id`` and ``if`` is left to the caller."""
        if iface_id is None:
            raise AdapterError("update_interface requires iface_id", adapter_id="pfsense")
        if data is None:
            raise AdapterError("update_interface requires data payload", adapter_id="pfsense")
        validate_id(iface_id, label="interface")
        self._gate_write("PATCH", "/interface", force=force)
        # Copy: never mutate the caller-supplied dict.
        payload = {k: v for k, v in data.items() if k != "id"}
        result = await self.patch("/interface", data={**payload, "id": iface_id}, force=force)
        self._confirm_identity(result, {"id": iface_id}, f"interface {iface_id!r}")
        if apply:
            await self.apply_interface_changes(force=force)
        return result

    async def delete_interface(
        self, iface_id: str, *, force: bool = False, apply: bool = False
    ) -> Any:
        """Remove an interface assignment (pending until applied)."""
        if iface_id is None:
            raise AdapterError("delete_interface requires iface_id", adapter_id="pfsense")
        validate_id(iface_id, label="interface")
        self._gate_write("DELETE", "/interface", force=force)
        result = await self.delete("/interface", params={"id": iface_id}, force=force)
        self._confirm_identity(result, {"id": iface_id}, f"interface {iface_id!r}")
        if apply:
            await self.apply_interface_changes(force=force)
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # System Utilities
    # ═══════════════════════════════════════════════════════════════════════

    async def reboot(self, *, force: bool = False) -> Any:
        return await self.post("/diagnostics/reboot", force=force)

    async def halt(self, *, force: bool = False) -> Any:
        return await self.post("/diagnostics/halt_system", force=force)

    async def create_backup(self) -> Any:
        """No supported saved-backup creation endpoint is implemented."""
        raise CapabilityNotSupportedError(
            "pfSense backup creation is not supported by this adapter; no backup was created",
            adapter_id="pfsense",
            capability="create_backup",
        )

    async def get_firmware_info(self) -> Any:
        """REST API v2 has no firmware/update-status endpoint."""
        raise CapabilityNotSupportedError(
            "pfSense REST API v2 has no firmware or update-status endpoint; the "
            "installed version comes from /system/version",
            adapter_id="pfsense",
            capability="get_firmware_info",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics
    # ═══════════════════════════════════════════════════════════════════════

    async def run_ping(self, host: str, count: int = 4, *, force: bool = False) -> Any:
        """POST /diagnostics/ping (a read: exempt from the read-only gate).

        ``count`` is clamped to the 1-10 the v2 schema accepts. Errors are
        raised, not turned into an empty result.
        """
        if not host or not isinstance(host, str):
            raise AdapterError("run_ping requires a host", adapter_id="pfsense")
        count = min(max(int(count), 1), 10)
        return await self.post(
            "/diagnostics/ping",
            data={"host": host, "count": count},
            force=force,
        )

    async def run_traceroute(self, host: str, *, force: bool = False) -> Any:
        raise CapabilityNotSupportedError(
            "pfSense REST API v2 has no traceroute endpoint",
            adapter_id="pfsense",
            capability="run_traceroute",
        )

    async def run_dns_lookup(self, host: str, *, force: bool = False) -> Any:
        raise CapabilityNotSupportedError(
            "pfSense REST API v2 has no DNS lookup endpoint",
            adapter_id="pfsense",
            capability="run_dns_lookup",
        )
