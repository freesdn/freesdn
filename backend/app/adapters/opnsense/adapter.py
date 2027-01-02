# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — OPNsense Enterprise Adapter
=============================================

Full production BaseAdapter implementation for OPNsense firewalls / routers.

Domains covered:
  System          — info, resources, reboot, halt, firmware
  Config          — backup list / create / delete / revert / download
  Interfaces      — list, statistics, ARP, NDP, VIPs
  Firewall        — filter CRUD + toggle + apply
  Aliases         — CRUD + apply
  NAT             — source NAT CRUD + port-forward/DNAT CRUD + apply
  DHCP            — leases, static-mapping CRUD + apply
  DNS (Unbound)   — host overrides CRUD, domain overrides CRUD + apply
  VPN WireGuard   — server CRUD, peer CRUD, handshakes, apply
  VPN OpenVPN     — instance CRUD, sessions, kill, apply
  VPN IPsec       — tunnels list, phase-2, SAD, SPD, connect/disconnect, apply
  Routing         — static-route CRUD, kernel routing table, apply
  Services        — list / start / stop / restart
  IDS/IPS         — settings, rules, rulesets, alerts, toggle, apply, start/stop
  Traffic Shaper  — pipe CRUD, queue CRUD, rule CRUD, apply
  Diagnostics     — ping, traceroute, DNS-lookup, connections, PF stats
  Logs            — system, firewall
  Dashboard       — aggregate device summary

Every public method returns structured Pydantic models (models.py) wrapped
in an AdapterResult for consistency with the rest of the FreeSDN platform.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import re
import time
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable, Collection
from datetime import UTC, datetime
from typing import Any, ClassVar

from fastapi import HTTPException

from app.adapters import dhcp_scope_notes
from app.adapters.apply_context import answered_as_refused, undoing_own_writes
from app.adapters.backup_inventory import validate_backup_metadata
from app.adapters.base import (
    OUTCOME_UNKNOWN,
    UNUSABLE_ID,
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
    answer_lost,
    same_addresses,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
)
from app.adapters.opnsense import (
    aggregate_inventory,
    device_summary_reads,
    ipsec_reads,
    plugin_reads,
    vlan_l3,
)
from app.adapters.opnsense.client import (
    ConfigRestorePoint,
    FirewallLoadUnclear,
    FirewallLockoutReverted,
    FirewallRestoreFailed,
    FirewallRollbackPending,
    FirewallRunsPreviousRules,
    FirewallSavepointError,
    IdsOffError,
    NoSuchGatewayError,
    NotAppliedError,
    NotInEffectError,
    OPNsenseAPIError,
    OPNsenseClient,
    OPNsenseNotFoundError,
    OPNsenseRefusedError,
    OPNsenseUnusableIdError,
    ServiceLockedError,
    SourceNatModeError,
    StaticMapNotFoundError,
    _chosen,
    _cut_short,
    _holds_item,
    _validate_backup_filename,
    box_time,
    host_record_type,
    load_guard_code,
)
from app.adapters.opnsense.dhcp26 import StaticMapFieldError
from app.adapters.opnsense.models import (
    AliasType,
    DHCPLeaseStatus,
    # enums
    FirewallAction,
    FirewallDirection,
    FirewallProtocol,
    IDSAlertSeverity,
    InterfaceStatus,
    NormalizedAlias,
    NormalizedARPEntry,
    NormalizedDHCPLease,
    NormalizedDHCPStaticMapping,
    NormalizedDNSDomainOverride,
    NormalizedDNSOverride,
    NormalizedFirewallRule,
    NormalizedIDSAlert,
    NormalizedIDSSettings,
    NormalizedInterface,
    NormalizedPortForward,
    NormalizedRoutingTable,
    NormalizedService,
    NormalizedStaticRoute,
    # models
    NormalizedTrafficPipe,
    NormalizedTrafficQueue,
    NormalizedTrafficRule,
    NormalizedWireGuardPeer,
    NormalizedWireGuardServer,
    ServiceStatus,
    TrafficShaperDirection,
)
from app.adapters.opnsense.system_health_reads import firmware_info, gateway_health, system_info
from app.adapters.required_reads import RequiredReadUnavailableError, gather_required_reads
from app.adapters.trust_inventory import inventory_rows, inventory_settings, public_metadata
from app.adapters.vlan_tag import vlan_tag
from app.adapters.wireguard_in_place import (
    HeldSide,
    OwnSideError,
    SideBefore,
    SideInPlace,
    key_before,
    networks,
    one_tunnel,
    own_peer,
)
from app.adapters.wireguard_link import (
    UNSETTLED_SIDE,
    TunnelSide,
    TunnelSideError,
    is_tunnel_side,
    peer_elsewhere,
    push_unsettled,
    pushed_vpn_type,
    removal_unsettled,
    replaced_note,
    tunnel_mark,
    tunnel_side,
)
from app.core.redaction import redact_secrets
from app.core.tls_errors import failure_name, with_tls_reason
from app.core.url_secrets import exception_text
from app.core.xml_utils import parse_untrusted_xml

logger = logging.getLogger(__name__)


class _NoSuchIdFormError(ValueError):
    """An id that OPNsense cannot have given. Safe to show: refused before anything was
    sent, where the page said "ValueError" and a server error (E1724)."""


class IncompleteSearchError(ValueError):
    """A search a removal relies on did not answer every row."""


def _named(row: dict[str, Any], key: str) -> bool:
    """Whether ``row`` holds a name in ``key``: a non-empty string."""
    value = row.get(key)
    return isinstance(value, str) and bool(value.strip())


def _ovpn_mark(tunnel_id: Any) -> str:
    """What a pushed OpenVPN instance's description carries: the tunnel's id in
    FreeSDN's mark ("" without an id)."""
    tunnel_id = str(tunnel_id or "").strip()
    return f"[FreeSDN tunnel {tunnel_id}]" if tunnel_id else ""


_ANY_OVPN_MARK = re.compile(r"\[FreeSDN tunnel [^\]]*\]")


def _ovpn_owner(description: str, mark: str) -> bool | None:
    """What an OpenVPN instance's description says of whether it is the instance the
    push gave ``mark`` (the push appends its mark). False when it carries no ``mark``;
    None when it carries ``mark`` and another tunnel's mark as well, wherever each is,
    or ``mark`` not at its end (an operator's edit); True when it ends with ``mark`` and
    carries no other. Text proves nothing on its own: anyone can write the mark (an
    unrelated instance described "Replacement for [FreeSDN tunnel A]"), and the side's
    own description can be edited ("... [FreeSDN tunnel A] [FreeSDN tunnel B]" was
    read as B's while A's instance ran it). The removal takes
    an instance as the side's by the id its push made, never by this alone."""
    if not mark or mark not in description:
        return False
    if any(found != mark for found in _ANY_OVPN_MARK.findall(description)):
        return None
    return True if description.rstrip().endswith(mark) else None


def _listing_gap(raw: Any, what: str) -> str | None:
    """Why the listing ``raw`` cannot be read as every row there is, or None: no row
    list, a row that is not an object, no ``total``, a ``total`` that is not a count,
    or one other than the number of rows answered. A removal decides presence and
    absence from it, so it checks this before either (a
    ``total`` of 1.0 passed; none, -1, or fewer than the rows). Every listing
    a removal reads is unpaged, and OPNsense sends each with its ``total`` (the lab's
    recordings: every WireGuard and OpenVPN search and status listing)."""
    rows = raw.get("rows") if isinstance(raw, dict) else None
    if not isinstance(rows, list):
        return f"the {what} answered without its rows"
    if not all(isinstance(row, dict) for row in rows):
        return f"the {what} answered a row that is not an object"
    if "total" not in raw:
        return f"the {what} answered without its total"
    total = raw["total"]
    if isinstance(total, str) and total.strip().isascii() and total.strip().isdigit():
        total = int(total)
    if not isinstance(total, int) or isinstance(total, bool) or total < 0:
        return f"the {what} answered a total that is not a count"
    if total > len(rows):
        return f"the {what} answered {len(rows)} of {total} rows"
    if total < len(rows):
        return f"the {what} answered more rows ({len(rows)}) than its total ({total})"
    # The page and its size, as the inventory reads check them: an answer for another
    # page (``"current": 2`` with no rows and a total of 0) read as "none left".
    # Every listing a removal reads, as the lab recorded it, is page
    # 1 with a ``rowCount`` of its rows and no verdict.
    current = raw.get("current")
    if type(current) is not int or current != 1:  # noqa: E721
        return f"the {what} answered another page than the first"
    size = raw.get("rowCount")
    if type(size) is not int or (size != -1 and size < len(rows)):  # noqa: E721
        return f"the {what} answered a page size that does not hold its rows"
    for key in ("result", "status"):
        said = raw.get(key)
        if said is not None and str(said).strip().lower() not in ("ok", "done"):
            return f"the {what} answered {key} {str(said).strip()[:30]!r} with its rows"
    return None


def _search_failure(exc: BaseException) -> str:
    """An incomplete search says why; an adapter error only by its type name."""
    return str(exc) if isinstance(exc, IncompleteSearchError) else failure_name(exc)


def _firewall_failure(exc: Exception) -> str:
    """What a failed rule write tells the user.

    Only the exception's class name, as everywhere in this adapter, except the
    savepoint and lockout errors: their messages hold no device data and say
    whether the old rules come back (or came back) and what to do if not.
    """
    if isinstance(
        exc,
        (
            FirewallSavepointError,
            FirewallRollbackPending,
            FirewallLockoutReverted,
            FirewallRestoreFailed,
            FirewallRunsPreviousRules,
            FirewallLoadUnclear,
        ),
    ):
        return str(exc)
    return failure_name(exc)


def _first(row: dict[str, Any], *names: str) -> str:
    """The first of ``names`` that ``row`` holds a value for, as text; "" if none."""
    for name in names:
        value = row.get(name)
        if value not in (None, ""):
            return str(value)
    return ""


def _rule_failed(exc: Exception) -> AdapterResult:
    """A failed rule write: a rule refused here or by OPNsense with a reason, or
    no rule with that id, as ``_failed`` names them (409 / 404); anything else as
    ``_firewall_failure`` tells it."""
    if isinstance(exc, (NotInEffectError, OPNsenseRefusedError, OPNsenseNotFoundError)):
        return _failed(exc)
    return AdapterResult.fail(_firewall_failure(exc), error_code=load_guard_code(exc))


def _nat_failed(exc: Exception) -> AdapterResult:
    """A failed NAT or traffic shaper write: the guard's own text (see ``_firewall_failure``),
    anything else (the source NAT mode check included) as every other read and
    write here reports it."""
    if isinstance(
        exc,
        (
            FirewallSavepointError,
            FirewallRollbackPending,
            FirewallLockoutReverted,
            FirewallRestoreFailed,
            FirewallRunsPreviousRules,
            FirewallLoadUnclear,
        ),
    ):
        return AdapterResult.fail(str(exc), error_code=load_guard_code(exc))
    return _failed(exc)


# The mark on what a site-to-site push makes (the name the tests use).
_tunnel_tag = tunnel_mark


def _tag_wireguard(cfg: Any, tag: str) -> Any:
    """``cfg`` (a WireGuard server or peer in OPNsense's shape) named ``<name>-<tag>``,
    cut to fit 64 characters; just ``tag`` when it has no name."""
    if not tag or not isinstance(cfg, dict) or not cfg:
        return cfg
    name = str(cfg.get("name") or "").strip()
    return {**cfg, "name": f"{name[: 63 - len(tag)]}-{tag}" if name else tag}


# Suricata's severity is the rule's priority: 1 is the most severe, larger is less.
_IDS_SEVERITY = {
    "1": IDSAlertSeverity.CRITICAL,
    "2": IDSAlertSeverity.HIGH,
    "3": IDSAlertSeverity.MEDIUM,
    **{str(level): level for level in IDSAlertSeverity},
}


# What Suricata's classification.config gives a rule that sets no priority itself.
_IDS_CLASS_PRIORITY = {
    name: priority
    for priority, names in {
        1: "attempted-user unsuccessful-user successful-user attempted-admin "
        "successful-admin shellcode-detect trojan-activity web-application-attack "
        "inappropriate-content policy-violation targeted-activity exploit-kit domain-c2 "
        "credential-theft command-and-control",
        2: "bad-unknown attempted-recon successful-recon-limited "
        "successful-recon-largescale attempted-dos successful-dos rpc-portmap-decode "
        "suspicious-filename-detect suspicious-login system-call-detect "
        "unusual-client-port-connection denial-of-service non-standard-protocol "
        "web-application-activity misc-attack default-login-attempt external-ip-check "
        "pup-activity social-engineering coin-mining",
        3: "not-suspicious unknown string-detect network-scan protocol-command-decode "
        "misc-activity icmp-event",
        4: "tcp-connection",
    }.items()
    for name in names.split()
}
# A rule's severity as looked up on the firewall: (host, port, sid) to when it was read
# and what it says (None: the rule is not installed, or its class is not a known one).
_IDS_RULE_SEVERITY: dict[tuple[str, int, str], tuple[float, IDSAlertSeverity | None]] = {}
_IDS_RULE_TTL_S = 24 * 3600.0
_IDS_RULES_KEPT = 5000

# The lookups one alert read makes: well inside the firewall monitor's 15 s a read.
_IDS_LOOKUPS = 20
_IDS_LOOKUP_S = 5.0
# The lease a new DHCP scope gets when none is asked for: a day, as the VLAN page shows.
_NEW_SCOPE_LEASE = dhcp_scope_notes.NEW_SCOPE_LEASE


def _ids_severity(value: Any) -> IDSAlertSeverity | None:
    """Suricata's number or one of the words as a severity, None when it is neither
    (E216: only the words were read)."""
    text = str(value).strip().lower()
    if text.isdigit() and int(text) > 3:
        return IDSAlertSeverity.LOW
    return _IDS_SEVERITY.get(text)


def _ids_sid(row: dict[str, Any]) -> str:
    """An alert row's signature id, which Suricata writes as a number; "" without one."""
    return str(row.get("alert_sid") or "")


_IDS_IPS_MODES = frozenset({"netmap", "divert"})
# How long a start may take to show as running: the lab's 26.7 shows Suricata
# running as soon as start answers; the reads are a margin, not a wait.
_IDS_SETTLE_READS = 3
_IDS_SETTLE_S = 2.0

# What FreeSDN writes before a VLAN's name in the description of a VLAN it made
# (OPNsense keeps no other text per VLAN); at most 255 characters in all.
_LIMB_MARK = "[FreeSdn:limb] "
_VLAN_DESCR_MAX = 255

#: How long the download of config.xml for its old rules page may take, in seconds: less
#: than the gateway sync gives the whole rules section, so the rules read before it count.
_CONFIG_DOWNLOAD_LIMIT = 60.0


def _as_dict(value: Any) -> dict[str, Any]:
    """An API answer as a dict (OPNsense answers some actions with a list or text)."""
    return value if isinstance(value, dict) else {}


def _notices(status: Any) -> Any:
    """The notice summary without the labels of the web page's own dialog ("System Status",
    "Close"), which the device page listed among the firewall's data (E1771)."""
    metadata = _as_dict(status).get("metadata")
    if not isinstance(metadata, dict):
        return status
    return {**status, "metadata": {k: v for k, v in metadata.items() if k != "translations"}}


def _selected(options: Any) -> list[str]:
    """The chosen keys of an OPNsense option field (``{"vtnet0": {"selected": 1}}``), or a
    plain value as one key."""
    if not isinstance(options, dict):
        return [str(options)] if options not in (None, "") else []
    return [
        str(key)
        for key, option in options.items()
        if isinstance(option, dict) and str(option.get("selected")) in ("1", "True", "true")
    ]


def _selected_option(raw: Any) -> str:
    """An OPNsense OptionField as ``get`` returns it (``{key: {value, selected}}``)
    or as a plain string: the selected key, "" for none."""
    if isinstance(raw, dict):
        for key, option in raw.items():
            if isinstance(option, dict) and str(option.get("selected", "0")) == "1":
                return str(key)
        return ""
    return "" if raw is None else str(raw)


def _selected_keys(raw: Any) -> list[str]:
    """The selected keys of a multi-select field (``wan``, not ``WAN``)."""
    if isinstance(raw, dict):
        return [
            str(key)
            for key, option in raw.items()
            if isinstance(option, dict) and str(option.get("selected", "0")) == "1"
        ]
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    return []


# A shaper rule's ``direction`` as OPNsense stores it: ``in``, ``out`` or blank
# for both; the inverse of the gateway API's mapping (``gateway_bodies``).
_SHAPER_DIRECTION_READ = {
    "in": TrafficShaperDirection.DOWNLOAD,
    "out": TrafficShaperDirection.UPLOAD,
}


def _shaper_refusal(body: dict[str, Any], kind: str) -> AdapterResult | None:
    """What OPNsense's TrafficShaper model requires of a new pipe, queue or
    rule, refused before the call instead of as a validation error: a pipe and
    a queue need a description, a queue its pipe, a rule a pipe or queue."""
    needs = {
        "pipe": (("description", "a description"),),
        "queue": (("pipe", "its pipe"), ("description", "a description")),
        "rule": (("target", "a pipe or queue as its target"),),
    }[kind]
    for key, what in needs:
        if not str(body.get(key) or "").strip():
            return AdapterResult.fail(
                f"a shaper {kind} on OPNsense needs {what}", error_code="INVALID_CONFIG"
            )
    return None


_NO_SUCH_API = (
    "This OPNsense has no such API (a plugin that is not installed, or an "
    "OPNsense version without it)"
)
_CUT_SHORT = (
    "OPNsense ended its answer early: OPNsense 26.7 cuts answers longer than "
    "64 KB (a known 26.7 issue)"
)


def _no_dhcp_server(interface: str) -> AdapterResult:
    """A DHCP scope write where neither Dnsmasq nor Kea DHCP is on (an ISC box)."""
    return AdapterResult.fail(
        "Neither Dnsmasq nor Kea DHCP is switched on on this OPNsense (or their state "
        f"could not be read), so the DHCP scope for {interface} was not changed: FreeSDN "
        "manages DHCP through those two, and ISC DHCP has no API for its settings. Switch "
        "one on under Services > Dnsmasq DNS & DHCP or Services > Kea DHCP first.",
        error_code="CONFLICT",
    )


def _not_routed(exc: BaseException) -> bool:
    """OPNsense's 404 "Endpoint not found": no such API on this box."""
    return isinstance(exc, OPNsenseAPIError) and exc.status_code == 404


def _nothing_routed(exc: BaseException) -> bool:
    """Every part of a required-reads aggregate said "no such API" (the plugin
    is not installed). One part missing beside parts that answer is a broken
    read, not a missing plugin."""
    if not isinstance(exc, RequiredReadUnavailableError) or not exc.failures:
        return False
    return len(exc.failures) == exc.total and all(
        _not_routed(part)
        if isinstance(part, BaseException)
        else isinstance(part, AdapterResult) and part.error_code == "NOT_SUPPORTED"
        for part in exc.failures
    )


def _trust_failed(exc: BaseException) -> AdapterResult:
    """A failed trust or ACME read: a plugin that is not installed is
    NOT_SUPPORTED; anything else stays generic (no device text, no key
    material)."""
    if _not_routed(exc):
        return AdapterResult.fail(_NO_SUCH_API, error_code="NOT_SUPPORTED")
    return AdapterResult.fail(
        "Trust/ACME inventory could not be retrieved", error_code="TRUST_INVENTORY_FAILED"
    )


def _counted(raw: Any, read: int, shown: int) -> dict[str, int]:
    """``count``: the rows given. ``total``: how many there are, with the ones search
    answer ``raw`` says it holds past the ``read`` ones; that was dropped (E541)."""
    total = raw.get("total") if isinstance(raw, dict) else None
    unread = max(0, total - read) if type(total) is int else 0
    return {"count": shown, "total": shown + unread}


def _failed(exc: BaseException) -> AdapterResult:
    """A failed OPNsense call, named: a path this OPNsense does not route (404
    "Endpoint not found") is NOT_SUPPORTED (a 501 on the page); an answer the
    box cut short says so; anything else keeps its error type, as before."""
    if isinstance(
        exc, (NoSuchGatewayError, NotInEffectError, OPNsenseRefusedError, ServiceLockedError)
    ):
        # Refused before anything was written (source NAT mode, WireGuard off,
        # a static map no DHCP server would use, a locked service to stop, a route
        # to an address no gateway has), or
        # OPNsense itself refused and said why (an alias a rule still uses):
        # that text, and a 409 on the gateway page as in the staged path.
        return AdapterResult.fail(str(exc), error_code="CONFLICT")
    if isinstance(exc, NotAppliedError):
        # OPNsense took the change and its apply step said why it failed: that
        # text, a 502 on the page.
        return AdapterResult.fail(str(exc))
    if isinstance(exc, StaticMapFieldError):
        return AdapterResult.fail(str(exc), error_code="INVALID_CONFIG")
    if isinstance(exc, _NoSuchIdFormError):
        return AdapterResult.fail(str(exc), error_code="INVALID_IDENTIFIER")
    if isinstance(exc, HTTPException) and exc.status_code == 400:
        # ``validate_id``: an id no device gives; "HTTPException" was all it said (E1724).
        return AdapterResult.fail(str(exc.detail), error_code="INVALID_IDENTIFIER")
    if isinstance(exc, (StaticMapNotFoundError, OPNsenseNotFoundError)):
        # A 404 of its own: the id is unknown, the API is there.
        return AdapterResult.fail(str(exc), error_code="NOT_FOUND")
    if _not_routed(exc) or _nothing_routed(exc):
        return AdapterResult.fail(_NO_SUCH_API, error_code="NOT_SUPPORTED")
    if exc.__cause__ is not None and _cut_short(exc.__cause__):
        return AdapterResult.fail(_CUT_SHORT)
    return AdapterResult.fail(failure_name(exc))


def _read_failed(what: str, exc: BaseException) -> AdapterResult:
    """``_failed`` for a read of a part an OPNsense can be without, with one line in the log.
    A plugin that is not installed is no error: the page says it is not supported (E1053)."""
    failed = _failed(exc)
    if failed.error_code == "NOT_SUPPORTED":
        logger.info("%s: this OPNsense has no such API", what)
    else:
        logger.warning("%s (%s)", what, type(exc).__name__)
    return failed


def wireguard_server_with_keys(server: dict[str, Any]) -> tuple[dict[str, Any], Any]:
    """``server`` (an OPNsense WireGuard instance body) and its public key, with a
    new key pair when it names no private key.

    OPNsense needs the pair (its GUI has a Generate button) and refuses an
    instance without one ("A value is required"). It is made at apply time, by
    the gateway route and the staged route alike: the private key goes to the
    firewall only, never into a staged change, the audit or a reply; the public
    key comes back for the peers."""
    body = dict(server)
    public_key = body.get("pubkey")
    if not body.get("privkey"):
        from app.services.vpn_integration import WireGuardService

        body["privkey"], public_key = WireGuardService.generate_keypair()
        body["pubkey"] = public_key
    return body, public_key


_AS_NUMBER = re.compile(r"AS\d+")
_IN_PARENS = re.compile(r"\((.+)\)")


def _traceroute_hop(row: dict[str, Any]) -> dict[str, Any]:
    """One hop of a 26.x traceroute as FreeSDN reports it.

    OPNsense's ``traceroute.py`` runs ``traceroute -a`` and takes each line's second
    word as ``[ASnnn]``, cutting its first and last character. When the AS lookup
    gives nothing for a hop, traceroute prints no such word, and the row comes out
    shifted: the hop's name, cut, as its AS and ``(address)`` as its host (lab, 26.7:
    ``"AS": "04-191-248-1.lightspeed.miamfl.sbcglobal.ne"``). Only what is certain
    is kept: the address and the times; the name and AS are unknown."""
    as_word = str(row.get("AS") or "")
    address = row.get("address") or None
    name = row.get("host") or None
    probes = row.get("probes") or None
    if as_word and not _AS_NUMBER.fullmatch(as_word):
        found = _IN_PARENS.fullmatch(str(name or ""))
        if found:
            address = found.group(1)
        elif name:
            # Without a name the address was cut and the first time took its place.
            address = None
            probes = f"{name} {probes or ''}".strip()
        name, as_word = None, ""
    return {
        "hop": int(row["ttl"]) if str(row.get("ttl", "")).isdigit() else None,
        "address": address,
        "host": name,
        "as": as_word or None,
        "probes": probes,
    }


def _held(reply: Any, key: str, what: str, uuid: str) -> AdapterResult:
    """A read of one item by its id. For an id the box does not hold every MVC
    getter answers ``[]`` (lab 26.7), which passed as a successful, empty item."""
    if _holds_item(reply, key):
        return AdapterResult.ok(data=reply)
    return AdapterResult.fail(
        f"OPNsense holds no {what} with the id {uuid}.", error_code="NOT_FOUND"
    )


def _flat_item(item: dict[str, Any]) -> dict[str, Any]:
    """An MVC getter's item with each option field (``{key: {"value": ...,
    "selected": 1}}``) reduced to its chosen key(s), comma-joined, as the search
    rows give them (``"proto": "udp"``)."""
    flat: dict[str, Any] = {}
    for field, value in item.items():
        is_options = isinstance(value, dict) and all(
            isinstance(option, dict) and "selected" in option for option in value.values()
        )
        flat[field] = ",".join(k for k in _selected(value) if k) if is_options else value
    return flat


def _flag(value: Any) -> bool:
    return str(value).strip() in ("1", "True", "true", "yes")


def _ha_settings(raw: Any) -> dict[str, Any]:
    """HA (hasync) settings for the gateway page, from the 26.x model or the older
    module's fields; never the remote password."""
    s = raw.get("hasync", raw) if isinstance(raw, dict) else {}
    if not isinstance(s, dict):
        return {}
    interface = next(iter(_selected(s.get("pfsyncinterface"))), "")
    settings: dict[str, Any] = {
        "disable_preempt": _flag(s.get("disablepreempt")),
        "disconnect_dialup": _flag(s.get("disconnectppps")),
        "pfsync_enabled": _flag(s["pfsyncenabled"]) if "pfsyncenabled" in s else bool(interface),
        "pfsync_interface": interface,
        "pfsync_peer": str(s.get("pfsyncpeerip") or ""),
        "pfsync_version": next(iter(_selected(s.get("pfsyncversion"))), ""),
        "pfsync_defer": _flag(s.get("pfsyncdefer")),
        "sync_config_to_ip": str(s.get("synchronizetoip") or ""),
        "remote_user": str(s.get("username") or s.get("remoteusername") or ""),
        "verify_peer": _flag(s.get("verifypeer")),
    }
    items = _selected(s.get("syncitems"))
    if items:
        settings["sync_items"] = ", ".join(item for item in items if item)
    # The older module: one "synchronize<x>" flag per section.
    for key, value in s.items():
        if key.startswith("synchronize") and key != "synchronizetoip":
            settings[f"sync_{key.removeprefix('synchronize')}"] = _flag(value)
    return {k: v for k, v in settings.items() if v is not None}


def _pf_info(raw: Any) -> dict[str, Any]:
    """States in use and the state limit, from ``pf_statistics/info`` and
    ``/memory`` (the page reads ``states``)."""
    info = raw.get("info") if isinstance(raw, dict) else None
    info = info.get("info") if isinstance(info, dict) else None
    table = info.get("state-table") if isinstance(info, dict) else None
    entries = table.get("current-entries") if isinstance(table, dict) else None
    states = entries.get("total") if isinstance(entries, dict) else None
    if type(states) is not int:
        raise ValueError("OPNsense reported no state table counters")
    memory = raw.get("memory") if isinstance(raw, dict) else None
    memory = memory.get("memory") if isinstance(memory, dict) else None
    out: dict[str, Any] = {"states": states}
    if isinstance(memory, dict) and type(memory.get("states")) is int:
        out["limit"] = memory["states"]
    for name in ("searches", "inserts", "removals"):
        counter = table.get(name) if isinstance(table, dict) else None
        if isinstance(counter, dict) and "total" in counter:
            out[name] = counter["total"]
    return out


def _temperature(raw: Any) -> dict[str, Any] | None:
    """The hottest sensor of ``systemTemperature`` (a list of sensors); None when
    the box lists none (a VM)."""
    rows = raw if isinstance(raw, list) else []
    sensors = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            value = float(str(row.get("temperature", "")).strip())
        except ValueError:
            continue
        sensors.append({"device": str(row.get("device", "")), "temperature": value})
    if not sensors:
        return None
    return {"current": max(s["temperature"] for s in sensors), "unit": "C", "sensors": sensors}


def _wireguard_peers(raw: Any) -> Any:
    """``service/show`` records as the page's handshake rows (peers only); the
    older ``showhandshake`` answer passes through unchanged."""
    if not (isinstance(raw, dict) and isinstance(raw.get("rows"), list)):
        return raw
    peers = []
    for row in raw["rows"]:
        if not isinstance(row, dict) or row.get("type") != "peer":
            continue
        handshake = row.get("latest-handshake")
        peers.append(
            {
                "peer": str(row.get("name") or row.get("public-key") or ""),
                "public_key": str(row.get("public-key") or ""),
                "interface": str(row.get("ifname") or row.get("if") or ""),
                "endpoint": str(row.get("endpoint") or ""),
                "latest_handshake": int(handshake) if str(handshake or "").isdigit() else None,
                "transfer_rx": row.get("transfer-rx"),
                "transfer_tx": row.get("transfer-tx"),
                "status": str(row.get("peer-status") or ""),
            }
        )
    return {"handshakes": peers, "count": len(peers)}


# A counter of an interface: its name in the interface overview, and in the statistics of
# ``netstat``.
_INTERFACE_COUNTERS = {
    "bytes_received": ("bytes received", "received-bytes"),
    "bytes_sent": ("bytes transmitted", "sent-bytes"),
    "packets_received": ("packets received", "received-packets"),
    "packets_sent": ("packets transmitted", "sent-packets"),
    "errors_in": ("input errors", "received-errors"),
    "errors_out": ("output errors", "send-errors"),
    "collisions": ("collisions", "collisions"),
}


def _interface_counters(
    row: dict[str, Any], device: str, by_device: dict[str, dict[str, Any]]
) -> dict[str, int | None]:
    """The counters of the interface ``row`` of the overview (``by_device``:
    ``_counters_by_device``). None for one the firewall does not give: it was shown as 0."""
    own = _as_dict(row.get("statistics"))
    other = by_device.get(device, {})
    counters: dict[str, int | None] = {}
    for ours, (name, in_netstat) in _INTERFACE_COUNTERS.items():
        said = str(own.get(name, other.get(in_netstat, "")))
        counters[ours] = int(said) if said.isdecimal() else None
    return counters


def _lease_end(expire: Any) -> str | None:
    """An epoch lease end (Dnsmasq, Kea) as an ISO time; 0 means none."""
    if type(expire) is int and expire > 0:
        return datetime.fromtimestamp(expire, UTC).isoformat()
    return None


def _dynamic_lease(row: dict[str, Any]) -> dict[str, Any]:
    """A Dnsmasq or Kea lease (26.x) as the page's lease row."""
    hostname = str(row.get("hostname") or "")
    state = row.get("state", 0)
    live = state in (0, "0", None)  # Kea: 1 declined, 2 expired-reclaimed
    return NormalizedDHCPLease(
        ip_address=str(row.get("address") or ""),
        mac_address=str(row.get("hwaddr") or ""),
        hostname="" if hostname == "*" else hostname,
        interface=str(row.get("if_name") or row.get("if") or ""),
        interface_name=str(row.get("if_descr") or ""),
        status=DHCPLeaseStatus.ACTIVE if live else DHCPLeaseStatus.EXPIRED,
        ends=_lease_end(row.get("expire")),
        binding_state="active" if live else str(state),
        manufacturer=str(row["mac_info"]) if row.get("mac_info") else None,
        raw=row,
    ).model_dump()


def _dnsmasq_static(row: dict[str, Any]) -> dict[str, Any] | None:
    """A Dnsmasq host with a hardware address or client id is a DHCP static
    map; one without is a DNS-only host entry (left out)."""
    if not (row.get("hwaddr") or row.get("client_id")):
        return None
    return NormalizedDHCPStaticMapping(
        uuid=str(row.get("uuid") or ""),
        mac_address=str(row.get("hwaddr") or ""),
        ip_address=str(row.get("ip") or ""),
        hostname=str(row.get("host") or ""),
        description=str(row.get("descr") or ""),
        domain=str(row["domain"]) if row.get("domain") else None,
        raw=row,
    ).model_dump()


def _kea_static(row: dict[str, Any]) -> dict[str, Any]:
    return NormalizedDHCPStaticMapping(
        uuid=str(row.get("uuid") or ""),
        mac_address=str(row.get("hw_address") or ""),
        ip_address=str(row.get("ip_address") or ""),
        hostname=str(row.get("hostname") or ""),
        description=str(row.get("description") or ""),
        raw=row,
    ).model_dump()


def _disk_usage(raw: Any) -> dict[str, Any]:
    """``systemDisk`` (``{"devices": [{mountpoint, used_pct, blocks, ...}]}``) as
    the root file system's use, the shape the pfSense read answers, plus every
    mounted device."""
    rows = raw.get("devices") if isinstance(raw, dict) else None
    devices = [
        {
            "device": str(row.get("device") or ""),
            "mountpoint": str(row.get("mountpoint") or ""),
            "type": str(row.get("type") or ""),
            "size": str(row.get("blocks") or ""),
            "used": str(row.get("used") or ""),
            "available": str(row.get("available") or ""),
            "used_percent": row["used_pct"],
        }
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict) and type(row.get("used_pct")) is int
    ]
    root = next((d for d in devices if d["mountpoint"] == "/"), None)
    if root is None:
        raise ValueError("OPNsense reported no root file system")
    return {
        "used_percent": root["used_percent"],
        "total": root["size"],
        "used": root["used"],
        "available": root["available"],
        "devices": devices,
    }


def _set_form(value: Any) -> str:
    """A field of a ``get*`` answer as ``set*`` takes it: an option list's chosen ones."""
    if isinstance(value, (dict, list)):
        return ",".join(filter(None, _chosen(value)))
    return "" if value is None else str(value)


def _instances_of(peer: dict, instances: list[dict]) -> list[str]:
    """The names of those of ``instances`` that ``peer`` is on, as OPNsense's two lists tell
    it: the peer names its instances, the instance its peers. Each by its uuid (26.7), or by
    the name shown for it."""
    on = {part.strip() for part in _set_form(peer.get("servers")).split(",")}
    return [
        row["name"]
        for row in instances
        if on & {row["uuid"], row["name"]} or peer["uuid"] in _set_form(row.get("peers")).split(",")
    ]


def _instance_body(side: TunnelSide) -> dict[str, str]:
    """A site-to-site tunnel's side as a WireGuard instance."""
    return {
        "enabled": "1",
        "name": side.name,
        "privkey": side.private_key,
        "pubkey": side.public_key,
        "port": str(side.listen_port),
        "mtu": "" if side.mtu is None else str(side.mtu),
    }


def _instance_peer_body(side: TunnelSide, instance: str) -> dict[str, str]:
    """The other side as a peer on that instance."""
    return {
        "enabled": "1",
        "name": side.name,
        "pubkey": side.peer_public_key,
        "tunneladdress": ",".join(side.networks),
        "serveraddress": side.peer_host,
        "serverport": side.peer_port,
        "keepalive": "" if side.keepalive is None else str(side.keepalive),
        "servers": instance,
    }


class OPNsenseAdapter(SideInPlace, BaseAdapter):
    """
    Enterprise adapter for OPNsense firewalls and routers.

    Covers every OPNsense API domain: system, firmware, config backup,
    interfaces, firewall rules, aliases, NAT (source + DNAT), DHCP,
    DNS (Unbound), WireGuard, OpenVPN, IPsec, static routing, services,
    IDS/IPS (Suricata), traffic shaper, diagnostics, and logs.
    """

    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="opnsense",
        name="OPNsense Firewall",
        vendor="Deciso B.V.",
        version="1.0.0",
        description="OPNsense firewall/router – full enterprise adapter (API key/secret auth)",
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=["23.1", "23.7", "24.1", "24.7", "25.1"],
        device_types={
            "firewall": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.DEVICE_BACKUP,
                    Capability.DEVICE_LOGS,
                    Capability.FIREWALL_BASIC,
                    Capability.FIREWALL_ADVANCED,
                    Capability.FIREWALL_LOGGING,
                    Capability.NAT,
                    Capability.DHCP_SERVER,
                    Capability.DNS,
                    Capability.ROUTING_STATIC,
                    Capability.WAN_FAILOVER,
                    Capability.QOS,
                    Capability.TRAFFIC_SHAPING,
                    # OPNsense-specific surfaces backed by the
                    # ``OPNsenseClient`` methods. Mirrors what the
                    # Omada manifest does for the gateway-* feature
                    # domains: declare every domain the adapter
                    # exposes so the frontend can hide unsupported
                    # tabs.
                    Capability.IP_GROUPS,  # firewall aliases
                    Capability.URL_FILTERING,  # alias-based URL alias
                    Capability.STATIC_ROUTES,
                    Capability.IP_MAC_BINDING,  # via DHCP static mappings
                    Capability.DHCP_RESERVATIONS,
                    Capability.DDNS,  # if Dynamic DNS module enabled
                    Capability.SITE_SETTINGS,
                    Capability.CONTROLLER_BACKUP,
                    Capability.EVENTS_ALERTS,
                    # OPNsense feature surfaces — each backed by a
                    # adapter_opnsense_* service + endpoint module.
                    # Frontend reads these to gate per-feature tabs.
                    Capability.OPNSENSE_FIREWALL_RULES,
                    Capability.OPNSENSE_FIREWALL_ALIASES,
                    Capability.OPNSENSE_NAT_SOURCE,
                    Capability.OPNSENSE_NAT_PORT_FORWARD,
                    Capability.OPNSENSE_DHCP_LEASES,
                    Capability.OPNSENSE_DHCP_STATIC_MAPPINGS,
                    Capability.OPNSENSE_DHCP_KEA,
                    Capability.OPNSENSE_DNS_HOST_OVERRIDES,
                    Capability.OPNSENSE_DNS_DOMAIN_OVERRIDES,
                    Capability.OPNSENSE_ROUTING_STATIC,
                    Capability.OPNSENSE_ROUTING_TABLE,
                    Capability.OPNSENSE_GATEWAY_STATUS,
                    Capability.OPNSENSE_SERVICES_CONTROL,
                    Capability.OPNSENSE_SYSTEM_INFO,
                    Capability.OPNSENSE_SYSTEM_REBOOT,
                    Capability.OPNSENSE_SYSTEM_BACKUP,
                    Capability.OPNSENSE_SYSTEM_FIRMWARE,
                    Capability.OPNSENSE_DIAG_LOGS,
                    Capability.OPNSENSE_DIAG_TRAFFIC,
                    Capability.OPNSENSE_DIAG_PING,
                    Capability.OPNSENSE_DIAG_TRACEROUTE,
                    Capability.OPNSENSE_DIAG_DNS_LOOKUP,
                    Capability.OPNSENSE_SHAPER_PIPES,
                    Capability.OPNSENSE_SHAPER_QUEUES,
                    Capability.OPNSENSE_SHAPER_RULES,
                    Capability.OPNSENSE_INTERFACES_LIST,
                    Capability.OPNSENSE_INTERFACES_VLAN,
                    Capability.OPNSENSE_INTERFACES_ARP,
                    Capability.OPNSENSE_INTERFACES_NDP,
                    Capability.OPNSENSE_CRON_JOBS,
                ],
                models=["OPNsense*", "*"],
            ),
            "vpn_gateway": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.VPN_IPSEC,
                    Capability.VPN_OPENVPN,
                    Capability.VPN_WIREGUARD,
                    Capability.VPN_SERVER,
                    Capability.VPN_CLIENT,
                    # Per-protocol surfaces — frontend gates the
                    # WireGuard / OpenVPN / IPsec tabs on these.
                    Capability.OPNSENSE_VPN_WIREGUARD,
                    Capability.OPNSENSE_VPN_OPENVPN,
                    Capability.OPNSENSE_VPN_IPSEC,
                ],
                models=["OPNsense*", "*"],
            ),
            "utm": DeviceTypeCapabilities(
                module="firewall",
                capabilities=[
                    Capability.IDS_IPS,
                    Capability.GEO_BLOCKING,
                    Capability.APPLICATION_FILTER,
                    Capability.CONTENT_FILTER,
                    # IDS/IPS feature breakdown
                    Capability.OPNSENSE_IDS_SETTINGS,
                    Capability.OPNSENSE_IDS_RULES,
                    Capability.OPNSENSE_IDS_ALERTS,
                ],
                models=["OPNsense*", "*"],
            ),
        },
        auth_methods=["api_key"],
        rate_limit_calls_per_minute=120,
        rate_limit_concurrent=4,
        default_sync_interval=60,
        min_sync_interval=30,
        supports_webhooks=False,
        supports_real_time_events=False,
        supports_bulk_operations=False,
    )

    # ── Initialisation ─────────────────────────────────────────────────────

    # Set before a write from the gateway pages while staged writes wait to be loaded:
    # the configuration from before the first of them (``hand_down_restore_point``).
    staged_restore_to: ConfigRestorePoint | None = None
    # With none waiting, after a lockout: the newest entry, as FreeSDN just found that it let
    # it in. For the next write only, whose save makes a newer one.
    checked_restore_point: ConfigRestorePoint | None = None
    # What the last load of this connection was to put back, and when that was taken: right
    # before the change it loads was saved.
    restore_point_used: ConfigRestorePoint | None = None
    restore_point_at: datetime | None = None

    def __init__(self, host: str, username: str, password: str, **kwargs: Any):
        # the high-level adapter write methods are
        # the DIRECT-route entry points (gateway-service / device-control).
        # They thread this flag to the client instead of hard-coding force=True,
        # so a direct live write is refused under ADAPTER_READ_ONLY unless the
        # caller opts in. The sanctioned write path is the staged applier, which
        # calls the client DIRECTLY with force=True (it does not use these
        # methods), so it is unaffected. Default False = direct routes refused.
        self._direct_write_force = bool(kwargs.pop("direct_write_force", False))
        self._sides_before: dict[str, SideBefore] = {}
        super().__init__(host, username, password, **kwargs)
        # OPNsense's REST API is HTTPS-only. The platform
        # ships a controller-level ``use_ssl`` flag for vendor
        # symmetry, but plain HTTP is not a valid mode here. Reject
        # explicitly so an operator who toggles it sees a clear error
        # instead of an opaque "connection refused" 60 seconds later.
        use_ssl = kwargs.get("use_ssl", True)
        if use_ssl is False:
            raise ValueError(
                "OPNsense API is HTTPS-only; controller use_ssl=False is "
                "not supported. Re-enable HTTPS on the controller and "
                "set use_ssl=True (the default).",
            )
        self._api = OPNsenseClient(
            host=host,
            api_key=username,
            api_secret=password,
            port=kwargs.get("port", 443),
            verify_ssl=kwargs.get("verify_ssl", False),
            timeout=kwargs.get("timeout", 60),
        )

    # ── helpers ──────────────────────────────────────────────────────────

    def _safe(self, raw: dict | list | None, key: str = "", default: Any = "") -> Any:
        """Safely pluck a key from a dict, returning *default* on any miss."""
        if raw is None:
            return default
        if isinstance(raw, dict):
            return raw.get(key, default)
        return default

    def _rows(self, raw: dict | None, key: str = "rows") -> list[dict]:
        """Extract the row-list from a paginated search response."""
        if raw and isinstance(raw.get(key), list):
            return raw[key]
        return []

    @staticmethod
    def _all_rows(raw: Any, what: str, key: str | None = None) -> list[dict]:
        """Every row of a search a removal relies on: an answer without its row list,
        or one that holds fewer rows than its ``total``, is not taken for "none
        left" (an undo then reported a tunnel removed while part of it stayed).
        ``key``: the field the removal recognises a row by, which every row needs.
        A row's ``uuid`` is text, not blank, without spaces around it: the name the
        removal compares and deletes by. ``" u1 "`` was compared as it came while the
        running listing's ``u1`` was stripped: the side's saved instance was missed and
        its running one applied away."""
        gap = _listing_gap(raw, f"{what} search")
        if gap:
            raise IncompleteSearchError(gap)
        rows: list[dict] = raw["rows"]
        if not all(
            isinstance(row.get("uuid"), str) and row["uuid"] and row["uuid"] == row["uuid"].strip()
            for row in rows
        ):
            # A row it cannot name is one it could not remove.
            raise IncompleteSearchError(f"the {what} search answered a row without its uuid")
        if len({row["uuid"] for row in rows}) != len(rows):
            # Two rows under one id: not a listing of what is saved.
            raise IncompleteSearchError(f"the {what} search answered one uuid twice")
        if key and not all(isinstance(row.get(key), str) for row in rows):
            raise IncompleteSearchError(f"the {what} search answered a row without its {key}")
        return rows

    # ═══════════════════════════════════════════════════════════════════════
    # BaseAdapter — required methods
    # ═══════════════════════════════════════════════════════════════════════

    # ── Validation helpers ──────────────────────────────────────────────
    _SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9._:-]+$")
    _UUID_RE = re.compile(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        re.I,
    )
    _SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9._\-]+$")

    def _validate_host(self, host: str) -> str:
        """Validate diagnostic target is a safe hostname/IP."""
        if not host or len(host) > 253 or not self._SAFE_HOST_RE.match(host):
            raise ValueError("Invalid diagnostic target: must be a valid hostname or IP")
        return host

    def _validate_uuid(self, uuid: str) -> str:
        """Validate UUID format to prevent path traversal."""
        if not self._UUID_RE.match(uuid):
            raise _NoSuchIdFormError(
                "That is no id OPNsense gives (a UUID), so it has nothing with it; nothing was "
                "changed"
            )
        return uuid

    def _validate_filename(self, filename: str) -> str:
        """Use the same bounded filename policy as direct client callers."""
        return _validate_backup_filename(filename)

    async def connect(self) -> bool:
        try:
            await self._api.connect()
            await self._api.get_system_status()
            self._connected = True
            return True
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.error("OPNsense connection failed to %s: %s", self.host, exc)
            raise AdapterConnectionError(
                "Failed to connect to OPNsense device",
                adapter_id="opnsense",
            ) from exc

    async def disconnect(self) -> None:
        await self._api.close()
        self._connected = False

    async def test_connection(self) -> AdapterResult:
        # wrap in try/finally so the httpx client is always
        # closed, even when the auth probe raises. Previously a 401 or
        # network error left the session leaked.
        try:
            try:
                await self._api.connect()
                status = await self._api.get_system_status()
                return AdapterResult.ok(
                    data={
                        "vendor": "OPNsense",
                        "status": status,
                        # Without it nothing is put back when a change cuts FreeSDN off
                        # (E759).
                        "history_refused": await self._refused(self._api.config_history()),
                        # Without it FreeSDN cannot tell an alias saved in OPNsense and not
                        # loaded (E1035). A table OPNsense always has, mostly empty.
                        "tables_refused": await self._refused(self._api.alias_entries("virusprot")),
                        # Nor without this one a rule (E1277).
                        "log_refused": await self._refused(self._api.last_loads()),
                    },
                    message="Connection successful",
                )
            except AdapterAuthenticationError:
                # User-friendly: don't echo internal exception text,
                # but the auth-error class itself is useful signal.
                return AdapterResult.fail(
                    "OPNsense authentication failed",
                    error_code="AUTH_FAILED",
                )
            except AdapterConnectionError as exc:
                return AdapterResult.fail(
                    with_tls_reason("Could not connect to OPNsense", exc),
                    error_code="CONN_FAILED",
                )
            except Exception:
                logger.exception(
                    "OPNsense test_connection failed for %s",
                    self.host,
                )
                return AdapterResult.fail("Connection test failed")
        finally:
            try:
                await self._api.close()
            except Exception:
                logger.exception("OPNsense test_connection close failed")

    @staticmethod
    async def _refused(read: Awaitable[Any]) -> bool:
        """Whether this API key may not do ``read``. Only OPNsense's 403 says so; any other
        failure says nothing about the key's rights."""
        try:
            await read
        except OPNsenseAPIError as exc:
            return exc.status_code == 403
        except Exception:  # noqa: BLE001 - the connection works, which is what was asked
            return False
        return False

    async def discover_devices(self) -> list[DiscoveredDevice]:
        """OPNsense is itself the managed device — returns a single entry."""
        # 26.7's system status holds only notices and its firmware status has the
        # version under ``product`` (lab), so every OPNsense was found as its IP
        # address, "OPNsense unknown", firmware "unknown".
        try:
            status, fw, information = await asyncio.gather(
                self._api.get_system_status(),
                self._api.get_firmware_status(),
                self._api.get_system_information(),
            )
            hostname = _first(_as_dict(information), "name") or self.host
            version = (
                _as_dict(_as_dict(fw).get("product")).get("product_version")
                or _as_dict(fw).get("product_version")
                or "unknown"
            )
            return [
                DiscoveredDevice(
                    device_type="firewall",
                    name=hostname,
                    vendor="OPNsense",
                    model=f"OPNsense {version}",
                    mac_address="",
                    ip_address=self.host,
                    firmware_version=version,
                    status="online",
                    raw_data={"status": _notices(status)},
                )
            ]
        except Exception as exc:
            logger.warning("OPNsense discover_devices failed: %s", exc)
            return []

    async def get_device_status(self, device_id: str) -> AdapterResult:
        try:
            status, ifaces, gw = await asyncio.gather(
                self._api.get_system_status(),
                self._api.get_interface_statistics(),
                self._api.get_gateway_status(),
            )
            return AdapterResult.ok(
                data={
                    "system": status,
                    "interfaces": ifaces,
                    "gateways": gw,
                }
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_device_info(self, device_id: str) -> AdapterResult:
        # The host name is in system_information: /api/core/system/status holds only
        # notices ({"metadata": {...}} on 26.7), so "hostname" was always None.
        # The version is ``product.product_version`` in the firmware status (lab
        # 26.7; the top level has only product, status, status_msg), so "version"
        # was always None too. The firmware status itself is not passed on: its
        # product block holds a business edition's license (``product_license``),
        # the last update check and the mirror; ``firmware_info`` keeps what a page
        # needs, as ``get_firmware_info`` does.
        try:
            status, fw, information = await asyncio.gather(
                self._api.get_system_status(),
                self._api.get_firmware_status(),
                self._api.get_system_information(),
            )
            product = _as_dict(_as_dict(fw).get("product"))
            try:
                firmware: dict[str, Any] | None = firmware_info(fw)
            except (ValueError, KeyError, TypeError):
                firmware = None
            return AdapterResult.ok(
                data={
                    "hostname": _first(_as_dict(information), "name") or None,
                    "version": product.get("product_version")
                    or _as_dict(fw).get("product_version")
                    or None,
                    "firmware": firmware,
                    "system": status,
                }
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # System — normalised
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_info(self) -> AdapterResult:
        """Read documented identity/time and structured firmware product fields."""
        try:
            information, clock, firmware = await asyncio.gather(
                self._api.get_system_information(),
                self._api.get_system_time(),
                self._api.get_firmware_status(),
            )
            return AdapterResult.ok(data=system_info(information, clock, firmware))
        except Exception as exc:
            logger.warning("OPNsense system information unavailable: %s", type(exc).__name__)
            return _failed(exc)

    async def get_local_time(self) -> datetime | None:
        """The firewall's own clock, in its own zone; None when it does not say."""
        clock = await self._api.get_system_time()
        return box_time(clock.get("datetime")) if isinstance(clock, dict) else None

    async def get_firmware_info(self) -> AdapterResult:
        """Read firmware status without initiating an update check or a write."""
        try:
            return AdapterResult.ok(data=firmware_info(await self._api.get_firmware_status()))
        except Exception as exc:
            logger.warning("OPNsense firmware information unavailable: %s", type(exc).__name__)
            return _failed(exc)

    async def get_system_resources(self) -> AdapterResult:
        """CPU/memory/disk from the activity endpoint."""
        try:
            data = await self._api.get_system_resources()
            return AdapterResult.ok(data=data)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def reboot_device(self, device_id: str = "") -> AdapterResult:
        try:
            result = await self._api.reboot(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Reboot initiated")
        except Exception as exc:
            logger.exception("OPNsense reboot_device failed")
            return _failed(exc)

    async def halt_device(self, device_id: str = "") -> AdapterResult:
        try:
            result = await self._api.halt(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="Halt initiated")
        except Exception as exc:
            logger.exception("OPNsense halt_device failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Firmware — extended
    # ═══════════════════════════════════════════════════════════════════════

    async def firmware_check(self) -> AdapterResult:
        try:
            data = await self._api.firmware_check(force=self._direct_write_force)
            return AdapterResult.ok(data=data, message="Firmware check started")
        except Exception as exc:
            logger.exception("OPNsense firmware_check failed")
            return _failed(exc)

    async def firmware_update(self) -> AdapterResult:
        try:
            data = await self._api.firmware_update(force=self._direct_write_force)
            return AdapterResult.ok(data=data, message="Firmware update started")
        except Exception as exc:
            logger.exception("OPNsense firmware_update failed")
            return _failed(exc)

    async def firmware_upgrade_status(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.firmware_upgrade_status())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_firmware_changelog(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_firmware_changelog())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_installed_packages(self) -> AdapterResult:
        """The installed system packages from firmware/info.

        firmware/info lists the whole package catalogue, installed or not (lab,
        26.7: 945 packages, 175 installed), and the gateway page's "Installed
        packages" showed all of them; only the installed ones are kept, as for
        plugins."""
        try:
            raw = await self._api.get_installed_packages()
            # OPNsense /api/core/firmware/info returns {package: [...], plugin: [...], ...}
            pkgs = raw.get("package", []) if isinstance(raw, dict) else []
            packages = []
            for p in pkgs:
                if not isinstance(p, dict) or p.get("installed") != "1":
                    continue
                packages.append(
                    {
                        "name": p.get("name", ""),
                        "version": p.get("version", ""),
                        "comment": p.get("comment", ""),
                        "flatsize": p.get("flatsize", ""),
                        "repository": p.get("repository", ""),
                        "installed": p.get("installed", "0") == "1",
                        "automatic": p.get("automatic", "0") == "1",
                        "license": p.get("license", ""),
                    }
                )
            return AdapterResult.ok(data={"packages": packages, "count": len(packages)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_installed_plugins(self) -> AdapterResult:
        """Return installed plugins from firmware/info."""
        try:
            raw = await self._api.get_installed_packages()  # firmware/info has both
            all_plugins = raw.get("plugin", []) if isinstance(raw, dict) else []
            plugins = []
            for p in all_plugins:
                if not isinstance(p, dict):
                    continue
                if p.get("installed") != "1":
                    continue
                plugins.append(
                    {
                        "name": p.get("name", ""),
                        "version": p.get("version", ""),
                        "comment": p.get("comment", ""),
                        "flatsize": p.get("flatsize", ""),
                        "repository": p.get("repository", ""),
                        "license": p.get("license", ""),
                    }
                )
            return AdapterResult.ok(data={"plugins": plugins, "count": len(plugins)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Configuration Backup / Restore
    # ═══════════════════════════════════════════════════════════════════════

    async def get_backup_list(self) -> AdapterResult:
        """Normalize this firewall's backup metadata from the core API."""
        try:
            raw = await self._api.get_backup_list()
            if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
                raise ValueError("Invalid backup inventory")
            rows = []
            for item in raw["items"]:
                if not isinstance(item, dict):
                    raise ValueError("Invalid backup inventory")
                rows.append(
                    {
                        "filename": item.get("id"),
                        "timestamp": item.get("time_iso"),
                        "size_bytes": item.get("filesize"),
                        "description": item.get("description"),
                    }
                )
            return AdapterResult.ok(data={"backups": validate_backup_metadata(rows)})
        except Exception:
            # Provider bodies and exception diagnostics can contain secrets.
            logger.warning("OPNsense backup inventory retrieval failed")
            return AdapterResult.fail(
                "Backup inventory could not be retrieved", error_code="BACKUP_LIST_FAILED"
            )

    async def create_backup(self) -> AdapterResult:
        """Do not dispatch to a nonexistent endpoint or claim a saved artifact."""
        return AdapterResult.fail(
            "OPNsense backup creation is not supported by this API; no backup was created",
            error_code="NOT_SUPPORTED",
        )

    async def delete_backup(self, filename: str) -> AdapterResult:
        try:
            filename = self._validate_filename(filename)
        except ValueError:
            return AdapterResult.fail("Invalid backup filename", error_code="INVALID_CONFIG")
        try:
            result = await self._api.delete_backup(filename, force=self._direct_write_force)
            status = result.get("status") if isinstance(result, dict) else None
            if status == "not_found":
                # Nothing was deleted: a refusal, not a write the device took.
                answered_as_refused()
                return AdapterResult.fail("Backup not found", error_code="NOT_FOUND")
            if status == "deleted":
                return AdapterResult.ok(
                    data={"status": "deleted", "filename": filename}, message="Backup deleted"
                )
        except Exception:
            logger.warning("OPNsense backup delete could not be confirmed")
        return AdapterResult.fail(
            "Backup operation could not be confirmed", error_code="BACKUP_DELETE_FAILED"
        )

    async def revert_backup(self, filename: str) -> AdapterResult:
        try:
            filename = self._validate_filename(filename)
        except ValueError:
            return AdapterResult.fail("Invalid backup filename", error_code="INVALID_CONFIG")
        try:
            result = await self._api.revert_backup(filename, force=self._direct_write_force)
            status = result.get("status") if isinstance(result, dict) else None
            if status == "not_found":
                # Nothing was reverted: a refusal, not a write the device took.
                answered_as_refused()
                return AdapterResult.fail("Backup not found", error_code="NOT_FOUND")
            if status == "reverted":
                # revertBackup writes the entry back as config.xml and saves it,
                # nothing more (OPNsense's own history page does the same): on the
                # lab's 26.7 an alias the reverted configuration lacks stayed in pf.
                return AdapterResult.ok(
                    data={"status": "reverted", "filename": filename, "services_reloaded": False},
                    message=(
                        f"OPNsense's configuration is now {filename}; the one before stays in "
                        "its history. OPNsense does not reload its services on a revert: they "
                        "run on the previous settings until each is applied again or the "
                        "firewall restarts."
                    ),
                )
        except Exception:
            logger.warning("OPNsense backup revert could not be confirmed")
        return AdapterResult.fail(
            "Backup operation could not be confirmed", error_code="BACKUP_REVERT_FAILED"
        )

    async def download_backup(self, filename: str) -> AdapterResult:
        """One configuration history entry's config.xml, for the configuration
        comparison (see the client)."""
        try:
            filename = self._validate_filename(filename)
        except ValueError:
            return AdapterResult.fail("Invalid backup filename", error_code="INVALID_CONFIG")
        try:
            return AdapterResult.ok(data=await self._api.download_backup(filename))
        except Exception:
            # Full configuration bodies contain credentials: no diagnostics.
            logger.warning("OPNsense configuration history entry download failed")
            return AdapterResult.fail("Backup download failed", error_code="DOWNLOAD_FAILED")

    async def download_config(self) -> AdapterResult:
        """Download running configuration (XML)."""
        try:
            result = await self._api.download_config()
            return AdapterResult.ok(data=result)
        except Exception:
            logger.warning("OPNsense configuration download failed")
            return AdapterResult.fail("Configuration download failed", error_code="DOWNLOAD_FAILED")

    # ── Enterprise three-state config overrides ──────────────────────────

    async def get_running_config(self, device_id: str) -> dict[str, Any]:
        """Aggregate running config for drift detection.

        A read whose endpoint this OPNsense does not have (404) is left out
        (26.7 has no ISC DHCP API: its leases and static maps are Dnsmasq's and
        Kea's, read in their place). Any other failure still gives {} rather
        than a partial configuration that would read as drift."""
        import asyncio

        reads = {
            "firewall_rules": self._api.get_firewall_rules,
            "aliases": self._api.get_aliases,
            "nat_rules": self._api.get_nat_rules,
            "port_forwards": self._api.get_port_forwards,
            "dhcp_leases": self._api.get_dhcp_leases_any,
            "dhcp_static": self._api.get_dhcp_static_mappings_any,
            "dns_overrides": self._api.get_dns_overrides,
            "interfaces": self._api.get_interfaces,
            "gateways": self._api.get_gateway_status,
            "services": self._api.get_services,
        }
        answers = await asyncio.gather(*(read() for read in reads.values()), return_exceptions=True)
        config: dict[str, Any] = {}
        for key, answer in zip(reads, answers, strict=True):
            if isinstance(answer, OPNsenseAPIError) and answer.status_code == 404:
                continue
            if isinstance(answer, BaseException):
                logger.warning("get_running_config failed on %s: %s", key, type(answer).__name__)
                return {}
            config[key] = answer
        return config

    async def normalize_config(self, config: dict[str, Any]) -> dict[str, Any]:
        """Strip volatile keys from running config for drift comparison."""
        volatile_keys = {
            "uptime",
            "last_seen",
            "timestamp",
            "boot_time",
            "sys_time",
            "bytes_received",
            "bytes_sent",
            "packets_received",
            "packets_sent",
            "errors_in",
            "errors_out",
            "collisions",
            "transfer_rx",
            "transfer_tx",
        }
        return {k: v for k, v in config.items() if k not in volatile_keys}

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces
    # ═══════════════════════════════════════════════════════════════════════

    async def get_interfaces(self) -> AdapterResult:
        """Return list of NormalizedInterface."""
        try:
            raw = await self._api.get_interfaces()
            by_device = await self._counters_by_device(raw)

            interfaces = []
            # Handle both dict-of-dicts (legacy) and list-of-dicts (export)
            if isinstance(raw, list):
                for iface_data in raw:
                    if not isinstance(iface_data, dict):
                        continue
                    iface_key = iface_data.get("identifier", iface_data.get("description", ""))
                    device_name = iface_data.get("device", iface_data.get("if", ""))
                    status_str = str(iface_data.get("status", "down")).lower()
                    # Extract VLAN info from "vlan" sub-dict or top-level fields
                    vlan_info = iface_data.get("vlan", {})
                    vlan_tag = iface_data.get("vlan_tag") or vlan_info.get("tag")
                    vlan_parent = vlan_info.get("parent", "")
                    # Determine link type
                    link_type = iface_data.get("link_type", "")
                    if not link_type and vlan_tag:
                        link_type = "vlan"
                    elif not link_type and iface_data.get("is_physical"):
                        link_type = "ethernet"
                    # Get subnet from config or top-level
                    cfg = iface_data.get("config", {})
                    subnet = iface_data.get("subnet") or cfg.get("subnet", "")
                    ipv4_gw = iface_data.get("gateway") or cfg.get("gateway", "")
                    # Normalize ipv4_address: addr4 may contain CIDR (e.g. "192.168.1.1/24")
                    raw_addr4 = iface_data.get("addr4", iface_data.get("ipaddr")) or ""
                    if "/" in str(raw_addr4):
                        addr_part, cidr_part = str(raw_addr4).split("/", 1)
                        if not subnet:
                            subnet = cidr_part
                    else:
                        addr_part = raw_addr4
                    interfaces.append(
                        NormalizedInterface(
                            name=iface_data.get("description", iface_key),
                            description=cfg.get("descr", iface_data.get("description", "")),
                            identifier=iface_data.get("identifier", ""),
                            device=device_name,
                            status=InterfaceStatus(status_str)
                            if status_str in InterfaceStatus.__members__.values()
                            else InterfaceStatus.DOWN,
                            enabled=iface_data.get("enabled", True)
                            if isinstance(iface_data.get("enabled"), bool)
                            else iface_data.get("enable", "1") == "1",
                            link_type=link_type,
                            media=iface_data.get("media", ""),
                            mtu=int(iface_data["mtu"]) if iface_data.get("mtu") else None,
                            mac_address=iface_data.get("macaddr", iface_data.get("mac")),
                            ipv4_address=addr_part or None,
                            ipv4_subnet=subnet,
                            ipv4_gateway=ipv4_gw,
                            ipv6_address=iface_data.get("addr6", iface_data.get("ipaddrv6")),
                            is_wan="wan" in str(iface_data.get("description", "")).lower(),
                            is_lan="lan" in str(iface_data.get("description", "")).lower(),
                            vlan_id=int(vlan_tag) if vlan_tag else None,
                            parent_interface=vlan_parent or None,
                            **_interface_counters(iface_data, device_name, by_device),
                            raw=iface_data,
                        ).model_dump()
                    )
            elif isinstance(raw, dict):
                for iface_key, iface_data in raw.items():
                    if not isinstance(iface_data, dict):
                        continue
                    status_str = str(iface_data.get("status", "down")).lower()
                    # VLAN info from legacy dict format
                    vlan_info = iface_data.get("vlan", {})
                    vlan_tag = iface_data.get("vlan_tag") or vlan_info.get("tag")
                    vlan_parent = vlan_info.get("parent", "")
                    device_name = iface_data.get("if", "")
                    link_type = ""
                    if vlan_tag:
                        link_type = "vlan"
                    elif iface_data.get("is_physical"):
                        link_type = "ethernet"
                    interfaces.append(
                        NormalizedInterface(
                            name=iface_key,
                            description=iface_data.get("descr", ""),
                            identifier=iface_data.get("if", ""),
                            device=device_name,
                            status=InterfaceStatus(status_str)
                            if status_str in InterfaceStatus.__members__.values()
                            else InterfaceStatus.DOWN,
                            enabled=iface_data.get("enable", "1") == "1",
                            link_type=link_type,
                            media=iface_data.get("media", ""),
                            mtu=int(iface_data["mtu"]) if iface_data.get("mtu") else None,
                            mac_address=iface_data.get("macaddr"),
                            ipv4_address=iface_data.get("ipaddr"),
                            ipv4_subnet=iface_data.get("subnet"),
                            ipv4_gateway=iface_data.get("gateway"),
                            ipv6_address=iface_data.get("ipaddrv6"),
                            is_wan="wan" in iface_key.lower(),
                            is_lan="lan" in iface_key.lower(),
                            vlan_id=int(vlan_tag) if vlan_tag else None,
                            parent_interface=vlan_parent or None,
                            **_interface_counters(iface_data, device_name, by_device),
                            raw=iface_data,
                        ).model_dump()
                    )
            return AdapterResult.ok(data={"interfaces": interfaces})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def _counters_by_device(self, raw: Any) -> dict[str, dict[str, Any]]:
        """The traffic counters by device name, from a read of their own: only where the
        interfaces come without them. Nothing when that fails: the counters are unknown
        then, and the interfaces are not."""
        rows = raw.values() if isinstance(raw, dict) else raw if isinstance(raw, list) else ()
        if any(isinstance(row, dict) and row.get("statistics") for row in rows):
            return {}
        try:
            answer = await self._api.get_interface_statistics()
        except Exception as exc:  # noqa: BLE001 - see the docstring
            logger.info("OPNsense: no interface counters (%s)", exception_text(exc))
            return {}
        listed = answer.get("statistics") if isinstance(answer, dict) else None
        found: dict[str, dict[str, Any]] = {}
        for row in listed.values() if isinstance(listed, dict) else ():
            # One row for the device itself, then one for each of its addresses, which
            # counts a part of the same traffic.
            if isinstance(row, dict) and row.get("name"):
                found.setdefault(str(row["name"]), row)
        return found

    async def get_interface_statistics(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_interface_statistics())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_arp_table(self) -> AdapterResult:
        """Return list of NormalizedARPEntry."""
        try:
            raw = await self._api.get_arp_table()
            entries = []
            rows = (
                raw
                if isinstance(raw, list)
                else raw.get("arp", [])
                if isinstance(raw, dict)
                else []
            )
            for row in rows:
                if not isinstance(row, dict):
                    continue
                entries.append(
                    NormalizedARPEntry(
                        ip_address=row.get("ip", ""),
                        mac_address=row.get("mac", ""),
                        hostname=row.get("hostname", ""),
                        interface=row.get("intf", ""),
                        interface_name=row.get("intf_description", ""),
                        manufacturer=row.get("manufacturer", None),
                        expires=row.get("expires", None),
                        permanent=row.get("permanent", False)
                        if isinstance(row.get("permanent"), bool)
                        else str(row.get("type", "")).lower() == "permanent",
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"arp_entries": entries, "count": len(entries)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_ndp_table(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_ndp_table())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def flush_arp(self) -> AdapterResult:
        # flush_arp is a write-shaped diagnostic — POSTs to the
        # controller. Thread force=True so the read-only gate lets it
        # through.
        try:
            result = await self._api.flush_arp(force=self._direct_write_force)
            count = len(result.get("deleted") or []) if isinstance(result, dict) else 0
            return AdapterResult.ok(
                data=result,
                message=f"ARP cache flushed ({count} {'entry' if count == 1 else 'entries'} removed)",
            )
        except Exception as exc:
            logger.exception("OPNsense flush_arp failed")
            return _failed(exc)

    async def get_vip_status(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_vip_status())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Rules (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firewall_rules(
        self, search: str = "", *, legacy_fallback: bool = True
    ) -> AdapterResult:
        """Return list of NormalizedFirewallRule.

        Strategy:
        1. Try the MVC filter module (searchRule) — works if rules are
           managed through the OPNsense API / plugin.
        2. If that lists no rule of the old rules page, also download config.xml
           and parse the legacy ``<filter><rule>`` elements that virtually
           every OPNsense / pfSense box still uses. 26.x lists those itself,
           marked; before that one rule made through the API hid every rule of
           the old page (E211).

        ``legacy_fallback=False`` skips step 2 and says so
        (``legacy_skipped: True``, the API's rules only). The periodic gateway sync uses it
        to download the whole config.xml at most every few hours instead of on
        every sync: on a box whose rules all live in config.xml the MVC API is
        ALWAYS empty, so the fallback used to fetch the full configuration
        every five minutes on the 2026-11 soak.

        ``config_xml_unread: True`` in the data, of a failed result too: config.xml was
        asked for and did not come in time or in full. The search did answer, so the
        sync reads its other sections, and waits before it asks for the file again.
        ``config_xml_not_asked: True`` with it: no connection was made for it.
        """
        from app.adapters.opnsense.rule_refs import lists_old_page_rules
        from app.services.adapter_staging import never_sent

        unread: dict[str, Any] = {}
        try:
            raw = await self._api.get_firewall_rules(search)
            mvc_rows = self._rows(raw)
            rules = self._normalize_mvc_rules(mvc_rows)

            if lists_old_page_rules(mvc_rows):
                # 26.x: the old page's rules are among them.
                counted = _counted(raw, len(mvc_rows), len(rules))
                return AdapterResult.ok(data={"rules": rules, **counted, "source": "mvc"})
            if legacy_fallback:
                try:
                    legacy = await asyncio.wait_for(
                        self._get_legacy_firewall_rules(search), _CONFIG_DOWNLOAD_LIMIT
                    )
                except Exception as exc:
                    # A refusal is no work for the firewall and may be asked again soon.
                    refused = isinstance(exc, (OPNsenseAPIError, AdapterAuthenticationError))
                    if not refused:
                        unread["config_xml_unread"] = True
                        if never_sent(exc):
                            unread["config_xml_not_asked"] = True
                    # Without a rule from the API there is nothing to show: a failed
                    # read, not "no rules" (E217). With some, those, said to be partial.
                    if not rules:
                        raise
                    logger.warning(
                        "OPNsense %s: the old rules page's rules are not listed (%s)",
                        self.host,
                        type(exc).__name__,
                    )
                else:
                    rules = [*rules, *legacy]
                    counted = _counted(raw, len(mvc_rows), len(rules))
                    return AdapterResult.ok(
                        data={"rules": rules, **counted, "source": "config_xml"}
                    )
            counted = _counted(raw, len(mvc_rows), len(rules))
            return AdapterResult.ok(
                data={"rules": rules, **counted, "legacy_skipped": True, **unread}
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            failed = _failed(exc)
            failed.data = unread or None
            return failed

    def _normalize_mvc_rules(self, rows: list[dict]) -> list[dict]:
        """Normalise rows returned by /api/firewall/filter/searchRule.

        26.x's search also lists the rules OPNsense makes itself and its old rules
        page's: ``automatic`` and ``editable`` say which (``rule_refs``)."""
        from app.adapters.opnsense.rule_refs import marks

        rules = []
        for row in rows:
            rules.append(
                NormalizedFirewallRule(
                    **marks(row),
                    uuid=row.get("uuid", ""),
                    sequence=int(row["sequence"]) if row.get("sequence") else None,
                    enabled=str(row.get("enabled", "1")) == "1",
                    action=FirewallAction(row["action"])
                    if row.get("action") in FirewallAction.__members__.values()
                    else FirewallAction.PASS,
                    direction=FirewallDirection(row["direction"])
                    if row.get("direction") in FirewallDirection.__members__.values()
                    else FirewallDirection.IN,
                    interface=row.get("interface", ""),
                    protocol=FirewallProtocol(row["protocol"])
                    if row.get("protocol") in FirewallProtocol.__members__.values()
                    else FirewallProtocol.ANY,
                    source_net=row.get("source_net", ""),
                    source_port=row.get("source_port", ""),
                    source_invert=str(row.get("source_not", "0")) == "1",
                    destination_net=row.get("destination_net", ""),
                    destination_port=row.get("destination_port", ""),
                    destination_invert=str(row.get("destination_not", "0")) == "1",
                    gateway=row.get("gateway", ""),
                    log=str(row.get("log", "0")) == "1",
                    description=row.get("description", ""),
                    raw=row,
                ).model_dump()
            )
        return rules

    async def _get_legacy_firewall_rules(self, search: str = "") -> list[dict]:
        """Download config.xml and parse ``<filter><rule>`` elements. A download or a
        document that failed raises: it was taken for a firewall without rules (E217)."""
        return self._parse_legacy_rules(await self._api.download_config_xml(), search)

    @staticmethod
    def _parse_legacy_rules(xml_text: str, search: str = "") -> list[dict]:
        """Parse legacy pfSense/OPNsense ``<filter><rule>`` XML into
        normalised firewall rule dicts. Raises ``UnsafeXML`` for an unsafe,
        malformed or oversized document.
        """
        # This caps parsing allocation; the transport must also bound downloads.
        root = parse_untrusted_xml(xml_text, max_bytes=16 * 1024 * 1024)

        filter_el = root.find("filter")
        if filter_el is None:
            return []

        # Helper to read text of a child element
        def _txt(el: ET.Element, tag: str, default: str = "") -> str:
            child = el.find(tag)
            return (child.text or default) if child is not None else default

        # Helper to check if child element exists (boolean flags)
        def _has(el: ET.Element, tag: str) -> bool:
            return el.find(tag) is not None

        # Resolve interface descriptions from <interfaces> section
        iface_map: dict[str, str] = {}
        interfaces_el = root.find("interfaces")
        if interfaces_el is not None:
            for iface_el in interfaces_el:
                iface_tag = iface_el.tag  # e.g. "wan", "lan", "opt1"
                descr = _txt(iface_el, "descr", iface_tag.upper())
                iface_map[iface_tag] = descr

        # Map ipprotocol values
        IP_PROTO_MAP = {
            "inet": "IPv4",
            "inet6": "IPv6",
            "inet46": "IPv4+IPv6",
        }

        rules: list[dict] = []
        for idx, rule_el in enumerate(filter_el.findall("rule")):
            # Parse source
            source_el = rule_el.find("source")
            source_net = "any"
            source_port = ""
            source_invert = False
            if source_el is not None:
                if source_el.find("any") is not None:
                    source_net = "any"
                elif source_el.find("address") is not None:
                    source_net = source_el.find("address").text or ""
                elif source_el.find("network") is not None:
                    source_net = source_el.find("network").text or ""
                if source_el.find("port") is not None:
                    source_port = source_el.find("port").text or ""
                source_invert = source_el.find("not") is not None

            # Parse destination
            dest_el = rule_el.find("destination")
            dest_net = "any"
            dest_port = ""
            dest_invert = False
            if dest_el is not None:
                if dest_el.find("any") is not None:
                    dest_net = "any"
                elif dest_el.find("address") is not None:
                    dest_net = dest_el.find("address").text or ""
                elif dest_el.find("network") is not None:
                    dest_net = dest_el.find("network").text or ""
                if dest_el.find("port") is not None:
                    dest_port = dest_el.find("port").text or ""
                dest_invert = dest_el.find("not") is not None

            # Map action
            action_str = _txt(rule_el, "type", "pass").lower()
            try:
                action = FirewallAction(action_str)
            except ValueError:
                action = FirewallAction.PASS

            # Map protocol
            proto_str = _txt(rule_el, "protocol", "any")
            proto_upper = proto_str.upper() if proto_str else "ANY"
            # Handle tcp/udp combined
            if proto_upper in ("TCP/UDP", "TCP_UDP"):
                protocol = FirewallProtocol.TCP_UDP
            else:
                try:
                    protocol = FirewallProtocol(proto_upper)
                except ValueError:
                    protocol = FirewallProtocol.ANY

            # Map direction
            dir_str = _txt(rule_el, "direction", "in").lower()
            try:
                direction = FirewallDirection(dir_str)
            except ValueError:
                direction = FirewallDirection.IN

            # Interface
            iface_key = _txt(rule_el, "interface", "")
            iface_name = iface_map.get(iface_key, iface_key.upper()) if iface_key else ""

            description = _txt(rule_el, "descr", "")
            enabled = not _has(rule_el, "disabled")

            # Timestamps
            created_at = None
            created_el = rule_el.find("created")
            if created_el is not None:
                created_at = _txt(created_el, "time")

            updated_at = None
            updated_el = rule_el.find("updated")
            if updated_el is not None:
                updated_at = _txt(updated_el, "time")

            # Apply search filter if provided
            if search:
                search_lower = search.lower()
                searchable = f"{description} {iface_key} {iface_name} {source_net} {dest_net} {proto_str} {action_str}".lower()
                if search_lower not in searchable:
                    continue

            # Build raw dict for debugging
            raw_dict: dict[str, Any] = {}
            for child in rule_el:
                if len(child) == 0:
                    raw_dict[child.tag] = child.text or ""
                else:
                    raw_dict[child.tag] = {sub.tag: sub.text or "" for sub in child}

            rule = NormalizedFirewallRule(
                uuid=_txt(rule_el, "associated-rule-id", f"legacy-{idx}"),
                # A config.xml rule: OPNsense's rules API cannot change it.
                editable=False,
                sequence=idx,
                enabled=enabled,
                action=action,
                direction=direction,
                quick=_has(rule_el, "quick"),
                interface=iface_key,
                interface_name=iface_name,
                ip_protocol=IP_PROTO_MAP.get(_txt(rule_el, "ipprotocol", "inet"), "IPv4"),
                protocol=protocol,
                source_net=source_net,
                source_port=source_port,
                source_invert=source_invert,
                destination_net=dest_net,
                destination_port=dest_port,
                destination_invert=dest_invert,
                gateway=_txt(rule_el, "gateway", ""),
                log=_has(rule_el, "log"),
                description=description,
                category=_txt(rule_el, "category", ""),
                state_type=_txt(rule_el, "statetype", ""),
                created_at=created_at,
                updated_at=updated_at,
                raw=raw_dict,
            ).model_dump()
            rules.append(rule)

        return rules

    async def get_firewall_rule(self, uuid: str) -> AdapterResult:
        try:
            return _held(await self._api.get_firewall_rule(uuid), "rule", "rule", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_firewall_rule(self, rule: dict[str, Any]) -> AdapterResult:
        # Direct-route entry point: threads ``self._direct_write_force``
        # (default False) to the client, so a direct live write is refused by
        # the client's read-only gate under ADAPTER_READ_ONLY. The sanctioned
        # write path is the staged applier, which calls the client DIRECTLY
        # with force=True (it does NOT use this method). Validators in item 9
        # are not added here because ``rule`` is a dict body, not a path value.
        try:
            restore_to = await self._restore_point()
            result = await self._api.add_firewall_rule(rule, force=self._direct_write_force)
            await self._api.apply_firewall_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Rule created and applied")
        except Exception as exc:
            logger.exception("OPNsense create_firewall_rule failed")
            return _rule_failed(exc)

    def _unchangeable(self, ref: str, kind: str) -> AdapterResult | None:
        """A refusal (409, nothing written) for a rule OPNsense's API cannot change:
        an automatic or old-page rule, an anti-lockout port forward (``rule_refs``)."""
        from app.adapters.opnsense.rule_refs import unchangeable_reason

        reason = unchangeable_reason(ref, kind)
        return AdapterResult.fail(reason, error_code="CONFLICT") if reason else None

    async def update_firewall_rule(self, uuid: str, rule: dict[str, Any]) -> AdapterResult:
        if (refused := self._unchangeable(uuid, "Rule")) is not None:
            return refused
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_firewall_rule(
                uuid, rule, force=self._direct_write_force
            )
            await self._api.apply_firewall_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Rule updated and applied")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_firewall_rule failed")
            return _rule_failed(exc)

    async def delete_firewall_rule(self, uuid: str) -> AdapterResult:
        if (refused := self._unchangeable(uuid, "Rule")) is not None:
            return refused
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.delete_firewall_rule(uuid, force=self._direct_write_force)
            await self._api.apply_firewall_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Rule deleted and applied")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_firewall_rule failed")
            return _rule_failed(exc)

    async def toggle_firewall_rule(self, uuid: str, enabled: bool) -> AdapterResult:
        if (refused := self._unchangeable(uuid, "Rule")) is not None:
            return refused
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.toggle_firewall_rule(
                uuid, enabled, force=self._direct_write_force
            )
            await self._api.apply_firewall_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            # Said what happened, as the other rule writes do (it answered a bare "OK").
            state = "enabled" if enabled else "disabled"
            return AdapterResult.ok(data=result, message=f"Rule {state} and applied")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense toggle_firewall_rule failed")
            return _rule_failed(exc)

    async def _restore_point(self) -> ConfigRestorePoint | None:
        """OPNsense's configuration history entry from before a rule write: what
        ``apply_firewall_changes`` puts back if the new rules lock FreeSDN out.
        None when the API key may not read the history (or there is none): up to
        OPNsense 26.1 the rules are then loaded with nothing that takes them back, which
        a gateway page asks about first (``hand_down_restore_point``), and 26.7 keeps the
        change saved but does not load it.

        With staged writes waiting on this firewall it is the entry from before the
        first of them (``staged_restore_to``): the newest one holds them already."""
        self.restore_point_used = self.staged_restore_to
        self.restore_point_at = datetime.now(UTC)
        if self.staged_restore_to is not None:
            return self.staged_restore_to
        if self.checked_restore_point is not None:
            self.restore_point_used, self.checked_restore_point = self.checked_restore_point, None
            return self.restore_point_used
        try:
            self.restore_point_used = await self._api.config_restore_point()
            return self.restore_point_used
        except OPNsenseAPIError as exc:
            if isinstance(exc, FirewallSavepointError) or exc.status_code in (403, 404):
                logger.warning(
                    "OPNsense %s: no configuration history to restore a rule change from (%s)",
                    self.host,
                    type(exc).__name__,
                )
                return None
            raise

    async def apply_firewall_changes(self) -> AdapterResult:
        """Apply pending firewall changes (reconfigure filter), with the same way back
        as a rule write: OPNsense 26.7 loads nothing without one."""
        try:
            restore_to = await self._restore_point()
            result = await self._api.apply_firewall_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Firewall changes applied")
        except Exception as exc:
            logger.exception("OPNsense apply_firewall_changes failed")
            return _rule_failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Aliases (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_aliases(self, search: str = "") -> AdapterResult:
        """Return list of NormalizedAlias; OPNsense's built-in aliases (bogons,
        ``__lan_network``...) say ``automatic`` and not ``editable`` (``rule_refs``)."""
        from app.adapters.opnsense.rule_refs import alias_marks

        try:
            raw = await self._api.get_aliases(search)
            aliases = []
            for row in self._rows(raw):
                content = row.get("content", "")
                content_list = (
                    [c.strip() for c in content.split("\n") if c.strip()]
                    if isinstance(content, str)
                    else content
                    if isinstance(content, list)
                    else []
                )
                aliases.append(
                    NormalizedAlias(
                        **alias_marks(row),
                        uuid=row.get("uuid", ""),
                        name=row.get("name", ""),
                        alias_type=AliasType(row["type"])
                        if row.get("type") in AliasType.__members__.values()
                        else AliasType.HOST,
                        description=row.get("description", ""),
                        content=content_list,
                        enabled=str(row.get("enabled", "1")) == "1",
                        proto=row.get("proto", ""),
                        update_freq=row.get("updatefreq", ""),
                        counters=str(row.get("counters", "0")) == "1",
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"aliases": aliases, "count": len(aliases)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_alias(
        self,
        alias: dict[str, Any] | None = None,
        *,
        name: str = "",
        type: str = "",
        members: list[str] | None = None,
        description: str = "",
    ) -> AdapterResult:
        """
        Create a firewall alias (address group).

        Accepts either a raw OPNsense alias dict (from gateway API
        live proxy) or individual parameters (from distribution engine).
        """
        try:
            if alias is None:
                # Distribution engine path. An alias of this name with these entries
                # is reported (a retried distribution meets the one it made; an undo
                # leaves it); one with other entries is refused, nothing changed.
                listed = await self._api.get_aliases(name)
                same_name = [r for r in listed.get("rows") or [] if r.get("name") == name]
                if same_name:
                    there = same_name[0]
                    if str(there.get("enabled", "1")) != "0" and same_addresses(
                        there.get("content"), members or []
                    ):
                        return AdapterResult.ok(
                            data={
                                "name": name,
                                "uuid": there.get("uuid"),
                                "members": members or [],
                                "already_existed": True,
                            },
                            message=f"Alias '{name}' was already there; nothing changed",
                        )
                    return AdapterResult.fail(
                        f"The firewall already has an alias named '{name}' with other "
                        "entries; nothing was changed",
                        error_code="ALIAS_EXISTS",
                    )
                alias = {
                    "name": name,
                    "type": type or "network",
                    "content": "\n".join(members or []),
                    "description": description,
                }
            restore_to = await self._restore_point()
            result = await self._api.add_alias(alias, force=self._direct_write_force)
            if (unloaded := await self._aliases_loaded(restore_to)) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Alias created")
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.exception("OPNsense create_alias failed")
            return _failed(exc)

    async def _aliases_loaded(self, restore_to: ConfigRestorePoint | None) -> AdapterResult | None:
        """``_loaded`` for an alias change. OPNsense loads every saved rule with its aliases
        (``apply_alias_changes``), so it goes back to ``restore_to``, taken before the
        change, when it cuts FreeSDN off (E208). An API key that may not read the
        configuration history leaves nothing to go back to: a gateway page asks about that
        first, and FreeSDN then looks whether it still gets in (``by_hand``, E802)."""
        if restore_to is None:
            return await self._loaded(self._api.apply_alias_changes, "its aliases")
        try:
            return await self._loaded(
                functools.partial(self._api.apply_alias_changes, restore_to=restore_to),
                "its aliases",
            )
        except (
            FirewallLockoutReverted,
            FirewallRestoreFailed,
            FirewallRunsPreviousRules,
            FirewallLoadUnclear,
        ) as exc:
            # Put back: the change is not on the box. Not put back: it may be.
            return AdapterResult.fail(exception_text(exc), error_code=load_guard_code(exc))

    async def _loaded(self, reload: Any, what: str) -> AdapterResult | None:
        """None once OPNsense confirms loading ``what`` (``reload``: the client's
                ``apply_*_changes``) after a change to it was saved. A reload it refused or
                left unclear is an unknown outcome, neither done nor refused: the
                configuration holds the change and the box may not use it until ``what`` loads.
        A connection or login
                failure still raises, as before."""
        try:
            await reload(force=self._direct_write_force)
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except AdapterError as exc:
            return AdapterResult.fail(
                f"OPNsense saved the change and did not confirm loading {what} "
                f"({exception_text(exc)}); "
                "the box may not use the change until it reloads them",
                error_code=OUTCOME_UNKNOWN,
            )
        return None

    @staticmethod
    def _builtin_alias(ref: Any) -> AdapterResult | None:
        """A refusal (409, nothing written) for a built-in alias (``rule_refs``)."""
        from app.adapters.opnsense.rule_refs import builtin_alias_reason

        reason = builtin_alias_reason(ref)
        return AdapterResult.fail(reason, error_code="CONFLICT") if reason else None

    async def update_alias(self, uuid: str, alias: dict[str, Any]) -> AdapterResult:
        if (refused := self._builtin_alias(uuid)) is not None:
            return refused
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_alias(uuid, alias, force=self._direct_write_force)
            if (unloaded := await self._aliases_loaded(restore_to)) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Alias updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_alias failed")
            return _failed(exc)

    async def delete_alias(
        self,
        uuid: str | None = None,
        *,
        name: str = "",
    ) -> AdapterResult:
        """
        Delete a firewall alias by UUID or by name.

        The gateway service calls with ``uuid``; the distribution
        engine may call with ``name``.
        """
        if (refused := self._builtin_alias(uuid or name)) is not None:
            return refused
        try:
            target_uuid = uuid
            if not target_uuid and name:
                # The alias named so, from a listing read whole: a listing that failed,
                # or came back short, is not "not found" (the removal said the alias was
                # gone and a rollback finished with it on the box).
                # OPNsense searches the phrase in several
                # fields; the name is matched exactly.
                rows = self._all_rows(await self._api.get_aliases(name), "alias", "name")
                named = [row for row in rows if row["name"] == name]
                if len(named) > 1:
                    return AdapterResult.fail(
                        f"OPNsense lists {len(named)} aliases named '{name}'; nothing was deleted",
                        error_code="AMBIGUOUS_ALIAS",
                    )
                if named:
                    target_uuid = named[0]["uuid"]
            if not target_uuid:
                if name:
                    return AdapterResult.ok(
                        data={"name": name, "already_absent": True},
                        message=f"Alias '{name}' not found — nothing to delete",
                    )
                return AdapterResult.fail(
                    "Either uuid or name must be provided",
                    error_code="MISSING_IDENTIFIER",
                )
            # target_uuid resolved either from the explicit ``uuid`` arg
            # (already validated above when present) or from the
            # name-search lookup (server-trusted). Validate defensively
            # regardless — the lookup may return junk on a malformed
            # controller response.
            self._validate_uuid(target_uuid)
            restore_to = await self._restore_point()
            try:
                result = await self._api.delete_alias(target_uuid, force=self._direct_write_force)
            except AdapterOutcomeUnknownError as exc:
                # OPNsense did not say the alias is gone (``pending``, a 5xx): it may
                # be. Not a refusal, so a rollback reads it neither as still there nor
                # as removed.
                return AdapterResult.fail(exception_text(exc), error_code=OUTCOME_UNKNOWN)
            if (unloaded := await self._aliases_loaded(restore_to)) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Alias deleted")
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_alias failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # NAT — Source NAT (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_nat_rules(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_nat_rules())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_source_nat_rule(self, uuid: str) -> AdapterResult:
        try:
            reply = await self._api.get_source_nat_rule(uuid)
            return _held(reply, "rule", "source NAT rule", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # A NAT change loads with the same ``filter reload`` as a rule change and can
    # cut FreeSDN off the same way: each write first notes the configuration
    # history entry to put back (``_restore_point``), and the load takes it.

    async def create_source_nat_rule(self, rule: dict[str, Any]) -> AdapterResult:
        try:
            restore_to = await self._restore_point()
            result = await self._api.add_source_nat_rule(rule, force=self._direct_write_force)
            await self._api.apply_source_nat_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Source NAT rule created")
        except SourceNatModeError as exc:
            # A refusal before anything was written, not a fault.
            logger.warning("OPNsense %s: source NAT rule refused: %s", self.host, exc)
            return _nat_failed(exc)
        except Exception as exc:
            logger.exception("OPNsense create_source_nat_rule failed")
            return _nat_failed(exc)

    async def update_source_nat_rule(self, uuid: str, rule: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_source_nat_rule(
                uuid, rule, force=self._direct_write_force
            )
            await self._api.apply_source_nat_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Source NAT rule updated")
        except ValueError as exc:
            return _failed(exc)
        except SourceNatModeError as exc:
            logger.warning("OPNsense %s: source NAT rule refused: %s", self.host, exc)
            return _nat_failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_source_nat_rule failed")
            return _nat_failed(exc)

    async def delete_source_nat_rule(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.delete_source_nat_rule(uuid, force=self._direct_write_force)
            await self._api.apply_source_nat_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Source NAT rule deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_source_nat_rule failed")
            return _nat_failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # NAT — Port Forwards / Destination NAT (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_port_forwards(self) -> AdapterResult:
        """Port forwards; 26.x's search also lists the anti-lockout rules OPNsense
        makes itself (``automatic``, not ``editable``: ``rule_refs``)."""
        from app.adapters.opnsense.rule_refs import marks

        try:
            raw = await self._api.get_port_forward_rules()
            forwards = []
            for row in self._rows(raw):
                # d_nat's search flattens the nested model: "source.network",
                # "destination.port" ...; the legacy names (``disabled``,
                # ``descr``, ``local-port``) are the model's own.
                disabled = _first(row, "disabled")
                forwards.append(
                    NormalizedPortForward(
                        **marks(row),
                        uuid=row.get("uuid", ""),
                        enabled=disabled != "1"
                        if disabled
                        else str(row.get("enabled", "1")) == "1",
                        interface=_first(row, "interface"),
                        protocol=_first(row, "protocol") or "tcp",
                        source_net=_first(row, "source.network", "source_net"),
                        source_port=_first(row, "source.port", "source_port"),
                        destination_net=_first(row, "destination.network", "destination_net"),
                        destination_port=_first(row, "destination.port", "destination_port"),
                        target_ip=_first(row, "target"),
                        target_port=_first(row, "local-port", "local_port", "target_port"),
                        description=_first(row, "descr", "description"),
                        log=_first(row, "log") == "1",
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"port_forwards": forwards, "count": len(forwards)})
        except OPNsenseAPIError as exc:
            # An OPNsense without the d_nat controller keeps its port forwards in
            # config.xml only. (FreeSDN called ``/api/firewall/dnat`` until
            # 27.01, a 404 on every version, which this branch took for "no
            # API": 26.7 answers under ``d_nat``.) Degrade to an empty list with
            # a note rather than failing the whole firewall read.
            if getattr(exc, "status_code", None) == 404:
                logger.info(
                    "OPNsense port-forward MVC endpoint unavailable (404) — classic "
                    "rdr rules are config.xml-only on this version; returning empty"
                )
                return AdapterResult.ok(
                    data={
                        "port_forwards": [],
                        "count": 0,
                        "note": "Port-forward listing is not available via the OPNsense "
                        "API on this version (no d_nat endpoint).",
                    }
                )
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_port_forward_rule(self, uuid: str) -> AdapterResult:
        try:
            reply = await self._api.get_port_forward_rule(uuid)
            return _held(reply, "rule", "port forward", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_port_forward(self, rule: dict[str, Any]) -> AdapterResult:
        try:
            restore_to = await self._restore_point()
            result = await self._api.add_port_forward_rule(rule, force=self._direct_write_force)
            await self._api.apply_port_forward_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Port forward created")
        except Exception as exc:
            logger.exception("OPNsense create_port_forward failed")
            return _nat_failed(exc)

    async def update_port_forward(self, uuid: str, rule: dict[str, Any]) -> AdapterResult:
        if (refused := self._unchangeable(uuid, "Port forward")) is not None:
            return refused
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_port_forward_rule(
                uuid, rule, force=self._direct_write_force
            )
            await self._api.apply_port_forward_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Port forward updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_port_forward failed")
            return _nat_failed(exc)

    async def delete_port_forward(self, uuid: str) -> AdapterResult:
        if (refused := self._unchangeable(uuid, "Port forward")) is not None:
            return refused
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.delete_port_forward_rule(uuid, force=self._direct_write_force)
            await self._api.apply_port_forward_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Port forward deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_port_forward failed")
            return _nat_failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def _dhcp_rows_26(
        self, dnsmasq_path: str, kea_path: str
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Rows of a Dnsmasq and a Kea search: a 26.x box has both in core and
        serves DHCP from either. A part this box does not route is left out; any
        other failure, or both missing, is the read's failure (never "none")."""
        page = {"current": 1, "rowCount": -1}
        answers = await asyncio.gather(
            self._api.post(dnsmasq_path, page),
            self._api.post(kea_path, page),
            return_exceptions=True,
        )
        failed = [a for a in answers if isinstance(a, BaseException)]
        for exc in failed:
            if isinstance(exc, asyncio.CancelledError) or not _not_routed(exc):
                raise exc
        if len(failed) == len(answers):
            raise failed[0]
        dnsmasq, kea = (
            [r for r in self._rows(a) if isinstance(r, dict)] if isinstance(a, dict) else []
            for a in answers
        )
        return dnsmasq, kea

    async def get_dhcp_leases(self) -> AdapterResult:
        """Return list of NormalizedDHCPLease.

        ISC DHCP's lease search first (core up to 25.7, the os-isc-dhcp plugin
        since 26.1; with service control, its only MVC API). A stock 26.x has no
        ISC DHCP (404): its leases come from Dnsmasq (the 26.x default) and Kea.
        """
        try:
            try:
                raw = await self._api.get_dhcp_leases()
            except OPNsenseAPIError as exc:
                if not _not_routed(exc):
                    raise
                dnsmasq, kea = await self._dhcp_rows_26(
                    "/api/dnsmasq/leases/search", "/api/kea/leases4/search"
                )
                leases = [_dynamic_lease(r) for r in dnsmasq + kea]
                return AdapterResult.ok(data={"leases": leases, "count": len(leases)})
            leases = []
            rows = raw if isinstance(raw, list) else self._rows(raw)
            for row in rows:
                if not isinstance(row, dict):
                    continue
                leases.append(
                    NormalizedDHCPLease(
                        ip_address=row.get("address", row.get("ip", "")),
                        mac_address=row.get("mac", ""),
                        hostname=row.get("hostname", ""),
                        description=row.get("descr", ""),
                        interface=row.get("if", ""),
                        interface_name=row.get("if_descr", ""),
                        status=DHCPLeaseStatus(row["state"])
                        if row.get("state") in DHCPLeaseStatus.__members__.values()
                        else DHCPLeaseStatus.ACTIVE,
                        starts=row.get("starts", None),
                        ends=row.get("ends", None),
                        binding_state=row.get("binding", ""),
                        manufacturer=row.get("manufacturer", None),
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"leases": leases, "count": len(leases)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_dhcp_static_mappings(self) -> AdapterResult:
        """Return list of NormalizedDHCPStaticMapping.

        The Dnsmasq hosts that carry a hardware address and the Kea v4
        reservations. ISC DHCP's static maps have no API on any OPNsense (the
        search this asked first is a 404 everywhere; see the client's
        ``add_dhcp_static_mapping``).
        """
        try:
            hosts, reservations = await self._dhcp_rows_26(
                "/api/dnsmasq/settings/searchHost", "/api/kea/dhcpv4/searchReservation"
            )
            found = [_dnsmasq_static(r) for r in hosts] + [_kea_static(r) for r in reservations]
            mappings = [m for m in found if m is not None]
            return AdapterResult.ok(data={"static_mappings": mappings, "count": len(mappings)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_dhcp_static_mapping(self, mapping: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_dhcp_static_mapping(
                mapping, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dhcp_changes, "its DHCP servers")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Static mapping created")
        except (NotInEffectError, StaticMapFieldError) as exc:
            logger.warning("OPNsense %s: static mapping refused: %s", self.host, exc)
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense create_dhcp_static_mapping failed")
            return _failed(exc)

    async def update_dhcp_static_mapping(self, uuid: str, mapping: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_dhcp_static_mapping(
                uuid, mapping, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dhcp_changes, "its DHCP servers")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Static mapping updated")
        except (NotInEffectError, StaticMapFieldError, StaticMapNotFoundError) as exc:
            logger.warning("OPNsense %s: static mapping refused: %s", self.host, exc)
            return _failed(exc)
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_dhcp_static_mapping failed")
            return _failed(exc)

    async def delete_dhcp_static_mapping(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_dhcp_static_mapping(
                uuid, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dhcp_changes, "its DHCP servers")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Static mapping deleted")
        except StaticMapNotFoundError as exc:
            logger.warning("OPNsense %s: static mapping not found: %s", self.host, exc)
            return _failed(exc)
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_dhcp_static_mapping failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # DNS — Unbound (host + domain overrides)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_overrides(self) -> AdapterResult:
        """Return list of NormalizedDNSOverride."""
        try:
            raw = await self._api.get_dns_overrides()
            overrides = []
            for row in self._rows(raw):
                overrides.append(
                    NormalizedDNSOverride(
                        uuid=row.get("uuid", ""),
                        hostname=row.get("hostname", ""),
                        domain=row.get("domain", ""),
                        fqdn=f"{row.get('hostname', '')}.{row.get('domain', '')}".strip("."),
                        # Its own type: an MX or TXT record was listed as A (E531).
                        record_type=host_record_type(row.get("rr")),
                        mx_priority=int(prio)
                        if (prio := str(row.get("mxprio") or "")).isdigit()
                        else None,
                        server=row.get("server", ""),
                        description=row.get("description", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"overrides": overrides, "count": len(overrides)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_dns_override(self, uuid: str) -> AdapterResult:
        try:
            return _held(await self._api.get_dns_override(uuid), "host", "host override", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_dns_override(self, override: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_dns_override(override, force=self._direct_write_force)
            if (
                unloaded := await self._loaded(self._api.apply_dns_changes, "DNS (Unbound)")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="DNS override created")
        except Exception as exc:
            logger.exception("OPNsense create_dns_override failed")
            return _failed(exc)

    async def update_dns_override(self, uuid: str, override: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_dns_override(
                uuid, override, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dns_changes, "DNS (Unbound)")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="DNS override updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_dns_override failed")
            return _failed(exc)

    async def delete_dns_override(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_dns_override(uuid, force=self._direct_write_force)
            if (
                unloaded := await self._loaded(self._api.apply_dns_changes, "DNS (Unbound)")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="DNS override deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_dns_override failed")
            return _failed(exc)

    async def get_dns_domain_overrides(self) -> AdapterResult:
        """Return list of NormalizedDNSDomainOverride."""
        try:
            raw = await self._api.get_dns_domain_overrides()
            overrides = []
            for row in self._rows(raw):
                overrides.append(
                    NormalizedDNSDomainOverride(
                        uuid=row.get("uuid", ""),
                        domain=row.get("domain", ""),
                        # Query Forwarding keeps the port apart; the page and the
                        # write body use Unbound's ``server@port``.
                        server=f"{row.get('server', '')}@{row['port']}"
                        if row.get("port")
                        else row.get("server", ""),
                        description=row.get("description", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"domain_overrides": overrides, "count": len(overrides)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_dns_domain_override(self, override: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_dns_domain_override(
                override, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dns_changes, "DNS (Unbound)")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Domain override created")
        except Exception as exc:
            logger.exception("OPNsense create_dns_domain_override failed")
            return _failed(exc)

    async def update_dns_domain_override(
        self, uuid: str, override: dict[str, Any]
    ) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_dns_domain_override(
                uuid, override, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dns_changes, "DNS (Unbound)")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Domain override updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_dns_domain_override failed")
            return _failed(exc)

    async def delete_dns_domain_override(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_dns_domain_override(
                uuid, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_dns_changes, "DNS (Unbound)")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Domain override deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_dns_domain_override failed")
            return _failed(exc)

    async def get_unbound_status(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_unbound_status())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — WireGuard (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_wireguard_status(self) -> AdapterResult:
        try:
            status, peers, servers, handshakes = await asyncio.gather(
                self._api.get_wireguard_status(),
                self._api.get_wireguard_peers(),
                self._api.get_wireguard_servers(),
                self._api.get_wireguard_handshakes(),
            )
            # Every WG row that comes off the controller carries
            # ``privkey``/``psk`` server-side. Strip them before the
            # aggregate is handed back to the caller — the adapter
            # contract is "no secrets leave the read path".
            return AdapterResult.ok(
                data={
                    "status": redact_secrets(status),
                    "peers": redact_secrets(peers),
                    "servers": redact_secrets(servers),
                    "handshakes": redact_secrets(handshakes),
                }
            )
        except Exception as exc:
            logger.exception("OPNsense get_wireguard_status failed")
            return _failed(exc)

    async def get_wireguard_servers(self) -> AdapterResult:
        """Return list of NormalizedWireGuardServer.

        OPNsense ships the server's ``privkey`` on every row. We
        redact the ``raw`` payload before stamping it onto the
        normalised model so a ``firewall:read`` consumer never sees
        the private key, even by walking ``.raw``.
        """
        try:
            raw = await self._api.get_wireguard_servers()
            servers = []
            for row in self._rows(raw):
                servers.append(
                    NormalizedWireGuardServer(
                        uuid=row.get("uuid", ""),
                        name=row.get("name", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        public_key=row.get("pubkey", ""),
                        listen_port=int(row["port"]) if row.get("port") else None,
                        tunnel_address=row.get("tunneladdress", ""),
                        dns_servers=row.get("dns", ""),
                        peers=row.get("peers", "").split(",") if row.get("peers") else [],
                        raw=redact_secrets(row),
                    ).model_dump()
                )
            return AdapterResult.ok(data={"servers": servers, "count": len(servers)})
        except Exception as exc:
            logger.exception("OPNsense get_wireguard_servers failed")
            return _failed(exc)

    async def get_wireguard_server(self, uuid: str) -> AdapterResult:
        try:
            # getServer carries the private key (privkey): masked, as on every read.
            reply = redact_secrets(await self._api.get_wireguard_server(uuid))
            return _held(reply, "server", "WireGuard server", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_wireguard_server(self, server: dict[str, Any]) -> AdapterResult:
        try:
            body, public_key = wireguard_server_with_keys(server)
            result = await self._api.add_wireguard_server(body, force=self._direct_write_force)
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
            if isinstance(result, dict):
                result = {k: v for k, v in result.items() if k != "privkey"}
                result["public_key"] = public_key
            return AdapterResult.ok(data=result, message="WireGuard server created")
        except NotInEffectError as exc:
            logger.warning("OPNsense %s: WireGuard server refused: %s", self.host, exc)
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense create_wireguard_server failed")
            return _failed(exc)

    async def update_wireguard_server(self, uuid: str, server: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_wireguard_server(
                uuid, server, force=self._direct_write_force
            )
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="WireGuard server updated")
        except ValueError as exc:
            return _failed(exc)
        except NotInEffectError as exc:
            logger.warning("OPNsense %s: WireGuard server refused: %s", self.host, exc)
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_wireguard_server failed")
            return _failed(exc)

    async def delete_wireguard_server(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_wireguard_server(uuid, force=self._direct_write_force)
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="WireGuard server deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_wireguard_server failed")
            return _failed(exc)

    async def get_wireguard_peers(self) -> AdapterResult:
        """Return list of NormalizedWireGuardPeer.

        Security: the OPNsense response includes ``psk`` (the WG
        pre-shared key) on every peer row. We do NOT populate
        :pyattr:`NormalizedWireGuardPeer.preshared_key` from the
        controller's value (the model field is left at its empty
        default and the boolean ``has_preshared_key`` shows up via the
        ``raw`` redacted payload). The ``raw`` field is run through
        :func:`redact_secrets` before being attached so the read-path
        never re-exports key material even if a UI consumer walks
        ``raw``.
        """
        try:
            raw = await self._api.get_wireguard_peers()
            peers = []
            for row in self._rows(raw):
                peers.append(
                    NormalizedWireGuardPeer(
                        uuid=row.get("uuid", ""),
                        name=row.get("name", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        public_key=row.get("pubkey", ""),
                        # preshared_key intentionally NOT populated — it
                        # would echo the WG ``psk`` straight into the
                        # response. The redacted ``raw`` below carries a
                        # ``"psk": "***"`` marker so the UI can still tell
                        # whether a PSK is configured.
                        server_address=row.get("serveraddress", ""),
                        server_port=int(row["serverport"]) if row.get("serverport") else None,
                        tunnel_address=row.get("tunneladdress", ""),
                        endpoint_address=row.get("endpoint", ""),
                        keepalive=int(row["keepalive"]) if row.get("keepalive") else None,
                        raw=redact_secrets(row),
                    ).model_dump()
                )
            return AdapterResult.ok(data={"peers": peers, "count": len(peers)})
        except Exception as exc:
            logger.exception("OPNsense get_wireguard_peers failed")
            return _failed(exc)

    async def get_wireguard_peer(self, uuid: str) -> AdapterResult:
        try:
            return _held(await self._api.get_wireguard_peer(uuid), "client", "WireGuard peer", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_wireguard_peer(self, peer: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_wireguard_peer(peer, force=self._direct_write_force)
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="WireGuard peer created")
        except NotInEffectError as exc:
            logger.warning("OPNsense %s: WireGuard peer refused: %s", self.host, exc)
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense create_wireguard_peer failed")
            return _failed(exc)

    async def update_wireguard_peer(self, uuid: str, peer: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_wireguard_peer(
                uuid, peer, force=self._direct_write_force
            )
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="WireGuard peer updated")
        except ValueError as exc:
            return _failed(exc)
        except NotInEffectError as exc:
            logger.warning("OPNsense %s: WireGuard peer refused: %s", self.host, exc)
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_wireguard_peer failed")
            return _failed(exc)

    async def delete_wireguard_peer(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_wireguard_peer(uuid, force=self._direct_write_force)
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="WireGuard peer deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_wireguard_peer failed")
            return _failed(exc)

    async def get_wireguard_handshakes(self) -> AdapterResult:
        try:
            return AdapterResult.ok(
                data=_wireguard_peers(await self._api.get_wireguard_handshakes())
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — OpenVPN (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_openvpn_status(self) -> AdapterResult:
        try:
            providers, instances_raw, sessions_raw = await asyncio.gather(
                self._api.get_openvpn_providers(),
                self._api.get_openvpn_instances(),
                self._api.get_openvpn_sessions(),
            )
            # Unwrap paginated search results to plain lists
            instances = (
                self._rows(instances_raw) if isinstance(instances_raw, dict) else instances_raw
            )
            sessions = self._rows(sessions_raw) if isinstance(sessions_raw, dict) else sessions_raw
            return AdapterResult.ok(
                data={
                    "providers": providers,
                    "instances": instances if isinstance(instances, list) else [],
                    "sessions": sessions if isinstance(sessions, list) else [],
                }
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_openvpn_instance(self, uuid: str) -> AdapterResult:
        """The instance, flat: 26.7's getter nests it under ``instance`` with each
        option field as a choice list (``{"udp": {"selected": 1}, ...}``), which the
        brain's OpenVPN import read as missing (it took udp and 1194 whatever the
        instance was; recorded on the lab box)."""
        try:
            reply = await self._api.get_openvpn_instance(uuid)
            held = _held(reply, "instance", "OpenVPN instance", uuid)
            if not held.success:
                return held
            return AdapterResult.ok(data=_flat_item(reply["instance"]))
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_openvpn_instance(self, instance: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_openvpn_instance(instance, force=self._direct_write_force)
            await self._api.apply_openvpn_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="OpenVPN instance created")
        except Exception as exc:
            logger.exception("OPNsense create_openvpn_instance failed")
            return _failed(exc)

    async def update_openvpn_instance(self, uuid: str, instance: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_openvpn_instance(
                uuid, instance, force=self._direct_write_force
            )
            await self._api.apply_openvpn_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="OpenVPN instance updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_openvpn_instance failed")
            return _failed(exc)

    async def delete_openvpn_instance(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_openvpn_instance(uuid, force=self._direct_write_force)
            await self._api.apply_openvpn_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="OpenVPN instance deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_openvpn_instance failed")
            return _failed(exc)

    async def get_openvpn_sessions(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_openvpn_sessions())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def kill_openvpn_session(self, session_id: str) -> AdapterResult:
        try:
            # session_id is interpolated into the OPNsense path
            # ``/killSession/{session_id}``. Real OPNsense session IDs
            # have the shape ``<remote_ip>:<port>`` or
            # ``<remote_ip>:<port>:<cn>`` and the CN may contain
            # hyphens, dots, underscores up to 64 chars — total length
            # can exceed the 64-char ``validate_id`` cap. Use a wider,
            # session-specific validator that admits ``:`` but still
            # rejects path-traversal payloads (``..``, ``/``,
            # whitespace, control bytes).
            import re

            _SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_.\-:]{1,128}$")
            if not session_id or not _SESSION_ID_RE.match(session_id):
                raise HTTPException(400, detail="invalid openvpn_session_id format")
            # The page sends the session row's ``id`` (``<server>_<address:port>``,
            # OPNsense's searchSessions) or its common name; killSession needs the
            # server and the client apart, so the row is looked up first.
            rows = self._rows(await self._api.get_openvpn_sessions())
            found = [
                r
                for r in rows
                if isinstance(r, dict)
                and r.get("is_client")
                and session_id
                in (str(r.get("id")), str(r.get("real_address")), str(r.get("common_name")))
            ]
            if not found:
                return AdapterResult.fail(
                    f"No OpenVPN client {session_id} is connected to this OPNsense; "
                    "nothing was ended.",
                    error_code="NOT_FOUND",
                )
            if len(found) > 1:
                return AdapterResult.fail(
                    f"{len(found)} OpenVPN sessions match {session_id}; end one by its "
                    "session (server and address). Nothing was ended.",
                    error_code="CONFLICT",
                )
            row = found[0]
            address = str(row.get("real_address") or "")
            server_id = str(row.get("id") or "").split("_", 1)[0]
            common_name = str(row.get("common_name") or "")
            by = "address"
            try:
                result = await self._api.kill_openvpn_session(
                    server_id, address, force=self._direct_write_force
                )
            except OPNsenseNotFoundError:
                # OpenVPN does not match every address OPNsense lists (lab 26.7:
                # ``udp6:127.0.0.1:6475`` is not found), so OPNsense's own sessions
                # page then ends the session by the client's common name; so does
                # FreeSDN. That ends every session of that name on this server.
                if not common_name:
                    raise
                by = "common_name"
                result = await self._api.kill_openvpn_session(
                    server_id, common_name, force=self._direct_write_force
                )
            who = common_name or address
            return AdapterResult.ok(
                data={**result, "server_id": server_id, "address": address, "by": by},
                message=(
                    f"Ended the OpenVPN session of {who} ({address}). A client set to "
                    "reconnect comes back; revoke its certificate or disable its user to "
                    "keep it out."
                ),
            )
        except Exception as exc:
            logger.exception("OPNsense kill_openvpn_session failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — Aggregate (convenience)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vpn_status(self) -> AdapterResult:
        """Aggregate WireGuard + OpenVPN + IPsec status."""
        try:
            wg, wg_peers, wg_servers, ovpn, ovpn_instances, ipsec_raw = await gather_required_reads(
                self._api.get_wireguard_status(),
                self._api.get_wireguard_peers(),
                self._api.get_wireguard_servers(),
                self._api.get_openvpn_providers(),
                self._api.get_openvpn_instances(),
                self._api.get_ipsec_status(),
            )

            return AdapterResult.ok(
                data=aggregate_inventory.vpn_payload(
                    wg, wg_peers, wg_servers, ovpn, ovpn_instances, ipsec_raw
                )
            )
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — IPsec
    # ═══════════════════════════════════════════════════════════════════════

    async def get_ipsec_tunnels(self) -> AdapterResult:
        """The legacy tunnel table's phase 1 and 2 rows, then each IPsec
        Connection and its children (``ipsec_reads``), with whether each is up."""
        try:
            (
                phase1_raw,
                phase2_raw,
                connections_raw,
                children_raw,
                sessions_raw,
            ) = await asyncio.gather(
                self._api.get_ipsec_tunnels(),
                self._api.get_ipsec_phase2(),
                self._api.get_ipsec_connections(),
                self._api.get_ipsec_children(),
                self._api.get_ipsec_sessions(),
            )
            # Unwrap paginated search results to plain lists
            phase1 = self._rows(phase1_raw) if isinstance(phase1_raw, dict) else phase1_raw
            phase2 = self._rows(phase2_raw) if isinstance(phase2_raw, dict) else phase2_raw
            connections = aggregate_inventory.complete_rows(connections_raw, identity="uuid")
            children = aggregate_inventory.complete_rows(children_raw, identity="uuid")
            up = ipsec_reads.connected(aggregate_inventory.complete_rows(sessions_raw))
            installed: set[str] = set()
            for row in connections:
                if row["uuid"] in up:
                    child_sessions = await self._api.get_ipsec_child_sessions(row["uuid"])
                    installed |= ipsec_reads.installed(
                        aggregate_inventory.complete_rows(child_sessions)
                    )
            return AdapterResult.ok(
                data={
                    "phase1": (phase1 if isinstance(phase1, list) else [])
                    + ipsec_reads.connection_rows(connections, up),
                    "phase2": (phase2 if isinstance(phase2, list) else [])
                    + ipsec_reads.child_rows(children, installed),
                }
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_ipsec_status(self) -> AdapterResult:
        try:
            sad_raw, spd_raw = await gather_required_reads(
                self._api.get_ipsec_status(),
                self._api.get_ipsec_spd(),
            )
            # Unwrap paginated search results to plain lists
            sad = aggregate_inventory.sad_rows(sad_raw)
            spd = aggregate_inventory.complete_rows(spd_raw)
            return AdapterResult.ok(
                data={
                    "sad": redact_secrets(sad),
                    "spd": redact_secrets(spd),
                }
            )
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    async def connect_ipsec_tunnel(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.connect_ipsec_tunnel(uuid, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="IPsec tunnel connecting")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense connect_ipsec_tunnel failed")
            return _failed(exc)

    async def disconnect_ipsec_tunnel(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.disconnect_ipsec_tunnel(uuid, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="IPsec tunnel disconnecting")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense disconnect_ipsec_tunnel failed")
            return _failed(exc)

    async def apply_ipsec_changes(self) -> AdapterResult:
        try:
            result = await self._api.apply_ipsec_changes(force=self._direct_write_force)
            return AdapterResult.ok(data=result, message="IPsec reconfigured")
        except Exception as exc:
            logger.exception("OPNsense apply_ipsec_changes failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VPN Orchestration — push / remove tunnel config
    # ═══════════════════════════════════════════════════════════════════════

    async def push_vpn_config(
        self,
        device_id: str,
        config: dict[str, Any],
    ) -> AdapterResult:
        """
        Push VPN tunnel configuration to OPNsense.

        Dispatches based on ``config.get("vpn_type")``:
        - "wireguard": creates WireGuard server + peer
        - "ipsec": (placeholder — IPsec tunnel CRUD via OPNsense API is complex)
        - "openvpn": creates OpenVPN instance

        ``device_id`` is unused for OPNsense (it's the firewall itself).
        """
        vpn_type = pushed_vpn_type(config)

        try:
            if vpn_type == "wireguard" and is_tunnel_side(config):
                return await self._push_wireguard_link(config)
            if vpn_type == "wireguard":
                return await self._push_wireguard(config)
            elif vpn_type == "openvpn":
                return await self._push_openvpn(config)
            else:
                # IPsec or unknown — not supported
                logger.info(
                    "VPN type '%s' auto-push not yet supported on OPNsense; "
                    "config saved in DB for manual review",
                    vpn_type,
                )
                return AdapterResult.fail(
                    f"VPN type '{vpn_type}' is not supported for auto-push on OPNsense",
                    error_code="UNSUPPORTED_VPN_TYPE",
                )
        except Exception as exc:
            logger.exception("Failed to push VPN config")
            if push_unsettled(exc, made=False):
                unsettled = AdapterResult.fail(
                    f"{failure_name(exc)}; the answer was lost, so the tunnel may be on "
                    "this OPNsense: check it",
                    error_code=OUTCOME_UNKNOWN,
                )
                if isinstance(exc, OPNsenseUnusableIdError):
                    # Kept with the change: its removal must not look for the instance
                    # by its description.
                    unsettled.data = {UNUSABLE_ID: True}
                return unsettled
            return AdapterResult.fail(
                type(exc).__name__,
                error_code="VPN_PUSH_FAILED",
            )

    async def _push_wireguard(self, config: dict[str, Any]) -> AdapterResult:
        """Create WireGuard server and/or peer from tunnel config, each named with
        the tunnel's mark so ``remove_vpn_config`` finds them again."""
        tag = _tunnel_tag(config.get("tunnel_id"))
        server_cfg = _tag_wireguard(config.get("server", {}), tag)
        peer_cfg = _tag_wireguard(config.get("peer", {}), tag)
        if not server_cfg and not peer_cfg:
            # Tunnel templates are free-form, so a config with neither section is
            # common. This used to fall through to "WireGuard tunnel configured"
            # with nothing sent, and the tunnel was marked active on that answer.
            return AdapterResult.fail(
                "The tunnel config has no WireGuard server or peer section, so nothing was pushed",
                error_code="MISSING_CONFIG",
            )

        results: dict[str, Any] = {}
        errors: list[str] = []
        any_succeeded = False
        unknown = False  # a create whose answer was lost: it may be on the box

        if server_cfg:
            try:
                srv_result = await self._api.add_wireguard_server(
                    server_cfg,
                    force=self._direct_write_force,
                )
                results["server"] = srv_result
                any_succeeded = True
            except NotInEffectError as exc:
                logger.warning("OPNsense %s: WireGuard server refused: %s", self.host, exc)
                errors.append(f"Server creation failed: {exception_text(exc)}")
            except Exception as exc:
                logger.exception("WireGuard server creation failed")
                if push_unsettled(exc, made=False):
                    # The server may be on the box: nothing more is made on top of it
                    # (no peer, no apply) until someone has looked.
                    failed = AdapterResult.fail(
                        f"Server creation failed: {failure_name(exc)}; no peer was made and "
                        "nothing was applied" + UNSETTLED_SIDE,
                        error_code=OUTCOME_UNKNOWN,
                    )
                    failed.data = results
                    return failed
                errors.append(f"Server creation failed: {failure_name(exc)}")

        # A requested part refused: nothing more is made, and nothing applied (a
        # server without its peer, or a peer without its server, put a half-made side
        # in effect). What was made is named for its removal.
        if peer_cfg and not errors:
            try:
                peer_result = await self._api.add_wireguard_peer(
                    peer_cfg,
                    force=self._direct_write_force,
                )
                results["peer"] = peer_result
                any_succeeded = True
            except NotInEffectError as exc:
                logger.warning("OPNsense %s: WireGuard peer refused: %s", self.host, exc)
                errors.append(f"Peer creation failed: {exception_text(exc)}")
            except Exception as exc:
                logger.exception("WireGuard peer creation failed")
                errors.append(f"Peer creation failed: {failure_name(exc)}")
                unknown = unknown or push_unsettled(exc, made=False)

        if unknown:
            # The peer may be on the box beside what was made: nothing is applied (that
            # would put a half-made side in effect) until someone has looked.
            failed = AdapterResult.fail(
                "; ".join(errors) + "; nothing was applied" + UNSETTLED_SIDE,
                error_code=OUTCOME_UNKNOWN,
                message=("Created before the failure: " + ", ".join(results)) if results else None,
            )
            failed.data = results
            return failed

        # Applied only when every requested part was made.
        if any_succeeded and not errors:
            try:
                await self._api.apply_wireguard_changes(force=self._direct_write_force)
            except Exception as exc:
                logger.exception("OPNsense %s: applying the WireGuard changes failed", self.host)
                failed = AdapterResult.fail(
                    f"OPNsense saved {', '.join(results)}, then applying it failed "
                    f"({failure_name(exc)})" + UNSETTLED_SIDE,
                    error_code=OUTCOME_UNKNOWN,
                )
                failed.data = results
                return failed

        if errors:
            # Any requested part that failed leaves the tunnel incomplete, even
            # when another part was created: a server without its peer used to
            # come back as success, and orchestration marked the tunnel active.
            # ``data`` names what was created, so it can be found and removed.
            failed = AdapterResult.fail(
                "; ".join(errors) + ("; nothing was applied" if any_succeeded else ""),
                error_code="WIREGUARD_PUSH_PARTIAL"
                if any_succeeded
                else (OUTCOME_UNKNOWN if unknown else "WIREGUARD_PUSH_FAILED"),
                message=("Created before the failure: " + ", ".join(results)) if results else None,
            )
            failed.data = results
            return failed

        return AdapterResult.ok(data=results, message="WireGuard tunnel configured")

    async def _push_wireguard_link(self, config: dict[str, Any]) -> AdapterResult:
        """One side of a site-to-site WireGuard tunnel (``app.adapters.wireguard_link``),
        made as an instance and a peer whose ``servers`` names it (on 26.7 that ties
        them: the instance then lists the peer), both named with the tunnel's mark so
        ``remove_vpn_config`` finds them. When OPNsense refuses the peer, the
        instance made for it is deleted again.

        A side an earlier push made for the same tunnel (generate-keys made new keys, or
        a retry) is changed in place (:meth:`_change_side`); it was deleted and made new at
        every push, with what was set by hand on it (E1065). A peer left without its
        instance goes first, or a second one would sit beside it."""
        try:
            side = tunnel_side(config)
        except TunnelSideError as exc:
            return AdapterResult.fail(
                f"{exception_text(exc)}, so nothing was pushed", error_code="INVALID_CONFIG"
            )
        name = side.name
        self._sides_before.pop(name, None)
        replaced: list[str] = []
        replace_done = False  # the earlier side, if any, is gone in full
        made = False  # part of this side is on the box and was not removed again
        unsettled = False
        apply_sent = False  # the apply that would take this side in effect was sent

        try:
            await self._api.refuse_wireguard_off()
            rows = await self._side_rows()
            held = await self._held_side(side, rows)
            if held is not None:
                return await self._change_side(held, side)
            if any(row["name"] == name for row in rows["peer"]):
                await self._remove_wireguard_link(name, replaced)
            replace_done = True
            server = await self._api.add_wireguard_server(
                _instance_body(side), force=self._direct_write_force
            )
            server_uuid = str(_as_dict(server).get("uuid") or "")
            made = True
            try:
                peer = await self._api.add_wireguard_peer(
                    _instance_peer_body(side, server_uuid), force=self._direct_write_force
                )
            except Exception:
                if server_uuid:
                    try:
                        # The server this push made goes again: the apply then made
                        # nothing (``undoing_own_writes``).
                        with undoing_own_writes(1):
                            await self._api.delete_wireguard_server(
                                server_uuid, force=self._direct_write_force
                            )
                        made = False
                    except Exception:  # noqa: BLE001 - the side stays half made: said below
                        pass
                raise
            apply_sent = True
            await self._api.apply_wireguard_changes(force=self._direct_write_force)
        except OwnSideError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="CONFLICT")
        except NotInEffectError as exc:
            logger.warning("OPNsense %s: WireGuard tunnel refused: %s", self.host, exc)
            unsettled = push_unsettled(exc, made=made)
            if not replaced and not unsettled:
                return AdapterResult.fail(exception_text(exc), error_code="WIREGUARD_PUSH_FAILED")
            failure = f"OPNsense did not take the tunnel ({failure_name(exc)})"
        except Exception as exc:
            logger.exception("OPNsense %s: WireGuard tunnel push failed", self.host)
            unsettled = push_unsettled(exc, made=made)
            failure = f"OPNsense did not take the tunnel ({failure_name(exc)})"
        else:
            peer_uuid = str(_as_dict(peer).get("uuid") or "")
            self._sides_before[name] = SideBefore(side, server_uuid, peer_uuid, made=True)
            done = "configured" + (", replacing the side pushed before" if replaced else "")
            return self._side_pushed(side, server_uuid, peer_uuid, done, replaced)
        applied = True
        if replaced and (apply_sent or unsettled):
            # The apply was sent and did not come back done, or part of the new side
            # may be on the box: nothing more is sent (an apply would put that part in
            # effect), and the removed side may still be running.
            applied = False
        elif replaced and not replace_done:
            # The earlier side was removed only in part: an apply would put that part
            # in effect. Nothing more is sent.
            applied = False
        elif replaced:
            try:  # the box drops the removed side too
                await self._api.apply_wireguard_changes(force=self._direct_write_force)
            except Exception:  # noqa: BLE001 - said below
                applied = False
        note, unsure = replaced_note(
            "OPNsense", replaced, complete=replace_done, applied=applied, clean=not unsettled
        )
        failure += note
        if unsettled or unsure:
            return AdapterResult.fail(failure + UNSETTLED_SIDE, error_code=OUTCOME_UNKNOWN)
        return AdapterResult.fail(failure, error_code="WIREGUARD_PUSH_FAILED")

    async def _remove_wireguard_link(self, name: str, removed: list[str]) -> None:
        """Delete the peers, then the instances, named ``name`` (one tunnel side),
        adding each to ``removed`` as it goes."""
        for kind in ("peer", "server"):
            listed = await getattr(self._api, f"get_wireguard_{kind}s")()
            for row in self._all_rows(listed, f"WireGuard {kind}", "name"):
                uuid = str(row.get("uuid") or "")
                if uuid and row.get("name") == name:
                    await getattr(self._api, f"delete_wireguard_{kind}")(
                        uuid, force=self._direct_write_force
                    )
                    removed.append(f"wg_{kind}:{uuid}")

    # How OPNsense holds a side, for :class:`SideInPlace`: the instance and the peer by
    # their uuids, the fields as ``getServer`` and ``getClient`` give them (a search row
    # lacks some of them on older versions).

    _side_box = "OPNsense"
    _side_key = "privkey"

    async def _side_rows(self) -> dict[str, list[dict]]:
        """Every WireGuard peer and instance OPNsense lists."""
        return {
            kind: self._all_rows(
                await getattr(self._api, f"get_wireguard_{kind}s")(), f"WireGuard {kind}", "name"
            )
            for kind in ("peer", "server")
        }

    async def _held_side(
        self, side: TunnelSide, rows: dict[str, list[dict]] | None = None
    ) -> HeldSide | None:
        rows = rows or await self._side_rows()
        instance = one_tunnel("OPNsense", rows["server"], side, label="name")
        others = [row for row in rows["server"] if row is not instance]
        named = [row for row in rows["peer"] if row["name"] == side.name]
        if instance is None:
            places = [name for row in named for name in _instances_of(row, others)]
            if places:
                raise OwnSideError(peer_elsewhere("OPNsense", side.name, dict.fromkeys(places)))
            return None
        uuid = instance["uuid"]
        saved = await self._saved_item("server", uuid)
        ids = frozenset(filter(None, _chosen(saved.get("peers", []))))
        off_it = [row for row in named if row["uuid"] not in ids]
        peer = own_peer(
            "OPNsense",
            [row for row in rows["peer"] if row["uuid"] in ids],
            side,
            label="name",
            key="pubkey",
            loose=[row for row in off_it if not _instances_of(row, others)],
        )
        peer_row = {} if peer is None else await self._saved_item("peer", peer["uuid"])
        return HeldSide(uuid, peer and peer["uuid"], saved, peer_row, ids)

    async def _saved_item(self, kind: str, uuid: str) -> dict[str, Any]:
        """A WireGuard instance or peer as OPNsense has it saved."""
        answer = await getattr(self._api, f"get_wireguard_{kind}")(uuid)
        key = {"server": "server", "peer": "client"}[kind]
        if not _holds_item(answer, key):
            raise OPNsenseNotFoundError(f"OPNsense does not give the WireGuard {kind} it lists")
        return answer[key]

    def _tunnel_change(self, held: HeldSide, side: TunnelSide) -> dict[str, str]:
        row, body = held.tunnel_row, _instance_body(side)
        change = {
            k: body[k] for k in ("enabled", "port", "mtu") if _set_form(row.get(k)) != body[k]
        }
        if _set_form(row.get("pubkey")) != side.public_key:
            change |= {key: body[key] for key in ("privkey", "pubkey")}
        return change

    def _peer_change(self, held: HeldSide, side: TunnelSide) -> dict[str, str]:
        body = _instance_peer_body(side, held.tunnel)
        if held.peer is None:
            return body
        row = held.peer_row
        change = {
            key: value
            for key, value in body.items()
            if key not in ("tunneladdress", "servers") and _set_form(row.get(key)) != value
        }
        if networks(_set_form(row.get("tunneladdress")).split(",")) != set(side.networks):
            change["tunneladdress"] = body["tunneladdress"]
        servers = _set_form(row.get("servers")).split(",")
        if held.tunnel not in servers:
            change["servers"] = ",".join(filter(None, [*servers, held.tunnel]))
        return change

    def _values_before(self, row: dict[str, Any], change: dict[str, Any]) -> dict[str, str]:
        before = {key: _set_form(row.get(key)) for key in change}
        if "privkey" in before:
            before["privkey"] = key_before(before["privkey"], before["pubkey"])
        return before

    async def _save_tunnel(self, tunnel: str, values: dict[str, Any]) -> None:
        await self._api.update_wireguard_server(tunnel, values, force=self._direct_write_force)

    async def _save_peer(
        self, tunnel: str, peer: str | None, values: dict[str, Any], lost: list[str]
    ) -> str:
        force = self._direct_write_force
        if peer is None:
            answer = await self._api.add_wireguard_peer(values, force=force)
            return str(_as_dict(answer).get("uuid") or "")
        await self._api.update_wireguard_peer(peer, values, force=force)
        return peer

    async def _drop_peer(self, tunnel: str, peer: str) -> None:
        await self._api.delete_wireguard_peer(peer, force=self._direct_write_force)

    async def _apply_side(self) -> None:
        await self._api.apply_wireguard_changes(force=self._direct_write_force)

    async def _remove_pushed(
        self, device_id: str, tunnel_id: str, before: SideBefore
    ) -> AdapterResult:
        made = (before.tunnel, before.peer)
        return await self.remove_vpn_config(device_id, tunnel_id, "wireguard", made=made)

    def _side_pushed(
        self, side: TunnelSide, tunnel: str, peer: str, done: str, replaced: list[str]
    ) -> AdapterResult:
        return AdapterResult.ok(
            data={
                "server": tunnel,
                "peer": peer,
                "name": side.name,
                "public_key": side.public_key,
                "replaced": replaced,
            },
            message=f"WireGuard tunnel {side.name} {done}: listening on {side.listen_port}",
        )

    async def _push_openvpn(self, config: dict[str, Any]) -> AdapterResult:
        """Create OpenVPN instance from tunnel config."""
        instance_cfg = config.get("instance", {})
        if not instance_cfg:
            return AdapterResult.fail(
                "No OpenVPN instance config provided",
                error_code="MISSING_CONFIG",
            )
        mark = _ovpn_mark(config.get("tunnel_id"))
        if mark:
            # The tunnel's id in the description: remove_vpn_config finds it there.
            instance_cfg = {
                **instance_cfg,
                "description": f"{instance_cfg.get('description') or ''} {mark}".strip(),
            }

        result = await self._api.add_openvpn_instance(
            instance_cfg,
            force=self._direct_write_force,
        )
        try:
            await self._api.apply_openvpn_changes(force=self._direct_write_force)
        except Exception as exc:
            logger.exception("OPNsense %s: applying the OpenVPN instance failed", self.host)
            failed = AdapterResult.fail(
                f"OPNsense saved the OpenVPN instance, then applying it failed "
                f"({failure_name(exc)}); it may be running: check this OPNsense",
                error_code=OUTCOME_UNKNOWN,
            )
            failed.data = result
            return failed

        return AdapterResult.ok(
            data=result,
            message="OpenVPN tunnel configured",
        )

    async def side_renamed(self, tunnel_id: str) -> str | None:
        """Why ``remove_vpn_config`` is not to be asked: the peer a push made is on a WireGuard
        instance, and none carries the tunnel's mark: it was renamed by hand. The removal
        would take the peer off it and leave it there, running (E1102)."""
        tag = _tunnel_tag(tunnel_id)
        rows = await self._side_rows()
        mine = {
            kind: [r for r in rows[kind] if tag and f"-{r['name']}".endswith(f"-{tag}")]
            for kind in rows
        }
        if mine["server"]:
            return None
        for row in mine["peer"]:
            if places := _instances_of(row, rows["server"]):
                return peer_elsewhere("OPNsense", row["name"], places, done="removed")
        return None

    async def remove_vpn_config(
        self,
        device_id: str,
        tunnel_id: str,
        vpn_type: str | None = None,
        *,
        made: Collection[str] = (),
        made_wireguard: Collection[str] | None = None,
    ) -> AdapterResult:
        """
        Remove VPN tunnel config from OPNsense.

        Searches WireGuard servers/peers and OpenVPN instances for
        entries whose description or name contains the FreeSDN
        ``tunnel_id``.  Deletes all matches and applies changes.

        Parameters
        ----------
        device_id : str
            Device identifier (unused for OPNsense — it IS the device).
        tunnel_id : str
            FreeSDN VPN tunnel UUID to search for and remove.
        vpn_type : str | None
            Only the service a push of this type writes (the undo of that push,
            ``pushed_vpn_type``); None, every service (a teardown).
        made : Collection[str]
            The ids FreeSDN's pushes of this side gave what they made (an OpenVPN
            instance's uuid, a WireGuard instance's and peer's, from the push's answer
            or its ledger row). A saved instance with one of them is the side's
            whatever its description says now, and so is a running one no longer
            saved: an OpenVPN instance is never taken as the side's by its
            description alone. The undo of a WireGuard push
            (``vpn_type`` given) removes the WireGuard objects it names only.
        made_wireguard : Collection[str] | None
            For a teardown: the ids every WireGuard push of this side recorded for the
            instance and peer it made, or None when one of them recorded none. Given,
            the teardown removes those objects only, still carrying the tunnel's mark:
            an operator's copy keeping the name was removed with the side.
            One carrying the mark that no push recorded is left, as an error
            of the removal.

        With nothing of the tunnel saved on WireGuard or OpenVPN, that service is
        applied only when it runs the side by its name (``AdapterBase.remove_vpn_config``).
        """
        if not str(tunnel_id or "").strip():
            # Every name and description holds the empty string.
            return AdapterResult.fail(
                "No tunnel id to find the tunnel by; nothing was removed",
                error_code="INVALID_IDENTIFIER",
            )
        if vpn_type is not None and vpn_type.lower() not in ("wireguard", "openvpn"):
            # No service of that type is pushed here, so none is removed: an undo
            # asked for one must not read as done.
            return AdapterResult.fail(
                f"VPN type '{vpn_type}' is not pushed to OPNsense; nothing was removed",
                error_code="UNSUPPORTED_VPN_TYPE",
            )
        wireguard = vpn_type is None or vpn_type.lower() == "wireguard"
        openvpn = vpn_type is None or vpn_type.lower() == "openvpn"
        from app.adapters.opnsense.client import _UNSTORABLE_ID

        if any(
            not (isinstance(i, str) and i and i == i.strip()) or _UNSTORABLE_ID.search(i)
            for i in (*made, *(made_wireguard or ()))
        ):
            # An id written otherwise than OPNsense names an instance proves nothing, as
            # in a create's answer: trimmed, ``" u1 "`` took ``u1``, another instance,
            # for the side's; nor does one the ledger could
            # have changed when it stored it (a NUL, a lone surrogate, U+FFFD:).
            return AdapterResult.fail(
                "OPNsense did not remove the tunnel: an id its push recorded is not "
                "written as OPNsense names an instance, so FreeSDN cannot tell which is "
                "the side's; nothing was removed. Check the gateway",
                error_code="UNCLEAR_PUSH_ID",
            )
        made_ids = set(made)
        removed: list[str] = []
        errors: list[str] = []
        unknown = False  # a delete whose answer was lost: it may be gone or not

        def _partly(why: str) -> AdapterResult:
            # Part of the tunnel went, or its state is unknown: never a clean answer.
            failed = AdapterResult.fail(
                f"OPNsense did not remove the tunnel ({why})"
                + removal_unsettled("OPNsense", removed),
                error_code=OUTCOME_UNKNOWN,
            )
            failed.data = {"removed": removed, "tunnel_id": tunnel_id}
            return failed

        try:
            # What push_vpn_config made carries the tunnel's mark: a WireGuard name
            # ending in ``-<tag>``, an OpenVPN description holding the tunnel id.
            # Before, push used the template's names as they were and this search
            # for the tunnel id found nothing: deleting a tunnel (or undoing a
            # failed push) answered "may already be removed" and left it on the
            # firewall. Only the mark counts: an instance or peer that merely holds
            # the tunnel's id in its name or uuid ("Replacement for <id>") is not the
            # push's, and no push ever named one that way (G10-12).
            tag = _tunnel_tag(tunnel_id)
            mark = _ovpn_mark(tunnel_id)

            def ours(row: dict[str, Any]) -> bool:
                return pushed_name(row.get("name"))

            def pushed_name(name: Any) -> bool:
                # The name push_vpn_config gave a WireGuard instance or peer.
                return (
                    bool(tag)
                    and isinstance(name, str)
                    and (name == tag or name.endswith(f"-{tag}"))
                )

            if wireguard and vpn_type is not None and not made_ids:
                # The undo of a push removes what that push made, by the ids its
                # answer gave them: by the tunnel's tag it removed an earlier push's
                # peer too. Without them it cannot tell,
                # and applying WireGuard for a side still running would put someone
                # else's saved change in effect (joint): nothing is done.
                return AdapterResult.fail(
                    "OPNsense did not undo the push: its answer names nothing it "
                    "made, so FreeSDN cannot tell the push's WireGuard instance and "
                    "peer from an earlier one's; nothing was removed. Check the gateway",
                    error_code="UNCLEAR_PUSH_ID",
                )
            if wireguard:
                # Both saved searches are read whole before either kind is deleted: judged
                # apart, a complete peer search deleted the side's peer and applied
                # WireGuard while the server search was incomplete.
                wg_rows: dict[str, list[dict[str, Any]]] = {}
                for label, what, fetch in (
                    ("server", "WireGuard instance", self._api.get_wireguard_servers),
                    ("peer", "WireGuard peer", self._api.get_wireguard_peers),
                ):
                    try:
                        wg_rows[label] = self._all_rows(await fetch(), what, "name")
                    except Exception as exc:
                        # A search sends no write: its timeout or lost answer leaves
                        # nothing of the removal unknown. Taken as a lost write, a
                        # removal that had deleted nothing yet was recorded as an
                        # unknown outcome (gate 10, tracked Medium).
                        logger.exception("WireGuard %s search failed", label)
                        errors.append(f"WireGuard {label} search: {_search_failure(exc)}")
                # The undo of a push removes the objects its answer named
                # (``old-<tag>`` beside the ``s2s-<tag>`` it replaced stays). A
                # teardown whose pushes all recorded theirs removes those
                # (by the mark alone, an operator's copy keeping the name went
                # with the side); without them, what carries the mark.
                undo = vpn_type is not None
                recorded: set[str] | None = (
                    made_ids if undo else (set(made_wireguard) if made_wireguard else None)
                )

                def taken(row: dict[str, Any]) -> bool:
                    # An id the push's answer gave is the push's only while the object
                    # still carries the tunnel's mark: a wrong id in an answer named an
                    # unrelated object, and the undo deleted it.
                    if recorded is not None:
                        return str(row.get("uuid") or "") in recorded and ours(row)
                    return ours(row)

                def misnamed(row: dict[str, Any]) -> bool:
                    return (
                        recorded is not None
                        and str(row.get("uuid") or "") in recorded
                        and not ours(row)
                    )

                def unrecorded(row: dict[str, Any]) -> bool:
                    # A teardown's: the mark without a recorded id cannot tell the
                    # side's object from a copy of it.
                    return (
                        not undo
                        and recorded is not None
                        and ours(row)
                        and str(row.get("uuid") or "") not in recorded
                    )

                if len(wg_rows) == 2:
                    for label, delete in (
                        ("server", self._api.delete_wireguard_server),
                        ("peer", self._api.delete_wireguard_peer),
                    ):
                        try:
                            for row in wg_rows[label]:
                                if misnamed(row):
                                    errors.append(
                                        f"WireGuard {label} {row.get('uuid')}: the push's "
                                        "answer named it, and it does not carry this "
                                        "tunnel's mark; it was not removed"
                                    )
                                    continue
                                if unrecorded(row):
                                    errors.append(
                                        f"WireGuard {label} {row.get('uuid')}: it carries "
                                        "this tunnel's mark, and no push of the side made "
                                        "it; it was not removed. Check the gateway"
                                    )
                                    continue
                                if taken(row):
                                    uuid = row.get("uuid", "")
                                    if uuid:
                                        await delete(uuid, force=self._direct_write_force)
                                        removed.append(f"wg_{label}:{uuid}")
                        except Exception as exc:
                            logger.exception("WireGuard %s removal failed", label)
                            errors.append(f"WireGuard {label} search: {_search_failure(exc)}")
                            unknown = unknown or answer_lost(exc)

                # Apply WireGuard's changes when anything was removed, or when it
                # still runs a side the saved configuration no longer has: an earlier
                # removal deleted it, then its apply failed. 26.7 lists a running
                # instance as an ``interface`` row named in ``ifname``, and each of
                # its peers as a ``peer`` row named in ``name`` (its ``ifname`` is its
                # instance's): a row is told apart by its own name only
                # (an unnamed peer passed by its instance's name).
                def wg_side(row: dict[str, Any], _rows: list[dict[str, Any]]) -> bool | None:
                    key = {"interface": "ifname", "peer": "name"}.get(str(row.get("type")))
                    name = row.get(key) if key else None
                    if not isinstance(name, str) or not name.strip():
                        return None
                    return pushed_name(name)

                # Never while a WireGuard search or removal failed: a side removed
                # in part (its server gone, its peer still saved) was applied before
                # the removal said it was unsettled. The
                # running side stays as it was, for the operator.
                if not any(e.startswith("WireGuard") for e in errors) and (
                    any(r.startswith("wg_") for r in removed)
                    or await self._apply_unsaved(
                        "WireGuard", self._api.get_wireguard_handshakes, wg_side, errors
                    )
                ):
                    await self._api.apply_wireguard_changes(force=self._direct_write_force)

            if openvpn:
                # ── OpenVPN instances ────────────────────────────────────
                saved_ovpn: set[str] = set()
                searching = True
                try:
                    ovpn_instances = await self._api.get_openvpn_instances()
                    searching = False
                    for row in self._all_rows(ovpn_instances, "OpenVPN instance", "description"):
                        saved_ovpn.add(str(row["uuid"]))
                        description = row.get("description")
                        # With the ids the push made, those instances only: anyone can
                        # write the tunnel's mark, and an operator's replacement
                        # described "Replacement for [FreeSDN tunnel ...]" was deleted
                        # with the side. A push recorded before
                        # its ids were is still found by its mark, at the end of its
                        # description as a push writes it, never by the tunnel's id
                        # anywhere in it: another tunnel's instance described
                        # "Replacement for <id>" went with a WireGuard-only tunnel.
                        # One whose description cannot tell (the mark edited, or
                        # beside another tunnel's) was taken before; skipped, the
                        # teardown said done and it stayed:
                        # it is an error of the removal, for the operator.
                        owner = (
                            str(row["uuid"]) in made_ids
                            if made_ids
                            else _ovpn_owner(
                                description if isinstance(description, str) else "", mark
                            )
                        )
                        if owner is None:
                            errors.append(
                                f"OpenVPN instance {row['uuid']}: its description carries "
                                "this tunnel's mark, edited or beside another tunnel's, so "
                                "FreeSDN cannot tell it is the side's; check the gateway"
                            )
                            continue
                        if owner:
                            uuid = row.get("uuid", "")
                            if uuid:
                                await self._api.delete_openvpn_instance(
                                    uuid,
                                    force=self._direct_write_force,
                                )
                                removed.append(f"ovpn:{uuid}")
                except Exception as exc:
                    logger.exception("OpenVPN instance search failed")
                    errors.append(f"OpenVPN instance search: {_search_failure(exc)}")
                    # Only a delete's lost answer leaves the removal unknown; the
                    # search before them sends no write.
                    unknown = unknown or (not searching and answer_lost(exc))

                # Apply OpenVPN's changes in the same two cases. A running instance
                # whose id is a saved instance's is that instance, which is not the
                # side (the side's own was deleted above): carrying the push's mark as
                # well, it tells two stories, and FreeSDN cannot tell. One no longer
                # saved is the side's by the id the push made (``made``); its
                # description can only say that it is not (no mark of this tunnel's,
                # ``_ovpn_owner``), never that it is: anyone can write the mark.
                # Without the id, one that carries the mark, or no
                # description at all, cannot be told apart, and neither can a row
                # without a usable id: it may be the side's own, its description
                # edited. A client's session (``is_client``,
                # id ``<instance>_<address>``) is its instance's.
                def ovpn_instance(row: dict[str, Any]) -> bool | None:
                    description = row.get("description")
                    owner = (
                        _ovpn_owner(description or "", mark)
                        if description is None or isinstance(description, str)
                        else None
                    )
                    # As written: a running row naming ``" u1 "`` trimmed proved that
                    # ``u1`` ran, and OpenVPN was applied.
                    raw_id = row.get("id")
                    row_id = raw_id if isinstance(raw_id, str) and raw_id == raw_id.strip() else ""
                    if not row_id:
                        return None
                    if row_id in saved_ovpn:
                        return False if owner is False else None
                    if row_id and row_id in made_ids:
                        return True
                    if owner is False:
                        return False if _named(row, "description") else None
                    return None

                def ovpn_side(row: dict[str, Any], rows: list[dict[str, Any]]) -> bool | None:
                    if not row.get("is_client"):
                        return ovpn_instance(row)
                    parent = str(row.get("id") or "").partition("_")[0]
                    if not parent:
                        return None
                    if parent in saved_ovpn:
                        return False
                    instance = next(
                        (
                            r
                            for r in rows
                            if not r.get("is_client") and str(r.get("id") or "") == parent
                        ),
                        None,
                    )
                    return None if instance is None else ovpn_instance(instance)

                # Never while an OpenVPN search or removal failed (one of two
                # instances deleted, the other refused), as for WireGuard.
                if not any(e.startswith("OpenVPN") for e in errors) and (
                    any(r.startswith("ovpn:") for r in removed)
                    or await self._apply_unsaved(
                        "OpenVPN", self._api.get_openvpn_sessions, ovpn_side, errors
                    )
                ):
                    await self._api.apply_openvpn_changes(force=self._direct_write_force)

            if errors and (removed or unknown):
                # Removed in part (a server gone, its peer still there), or a delete
                # whose answer was lost: an undo must not count this as done.
                return _partly("; ".join(errors))

            if removed:
                return AdapterResult.ok(
                    data={"removed": removed, "tunnel_id": tunnel_id},
                    message=f"Removed {len(removed)} VPN resource(s)",
                )

            if errors:
                return AdapterResult.fail(
                    f"Errors searching VPN resources: {'; '.join(errors)}",
                    error_code="VPN_REMOVE_SEARCH_FAILED",
                )

            # Nothing found — might already be removed
            logger.info(
                "No VPN resources found for tunnel %s on device %s",
                tunnel_id,
                device_id,
            )
            return AdapterResult.ok(
                data={"removed": [], "tunnel_id": tunnel_id},
                message="No matching VPN resources found — may already be removed",
            )
        except (AdapterConnectionError, AdapterAuthenticationError) as exc:
            if removed:
                return _partly(failure_name(exc))
            raise
        except Exception as exc:
            logger.exception("Failed to remove VPN config")
            if removed or answer_lost(exc):
                # Deleted, then applying it failed; or the answer was lost.
                return _partly(failure_name(exc))
            return AdapterResult.fail(
                type(exc).__name__,
                error_code="VPN_REMOVE_FAILED",
            )

    @staticmethod
    async def _apply_unsaved(
        what: str,
        read: Callable[[], Awaitable[Any]],
        side: Callable[[dict[str, Any], list[dict[str, Any]]], bool | None],
        errors: list[str],
    ) -> bool:
        """Whether to apply ``what`` with nothing of the tunnel saved there: only when
        it runs the side by its name. Applying puts every saved change of the service
        into effect, someone else's too: a running state that cannot tell is an error
        of the removal, and nothing is applied (no record of
        FreeSDN's says enough to apply a whole service on a guess).

        ``side``: whether a running row is the tunnel's side (True), another's (False)
        or cannot be told apart (None); it gets the whole listing too. The listing is
        checked complete before anything is decided from it; a read that fails, a
        listing that is not complete and a row that cannot be told apart each say so,
        and that nothing was applied."""
        try:
            answer = await read()
        except Exception as exc:
            logger.exception("%s running state read failed", what)
            why = f"it could not be read ({_search_failure(exc)})"
        else:
            gap = _listing_gap(answer, "listing")
            if gap:
                why = gap
            else:
                rows: list[dict[str, Any]] = answer["rows"]
                verdicts = [side(row, rows) for row in rows]
                if True in verdicts:
                    return True
                if None not in verdicts:
                    return False
                why = "it runs a side FreeSDN cannot tell apart from this tunnel's"
        errors.append(f"{what} running state: {why}; nothing was applied. Check the gateway")
        return False

    # ═══════════════════════════════════════════════════════════════════════
    # Routing — Static Routes (CRUD) + Kernel Table
    # ═══════════════════════════════════════════════════════════════════════

    async def get_static_routes(self) -> AdapterResult:
        """Return list of NormalizedStaticRoute."""
        try:
            raw = await self._api.get_static_routes()
            routes = []
            for row in self._rows(raw):
                routes.append(
                    NormalizedStaticRoute(
                        uuid=row.get("uuid", ""),
                        network=row.get("network", ""),
                        gateway=row.get("gateway", ""),
                        description=row.get("descr", row.get("description", "")),
                        # 26.7 answers ``enabled``; 26.1 and older ``disabled``.
                        enabled=str(row["enabled"]) != "0"
                        if "enabled" in row
                        else str(row.get("disabled", "0")) != "1",
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"routes": routes, "count": len(routes)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_static_route(self, uuid: str) -> AdapterResult:
        try:
            return _held(await self._api.get_static_route(uuid), "route", "static route", uuid)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_static_route(self, route: dict[str, Any]) -> AdapterResult:
        try:
            result = await self._api.add_static_route(route, force=self._direct_write_force)
            if (
                unloaded := await self._loaded(self._api.apply_route_changes, "its routes")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Static route created")
        except Exception as exc:
            logger.exception("OPNsense create_static_route failed")
            return _failed(exc)

    async def update_static_route(self, uuid: str, route: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.update_static_route(
                uuid, route, force=self._direct_write_force
            )
            if (
                unloaded := await self._loaded(self._api.apply_route_changes, "its routes")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Static route updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_static_route failed")
            return _failed(exc)

    async def delete_static_route(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            result = await self._api.delete_static_route(uuid, force=self._direct_write_force)
            if (
                unloaded := await self._loaded(self._api.apply_route_changes, "its routes")
            ) is not None:
                return unloaded
            return AdapterResult.ok(data=result, message="Static route deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_static_route failed")
            return _failed(exc)

    async def get_routing_table(self) -> AdapterResult:
        """Kernel routing table (NormalizedRoutingTable)."""
        try:
            raw = await self._api.get_routing_table()
            entries = []
            rows = (
                raw
                if isinstance(raw, list)
                else raw.get("routes", [])
                if isinstance(raw, dict)
                else []
            )
            for row in rows:
                if not isinstance(row, dict):
                    continue
                entries.append(
                    NormalizedRoutingTable(
                        destination=row.get("destination", ""),
                        gateway=row.get("gateway", ""),
                        flags=row.get("flags", ""),
                        interface=row.get("netif", row.get("interface", "")),
                        mtu=int(row["mtu"]) if row.get("mtu") else None,
                        protocol=row.get("proto", ""),
                        type=row.get("type", ""),
                    ).model_dump()
                )
            return AdapterResult.ok(data={"routing_table": entries, "count": len(entries)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Gateway
    # ═══════════════════════════════════════════════════════════════════════

    async def get_gateway_status(self) -> AdapterResult:
        """Join complete gateway status and active-default configuration reads."""
        try:
            status, routing = await asyncio.gather(
                self._api.get_gateway_status(), self._api.get_gateway_inventory()
            )
            return AdapterResult.ok(data=gateway_health(status, routing))
        except Exception as exc:
            logger.warning("OPNsense gateway health unavailable: %s", type(exc).__name__)
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Services
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> AdapterResult:
        """Return list of NormalizedService."""
        try:
            raw = await self._api.get_services()
            services = []
            # OPNsense /api/core/service/search returns paginated {rows:[...]}
            items = (
                raw if isinstance(raw, list) else self._rows(raw) if isinstance(raw, dict) else []
            )
            for svc in items:
                if not isinstance(svc, dict):
                    continue
                running = str(svc.get("running", "0")) == "1" or svc.get("status") == "running"
                services.append(
                    NormalizedService(
                        name=svc.get("name", ""),
                        description=svc.get("description", ""),
                        status=ServiceStatus.RUNNING if running else ServiceStatus.STOPPED,
                        running=running,
                        pid=int(svc["pid"]) if svc.get("pid") else None,
                        raw=svc,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"services": services, "count": len(services)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def start_service(self, name: str) -> AdapterResult:
        try:
            from app.adapters.validation import validate_id

            validate_id(name, label="service_name")
            result = await self._api.start_service(name, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message=f"Service {name} started")
        except Exception as exc:
            logger.exception("OPNsense start_service failed")
            return _failed(exc)

    async def stop_service(self, name: str) -> AdapterResult:
        try:
            from app.adapters.validation import validate_id

            validate_id(name, label="service_name")
            result = await self._api.stop_service(name, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message=f"Service {name} stopped")
        except Exception as exc:
            logger.exception("OPNsense stop_service failed")
            return _failed(exc)

    async def restart_service(self, name: str) -> AdapterResult:
        try:
            from app.adapters.validation import validate_id

            validate_id(name, label="service_name")
            result = await self._api.restart_service(name, force=self._direct_write_force)
            return AdapterResult.ok(data=result, message=f"Service {name} restarted")
        except Exception as exc:
            logger.exception("OPNsense restart_service failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # IDS / IPS — Suricata
    # ═══════════════════════════════════════════════════════════════════════

    @staticmethod
    def _parse_opnsense_multi_select(raw_val: Any) -> list[str]:
        """Parse OPNsense multi-select field.

        These come as either:
          - a comma-separated string: "wan,lan,opt1"
          - a dict of {key: {value: label, selected: 0|1}}
        Returns human-readable labels for selected items (or all if none selected).
        """
        if isinstance(raw_val, dict):
            selected = [
                v.get("value", k)
                for k, v in raw_val.items()
                if isinstance(v, dict) and str(v.get("selected", "0")) == "1"
            ]
            if selected:
                return selected
            # Nothing explicitly selected — return all labels
            return [v.get("value", k) for k, v in raw_val.items() if isinstance(v, dict)]
        if isinstance(raw_val, str) and raw_val:
            return [i.strip() for i in raw_val.split(",") if i.strip()]
        return []

    async def get_ids_settings(self) -> AdapterResult:
        """Return NormalizedIDSSettings."""
        try:
            raw = await self._api.get_ids_settings()
            ids_data = raw.get("ids", raw) if isinstance(raw, dict) else {}
            general = ids_data.get("general", ids_data)
            # IDS model (OPNsense core stable/26.7): IPS is a capture ``mode``
            # (netmap or divert; pcap only detects), not an ``ips`` flag; the
            # matcher is ``MPMAlgo`` and promiscuous mode ``promisc``. Older
            # names are still read. Interfaces are keys (``wan``), which a
            # write needs, not labels.
            mode = _selected_option(general.get("mode"))
            settings = NormalizedIDSSettings(
                enabled=str(general.get("enabled", "0")) == "1",
                ips_mode=mode in _IDS_IPS_MODES or str(general.get("ips", "0")) == "1",
                interfaces=_selected_keys(general.get("interfaces", "")),
                pattern_matcher=_selected_option(
                    general.get("MPMAlgo", general.get("pattern_matcher", ""))
                ),
                promiscuous_mode=str(general.get("promisc", general.get("promiscmode", "0")))
                == "1",
                home_networks=self._parse_opnsense_multi_select(general.get("homenet", "")),
            )
            return AdapterResult.ok(data=settings.model_dump())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def _current_ids_mode(self) -> str:
        raw = await self._api.get_ids_settings()
        ids_data = raw.get("ids", raw) if isinstance(raw, dict) else {}
        general = ids_data.get("general", ids_data) if isinstance(ids_data, dict) else {}
        return _selected_option(general.get("mode")) if isinstance(general, dict) else ""

    async def update_ids_settings(self, settings: dict[str, Any]) -> AdapterResult:
        """``settings`` in OPNsense's shape, ``{"ids": {"general": {...}}}``
        (``vendor_body(..., "ids_settings")``). ``mode: "ips"`` keeps the IPS
        capture mode the firewall uses (netmap or divert), netmap otherwise."""
        ids = settings.get("ids") if isinstance(settings, dict) else None
        general = ids.get("general") if isinstance(ids, dict) else None
        if not isinstance(general, dict):
            # The API's shape posted here was ignored by OPNsense (it reads
            # only ``ids``): refuse instead of answering "updated".
            return AdapterResult.fail(
                "OPNsense IDS settings go under ids.general", error_code="INVALID_CONFIG"
            )
        try:
            if general.get("mode") == "ips":
                current = await self._current_ids_mode()
                mode = current if current in _IDS_IPS_MODES else "netmap"
                settings = {**settings, "ids": {**ids, "general": {**general, "mode": mode}}}
            result = await self._api.update_ids_settings(settings, force=self._direct_write_force)
            await self._api.apply_ids_changes(force=self._direct_write_force)
            # "stopped" is IDS turned on with Suricata not running: the apply
            # started it and it did not come up (a rule or interface it rejects).
            state = await self._ids_state(until=lambda s: s != "stopped")
            if state == "stopped":
                return AdapterResult.fail(
                    "OPNsense saved and applied the IDS settings, but Suricata is not "
                    "running. OPNsense logs why under Services > Intrusion Detection > "
                    "Log File."
                )
            return AdapterResult.ok(
                data={**result, "status": state} if isinstance(result, dict) else result,
                message="IDS settings updated",
            )
        except Exception as exc:
            logger.exception("OPNsense update_ids_settings failed")
            return _failed(exc)

    async def _ids_state(self, until: Callable[[str], bool] | None = None) -> str:
        """IDS's state as OPNsense reports it: "running", "stopped" (turned on, not
        running) or "disabled" (turned off). With ``until``, reads again a few times
        until it holds."""
        state = ""
        for attempt in range(_IDS_SETTLE_READS if until else 1):
            if attempt:
                await asyncio.sleep(_IDS_SETTLE_S)
            raw = await self._api.get_ids_status()
            state = str(raw.get("status") or "").strip() if isinstance(raw, dict) else ""
            if until is None or until(state):
                break
        return state

    async def get_ids_alerts(self, limit: int = 500) -> AdapterResult:
        """Return list of NormalizedIDSAlert.

        ``limit`` clamped at 5000 — high-volume IDS deployments
        (ransomware burst, port scan storm) can produce 100k+ alerts
        and the uncapped path would pull all of them in one request.

        OPNsense's rows have no severity (it writes the signature's text over
        Suricata's ``alert`` object), so it is the rule's (``_rule_severities``).
        "medium" for an alert whose rule gave none, which is no statement about it.
        """
        bounded = max(1, min(int(limit), 5000))
        try:
            raw = await self._api.get_ids_alerts(bounded)
            rows = self._rows(raw)
            of_rule = await self._rule_severities(rows)
            alerts = []
            for row in rows:
                sid = _ids_sid(row)
                alerts.append(
                    NormalizedIDSAlert(
                        timestamp=row.get("timestamp", ""),
                        severity=_ids_severity(row.get("alert_severity"))
                        or of_rule.get(sid)
                        or IDSAlertSeverity.MEDIUM,
                        alert_sid=sid,
                        alert_msg=row.get("alert", row.get("alert_msg", "")),
                        alert_category=row.get("alert_category", ""),
                        source_ip=row.get("src_ip", ""),
                        source_port=int(row["src_port"]) if row.get("src_port") else None,
                        destination_ip=row.get("dest_ip", ""),
                        destination_port=int(row["dest_port"]) if row.get("dest_port") else None,
                        protocol=row.get("proto", ""),
                        interface=row.get("in_iface", ""),
                        action=str(row.get("alert_action") or row.get("action") or ""),
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(
                data={"alerts": alerts, **_counted(raw, len(rows), len(alerts))}
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def _rule_severities(self, rows: list[dict[str, Any]]) -> dict[str, IDSAlertSeverity]:
        """The severity of the rules behind ``rows``, by signature id: the priority of the
        rule's class (E216). Each rule is looked up once a day per firewall, at most
        ``_IDS_LOOKUPS`` of them and ``_IDS_LOOKUP_S`` seconds in one read, newest alerts
        first; the next read goes on. A lookup that fails ends them for this read and
        never fails the alerts."""
        now = time.monotonic()
        box = (self.host, self._api.port)
        sids = dict.fromkeys(
            sid
            for row in rows
            if (sid := _ids_sid(row)).isdigit() and _ids_severity(row.get("alert_severity")) is None
        )

        def held(sid: str) -> bool:
            read = _IDS_RULE_SEVERITY.get((*box, sid))
            return read is not None and now - read[0] < _IDS_RULE_TTL_S

        try:
            async with asyncio.timeout(_IDS_LOOKUP_S):
                for sid in [s for s in sids if not held(s)][:_IDS_LOOKUPS]:
                    rule = await self._api.get_ids_rule(sid)
                    if len(_IDS_RULE_SEVERITY) >= _IDS_RULES_KEPT:
                        _IDS_RULE_SEVERITY.clear()
                    _IDS_RULE_SEVERITY[(*box, sid)] = (
                        now,
                        _ids_severity(_IDS_CLASS_PRIORITY.get(str(rule.get("classtype")))),
                    )
        except Exception as exc:  # noqa: BLE001 - the alerts are shown either way
            logger.warning(
                "OPNsense %s: the severity of some IDS rules is not known (%s)",
                self.host,
                type(exc).__name__,
            )
        found = {sid: _IDS_RULE_SEVERITY.get((*box, sid), (now, None))[1] for sid in sids}
        return {sid: severity for sid, severity in found.items() if severity is not None}

    async def get_ids_rulesets(self) -> AdapterResult:
        """The rulesets OPNsense offers (``ids/settings/listRulesets``), as the IDS tab's
        rows: ``name`` (its file), ``description``, ``enabled`` and ``downloaded`` (when
        its file was last fetched; empty before the first download).

        It read ``getRulesetproperties``, the ruleset-properties settings (``{"properties":
        []}`` on the lab 26.7 box, 2026-12-07), so the tab never listed the 68 rulesets the
        box offers.
        """
        try:
            rows = await self._api.list_ids_rulesets()
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)
        rulesets = [
            {
                "name": str(row.get("filename") or ""),
                "description": str(row.get("description") or ""),
                "enabled": str(row.get("enabled")) == "1",
                "downloaded": str(row.get("modified_local") or ""),
                "documentation_url": str(row.get("documentation_url") or ""),
            }
            for row in rows
        ]
        return AdapterResult.ok(data={"rulesets": rulesets, "count": len(rulesets)})

    async def get_ids_rules(
        self, *, page: int | None = None, page_size: int = 100, search: str = ""
    ) -> AdapterResult:
        try:
            if page is None:
                return AdapterResult.ok(data=await self._api.get_ids_rules())
            return AdapterResult.ok(
                data=await self._api.get_ids_rules(page=page, page_size=page_size, search=search)
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def toggle_ids_rule(self, sid: str, enabled: bool | None = None) -> AdapterResult:
        try:
            from app.adapters.validation import validate_id

            validate_id(sid, label="ids_sid")
            # An unknown SID raises (OPNsense answers an empty list, nothing changed).
            result = await self._api.toggle_ids_rule(sid, enabled, force=self._direct_write_force)
            # toggleRule only edits the config; Suricata keeps the old rule set
            # until the rules are reloaded (the GUI's Apply on the Rules tab).
            # Direct writes take effect at once, like the firewall rule writes.
            try:
                await self._api.reload_ids_rules(force=self._direct_write_force)
            except NotAppliedError:
                # Lab 26.7: the reload is `installRules.py && pkill -USR2 suricata`;
                # with Suricata not running (IDS turned off, the default) the signal
                # fails ("Error (1)") although the change is saved. OPNsense installs
                # the rules again whenever IDS is applied, so it takes effect then.
                state = await self._ids_state()
                if state == "running":
                    raise
                done = {True: "turned on", False: "turned off", None: "changed"}[enabled]
                why = "IDS is turned off" if state == "disabled" else "Suricata is not running"
                return AdapterResult.ok(
                    data={**_as_dict(result), "reloaded": False, "status": state},
                    message=(
                        f"IDS rule {sid} {done} in OPNsense's settings. {why}, so nothing "
                        "was reloaded: the rule takes effect when IDS is next applied."
                    ),
                )
            return AdapterResult.ok(
                data={**_as_dict(result), "reloaded": True},
                message="IDS rule changed and rules reloaded",
            )
        except Exception as exc:
            logger.exception("OPNsense toggle_ids_rule failed")
            return _failed(exc)

    async def drop_ids_alert_log(self, filename: str = "eve.json") -> AdapterResult:
        """Empty the current alert log (``eve.json``) or delete a rotated one."""
        try:
            result = await self._api.drop_ids_alert_log(filename, force=self._direct_write_force)
        except ValueError as exc:
            return AdapterResult.fail(exception_text(exc), error_code="INVALID_CONFIG")
        except Exception as exc:
            logger.exception("OPNsense drop_ids_alert_log failed")
            return _failed(exc)
        if not result.get("dropped"):
            return AdapterResult.ok(
                data={**result, "already_absent": True},
                message="There is no IDS alert log to clear",
            )
        return AdapterResult.ok(data=result, message="IDS alert log cleared")

    async def get_ids_status(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_ids_status())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # Start, stop and restart answer "OK" whatever happened (the lab's 26.7: a
    # start with IDS turned off leaves Suricata stopped), so the state is read
    # before and after and the answer is what OPNsense then reports.

    async def start_ids(self) -> AdapterResult:
        try:
            state = await self._ids_state()
            if state == "disabled":
                raise IdsOffError()
            if state == "running":
                return AdapterResult.ok(
                    data={"status": state, "already_running": True},
                    message="IDS was already running",
                )
            await self._api.start_ids(force=self._direct_write_force)
            return await self._ids_came_up("started")
        except Exception as exc:
            logger.exception("OPNsense start_ids failed")
            return _failed(exc)

    async def stop_ids(self) -> AdapterResult:
        try:
            state = await self._ids_state()
            if state in ("disabled", "stopped"):
                return AdapterResult.ok(
                    data={"status": state, "already_stopped": True},
                    message=(
                        "IDS is turned off in its settings and was not running"
                        if state == "disabled"
                        else "IDS was not running"
                    ),
                )
            await self._api.stop_ids(force=self._direct_write_force)
            state = await self._ids_state(until=lambda s: s != "running")
            if state == "running":
                return AdapterResult.fail("OPNsense did not stop Suricata: it is still running.")
            return AdapterResult.ok(data={"status": state}, message="IDS stopped")
        except Exception as exc:
            logger.exception("OPNsense stop_ids failed")
            return _failed(exc)

    async def restart_ids(self) -> AdapterResult:
        try:
            if await self._ids_state() == "disabled":
                raise IdsOffError()
            await self._api.restart_ids(force=self._direct_write_force)
            return await self._ids_came_up("restarted")
        except Exception as exc:
            logger.exception("OPNsense restart_ids failed")
            return _failed(exc)

    async def _ids_came_up(self, done: str) -> AdapterResult:
        state = await self._ids_state(until=lambda s: s == "running")
        if state != "running":
            return AdapterResult.fail(
                f"OPNsense answered the request, but Suricata is {state or 'not running'}. "
                "OPNsense logs why under Services > Intrusion Detection > Log File."
            )
        return AdapterResult.ok(data={"status": state}, message=f"IDS {done}")

    async def update_ids_rules(self) -> AdapterResult:
        """Download the enabled rulesets and install them (the GUI's "Download & Update
        Rules"). OPNsense waits for the download, so this reports the rulesets as it
        then shows them: each enabled ruleset with the date its file was downloaded."""
        try:
            result = await self._api.update_ids_rules_download(force=self._direct_write_force)
            rows = await self._api.list_ids_rulesets()
        except Exception as exc:
            logger.exception("OPNsense update_ids_rules failed")
            return _failed(exc)
        rulesets = [
            {
                "filename": str(r.get("filename") or ""),
                "description": str(r.get("description") or ""),
                "downloaded": r.get("modified_local") or None,
            }
            for r in rows
            if str(r.get("enabled")) == "1"
        ]
        data = {"status": str(_as_dict(result).get("status") or "").strip(), "rulesets": rulesets}
        if not rulesets:
            return AdapterResult.ok(
                data=data,
                message="No IDS ruleset is enabled on OPNsense, so there was nothing to download",
            )
        # Lab 26.7: the action ignores errors, so a ruleset OPNsense never managed to
        # download has no date even after an "OK".
        missing = [r["filename"] for r in rulesets if not r["downloaded"]]
        if missing:
            return AdapterResult.fail(
                f"OPNsense did not download {', '.join(missing)}; its log "
                "(System > Log Files > General) says why"
            )
        count = len(rulesets)
        return AdapterResult.ok(
            data=data,
            message=f"IDS rules updated: {count} ruleset{'s' if count != 1 else ''} "
            "downloaded and installed",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Traffic Shaper (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_shaper_pipes(self) -> AdapterResult:
        """Return list of NormalizedTrafficPipe."""
        try:
            raw = await self._api.get_shaper_pipes()
            pipes = []
            for row in self._rows(raw):
                pipes.append(
                    NormalizedTrafficPipe(
                        uuid=row.get("uuid", ""),
                        description=row.get("description", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        bandwidth=int(row["bandwidth"]) if row.get("bandwidth") else None,
                        # TrafficShaper model field (was read as bandwidth_Metric).
                        bandwidth_metric=row.get("bandwidthMetric") or "Kbit",
                        queue_size=int(row["queue"]) if row.get("queue") else None,
                        mask=row.get("mask", ""),
                        delay_ms=int(row["delay"]) if row.get("delay") else None,
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"pipes": pipes, "count": len(pipes)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_shaper_pipe(self, pipe: dict[str, Any]) -> AdapterResult:
        if refusal := _shaper_refusal(pipe, "pipe"):
            return refusal
        try:
            restore_to = await self._restore_point()
            result = await self._api.add_shaper_pipe(pipe, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper pipe created")
        except Exception as exc:
            logger.exception("OPNsense create_shaper_pipe failed")
            return _nat_failed(exc)

    async def update_shaper_pipe(self, uuid: str, pipe: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_shaper_pipe(uuid, pipe, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper pipe updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_shaper_pipe failed")
            return _nat_failed(exc)

    async def delete_shaper_pipe(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.delete_shaper_pipe(uuid, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper pipe deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_shaper_pipe failed")
            return _nat_failed(exc)

    async def get_shaper_queues(self) -> AdapterResult:
        """List traffic shaper queues."""
        try:
            raw = await self._api.get_shaper_queues()
            queues = []
            for row in self._rows(raw):
                queues.append(
                    NormalizedTrafficQueue(
                        uuid=row.get("uuid", ""),
                        description=row.get("description", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        pipe=row.get("pipe", ""),
                        weight=int(row["weight"]) if row.get("weight") else None,
                        mask=row.get("mask", ""),
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"queues": queues, "count": len(queues)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_shaper_queue(self, queue: dict[str, Any]) -> AdapterResult:
        if refusal := _shaper_refusal(queue, "queue"):
            return refusal
        try:
            restore_to = await self._restore_point()
            result = await self._api.add_shaper_queue(queue, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper queue created")
        except Exception as exc:
            logger.exception("OPNsense create_shaper_queue failed")
            return _nat_failed(exc)

    async def update_shaper_queue(self, uuid: str, queue: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_shaper_queue(
                uuid, queue, force=self._direct_write_force
            )
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper queue updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_shaper_queue failed")
            return _nat_failed(exc)

    async def delete_shaper_queue(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.delete_shaper_queue(uuid, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper queue deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_shaper_queue failed")
            return _nat_failed(exc)

    async def _shaper_queue_ids(self) -> set[str]:
        """The queue uuids, to tell a rule's queue target from a pipe target."""
        try:
            raw = await self._api.get_shaper_queues()
        except Exception:
            logger.warning("OPNsense shaper queues unreadable; rule targets read as pipes")
            return set()
        return {str(row.get("uuid")) for row in self._rows(raw) if row.get("uuid")}

    async def get_shaper_rules(self) -> AdapterResult:
        """List traffic shaper rules."""
        try:
            raw = await self._api.get_shaper_rules()
            queue_ids = await self._shaper_queue_ids()
            rules = []
            for row in self._rows(raw):
                # ``target`` is a pipe or a queue (one relation field).
                target = str(row.get("target") or "")
                rules.append(
                    NormalizedTrafficRule(
                        uuid=row.get("uuid", ""),
                        description=row.get("description", ""),
                        enabled=str(row.get("enabled", "1")) == "1",
                        # Was never read, so every rule read "both" and the
                        # edit dialog offered the wrong direction (seen
                        # 2026-12-07).
                        direction=_SHAPER_DIRECTION_READ.get(
                            str(row.get("direction") or "").lower(),
                            TrafficShaperDirection.BOTH,
                        ),
                        interface=row.get("interface", ""),
                        protocol=row.get("proto", ""),
                        source=row.get("source", ""),
                        source_port=row.get("src_port", ""),
                        destination=row.get("destination", ""),
                        destination_port=row.get("dst_port", ""),
                        target_pipe="" if target in queue_ids else target,
                        target_queue=target if target in queue_ids else "",
                        sequence=int(row["sequence"]) if row.get("sequence") else None,
                        raw=row,
                    ).model_dump()
                )
            return AdapterResult.ok(data={"rules": rules, "count": len(rules)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def create_shaper_rule(self, rule: dict[str, Any]) -> AdapterResult:
        if refusal := _shaper_refusal(rule, "rule"):
            return refusal
        try:
            restore_to = await self._restore_point()
            result = await self._api.add_shaper_rule(rule, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper rule created")
        except Exception as exc:
            logger.exception("OPNsense create_shaper_rule failed")
            return _nat_failed(exc)

    async def update_shaper_rule(self, uuid: str, rule: dict[str, Any]) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.update_shaper_rule(uuid, rule, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper rule updated")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_shaper_rule failed")
            return _nat_failed(exc)

    async def delete_shaper_rule(self, uuid: str) -> AdapterResult:
        try:
            self._validate_uuid(uuid)
            restore_to = await self._restore_point()
            result = await self._api.delete_shaper_rule(uuid, force=self._direct_write_force)
            await self._api.apply_shaper_changes(
                force=self._direct_write_force, restore_to=restore_to
            )
            return AdapterResult.ok(data=result, message="Shaper rule deleted")
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_shaper_rule failed")
            return _nat_failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics
    # ═══════════════════════════════════════════════════════════════════════

    async def run_ping(self, host: str, count: int = 3) -> AdapterResult:
        """Ping ``host`` from the firewall (``count`` clamped to 1-10); see the
        client's ``ping`` for how 26.x runs it."""
        try:
            self._validate_host(host)
            count = max(1, min(count, 10))
            row = await self._api.ping(host, count)
            error = str(row.get("last_error") or "")
            if error and not row.get("send"):
                return AdapterResult.fail(f"Ping to {host} failed: {error}")
            if not row:
                return AdapterResult.fail(f"OPNsense gave no ping result for {host}")
            return AdapterResult.ok(data=self._ping_result(row, host))
        except ValueError as exc:
            return _failed(exc)
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.warning("OPNsense ping to %s failed: %s", host, exc)
            return _failed(exc)

    @staticmethod
    def _ping_result(row: dict[str, Any], target: str) -> dict[str, Any]:
        """A ping job's row (26.x ``searchJobs``) as FreeSDN reports a ping."""

        def number(key: str) -> float | None:
            value = str(row.get(key) if row.get(key) is not None else "").rstrip("%")
            try:
                return float(value)
            except ValueError:
                return None

        sent, received = row.get("send"), row.get("received")
        return {
            "target": target,
            "packets_sent": sent if isinstance(sent, int) else None,
            "packets_received": received if isinstance(received, int) else None,
            "loss_pct": number("loss"),
            "min_ms": number("min"),
            "avg_ms": number("avg"),
            "max_ms": number("max"),
            "stddev_ms": number("std-dev"),
            "error": row.get("last_error") or None,
        }

    async def run_traceroute(self, host: str) -> AdapterResult:
        """Trace the route to ``host`` from the firewall: its hops in order, or why
        there are none (OPNsense's own words, e.g. an unknown host)."""
        try:
            self._validate_host(host)
            reply = await self._api.traceroute(host)
            response = reply.get("response") if isinstance(reply, dict) else None
            if not isinstance(response, dict):
                return AdapterResult.fail(f"OPNsense gave no traceroute for {host}")
            notice = str(response.get("notice") or "").strip()
            rows = [r for r in response.get("rows") or [] if isinstance(r, dict)]
            if not rows:
                return AdapterResult.fail(
                    f"Traceroute to {host} failed: {notice or 'no hops answered'}"
                )
            hops = [_traceroute_hop(r) for r in rows]
            return AdapterResult.ok(data={"target": host, "hops": hops, "notice": notice})
        except ValueError as exc:
            return _failed(exc)
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.warning("OPNsense traceroute to %s failed: %s", host, exc)
            return _failed(exc)

    async def run_dns_lookup(self, hostname: str) -> AdapterResult:
        from app.adapters.opnsense.diagnostic_reads import dns_answer

        try:
            self._validate_host(hostname)
            raw = await self._api.dns_lookup(hostname)
        except ValueError as exc:
            return _failed(exc)
        except Exception:
            return AdapterResult.fail("DNS lookup operation failed")
        data, reason = dns_answer(hostname, raw)
        if data is None:
            return AdapterResult.fail(reason or "DNS lookup operation failed")
        return AdapterResult.ok(data=data)

    async def get_connections(self) -> AdapterResult:
        """The PF state table, as the diagnostics page's connection rows."""
        from app.adapters.opnsense.diagnostic_reads import STATE_ROWS, connections

        try:
            raw = await self._api.get_connections(limit=STATE_ROWS)
            return AdapterResult.ok(data=connections(raw, STATE_ROWS))
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_pf_info(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=_pf_info(await self._api.get_pf_info()))
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_pf_statistics(self) -> AdapterResult:
        try:
            raw = await self._api.get_pf_statistics()
            info = raw.get("info") if isinstance(raw, dict) else None
            if not isinstance(info, dict):
                raise ValueError("OPNsense reported no pf statistics")
            return AdapterResult.ok(data=info)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_temperature(self) -> AdapterResult:
        try:
            reading = _temperature(await self._api.get_temperature())
            if reading is None:
                # A VM (the lab box) has no sensor: answered [] (a 501, not "0 C").
                return AdapterResult.fail(
                    "This OPNsense reports no temperature sensor", error_code="NOT_SUPPORTED"
                )
            return AdapterResult.ok(data=reading)
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_disk_usage(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=_disk_usage(await self._api.get_disk_usage()))
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Logs
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_log(self, limit: int = 100) -> AdapterResult:
        # Clamp at 5000 to prevent uncapped log requests from blocking
        # the worker on a multi-minute controller query + 200MB parse.
        # Some OPNsense versions treat very large ``limit`` as
        # "no limit" — the cap here is enforced regardless of what the
        # caller passes.
        bounded = max(1, min(int(limit), 5000))
        try:
            return AdapterResult.ok(data=await self._api.get_system_log(bounded))
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_firewall_log(self, limit: int = 100) -> AdapterResult:
        bounded = max(1, min(int(limit), 5000))
        try:
            return AdapterResult.ok(data=await self._api.get_firewall_log(bounded))
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_traffic_stats(self) -> AdapterResult:
        try:
            return AdapterResult.ok(data=await self._api.get_traffic_stats())
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Cron (scheduled jobs)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_cron_jobs(self) -> AdapterResult:
        """Return cron jobs from OPNsense."""
        try:
            raw = await self._api.get_cron_jobs()
            # OPNsense /api/cron/settings/searchJobs returns {rows: [...], rowCount: N}
            rows = (
                self._rows(raw) if isinstance(raw, dict) else raw if isinstance(raw, list) else []
            )
            cron_jobs = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                # Build human-readable schedule or use %command as description
                cron_jobs.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "description": r.get("%command", r.get("description", "")),
                        "command": r.get("command", ""),
                        "origin": r.get("origin", ""),
                        "minutes": r.get("minutes", "*"),
                        "hours": r.get("hours", "*"),
                        "days": r.get("days", "*"),
                        "months": r.get("months", "*"),
                        "weekdays": r.get("weekdays", "*"),
                        "who": r.get("who", "root"),
                        "enabled": r.get("enabled", "0") == "1",
                    }
                )
            return AdapterResult.ok(data={"cron_jobs": cron_jobs, "count": len(cron_jobs)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Tailscale VPN
    # ═══════════════════════════════════════════════════════════════════════

    async def _mesh_status(self, path: str, service: Any) -> Any:
        """The mesh status of a VPN plugin, which the rest stands without: None when it
        cannot be read, so the settings and the service still show. A ``service`` that is
        stopped is not asked: OPNsense waits up to 10 s for it, and nothing comes (E1044)."""
        if not plugin_reads.service_running(service):
            return None
        try:
            return await self._api.get(path)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.info("OPNsense optional plugin read failed (%s)", type(exc).__name__)
            return None

    async def get_tailscale_status(self) -> AdapterResult:
        """os-tailscale: settings, service and the tailnet (``tailscale status --json``)."""
        try:
            components = await gather_required_reads(
                self._api.get("/api/tailscale/settings/get"),
                self._api.get("/api/tailscale/service/status"),
            )
            tailnet = await self._mesh_status("/api/tailscale/status/status", components[1])
            return AdapterResult.ok(
                data={"tailscale": plugin_reads.tailscale(*components, tailnet)}
            )
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    async def get_netbird_status(self) -> AdapterResult:
        """os-netbird: settings, service and the mesh (``netbird status --json``). Never
        ``authentication/get``, which holds the setup key."""
        try:
            components = await gather_required_reads(
                self._api.get("/api/netbird/settings/get"),
                self._api.get("/api/netbird/service/status"),
            )
            mesh = await self._mesh_status("/api/netbird/status/status", components[1])
            return AdapterResult.ok(data={"netbird": plugin_reads.netbird(*components, mesh)})
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VLAN / LAGG / Virtual IP Devices
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vlan_devices(self) -> AdapterResult:
        """Return VLAN device configurations from OPNsense."""
        try:
            raw = await self._api.post(
                "/api/interfaces/vlan_settings/searchItem",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            vlans = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                # Lab 26.7: once the VLAN is assigned, the search row shows its device
                # with the interface's description ("vlan01 [GUESTS]"); getItem and
                # every other API say "vlan01". A device name has no spaces.
                device = str(r.get("vlanif") or "").strip().split(" ", 1)[0]
                vlans.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "device": device,
                        "parent": r.get("if", ""),
                        "parent_label": r.get("%if", ""),
                        "tag": int(r["tag"]) if r.get("tag") else 0,
                        "priority": r.get("%pcp", r.get("pcp", "")),
                        "proto": r.get("proto", "802.1q"),
                        "description": r.get("descr", ""),
                    }
                )
            return AdapterResult.ok(data={"vlans": vlans, "count": len(vlans)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_lagg_devices(self) -> AdapterResult:
        """Return LAGG (link aggregation) configurations from OPNsense."""
        try:
            raw = await self._api.post(
                "/api/interfaces/lagg_settings/searchItem",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            laggs = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                laggs.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "device": r.get("laggif", ""),
                        "members": r.get("members", ""),
                        "members_label": r.get("%members", ""),
                        "protocol": r.get("proto", ""),
                        "primary_member": r.get("primary_member", ""),
                        "lacp_fast_timeout": r.get("lacp_fast_timeout", "0") == "1",
                        "description": r.get("descr", ""),
                    }
                )
            return AdapterResult.ok(data={"laggs": laggs, "count": len(laggs)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_virtual_ips(self) -> AdapterResult:
        """Return Virtual IP (CARP / IP Alias) configurations from OPNsense."""
        try:
            raw = await self._api.post(
                "/api/interfaces/vip_settings/searchItem",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            vips = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                vips.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "address": r.get("subnet", ""),
                        "subnet_bits": r.get("subnet_bits", ""),
                        "interface": r.get("%interface", r.get("interface", "")),
                        "mode": r.get("%mode", r.get("mode", "")),
                        "description": r.get("descr", r.get("description", "")),
                        "vhid": r.get("vhid", ""),
                        "gateway": r.get("gateway", ""),
                    }
                )
            return AdapterResult.ok(data={"virtual_ips": vips, "count": len(vips)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Dashboard / Aggregate
    # ═══════════════════════════════════════════════════════════════════════

    async def get_device_summary(self) -> AdapterResult:
        """Report observed identity, interfaces and the active default gateway."""
        try:
            (
                information,
                clock,
                firmware,
                gateways,
                interfaces,
                routing,
            ) = await gather_required_reads(
                self._api.get_system_information(),
                self._api.get_system_time(),
                self._api.get_firmware_status(),
                self._api.get_gateway_status(),
                self._api.get_interfaces(),
                self._api.get_gateway_inventory(),
            )
            return AdapterResult.ok(
                data=device_summary_reads.device_summary(
                    information, clock, firmware, gateways, interfaces, routing
                )
            )
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # HAProxy — Load Balancer
    # ═══════════════════════════════════════════════════════════════════════

    async def get_haproxy_servers(self) -> AdapterResult:
        """Return HAProxy real servers (backends pool members)."""
        try:
            raw = await self._api.post(
                "/api/haproxy/settings/searchServers",
                {"current": 1, "rowCount": -1},
            )
            rows = aggregate_inventory.complete_rows(raw, identity="uuid")
            servers = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                servers.append(
                    {
                        "uuid": plugin_reads.text(r.get("uuid", "")),
                        "name": plugin_reads.text(r.get("name", "")),
                        "address": plugin_reads.text(r.get("address", "")),
                        "port": plugin_reads.text(r.get("port", "")),
                        "mode": plugin_reads.text(r.get("mode", "")),
                        "ssl": plugin_reads.flag(r.get("ssl")),
                        "ssl_verify": plugin_reads.flag(r.get("sslVerify")),
                        "weight": plugin_reads.text(r.get("weight", "")),
                        "check_interval": plugin_reads.text(r.get("checkInterval", "")),
                        "check_down_interval": plugin_reads.text(r.get("checkDownInterval", "")),
                        "source": plugin_reads.text(r.get("source", "")),
                        "linked_resolver": plugin_reads.text(r.get("linkedResolver", "")),
                        "description": plugin_reads.text(
                            r.get("Description", r.get("description", ""))
                        ),
                    }
                )
            return AdapterResult.ok(data={"servers": servers, "count": len(servers)})
        except Exception as exc:
            return _read_failed("OPNsense HAProxy read unavailable", exc)

    async def get_haproxy_backends(self) -> AdapterResult:
        """Return HAProxy backend pools."""
        try:
            raw = await self._api.post(
                "/api/haproxy/settings/searchBackends",
                {"current": 1, "rowCount": -1},
            )
            rows = aggregate_inventory.complete_rows(raw, identity="uuid")
            backends = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                backends.append(
                    {
                        "uuid": plugin_reads.text(r.get("uuid", "")),
                        "name": plugin_reads.text(r.get("name", "")),
                        "enabled": plugin_reads.flag(r.get("enabled")),
                        "mode": plugin_reads.text(r.get("mode", "")),
                        "algorithm": plugin_reads.text(r.get("algorithm", "")),
                        "proxy_protocol": plugin_reads.text(r.get("proxyProtocol", "")),
                        "linked_servers": plugin_reads.text(r.get("linkedServers", "")),
                        "linked_resolver": plugin_reads.text(r.get("linkedResolver", "")),
                        "health_check_enabled": plugin_reads.flag(r.get("healthCheckEnabled")),
                        "health_check": plugin_reads.text(r.get("healthCheck", "")),
                        "health_check_fall": plugin_reads.text(r.get("healthCheckFall", "")),
                        "health_check_rise": plugin_reads.text(r.get("healthCheckRise", "")),
                        "persistence": plugin_reads.text(r.get("persistence", "")),
                        "persistence_cookiename": plugin_reads.text(
                            r.get("persistence_cookiename", "")
                        ),
                        "stickiness_pattern": plugin_reads.text(r.get("stickiness_pattern", "")),
                        "basic_auth_enabled": plugin_reads.flag(r.get("basicAuthEnabled")),
                        "tuning_timeout_connect": plugin_reads.text(
                            r.get("tuning_timeoutConnect", "")
                        ),
                        "tuning_timeout_server": plugin_reads.text(
                            r.get("tuning_timeoutServer", "")
                        ),
                        "description": plugin_reads.text(
                            r.get("Description", r.get("description", ""))
                        ),
                    }
                )
            return AdapterResult.ok(data={"backends": backends, "count": len(backends)})
        except Exception as exc:
            return _read_failed("OPNsense HAProxy read unavailable", exc)

    async def get_haproxy_frontends(self) -> AdapterResult:
        """Return HAProxy frontend listeners."""
        try:
            raw = await self._api.post(
                "/api/haproxy/settings/searchFrontends",
                {"current": 1, "rowCount": -1},
            )
            rows = aggregate_inventory.complete_rows(raw, identity="uuid")
            frontends = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                frontends.append(
                    {
                        "uuid": plugin_reads.text(r.get("uuid", "")),
                        "name": plugin_reads.text(r.get("name", "")),
                        "enabled": plugin_reads.flag(r.get("enabled")),
                        "bind": plugin_reads.text(r.get("bind", "")),
                        "bind_options": plugin_reads.text(r.get("bindOptions", "")),
                        "mode": plugin_reads.text(r.get("mode", "")),
                        "default_backend": plugin_reads.text(r.get("defaultBackend", "")),
                        "ssl_enabled": plugin_reads.flag(r.get("ssl_enabled")),
                        "ssl_certificates": plugin_reads.text(r.get("ssl_certificates", "")),
                        "ssl_default_certificate": plugin_reads.text(
                            r.get("ssl_default_certificate", "")
                        ),
                        "ssl_bind_options": plugin_reads.text(r.get("ssl_bindOptions", "")),
                        "linked_cpu_affinity_rules": plugin_reads.text(
                            r.get("linkedCpuAffinityRules", "")
                        ),
                        "linked_actions": plugin_reads.text(r.get("linkedActions", "")),
                        "linked_errorfiles": plugin_reads.text(r.get("linkedErrorfiles", "")),
                        "forwarded_for": plugin_reads.flag(r.get("forwardFor")),
                        "connection_behaviour": plugin_reads.text(r.get("connectionBehaviour", "")),
                        "tuning_max_connections": plugin_reads.text(
                            r.get("tuning_maxConnections", "")
                        ),
                        "tuning_timeout_client": plugin_reads.text(
                            r.get("tuning_timeoutClient", "")
                        ),
                        "description": plugin_reads.text(
                            r.get("Description", r.get("description", ""))
                        ),
                    }
                )
            return AdapterResult.ok(data={"frontends": frontends, "count": len(frontends)})
        except Exception as exc:
            return _read_failed("OPNsense HAProxy read unavailable", exc)

    async def get_haproxy_acls(self) -> AdapterResult:
        """Return HAProxy ACL conditions."""
        try:
            raw = await self._api.post(
                "/api/haproxy/settings/searchAcls",
                {"current": 1, "rowCount": -1},
            )
            rows = aggregate_inventory.complete_rows(raw, identity="uuid")
            acls = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                acls.append(
                    {
                        "uuid": plugin_reads.text(r.get("uuid", "")),
                        "name": plugin_reads.text(r.get("name", "")),
                        "expression": plugin_reads.text(r.get("expression", "")),
                        "negate": plugin_reads.flag(r.get("negate")),
                        "hdr_name": plugin_reads.text(r.get("hdr_name", "")),
                        "hdr_beg": plugin_reads.text(r.get("hdr_beg", "")),
                        "hdr_end": plugin_reads.text(r.get("hdr_end", "")),
                        "hdr_sub": plugin_reads.text(r.get("hdr_sub", "")),
                        "hdr_reg": plugin_reads.text(r.get("hdr_reg", "")),
                        "hdr_dir": plugin_reads.text(r.get("hdr_dir", "")),
                        "value": plugin_reads.text(r.get("value", "")),
                        "query_backend": plugin_reads.text(r.get("queryBackend", "")),
                        "allowed_users": plugin_reads.text(r.get("allowedUsers", "")),
                        "allowed_groups": plugin_reads.text(r.get("allowedGroups", "")),
                        "description": plugin_reads.text(
                            r.get("Description", r.get("description", ""))
                        ),
                    }
                )
            return AdapterResult.ok(data={"acls": acls, "count": len(acls)})
        except Exception as exc:
            return _read_failed("OPNsense HAProxy read unavailable", exc)

    async def get_haproxy_actions(self) -> AdapterResult:
        """Return HAProxy rule actions (use_backend, redirect, etc.)."""
        try:
            raw = await self._api.post(
                "/api/haproxy/settings/searchActions",
                {"current": 1, "rowCount": -1},
            )
            rows = aggregate_inventory.complete_rows(raw, identity="uuid")
            actions = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                actions.append(
                    {
                        "uuid": plugin_reads.text(r.get("uuid", "")),
                        "name": plugin_reads.text(r.get("name", "")),
                        "test_type": plugin_reads.text(r.get("testType", "")),
                        "linked_acls": plugin_reads.text(r.get("linkedAcls", "")),
                        "operator": plugin_reads.text(r.get("operator", "")),
                        "type": plugin_reads.text(r.get("type", "")),
                        "use_backend": plugin_reads.text(r.get("useBackend", "")),
                        "use_server": plugin_reads.text(r.get("useServer", "")),
                        "map_use_backend_file": plugin_reads.text(
                            r.get("map_use_backend_file", "")
                        ),
                        "http_request_auth": plugin_reads.text(r.get("http_request_auth", "")),
                        "http_request_redirect": plugin_reads.text(
                            r.get("http_request_redirect", "")
                        ),
                        "http_request_lua": plugin_reads.text(r.get("http_request_lua", "")),
                        "http_response_lua": plugin_reads.text(r.get("http_response_lua", "")),
                        "description": plugin_reads.text(
                            r.get("Description", r.get("description", ""))
                        ),
                    }
                )
            return AdapterResult.ok(data={"actions": actions, "count": len(actions)})
        except Exception as exc:
            return _read_failed("OPNsense HAProxy read unavailable", exc)

    async def get_haproxy_status(self) -> AdapterResult:
        """Return aggregated HAProxy configuration overview."""
        try:
            servers_r, backends_r, frontends_r, acls_r, actions_r = await gather_required_reads(
                self.get_haproxy_servers(),
                self.get_haproxy_backends(),
                self.get_haproxy_frontends(),
                self.get_haproxy_acls(),
                self.get_haproxy_actions(),
            )

            def _extract(r, key):
                if isinstance(r, AdapterResult) and r.success and isinstance(r.data, dict):
                    return r.data.get(key, [])
                return []

            return AdapterResult.ok(
                data={
                    "haproxy": {
                        "servers": _extract(servers_r, "servers"),
                        "backends": _extract(backends_r, "backends"),
                        "frontends": _extract(frontends_r, "frontends"),
                        "acls": _extract(acls_r, "acls"),
                        "actions": _extract(actions_r, "actions"),
                        "server_count": len(_extract(servers_r, "servers")),
                        "backend_count": len(_extract(backends_r, "backends")),
                        "frontend_count": len(_extract(frontends_r, "frontends")),
                    },
                }
            )
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Certificate Management (Trust store)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_certificates(self) -> AdapterResult:
        """Return TLS/SSL certificates from the OPNsense trust store."""
        try:
            raw = await self._api.post(
                "/api/trust/cert/search",
                {"current": 1, "rowCount": -1},
            )
            # Trust/search uses UIModelGrid: rowCount is the returned count,
            # total is the full count, and current is the requested page. We
            # request all rows, so a truncated or malformed answer is not healthy.
            rows = raw.get("rows") if isinstance(raw, dict) else None
            if not isinstance(rows, list):
                raise ValueError("Invalid certificate inventory")
            if any(type(raw.get(key)) is not int for key in ("total", "rowCount", "current")):
                raise ValueError("Invalid certificate inventory metadata")
            if raw["total"] != len(rows) or raw["rowCount"] != len(rows) or raw["current"] != 1:
                raise ValueError("Incomplete certificate inventory")
            certs = []
            seen = set()
            for r in rows:
                if (
                    not isinstance(r, dict)
                    or not isinstance(r.get("uuid"), str)
                    or not r["uuid"].strip()
                    or r["uuid"] in seen
                ):
                    raise ValueError("Invalid certificate row")
                seen.add(r["uuid"])
                for field in ("descr", "dn_commonname"):
                    if field in r and not isinstance(r[field], str):
                        raise ValueError("Invalid certificate identity")
                certs.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "descr": r.get("descr", ""),
                        "caref": r.get("caref", ""),
                        "refid": r.get("refid", ""),
                        "serial": r.get("serial", ""),
                        "dn_commonname": r.get("dn_commonname", ""),
                        "dn_country": r.get("dn_country", ""),
                        "dn_state": r.get("dn_state", ""),
                        "dn_city": r.get("dn_city", ""),
                        "dn_organization": r.get("dn_organization", ""),
                        "dn_organizationalunit": r.get("dn_organizationalunit", ""),
                        "valid_from": r.get("valid_from", ""),
                        "valid_to": r.get("valid_to", ""),
                        "in_use": r.get("in_use", ""),
                        "rfc3280_purpose": r.get("rfc3280_purpose", ""),
                        "key_type": r.get("key_type", ""),
                        "key_size": r.get("key_size", ""),
                    }
                )
            if any(
                value is not None and not isinstance(value, (str, int, float, bool))
                for cert in certs
                for value in cert.values()
            ):
                raise ValueError("Invalid certificate metadata")
            return AdapterResult.ok(data={"certificates": certs, "count": len(certs)})
        except Exception:
            # Do not log device bodies or exceptions: they may contain private keys.
            return AdapterResult.fail(
                "Certificate inventory could not be retrieved", error_code="CERTIFICATE_LIST_FAILED"
            )

    @staticmethod
    def _complete_trust_search(raw: Any, identity: str = "uuid") -> list[dict[str, Any]]:
        rows = raw.get("rows") if isinstance(raw, dict) else None
        if not isinstance(rows, list) or any(
            type(raw.get(key)) is not int for key in ("total", "rowCount", "current")
        ):
            raise ValueError("Invalid inventory response")
        if raw["total"] != len(rows) or raw["rowCount"] != len(rows) or raw["current"] != 1:
            raise ValueError("Incomplete inventory response")
        seen = set()
        for row in rows:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get(identity), str)
                or not row[identity].strip()
                or row[identity] in seen
            ):
                raise ValueError("Invalid inventory identity")
            seen.add(row[identity])
            for key in ("name", "descr", "dn_commonname", "crl_descr"):
                if key in row and not isinstance(row[key], str):
                    raise ValueError("Invalid inventory name")
        return rows

    async def get_certificate_authorities(self) -> AdapterResult:
        """Return Certificate Authorities from the OPNsense trust store."""
        try:
            raw = await self._api.post(
                "/api/trust/ca/search",
                {"current": 1, "rowCount": -1},
            )
            rows = self._complete_trust_search(raw)
            cas = []
            for r in rows:
                cas.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "descr": r.get("descr", ""),
                        "refid": r.get("refid", ""),
                        "serial": r.get("serial", ""),
                        "dn_commonname": r.get("dn_commonname", ""),
                        "dn_country": r.get("dn_country", ""),
                        "dn_state": r.get("dn_state", ""),
                        "dn_city": r.get("dn_city", ""),
                        "dn_organization": r.get("dn_organization", ""),
                        "valid_from": r.get("valid_from", ""),
                        "valid_to": r.get("valid_to", ""),
                        "in_use": r.get("in_use", ""),
                        "key_type": r.get("key_type", ""),
                        "key_size": r.get("key_size", ""),
                    }
                )
            cas = [public_metadata(row, tuple(row)) for row in cas]
            return AdapterResult.ok(data={"certificate_authorities": cas, "count": len(cas)})
        except Exception as exc:
            return _trust_failed(exc)

    async def get_certificate_revocation_lists(self) -> AdapterResult:
        """Read configured CRL summaries; CA rows without a CRL are not lists."""
        try:
            # This documented GET uses the server recordset limit. Verify total
            # against returned rows; a truncated inventory is explicitly unavailable.
            raw = await self._api.get("/api/trust/crl/search", {"current": 1, "rowCount": -1})
            rows = self._complete_trust_search(raw, "refid")
            crls = [
                {"uuid": row["refid"], "caref": row["refid"], "descr": row["crl_descr"]}
                for row in rows
                if "crl_descr" in row
            ]
            return AdapterResult.ok({"crls": crls, "count": len(crls)})
        except Exception as exc:
            return _trust_failed(exc)

    async def get_trust_overview(self) -> AdapterResult:
        """Require all trust inventories; a failed component is never empty."""
        try:
            results = await asyncio.gather(
                self.get_certificate_authorities(),
                self.get_certificates(),
                self.get_certificate_revocation_lists(),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, asyncio.CancelledError):
                    raise result
            cas, certs, crls = [
                inventory_rows(result, key)
                for result, key in zip(
                    results, ("certificate_authorities", "certificates", "crls"), strict=True
                )
            ]
            return AdapterResult.ok(
                {
                    "trust": {
                        "certificate_authorities": cas,
                        "certificates": certs,
                        "crls": crls,
                        "ca_count": len(cas),
                        "cert_count": len(certs),
                        "crl_count": len(crls),
                    }
                }
            )
        except Exception as exc:
            return _trust_failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # ACME / Let's Encrypt Client
    # ═══════════════════════════════════════════════════════════════════════

    async def get_acme_certificates(self) -> AdapterResult:
        """Return ACME-managed certificates."""
        try:
            raw = await self._api.post(
                "/api/acmeclient/certificates/search",
                {"current": 1, "rowCount": -1},
            )
            rows = self._complete_trust_search(raw)
            certs = []
            for r in rows:
                if r.get("enabled") not in {"0", "1"}:
                    raise ValueError("Invalid inventory enabled state")
                certs.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "name": r.get("name", ""),
                        "alt_names": r.get("altNames", ""),
                        "description": r.get("description", ""),
                        "status_code": r.get("statusCode", ""),
                        "status_last_update": r.get("statusLastUpdate", ""),
                        "account": r.get("account", ""),
                        "validation_method": r.get("validationMethod", ""),
                        "restart_actions": r.get("restartActions", ""),
                        "renewal_interval": r.get("renewInterval", ""),
                        "cert_private_key": None,
                        "cert_refid": r.get("certRefId", ""),
                        "last_update": r.get("lastUpdate", ""),
                    }
                )
            certs = [public_metadata(row, tuple(row)) for row in certs]
            return AdapterResult.ok(data={"acme_certificates": certs, "count": len(certs)})
        except Exception as exc:
            return _trust_failed(exc)

    async def get_acme_accounts(self) -> AdapterResult:
        """Return ACME registration accounts (e.g. Let's Encrypt accounts)."""
        try:
            raw = await self._api.post(
                "/api/acmeclient/accounts/search",
                {"current": 1, "rowCount": -1},
            )
            rows = self._complete_trust_search(raw)
            accounts = []
            for r in rows:
                if r.get("enabled") not in {"0", "1"}:
                    raise ValueError("Invalid inventory enabled state")
                accounts.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "name": r.get("name", ""),
                        "description": r.get("description", ""),
                        "email": r.get("email", ""),
                        "ca": r.get("ca", ""),
                        "status_code": r.get("statusCode", ""),
                        "status_last_update": r.get("statusLastUpdate", ""),
                    }
                )
            accounts = [public_metadata(row, tuple(row)) for row in accounts]
            return AdapterResult.ok(data={"acme_accounts": accounts, "count": len(accounts)})
        except Exception as exc:
            return _trust_failed(exc)

    async def get_acme_validations(self) -> AdapterResult:
        """Return ACME domain validation methods."""
        try:
            raw = await self._api.post(
                "/api/acmeclient/validations/search",
                {"current": 1, "rowCount": -1},
            )
            rows = self._complete_trust_search(raw)
            validations = []
            for r in rows:
                if r.get("enabled") not in {"0", "1"}:
                    raise ValueError("Invalid inventory enabled state")
                validations.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "name": r.get("name", ""),
                        "description": r.get("description", ""),
                        "method": r.get("method", ""),
                        "dns_service": r.get("dns_service", ""),
                        "dns_sleep": r.get("dns_sleep", ""),
                    }
                )
            validations = [public_metadata(row, tuple(row)) for row in validations]
            return AdapterResult.ok(
                data={"acme_validations": validations, "count": len(validations)}
            )
        except Exception as exc:
            return _trust_failed(exc)

    async def get_acme_actions(self) -> AdapterResult:
        """Return ACME automation actions (run after cert issuance)."""
        try:
            raw = await self._api.post(
                "/api/acmeclient/actions/search",
                {"current": 1, "rowCount": -1},
            )
            rows = self._complete_trust_search(raw)
            actions = []
            for r in rows:
                if r.get("enabled") not in {"0", "1"}:
                    raise ValueError("Invalid inventory enabled state")
                actions.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "name": r.get("name", ""),
                        "description": r.get("description", ""),
                        "type": r.get("type", ""),
                        "linked_certificates": r.get("linkedCertificates", ""),
                    }
                )
            actions = [public_metadata(row, tuple(row)) for row in actions]
            return AdapterResult.ok(data={"acme_actions": actions, "count": len(actions)})
        except Exception as exc:
            return _trust_failed(exc)

    async def get_acme_settings(self) -> AdapterResult:
        """Read the documented nested settings, without exposing account secrets."""
        try:
            raw = await self._api.get("/api/acmeclient/settings/get")
            model = raw.get("acmeclient") if isinstance(raw, dict) else None
            settings = model.get("settings") if isinstance(model, dict) else None
            if not isinstance(settings, dict) or any(
                settings.get(key) not in {"0", "1"} for key in ("enabled", "autoRenewal")
            ):
                raise ValueError("Invalid ACME settings")

            def option(key: str) -> str:
                value = settings.get(key, "")
                if isinstance(value, dict):
                    selected = [
                        name
                        for name, choice in value.items()
                        if isinstance(choice, dict)
                        and type(choice.get("selected")) in {str, int}
                        and choice["selected"] in ("1", 1)
                    ]
                    if len(selected) != 1:
                        raise ValueError("Invalid ACME option selection")
                    value = selected[0]
                if not isinstance(value, str):
                    raise ValueError("Invalid ACME option")
                return value

            public = {
                "enabled": settings["enabled"] == "1",
                "auto_renewal": settings["autoRenewal"] == "1",
                "environment": option("environment"),
                "log_level": option("logLevel"),
                "renew_interval": settings.get("renewInterval", ""),
                "challenge_port": settings.get("challengePort", ""),
                "tls_challenge_port": settings.get("TLSchallengePort", ""),
            }
            return AdapterResult.ok(
                {"acme_settings": inventory_settings(AdapterResult.ok({"acme_settings": public}))}
            )
        except Exception as exc:
            return _trust_failed(exc)

    async def get_acme_overview(self) -> AdapterResult:
        """Require every ACME component; plugin absence is not an empty inventory."""
        try:
            results = await asyncio.gather(
                self.get_acme_settings(),
                self.get_acme_certificates(),
                self.get_acme_accounts(),
                self.get_acme_validations(),
                self.get_acme_actions(),
                return_exceptions=True,
            )
            for result in results:
                if isinstance(result, asyncio.CancelledError):
                    raise result
            if all(
                isinstance(r, AdapterResult) and r.error_code == "NOT_SUPPORTED" for r in results
            ):
                return AdapterResult.fail(_NO_SUCH_API, error_code="NOT_SUPPORTED")
            settings = inventory_settings(results[0])
            certs, accounts, validations, actions = [
                inventory_rows(result, key)
                for result, key in zip(
                    results[1:],
                    ("acme_certificates", "acme_accounts", "acme_validations", "acme_actions"),
                    strict=True,
                )
            ]
            return AdapterResult.ok(
                {
                    "acme": {
                        "settings": settings,
                        "certificates": certs,
                        "accounts": accounts,
                        "validations": validations,
                        "actions": actions,
                        "cert_count": len(certs),
                        "account_count": len(accounts),
                    }
                }
            )
        except Exception as exc:
            return _trust_failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Syslog Forwarding
    # ═══════════════════════════════════════════════════════════════════════

    async def get_syslog_destinations(self) -> AdapterResult:
        """Return configured syslog remote destinations."""
        try:
            raw = await self._api.post(
                "/api/syslog/settings/searchDestinations",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            destinations = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                destinations.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "transport": r.get("transport", ""),
                        "program": r.get("program", ""),
                        "level": r.get("level", ""),
                        "facility": r.get("facility", ""),
                        "hostname": r.get("hostname", ""),
                        "certificate": r.get("certificate", ""),
                        "port": r.get("port", ""),
                        "rfc5424": r.get("rfc5424", "0") == "1",
                        "description": r.get("description", r.get("descr", "")),
                    }
                )
            return AdapterResult.ok(
                data={"syslog_destinations": destinations, "count": len(destinations)}
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_syslog_stats(self) -> AdapterResult:
        """Return syslog statistics."""
        try:
            raw = await self._api.get("/api/syslog/service/stats")
            return AdapterResult.ok(data={"syslog_stats": raw if isinstance(raw, dict) else {}})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Dynamic DNS
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dyndns_accounts(self) -> AdapterResult:
        """Return Dynamic DNS provider accounts."""
        try:
            # OPNsense 24.7+ uses the dyndns module
            raw = await self._api.post(
                "/api/dyndns/accounts/searchAccount",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            accounts = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                accounts.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "service": r.get("service", ""),
                        "protocol": r.get("protocol", ""),
                        "server": r.get("server", ""),
                        "username": r.get("username", ""),
                        "hostname": r.get("hostnames", r.get("hostname", "")),
                        "interface": r.get("interface", ""),
                        "check_ip": r.get("checkip", ""),
                        "force_ssl": r.get("force_ssl", ""),
                        "current_ip": r.get("current_ip", ""),
                        "description": r.get("description", ""),
                    }
                )
            return AdapterResult.ok(data={"dyndns_accounts": accounts, "count": len(accounts)})
        except Exception as exc:
            return _read_failed("OPNsense Dynamic DNS read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Captive Portal
    # ═══════════════════════════════════════════════════════════════════════

    async def get_captive_portal_zones(self) -> AdapterResult:
        """Return captive portal zones."""
        try:
            raw = await self._api.post(
                "/api/captiveportal/settings/searchZones",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            zones = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                zones.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": r.get("enabled", "0") == "1",
                        "zoneid": r.get("zoneid", ""),
                        "interfaces": r.get("interfaces", ""),
                        "auth_servers": r.get("authservers", ""),
                        "idle_timeout": r.get("idletimeout", ""),
                        "hard_timeout": r.get("hardtimeout", ""),
                        "concurrent_logins": r.get("concurrentlogins", "0") == "1",
                        "certificate": r.get("certificate", ""),
                        "template": r.get("template", ""),
                        "description": r.get("description", ""),
                    }
                )
            return AdapterResult.ok(data={"captive_portal_zones": zones, "count": len(zones)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_captive_portal_sessions(self) -> AdapterResult:
        """Return active captive portal sessions.

        ``session/search`` lists every zone's sessions as a paged search (lab 26.7,
        2026-12-07). ``session/list`` answers a bare list, and only zone 0's: read as
        a search reply, it always showed none. It stays as the fallback for a
        firewall without ``search``.
        """
        try:
            raw = await self._api.post_first(
                {"current": 1, "rowCount": -1},
                "/api/captiveportal/session/search",
                "/api/captiveportal/session/list",
            )
            rows = (
                raw if isinstance(raw, list) else self._rows(raw) if isinstance(raw, dict) else []
            )
            sessions = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                sessions.append(
                    {
                        "session_id": r.get("sessionId", ""),
                        "username": r.get("userName", ""),
                        "ip_address": r.get("ipAddress", ""),
                        "mac_address": r.get("macAddress", ""),
                        "zone": r.get("zoneid", ""),
                        "start_time": r.get("startTime", ""),
                        "bytes_in": r.get("bytes_in", ""),
                        "bytes_out": r.get("bytes_out", ""),
                        "packets_in": r.get("packets_in", ""),
                        "packets_out": r.get("packets_out", ""),
                    }
                )
            return AdapterResult.ok(
                data={"captive_portal_sessions": sessions, "count": len(sessions)}
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # High Availability / Config Sync
    # ═══════════════════════════════════════════════════════════════════════

    async def get_ha_status(self) -> AdapterResult:
        """Return high-availability / CARP failover status."""
        try:
            # 26.x: the core "hasync" model (/api/core/hasync/get); the older HA
            # module answered /api/hasync/settings/get. Select fields answer their
            # options with "selected". The sync password is never read out.
            raw = await self._api.get_first("/api/core/hasync/get", "/api/hasync/settings/get")
            settings = _ha_settings(raw)
            return AdapterResult.ok(data={"ha_settings": settings})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Kea DHCP (DHCPv4 + DHCPv6 + Reservations)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_kea_dhcpv4_subnets(self) -> AdapterResult:
        """Return Kea DHCPv4 subnet configurations."""
        try:
            raw = await self._api.post(
                "/api/kea/dhcpv4/searchSubnet",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            subnets = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                subnets.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "subnet": r.get("subnet", ""),
                        "description": r.get("description", ""),
                        "next_server": r.get("next_server", ""),
                        "option_data_autocollect": r.get("option_data_autocollect", ""),
                        "pools": r.get("pools", ""),
                    }
                )
            return AdapterResult.ok(data={"kea_dhcpv4_subnets": subnets, "count": len(subnets)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_kea_dhcpv4_reservations(self) -> AdapterResult:
        """Return Kea DHCPv4 static reservations."""
        try:
            raw = await self._api.post(
                "/api/kea/dhcpv4/searchReservation",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            reservations = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                reservations.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "subnet": r.get("subnet", ""),
                        "ip_address": r.get("ip_address", ""),
                        "hw_address": r.get("hw_address", ""),
                        "hostname": r.get("hostname", ""),
                        "description": r.get("description", ""),
                    }
                )
            return AdapterResult.ok(
                data={"kea_reservations": reservations, "count": len(reservations)}
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_kea_dhcpv4_leases(self) -> AdapterResult:
        """Return Kea DHCPv4 active leases."""
        try:
            raw = await self._api.post(
                "/api/kea/leases4/search",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            leases = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                leases.append(
                    {
                        "address": r.get("address", ""),
                        "hwaddr": r.get("hwaddr", ""),
                        "hostname": r.get("hostname", ""),
                        "state": r.get("state", ""),
                        "subnet_id": r.get("subnet_id", ""),
                        "valid_lifetime": r.get("valid_lifetime", ""),
                        "expire": r.get("expire", ""),
                        "cltt": r.get("cltt", ""),
                    }
                )
            return AdapterResult.ok(data={"kea_leases": leases, "count": len(leases)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def get_kea_dhcpv6_subnets(self) -> AdapterResult:
        """Return Kea DHCPv6 subnet configurations."""
        try:
            raw = await self._api.post_first(
                {"current": 1, "rowCount": -1},
                "/api/kea/dhcpv6/searchSubnet",
                "/api/kea/dhcpv6/searchSubnet6",
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            subnets = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                subnets.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "subnet": r.get("subnet", ""),
                        "description": r.get("description", ""),
                        "interface": r.get("interface", ""),
                        "pools": r.get("pools", ""),
                        "pd_pools": r.get("pd_pools", ""),
                    }
                )
            return AdapterResult.ok(data={"kea_dhcpv6_subnets": subnets, "count": len(subnets)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # 1:1 NAT (Binat / OneToOne)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_onetoone_nat_rules(self) -> AdapterResult:
        """Return 1:1 NAT (binat) rules from OPNsense.

        1:1 NAT is the ``onetoone`` node of Firewall/Filter behind its own
        controller (``OneToOneController``, OPNsense core stable/26.7); this
        read used the source NAT controller and showed outbound rules as 1:1.
        The external address is ``external``; ``source_net`` is the inside one.
        """
        try:
            raw = await self._api.post(
                "/api/firewall/one_to_one/searchRule",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            rules = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                rules.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": self._safe(r, "enabled", False),
                        "interface": r.get("interface", ""),
                        "type": r.get("type", ""),
                        "external": r.get("external", ""),
                        "internal": r.get("source_net", ""),
                        "source_net": r.get("source_net", ""),
                        "destination": r.get("destination_net", ""),
                        "destination_net": r.get("destination_net", ""),
                        "nat_reflection": r.get("natreflection", ""),
                        "description": r.get("description", ""),
                        "log": self._safe(r, "log", False),
                    }
                )
            return AdapterResult.ok(data={"onetoone_nat_rules": rules, "count": len(rules)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Network Bridges
    # ═══════════════════════════════════════════════════════════════════════

    async def get_bridges(self) -> AdapterResult:
        """Return bridge interface configurations."""
        try:
            raw = await self._api.post_first(
                {"current": 1, "rowCount": -1},
                "/api/interfaces/bridge_settings/searchItem",
                "/api/interfaces/bridge_settings/searchBridge",
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            bridges = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                bridges.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "device": r.get("device", r.get("bridgeif", "")),
                        "members": r.get("members", ""),
                        "description": r.get("descr", r.get("description", "")),
                        "stp": self._safe(r, "enablestp", False),
                        "maxaddr": r.get("maxaddr", ""),
                        "maxage": r.get("maxage", ""),
                        "fwdelay": r.get("fwdelay", ""),
                        "hellotime": r.get("hellotime", ""),
                        "priority": r.get("priority", ""),
                    }
                )
            return AdapterResult.ok(data={"bridges": bridges, "count": len(bridges)})
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP Relay
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_relay_status(self) -> AdapterResult:
        """Return DHCP relay configuration."""
        try:
            raw = await self._api.get("/api/dhcrelay/settings/get")
            if not isinstance(raw, dict):
                return AdapterResult.ok(data={"dhcp_relay": None})
            settings = raw.get("dhcrelay", raw)
            destinations = []
            dest_raw = settings.get("destinations", {})
            if isinstance(dest_raw, dict):
                for k, v in dest_raw.items():
                    if isinstance(v, dict):
                        destinations.append(
                            {
                                "uuid": v.get("uuid", k),
                                "server": v.get("server", ""),
                                "interface": v.get("interface", ""),
                                "description": v.get("description", ""),
                            }
                        )
            return AdapterResult.ok(
                data={
                    "dhcp_relay": {
                        "enabled": self._safe(settings, "enabled", False),
                        "destinations": destinations,
                    },
                }
            )
        except Exception as exc:
            return _read_failed("OPNsense DHCP relay read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Web Proxy / Squid (os-squid)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_proxy_settings(self) -> AdapterResult:
        """Read and validate the documented proxy status contract."""
        try:
            components = await gather_required_reads(
                self._api.get("/api/proxy/settings/get"),
                self._api.get("/api/proxy/service/status"),
            )
            return AdapterResult.ok(data={"proxy": plugin_reads.proxy(*components)})
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    async def get_proxy_blacklists(self) -> AdapterResult:
        """Return web proxy remote ACL/blacklist entries."""
        try:
            raw = await self._api.post(
                "/api/proxy/settings/searchRemoteBlacklists",
                {"current": 1, "rowCount": -1},
            )
            rows = self._rows(raw) if isinstance(raw, dict) else []
            lists = []
            for r in rows:
                if not isinstance(r, dict):
                    continue
                lists.append(
                    {
                        "uuid": r.get("uuid", ""),
                        "enabled": self._safe(r, "enabled", False),
                        "filename": r.get("filename", ""),
                        "url": r.get("url", ""),
                        "description": r.get("description", ""),
                    }
                )
            return AdapterResult.ok(data={"proxy_blacklists": lists, "count": len(lists)})
        except Exception as exc:
            return _read_failed("OPNsense proxy blacklist read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # CrowdSec (os-crowdsec)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_crowdsec_status(self) -> AdapterResult:
        """Read and validate the documented crowdsec status contract."""
        try:
            components = await gather_required_reads(
                self._api.get("/api/crowdsec/service/status"),
                self._api.post("/api/crowdsec/alerts/search", {"current": 1, "rowCount": 50}),
                self._api.post("/api/crowdsec/decisions/search", {"current": 1, "rowCount": 50}),
            )
            return AdapterResult.ok(data={"crowdsec": plugin_reads.crowdsec(*components)})
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Telegraf (os-telegraf)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_telegraf_status(self) -> AdapterResult:
        """Read and validate the documented telegraf status contract."""
        try:
            components = await gather_required_reads(
                self._api.get("/api/telegraf/general/get"),
                self._api.get("/api/telegraf/output/get"),
                self._api.get("/api/telegraf/service/status"),
            )
            return AdapterResult.ok(data={"telegraf": plugin_reads.telegraf(*components)})
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Monit (os-monit)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_monit_status(self) -> AdapterResult:
        """Read and validate the documented monit status contract."""
        try:
            components = await gather_required_reads(
                self._api.post("/api/monit/settings/searchService", {"current": 1, "rowCount": -1}),
                self._api.post("/api/monit/settings/searchTest", {"current": 1, "rowCount": -1}),
                self._api.post("/api/monit/settings/searchAlert", {"current": 1, "rowCount": -1}),
                self._api.get("/api/monit/service/status"),
            )
            return AdapterResult.ok(data={"monit": plugin_reads.monit(*components)})
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # NetFlow / sFlow (built-in netflow module)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_netflow_status(self) -> AdapterResult:
        """Read and validate the documented netflow status contract."""
        try:
            components = await gather_required_reads(
                self._api.get("/api/diagnostics/netflow/getconfig"),
                self._api.get("/api/diagnostics/netflow/status"),
            )
            return AdapterResult.ok(data={"netflow": plugin_reads.netflow(*components)})
        except Exception as exc:
            return _read_failed("OPNsense aggregate read unavailable", exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Health-check probe (used by poller / sync engine)
    # ═══════════════════════════════════════════════════════════════════════

    async def health_check(self) -> AdapterResult:
        """Quick reachability + basic health check for the polling loop.

        Host name from system_information, uptime from system_time: the system status
        answer this used to read holds only notices, so both were always empty.
        """
        try:
            information, clock, gw = await asyncio.gather(
                self._api.get_system_information(),
                self._api.get_system_time(),
                self._api.get_gateway_status(),
            )
            return AdapterResult.ok(
                data={
                    "reachable": True,
                    "hostname": _first(_as_dict(information), "name"),
                    "uptime": _first(_as_dict(clock), "uptime"),
                    "gateways": gw,
                }
            )
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # VLAN Interface CRUD  (Orchestration)
    # ═══════════════════════════════════════════════════════════════════════

    async def _resolve_parent_interface(self) -> str | None:
        """Auto-detect the parent interface for VLAN creation.

        Looks for the LAN interface device name.  Falls back to the
        first non-WAN physical interface.
        """
        # get_interfaces answers {"interfaces": [...]}; this used to expect a bare
        # list, so detection never found anything. is_lan is a substring test on
        # the description ("VLAN 20" matches), so the interface OPNsense calls
        # "lan" comes first and a VLAN is never a parent.
        try:
            result = await self.get_interfaces()
            if not result.success:
                return None
            data = result.data
            listed = data.get("interfaces") if isinstance(data, dict) else data
            interfaces = [
                i
                for i in (listed if isinstance(listed, list) else [])
                if isinstance(i, dict)
                and i.get("device")
                and i.get("link_type") != "vlan"
                and not i.get("vlan_id")
            ]
            for iface in interfaces:
                names = {str(iface.get(k) or "").strip().lower() for k in ("identifier", "name")}
                if "lan" in names:
                    return str(iface["device"])
            for iface in interfaces:
                if iface.get("is_lan") and not iface.get("is_wan"):
                    return str(iface["device"])
            for iface in interfaces:
                if iface.get("link_type") == "ethernet" and not iface.get("is_wan"):
                    return str(iface["device"])
            return None
        except Exception:
            return None

    async def create_vlan_interface(
        self,
        vlan_id: int,
        name: str = "",
        subnet: str = "",
        gateway_ip: str = "",
        description: str = "",
        *,
        parent_if: str | None = None,
        proto: str = "802.1q",
        pcp: int = 0,
    ) -> AdapterResult:
        """
        Create a VLAN sub-interface on OPNsense.

        Called by the distribution engine (Tier 1) with canonical VLAN
        parameters.  Creates the 802.1Q VLAN device on the parent
        interface and applies the configuration.

        Parameters
        ----------
        vlan_id : int
            802.1Q VLAN tag (1-4094).
        name : str
            Human-readable VLAN name (from CanonicalVLAN).
        subnet : str
            IP subnet in CIDR notation (e.g. ``192.168.10.0/24``).
        gateway_ip : str
            Gateway IP address for this VLAN subnet.
        description : str
            Description tag (typically ``[FreeSdn:managed] ...``).
        parent_if : str, keyword-only
            Parent interface device name (e.g. ``igb0``).  If not
            provided, resolved from gateway settings or auto-detected
            from the LAN interface.
        proto : str, keyword-only
            Encapsulation protocol (``802.1q`` or ``802.1ad``).
        pcp : int, keyword-only
            Priority Code Point (0-7).

        Returns
        -------
        AdapterResult
            ``data`` dict with ``uuid``, ``tag``, ``parent``, ``device``,
            ``name``, ``subnet``, ``gateway_ip``.
        """
        try:
            if not 1 <= vlan_id <= 4094:
                return AdapterResult.fail(
                    f"VLAN tag {vlan_id} out of range 1-4094",
                    error_code="INVALID_VLAN_TAG",
                )

            # Resolve parent interface
            resolved_parent = parent_if or self.config.get("parent_interface")
            if not resolved_parent:
                resolved_parent = await self._resolve_parent_interface()
            if not resolved_parent:
                return AdapterResult.fail(
                    "Cannot determine parent interface for VLAN creation. "
                    "Set 'parent_interface' in gateway connection settings.",
                    error_code="NO_PARENT_INTERFACE",
                )

            # Check for existing VLAN with this tag to avoid duplicates
            existing = await self.get_vlan_devices()
            if gateway_ip:
                # A routed VLAN (the distribution engine's brain step). OPNsense's
                # API cannot give an interface an address (vlan_l3), so FreeSDN uses
                # the routed VLAN the operator built, or refuses before writing
                # anything. Lab 26.7: this used to create the bare VLAN device and
                # answer "created" with the gateway, which no interface had.
                return await self._routed_vlan(
                    vlan_id, resolved_parent, gateway_ip, subnet, name, existing
                )
            if existing.success and existing.data:
                for v in existing.data.get("vlans", []):
                    if v.get("tag") == vlan_id and v.get("parent") == resolved_parent:
                        return AdapterResult.ok(
                            data={
                                "uuid": v["uuid"],
                                "tag": vlan_id,
                                "parent": resolved_parent,
                                "device": v.get("device", f"vlan{vlan_id}"),
                                "name": name,
                                "subnet": subnet,
                                "gateway_ip": gateway_ip,
                                "already_existed": True,
                            },
                            message=f"VLAN {vlan_id} already exists on {resolved_parent}",
                        )

            descr = description or (f"[FreeSdn:managed] {name}" if name else "")
            payload = {
                "if": resolved_parent,
                "tag": str(vlan_id),
                "pcp": str(pcp),
                "proto": proto,
                "descr": descr,
            }
            result = await self._api.add_vlan_item(payload, force=self._direct_write_force)
            uuid = result.get("uuid", "")
            if not uuid:
                return AdapterResult.fail(
                    f"VLAN creation returned no UUID: {result}",
                    error_code="NO_UUID",
                )
            # Apply to make OPNsense create the device. OPNsense names it (26.7:
            # "vlan01", the next free number), not FreeSDN, so read the name back.
            if (
                unloaded := await self._loaded(self._api.apply_vlan_changes, "its VLANs")
            ) is not None:
                return unloaded
            device = await self._vlan_device_name(uuid)
            return AdapterResult.ok(
                data={
                    "uuid": uuid,
                    "tag": vlan_id,
                    "parent": resolved_parent,
                    "device": device,
                    "name": name,
                },
                message=f"Created VLAN {vlan_id} on {resolved_parent}"
                + (f" as {device}" if device else ""),
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)

    async def _vlan_device_name(self, uuid: str) -> str | None:
        """The device OPNsense made for the VLAN ``uuid`` (its ``vlanif``), or None."""
        listed = await self.get_vlan_devices()
        for v in (listed.data or {}).get("vlans", []) if listed.success else []:
            if isinstance(v, dict) and v.get("uuid") == uuid and v.get("device"):
                return str(v["device"])
        return None

    async def _routed_vlan(
        self,
        vlan_id: int,
        parent: str,
        gateway_ip: str,
        subnet: str,
        name: str,
        existing: AdapterResult,
    ) -> AdapterResult:
        """VLAN ``vlan_id`` on ``parent`` as an assigned interface that carries
        ``gateway_ip``: found and reported as already there (so undoing the
        distribution leaves it in place), or a refusal naming what OPNsense still
        needs. Writes nothing."""
        if not existing.success:
            return AdapterResult.fail(
                "Could not list the VLANs to find this one", error_code="VLAN_LOOKUP_FAILED"
            )
        vlan = next(
            (
                v
                for v in (existing.data or {}).get("vlans", [])
                if isinstance(v, dict) and v.get("tag") == vlan_id and v.get("parent") == parent
            ),
            None,
        )
        device = str(vlan.get("device") or "") if vlan else ""
        interface = (
            vlan_l3.interface_named(device, await self._api.get_interfaces()) if device else None
        )
        if vlan and interface is not None and vlan_l3.carries(interface, gateway_ip):
            identifier = vlan_l3.assigned(interface)
            return AdapterResult.ok(
                data={
                    "uuid": vlan.get("uuid", ""),
                    "tag": vlan_id,
                    "parent": parent,
                    "device": device,
                    "interface": identifier,
                    "name": name,
                    "subnet": subnet,
                    "gateway_ip": gateway_ip,
                    "already_existed": True,
                },
                message=f"VLAN {vlan_id} is already routed on {parent}: {identifier} "
                f"({device}) has {gateway_ip}",
            )
        return AdapterResult.fail(
            vlan_l3.manual_steps(
                tag=vlan_id,
                parent=parent,
                gateway_ip=gateway_ip,
                subnet=subnet,
                vlan_device=device or None,
                interface=interface,
            ),
            error_code="NOT_SUPPORTED",
        )

    async def update_vlan_interface(
        self,
        uuid: str,
        *,
        parent_if: str | None = None,
        tag: int | None = None,
        description: str | None = None,
        proto: str | None = None,
        pcp: int | None = None,
    ) -> AdapterResult:
        """Update an existing VLAN sub-interface by its OPNsense UUID."""
        try:
            if tag is not None and not 1 <= tag <= 4094:
                return AdapterResult.fail(f"VLAN tag {tag} out of range 1-4094")
            # Build partial payload — only set fields that are provided
            payload: dict[str, str] = {}
            if parent_if is not None:
                payload["if"] = parent_if
            if tag is not None:
                payload["tag"] = str(tag)
            if description is not None:
                payload["descr"] = description
            if proto is not None:
                payload["proto"] = proto
            if pcp is not None:
                payload["pcp"] = str(pcp)
            if not payload:
                return AdapterResult.fail("No fields to update")
            if len(payload.get("descr", "")) > _VLAN_DESCR_MAX:
                return AdapterResult.fail(
                    f"A VLAN description on OPNsense is at most {_VLAN_DESCR_MAX} characters",
                    error_code="INVALID_CONFIG",
                )
            self._validate_uuid(uuid)
            # Lab 26.7: setItem with a uuid OPNsense does not have validates the body as
            # a new VLAN (with a parent and a tag it would save one), so look it up first.
            found = await self._find_vlan(uuid=uuid, verb="change")
            if isinstance(found, AdapterResult):
                return found
            if found is None:
                return AdapterResult.fail(f"OPNsense has no VLAN {uuid}", error_code="NOT_FOUND")
            label = f"VLAN {found.get('tag')} ({found.get('device') or uuid})"
            now = {
                "if": str(found.get("parent") or ""),
                "tag": str(found.get("tag") or ""),
                "descr": str(found.get("description") or ""),
            }
            if all(key in now and now[key] == value for key, value in payload.items()):
                return AdapterResult.ok(
                    data={"uuid": uuid, "device": found.get("device"), "unchanged": True},
                    message=f"{label} already has these settings",
                )
            result = await self._api.update_vlan_item(uuid, payload, force=self._direct_write_force)
            if (
                unloaded := await self._loaded(self._api.apply_vlan_changes, "its VLANs")
            ) is not None:
                return unloaded
            item = await self._api.get_vlan_item(uuid)
            kept = item.get("vlan") if isinstance(item, dict) else None
            if not isinstance(kept, dict):
                return AdapterResult.fail(
                    f"OPNsense saved {label} but did not return it to check",
                    error_code="VLAN_LOOKUP_FAILED",
                )
            read = {
                "if": ",".join(_selected(kept.get("if"))),
                "tag": str(kept.get("tag") or ""),
                "descr": str(kept.get("descr") or ""),
                "proto": ",".join(_selected(kept.get("proto"))),
                "pcp": ",".join(_selected(kept.get("pcp"))),
            }
            lost = sorted(key for key, value in payload.items() if read.get(key) != value)
            if lost:
                return AdapterResult.fail(
                    f"OPNsense did not keep {', '.join(lost)} on {label}",
                    error_code="NOT_APPLIED",
                )
            return AdapterResult.ok(
                data={
                    "uuid": uuid,
                    "device": found.get("device"),
                    "tag": int(read["tag"]) if read["tag"].isdigit() else found.get("tag"),
                    "description": read["descr"],
                    "result": result,
                },
                message=f"Updated {label}",
            )
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense update_vlan_interface failed")
            return _failed(exc)

    async def _find_vlan(
        self,
        *,
        tag: int | None = None,
        uuid: str | None = None,
        parent_if: str | None = None,
        verb: str,
    ) -> dict[str, Any] | AdapterResult | None:
        """The VLAN with ``uuid``, or with ``tag`` on the parent this gateway makes VLANs
        on; None when OPNsense has none; a failed result when it cannot tell."""
        parent = None
        if uuid is None:
            # The same tag can exist on several parents: only the one this gateway
            # creates VLANs on is FreeSDN's.
            parent = (
                parent_if
                or self.config.get("parent_interface")
                or await self._resolve_parent_interface()
            )
        existing = await self.get_vlan_devices()
        if not existing.success:
            return AdapterResult.fail(
                f"Could not list the VLANs to find the one to {verb}",
                error_code="VLAN_LOOKUP_FAILED",
            )
        vlans = [v for v in (existing.data or {}).get("vlans", []) if isinstance(v, dict)]
        if uuid is not None:
            return next((v for v in vlans if v.get("uuid") == uuid), None)
        tagged = [v for v in vlans if v.get("tag") == tag]
        if parent:
            tagged = [v for v in tagged if v.get("parent") == parent]
        if len(tagged) > 1:
            return AdapterResult.fail(
                f"VLAN tag {tag} exists on several parents "
                f"({', '.join(sorted(str(v.get('parent')) for v in tagged))}); "
                f"set 'parent_interface' in the gateway settings or {verb} it by uuid",
                error_code="AMBIGUOUS_VLAN",
            )
        return tagged[0] if tagged else None

    async def delete_vlan_interface(
        self,
        vlan_id: int | str | None = None,
        *,
        uuid: str | None = None,
        parent_if: str | None = None,
    ) -> AdapterResult:
        """
        Delete a VLAN sub-interface by VLAN tag or OPNsense UUID.

        The distribution engine calls with ``vlan_id``; direct callers
        may pass ``uuid`` for precision.

        Parameters
        ----------
        vlan_id : int, optional
            802.1Q VLAN tag — the device with this tag will be located
            and deleted.
        uuid : str, keyword-only, optional
            OPNsense UUID of the VLAN item for direct deletion.
        """
        try:
            target_uuid = uuid

            if uuid and (vlan_id is not None or parent_if):
                # The item a create made, by its uuid: deleted only while it still has
                # that tag on that parent. A distribution's undo deleted by the tag on
                # the parent the gateway was set to by then, a VLAN that was there
                # before.
                changed = await self._made_vlan_changed(uuid, vlan_id, parent_if)
                if changed is not None:
                    return changed

            if not target_uuid and vlan_id is not None:
                # The tag may arrive as text (the network module sends str); an
                # int-to-str comparison never matched, so the VLAN was reported
                # "not found" and left in place.
                if isinstance(vlan_id, bool) or not str(vlan_id).strip().isdigit():
                    return AdapterResult.fail(
                        f"VLAN tag {vlan_id!r} is not a number", error_code="INVALID_VLAN_TAG"
                    )
                vlan_id = int(str(vlan_id).strip())
                found = await self._find_vlan(tag=vlan_id, parent_if=parent_if, verb="delete")
                if isinstance(found, AdapterResult):
                    return found
                if found:
                    target_uuid = found.get("uuid")

            if not target_uuid:
                if vlan_id is not None:
                    # VLAN not found — treat as idempotent success
                    return AdapterResult.ok(
                        data={"vlan_id": vlan_id, "already_absent": True},
                        message=f"VLAN {vlan_id} not found — nothing to delete",
                    )
                return AdapterResult.fail(
                    "Either vlan_id or uuid must be provided",
                    error_code="MISSING_IDENTIFIER",
                )

            self._validate_uuid(target_uuid)
            result = await self._api.delete_vlan_item(target_uuid, force=self._direct_write_force)
            if (
                unloaded := await self._loaded(self._api.apply_vlan_changes, "its VLANs")
            ) is not None:
                return unloaded
            return AdapterResult.ok(
                data={
                    "uuid": target_uuid,
                    "vlan_id": vlan_id,
                    "result": result,
                },
                message=f"Deleted VLAN {vlan_id or target_uuid}",
            )
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except ValueError as exc:
            return _failed(exc)
        except Exception as exc:
            logger.exception("OPNsense delete_vlan_interface failed")
            return _failed(exc)

    # ═══════════════════════════════════════════════════════════════════════
    # Limb VLAN + DHCP Suppression  (Distribution Engine — Tier 3)
    # ═══════════════════════════════════════════════════════════════════════

    async def create_vlan(
        self,
        vlan_id: int,
        name: str = "",
        **kwargs: Any,
    ) -> AdapterResult:
        """
        Create an L2 VLAN on a limb device.

        On OPNsense this delegates to ``create_vlan_interface`` since
        the OPNsense VLAN model creates the sub-interface device.
        No IP assignment is performed (that is the brain's job).

        Called by the distribution engine Tier 3.
        """
        return await self.create_vlan_interface(
            vlan_id=vlan_id,
            name=name,
            description=f"{_LIMB_MARK}{name}" if name else "",
        )

    async def update_vlan(self, vlan_id: int | str, config: dict[str, Any]) -> AdapterResult:
        """Rename a VLAN: the network page's edit, with the uuid FreeSDN stored or the tag.

        OPNsense keeps one text per VLAN, its description, so the new name goes there
        with the mark ``create_vlan`` writes. The tag and the parent stay; the record's
        own description is FreeSDN's alone (create sends none either). Before this the
        edit was answered "does not support 'update_vlan'".
        """
        name = str(config.get("name") or "").strip()
        if not name:
            return AdapterResult.fail("A VLAN needs a name", error_code="INVALID_CONFIG")
        if len(_LIMB_MARK) + len(name) > _VLAN_DESCR_MAX:
            return AdapterResult.fail(
                f"A VLAN name on OPNsense is at most {_VLAN_DESCR_MAX - len(_LIMB_MARK)} "
                "characters",
                error_code="INVALID_CONFIG",
            )
        tag = vlan_tag(vlan_id)
        uuid = str(vlan_id).strip()
        if tag is not None:
            found = await self._find_vlan(tag=tag, verb="change")
            if isinstance(found, AdapterResult):
                return found
            if found is None:
                return AdapterResult.fail(f"OPNsense has no VLAN {tag}", error_code="NOT_FOUND")
            uuid = str(found.get("uuid") or "")
        result = await self.update_vlan_interface(uuid, description=f"{_LIMB_MARK}{name}")
        if result.success and not (result.data or {}).get("unchanged"):
            device = (result.data or {}).get("device") or uuid
            result.message = f"Renamed VLAN {device} to {name}"
        return result

    async def _made_vlan_changed(
        self, uuid: str, vlan_id: int | str | None, parent_if: str | None
    ) -> AdapterResult | None:
        """None when the VLAN item ``uuid`` still has the tag ``vlan_id`` on
        ``parent_if`` (each when given); else the answer: gone (nothing to delete),
        changed (nothing deleted), or a listing that could not tell. The listing is
        read whole: one cut short (a row fewer than its ``total``) read the VLAN as gone,
        and the rollback finished with it still there."""
        try:
            raw = await self._api.post(
                "/api/interfaces/vlan_settings/searchItem", {"current": 1, "rowCount": -1}
            )
            rows = self._all_rows(raw, "VLAN", "tag")
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            return AdapterResult.fail(
                f"Could not list every VLAN to find the one to delete "
                f"({_search_failure(exc)}); nothing was deleted",
                error_code="VLAN_LOOKUP_FAILED",
            )
        found = next((row for row in rows if row["uuid"] == uuid), None)
        if found is None:
            again = [
                str(row.get("vlanif") or row.get("if") or row["uuid"])
                for row in rows
                if vlan_id is not None
                and str(row.get("tag")).strip() == str(vlan_id).strip()
                and (not parent_if or row.get("if") == parent_if)
            ]
            return AdapterResult.ok(
                data={
                    "uuid": uuid,
                    "vlan_id": vlan_id,
                    "already_absent": True,
                    **dhcp_scope_notes.another_vlan(vlan_id, again),
                },
                message=f"VLAN {vlan_id if vlan_id is not None else uuid} not found — "
                "nothing to delete",
            )
        tag_now, parent_now = found.get("tag"), found.get("if")
        if (vlan_id is not None and str(tag_now).strip() != str(vlan_id).strip()) or (
            parent_if and parent_now != parent_if
        ):
            return AdapterResult.fail(
                f"OPNsense VLAN {uuid} is now tag {tag_now} on {parent_now}, not the VLAN "
                f"{vlan_id} on {parent_if} that was made; nothing was deleted",
                error_code="VLAN_CHANGED",
            )
        return None

    async def delete_vlan(
        self,
        vlan_id: int | str,
        *,
        uuid: str | None = None,
        parent_if: str | None = None,
    ) -> AdapterResult:
        """
        Delete an L2 VLAN from a limb device.

        Called by the distribution engine for rollback / retraction, and by the
        network module with text: the tag ("20") or the uuid FreeSDN stored. A
        distribution's undo names the item its create made (``uuid``, on
        ``parent_if``): only that one, and only while it still has the tag there.
        """
        tag = vlan_tag(vlan_id)
        if uuid is not None:
            return await self.delete_vlan_interface(
                vlan_id=tag if tag is not None else vlan_id, uuid=uuid, parent_if=parent_if
            )
        if tag is not None:
            return await self.delete_vlan_interface(vlan_id=tag)
        # Anything that is not a tag must be a uuid (checked before any delete).
        return await self.delete_vlan_interface(uuid=str(vlan_id).strip())

    async def suppress_dhcp(self, vlan_id: int) -> AdapterResult:
        """
        Suppress DHCP on a specific VLAN interface.

        On a limb device, DHCP must be disabled so that only the
        brain serves DHCP for this VLAN.  This prevents multiple
        DHCP servers on the same broadcast domain.

        Called by the distribution engine Tier 3.
        """
        try:
            interface = f"vlan{vlan_id}"
            on = await self._dhcp_backends()
            if not on:
                return _no_dhcp_server(interface)
            # Every server that is on: Kea and Dnsmasq can both run, each on its own
            # interfaces, and only the first was looked at (E215). A scope FreeSDN did
            # not make in either is reported before anything is deleted.
            row, _why = await self._dhcp_interface(interface)
            if row is not None:
                for backend in on:
                    theirs = await self._dhcp_of_others(interface, row, backend)
                    if theirs is not None:
                        return theirs
            return await self._delete_scope_everywhere(interface, on)
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            return AdapterResult.fail(
                f"Failed to suppress DHCP on VLAN {vlan_id}: {exception_text(exc)}",
            )

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP Scope / Subnet CRUD  (Orchestration)
    # ═══════════════════════════════════════════════════════════════════════

    async def _detect_dhcp_backend(self) -> str:
        """The DHCP server FreeSDN can manage here: ``"kea"`` or ``"dnsmasq"`` where
        its own enable switch is on (Kea first), else ``"none"`` (ISC DHCP, which has
        no settings API, or a state that could not be read).

        26.x has Kea and Dnsmasq in core and both APIs answer either way: this used
        to take "Kea's subnet search answers" for "Kea runs", so on the lab's 26.7,
        whose DHCP is Dnsmasq's, a DHCP scope went to Kea (which refused it)."""
        return next(iter(await self._dhcp_backends()), "none")

    async def _dhcp_backends(self) -> list[str]:
        """Every DHCP server FreeSDN can manage here that is switched on, Kea first."""
        try:
            servers = await self._api.dhcp_servers_26()
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception:
            return []
        return [name for name in ("kea", "dnsmasq") if servers.get(f"{name}_on")]

    async def _dhcp_interface(self, interface: str) -> tuple[dict[str, Any] | None, str]:
        """The assigned interface a DHCP scope for ``interface`` goes on: an
        interface name (``opt1``) or device as given, or the engine's ``vlan<tag>``:
        the VLAN with that tag on this gateway's parent. (None, why) without one."""
        export = await self._api.get_interfaces()
        found = vlan_l3.interface_named(interface, export)
        if found is not None:
            return found, ""
        tag = vlan_l3.engine_tag(interface)
        if tag is None:
            return None, f"OPNsense has no assigned interface {interface!r}"
        parent = self.config.get("parent_interface") or await self._resolve_parent_interface()
        listed = await self.get_vlan_devices()
        if not listed.success:
            return None, "Could not list the VLANs to find this one"
        devices = [
            str(v.get("device") or "")
            for v in (listed.data or {}).get("vlans", [])
            if isinstance(v, dict)
            and v.get("tag") == tag
            and (not parent or v.get("parent") == parent)
        ]
        if not devices:
            return None, f"OPNsense has no VLAN {tag}{f' on {parent}' if parent else ''}"
        found = vlan_l3.interface_named(devices[0], export) if devices[0] else None
        if found is None:
            return None, f"VLAN {tag} ({devices[0] or 'no device'}) is not an assigned interface"
        return found, ""

    async def _dnsmasq_ranges(self) -> list[dict[str, Any]]:
        return [
            r for r in self._rows(await self._api.search_dnsmasq_ranges()) if isinstance(r, dict)
        ]

    @staticmethod
    def _dnsmasq_range_values(row: dict[str, Any]) -> dict[str, str]:
        """What a Dnsmasq range hands out (``dhcp_scope_notes``); a field the row does not
        name is left out."""
        held = {}
        span = [str(row.get(field) or "").strip() for field in ("start_addr", "end_addr")]
        if any(span):
            held["range"] = "-".join(span)
        if "lease_time" in row:
            lease = str(row["lease_time"] or "").strip()
            held["lease time"] = f"{lease} s" if lease else dhcp_scope_notes.ROUTERS_OWN
        if "domain" in row:
            held["domain"] = str(row["domain"] or "").strip() or dhcp_scope_notes.ROUTERS_OWN
        return held

    async def _create_dhcp_scope_dnsmasq(
        self,
        interface: str,
        range_start: str,
        range_end: str,
        *,
        dns_servers: list[str] | None = None,
        domain_name: str | None = None,
        lease_time: int | None = None,
    ) -> AdapterResult:
        """A Dnsmasq DHCP range on the assigned interface for ``interface``, marked as
        FreeSDN's; Dnsmasq is told to listen there when its listen list leaves it out
        (a range on an interface Dnsmasq does not listen on hands out nothing). One
        FreeSDN made before with other addresses is changed to these (E213: it was
        reported as already there, and the VLAN kept its old range), with another domain
        or lease time too (E527).

        OPNsense keeps the DNS servers Dnsmasq hands out in a list of DHCP options of its
        own, not in the range. FreeSDN does not write that list and says so."""
        row, why = await self._dhcp_interface(interface)
        if row is None:
            return AdapterResult.fail(
                f"{why}, so Dnsmasq has nowhere to hand out {range_start}-{range_end}. "
                "Nothing was written. Assign it and give it its address in OPNsense first "
                "(Interfaces > Assignments).",
                error_code="NOT_SUPPORTED",
            )
        identifier = vlan_l3.assigned(row)
        network = vlan_l3.network_of(row, range_start)
        if network is None or vlan_l3.network_of(row, range_end) != network:
            have = ", ".join(str(n) for n in vlan_l3.networks(row)) or "no address"
            return AdapterResult.fail(
                f"{identifier} has {have}; {range_start}-{range_end} is not in its network, "
                "so Dnsmasq would hand out nothing there. Nothing was written.",
                error_code="INVALID_CONFIG",
            )
        asked = dhcp_scope_notes.asked_for(
            range_start,
            range_end,
            dns_servers=dns_servers,
            domain_name=domain_name,
            lease_time=lease_time,
            own={str(net.ip) for net in vlan_l3.networks(row)},
        )
        notes: list[str] = []
        dns = asked.pop("DNS servers", dhcp_scope_notes.ROUTER_ITSELF)
        if dns_servers == [] or dns != dhcp_scope_notes.ROUTER_ITSELF:
            not_done = f"{dns} were not set" if dns_servers else "were not cleared"
            notes.append(
                f"DNS servers {not_done}: FreeSDN does not write the DHCP options of "
                f"OPNsense's Dnsmasq, so clients on {identifier} are given the firewall itself "
                f"unless an option there says otherwise. {'Add' if dns_servers else 'Remove'} "
                "them in OPNsense (Services > Dnsmasq DNS & DHCP > DHCP options, option 6)"
            )
        marker = vlan_l3.scope_marker(interface)
        ours = [
            r
            for r in await self._dnsmasq_ranges()
            if str(r.get("description") or "").strip() == marker
        ]
        held = [self._dnsmasq_range_values(r) for r in ours]
        same = [not dhcp_scope_notes.differing(values, asked) for values in held]
        there_row = ours[same.index(True)] if True in same else None
        if there_row is not None:
            return AdapterResult.ok(
                data={
                    "interface": identifier,
                    "uuid": there_row.get("uuid", ""),
                    "range_start": there_row.get("start_addr", ""),
                    "range_end": there_row.get("end_addr", ""),
                    "backend": "dnsmasq",
                    "already_existed": True,
                    **dhcp_scope_notes.cleared(
                        held[same.index(True)],
                        asked,
                        dns_servers=dns_servers,
                        domain_name=domain_name,
                        lease_time=lease_time,
                    ),
                    **dhcp_scope_notes.noted(notes),
                },
                message=". ".join(
                    [f"Dnsmasq already has FreeSDN's DHCP range on {identifier}", *notes]
                ),
            )
        if len(ours) > 1:
            return AdapterResult.fail(
                f"More than one Dnsmasq DHCP range is described {marker!r}; nothing was changed"
            )
        body: dict[str, Any] = {
            "interface": identifier,
            "start_addr": range_start,
            "end_addr": range_end,
            "domain_type": "range",
            "description": marker,
        }
        if lease_time or not ours:
            body["lease_time"] = str(lease_time or _NEW_SCOPE_LEASE)
        if domain_name or (ours and "domain" in asked):
            body["domain"] = domain_name or ""
        changes = ""
        if ours:
            changes = dhcp_scope_notes.changes_text(
                held[0], asked, dhcp_scope_notes.differing(held[0], asked)
            )
            notes.insert(0, dhcp_scope_notes.changed_note(identifier, changes))
            uuid = str(ours[0].get("uuid") or "")
            self._validate_uuid(uuid)
            await self._api.set_dnsmasq_range(uuid, body, force=self._direct_write_force)
        else:
            added = await self._api.add_dnsmasq_range(body, force=self._direct_write_force)
            uuid = added.get("uuid", "") if isinstance(added, dict) else ""
            if not uuid:
                return AdapterResult.fail(f"Dnsmasq did not save the DHCP range: {added}")
        listening = await self._api.get_dnsmasq_listen_interfaces()
        listen_added = bool(listening) and identifier not in listening
        if listen_added:
            await self._api.set_dnsmasq_listen_interfaces(
                [*listening, identifier], force=self._direct_write_force
            )
        if (unloaded := await self._loaded(self._api.reconfigure_dnsmasq, "Dnsmasq")) is not None:
            return unloaded
        return AdapterResult.ok(
            data={
                "interface": identifier,
                "uuid": uuid,
                "range_start": range_start,
                "range_end": range_end,
                "backend": "dnsmasq",
                "listen_added": listen_added,
                # Not made now: undoing this step deletes nothing.
                **({"already_existed": True} if ours else {}),
                **dhcp_scope_notes.cleared(
                    asked,
                    asked,
                    dns_servers=dns_servers,
                    domain_name=domain_name,
                    lease_time=lease_time,
                ),
                **dhcp_scope_notes.noted(notes),
            },
            message=f"Dnsmasq hands out {range_start}-{range_end} on {identifier}"
            + (f"; {changes}" if changes else "")
            + (" (now listening there)" if listen_added else ""),
        )

    async def _own_dnsmasq_ranges(self, interface: str) -> list[dict[str, Any]]:
        """The Dnsmasq ranges FreeSDN made for ``interface`` (its marker)."""
        marker = vlan_l3.scope_marker(interface)
        return [
            r
            for r in await self._dnsmasq_ranges()
            if str(r.get("description") or "").strip() == marker
        ]

    async def has_dnsmasq_scope(self, interface: str) -> bool:
        """Whether Dnsmasq holds a range FreeSDN made for ``interface``. Without one its
        removal deletes nothing, and OPNsense reloads no firewall rules (E716). Yes where
        that cannot be read."""
        try:
            raw = await self._api.search_dnsmasq_ranges()
            marker = vlan_l3.scope_marker(interface)
            return any(
                str(row.get("description") or "").strip() == marker
                for row in self._all_rows(raw, "Dnsmasq range")
            )
        except Exception:  # noqa: BLE001 - not known: the removal is looked at as before
            return True

    async def has_alias(self, name: str) -> bool | None:
        """Whether OPNsense lists an alias of this name; None where that cannot be read. To
        make one that is there, or to delete one that is gone, sends nothing (E766)."""
        try:
            rows = self._all_rows(await self._api.get_aliases(name), "alias", "name")
            return any(row["name"] == name for row in rows)
        except Exception:  # noqa: BLE001 - not known
            return None

    async def _delete_dhcp_scope_dnsmasq(self, interface: str) -> AdapterResult:
        """Delete the Dnsmasq range FreeSDN made for ``interface`` (its marker), and
        nothing else. Dnsmasq's listen list is left as it is: FreeSDN cannot tell an
        interface it added from one the operator chose."""
        marker = vlan_l3.scope_marker(interface)
        ours = await self._own_dnsmasq_ranges(interface)
        if len(ours) > 1:
            return AdapterResult.fail(
                f"More than one Dnsmasq DHCP range is described {marker!r}; nothing was deleted"
            )
        if not ours:
            return AdapterResult.ok(
                data={"interface": interface, "backend": "dnsmasq", "already_absent": True},
                message=f"Dnsmasq has no DHCP range FreeSDN made for {interface}",
            )
        uuid = str(ours[0].get("uuid") or "")
        await self._api.del_dnsmasq_range(uuid, force=self._direct_write_force)
        if (unloaded := await self._loaded(self._api.reconfigure_dnsmasq, "Dnsmasq")) is not None:
            return unloaded
        return AdapterResult.ok(
            data={"interface": interface, "backend": "dnsmasq", "uuid": uuid},
            message=f"Deleted FreeSDN's Dnsmasq DHCP range for {interface}",
        )

    async def _dhcp_of_others(
        self, interface: str, row: dict[str, Any], backend: str
    ) -> AdapterResult | None:
        """DHCP ``backend`` hands out on the limb's VLAN (assigned as ``row``) that FreeSDN
        did not make: left alone and reported, since suppressing it would mean deleting
        the operator's configuration. None when there is none."""
        from app.adapters.opnsense.dhcp_scope_reads import static_only

        identifier = vlan_l3.assigned(row)
        marker = vlan_l3.scope_marker(interface)
        if backend == "kea":
            # A Kea subnet names no interface: it serves the one it listens on whose
            # network it is.
            networks = [n.network for n in vlan_l3.networks(row)]
            theirs = [
                r
                for r in self._rows(await self._api.get_kea_dhcpv4_subnets())
                if str(r.get("description") or "").strip() != marker
                and vlan_l3.covers(r.get("subnet"), networks)
            ]
            if not theirs or identifier not in await self._api.get_kea_listen_interfaces():
                return None
            server, what = "Kea", "subnet"
            spans = ", ".join(str(r.get("pools") or r.get("subnet")) for r in theirs)
            where = "Services > Kea DHCP > Kea DHCPv4 > Subnets"
        else:
            theirs = [
                r
                for r in await self._dnsmasq_ranges()
                if str(r.get("interface") or "") == identifier
                and str(r.get("description") or "").strip() != marker
            ]
            if not theirs:
                return None
            server, what = "Dnsmasq", "range"
            spans = ", ".join(
                "fixed addresses"
                if static_only(r)
                else f"{r.get('start_addr', '')}-{r.get('end_addr', '')}"
                for r in theirs
            )
            where = "Services > Dnsmasq DNS & DHCP > DHCP ranges"
        return AdapterResult.fail(
            f"{server} hands out {spans} on {identifier}, a {what} FreeSDN did not "
            f"make, so DHCP there stays on. Remove it in OPNsense ({where}) for the "
            "brain alone to serve this VLAN.",
            error_code="CONFLICT",
        )

    async def get_dhcp_scopes(self) -> AdapterResult:
        """Every DHCPv4 scope this OPNsense has in a server with an API (Dnsmasq
        ranges, Kea subnets; ISC DHCP has none), each row naming its ``backend``
        and the ``names`` its interface goes by (see ``dhcp_scope_reads``).

        This read asked ISC alone, which a stock 26.x answers with 404, so it failed
        there and the drift checks built on it saw no scope (lab 26.7, 2026-12-07).
        """
        from app.adapters.opnsense.dhcp_scope_reads import scopes

        try:
            sources = await self._api.dhcp_scope_sources()
        except Exception as exc:
            logger.exception("OPNsense adapter operation failed")
            return _failed(exc)
        if all(sources.get(key) is None for key in ("dnsmasq", "kea")):
            return AdapterResult.fail(_NO_SUCH_API, error_code="NOT_SUPPORTED")
        rows = scopes(sources)
        return AdapterResult.ok(data={"scopes": rows, "count": len(rows)})

    async def create_dhcp_scope(
        self,
        interface: str,
        range_start: str,
        range_end: str,
        *,
        gateway: str = "",
        subnet: str = "",
        dns_servers: list[str] | None = None,
        ntp_servers: list[str] | None = None,
        domain_name: str | None = None,
        lease_time: int | None = None,
    ) -> AdapterResult:
        """
        Enable / create a DHCP scope on a specific interface.

        OPNsense DHCPv4 scopes are keyed by interface name (e.g.
        ``opt3``, ``lan``, ``igb0_vlan100``).

        Called by the distribution engine (Tier 2) with parameters
        from CanonicalVLAN.

        Parameters
        ----------
        interface : str
            Interface name (e.g. ``vlan10``, ``opt3``).
        range_start : str
            First IP in the DHCP pool.
        range_end : str
            Last IP in the DHCP pool.
        gateway : str, keyword-only
            Gateway IP address for DHCP clients.
        subnet : str, keyword-only
            Subnet in CIDR notation (e.g. ``192.168.10.0/24``).
            Accepted from the distribution engine for context; the
            OPNsense DHCP scope derives the subnet from the interface
            configuration.
        dns_servers : list[str], keyword-only
            Up to 2 DNS server IPs.
        ntp_servers : list[str], keyword-only
            Up to 2 NTP server IPs.
        domain_name : str, keyword-only
            Domain name for DHCP clients.
        lease_time : int, keyword-only
            Default/max lease time in seconds.

        DNS servers, a domain or a lease time not given (None) are left as they are in a
        scope FreeSDN made before. A new one gets a lease of a day, and OPNsense's defaults
        for the others. An empty list or name clears them.
        """
        try:
            backend = await self._detect_dhcp_backend()

            if backend == "dnsmasq":
                return await self._create_dhcp_scope_dnsmasq(
                    interface,
                    range_start,
                    range_end,
                    dns_servers=dns_servers,
                    domain_name=domain_name,
                    lease_time=lease_time,
                )
            if backend == "kea":
                return await self._create_dhcp_scope_kea(
                    interface,
                    range_start,
                    range_end,
                    gateway=gateway,
                    dns_servers=dns_servers,
                    domain_name=domain_name,
                    lease_time=lease_time,
                )

            return _no_dhcp_server(interface)
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.exception("OPNsense create_dhcp_scope failed")
            return _failed(exc)

    @staticmethod
    def _kea_subnet_values(
        row: dict[str, Any], asked: dict[str, str], own: Collection[str]
    ) -> dict[str, str]:
        """What a Kea subnet (a search row, its options as ``option_data.<name>``) hands
        out; a field the row does not name is left out. One pool of several that is the
        range asked for is that range."""
        held = {}
        written = re.split(r"[\n,]", str(row.get("pools") or ""))
        pools = [pool for item in written if (pool := re.sub(r"\s+", "", item))]
        if pools:
            held["range"] = asked["range"] if asked["range"] in pools else ", ".join(pools)
        if row.get("subnet"):
            held["network"] = str(row["subnet"])
        if "valid_lifetime" in row:
            lease = str(row["valid_lifetime"] or "").strip()
            held["lease time"] = f"{lease} s" if lease else dhcp_scope_notes.ROUTERS_OWN
        if "option_data.domain_name_servers" in row:
            servers = re.split(r"[\s,]+", str(row["option_data.domain_name_servers"] or ""))
            held["DNS servers"] = dhcp_scope_notes.dns_text(servers, own)
        if "option_data.routers" in row:
            held["gateway"] = str(row["option_data.routers"] or "") or dhcp_scope_notes.ROUTERS_OWN
        if "option_data.domain_name" in row:
            held["domain"] = (
                str(row["option_data.domain_name"] or "") or dhcp_scope_notes.ROUTERS_OWN
            )
        return held

    async def _create_dhcp_scope_kea(
        self,
        interface: str,
        range_start: str,
        range_end: str,
        *,
        gateway: str = "",
        dns_servers: list[str] | None = None,
        domain_name: str | None = None,
        lease_time: int | None = None,
    ) -> AdapterResult:
        """A Kea subnet for the assigned interface for ``interface``: that interface's
        network with a pool ``range_start-range_end``, marked as FreeSDN's; Kea is told
        to listen there when its interface list leaves it out (Kea serves a subnet only on
        an interface it listens on whose address is in it).

        Lab, 26.7: this sent the subnet as ``subnet`` (refused: the item is
        ``subnet4``), the DNS servers as ``domain-name-servers`` (dropped: the field is
        ``domain_name_servers``) and, without a subnet from the caller,
        ``<range_start>/24`` (host bits set); the network now comes from the interface,
        as for Dnsmasq. FreeSDN's own subnet with another network or pool is changed to
        this one (E213), with another gateway, other DNS servers, another domain or lease
        time too: the domain was dropped, and a change of these answered "already there"
        (E527)."""
        row, why = await self._dhcp_interface(interface)
        if row is None:
            return AdapterResult.fail(
                f"{why}, so Kea has nowhere to hand out {range_start}-{range_end}. "
                "Nothing was written. Assign it and give it its address in OPNsense first "
                "(Interfaces > Assignments).",
                error_code="NOT_SUPPORTED",
            )
        identifier = vlan_l3.assigned(row)
        network = vlan_l3.network_of(row, range_start)
        if network is None or vlan_l3.network_of(row, range_end) != network:
            have = ", ".join(str(n) for n in vlan_l3.networks(row)) or "no address"
            return AdapterResult.fail(
                f"{identifier} has {have}; {range_start}-{range_end} is not in its network, "
                "so Kea would hand out nothing there. Nothing was written.",
                error_code="INVALID_CONFIG",
            )
        marker = vlan_l3.scope_marker(interface)
        ours = [
            r
            for r in self._rows(await self._api.get_kea_dhcpv4_subnets())
            if str(r.get("description") or "").strip() == marker
        ]
        address = next(
            str(net.ip) for net in vlan_l3.networks(row) if str(net.network) == str(network)
        )
        own = {gateway, *(str(net.ip) for net in vlan_l3.networks(row))}
        asked = dhcp_scope_notes.asked_for(
            range_start,
            range_end,
            dns_servers=dns_servers,
            domain_name=domain_name,
            lease_time=lease_time,
            own=own,
        )
        asked["network"] = str(network)
        if gateway:
            asked["gateway"] = gateway
        # With "auto collect" on, OPNsense puts the interface's own address in place of the
        # routers and DNS servers of the subnet with every save of Kea's settings (E527),
        # so it is on only where that is what is asked for. Off, both are named: without
        # them the clients get none.
        dns = asked.get("DNS servers", dhcp_scope_notes.ROUTER_ITSELF)
        by_hand = gateway not in ("", address) or dns != dhcp_scope_notes.ROUTER_ITSELF
        for there in ours:
            if by_hand and str(there.get("option_data_autocollect") or "0") == "1":
                continue
            held = self._kea_subnet_values(there, asked, own)
            if not dhcp_scope_notes.differing(held, asked):
                return AdapterResult.ok(
                    data={
                        "interface": identifier,
                        "uuid": there.get("uuid", ""),
                        "subnet": there.get("subnet", ""),
                        "pools": there.get("pools", ""),
                        "backend": "kea",
                        "already_existed": True,
                        **dhcp_scope_notes.cleared(
                            held,
                            asked,
                            dns_servers=dns_servers,
                            domain_name=domain_name,
                            lease_time=lease_time,
                        ),
                    },
                    message=f"Kea already has FreeSDN's DHCP subnet on {identifier}",
                )
        if len(ours) > 1:
            return AdapterResult.fail(
                f"More than one KEA DHCP scope is described {marker!r}; nothing was changed"
            )
        body: dict[str, Any] = {
            "subnet": str(network),
            "description": marker,
            "pools": f"{range_start}-{range_end}",
        }
        if by_hand or not ours:
            body["option_data_autocollect"] = "0" if by_hand else "1"
        option_data: dict[str, str] = {}
        if gateway or (by_hand and not ours):
            option_data["routers"] = gateway or address
        # An edit names what is asked for though it is empty: that clears it.
        if dns_servers or (by_hand if not ours else "DNS servers" in asked):
            option_data["domain_name_servers"] = ",".join(dns_servers or [address])
        if domain_name or (ours and "domain" in asked):
            option_data["domain_name"] = domain_name or ""
        if option_data:
            body["option_data"] = option_data
        if lease_time or not ours:
            body["valid_lifetime"] = str(lease_time or _NEW_SCOPE_LEASE)
        changes = ""
        if ours:
            held = self._kea_subnet_values(ours[0], asked, own)
            changes = dhcp_scope_notes.changes_text(
                held, asked, dhcp_scope_notes.differing(held, asked)
            )
            uuid = str(ours[0].get("uuid") or "")
            self._validate_uuid(uuid)
            await self._api.set_kea_dhcpv4_subnet(uuid, body, force=self._direct_write_force)
        else:
            added = await self._api.add_kea_dhcpv4_subnet(body, force=self._direct_write_force)
            uuid = added.get("uuid", "") if isinstance(added, dict) else ""
            if not uuid:
                return AdapterResult.fail(f"Kea did not save the DHCP subnet: {added}")
        listening = await self._api.get_kea_listen_interfaces()
        listen_added = identifier not in listening
        if listen_added:
            await self._api.set_kea_listen_interfaces(
                [*listening, identifier], force=self._direct_write_force
            )
        if (unloaded := await self._loaded(self._api.apply_kea_changes, "Kea")) is not None:
            return unloaded
        return AdapterResult.ok(
            data={
                "interface": identifier,
                "uuid": uuid,
                "subnet": str(network),
                "range_start": range_start,
                "range_end": range_end,
                "backend": "kea",
                "listen_added": listen_added,
                # Not made now: undoing this step deletes nothing, and says what is left.
                **({"already_existed": True} if ours else {}),
                **dhcp_scope_notes.cleared(
                    asked,
                    asked,
                    dns_servers=dns_servers,
                    domain_name=domain_name,
                    lease_time=lease_time,
                ),
                **dhcp_scope_notes.noted(
                    [dhcp_scope_notes.changed_note(identifier, changes)] if changes else []
                ),
            },
            message=f"Kea hands out {range_start}-{range_end} on {identifier}"
            + (f"; {changes}" if changes else "")
            + (" (now listening there)" if listen_added else ""),
        )

    async def _delete_dhcp_scope_kea(self, interface: str) -> AdapterResult:
        """Delete the Kea subnet FreeSDN made for ``interface`` (exactly its marker: a
        substring match took vlan100's scope for vlan10), and nothing else. Kea's
        interface list is left as it is: FreeSDN cannot tell an interface it added from
        one the operator chose."""
        marker = vlan_l3.scope_marker(interface)
        ours = [
            r
            for r in self._rows(await self._api.get_kea_dhcpv4_subnets())
            if str(r.get("description") or "").strip() == marker
        ]
        if len(ours) > 1:
            return AdapterResult.fail(
                f"More than one KEA DHCP scope is described {marker!r}; nothing was deleted"
            )
        if not ours:
            return AdapterResult.ok(
                data={"interface": interface, "backend": "kea", "already_absent": True},
                message=f"Kea has no DHCP subnet FreeSDN made for {interface}",
            )
        uuid = str(ours[0].get("uuid") or "")
        self._validate_uuid(uuid)
        await self._api.del_kea_dhcpv4_subnet(uuid, force=self._direct_write_force)
        if (unloaded := await self._loaded(self._api.apply_kea_changes, "Kea")) is not None:
            return unloaded
        return AdapterResult.ok(
            data={"interface": interface, "backend": "kea", "uuid": uuid},
            message=f"Deleted FreeSDN's Kea DHCP subnet for {interface}",
        )

    async def _delete_scope_everywhere(self, interface: str, on: list[str]) -> AdapterResult:
        """Delete the scope FreeSDN made for ``interface`` on each server that is on."""
        done: list[AdapterResult] = []
        for backend in on:
            result = await (
                self._delete_dhcp_scope_kea(interface)
                if backend == "kea"
                else self._delete_dhcp_scope_dnsmasq(interface)
            )
            if not result.success:
                return result
            done.append(result)
        return next((r for r in done if not r.data.get("already_absent")), done[0])

    async def _handed_out_otherwise(
        self, interface: str, made: list[str], on: list[str]
    ) -> str | None:
        """What a scope FreeSDN made for ``interface`` hands out now, on the servers that are
        on, where that is not one of the ranges ``made`` ("first-last") alone."""
        from app.adapters.opnsense.dhcp_scope_reads import handed_out

        marker = vlan_l3.scope_marker(interface)
        for backend in on:
            rows = (
                self._rows(await self._api.get_kea_dhcpv4_subnets())
                if backend == "kea"
                else await self._dnsmasq_ranges()
            )
            for row in rows:
                if str(row.get("description") or "").strip() != marker:
                    continue
                ranges = handed_out(row)
                if ranges not in [[tuple(r.split("-", 1))] for r in made]:
                    now = ", ".join(
                        f"{a}-{b}" if a and b else "a range that could not be read"
                        for a, b in ranges
                    )
                    return f"{backend.capitalize()} now hands out {now or 'no range'}"
        return None

    async def delete_dhcp_scope(self, interface: str, *, range: str | None = None) -> AdapterResult:
        """
        Disable the DHCP scope on a specific interface.

        Called by the distribution engine for rollback or retraction. On Kea or
        Dnsmasq (26.x) the scope FreeSDN made is deleted. With neither on (ISC
        DHCP, which has no settings API) nothing is written and the reason is said.

        An undo names the range FreeSDN set last (``range``, "first-last"): the scope goes
        only while it hands out that one, as on pfSense and OpenWrt. One changed by hand
        was deleted, and nothing said (review of 12-29).
        """
        try:
            # With both on, only the first was looked at, and a scope on the other stayed
            # and served on, reported as already absent (E1416).
            on = await self._dhcp_backends()
            if not on:
                return _no_dhcp_server(interface)
            made = dhcp_scope_notes.ranges_set(range) if range else []
            now = await self._handed_out_otherwise(interface, made, on) if made else None
            if now is not None:
                return AdapterResult.fail(
                    f"{now} on {interface}, not {range} which FreeSDN set last; nothing was "
                    "changed",
                    error_code="CONFLICT",
                )
            return await self._delete_scope_everywhere(interface, on)
        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except Exception as exc:
            logger.exception("OPNsense delete_dhcp_scope failed")
            return _failed(exc)
