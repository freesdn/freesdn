# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - OPNsense API Client
===================================

Low-level async HTTP client for the OPNsense REST API.
All endpoints live under /api/{module}/{controller}/{action}.

Covers:
  - System / Firmware / Reboot / Backup
  - Interfaces / ARP / NDP
  - Firewall Rules (filter CRUD + apply)
  - Firewall Aliases (CRUD + reconfigure)
  - NAT — Source NAT + Port Forwards (CRUD + apply)
  - DHCP — Leases + Static Mappings (CRUD)
  - DNS — Unbound host overrides + domain overrides (CRUD)
  - WireGuard — Servers + Peers (CRUD)
  - OpenVPN — Instances + status
  - IPsec — Tunnels + SAD/SPD + status
  - Routing — Static routes (CRUD) + kernel table
  - Gateway health
  - Services (list / start / stop / restart)
  - IDS/IPS — Suricata settings / rules / alerts
  - Traffic Shaper — Pipes / Queues / Rules (CRUD)
  - Diagnostics — Logs / Traffic / Ping / Traceroute / DNS Lookup
  - Configuration backup / restore
"""

import asyncio
import contextlib
import html
import ipaddress
import logging
import random
import re
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime
from itertools import takewhile
from typing import TYPE_CHECKING, Any, ClassVar, NoReturn

import httpx

from app.adapters import io_policy
from app.adapters.apply_context import (
    FORCE_DOES_NOT_LIFT_READ_ONLY,
    answered_as_refused,
    count_device_read,
    count_device_write,
    read_only_refuses_write,
)
from app.adapters.base import OUTCOME_UNKNOWN, kept_kind_reason
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterKnownOutcomeError,
    AdapterNotFoundError,
    AdapterOutcomeUnknownError,
    AdapterReadOnlyError,
    AdapterRefusedError,
    AdapterTimeoutError,
    AdapterUnreadableWriteError,
    CapabilityNotSupportedError,
    mark_outcome_unknown,
)
from app.adapters.http_utils import CircuitBreaker
from app.adapters.opnsense import dhcp26
from app.adapters.route_gateway import as_address, family_of, named_by_address, why_not_named
from app.adapters.sent_secrets import own_secrets, without_sent_secrets
from app.core.http_client import _cap_connect_timeout, build_async_client
from app.core.redaction import secret_values
from app.core.task_time_limit import soft_limit_waits
from app.core.transaction_keepalive import keep_alive
from app.core.url_host import url_host
from app.core.xml_utils import UnsafeXML, parse_untrusted_xml

if TYPE_CHECKING:
    from app.adapters.opnsense.saved_aliases import AliasScan

logger = logging.getLogger(__name__)

# Firewall apply with savepoint (see ``apply_firewall_changes``). OPNsense's
# rollback timer restores the rules of the revision it was given after this long unless
# cancelled; the reachability probe must finish well inside it (3 x 8 s + 2 x 2 s = 28 s).
_ROLLBACK_SECONDS = 60
# While that timer runs, OPNsense starts no other (``flock -n`` around it), and it looks once
# a second whether it was cancelled: a load made right after a cancel had no timer, and
# FreeSDN promised its rollback (E826).
_TIMER_ENDS_SECONDS = 1.5
# A saved search's page (what the lab recordings ask), and how many pages a
# search read whole (:meth:`OPNsenseClient._search_whole`) asks at most.
_SEARCH_PAGE = 1000
_SEARCH_PAGES_MAX = 100
# The pages of a listing read for a page to show (:meth:`OPNsenseClient._search_listed`).
_LISTED_PAGES_MAX = 10
_PROBE_ATTEMPTS = 3
_PROBE_TIMEOUT_SECONDS = 8
_PROBE_PAUSE_SECONDS = 2.0
# A gateway error (502 to 504) says the web server or a proxy got the request and
# OPNsense's own service did not answer yet, as for some seconds after a reload: the
# probe asks on for this long. With one last attempt it stays inside the timer above.
_BUSY_STATUSES = frozenset({502, 503, 504})
_PROBE_BUSY_SECONDS = 30.0
# After a load OPNsense did not confirm: how long FreeSDN waits before it looks
# whether it still gets in, as the load may still be running.
_LATE_LOAD_SECONDS = 20.0
# OPNsense fills its alias tables under a lock, which its own job of every minute takes too:
# a load that comes while that runs is left out, and answered "ok" (26.7, ``flock -n -E 0``).
# So often the tables are looked at after a load, with a new load and this pause in between.
_FILL_LOOKS = 5
_FILL_PAUSE_SECONDS = 3.0
# How many tables are read before a load to compare them with what is saved: each is a request
# of its own, one after another.
_TABLES_MAX = 20
# What a load of the aliases says when it is not known to have filled them.
_TABLES_LEFT_OUT = (
    "OPNsense was busy with its alias tables and left FreeSDN's load of them out. The change is "
    "saved, and OPNsense loads it by itself within minutes. FreeSDN puts nothing back if it cuts "
    "FreeSDN off then. Check it under Firewall > Aliases in OPNsense."
)
_TABLES_NOT_READ = (
    "FreeSDN could not read whether OPNsense filled its alias tables with this load. The change "
    "is saved, and FreeSDN still gets in. FreeSDN puts nothing back if a table that is filled "
    "later cuts FreeSDN off. Check it under Firewall > Aliases in OPNsense."
)
# How long OPNsense may search its log (a month of it, line by line) before FreeSDN goes on
# without, and how many lines it is asked for.
_LOG_SECONDS = 15.0
_LOG_LINES = 5
# How long a load may run: OPNsense's API waits 120 s for its own backend, then answers.
# The guard waits as long for that answer, and without one looks again until then: a
# load that ends after FreeSDN looked cuts it off all the same.
_LOAD_ENDS_SECONDS = 130.0
# A revision, e.g. 1764835200.1234: the time in the name of a history entry, or what a
# savepoint answers. The second is not the first: OPNsense writes the time of the
# configuration with two decimals and names the file after another one (``Config::save``,
# 25.7 to 26.7; equal in none of 60 entries on the lab box). The rollback timer looks for a
# file with exactly the revision's name and restores nothing without one, so what it gets
# must come from an entry's name (``ConfigRestorePoint``), never from a savepoint.
_REVISION_RE = re.compile(r"\d{9,12}(?:\.\d{1,6})?")
# A configuration history entry (``/api/core/backup/backups/this``): the
# config.xml OPNsense saved at that revision. A rare second save within the
# same microsecond gets an ``_<hrtime>`` suffix and maps to no revision.
_BACKUP_ID_RE = re.compile(r"config-(\d{9,12}(?:\.\d{1,6})?)(_\d{1,20})?\.xml")
# While the new-connection probe runs, the open connection is touched this
# often so the firewall's web server does not close it as idle (OPNsense's
# lighttpd: 30 s idle, 15 requests per connection): on OPNsense 26.7+ it is
# FreeSDN's way back if the new rules lock it out.
_KEEPALIVE_SECONDS = 10.0
# ... and replaced by a new one after this many requests, well before the web server closes
# it for their number. When a new one does not get in, this one is the way back and is read
# half as often, and no more after ``_KEEPALIVE_LAST`` requests over its whole life: that
# outlasts a load of ``_LOAD_ENDS_SECONDS`` and the probe, and leaves it the two requests
# the put-back needs.
_KEEPALIVE_READS = 4
_KEEPALIVE_LAST = 13
# The guard holds its one connection this long when idle. httpx closes an idle
# pooled connection after 5 s by default and quietly dials a NEW one on the
# next request, which the new rules may block: the lab lockout test of
# 2026-12-05 lost its way back exactly so (pf itself kept the old state).
_GUARD_HOLD_SECONDS = 60.0


@dataclass(frozen=True)
class _GuardedLoad:
    """What a guarded load loads, and what a put-back after a lockout reloads."""

    name: str  # in log lines
    change: str  # "The {change} cut FreeSDN off ..."
    previous: str  # "The firewall runs its previous {previous}"
    by_hand: str  # "... and reload {by_hand}."
    reload_path: str
    # A load that can slow FreeSDN's traffic rather than block it (the shaper):
    # an answer that comes too late counts as cut off (see _slow_probe_deadline).
    slow_is_cut_off: bool = False
    # The alias tables are loaded too, right after the rules and before the probe.
    aliases: bool = False


_ALIAS_RECONFIGURE = "/api/firewall/alias/reconfigure"
_FILTER_LOAD = _GuardedLoad(
    name="rule",
    change="new rules",
    previous="rules",
    by_hand="the firewall rules",
    reload_path="/api/firewall/filter/apply",
)
_ALIAS_LOAD = _GuardedLoad(
    name="rule and alias",
    change="new rules and aliases",
    previous="rules and aliases",
    by_hand="the firewall rules and aliases",
    reload_path="/api/firewall/filter/apply",
    aliases=True,
)
_SHAPER_LOAD = _GuardedLoad(
    name="traffic shaper",
    change="new traffic shaper settings",
    previous="traffic shaper settings",
    by_hand="the traffic shaper (Firewall > Shaper, Apply)",
    reload_path="/api/trafficshaper/service/reconfigure",
    slow_is_cut_off=True,
)
# A shaper load is cut FreeSDN off when a read over a new connection takes longer
# than this many times what it took just before the load, and at least the floor.
# Lab, 2026-12-06: with a 1 Kbit/s pipe on FreeSDN's inbound traffic one status
# read still got through in about 8 s (every phase under its own timeout), while
# FreeSDN's next requests, queued behind it, timed out.
_SLOW_PROBE_FACTOR = 5.0
_SLOW_PROBE_FLOOR_SECONDS = 5.0
# ... and at most this, so the guard's open connection is not idle long enough for
# the web server to close it (lighttpd: max-keep-alive-idle = 30).
_SLOW_PROBE_CAP_SECONDS = 20.0


@dataclass(frozen=True)
class ConfigRestorePoint:
    """The firewall's configuration before a FreeSDN rule change.

    ``backup_id`` names the entry in OPNsense's configuration history that
    holds config.xml as it was; ``revision`` is its timestamp when the id maps
    back to one (what the 26.1 rollback timer takes).

    ``saved_since``: the newest history entry, when changes FreeSDN did not make were
    saved after ``backup_id``. A put-back then loads the old rules and leaves that
    newer configuration saved, so nobody's change is dropped.

    ``newest``: the newest entry when the history was read for this; None: ``backup_id``.

    ``own_guard``: the load also starts a waiting alias or port forward. The rollback timer
    up to 26.1 takes neither back, so FreeSDN guards that load itself on every version.

    ``by_hand``: FreeSDN does not know the configuration from before what the load starts,
    and the operator loads it all the same. FreeSDN looks whether it still gets in and puts
    nothing back; ``backup_id`` is the entry to try by hand, empty without one.
    """

    backup_id: str
    revision: str | None
    saved_since: str | None = None
    newest: str | None = field(default=None, compare=False)
    own_guard: bool = False
    by_hand: bool = False

    @classmethod
    def from_backup_id(cls, backup_id: object) -> "ConfigRestorePoint | None":
        """The point for a history id as OPNsense names it, or None for
        anything else (a staged load reads the id back from FreeSDN's own
        record of the write)."""
        if not isinstance(backup_id, str):
            return None
        match = _BACKUP_ID_RE.fullmatch(backup_id)
        if match is None:
            return None
        return cls(backup_id=backup_id, revision=None if match.group(2) else match.group(1))


def api_action(path: str) -> str:
    """An API path in one spelling, to compare it by. OPNsense takes each module, controller and
    action as ``set_item`` and as ``setItem``, and its history keeps what was sent: its own
    pages send the first (25.7 and later), FreeSDN mostly the second (E990: a save on those
    pages was not seen as one of an alias). The arguments stay as they are, and so does any
    other path."""
    parts = path.split("/")
    if parts[:2] != ["", "api"]:
        return path
    named = [part.replace("_", "").lower() for part in parts[2:5]]
    return "/".join([*parts[:2], *named, *parts[5:]])


@dataclass(frozen=True)
class ConfigHistoryEntry:
    """One entry of OPNsense's configuration history: the config.xml of one save, who
    made it (``<user>@<address>``, or ``(root)`` for the box's own scripts) and what
    OPNsense says about it."""

    backup_id: str
    username: str
    description: str
    # The same time as the box's clock shows it, in whole seconds and without a zone, which is
    # how its log writes a time (``last_loads``); None when the box does not say.
    local: datetime | None = field(default=None, compare=False)

    @property
    def saved_at(self) -> float | None:
        """When it was saved, by the box's clock (the timestamp in its id)."""
        match = _BACKUP_ID_RE.fullmatch(self.backup_id)
        return float(match.group(1)) if match else None

    @property
    def path(self) -> str:
        """Where the request that saved it was sent, as it was spelled. Only for FreeSDN's own
        saves, which it spells one way: that tells them from the same on OPNsense's pages."""
        return self.description.split(" ", 1)[0].split("?", 1)[0]

    @property
    def action(self) -> str:
        """What saved it, whoever sent that and however it was spelled (:func:`api_action`)."""
        return api_action(self.path)


# What an API key needs to read the history and to restore an entry of it (one right).
HISTORY_RIGHT = 'the OPNsense right "Diagnostics: Configuration History"'
# What it needs to read which addresses an alias has in pf now.
TABLES_RIGHT = 'the OPNsense right "Diagnostics: PF Table IP addresses"'
# What it needs to read when rules and aliases were last loaded (``last_loads``).
LOG_RIGHT = 'the OPNsense right "Diagnostics: Logs: System"'
# What OPNsense's own scripts write into the history by themselves: nobody's change.
_BOX_BOOKKEEPING = frozenset(
    {
        # After a VPN service reload.
        "Updated plugin interface configuration",
        # Up to 26.1, when the rollback timer took a load's rules back.
        "/usr/local/opnsense/scripts/filter/rollback_timer.php made changes",
        # While it loads the rules: a plugin (CrowdSec) puts an alias of its own back.
        "/usr/local/etc/rc.filter_configure made changes",
    }
)
# Up to 26.1 a savepoint saves the configuration as it is (``savepointAction``), whoever
# asked for it.
_SAVEPOINT_ENTRY = re.compile(r"/api/firewall/\w+/savepoint\b")


def box_time(text: Any) -> datetime | None:
    """A time of ``system_time`` (``Tue Dec 22 05:00:00 UTC 2026``), in the box's own zone;
    None when it is not one."""
    words = str(text or "").split()
    try:
        return datetime.strptime(" ".join([*words[:4], *words[5:]]), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None


@dataclass(frozen=True)
class _ToFill:
    """The alias tables a load is to change. ``scan``: what was found before it, None when that
    could not be read. ``entries``: the saves that can have changed an alias since the tables
    were filled, with ``since_a_load`` when OPNsense's log says when that was."""

    scan: "AliasScan | None"
    entries: list[ConfigHistoryEntry]
    since_a_load: bool


@dataclass(frozen=True)
class LastLoads:
    """When OPNsense last began to load its rules, and when it last wrote out what its alias
    tables are filled from, as its log says: by the box's clock, in whole seconds and without a
    zone. None: its log shows none."""

    rules: datetime | None
    aliases: datetime | None


# OPNsense's own backend writes these two lines (its log "configd"), whoever asked for the load:
# a page of OPNsense, its API or one of its scripts (26.7.11, lab). With the first it loads what
# is saved as rules, with ``skip_alias`` or without. The second is in front of every filling of
# the alias tables.
_LOADS_THE_RULES = ("Reloading filter", re.compile(r"\s*(?:\[[^\]]*\] )?Reloading filter"))
_FILLS_FROM = (
    "OPNsense/Filter generated filter_tables.conf",
    re.compile(r".*OPNsense/Filter generated \S*/filter_tables\.conf"),
)


def _without_zone(text: Any) -> datetime | None:
    """A time as ISO 8601 writes it, by the clock it was written by; None when it is none."""
    try:
        return datetime.fromisoformat(str(text)).replace(tzinfo=None, microsecond=0)
    except ValueError:
        return None


def saved_after_a_load(
    entries: list[ConfigHistoryEntry], at: datetime | None
) -> list[ConfigHistoryEntry] | None:
    """Those of ``entries`` (newest first) a load ``at`` that time (``LastLoads``) may have
    missed: all but the ones saved in an earlier second. None when nothing says so."""
    if at is None or not entries or entries[0].local is None:
        return None
    return list(takewhile(lambda entry: entry.local is None or entry.local >= at, entries))


def saves_by_people(entries: list[ConfigHistoryEntry]) -> list[ConfigHistoryEntry]:
    """``entries`` without what the box's own scripts note about themselves, and without
    savepoints, which change nothing."""
    return [
        entry
        for entry in entries
        if not _SAVEPOINT_ENTRY.match(entry.description)
        and ("@" in entry.username or entry.description not in _BOX_BOOKKEEPING)
    ]


def _summarize_reply(reply: Any) -> str:
    """A short, secret-free description of an OPNsense status reply."""
    if not isinstance(reply, dict):
        return type(reply).__name__
    status = str(reply.get("status", ""))[:60]
    return f"status={status!r}, keys={sorted(str(k) for k in reply)[:8]}"


# OPNsense API paths follow ``/api/{module}/{controller}/{action}[/{uuid}]``.
# We accept ASCII letters, digits, ``_``, ``.``, ``-``, slash, and
# percent-encoded byte sequences (``%XX`` where XX is two hex digits).
# Anything else — ``..``, control bytes, query strings smuggled into
# the path, whitespace, raw colon, raw brackets — gets rejected
# before httpx even sees it.
#
# Tightened: raw ``:`` was previously allowed because the
# OpenVPN ``killSession/{session_id}`` and the diagnostics
# reverse-lookup endpoints interpolate values that contain colons.
# That widened the attack surface across every other path. Call
# sites that need ``:`` now URL-encode it (``%3A``) before
# interpolation; diagnostic endpoints that legitimately need IPv6
# bracket syntax in raw form use :data:`_DIAGNOSTICS_PATH_RE` via
# the ``_validate_path(..., allow_ipv6=True)`` call.
#
# This regex is the LAST-RESORT guard at the entry point of
# ``_request``. It is NOT the only validation: every call site that
# interpolates a user-controlled value into the path MUST also call
# :func:`app.adapters.validation.validate_id` (or a stricter shape
# check, e.g. ``_validate_uuid``) at the call site.
_SAFE_PATH_RE = re.compile(r"^/api(?:/(?:[A-Za-z0-9_.\-]|%[0-9A-Fa-f]{2}){1,128})+/?$")

# Narrow exception for diagnostic paths that interpolate a hostname
# value (e.g. an IPv6 address with embedded ``:`` or ``[``/``]``).
# Only diagnostic endpoints — ``/api/diagnostics/...`` — are eligible
# to use this loosened pattern, and the call site must explicitly
# opt in by passing ``allow_ipv6=True`` to :func:`_validate_path`.
_DIAGNOSTICS_PATH_RE = re.compile(
    r"^/api/diagnostics(?:/(?:[A-Za-z0-9_.\-:\[\]]|%[0-9A-Fa-f]{2}){1,128})+/?$"
)


def _validate_path(path: str, *, allow_ipv6: bool = False) -> None:
    """Reject paths that contain traversal payloads or smuggled query/body.

    Raises ``AdapterError`` (with ``adapter_id="opnsense"``) on
    violation so callers get a 400 rather than letting httpx send a
    request that walks the controller's API surface.

    ``allow_ipv6`` opts the call into the diagnostics-only
    :data:`_DIAGNOSTICS_PATH_RE` pattern that admits ``:`` and
    ``[``/``]`` for IPv6-bracketed hostnames. The path must still
    start with ``/api/diagnostics`` for the loosened pattern to
    apply, so a non-diagnostic endpoint can't quietly piggyback on
    this exception.
    """
    if not path:
        raise AdapterError(
            f"unsafe OPNsense API path: {path!r}",
            adapter_id="opnsense",
        )
    pattern = _DIAGNOSTICS_PATH_RE if allow_ipv6 else _SAFE_PATH_RE
    if not pattern.match(path):
        raise AdapterError(
            f"unsafe OPNsense API path: {path!r}",
            adapter_id="opnsense",
        )
    # A lone "." is taken out by the HTTP client: the path then names the collection (E1916).
    if ".." in path or "." in path.split("/"):
        raise AdapterError(
            f"path traversal segment in OPNsense API path: {path!r}",
            adapter_id="opnsense",
        )
    # Defense against percent-encoded traversal: ``%2e%2e``,
    # ``%2E%2E``, ``%2e.``, ``.%2e`` all decode to ``..``. Reject
    # the encoded forms too — the regex permits ``%XX`` but only to
    # carry a colon or other host-shaped character through, never
    # to smuggle a dot.
    from urllib.parse import unquote

    if ".." in unquote(path):
        raise AdapterError(
            f"percent-encoded path traversal in OPNsense API path: {path!r}",
            adapter_id="opnsense",
        )


# HTTP methods that mutate state on the controller. Subject to the
# ``ADAPTER_READ_ONLY`` gate plus an explicit ``force=True`` opt-in,
# matching the dual-gate Omada uses on its apply path.
_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# An MVC write action (addRule, setItem, delHost, toggleRule, ...). OPNsense answers
# each with a JSON verdict ({"result": "saved"}, {"uuid": ...}); an action the
# version does not have answers HTTP 200 with an EMPTY body (lab 26.7, 2026-12-06:
# the domain override actions Unbound folded into Query Forwarding), which came back
# as {} and every caller reported as done with nothing written.
_MVC_WRITE_ACTION = re.compile(r"/(?:add|set|del|toggle)[A-Z][A-Za-z]*(?:/|$)")

# OPNsense's MVC API uses HTTP **POST** for many *read* endpoints — e.g.
# ``/api/firewall/filter/searchRule``, ``/api/firewall/alias/searchItem``,
# ``/api/firewall/source_nat/searchRule``. Those mutate nothing, so the
# read-only gate must NOT treat them as writes — otherwise read-only mode
# (the safe default, and the standing posture for a production firewall)
# can't even list firewall rules / aliases / NAT / VPN peers.
#
# Classify a POST as a READ by the leading verb of its final path segment.
# CONSERVATIVE / fail-safe: anything not clearly a read verb is treated as a
# write and stays gated. No OPNsense *write* endpoint (set/add/del/toggle/
# apply/reconfigure/start/stop/restart/reboot/halt/update/backup/revert/
# import/connect/disconnect…) begins with one of these verbs, and writes with
# a trailing path arg (``setRule/{uuid}``, ``toggleRule/{uuid}/1``) end in the
# arg — so they never match here and remain blocked.
_READ_POST_VERBS: tuple[str, ...] = (
    "search",
    "get",
    "list",
    "export",
    "details",
    "detail",
    "dump",
    "stats",
    "status",
    "info",
    "diff",
    "find",
    "show",
    "query",
    "download",
)


# One-shot network probes: POSTs that run a ping/traceroute from the firewall
# and return its output, changing no configuration. Exact paths only, like the
# log reads below. Without this, read-only mode refused them (their last
# segment is not a read verb) and, since force no longer lifts the lock, a
# monitor-only install could not ping from OPNsense at all, while the MikroTik
# and pfSense clients already classify their probes as reads. 26.x runs a ping
# as a job held in memory (set, then start/stop/remove by the job's id) and a
# traceroute through its settings' set; neither touches config.xml (lab, 26.7,
# 2026-12-06: same checksum, no new history entry).
_READ_ONLY_PROBE_POSTS: frozenset[str] = frozenset(
    {
        "/api/diagnostics/ping/set",
        "/api/diagnostics/traceroute/set",
        # A forward DNS lookup: the model is mounted ``:memory:`` (lab 26.7,
        # 2026-12-07), so its set runs ``drill`` and writes no configuration.
        "/api/diagnostics/dns_diagnostics/set",
    }
)
_PING_JOB_POST = re.compile(
    r"/api/diagnostics/ping/(?:start|stop|remove)/"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)


#: The log of OPNsense's own backend, which says when it loaded what (``last_loads``).
_BACKEND_LOG = "/api/diagnostics/log/core/configd"
#: Their last segment is a service's name, which may begin with a read verb ("statsd").
_SERVICE_POST = re.compile(r"/api/core/service/(?:start|stop|restart)/", re.IGNORECASE)


def _is_read_only_post(path: str) -> bool:
    """True if a POST to ``path`` is an OPNsense READ (search/get/list/…)."""
    if path in _READ_ONLY_PROBE_POSTS or _PING_JOB_POST.fullmatch(path):
        return True
    if _SERVICE_POST.match(path):
        return False
    # LogController reads are POSTs to exactly these resource paths. Never
    # allow /clear or arbitrary suffixes via this exception.
    if path.startswith("/api/diagnostics/log/"):
        return path in {
            "/api/diagnostics/log/core/system",
            "/api/diagnostics/log/core/filter",
            _BACKEND_LOG,
        }
    seg = path.rstrip("/").rsplit("/", 1)[-1].split("?", 1)[0].lower()
    return seg.startswith(_READ_POST_VERBS)


def _is_adapter_read_only() -> bool:
    """Check the universal read-only gate.

    Returns True (default-safe) unless ``ADAPTER_READ_ONLY=false`` is
    set in the environment. Operators must explicitly opt out to
    allow writes — never the other way around.

    Per-vendor isolation: OPNsense reads ONLY ``ADAPTER_READ_ONLY``,
    not the legacy ``OMADA_READ_ONLY``. A previous version OR'd both
    flags so a deployment flipping ``OMADA_READ_ONLY=false`` for
    Omada writes inadvertently opened OPNsense writes too. Each
    adapter now respects its own gate.
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


def _record_request_metric(method: str, outcome: str) -> None:
    """Emit ``freesdn_adapter_requests_total`` for OPNsense. Never raises."""
    try:
        from app.core.metrics import adapter_requests_total

        adapter_requests_total.labels(adapter="opnsense", method=method, outcome=outcome).inc()
    except Exception:
        pass


def _record_latency(method: str, latency_seconds: float) -> None:
    try:
        from app.core.metrics import adapter_request_duration

        adapter_request_duration.labels(adapter="opnsense", method=method).observe(latency_seconds)
    except Exception:
        pass


def _record_error(error_type: str) -> None:
    try:
        from app.core.metrics import adapter_errors_total

        adapter_errors_total.labels(adapter="opnsense", error_type=error_type).inc()
    except Exception:
        pass


def _cut_short(exc: BaseException) -> bool:
    """The answer began and the box closed the connection before its end (h11:
    "peer closed connection without sending complete message body"). OPNsense 26.7
    does this to every chunked HTTP/1.1 answer past 64 KB (KTLS, forum topic 52406;
    the lab box answered whole once its tunable was set): the box is up, and the
    same read is cut the same way again."""
    return isinstance(exc, httpx.RemoteProtocolError) and (
        "without sending complete message body" in str(exc)
    )


def _validate_backup_filename(filename: str) -> str:
    """Accept one filename segment within the existing API path size limit."""
    if (
        not isinstance(filename, str)
        or re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", filename) is None
        or ".." in filename
        or filename == "."
    ):
        raise ValueError("Invalid backup filename")
    return filename


def _config_document(xml_text: str) -> dict[str, Any]:
    """A downloaded config.xml, checked to be OPNsense's configuration."""
    try:
        root = parse_untrusted_xml(xml_text, max_bytes=16 * 1024 * 1024)
        if root.tag != "opnsense":
            raise UnsafeXML("Unexpected configuration root")
    except UnsafeXML:
        # Full configuration bodies contain credentials and private keys.
        # Do not include the response or parser exception in diagnostics.
        raise OPNsenseAPIError(
            "OPNsense returned an invalid configuration document", status_code=502
        ) from None
    return {"config_xml": xml_text}


class OPNsenseAPIError(AdapterError):
    """OPNsense API error with HTTP context."""

    def __init__(self, message: str, status_code: int | None = None, response: dict | None = None):
        super().__init__(message, adapter_id="opnsense")
        self.status_code = status_code
        self.response = response

    @property
    def refusal_words(self) -> str | None:
        """Why a staged change failed, for the page (E1723): FreeSDN's own sentence, or
        OPNsense's HTTP status. Never the body of its answer, which may repeat what was
        sent; the refusals OPNsense words for its user are ``OPNsenseRefusedError``."""
        if self.says_it_itself or self.status_code == 403:  # ``_no_privilege``
            return str(self)
        if self.status_code == 200:  # result=failed, and nothing beside it
            return "OPNsense refused the change without saying why; nothing was changed"
        if self.status_code is not None and 400 <= self.status_code < 500:
            return f"OPNsense refused it with HTTP {self.status_code}"
        return None

    #: The message is FreeSDN's own sentence for the person who asked.
    says_it_itself: ClassVar[bool] = False


def _no_privilege(path: str) -> str:
    """What a 403 means here: OPNsense says "Forbidden" and no more (E1635)."""
    area = "/".join(path.split("?")[0].split("/")[:4])
    if area == "/api/ipsec/tunnel":
        missing = (
            'only the privilege "All pages" covers its old IPsec tunnel table, and the user of '
            "this API key does not have it"
        )
    else:
        missing = f"the user of this API key has no privilege for {area}"
    return f"OPNsense refused it: {missing}. Privileges are set under System > Access > Users"


class OPNsenseRefusedError(OPNsenseAPIError, AdapterRefusedError):
    """OPNsense refused the request and said why: its API answers a refusal meant
    for the user (a ``UserException``, e.g. deleting an alias a rule still uses)
    with HTTP 500 and a JSON body holding ``errorTitle`` and ``errorMessage``; an
    internal failure is a 500 without a title ("Unexpected error"). Nothing was
    changed. The message is OPNsense's own text, safe to show (a 409)."""

    def __init__(self, title: str, reason: str) -> None:
        text = " ".join(html.unescape(f"{title}. {reason}" if reason else title).split())
        super().__init__(f"OPNsense refused: {text[:500]}", status_code=409)


class OPNsenseValidationError(OPNsenseRefusedError):
    """OPNsense refused a write and said why in the body of an HTTP 200:
    ``{"result": "failed", "validations": {field: message}}`` (the messages its GUI
    shows beside each field; lab 26.7: a WireGuard instance without a private key,
    ``server.privkey: A value is required.``) or ``{"result": "failed", "message":
    ...}``. Nothing was changed. Both routes showed only the class name
    (``OPNsenseAPIError``); the reason is OPNsense's own text, safe to show (a 409)."""

    def __init__(self, detail: Any) -> None:
        if isinstance(detail, dict):
            reason = "; ".join(
                f"{field}: {' '.join(map(str, text)) if isinstance(text, list) else text}"
                for field, text in detail.items()
            )
        else:
            reason = str(detail)
        super().__init__("It did not accept the change", reason)


class OPNsenseNotFoundError(OPNsenseAPIError, AdapterNotFoundError, AdapterRefusedError):
    """OPNsense has nothing with the id a delete named. Every MVC ``del*``
    endpoint answers that with HTTP 200 and ``{"result": "not found"}`` (the
    lab's 26.7: aliases, rules, source NAT, Dnsmasq hosts, routes), which passed
    as a successful delete. Nothing was changed; the API answers 404.

    ``status_code`` stays None: the client's fallbacks read a 404 as "this
    OPNsense has no such API" and would try another one."""

    def __init__(
        self,
        message: str = (
            'OPNsense answered "not found": it has nothing with that id, so nothing was changed.'
        ),
    ) -> None:
        super().__init__(message, status_code=None)


_ADDRESS_RECORDS = ("A", "AAAA")


def host_record_type(value: Any) -> str:
    """A host override's record type (``rr``) from a search row (``A``, or its label ``A
    (IPv4 address)``) or a getter's option list; an address record when it names none."""
    if isinstance(value, dict):
        value = next(
            (
                key
                for key, option in value.items()
                if isinstance(option, dict) and str(option.get("selected", "0")) in ("1", "True")
            ),
            "",
        )
    words = str(value or "").split()
    return words[0].upper() if words else "A"


def _holds_item(reply: Any, key: str) -> bool:
    """Whether an MVC ``get*`` reply holds an item (``{key: {fields}}``). For an id
    the box does not hold every getter answers ``[]``, except the alias getter,
    which still lists the box's aliases under ``content`` (lab 26.7, 18 getters)."""
    item = reply.get(key) if isinstance(reply, dict) else None
    return isinstance(item, dict) and any(field != "content" for field in item)


def _chosen(options: Any) -> list[str]:
    """The keys a getter's option list has selected. Every other form is refused: read as none
    selected, it would clear the field."""
    unknown = OPNsenseAPIError(
        "OPNsense answered in a form FreeSDN does not know, so nothing was changed."
    )
    if options == []:  # an empty list in PHP's JSON
        return []
    if not isinstance(options, dict):
        raise unknown
    chosen = []
    for key, option in options.items():
        mark = str(option.get("selected")) if isinstance(option, dict) else ""
        if mark not in ("0", "1", "False", "True"):
            raise unknown
        if mark in ("1", "True"):
            chosen.append(str(key))
    return chosen


def _refuse_own_name(
    alias: Mapping[str, Any], held: Mapping[str, Any] | None = None, *, network: bool = False
) -> None:
    """Refuse an alias with the name OPNsense gives an interface: ``lan``, ``wan``, ``opt1``,
    and with that of an interface group (``network``: the box has one of that name).

    OPNsense takes it, and from then on reads the name in its rules as the alias: a rule for
    IPv6 from that network is one pf refuses, and no change of the rules is loaded. It refuses
    to delete the alias then, as its own rules name it (lab 26.7). In capitals it does no harm.
    ``held``: the alias as it is, which may keep such a name."""
    name = str(alias.get("name") or "")
    interface = re.fullmatch(r"lan|wan|opt[0-9]+", name) is not None
    if not (interface or network) or (held and held.get("name") == name):
        return
    what = "an interface" if interface else "an interface group"
    raise NotInEffectError(
        f"OPNsense uses the name {name} for {what}. It would read its own rules for that "
        "network as rules for the alias, and may then load no change of its rules. Nothing was "
        "written: choose another name",
        status_code=409,
    )


def _refuse_other_kind(held: Mapping[str, Any], alias: Mapping[str, Any]) -> None:
    """Refuse to make an alias of addresses one of ports, or the other way round.

    OPNsense saves it, and then leaves out every rule that names the alias where the other
    kind belongs: a block rule was gone without a word (lab 26.7, E2012). Its API does not
    say which rules name an alias, so this does not ask."""
    was, wanted = held.get("type"), alias.get("type")
    if isinstance(was, dict):  # as its getter answers: the options, one selected
        was = next(iter(_chosen(was)), None)
    if was and wanted and (was == "port") != (wanted == "port"):
        raise NotInEffectError(
            kept_kind_reason("OPNsense", str(was) == "port"),
            status_code=409,
        )


def _refuse_mixed_versions(forward: Mapping[str, Any]) -> None:
    """Refuse a port forward with an address of another IP version than one of its own.

    OPNsense writes one line for each version of a forward for both, and pf has no valid one
    for the version its address is not of. OPNsense saves it and answers "OK", but the rules
    of before stay in force and no later change takes effect until the forward is gone (lab
    26.7, E2011). For IPv4 or IPv6 alone OPNsense refuses it itself. One that is switched off
    is not loaded, and an alias says no version here.
    """
    if str(forward.get("disabled") or "0") == "1":
        return
    version = forward.get("ipprotocol") or ""
    if isinstance(version, dict):  # as its getter answers: the options, one selected
        version = next(iter(_chosen(version)), "")
    said = [forward.get("target")]
    for side in ("source", "destination"):
        part = forward.get(side)
        if isinstance(part, dict):
            said += [part.get("network"), part.get("address")]
    found = [as_address(str(value or "").strip().split("/", 1)[0]) for value in said]
    addresses = [address for address in found if address is not None]
    families = {family_of(address) for address in addresses}
    if version == "inet46" and families:
        what = f"{addresses[0]} is an IPv{addresses[0].version} address and this port forward is"
        what += " for IPv4 and IPv6"
    elif not version and len(families) > 1:
        what = "This port forward has both an IPv4 and an IPv6 address"
    else:
        return
    raise NotInEffectError(
        f"{what}. OPNsense would save it and then load no change of its rules. Nothing was "
        "written: an address needs a port forward for its own IP version only",
        status_code=409,
    )


#: Words of pf's own language (lab OPNsense 26.7, ``pfctl -nf``): OPNsense writes a tag as it
#: is, so one of these in its place is a syntax error.
_PF_WORDS_TEXT = (
    "af-to all allow-opts allow-related altq anchor antispoof any bandwidth binat "
    "binat-anchor binat-to bitmask block block-policy bridge-to buckets cbq code codelq "
    "debug divert-reply divert-to dnpipe dnqueue drop dup-to endpoint-independent ether "
    "fail-policy fairq fastroute file fingerprints flags floating flush for fragment "
    "from global group hfsc hogs hostid icmp-type icmp6-type if-bound in include inet "
    "inet6 interval keep keepcounters l3 label limit linkshare load log loginterface "
    "map-e-portset match matches max max-mss max-pkt-rate max-pkt-size max-src-conn "
    "max-src-conn-rate max-src-nodes max-src-states min-ttl modulate nat nat-anchor "
    "nat-to no no-df no-route no-sync on optimization os out overload pass pflow port "
    "prefer-ipv6-nexthop prio priority priq probability proto qlimit queue quick random "
    "random-id rdr rdr-anchor rdr-to realtime reassemble received-on reply-to "
    "require-order return return-icmp return-icmp6 return-rst ridentifier round-robin "
    "route route-to rtable rule ruleset-optimization scrub set set-tos skip sloppy "
    "source-hash source-track state state-defaults state-policy static-port "
    "sticky-address syncookies synproxy table tag tagged target tbrsize timeout to tos "
    "ttl upperlimit urpf-failed user"
)
_PF_WORDS = frozenset(_PF_WORDS_TEXT.split())


def _picked(value: Any) -> str:
    """One field of a rule as text. A getter answers a choice as its options."""
    if isinstance(value, dict):
        return ",".join(_chosen(value))
    return str(value or "").strip()


def _may_be_a_group(target: str) -> bool:
    """Whether the target of a source NAT can be the name of an interface group of the box: a
    name that is not that of an interface, or of its address."""
    return bool(
        re.fullmatch(r"[A-Za-z]\w*", target) and not re.fullmatch(r"(lan|wan|opt\d+)(ip)?", target)
    )


def _refuse_what_pf_cannot_read(kind: str, row: Mapping[str, Any], *, new: bool = False) -> None:
    """Refuse a ``kind`` ("rule", "forward" or "nat") that OPNsense saves and pf cannot load.

    OPNsense answers "OK", keeps the rules of before, and loads no later change until the row
    is gone (lab 26.7, measured with every field that FreeSDN sends). One that is switched off
    is not loaded: an edit may leave it so, a ``new`` one is refused all the same, as it can be
    switched on later.
    """
    off = _picked(row.get("disabled")) == "1" or _picked(row.get("enabled")) == "0"
    if off and not new:
        return
    target, version = _picked(row.get("target")), _picked(row.get("ipprotocol"))
    protocol, why = _picked(row.get("protocol")).lower(), ""
    if kind == "rule" and protocol == "ipv6-icmp" and version != "inet6":
        why = (
            "ICMP for IPv6 needs a rule for IPv6 only, and this one is for IPv4 too. Name an IPv6 "
            "address or network in it, ::/0 for all of them"
        )
    elif kind == "forward" and target.lower() == "any":
        why = "A port forward needs an address or an alias as its target, not any"
    elif kind == "forward" and _picked(row.get("poolopts")) == "bitmask":
        if not as_address(target.split("/", 1)[0]):
            why = "The pool option bitmask needs an address or a network as the target"
    for name in ("tag", "tagged"):
        tag = _picked(row.get(name))
        if len(tag) > 63 or tag in _PF_WORDS or re.search(r"^[0-9]+$|^[-.]|[/=,(){}<>!$]", tag):
            why = (
                f"The firewall cannot use {tag[:70]} as a tag. Take one of at most 63 letters, "
                "digits, dashes and underscores that begins with a letter and is no word of the "
                "firewall's own language, such as pass or any"
            )
    if why:
        raise NotInEffectError(
            f"{why}. OPNsense would save it and then load no change of its rules. Nothing was "
            "written",
            status_code=409,
        )


class ServiceLockedError(OPNsenseAPIError, AdapterRefusedError):
    """FreeSDN does not stop a service OPNsense marks ``locked`` (on the lab's
    26.7: configd, login, pf, routing, sysctl, webgui). OPNsense's own GUI
    offers only Restart for them: stopping one switches the firewall off, cuts
    off the web GUI and the API FreeSDN uses, or stops the daemon every change
    goes through. Nothing was done; safe to show (a 409)."""

    def __init__(self, service: str, description: str) -> None:
        what = f"{description} ({service})" if description else service
        super().__init__(
            f"FreeSDN does not stop {what}: OPNsense marks it locked and offers only "
            "Restart for it, as stopping it can cut the firewall or FreeSDN's access off. "
            "Nothing was done.",
            status_code=409,
        )


class NoSuchGatewayError(OPNsenseAPIError, AdapterRefusedError):
    """A static route was given an address that no gateway of the firewall has, or more
    than one. Nothing was written; the message names the gateways there are (a 409)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason, status_code=409)


def _refuse_if_read_only(method: str, *, force: bool) -> None:
    """The read-only gate every OPNsense write passes before the box is contacted."""
    if read_only_refuses_write(_is_adapter_read_only()):
        _record_request_metric(method, "read_only_blocked")
        # A policy refusal (403), not an upstream fault (502).
        raise AdapterReadOnlyError(
            "ADAPTER_READ_ONLY is set — write refused. Set "
            "ADAPTER_READ_ONLY=false in the environment AND pass "
            "force=true on the call to override. Both safeties "
            "must be down before a write reaches the controller."
            + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else ""),
            adapter_id="opnsense",
        )


#: What an OPNsense answer's ``result`` or ``status`` says when it refused ("not found":
#: its answer to an id it does not have, under HTTP 200 or 404).
_REFUSED_WORDS = frozenset({"failed", "fail", "failure", "error", "not found"})
#: What it says when any write was done; an add also says ``saved``, a delete ``deleted``.
_DONE_WORDS = frozenset({"ok", "done"})


def _verdict_words(body: Any) -> list[str]:
    """The answer's ``result`` and ``status``, as words (trimmed, lower case)."""
    if not isinstance(body, dict):
        return []
    return [
        str(body[key]).strip().lower() for key in ("result", "status") if body.get(key) is not None
    ]


#: The model actions that change what the box holds: ``addRule``, ``setItem``, ``delroute``.
#: Not the core's: deleting a backup judges its own answers.
_MODEL_WRITE = re.compile(r"/api/(?!core/)[^/]+/[^/]+/(?:add|set|del)", re.IGNORECASE)


def _settled(path: str, answer: Any) -> Any:
    """The answer to a write of the model, which says that it was done (``saved``,
    ``deleted``; ``ok`` for a job). A refusal is raised by the parser; an empty object, or
    ``pending``, was taken as done for rules, NAT, DNS, DHCP, routes, the shaper, cron and
    VLANs (E1415)."""
    if _MODEL_WRITE.match(path):
        words = _verdict_words(answer)
        if not words or not set(words) <= _DONE_WORDS | {"saved", "deleted"}:
            said = ", ".join(words)[:60] or "nothing"
            raise OPNsenseUnsettledWriteError(
                f"OPNsense did not confirm the change (it answered {said!r}); it may have "
                "been made, check the device"
            )
    return answer


def _verdicts_disagree(body: Any) -> bool:
    """Whether a write's answer refuses in one verdict and says anything else in the
    other, or names the id of what it made: a refusal is one only when every verdict
    refuses. ``{"result": "failed", "status": "ok"}`` was refused before the apply check
    could read its ``status``, and ``{"result": "failed",
    "status": "pending"}`` was a refusal, and a group undid its other members (round
    35): a write so answered may have been made."""
    words = _verdict_words(body)
    refused = any(word in _REFUSED_WORDS for word in words)
    other = any(word not in _REFUSED_WORDS for word in words) or (
        isinstance(body, dict) and body.get("uuid") is not None
    )
    return refused and other


def _json_body(response: httpx.Response) -> Any:
    """The answer's JSON, or None when it has none."""
    try:
        return response.json()
    except ValueError:
        return None


def _refusal_disagrees(body: Any, http_status: int) -> bool:
    """Whether an error answer's body says something its HTTP status does not: an id
    (``uuid``) it made, or a ``result`` or ``status`` that is neither a refusal word nor
    the HTTP status. ``{"result": "saved", "uuid": "u1"}`` under an HTTP 400 was a
    refusal: a write so answered may have been made. A body
    that is no object says nothing, and the HTTP status stands."""
    if not isinstance(body, dict):
        return False
    if body.get("uuid") is not None:
        return True
    for key in ("result", "status"):
        said = body.get(key)
        if said is None or (type(said) is int and said == http_status):  # noqa: E721
            continue  # OPNsense's own refusal repeats the status: {"status": 401, ...}
        if isinstance(said, str) and said.strip().lower() in _REFUSED_WORDS | {str(http_status)}:
            continue
        return True
    return False


def _refusal(response: httpx.Response) -> OPNsenseRefusedError | None:
    """OPNsense's own refusal in a 500 answer (see ``OPNsenseRefusedError``), or
    None for any other server error, one whose body also says otherwise included."""
    if response.status_code != 500:
        return None
    body = _json_body(response)
    if not isinstance(body, dict) or _refusal_disagrees(body, 500):
        return None
    title, reason = body.get("errorTitle"), body.get("errorMessage")
    if not isinstance(title, str) or not title.strip():
        return None
    return OPNsenseRefusedError(title, reason if isinstance(reason, str) else "")


class FirewallSavepointError(OPNsenseAPIError):
    """No savepoint, so the rules were not loaded. The message is safe to show."""

    says_it_itself = True


class NotInEffectError(OPNsenseAPIError):
    """OPNsense would save the change, answer "saved" and never use it, so
    nothing was written. The message says what to change on the box first;
    safe to show (a 409)."""

    says_it_itself = True


class IdsOffError(NotInEffectError):
    """IDS is turned off in its OPNsense settings, so OPNsense will not start
    Suricata: its start and restart answer "OK" and leave it stopped. Nothing was
    done. Safe to show (a 409)."""

    def __init__(self) -> None:
        super().__init__(
            "IDS is turned off in its OPNsense settings, so OPNsense does not start it. "
            "Nothing was done. Turn IDS on in its settings; that starts it.",
            status_code=409,
        )


class NotAppliedError(OPNsenseAPIError):
    """OPNsense took the change but its apply step failed, or the service it
    applies to is not running afterwards; the message is OPNsense's own result
    or the service's state, safe to show (a 502)."""

    says_it_itself = True


_IDS_ALERT_LOG = re.compile(r"eve\.json(?:\.\d{1,6})?")


def _ids_status_ok(result: Any, what: str) -> None:
    status = result.get("status") if isinstance(result, dict) else None
    if str(status).strip().upper() != "OK":
        raise NotAppliedError(f"{what}: {str(status).strip()[:300]}")


class SourceNatModeError(NotInEffectError):
    """OPNsense would save a manual source NAT rule and never use it (its source
    NAT mode is automatic or off), so nothing was written. Safe to show."""


class WireGuardOffError(NotInEffectError):
    """WireGuard is switched off on the OPNsense, so a server or peer would be
    saved and never come up; nothing was written. Safe to show."""


class DhcpNotServedError(NotInEffectError):
    """No DHCP server on the OPNsense (without ISC DHCP) hands out addresses in
    the static map's network, so it would be saved and never used; nothing was
    written. Safe to show."""


class StaticMapNotFoundError(OPNsenseAPIError, AdapterNotFoundError):
    """No Dnsmasq host or Kea reservation has the static map's id (an OPNsense
    without ISC DHCP). Safe to show. A 404 wherever it surfaces: the gateway page
    and the staged path say so themselves, and the central handler (which takes
    the first registered class in the MRO) now does too instead of a 502."""

    says_it_itself = True


# OPNsense uses manual source NAT rules in these modes only (26.7
# SourceNatController::searchRuleAction; "advanced" is the GUI's "Manual").
_SNAT_MANUAL_MODES = frozenset({"hybrid", "advanced"})
_SNAT_MODE_WORDS = {"automatic": "automatic", "disabled": "switched off"}


class FirewallRollbackPending(AdapterConnectionError, AdapterKnownOutcomeError):
    """The new rules may cut FreeSDN off; OPNsense restores the ones from before them.

    The message is safe to show (no device data) and tells the user the rules
    revert on their own.
    """


class FirewallKeepUnknown(FirewallRollbackPending, AdapterOutcomeUnknownError):
    """Cancelling the rollback got no clear answer (a timeout, a cut connection, a 5xx,
    a redirect): OPNsense may have kept the new rules, or restores the previous ones. The
    message is safe to show and promises neither (S13 review: the cancel may already
    have succeeded)."""


class FirewallLockoutReverted(AdapterConnectionError, AdapterKnownOutcomeError):
    """The new rules cut FreeSDN off, and FreeSDN put the previous configuration
    back over the connection that was still open. The message is safe to show."""


class FirewallRestoreFailed(AdapterConnectionError, AdapterKnownOutcomeError):
    """The new rules cut FreeSDN off and FreeSDN could not put the previous
    configuration back, or knew none to put back. The message names the backup to restore
    by hand when there is one."""


class FirewallNewerNotSaved(FirewallRestoreFailed):
    """The previous rules run again, and the saved configuration is the old one: FreeSDN
    could not put back the newest, which holds changes it did not make. No later load
    brings those back; the message names the entry to restore by hand."""


class FirewallLoadStopped(FirewallRollbackPending):
    """OPNsense up to 26.1 stopped answering a load with its rollback timer: whether the new
    rules run, and whether the timer started that takes them back, is not known."""


class FirewallLoadUnclear(AdapterUnreadableWriteError):
    """OPNsense gave no clear answer to a load and FreeSDN still gets in: whether the
    new rules run is not known, and nothing was put back. The message is safe to show."""


class FirewallRunsPreviousRules(AdapterConnectionError, AdapterKnownOutcomeError):
    """The new rules cut FreeSDN off, and FreeSDN loaded the previous ones again. The
    saved configuration is as it was before the load, new rules included, because it
    also holds changes FreeSDN did not make. The message is safe to show."""


# What the load's guard did, as an adapter result's ``error_code``: the gateway pages'
# writes tell the staged writes they loaded by it (no HTTP status of their own: a 502).
LOAD_PUT_BACK = "LOAD_PUT_BACK"
LOAD_ROLLS_BACK = "LOAD_ROLLS_BACK"
LOAD_MAY_ROLL_BACK = "LOAD_MAY_ROLL_BACK"
LOAD_RUNS_PREVIOUS = "LOAD_RUNS_PREVIOUS"
LOAD_NOT_PUT_BACK = "LOAD_NOT_PUT_BACK"
LOAD_NEWER_NOT_SAVED = "LOAD_NEWER_NOT_SAVED"


def load_guard_code(exc: BaseException) -> str | None:
    """The guard's outcome behind a failed load, None for any other failure."""
    if isinstance(exc, FirewallLockoutReverted):
        return LOAD_PUT_BACK
    if isinstance(exc, FirewallRunsPreviousRules):
        return LOAD_RUNS_PREVIOUS
    if isinstance(exc, FirewallNewerNotSaved):
        return LOAD_NEWER_NOT_SAVED
    if isinstance(exc, FirewallRestoreFailed):
        return LOAD_NOT_PUT_BACK
    if isinstance(exc, FirewallKeepUnknown):
        return LOAD_MAY_ROLL_BACK
    if isinstance(exc, (FirewallLoadUnclear, FirewallLoadStopped)):
        return OUTCOME_UNKNOWN
    return LOAD_ROLLS_BACK if isinstance(exc, FirewallRollbackPending) else None


class OPNsenseUnsettledWriteError(OPNsenseAPIError, AdapterOutcomeUnknownError):
    """A write OPNsense answered with a server error (a 5xx): it may have been made."""


# A write that got no answer that says what became of it.
_NO_ANSWER = (
    AdapterOutcomeUnknownError,
    AdapterConnectionError,
    AdapterTimeoutError,
    httpx.HTTPError,
)


class OPNsenseUnusableIdError(OPNsenseUnsettledWriteError):
    """An add answered with an id that cannot name what it made (``_created``): the item
    may be on the box, and no id FreeSDN can keep names it."""


def _status_disagrees(answer: Any, done: str) -> bool:
    """Whether an answer's ``status``, when it gives one, says other than that this
    write was done: ``ok``, ``done``, or the write's own word ``done`` (``saved`` for an
    add, ``deleted`` for a delete). ``{"result": "deleted", "status": "failed"}`` was
    taken as deleted, and an add answered ``status: deleted``,
    or a delete ``status: saved``, as done. OPNsense's own answers give a
    ``result`` or a ``status``, never both (every write the lab box answered)."""
    status = answer.get("status") if isinstance(answer, dict) else None
    return status is not None and str(status).strip().lower() not in _DONE_WORDS | {done}


def _deleted(what: str, answer: Any) -> Any:
    """A delete's answer: ``{"result": "deleted"}`` (and a ``status``, when there is
    one, that agrees). "not found" and "failed" are raised by the parser; anything else
    does not say the item is gone."""
    said = answer.get("result") if isinstance(answer, dict) else None
    if str(said or "").strip().lower() != "deleted" or _status_disagrees(answer, "deleted"):
        raise OPNsenseUnsettledWriteError(
            f"OPNsense did not confirm deleting {what} ({str(said)[:60]!r}); "
            "the change may have been made, check the device"
        )
    return answer


#: What a recorded answer cannot keep as written: PostgreSQL stores U+0000 and a lone
#: surrogate as U+FFFD (``adapter_staging.storable_text``); an id with U+FFFD in it
#: cannot be told from one so changed.
_UNSTORABLE_ID = re.compile(r"[\x00\ud800-\udfff\ufffd]")


def _created(what: str, answer: Any) -> dict[str, Any]:
    """An add's answer: ``{"result": "saved", "uuid": ...}`` (lab 26.7: every add
    recorded answers so). One without an id does not say what was made, or whether
    anything was, and one with an id and another verdict (``pending``) does not say
    it was saved: the item may be on the box, and nothing
    can be made on top of it or removed by that id. The id is taken as written, as
    a listing names a row (text, not blank, no spaces around it): ``" u1 "`` trimmed was
    taken as proof that ``u1``, another instance, was this push's.
    Nor is one the change ledger cannot keep as written (a NUL, a lone
    surrogate): stored as U+FFFD, it named no instance, and a teardown that looked for it
    removed nothing and said done."""
    made = answer.get("uuid") if isinstance(answer, dict) else None
    said = answer.get("result") if isinstance(answer, dict) else None
    if isinstance(made, str) and (
        not made.strip() or made != made.strip() or _UNSTORABLE_ID.search(made)
    ):
        # An id was given, and cannot name what was made: said so apart from no id at
        # all, as a removal must then not look for the item by its description.
        raise OPNsenseUnusableIdError(
            f"OPNsense answered the {what} it made with an id FreeSDN cannot use "
            f"({str(said)[:60]!r}); the change may have been made, check the device"
        )
    if not isinstance(made, str):
        raise OPNsenseUnsettledWriteError(
            f"OPNsense did not say which {what} it made ({str(said)[:60]!r}, no id); "
            "the change may have been made, check the device"
        )
    if (
        not isinstance(said, str)
        or said.strip().lower() != "saved"
        or _status_disagrees(answer, "saved")
    ):
        raise OPNsenseUnsettledWriteError(
            f"OPNsense answered the {what} it was asked to make with "
            f"{', '.join(_verdict_words(answer))[:60]!r}, not that it saved it; the change "
            "may have been made, check the device"
        )
    return answer


def _applied(what: str, answer: Any) -> Any:
    """A service reconfigure's answer: 26.7 says ``{"result": "ok"}`` (other services
    ``{"status": "ok"}``). Every verdict it gives must say ok: one saying ok and the
    other not (``{"result": "ok", "status": "failed"}``, ``{"result": false,
    "status": "ok"}``) is unclear, the service may have applied
    (the first was taken as applied). Anything else did not apply."""
    verdicts = (
        [answer[key] for key in ("result", "status") if answer.get(key) is not None]
        if isinstance(answer, dict)
        else []
    )
    ok = [str(said).strip().lower() == "ok" for said in verdicts]
    if ok and all(ok):
        return answer
    said = ", ".join(repr(v)[:30] for v in verdicts) or "nothing"
    if any(ok):
        raise OPNsenseUnsettledWriteError(
            f"OPNsense answered applying {what} with verdicts that disagree ({said}); it may "
            "have applied, check the device"
        )
    raise OPNsenseAPIError(f"OPNsense did not confirm applying {what} ({said[:60]})")


#: The services with whose start OPNsense loads every saved rule and alias, as what the operator
#: did (``look_due``).
_LOADS_WHEN_STARTED = {
    "openvpn": "a start of OpenVPN",
    "pf": "a start of the packet filter",
    "wireguard": "a WireGuard change",
}


class OPNsenseClient:
    """
    Async HTTP client for OPNsense API.

    Authentication uses API key + secret delivered as HTTP Basic Auth.
    Endpoints follow ``/api/<module>/<controller>/<action>`` convention.

    Example::

        async with OPNsenseClient("192.168.1.1", "key", "secret") as client:
            rules = await client.get_firewall_rules()
    """

    # dedupe the "SSL verification disabled" warning. Without
    # this, a healthy reload of the same controller emits the same
    # log line on every reconnect, drowning out genuine signals. The
    # set lives at class level so all clients targeting the same
    # (host, port, verify_ssl) tuple share one warning.
    _ssl_warning_emitted: ClassVar[set[tuple[str, int]]] = set()

    def __init__(
        self,
        host: str,
        api_key: str,
        api_secret: str,
        *,
        port: int = 443,
        verify_ssl: bool = False,
        timeout: int = 60,
        max_retries: int = 3,
        read_timeout: float = 30.0,
    ):
        self.host = host
        self.port = port
        self.api_key = api_key
        self.api_secret = api_secret
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self.max_retries = max_retries
        # A READ gets at most this long to answer (writes keep ``timeout``: an
        # apply/reconfigure legitimately runs long, and a write that times out
        # is ambiguous). On the 2026-11 soak a wedged OPNsense PHP backend held
        # each read the full 60 s, and three retries made that 3 min per read.
        self.read_timeout = min(float(timeout), float(read_timeout))
        self.base_url = f"https://{url_host(host)}:{port}"
        self._client: httpx.AsyncClient | None = None
        # Set only on the lockout guard's own client (see _GUARD_HOLD_SECONDS).
        self._hold_seconds: float | None = None
        # The last load did not let FreeSDN in, or gave no answer, and OPNsense's own timer
        # puts the rules back: what it puts back can hold somebody else's saved change that
        # cuts FreeSDN off as well (E875).
        self.left_to_the_timer = False
        # A change of this client's made OPNsense load everything that is saved with nothing
        # to put it back, and nobody looked yet whether FreeSDN still gets in (E1033).
        self.look_due: str = ""
        # The web server (its ``Server`` header) and the class of the status (2 for 200)
        # of the last answer, and of the box's own answer before a guarded load, which
        # tells the box from another server a new rule sends FreeSDN to.
        self._answered: tuple[str, int | None] | None = None
        self._answered_before: tuple[str, int | None] | None = None
        # The id of the item this client saved last (a rule, an alias, ...): who asks after a
        # load that failed whether the item is still there needs it.
        self.last_saved: str | None = None
        # ... and what every write it made was sent to: OPNsense's history names it.
        self._saves: list[str] = []
        # How many of those it had made when it read the history with this newest entry.
        self._saves_at: dict[str, int] = {}
        # Requests sent over the connection that is open, and when the last one ended.
        self._sent = 0
        self._used_at = time.monotonic()
        # Tagged breaker: state transitions land in the shared
        # ``freesdn_adapter_circuit_state{adapter,host}`` gauge so
        # dashboards graph OPNsense alongside Omada/MikroTik.
        self._circuit = CircuitBreaker(
            failure_threshold=5,
            reset_timeout=60.0,
            name="opnsense",
            host=self.base_url,
        )

        # only emit the warning once per (host, port) tuple.
        if not verify_ssl:
            key = (host, port)
            if key not in OPNsenseClient._ssl_warning_emitted:
                OPNsenseClient._ssl_warning_emitted.add(key)
                logger.warning(
                    "SSL verification disabled for %s:%s — consider "
                    "enabling for production (further reconnects to "
                    "this controller will not repeat this message)",
                    host,
                    port,
                )

    # ── lifecycle ────────────────────────────────────────────────────────

    async def connect(self) -> None:
        """Create the underlying httpx session."""
        if self._client is None or self._client.is_closed:
            options: dict[str, Any] = {}
            if self._hold_seconds is not None:
                options["limits"] = httpx.Limits(
                    max_connections=1,
                    max_keepalive_connections=1,
                    keepalive_expiry=self._hold_seconds,
                )
            self._client = build_async_client(
                base_url=self.base_url,
                auth=(self.api_key, self.api_secret),
                verify=self.verify_ssl,
                timeout=self.timeout,
                follow_redirects=True,
                headers={
                    "Accept": "application/json",
                },
                **options,
            )

    async def close(self) -> None:
        if self._client and not self._client.is_closed:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> "OPNsenseClient":
        await self.connect()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    # ── low-level HTTP ───────────────────────────────────────────────────

    async def _request(self, method: str, path: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """``_request_uncounted``, each write counted for the staged apply that sends
        it (``count_device_write``), and every value it sent under a secret's name
        masked in the error it raises and the answer it returns (``without_sent_secrets``),
        as is the client's own API secret, sent in the Basic Auth header: OPNsense makes
        it, 80 characters long (gate 10 evening). A read that
        fails before the apply sent any write is marked as such (``count_device_read``):
        a rule change whose first read was lost said that it may have been made (E1148)."""
        sent = secret_values(args[0] if args else kwargs.get("data")) | own_secrets(
            getattr(self, "api_secret", None)
        )
        send = without_sent_secrets(
            self._request_uncounted(method, path, *args, **kwargs), sent, "OPNsense"
        )
        if not (
            method.upper() in _WRITE_METHODS
            and not (method.upper() == "POST" and _is_read_only_post(path))
        ):
            return await count_device_read(send)
        return await count_device_write(send, path=path)

    async def _request_uncounted(
        self,
        method: str,
        path: str,
        data: dict | None = None,
        params: dict | None = None,
        *,
        force: bool = False,
        text_reply: bool = False,
    ) -> dict[str, Any]:
        """``text_reply``: the endpoint answers configd's plain text, not JSON
        (``flushArp``); a 200 with such a body is ``{"response": text}``."""
        method_upper = method.upper()

        # ── Path safety ────────────────────────────────────────────
        # Reject any path containing ``..`` or characters outside the
        # known-safe set before httpx sees it. Catches all f-string
        # interpolation sites in this file at one chokepoint rather
        # than auditing each call.
        #
        # Diagnostic endpoints that legitimately interpolate a host
        # value (DNS reverse-lookup with IPv6 brackets, IPv6 ping/
        # traceroute targets in the path) opt into the loosened
        # ``_DIAGNOSTICS_PATH_RE`` via ``allow_ipv6=True``. The
        # heuristic is path-prefix based so a non-diagnostic call
        # site can't piggyback on the exception.
        _validate_path(
            path,
            allow_ipv6=path.startswith("/api/diagnostics/"),
        )

        # ── Universal read-only gate ────────────────────────────────
        # OPNsense mutating calls go through here. If
        # ``ADAPTER_READ_ONLY`` is set in the environment, refuse
        # unless the caller has explicitly opted in via ``force=True``.
        # This is the dual-gate the contract requires for every
        # adapter — Omada has it on its apply path; we apply the
        # same shape here so future adapters inherit the pattern.
        # A POST to an OPNsense read endpoint (searchRule, searchItem, …) is a
        # READ, not a mutation — don't let the read-only gate block it.
        is_write = method_upper in _WRITE_METHODS and not (
            method_upper == "POST" and _is_read_only_post(path)
        )
        if is_write:
            _refuse_if_read_only(method_upper, force=force)

        # Circuit breaker check
        if not self._circuit.allow_request():
            _record_request_metric(method_upper, "circuit_open")
            raise AdapterConnectionError(
                f"Circuit breaker OPEN for {self.host}:{self.port} — "
                "too many recent failures, backing off",
                adapter_id="opnsense",
            )

        if self._client is None or self._client.is_closed:
            await self.connect()
        assert self._client is not None

        request_start = time.monotonic()

        # Retry only what is safe to replay. ``is_write`` above is the
        # vendor-aware discriminator: it already excludes OPNsense's read-only
        # POST endpoints (search/get), so it is a better test than the bare
        # method. A write that may already have reached the firewall is
        # transmitted exactly once.
        #
        # Why it matters here: OPNsense writes config.xml BEFORE it answers, so a
        # POST /api/firewall/filter/addRule that completes on the box but exceeds
        # the read timeout -- or returns a transient 503 while pf reloads -- was
        # re-sent, and OPNsense does not dedupe filter rules. The result was a
        # second live rule whose UUID FreeSDN never recorded and could therefore
        # never update or delete. Same exposure on addAlias, add_source_nat_rule,
        # add_port_forward_rule, add_dns_override, add_dhcp_static_mapping.
        max_attempts = 1 if is_write else self.max_retries
        # Retries never outlive one read timeout of slack on top of the first
        # attempt (io_policy: a retry must not turn one slow answer into minutes).
        deadline = io_policy.Deadline(self.read_timeout * 2)

        for attempt in range(1, max_attempts + 1):
            try:
                kw: dict[str, Any] = {"params": params}
                if not is_write:
                    kw["timeout"] = _cap_connect_timeout(self.read_timeout)
                if method_upper in ("POST", "PUT", "PATCH"):
                    # OPNsense action endpoints (delItem, apply, reboot, toggle…)
                    # are body-less POSTs. Declaring Content-Type: application/json
                    # with a null/empty body makes OPNsense reject the request with
                    # "Invalid JSON syntax", so send a valid empty object instead —
                    # which OPNsense parses fine and which body-carrying calls
                    # (add/set) override with their real payload.
                    kw["json"] = data if data is not None else {}
                    kw["headers"] = {"Content-Type": "application/json"}

                # A write follows no redirect: httpx would send a 301/302/303 on as
                # a GET (ending in an answer that is not this write's) and a 307/308
                # as the write again. The redirect itself is the answer.
                if is_write:
                    kw["follow_redirects"] = False
                self._sent += 1
                response = await self._client.request(method_upper, path, **kw)
                self._used_at = time.monotonic()
                self._answered = (response.headers.get("server", ""), response.status_code // 100)
                from app.adapters._response_limits import check_response_size

                check_response_size(response)  # bound device body before read

                if (
                    is_write
                    and 400 <= response.status_code < 500
                    and _refusal_disagrees(_json_body(response), response.status_code)
                ):
                    # Refused by its HTTP status in a body that says otherwise: the
                    # write may have been made.
                    self._circuit.record_success()
                    _record_request_metric(method_upper, f"http_{response.status_code}")
                    _record_error(f"http_{response.status_code}")
                    raise OPNsenseUnsettledWriteError(
                        f"OPNsense refused {path} with HTTP {response.status_code} in an "
                        "answer that says otherwise; the change may have been made, check "
                        "the device"
                    )

                if response.status_code == 401:
                    self._circuit.record_failure()
                    _record_request_metric(method_upper, "http_401")
                    _record_error("auth")
                    raise AdapterAuthenticationError(
                        "OPNsense authentication failed – check API key/secret",
                        adapter_id="opnsense",
                    )

                refused = _refusal(response)
                if refused is not None:
                    # The box answered and said no, as a 4xx: not a fault of the
                    # box, so it does not count toward the breaker (see below).
                    self._circuit.record_success()
                    _record_request_metric(method_upper, "refused")
                    _record_error("refused")
                    raise refused

                if response.status_code >= 500:
                    # Server error — retryable for a read. A write answered this way
                    # (a proxy's 504, a 500 after config.xml was written) may have
                    # been made: not a refusal.
                    raise (OPNsenseUnsettledWriteError if is_write else OPNsenseAPIError)(
                        f"OPNsense API server error {response.status_code}"
                        + ("; the change may have been made, check the device" if is_write else ""),
                        status_code=response.status_code,
                    )

                if response.status_code >= 400:
                    msg = f"OPNsense API {response.status_code}"
                    try:
                        body = response.json()
                        if isinstance(body, dict):
                            msg = body.get("message", msg)
                    except (ValueError, KeyError):
                        msg = response.text or msg
                    if response.status_code == 403:
                        msg = _no_privilege(path)
                    # 4xx errors are not retryable, but they ARE
                    # application-level errors — count toward metrics
                    # so dashboards see them; don't trip the breaker
                    # (the controller is reachable, just rejected).
                    self._circuit.record_success()
                    _record_request_metric(method_upper, f"http_{response.status_code}")
                    _record_error(f"http_{response.status_code}")
                    raise OPNsenseAPIError(msg, status_code=response.status_code)

                if not 200 <= response.status_code < 300:
                    # httpx follows no redirect: a 1xx or 3xx is no answer to the
                    # request (a write it carried may or may not have been made).
                    self._circuit.record_success()
                    _record_request_metric(method_upper, f"http_{response.status_code}")
                    _record_error(f"http_{response.status_code}")
                    if is_write:
                        raise OPNsenseUnsettledWriteError(
                            f"OPNsense answered {path} with HTTP {response.status_code}; "
                            "the change may have been made, check the device"
                        )
                    raise OPNsenseAPIError(
                        f"OPNsense answered {path} with HTTP {response.status_code}",
                        status_code=response.status_code,
                    )

                if response.status_code == 206:
                    # Part of an answer: a listing answered so is not every row there is
                    # (a removal would read a side left out as gone), and a write
                    # answered so is not one OPNsense said it finished.
                    self._circuit.record_success()
                    _record_request_metric(method_upper, "partial")
                    _record_error("partial")
                    if is_write:
                        raise OPNsenseUnsettledWriteError(
                            f"OPNsense answered {path} with part of its answer (HTTP 206); "
                            "the change may have been made, check the device"
                        )
                    raise OPNsenseAPIError(
                        f"OPNsense answered {path} with part of its answer (HTTP 206)",
                        status_code=response.status_code,
                    )

                if response.status_code == 202:
                    # Accepted, not done: a 202 says the request was taken, never that
                    # the change was made, whatever its body says (``result: ok``); a
                    # listing so answered is not one OPNsense finished (a removal would
                    # read ``{"rows":[],"total":0}`` as the side gone).
                    self._circuit.record_success()
                    _record_request_metric(method_upper, "accepted_only")
                    _record_error("accepted_only")
                    if is_write:
                        raise OPNsenseUnsettledWriteError(
                            f"OPNsense accepted {path} (HTTP 202) without saying it was "
                            "done; the change may have been made, check the device"
                        )
                    raise OPNsenseAPIError(
                        f"OPNsense accepted {path} (HTTP 202) without its answer",
                        status_code=response.status_code,
                    )

                # Parse JSON response, handling non-JSON bodies gracefully
                if not response.text:
                    self._circuit.record_success()
                    if is_write and _MVC_WRITE_ACTION.search(path) and response.status_code != 200:
                        # Not the missing-action answer (an empty 200): the write may
                        # have been made, and nothing says so.
                        _record_request_metric(method_upper, "empty_write_answer")
                        _record_error("empty_write_answer")
                        raise OPNsenseUnsettledWriteError(
                            f"OPNsense answered {path} with an empty HTTP "
                            f"{response.status_code}; the change may have been made, "
                            "check the device"
                        )
                    if is_write and _MVC_WRITE_ACTION.search(path):
                        _record_request_metric(method_upper, "no_such_action")
                        _record_error("no_such_action")
                        # 404: no such API on this box (NOT_SUPPORTED on the page,
                        # and the 26.x fallbacks take it), and nothing was changed.
                        raise OPNsenseAPIError(
                            f"OPNsense answered {path} with nothing: this version has "
                            "no such action, so nothing was changed",
                            status_code=404,
                        )
                    _record_request_metric(method_upper, "success")
                    _record_latency(method_upper, time.monotonic() - request_start)
                    return {}
                try:
                    result = response.json()
                    # An OPNsense write can return HTTP 200 and still declare
                    # refusal in the body: {"result": "failed", "validations":
                    # {...}}. Without this check every such rejection was
                    # returned as a success, so a rule the firewall refused was
                    # recorded as applied and audit-logged. The pfSense sibling
                    # has always done this (pfsense/client.py, status=error).
                    #
                    # Deliberately narrow: ONLY the exact string "failed"
                    # counts. Any other shape passes through untouched, so
                    # reads and the success path are unaffected. The breaker is
                    # NOT tripped -- the controller is reachable and answered,
                    # it just rejected this payload, which is the same
                    # reasoning as the 4xx branch above.
                    if isinstance(result, dict):
                        _res = result.get("result")
                        if is_write and _verdicts_disagree(result):
                            # Refused and done in one answer: the write may have been
                            # made.
                            self._circuit.record_success()
                            _record_request_metric(method_upper, "unsettled_write")
                            _record_error("unsettled_write")
                            raise OPNsenseUnsettledWriteError(
                                f"OPNsense answered {path} with verdicts that disagree "
                                f"({', '.join(_verdict_words(result))[:60]}); the change "
                                "may have been made, check the device"
                            )
                        if (
                            is_write
                            and isinstance(_res, str)
                            and _res.strip().lower() == "not found"
                        ):
                            # A delete of an id the box does not have: it
                            # answered, so the breaker is not tripped either.
                            self._circuit.record_success()
                            _record_request_metric(method_upper, "not_found")
                            _record_error("not_found")
                            raise OPNsenseNotFoundError()
                        if isinstance(_res, str) and _res.strip().lower() == "failed":
                            detail = result.get("validations") or result.get("message") or ""
                            self._circuit.record_success()
                            _record_request_metric(method_upper, "body_error")
                            _record_error("body_error")
                            if detail:
                                # OPNsense said why: its text reaches the user.
                                raise OPNsenseValidationError(detail)
                            raise OPNsenseAPIError(
                                "OPNsense rejected the request (result=failed)",
                                status_code=response.status_code,
                            )
                        _said = result.get("status")
                        if (
                            is_write
                            and _res is None
                            and isinstance(_said, str)
                            and _said.strip().lower() == "failed"
                        ):
                            # A service reload's refusal: refused here, inside the
                            # counted send, as result=failed is. It was counted accepted
                            # before the reload's answer was read, so a refused
                            # standalone reload asked for a check.
                            # An unclear answer still may have applied.
                            self._circuit.record_success()
                            _record_request_metric(method_upper, "body_error")
                            _record_error("body_error")
                            # NotAppliedError, as the service checks raise for this
                            # answer (an IDS rule reload whose Suricata is stopped is
                            # told apart by it).
                            raise NotAppliedError(
                                "OPNsense rejected the request (status=failed)",
                                status_code=response.status_code,
                            )
                    if is_write:
                        self._saves.append(path)
                    if is_write and (action := _MVC_WRITE_ACTION.search(path)):
                        made = result.get("uuid") if isinstance(result, dict) else None
                        self.last_saved = str(made or path[action.end() :].split("/")[0]) or None
                    self._circuit.record_success()
                    _record_request_metric(method_upper, "success")
                    _record_latency(method_upper, time.monotonic() - request_start)
                    return result
                except (ValueError, TypeError) as exc:
                    if (
                        text_reply
                        and response.status_code == 200
                        and "<html" not in response.text.lower()
                    ):
                        self._circuit.record_success()
                        _record_request_metric(method_upper, "success")
                        _record_latency(method_upper, time.monotonic() - request_start)
                        return {"response": response.text.strip()[:4000]}
                    snippet = (
                        (response.text[:200] + "...") if len(response.text) > 200 else response.text
                    )
                    content_type = response.headers.get("content-type", "unknown")
                    # Diagnose common OPNsense issues
                    if "<html" in response.text.lower():
                        hint = (
                            " — OPNsense returned an HTML page instead of JSON. "
                            "This usually means: (1) the API credentials are wrong, "
                            "(2) the API user lacks permission for this endpoint, or "
                            "(3) the OPNsense web UI is intercepting the request."
                        )
                    elif response.text.strip().startswith("<?xml"):
                        hint = " — OPNsense returned XML; expected JSON."
                    else:
                        hint = ""
                    self._circuit.record_failure()
                    _record_request_metric(method_upper, "non_json")
                    _record_error("non_json")
                    unreadable = AdapterUnreadableWriteError if is_write else AdapterConnectionError
                    raise unreadable(
                        f"OPNsense returned non-JSON response on {method} {path} "
                        f"(status={response.status_code}, content-type: {content_type}): "
                        f"{snippet}{hint}"
                        + ("; the change may have been made, check the device" if is_write else ""),
                        adapter_id="opnsense",
                    ) from exc

            except (httpx.RequestError, httpx.TimeoutException) as exc:
                if _cut_short(exc):
                    # The box answered and cut the answer short: not a fault that
                    # should trip the breaker (five page loads of one long read
                    # would cut off every read for a minute), and not retried.
                    self._circuit.record_success()
                    _record_request_metric(method_upper, "cut_short")
                    _record_error("cut_short")
                    raise AdapterConnectionError(
                        f"OPNsense ended its answer to {method} {path} early",
                        adapter_id="opnsense",
                    ) from exc
                # io_policy: a timeout or a connect failure is never retried --
                # the device is slow, wedged or down, and asking again only adds
                # load and multiplies the wait (3 x 60 s ReadTimeout per read was
                # observed against a struggling firewall). Only a dropped
                # connection on a read is worth a second attempt.
                delay = io_policy.backoff_delay(attempt, base=1.0, cap=8.0)
                if (
                    attempt < max_attempts
                    and io_policy.may_retry_exception(exc, idempotent=not is_write)
                    and deadline.allows(delay)
                ):
                    logger.warning(
                        "OPNsense request %s %s attempt %d/%d failed: %s — retrying in %.1fs",
                        method,
                        path,
                        attempt,
                        self.max_retries,
                        type(exc).__name__,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                self._circuit.record_failure()
                err_type = "timeout" if isinstance(exc, httpx.TimeoutException) else "connection"
                _record_request_metric(method_upper, err_type)
                _record_error(err_type)
                from app.services.adapter_staging import never_sent

                # A write whose connection failed after it left (closed, reset, a
                # read that timed out) may have been made.
                sent = is_write and not never_sent(exc)
                why = str(exc) or type(exc).__name__  # a time-out has no text of its own
                raise (AdapterUnreadableWriteError if sent else AdapterConnectionError)(
                    f"OPNsense connection error after {max_attempts} attempt(s): {why}"
                    + ("; the change may have been made, check the device" if sent else ""),
                    adapter_id="opnsense",
                ) from exc

            except OPNsenseAPIError as exc:
                # 502/503/504 are emitted transiently for ~3s while OPNsense
                # reloads pf after a ``reconfigure`` call, so they get longer
                # waits (~5s, ~10s, jittered). 500/501 mean the API itself
                # failed and will fail the same way again: not retried
                # (io_policy), nor is anything once the deadline is near.
                delay = 5 * attempt * random.uniform(0.8, 1.2)
                if (
                    exc.status_code
                    and attempt < max_attempts
                    and io_policy.may_retry_status(exc.status_code, idempotent=not is_write)
                    and deadline.allows(delay)
                ):
                    logger.warning(
                        "OPNsense server error %s on %s attempt %d/%d — retrying in %.1fs",
                        exc.status_code,
                        path,
                        attempt,
                        self.max_retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                if not isinstance(exc, AdapterRefusedError):
                    self._circuit.record_failure()
                raise

            except AdapterAuthenticationError:
                raise  # Never retry auth failures

        # Should not reach here, but just in case
        self._circuit.record_failure()
        raise AdapterConnectionError(
            f"OPNsense request failed after {max_attempts} attempt(s)",
            adapter_id="opnsense",
        )

    async def get(self, path: str, params: dict | None = None) -> dict[str, Any]:
        return await self._request("GET", path, params=params)

    async def _set_existing(
        self,
        api: str,
        item: str,
        uuid: str,
        body: dict[str, Any],
        *,
        force: bool,
        check: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Change item ``uuid`` through ``{api}/set{item}``, only if the box holds it.

        OPNsense's ``set*`` endpoints are an upsert (``setBase``, lab 26.7): for a
        UUID the box does not hold they create a new item from the posted fields
        over the defaults. An update of a rule, alias, route... deleted on the box
        since FreeSDN read it (an open page, a change staged earlier) put it back
        as a new one. The matching ``get*`` is read first; without the item nothing
        is sent. ``check`` is given the item as it is, and raises what refuses it or
        adds to ``body`` what the change has to repeat.
        """
        (key,) = body
        held = await self.get(f"{api}/get{item}/{uuid}")
        if not _holds_item(held, key):
            raise OPNsenseNotFoundError(
                f"OPNsense holds no {key} with the id {uuid}, so nothing was changed "
                "(on OPNsense, an update of an unknown id would create it as a new one)."
            )
        if check is not None:
            check(held[key])
        return await self.post(f"{api}/set{item}/{uuid}", body, force=force)

    async def post(
        self,
        path: str,
        data: dict | None = None,
        *,
        force: bool = False,
        text_reply: bool = False,
    ) -> dict[str, Any]:
        """POST to ``path``. ``force`` propagates to the read-only gate;
        callers that need to write (typically a staging applier on the
        apply path) pass ``force=True``."""
        answer = await self._request("POST", path, data=data, force=force, text_reply=text_reply)
        return answer if text_reply else _settled(path, answer)

    async def put(
        self,
        path: str,
        data: dict | None = None,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        return await self._request("PUT", path, data=data, force=force)

    async def delete(self, path: str, *, force: bool = False) -> dict[str, Any]:
        return await self._request("DELETE", path, force=force)

    async def get_raw(self, path: str, params: dict | None = None) -> str:
        """GET that returns the raw response body (text) instead of JSON.

        Useful for endpoints that return XML (e.g. config backup) or
        plain text.

        this used to bypass both the universal path
        validator AND the circuit-breaker / metrics machinery in
        ``_request``, which made the raw-body endpoint (the
        config.xml download in particular) the easiest place to land
        a path-traversal payload. We now run the SAME path-safety
        check at the top, then go through ``_client.get`` directly
        (we still bypass JSON parsing because the body is XML/text).
        """
        # Path safety — same gate ``_request`` uses. The XML config
        # endpoint MUST go through this, no exceptions. (No IPv6
        # exception here: the config-XML download path is fixed and
        # doesn't interpolate any host value.)
        _validate_path(path)

        if not self._circuit.allow_request():
            _record_request_metric("GET", "circuit_open")
            raise AdapterConnectionError(
                f"Circuit breaker OPEN for {self.host}:{self.port}",
                adapter_id="opnsense",
            )
        if self._client is None or self._client.is_closed:
            await self.connect()
        assert self._client is not None

        request_start = time.monotonic()
        try:
            response = await self._client.get(
                path, params=params, timeout=_cap_connect_timeout(self.read_timeout)
            )
            # bound the raw device body BEFORE materializing
            # response.text — same guard the JSON path (_request) already applies.
            # get_raw was the only unguarded raw-text reader; the config.xml
            # fallback (download_config_xml) is its sole caller and could
            # otherwise buffer an oversized config in memory before the
            # post-download parse cap rejects it.
            from app.adapters._response_limits import check_response_size

            check_response_size(response)
        except (httpx.RequestError, httpx.TimeoutException) as exc:
            self._circuit.record_failure()
            err_type = "timeout" if isinstance(exc, httpx.TimeoutException) else "connection"
            _record_request_metric("GET", err_type)
            _record_error(err_type)
            raise AdapterConnectionError(
                f"OPNsense get_raw error: {exc}",
                adapter_id="opnsense",
            ) from exc
        if response.status_code == 401:
            self._circuit.record_failure()
            _record_request_metric("GET", "http_401")
            _record_error("auth")
            raise AdapterAuthenticationError(
                "OPNsense authentication failed – check API key/secret",
                adapter_id="opnsense",
            )
        if response.status_code >= 400:
            # Treat as application error, not breaker trip — the
            # controller is reachable, just rejected.
            self._circuit.record_success()
            _record_request_metric("GET", f"http_{response.status_code}")
            _record_error(f"http_{response.status_code}")
            raise OPNsenseAPIError(
                f"OPNsense API error {response.status_code} on GET {path}",
                status_code=response.status_code,
            )
        self._circuit.record_success()
        _record_request_metric("GET", "success")
        _record_latency("GET", time.monotonic() - request_start)
        return response.text

    # ═══════════════════════════════════════════════════════════════════════
    # System
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_information(self) -> dict[str, Any]:
        return await self.get("/api/diagnostics/system/system_information")

    async def get_system_time(self) -> dict[str, Any]:
        return await self.get("/api/diagnostics/system/system_time")

    async def get_gateway_inventory(self) -> dict[str, Any]:
        return await self.get("/api/routing/settings/search_gateway")

    async def get_system_status(self) -> dict[str, Any]:
        return await self.get("/api/core/system/status")

    async def get_firmware_status(self) -> dict[str, Any]:
        return await self.get("/api/core/firmware/status")

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces
    # ═══════════════════════════════════════════════════════════════════════

    async def get_interfaces(self) -> dict[str, Any]:
        return await self.get("/api/interfaces/overview/export")

    async def _get_by_right(self, path: str, former: str) -> dict[str, Any]:
        """A read under the name OPNsense's rights list. They match the address letter by
        letter, so a user with the right "Diagnostics: ARP Table" (``get_arp``) was refused
        when asked as ``getArp``; only "All pages" passed (E1634). A version whose rights
        list the former name still gets it."""
        try:
            return await self.get(path)
        except OPNsenseAPIError as exc:
            if exc.status_code not in (403, 404):
                raise
        return await self.get(former)

    async def get_interface_statistics(self) -> dict[str, Any]:
        return await self._get_by_right(
            "/api/diagnostics/interface/get_interface_statistics",
            "/api/diagnostics/interface/getInterfaceStatistics",
        )

    async def get_arp_table(self) -> dict[str, Any]:
        return await self._get_by_right(
            "/api/diagnostics/interface/get_arp", "/api/diagnostics/interface/getArp"
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Configuration Backup / Download
    # ═══════════════════════════════════════════════════════════════════════

    async def download_config_xml(self) -> str:
        """Download the full OPNsense config.xml as raw XML text.

        Uses /api/core/backup/download/this which requires API auth and
        returns raw XML (not JSON).
        """
        return await self.get_raw("/api/core/backup/download/this")

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Rules
    # ═══════════════════════════════════════════════════════════════════════

    async def get_firewall_rules(self, search: str = "") -> dict[str, Any]:
        """Every rule the search lists: its first 1,000 were taken for all of them, so a
        rule past those could not be seen or switched (E541)."""
        return await self._search_listed(
            "/api/firewall/filter/searchRule", key="uuid", searchPhrase=search
        )

    async def get_firewall_rule(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/firewall/filter/getRule/{uuid}")

    async def add_firewall_rule(
        self, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        _refuse_what_pf_cannot_read("rule", rule, new=True)
        return await self.post("/api/firewall/filter/addRule", {"rule": rule}, force=force)

    async def update_firewall_rule(
        self, uuid: str, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self._set_existing(
            "/api/firewall/filter",
            "Rule",
            uuid,
            {"rule": rule},
            force=force,
            check=lambda held: _refuse_what_pf_cannot_read("rule", {**held, **rule}),
        )

    async def delete_firewall_rule(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/firewall/filter/delRule/{uuid}", force=force)

    async def toggle_firewall_rule(
        self, uuid: str, enabled: bool, *, force: bool = False
    ) -> dict[str, Any]:
        try:
            return await self.post(
                f"/api/firewall/filter/toggleRule/{uuid}/{1 if enabled else 0}",
                force=force,
            )
        except OPNsenseRefusedError:
            raise
        except OPNsenseAPIError as exc:
            if exc.status_code != 200:
                raise
            # Its toggle answers ``result: failed`` and no more for an id it does not have.
            raise OPNsenseNotFoundError(
                f"OPNsense has no rule with the id {uuid}, so nothing was changed."
            ) from exc

    async def config_restore_point(self) -> ConfigRestorePoint:
        """The newest entry of OPNsense's configuration history: config.xml as
        it is now. Taken BEFORE a rule write, it is the configuration to go back
        to if the new rules lock FreeSDN out (OPNsense saves a history entry of
        the NEW config on every save, so the newest entry after the write would
        already hold the change)."""
        raw = await self.get("/api/core/backup/backups/this")
        items = raw.get("items") if isinstance(raw, dict) else None
        newest = items[0] if isinstance(items, list) and items else None
        point = ConfigRestorePoint.from_backup_id(
            newest.get("id") if isinstance(newest, dict) else None
        )
        if point is None:
            raise FirewallSavepointError(
                "OPNsense listed no configuration history entry, so FreeSDN could not "
                "put the previous rules back if a change locked it out; nothing was "
                "written."
            )
        self._saves_at.setdefault(point.backup_id, len(self._saves))
        return point

    async def config_history(self) -> list[ConfigHistoryEntry]:
        """The entries OPNsense's configuration history holds now, newest first (it
        keeps a limited number and drops the oldest)."""
        raw = await self.get("/api/core/backup/backups/this")
        items = raw.get("items") if isinstance(raw, dict) else None
        entries = [
            ConfigHistoryEntry(
                backup_id=str(item["id"]),
                username=str(item.get("username") or ""),
                description=str(item.get("description") or ""),
                local=_without_zone(item.get("time_iso")),
            )
            for item in (items if isinstance(items, list) else [])
            if isinstance(item, dict) and item.get("id")
        ]
        if entries:
            self._saves_at.setdefault(entries[0].backup_id, len(self._saves))
        return entries

    async def last_loads(self) -> LastLoads | None:
        """When OPNsense last loaded its rules and its aliases, whoever made it do so: nothing
        else it shows an API key says that (E1277). None when its log does not say, or not in
        time. The API key needs a right of its own for this (``LOG_RIGHT``): refused (403)
        without it. A load at the start of the firewall is not in that log."""
        try:
            async with asyncio.timeout(_LOG_SECONDS):
                return LastLoads(
                    await self._last_logged(*_LOADS_THE_RULES),
                    await self._last_logged(*_FILLS_FROM),
                )
        except (TimeoutError, AdapterTimeoutError, httpx.TimeoutException, ValueError) as exc:
            logger.info("OPNsense: its log was not read (%s)", type(exc).__name__)
            return None

    async def _last_logged(self, words: str, line: re.Pattern[str]) -> datetime | None:
        """When the newest ``line`` was logged; None without one. ``words``: all of them are in
        that line. A ValueError when the answer is no log, or tells no time."""
        raw = await self.post(
            _BACKEND_LOG, {"current": 1, "rowCount": _LOG_LINES, "searchPhrase": words}
        )
        rows = raw.get("rows") if isinstance(raw, dict) else None
        if not isinstance(rows, list):
            raise ValueError("no log")
        for row in rows:
            if isinstance(row, dict) and line.fullmatch(str(row.get("line") or "").rstrip()):
                at = _without_zone(row.get("timestamp"))
                if at is None:
                    raise ValueError("no time")
                return at
        return None

    async def running_rule_ids(self) -> set[str]:
        """The labels of the rules pf runs now: a rule made through the API has its uuid
        as its label (what the rules page reads its counters by)."""
        raw = await self.get("/api/firewall/filter_util/ruleStats")
        stats = raw.get("stats") if isinstance(raw, dict) else None
        return {str(label) for label in stats} if isinstance(stats, dict) else set()

    async def has_rollback_timer(self) -> bool | None:
        """Whether this OPNsense puts the rules back itself when a load cuts FreeSDN off:
        up to 26.1. None when it does not say which version it is, or not to this API key."""
        version = await self._version()
        return version <= (26, 1) if version else None

    async def each_load_fills_the_tables(self) -> bool | None:
        """Whether every reload of the rules fills the alias tables as well: before 26.1,
        which brought ``filter reload skip_alias`` (E1032). None as above."""
        version = await self._version()
        return version < (26, 1) if version else None

    async def _version(self) -> tuple[int, int] | None:
        """Year and month of this OPNsense's version; None when it does not say, or not to
        this API key."""
        try:
            raw = await self.get_firmware_status()
        except OPNsenseAPIError as exc:
            logger.info("OPNsense: its version could not be read (%s)", exc.status_code)
            return None
        product = raw.get("product") if isinstance(raw, dict) else None
        said = product.get("product_version") if isinstance(product, dict) else None
        version = re.match(r"(\d+)\.(\d+)", str(said or ""))
        return (int(version[1]), int(version[2])) if version else None

    async def apply_firewall_changes(
        self,
        *,
        force: bool = False,
        restore_to: ConfigRestorePoint | None = None,
        aliases: bool = False,
    ) -> dict[str, Any]:
        """Load the filter rules with a way back if they lock FreeSDN out.

        FreeSDN manages the firewall over the network, so a rule that blocks
        FreeSDN would lock it out with no way to undo the change.

        Up to OPNsense 26.1 this is the GUI's own safety net: apply with a
        revision (the firewall starts a timer and puts that revision's rules
        back after ``_ROLLBACK_SECONDS`` unless told otherwise), prove the API
        still answers on a NEW connection (pf keeps the states of open ones),
        and only then cancel the rollback. The revision must be the
        configuration from BEFORE the write (``restore_to``), as a history entry
        names it: a savepoint taken now already holds the new rules, and its
        revision names no entry, so OPNsense would restore nothing
        (``_REVISION_RE``). Without ``restore_to``, or with one ``by_hand``, nothing
        takes the new rules back: FreeSDN only looks whether it still gets in, and
        says so (E802). It starts no timer then, which would only keep the next load
        from having one (E826).

        OPNsense 26.7 removed the savepoint, apply-with-revision and
        cancelRollback actions (opnsense/core #10411). There FreeSDN guards the
        load itself (``_apply_with_own_guard``), which needs ``restore_to``;
        without it FreeSDN does not load rules it could not take back. So it does on
        every version when others saved changes since ``restore_to``: the timer would
        take their rules out of the configuration too. And when an alias or a port forward
        waits (``own_guard``, E742): the timer restores the Filter section only, so one that
        cuts FreeSDN off stayed. The timer has one thing over that guard: it also puts the
        rules back when FreeSDN itself stops or restarts during the load. With no
        configuration known to go back to (``by_hand``) that guard only looks and says so.

        With ``aliases`` the alias tables are loaded too: up to 26.1 after the rules
        were kept (``apply_alias_changes``, with its own guard), on 26.7 with them.
        """
        self.left_to_the_timer = False
        own_load = _ALIAS_LOAD if aliases else _FILTER_LOAD
        if restore_to is not None and (restore_to.own_guard or restore_to.saved_since is not None):
            return await self._apply_with_own_guard(restore_to, force=force, load=own_load)
        saved: Any = None
        try:
            saved = await self.post("/api/firewall/filter/savepoint", force=force)
        except OPNsenseAPIError as exc:
            if exc.status_code == 200:
                # Refused in its answer ({"status": "failed"}): no savepoint, as below.
                raise FirewallSavepointError(
                    "OPNsense took no firewall savepoint, so FreeSDN did not load the new "
                    "rules (it refused the savepoint). The change is saved but not active; "
                    "apply it in the OPNsense GUI or retry."
                ) from exc
            if exc.status_code != 404:
                raise
            if restore_to is None:
                raise FirewallSavepointError(
                    "This OPNsense has no firewall savepoint (OPNsense 26.7 removed it). "
                    "FreeSDN loads rules there only right after a change it made itself, "
                    "when it knows the configuration to put back; for that the API key needs "
                    f"{HISTORY_RIGHT}. The change is saved but not active; apply it in the "
                    "OPNsense GUI.",
                    status_code=404,
                ) from exc
            no_savepoint = True
        else:
            no_savepoint = False
        # Outside the handler, so a guard error is not chained to the 404.
        if no_savepoint and restore_to is not None:
            return await self._apply_with_own_guard(restore_to, force=force, load=own_load)
        revision = str(saved.get("revision") or "") if isinstance(saved, dict) else ""
        status = str(saved.get("status") or "").lower() if isinstance(saved, dict) else ""
        if status != "ok" or not _REVISION_RE.fullmatch(revision):
            raise FirewallSavepointError(
                "OPNsense took no firewall savepoint, so FreeSDN did not load the new "
                f"rules (savepoint reply: {_summarize_reply(saved)}). The change is saved "
                "but not active; apply it in the OPNsense GUI or retry."
            )
        known = restore_to is not None and not restore_to.by_hand
        if restore_to is not None and known:
            if restore_to.revision is None:
                raise FirewallSavepointError(
                    "OPNsense's configuration history entry from before the change has no "
                    "revision the rollback timer can take, so FreeSDN did not load the new "
                    "rules. The change is saved but not active; apply it in the OPNsense "
                    "GUI or retry."
                )
            revision = restore_to.revision
        load_path = f"/api/firewall/filter/apply/{revision}"
        reverting = (
            f"OPNsense restores the previous firewall rules within {_ROLLBACK_SECONDS} seconds "
            f"(savepoint {revision})."
        )
        if not known:
            load_path = "/api/firewall/filter/apply"
            reverting = (
                "Nothing puts the previous rules back, as FreeSDN does not know the "
                "configuration from before the change: undo it on the OPNsense console or GUI"
            )
            if restore_to is not None and restore_to.backup_id:
                reverting += (
                    f", or restore configuration history entry {restore_to.backup_id} there, by "
                    "the firewall's clock the last one from before it. If that does not let "
                    "FreeSDN in, a change saved earlier cuts it off: restore an older entry"
                )
            reverting += "."
        cut_off = (
            "FreeSDN cannot reach the firewall after loading the new rules; the change would "
            f"lock it out. {reverting}"
        )
        # The savepoint's answer: which server the box is (the status page may well be
        # refused to this key, so its status says nothing about that page's).
        self._answered_before = (self._answered[0], None) if self._answered else None
        try:
            applied = await self.post(load_path, force=force)
        except (
            OPNsenseUnsettledWriteError,
            AdapterConnectionError,
            AdapterTimeoutError,
            httpx.HTTPError,
        ) as exc:
            # Also after a server error: the rules may be loaded all the same (E826).
            if not known and not await self._answers_on_a_new_connection():
                raise FirewallRestoreFailed(cut_off, adapter_id="opnsense") from exc
            if not known and isinstance(exc, OPNsenseUnsettledWriteError):
                raise
            timer = " or whether OPNsense's rollback timer started. If it did," if known else "."
            stopped = FirewallLoadStopped(
                "The firewall stopped answering while it loaded the new rules, so FreeSDN does "
                f"not know whether they run{timer} {reverting}",
                adapter_id="opnsense",
            )
            # Whether it got as far as starting its timer is not known.
            mark_outcome_unknown(stopped)
            # Without a timer FreeSDN got in just now.
            self.left_to_the_timer = known
            raise stopped from exc
        if not await self._answers_on_a_new_connection():
            if not known:
                # It stays so: this is not a rollback that is pending (E802).
                raise FirewallRestoreFailed(cut_off, adapter_id="opnsense")
            self.left_to_the_timer = True
            raise FirewallRollbackPending(cut_off, adapter_id="opnsense")
        if not known:
            if aliases:
                await self.apply_alias_changes(force=force, restore_to=restore_to)
            return applied
        keep_unknown = (
            "FreeSDN does not know whether the firewall kept the new rules: cancelling "
            f"the rollback got no clear answer. If the cancel did not take, {reverting} Check "
            "the firewall's rules after that."
        )
        try:
            cancelled = await self.post(
                f"/api/firewall/filter/cancelRollback/{revision}", force=force
            )
        except (
            AdapterOutcomeUnknownError,
            AdapterConnectionError,
            AdapterTimeoutError,
            httpx.HTTPError,
        ) as exc:
            # No clear answer: the cancel may have taken, so neither outcome is promised.
            raise FirewallKeepUnknown(keep_unknown, adapter_id="opnsense") from exc
        except AdapterError as exc:
            # OPNsense answered and refused (a 4xx): its rollback timer still runs.
            raise FirewallRollbackPending(
                "FreeSDN could not keep the new rules (the firewall refused to cancel the "
                f"rollback). {reverting}",
                adapter_id="opnsense",
            ) from exc
        if not isinstance(cancelled, dict) or cancelled.get("status") is None:
            # An answer naming no status (``{}``) does not say the cancel took; taken as
            # done, the rules could come back a minute after FreeSDN reported them kept
            # (12-17 evening review, Medium). OPNsense's own answer names one.
            raise FirewallKeepUnknown(keep_unknown, adapter_id="opnsense")
        if _status_disagrees(cancelled, "ok"):
            # An answer that does not say OK did not cancel it, and was taken as done:
            # the rules came back a minute after FreeSDN reported them kept.
            raise FirewallRollbackPending(
                "FreeSDN could not keep the new rules (the firewall did not confirm "
                f"cancelling the rollback). {reverting}",
                adapter_id="opnsense",
            )
        await asyncio.sleep(_TIMER_ENDS_SECONDS)
        if aliases:
            await self.apply_alias_changes(force=force, restore_to=restore_to)
        return applied

    def _sibling(
        self, *, timeout: float, read_timeout: float, hold_seconds: float | None = None
    ) -> "OPNsenseClient":
        """Another client for the same firewall with a connection pool of its
        own: its first request opens a NEW TCP connection. With
        ``hold_seconds`` it keeps that one connection while idle that long."""
        sibling = OPNsenseClient(
            self.host,
            self.api_key,
            self.api_secret,
            port=self.port,
            verify_ssl=self.verify_ssl,
            timeout=timeout,
            max_retries=1,
            read_timeout=read_timeout,
        )
        sibling._hold_seconds = hold_seconds
        return sibling

    async def _answers_on_a_new_connection(self, *, deadline: float | None = None) -> bool:
        """A read over a fresh TCP connection, retried while the rollback runs.
        With ``deadline``, an answer must also come within that many seconds, and
        there is one attempt: on a slowed link every further handshake queues in
        front of the guard's own way back (lab, 2026-12-06).

        A gateway error (502 to 504) is neither: OPNsense answers these for some
        seconds after a reload, and a good load was put back for it. It is asked again
        for ``_PROBE_BUSY_SECONDS``, whatever the number of attempts. Any other error
        answer proves the way in, but a 404: OPNsense has this page, and the web server
        a new port forward sends FreeSDN to may not. Nor does the answer of another
        server, or one of another kind than the box gave before the load
        (``_answered_before``): that server's 403 or 500 was taken for the box."""
        before = self._answered_before
        attempts = 1 if deadline is not None else _PROBE_ATTEMPTS
        busy_until = time.monotonic() + _PROBE_BUSY_SECONDS
        attempt = 0
        while True:
            probe = self._sibling(
                timeout=_PROBE_TIMEOUT_SECONDS, read_timeout=_PROBE_TIMEOUT_SECONDS
            )
            error: Exception | None = None
            try:
                if deadline is None:
                    await probe.get_system_status()
                else:
                    await asyncio.wait_for(probe.get_system_status(), timeout=deadline)
            except (AdapterError, httpx.HTTPError, TimeoutError) as exc:
                error = exc
            finally:
                await probe.close()
            status = getattr(error, "status_code", None)
            busy = status in _BUSY_STATUSES
            now = probe._answered
            # An authentication error is an answer: a credential problem is not what the
            # rollback protects against.
            answered = error is None or isinstance(error, AdapterAuthenticationError)
            if (answered or status not in (None, 404)) and not busy:
                if before is None or now is None:
                    return True
                # A box that was busy before the load says only which server it is.
                if now[0] == before[0] and before[1] in (None, 5, now[1]):
                    return True
                # The box's own server with an error it did not give before: busy.
                busy = now[0] == before[0] and now[1] == 5
            logger.warning(
                "OPNsense %s did not answer after a change (attempt %d): %s",
                self.host,
                attempt + 1,
                error or f"another server answered ({now})",
            )
            attempt += 1
            if (time.monotonic() >= busy_until) if busy else (attempt >= attempts):
                return False
            await asyncio.sleep(_PROBE_PAUSE_SECONDS)

    @soft_limit_waits()
    async def still_gets_in(self) -> bool:
        """Whether FreeSDN gets in on a new connection after a load with no guard of its own
        (``look_due``): the one open now survives rules that block FreeSDN."""
        self.look_due = ""
        self._answered_before = (self._answered[0], None) if self._answered else None
        return await self._answers_on_a_new_connection()

    @soft_limit_waits()
    @keep_alive()
    async def _apply_with_own_guard(
        self,
        restore_to: ConfigRestorePoint,
        *,
        force: bool,
        apply_path: str = "/api/firewall/filter/apply",
        load: _GuardedLoad | None = None,
    ) -> dict[str, Any]:
        """OPNsense 26.7+: load, prove a NEW connection still gets in, and if
        not, put ``restore_to`` back over the connection that is still open.

        pf keeps the state of an established connection when it loads new
        rules, so a connection opened before the load survives a rule that
        blocks FreeSDN; only new connections are refused. The guard opens one
        of its own with the load request: this client's connection may already
        be close to the web server's per-connection request cap (OPNsense's
        lighttpd: ``max-keep-alive-requests = 15``, ``max-keep-alive-idle =
        30``), and the way back must not be closed under it. While the probe
        runs, that connection is read every ``_KEEPALIVE_SECONDS`` (never
        cancelled mid-request, which would close it) and held open by the
        guard's own pool for ``_GUARD_HOLD_SECONDS`` (httpx drops an idle
        connection after 5 s by default and dials a new one); it then carries the
        restore: ``revert_backup`` (config.xml as it was before the change)
        and a filter reload. None of its requests is more than
        ``_KEEPALIVE_SECONDS`` apart. ``load`` names what is loaded and what
        a put-back reloads (the filter rules by default).

        A second connection is opened before the rules change: a request that times
        out closes its connection, which must not be the only way back. It is read as
        the first one is while that waits for the load, and takes over
        when the load itself gets no answer. That is no lockout yet: FreeSDN looks
        whether it still gets in, again until a load must have ended
        (``_LOAD_ENDS_SECONDS``), and puts back only when it does not. With
        ``load.aliases`` it also loads the alias tables, between the rules and the
        probe (lists to download can take a while).

        Its first answer, from before the load, tells the box from another server; and
        the history read then tells a change somebody saves while all this runs. That is
        read over a third connection, opened before the load as well: it must not use up
        the way back, or close it by timing out.

        The device's turn is renewed while this runs, and a worker's soft time limit waits
        for the put-back: either ended the guard with the new rules loaded.
        """
        load = load or _FILTER_LOAD
        deadline = await self._slow_probe_deadline() if load.slow_is_cut_off else None
        guard, spare, reader = (
            self._sibling(
                timeout=max(self.timeout, _LOAD_ENDS_SECONDS),
                read_timeout=self.read_timeout,
                hold_seconds=_GUARD_HOLD_SECONDS,
            )
            for _ in range(3)
        )
        tables = load.aliases
        # Before the connections are opened that must not wait idle for it.
        before = await self._what_to_fill() if load.aliases else None
        unanswered = False  # a load got no answer: it may still run
        not_confirmed: Exception | None = None
        applied: dict[str, Any] = {}
        try:
            with contextlib.suppress(OPNsenseAPIError):
                await spare.get_system_status()  # any answer: it is open
            for client in (self, guard, spare, reader):
                client._answered_before = spare._answered
            known = await reader._history_or_none()
            restore_to = replace(restore_to, saved_since=self._saved_meanwhile(restore_to, known))
            way_back = guard
            asked_at = time.monotonic()
            try:
                async with spare._kept_warm(), reader._kept_warm():
                    applied = await guard.post(apply_path, force=force)
            except _NO_ANSWER as exc:
                # The load may have happened, or still run.
                logger.warning(
                    "OPNsense %s did not answer the %s load: %s", self.host, load.name, exc
                )
                not_confirmed = FirewallLoadUnclear(
                    f"OPNsense did not say whether it loaded the {load.change}. FreeSDN still "
                    "reaches the firewall, so it put nothing back; the change is saved. Check "
                    "on the firewall whether it is active, or load it again.",
                    adapter_id="opnsense",
                )
                not_confirmed.__cause__ = exc
                way_back, tables, unanswered = spare, False, True
            except OPNsenseAPIError as exc:
                if exc.status_code != 403 or not load.aliases:
                    raise
                # A key with rights for the aliases only, as FreeSDN needed before it
                # loaded the rules first: the alias reconfigure loads the rules itself.
                load = replace(load, reload_path=_ALIAS_RECONFIGURE, aliases=False)
            async with way_back._kept_warm():
                async with reader._kept_warm():
                    if tables:
                        asked_at = time.monotonic()
                        try:
                            loaded = await spare.apply_alias_changes(force=force)
                            applied = applied or loaded
                        except (AdapterError, httpx.HTTPError) as exc:
                            # The rules are loaded, and some tables may be: whether
                            # FreeSDN still gets in comes first.
                            not_confirmed = exc
                            unanswered = isinstance(exc, _NO_ANSWER)
                    while True:
                        if unanswered:
                            await asyncio.sleep(_LATE_LOAD_SECONDS)
                        reachable = await self._answers_on_a_new_connection(deadline=deadline)
                        ended = time.monotonic() - asked_at >= _LOAD_ENDS_SECONDS
                        if not reachable or not unanswered or ended:
                            break
                    if reachable and tables and before and not_confirmed is None:
                        reachable, unclear = await self._fill_what_was_left_out(
                            spare, before, force=force, deadline=deadline
                        )
                        if unclear:
                            not_confirmed = FirewallLoadUnclear(unclear, adapter_id="opnsense")
                if not reachable:
                    saved_since = await reader._saved_by_others_now(restore_to, known)
                    restore_to = replace(restore_to, saved_since=saved_since)
            if not reachable:
                await way_back._restore_after_lockout(
                    restore_to, force=force, load=load, deadline=deadline
                )
        finally:
            for client in (guard, spare, reader):
                await client.close()
        if not_confirmed is not None:
            raise not_confirmed
        return applied

    async def _what_to_fill(self) -> _ToFill:
        """Which alias tables a load is to change (:class:`_ToFill`), as far as OPNsense says."""
        entries = await self._history_or_none()
        loads = None
        try:
            loads = await self.last_loads()
        except (AdapterError, httpx.HTTPError) as exc:
            logger.info("OPNsense %s: its log not read (%s)", self.host, type(exc).__name__)
        since = saved_after_a_load(entries, loads.aliases if loads else None)
        about = _ToFill(None, entries if since is None else since, since is not None)
        return replace(about, scan=await self._still_to_fill(about))

    async def _still_to_fill(
        self, about: _ToFill, only: set[str] | None = None, *, most: int | None = _TABLES_MAX
    ) -> "AliasScan | None":
        """The aliases whose tables are not what is saved (``saved_and_not_loaded``); None
        when that could not be read. ``only``: of these names; ``most``: tables read."""
        from app.adapters.opnsense.saved_aliases import saved_and_not_loaded

        try:
            return await saved_and_not_loaded(
                self, about.entries, set(), only=only, most=most, since_a_load=about.since_a_load
            )
        except (AdapterError, httpx.HTTPError) as exc:
            logger.info("OPNsense %s: alias tables not read (%s)", self.host, type(exc).__name__)
            return None

    async def _fill_what_was_left_out(
        self,
        loader: "OPNsenseClient",
        before: _ToFill,
        *,
        force: bool,
        deadline: float | None,
    ) -> tuple[bool, str]:
        """Whether FreeSDN still gets in once the tables are filled that were not what is saved
        ``before`` the load, and what to say when that did not become clear. FreeSDN looked
        before they were, and kept the load: when OPNsense's own job filled them up to a minute
        later, nothing put a lockout back (E1029). ``loader`` loads them again until they are.

        A table that was not looked at before the load, as there were too many or it could not
        be read, counts as one to fill: it was taken for one that needed nothing (E1037). With
        a key that may read none, the list says that one was filled when its entries changed.
        Else FreeSDN loads and looks as often as it would for one that stays empty."""
        scan = before.scan
        watched = None if scan is None else {*scan, *scan.unread}
        if watched is not None and not watched:
            return True, ""
        was = {} if scan is None else scan.listed
        unclear = _TABLES_NOT_READ
        for look in range(_FILL_LOOKS):
            if look:
                await asyncio.sleep(_FILL_PAUSE_SECONDS)
                try:
                    await loader.apply_alias_changes(force=force)
                except (AdapterError, httpx.HTTPError) as exc:
                    # It may be loaded all the same: the look tells.
                    logger.warning(
                        "OPNsense %s: aliases not loaded again (%s)", self.host, type(exc).__name__
                    )
            left = await self._still_to_fill(before, watched, most=None)
            # After the tables were read: the job may have filled them since the last look.
            if not await self._answers_on_a_new_connection(deadline=deadline):
                return False, ""
            unclear = _TABLES_NOT_READ
            if left is None:
                continue
            unread = {name for name in left.unread if was.get(name) in (None, left.listed[name])}
            if not left and not unread:
                return True, ""
            watched = {*left, *unread}
            if left:
                unclear = _TABLES_LEFT_OUT
            elif left.refused:
                unclear = ""  # nothing says more than the looks did
        if not unclear:
            logger.warning(
                "OPNsense %s: %d alias tables may not be read; FreeSDN got in after %d loads",
                self.host,
                len(watched or ()),
                _FILL_LOOKS,
            )
        return True, unclear

    async def _history_or_none(self) -> list[ConfigHistoryEntry]:
        """The configuration history; [] when it cannot be read (this key may not)."""
        try:
            return await self.config_history()
        except (AdapterError, httpx.HTTPError) as exc:
            logger.info(
                "OPNsense %s: configuration history not read (%s)", self.host, type(exc).__name__
            )
            return []

    async def _saved_by_others_now(
        self, restore_to: ConfigRestorePoint, known: list[ConfigHistoryEntry]
    ) -> str | None:
        """``restore_to.saved_since`` as it is right before the put-back. It was read
        before the load, minutes ago: a change somebody saved since was dropped by the
        put-back, or was not in the entry made the saved one again. FreeSDN saves nothing
        itself while a load runs, so what is not in ``known`` (the history from before it)
        is somebody else's. As it was when the history cannot be read, or not soon: the
        put-back does not wait for it."""
        seen = {entry.backup_id for entry in known}
        now: list[ConfigHistoryEntry] = []
        if seen:
            with contextlib.suppress(TimeoutError):
                now = await asyncio.wait_for(self._history_or_none(), _PROBE_TIMEOUT_SECONDS)
        meanwhile = saves_by_people([entry for entry in now if entry.backup_id not in seen])
        if not now or (restore_to.saved_since is None and not meanwhile):
            return restore_to.saved_since
        return now[0].backup_id

    def _saved_meanwhile(
        self, restore_to: ConfigRestorePoint, known: list[ConfigHistoryEntry]
    ) -> str | None:
        """``restore_to.saved_since`` with what came to the history between the read behind
        ``restore_to`` and ``known``, right before the load: this client's own saves, which
        the history names by where they were sent, and somebody else's, which were in
        neither and went with the put-back. Own are at most as many entries as this client
        sent there since that read, all of one user: an admin can use the same page of the
        API."""
        ids = [entry.backup_id for entry in known]
        read = restore_to.newest or restore_to.backup_id
        if read not in ids:
            return restore_to.saved_since
        since = [entry for entry in saves_by_people(known[: ids.index(read)]) if entry.description]
        sent = Counter(self._saves[self._saves_at.get(read, 0) :])
        made = Counter(entry.path for entry in since)
        theirs = made - sent or len({entry.username for entry in since}) > 1
        return ids[0] if theirs or restore_to.saved_since is not None else None

    async def _slow_probe_deadline(self) -> float:
        """How long a read over a new connection may take after a load that can
        slow FreeSDN down: ``_SLOW_PROBE_FACTOR`` times what one takes now, at
        least ``_SLOW_PROBE_FLOOR_SECONDS`` and at most ``_SLOW_PROBE_CAP_SECONDS`` (the
        floor alone when it fails now)."""
        probe = self._sibling(timeout=_PROBE_TIMEOUT_SECONDS, read_timeout=_PROBE_TIMEOUT_SECONDS)
        started = time.monotonic()
        try:
            await probe.get_system_status()
        except AdapterAuthenticationError:
            pass  # it answered
        except (AdapterError, httpx.HTTPError):
            return _SLOW_PROBE_FLOOR_SECONDS
        finally:
            await probe.close()
        took = time.monotonic() - started
        return min(
            _SLOW_PROBE_CAP_SECONDS, max(_SLOW_PROBE_FLOOR_SECONDS, _SLOW_PROBE_FACTOR * took)
        )

    @contextlib.asynccontextmanager
    async def _kept_warm(self) -> AsyncIterator[None]:
        """While the block runs, this client's connection is read so the web server does
        not close it (``_keep_connection_warm``). A read under way ends before it is
        used for anything else."""
        stop = asyncio.Event()
        warm = asyncio.create_task(self._keep_connection_warm(stop))
        try:
            yield
        finally:
            stop.set()
            await warm

    async def _renew_connection(self) -> bool:
        """Open a new connection and keep it in place of this one, which the web server
        closes after a number of requests. False, and nothing changed, when a new one does
        not get in, or gets to another server: this one is the way back then."""
        fresh = self._sibling(
            timeout=self.timeout, read_timeout=self.read_timeout, hold_seconds=self._hold_seconds
        )
        await fresh.connect()
        assert fresh._client is not None
        answered: tuple[str, int | None] | None = None
        with contextlib.suppress(httpx.HTTPError):
            response = await fresh._client.get(
                "/api/core/system/status", timeout=_cap_connect_timeout(_PROBE_TIMEOUT_SECONDS)
            )
            answered = (response.headers.get("server", ""), response.status_code // 100)
        if answered is None or answered != self._answered_before:
            await fresh.close()
            return False
        old, self._client = self._client, fresh._client
        self._sent, self._used_at = 1, time.monotonic()
        if old is not None:
            await old.aclose()
        return True

    async def _keep_connection_warm(self, stop: asyncio.Event) -> None:
        """Read over the open connection until ``stop`` is set (see
        ``_apply_with_own_guard``). Failures are ignored: this only keeps the
        connection from going idle, and it bypasses the circuit breaker so a
        blocked attempt cannot close the way back. Every request the connection carried
        counts, whoever sent it: the web server counts them all. A new one is tried right
        after a read, when this one can be left alone for longest."""
        renews, pause = True, _KEEPALIVE_SECONDS
        while not stop.is_set():
            idle = time.monotonic() - self._used_at
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=max(pause - idle, 0.001))
                return
            client = self._client
            if client is None or client.is_closed or self._sent >= _KEEPALIVE_LAST:
                return
            self._sent += 1
            try:
                # The read timeout of the guard's own requests, not the probe's: a
                # read that times out closes this connection, the way back. On a
                # shaped link one keep-alive read took longer than the probe's 8 s
                # (lab, 2026-12-06), and the put-back had to dial a new connection.
                await client.get(
                    "/api/core/system/status", timeout=_cap_connect_timeout(self.read_timeout)
                )
            except httpx.HTTPError:
                pass
            self._used_at = time.monotonic()
            if renews and self._sent >= _KEEPALIVE_READS and not stop.is_set():
                renews = await self._renew_connection()
                pause = _KEEPALIVE_SECONDS if renews else 2 * _KEEPALIVE_SECONDS

    async def _restore_after_lockout(
        self,
        restore_to: ConfigRestorePoint,
        *,
        force: bool,
        load: _GuardedLoad | None = None,
        deadline: float | None = None,
    ) -> NoReturn:
        """Put the configuration from before the change back, load it, and say
        what happened. Always raises: FirewallLockoutReverted when FreeSDN can
        reach the firewall again (FirewallRunsPreviousRules when the configuration
        saved since was kept, ``restore_to.saved_since``), FirewallRestoreFailed
        otherwise."""
        load = load or _FILTER_LOAD
        entry = f"configuration history entry {restore_to.backup_id}"
        if restore_to.by_hand:
            entry += ", by the firewall's clock the last one from before them,"
            if not restore_to.backup_id:
                entry = "a configuration from before them"
        by_hand = (
            f"Restore {entry} on the OPNsense "
            f"console or GUI (System > Configuration > History) and reload {load.by_hand}. "
            "If that does not let FreeSDN in, a change saved earlier cuts it off: restore an "
            "older entry."
        )
        if restore_to.by_hand:
            raise FirewallRestoreFailed(
                f"The {load.change} cut FreeSDN off from the firewall. FreeSDN put nothing back, "
                "as it does not know the configuration from before the changes this load "
                f"started. {by_hand}",
                adapter_id="opnsense",
            )
        try:
            reply = await self.post(
                f"/api/core/backup/revert_backup/{restore_to.backup_id}", force=force
            )
            status = str(reply.get("status") or "") if isinstance(reply, dict) else ""
            if status != "reverted":
                raise FirewallRestoreFailed(
                    f"The {load.change} cut FreeSDN off from the firewall, and OPNsense did not "
                    f"put the previous configuration back (reply: {_summarize_reply(reply)}). "
                    + by_hand,
                    adapter_id="opnsense",
                )
            await self.post(load.reload_path, force=force)
        except FirewallRestoreFailed:
            raise
        except (AdapterError, httpx.HTTPError) as exc:
            raise FirewallRestoreFailed(
                f"The {load.change} cut FreeSDN off from the firewall, and putting the previous "
                f"configuration back failed ({type(exc).__name__}). " + by_hand,
                adapter_id="opnsense",
            ) from exc
        tables = ""
        if load.aliases:
            try:
                await self.apply_alias_changes(force=force)
            except (AdapterError, httpx.HTTPError) as exc:
                # The previous rules are loaded; whether FreeSDN gets in is asked below.
                logger.warning(
                    "OPNsense %s did not confirm loading the previous aliases: %s",
                    self.host,
                    type(exc).__name__,
                )
                tables = (
                    " OPNsense did not confirm loading the previous alias entries: press "
                    "Apply under Firewall > Aliases on it."
                )
        if await self._answers_on_a_new_connection(deadline=deadline):
            if restore_to.saved_since is not None:
                await self._save_the_newer_again(
                    restore_to, restore_to.saved_since, load, tables, force=force
                )
            raise FirewallLockoutReverted(
                f"The {load.change} would have cut FreeSDN off from the firewall, so FreeSDN put "
                "the configuration from before the change back and reloaded it. The firewall "
                f"runs its previous {load.previous}; the change is not on it.{tables}",
                adapter_id="opnsense",
            )
        raise FirewallRestoreFailed(
            f"The {load.change} cut FreeSDN off from the firewall. FreeSDN put the configuration "
            "from before the change back, but still cannot reach the firewall. " + by_hand,
            adapter_id="opnsense",
        )

    async def _save_the_newer_again(
        self,
        restored: ConfigRestorePoint,
        newest: str,
        load: _GuardedLoad,
        tables: str,
        *,
        force: bool,
    ) -> NoReturn:
        """After the previous configuration was loaded: make ``newest`` the saved one
        again without loading it, as it holds changes FreeSDN did not make. Always
        raises: FirewallRunsPreviousRules, or FirewallNewerNotSaved naming the entry."""
        try:
            reply = await self.post(f"/api/core/backup/revert_backup/{newest}", force=force)
            kept = isinstance(reply, dict) and reply.get("status") == "reverted"
        except (AdapterError, httpx.HTTPError):
            kept = False
        ran = (
            f"The {load.change} would have cut FreeSDN off from the firewall, so FreeSDN loaded "
            f"the previous {load.previous} again (configuration history entry "
            f"{restored.backup_id}).{tables} "
        )
        if not kept:
            raise FirewallNewerNotSaved(
                f"{ran}Other changes made since then are not in the firewall's saved "
                f"configuration now, and FreeSDN could not put them back: restore configuration "
                f"history entry {newest} in the OPNsense GUI (System > Configuration > History). "
                "That entry also holds the change that cuts FreeSDN off: undo it there before "
                "the firewall loads its rules or restarts.",
                adapter_id="opnsense",
            )
        raise FirewallRunsPreviousRules(
            f"{ran}Other changes were saved since then, so FreeSDN left the saved "
            "configuration as it is, with the change that cuts FreeSDN off still in it. For as "
            "long as that is there, the firewall's next reload or restart starts it: load again "
            "only once it is gone or corrected.",
            adapter_id="opnsense",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Firewall Aliases
    # ═══════════════════════════════════════════════════════════════════════

    async def get_aliases(self, search: str = "") -> dict[str, Any]:
        return await self.post(
            "/api/firewall/alias/searchItem",
            {"current": 1, "rowCount": 1000, "searchPhrase": search},
        )

    async def get_alias(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/firewall/alias/getItem/{uuid}")

    async def alias_entries(self, name: str) -> list[str]:
        """The addresses in the table of the alias ``name`` as pf has it now, which is not
        what is saved until the aliases are applied; empty without such a table. At most
        9,999 of them, OPNsense's default. The API key needs a right of its own for this,
        "Diagnostics: PF Table IP addresses": refused (403) without it, and an alias
        somebody applied in OPNsense goes on waiting for FreeSDN's load (E760). The
        connection test says when it is missing (E1035)."""
        raw = await self.get(f"/api/firewall/alias_util/list/{name}")
        rows = raw.get("rows") if isinstance(raw, dict) else None
        return [str(row["ip"]) for row in rows or [] if isinstance(row, dict) and row.get("ip")]

    async def _names_a_network(self, alias: dict[str, Any]) -> bool:
        """Whether an interface or an interface group of the box has the alias's name: OPNsense
        lists a built-in alias ``__<name>_network`` for each that has a network. A list that
        cannot be read says nothing."""
        own = f"__{alias.get('name') or ''}_network"
        try:
            listed = await self.get_aliases(own)
        except (AdapterError, httpx.HTTPError):
            return False
        rows = listed.get("rows") if isinstance(listed, dict) else None
        return any(isinstance(row, dict) and row.get("name") == own for row in rows or [])

    async def add_alias(self, alias: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        _refuse_own_name(alias)
        _refuse_own_name(alias, network=await self._names_a_network(alias))
        return await self.post("/api/firewall/alias/addItem", {"alias": alias}, force=force)

    async def update_alias(
        self, uuid: str, alias: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        network = bool(alias.get("name")) and await self._names_a_network(alias)

        def check(held: dict[str, Any]) -> None:
            _refuse_own_name(alias, held, network=network)
            _refuse_other_kind(held, alias)

        return await self._set_existing(
            "/api/firewall/alias",
            "Item",
            uuid,
            {"alias": alias},
            force=force,
            check=check,
        )

    async def delete_alias(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        # Only ``{"result": "deleted"}`` says the alias is gone: ``pending`` or an empty
        # answer was taken as done, and a rollback finished with the alias on the box.
        return _deleted(
            "an alias", await self.post(f"/api/firewall/alias/delItem/{uuid}", force=force)
        )

    async def apply_alias_changes(
        self, *, force: bool = False, restore_to: ConfigRestorePoint | None = None
    ) -> dict[str, Any]:
        """Load the aliases, and with ``restore_to`` the rules first, with FreeSDN's own
        guard on every version (E208).

        ``alias/reconfigure`` is a rule load too: it runs ``filter reload skip_alias``
        before it fills the tables (26.7, ``AliasController``), so every saved rule
        starts to work with it. And the tables decide who a rule matches: a block rule
        lets FreeSDN in while its new alias is empty, and a pass rule on one keeps it
        out. So the rules and then the tables are loaded under one guard, and FreeSDN
        looks whether it still gets in after both. Aliases are not in the Filter model,
        so the rollback timer up to 26.1 would not put them back.

        Without ``restore_to`` nothing could be put back: only the reconfigure."""
        if restore_to is not None:
            return await self._apply_with_own_guard(restore_to, force=force, load=_ALIAS_LOAD)
        # Only an ok says the aliases were loaded (lab 26.7: {"status": "ok"}): an
        # answer that said otherwise was taken as done.
        return _applied("aliases", await self.post(_ALIAS_RECONFIGURE, force=force))

    # ═══════════════════════════════════════════════════════════════════════
    # NAT
    # ═══════════════════════════════════════════════════════════════════════

    async def get_nat_rules(self) -> dict[str, Any]:
        return await self.post(
            "/api/firewall/source_nat/searchRule",
            {"current": 1, "rowCount": 1000},
        )

    async def get_port_forwards(self) -> dict[str, Any]:
        # ``/api/firewall/nat/get`` does not exist (404 on 26.7); port
        # forwards are the d_nat controller's.
        return await self.get_port_forward_rules()

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_leases(self) -> dict[str, Any]:
        return await self.get("/api/dhcpv4/leases/searchLease")

    async def get_dhcp_leases_any(self) -> dict[str, Any]:
        """ISC's lease search, or on an OPNsense without ISC DHCP (a stock 26.x,
        where ``/api/dhcpv4/*`` is a 404) Dnsmasq's and Kea's, see
        :meth:`_dhcp_search_26`."""
        try:
            return await self.get_dhcp_leases()
        except OPNsenseAPIError as exc:
            if exc.status_code != 404:
                raise
        return await self._dhcp_search_26("/api/dnsmasq/leases/search", "/api/kea/leases4/search")

    async def get_dhcp_static_mappings_any(self) -> dict[str, Any]:
        """The Dnsmasq hosts that carry a hardware address or client id (one
        without is a DNS-only entry) and the Kea reservations. ISC DHCP's static
        maps have no API on any OPNsense (see ``add_dhcp_static_mapping``)."""
        answer = await self._dhcp_search_26(
            "/api/dnsmasq/settings/searchHost", "/api/kea/dhcpv4/searchReservation"
        )
        rows = [
            row
            for row in answer["rows"]
            if row["dhcp_server"] != "dnsmasq" or row.get("hwaddr") or row.get("client_id")
        ]
        return {**answer, "rows": rows, "rowCount": len(rows), "total": len(rows)}

    async def _dhcp_search_26(self, dnsmasq_path: str, kea_path: str) -> dict[str, Any]:
        """One search answer from Dnsmasq's and Kea's: a 26.x box has both in core
        and serves DHCP from either. Each row keeps its server's own field names
        and says which server it came from (``dhcp_server``: "dnsmasq" or "kea").
        A server this box does not route is left out; neither routed is a 404."""
        rows: list[dict[str, Any]] = []
        routed = False
        for server, path in (("dnsmasq", dnsmasq_path), ("kea", kea_path)):
            reply = await self._routed_or_none("POST", path)
            if reply is None:
                continue
            routed = True
            rows += [{**row, "dhcp_server": server} for row in self._search_rows(reply)]
        if not routed:
            raise OPNsenseAPIError(
                "This OPNsense answers neither ISC DHCP nor Dnsmasq nor Kea.", status_code=404
            )
        return {"rows": rows, "rowCount": len(rows), "total": len(rows), "current": 1}

    # ═══════════════════════════════════════════════════════════════════════
    # DNS (Unbound)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_overrides(self) -> dict[str, Any]:
        return await self.post(
            "/api/unbound/settings/searchHostOverride",
            {"current": 1, "rowCount": 1000},
        )

    async def add_dns_override(
        self, override: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post(
            "/api/unbound/settings/addHostOverride",
            {"host": override},
            force=force,
        )

    async def delete_dns_override(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/unbound/settings/delHostOverride/{uuid}", force=force)

    async def apply_dns_changes(self, *, force: bool = False) -> dict[str, Any]:
        # Only an ok says it loaded (lab 26.7 answers {"status": "ok"}); any other
        # answer was taken as applied.
        return _applied(
            "DNS (Unbound)", await self.post("/api/unbound/service/reconfigure", force=force)
        )

    # ═══════════════════════════════════════════════════════════════════════
    # VPN – WireGuard
    # ═══════════════════════════════════════════════════════════════════════

    async def get_wireguard_status(self) -> dict[str, Any]:
        return await self.get("/api/wireguard/general/get")

    async def get_wireguard_peers(self) -> dict[str, Any]:
        return await self._search_whole("/api/wireguard/client/searchClient")

    async def get_wireguard_servers(self) -> dict[str, Any]:
        return await self._search_whole("/api/wireguard/server/searchServer")

    async def _search_listed(self, path: str, *, key: str, **query: str) -> dict[str, Any]:
        """A saved search for a page to show: its rows, up to ``_LISTED_PAGES_MAX`` pages
        of 1,000, put together as one first page. Where :meth:`_search_whole` (a removal
        relies on it) gives up, this gives what it read, and the ``total`` in the answer
        says how many there are. ``key``: the field a row is known by; one that a change
        on the box moved to the next page meanwhile is not listed twice."""
        first = await self.post(path, {"current": 1, "rowCount": _SEARCH_PAGE, **query})
        batch = first.get("rows") if isinstance(first, dict) else None
        total = first.get("total") if isinstance(first, dict) else None
        if not isinstance(batch, list) or type(total) is not int:
            return first
        rows = list(batch)
        seen = {row.get(key) for row in rows if isinstance(row, dict)}
        for page in range(2, _LISTED_PAGES_MAX + 1):
            if len(rows) >= total or len(batch) < _SEARCH_PAGE:
                break
            answer = await self.post(path, {"current": page, "rowCount": _SEARCH_PAGE, **query})
            batch = answer.get("rows") if isinstance(answer, dict) else None
            if not isinstance(batch, list):
                break
            new = [row for row in batch if isinstance(row, dict) and row.get(key) not in seen]
            if not new:
                break
            rows += new
            seen.update(row.get(key) for row in new)
        return {**first, "rows": rows, "rowCount": len(rows)}

    async def _search_whole(self, path: str) -> dict[str, Any]:
        """A saved search read whole: its first page as always (1000 rows) and, while
        the listing holds more, the pages after it, put together as one first page of
        every row. A tunnel's removal reads these listings and refuses one that is not
        complete, so a listing over 1000 rows was refused, after an earlier step of the
        removal could already have deleted part of the tunnel (gate 10).

        The pages are joined only when each answers its own page of the total the first
        gave, with rows, and no row twice; otherwise the first page is returned as it
        came, and the removal's check refuses it as a listing short of its total."""
        first = await self.post(path, {"current": 1, "rowCount": _SEARCH_PAGE})
        if not (
            isinstance(first, dict)
            and isinstance(first.get("rows"), list)
            and type(first.get("total")) is int  # noqa: E721
            and first.get("current") == 1
            and len(first["rows"]) == _SEARCH_PAGE
            and first["total"] > _SEARCH_PAGE
        ):
            return first
        total: int = first["total"]
        rows: list[Any] = list(first["rows"])
        page = 1
        while len(rows) < total:
            page += 1
            if page > _SEARCH_PAGES_MAX:
                return first
            answer = await self.post(path, {"current": page, "rowCount": _SEARCH_PAGE})
            more = answer.get("rows") if isinstance(answer, dict) else None
            if (
                not isinstance(more, list)
                or not more
                or len(more) > _SEARCH_PAGE
                or answer.get("total") != total
                or answer.get("current") != page
            ):
                return first
            rows += more
        ids = [row.get("uuid") for row in rows if isinstance(row, dict)]
        if len(rows) != total or len(ids) != len(rows) or len(set(ids)) != len(ids):
            return first
        return {**first, "rows": rows, "rowCount": len(rows), "current": 1}

    # ═══════════════════════════════════════════════════════════════════════
    # VPN – OpenVPN
    # ═══════════════════════════════════════════════════════════════════════

    async def get_openvpn_providers(self) -> dict[str, Any]:
        return await self.get("/api/openvpn/export/providers")

    async def get_openvpn_instances(self) -> dict[str, Any]:
        return await self._search_whole("/api/openvpn/instances/search")

    # ═══════════════════════════════════════════════════════════════════════
    # Gateway / Routing
    # ═══════════════════════════════════════════════════════════════════════

    async def get_gateway_status(self) -> dict[str, Any]:
        return await self.get("/api/routes/gateway/status")

    # ═══════════════════════════════════════════════════════════════════════
    # Services
    # ═══════════════════════════════════════════════════════════════════════

    async def get_services(self) -> dict[str, Any]:
        return await self.get("/api/core/service/search")

    async def _service_row(self, service: str, *, force: bool) -> dict[str, Any]:
        """The core service list's row for ``service`` (its id or its name).

        OPNsense acts on any name and answers ``{"result": "ok"}`` (lab 26.7), so
        a service the box does not have was reported as started or stopped. The
        read-only gate refuses first, before the box is contacted."""
        _refuse_if_read_only("POST", force=force)
        raw = await self.get_services()
        rows = raw.get("rows") if isinstance(raw, dict) else None
        if not isinstance(rows, list):
            raise OPNsenseAPIError("OPNsense returned an invalid service list", status_code=502)
        for row in rows:
            if isinstance(row, dict) and service in (row.get("id"), row.get("name")):
                return row
        raise OPNsenseNotFoundError(
            f"OPNsense has no service named {service!r}, so nothing was done."
        )

    async def restart_service(self, service: str, *, force: bool = False) -> dict[str, Any]:
        await self._service_row(service, force=force)
        self._starts_a_reload(service)
        return await self.post(f"/api/core/service/restart/{service}", force=force)

    async def stop_service(self, service: str, *, force: bool = False) -> dict[str, Any]:
        row = await self._service_row(service, force=force)
        if str(row.get("locked") or "0").strip() not in ("0", "", "False", "false"):
            raise ServiceLockedError(service, str(row.get("description") or ""))
        return await self.post(f"/api/core/service/stop/{service}", force=force)

    async def start_service(self, service: str, *, force: bool = False) -> dict[str, Any]:
        await self._service_row(service, force=force)
        self._starts_a_reload(service)
        return await self.post(f"/api/core/service/start/{service}", force=force)

    def _starts_a_reload(self, service: str) -> None:
        """A start of WireGuard, or of one instance (``wireguard/<id>``), ends like its
        reconfigure (``wg-service-control.php``). That of the packet filter loads every saved
        rule itself, and that of an older OpenVPN server is followed by such a load."""
        started = _LOADS_WHEN_STARTED.get(service.split("/", 1)[0].lower(), "")
        self.look_due = self.look_due or started

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics / Logs
    # ═══════════════════════════════════════════════════════════════════════

    async def get_system_log(self, limit: int = 100) -> dict[str, Any]:
        return await self.post(
            "/api/diagnostics/log/core/system",
            {"current": 1, "rowCount": max(1, min(int(limit), 5000))},
        )

    async def get_firewall_log(self, limit: int = 100) -> dict[str, Any]:
        return await self.post(
            "/api/diagnostics/log/core/filter",
            {"current": 1, "rowCount": max(1, min(int(limit), 5000))},
        )

    async def get_traffic_stats(self) -> dict[str, Any]:
        return await self.get("/api/diagnostics/traffic/top/wan")

    # ═══════════════════════════════════════════════════════════════════════
    # System — extended
    # ═══════════════════════════════════════════════════════════════════════

    async def reboot(self, *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/core/system/reboot", force=force)

    async def halt(self, *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/core/system/halt", force=force)

    async def get_system_resources(self) -> dict[str, Any]:
        """CPU / memory / disk / swap overview from the activity endpoint."""
        return await self.get("/api/diagnostics/activity/getActivity")

    # ═══════════════════════════════════════════════════════════════════════
    # Firmware — extended
    # ═══════════════════════════════════════════════════════════════════════

    async def firmware_check(self, *, force: bool = False) -> dict[str, Any]:
        """Trigger a firmware check (async: poll status afterwards)."""
        return await self.post("/api/core/firmware/check", force=force)

    async def firmware_update(self, *, force: bool = False) -> dict[str, Any]:
        """Start the firmware update process."""
        return await self.post("/api/core/firmware/update", force=force)

    async def firmware_upgrade_status(self) -> dict[str, Any]:
        return await self.get("/api/core/firmware/upgradestatus")

    async def get_firmware_changelog(self) -> dict[str, Any]:
        """The changelogs the firewall knows: ``changelog`` of ``core/firmware/info``.

        26.7 has no ``changelog/list``: it reads ``list`` as a version and answers
        ``{"status": "failure"}`` (lab, 2026-12-07). The list is empty until the
        firewall has fetched its changelogs (``changelog/update``, a download from its
        mirror); one version's text is ``changelog/{version}``. The rows are passed on
        as the firewall gives them (not yet seen filled on the lab box).
        """
        info = await self.get("/api/core/firmware/info")
        rows = info.get("changelog") if isinstance(info, dict) else None
        return {"changelog": rows if isinstance(rows, list) else []}

    async def get_installed_packages(self) -> dict[str, Any]:
        return await self.post(
            "/api/core/firmware/info",
            {"current": 1, "rowCount": -1},
        )

    async def get_installed_plugins(self) -> dict[str, Any]:
        return await self.get("/api/core/firmware/getPlugins")

    # ═══════════════════════════════════════════════════════════════════════
    # Configuration Backup / Restore
    # ═══════════════════════════════════════════════════════════════════════

    async def get_backup_list(self) -> dict[str, Any]:
        return await self.get("/api/core/backup/backups/this")

    async def create_backup(self, *, force: bool = False) -> dict[str, Any]:
        """The core backup API has no operation to create a history entry."""
        raise CapabilityNotSupportedError(
            "OPNsense backup creation is not supported by this API; no backup was created",
            adapter_id="opnsense",
            capability="create_backup",
        )

    async def delete_backup(self, filename: str, *, force: bool = False) -> dict[str, Any]:
        filename = _validate_backup_filename(filename)
        return await self.post(
            f"/api/core/backup/deleteBackup/{filename}",
            force=force,
        )

    async def revert_backup(self, filename: str, *, force: bool = False) -> dict[str, Any]:
        filename = _validate_backup_filename(filename)
        return await self.post(
            f"/api/core/backup/revertBackup/{filename}",
            force=force,
        )

    async def download_config(self) -> dict[str, Any]:
        """Download the current running configuration (XML)."""
        return _config_document(await self.download_config_xml())

    async def download_backup(self, filename: str) -> dict[str, Any]:
        """One configuration history entry (an id from ``get_backup_list``).

        ``download_config`` is the newest entry: OPNsense keeps a history entry
        of every configuration it saves, the newest being the running one (lab
        26.7: byte for byte). An id it does not have answers an empty body,
        refused here as an invalid document."""
        filename = _validate_backup_filename(filename)
        return _config_document(await self.get_raw(f"/api/core/backup/download/this/{filename}"))

    # ═══════════════════════════════════════════════════════════════════════
    # NAT — Source NAT (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_source_nat_rule(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/firewall/source_nat/getRule/{uuid}")

    async def source_nat_mode(self) -> str | None:
        """The selected source NAT mode: automatic, hybrid, advanced (the GUI's
        "Manual") or disabled; "" if the reply names none. None for an OPNsense
        without the 26.x settings endpoint (404)."""
        try:
            reply = await self.get("/api/firewall/source_nat/get")
        except OPNsenseAPIError as exc:
            if exc.status_code == 404:
                return None
            raise
        general = reply.get("filter", {}).get("general", {}) if isinstance(reply, dict) else {}
        options = general.get("snat_mode") if isinstance(general, dict) else None
        if isinstance(options, str):
            return options
        if isinstance(options, dict):
            return next(
                (
                    str(key)
                    for key, option in options.items()
                    if isinstance(option, dict) and str(option.get("selected")) == "1"
                ),
                "",
            )
        return ""

    async def _refuse_unused_source_nat(self) -> None:
        """Refuse a manual source NAT rule OPNsense would not use.

        In its automatic (default) and disabled source NAT modes OPNsense saves
        a manual rule, answers "saved", and neither loads nor lists it (seen on
        the lab's 26.7): FreeSDN reported success for a rule with no effect. An
        OPNsense that does not say its mode is not checked."""
        mode = await self.source_nat_mode()
        if mode and mode not in _SNAT_MANUAL_MODES:
            raise SourceNatModeError(
                f"This OPNsense's source NAT is {_SNAT_MODE_WORDS.get(mode, mode)}, and in that "
                "mode it saves a manual rule but never uses it. Nothing was written. Set the "
                "mode to Hybrid (or Manual) on the Source NAT page under Firewall > NAT in "
                "OPNsense first.",
                status_code=409,
            )

    async def _refuse_group_for_ipv6(
        self, rule: Mapping[str, Any], held: Mapping[str, Any] | None = None
    ) -> None:
        """Refuse a source NAT for IPv6 whose target is an interface group. OPNsense saves it, and
        when no interface of the group has an IPv6 address, it loads no change of its rules until
        the row is gone (lab 26.7). An edit that leaves target and version is not asked."""
        row = {**(held or {}), **rule}
        target, version = _picked(row.get("target")), _picked(row.get("ipprotocol"))
        if held is not None and (target, version) == (
            _picked(held.get("target")),
            _picked(held.get("ipprotocol")),
        ):
            return
        if (
            version == "inet6"
            and _may_be_a_group(target)
            and await self._names_a_network({"name": target})
        ):
            raise NotInEffectError(
                f"{target} is an interface group. Without an IPv6 address in the group, OPNsense "
                "would save this source NAT for IPv6 and then load no change of its rules. "
                "Nothing was written: take the address of an interface instead",
                status_code=409,
            )

    async def add_source_nat_rule(
        self, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        _refuse_what_pf_cannot_read("nat", rule, new=True)
        await self._refuse_group_for_ipv6(rule)
        await self._refuse_unused_source_nat()
        return await self.post("/api/firewall/source_nat/addRule", {"rule": rule}, force=force)

    async def update_source_nat_rule(
        self, uuid: str, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        target, version = _picked(rule.get("target")), _picked(rule.get("ipprotocol"))
        if version == "inet6" or _may_be_a_group(target):
            held = await self.get_source_nat_rule(uuid)
            if isinstance(held, dict) and isinstance(held.get("rule"), dict):
                await self._refuse_group_for_ipv6(rule, held["rule"])
        await self._refuse_unused_source_nat()
        return await self._set_existing(
            "/api/firewall/source_nat",
            "Rule",
            uuid,
            {"rule": rule},
            force=force,
            check=lambda held: _refuse_what_pf_cannot_read("nat", {**held, **rule}),
        )

    async def delete_source_nat_rule(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/firewall/source_nat/delRule/{uuid}", force=force)

    async def apply_source_nat_changes(
        self, *, force: bool = False, restore_to: ConfigRestorePoint | None = None
    ) -> dict[str, Any]:
        """Load source NAT: the same load as the filter rules, with the same way back.

        OPNsense's source NAT rules live in the Filter model with the filter
        rules (``Firewall/Filter.xml``: rules, snatrules, npt, onetoone), and
        every one of its apply actions runs the same ``filter reload``. A source
        NAT change can cut FreeSDN off like a rule change, so it loads through
        ``apply_firewall_changes``: up to 26.1 the rollback timer restores the
        Filter model of ``restore_to``, on 26.7 FreeSDN guards the load itself."""
        return await self.apply_firewall_changes(force=force, restore_to=restore_to)

    # ═══════════════════════════════════════════════════════════════════════
    # NAT — Port Forwards / Destination NAT (CRUD)
    # ═══════════════════════════════════════════════════════════════════════
    # OPNsense's DNatController answers under ``d_nat`` (its router turns the
    # class name into snake case); ``/api/firewall/dnat`` is a 404 on 26.7, so
    # every port-forward read and write failed. The model (``Firewall/DNat.xml``)
    # mounts config.xml's own ``<nat><rule>`` with its legacy names: ``disabled``,
    # ``descr``, ``target``, ``local-port``, nested ``source`` / ``destination``.

    async def get_port_forward_rules(self) -> dict[str, Any]:
        return await self.post(
            "/api/firewall/d_nat/searchRule",
            {"current": 1, "rowCount": 1000},
        )

    async def get_port_forward_rule(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/firewall/d_nat/getRule/{uuid}")

    async def add_port_forward_rule(
        self, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        _refuse_mixed_versions(rule)
        _refuse_what_pf_cannot_read("forward", rule, new=True)
        return await self.post("/api/firewall/d_nat/addRule", {"rule": rule}, force=force)

    async def update_port_forward_rule(
        self, uuid: str, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        def _still_loads(held: dict[str, Any]) -> None:
            merged = {**held, **rule}
            for side in ("source", "destination"):
                if isinstance(held.get(side), dict) and isinstance(rule.get(side), dict):
                    merged[side] = {**held[side], **rule[side]}
            _refuse_mixed_versions(merged)
            _refuse_what_pf_cannot_read("forward", merged)

        return await self._set_existing(
            "/api/firewall/d_nat",
            "Rule",
            uuid,
            {"rule": rule},
            force=force,
            check=_still_loads,
        )

    async def delete_port_forward_rule(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/firewall/d_nat/delRule/{uuid}", force=force)

    async def apply_port_forward_changes(
        self, *, force: bool = False, restore_to: ConfigRestorePoint | None = None
    ) -> dict[str, Any]:
        """Load port forwards with FreeSDN's own guard, on every version.

        The load is the same ``filter reload`` as the filter rules, and a port
        forward of the firewall's own port (WAN 443, say) takes FreeSDN's next
        connection elsewhere. Port forwards are not in the Filter model, so the
        rollback timer up to 26.1 would not put them back: FreeSDN restores the
        configuration history entry from before the change itself
        (``_apply_with_own_guard``) and does not load without one."""
        if restore_to is None:
            raise FirewallSavepointError(
                "FreeSDN loads port forwards only when it knows the configuration to put "
                "back if they cut it off from the firewall, and OPNsense listed no "
                "configuration history entry from before the change. The change is saved "
                "but not active; apply it in the OPNsense GUI."
            )
        return await self._apply_with_own_guard(
            restore_to, force=force, apply_path="/api/firewall/d_nat/apply"
        )

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP — Extended (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    # A static map goes to the server that hands out its address: a Kea
    # reservation or a Dnsmasq host (``dhcp26``). ISC DHCP (core up to 25.7, the
    # os-isc-dhcp plugin since 26.1) has no API for its static maps or settings:
    # its MVC API is leases and service control only, and the maps live in
    # config.xml behind the legacy services_dhcp_edit.php (OPNsense's source,
    # 23.7 to 26.1, read 2026-12-10). FreeSDN called /api/dhcpv4/settings/
    # *StaticMap first, which every OPNsense answers with 404.

    async def add_dhcp_static_mapping(
        self, mapping: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        fields = dhcp26.static_map_fields(mapping)
        if not (fields.get("ip") and fields.get("mac")):
            raise dhcp26.StaticMapFieldError(
                "A static map needs a MAC address and an IP address. Nothing was written."
            )
        server, subnet = await self._static_map_server_26(fields["ip"])
        if server == "kea":
            return await self.post(
                "/api/kea/dhcpv4/addReservation",
                {"reservation": dhcp26.kea_reservation(fields, subnet)},
                force=force,
            )
        return await self.post(
            "/api/dnsmasq/settings/addHost", {"host": dhcp26.dnsmasq_host(fields)}, force=force
        )

    async def update_dhcp_static_mapping(
        self, uuid: str, mapping: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        fields = dhcp26.static_map_fields(mapping)
        holder = await self._static_map_holder_26(uuid)
        subnet = None
        if fields.get("ip"):
            # A new address must still be handed out by the server holding the map.
            _, subnet = await self._static_map_server_26(fields["ip"], only=holder)
        if holder == "kea":
            return await self.post(
                f"/api/kea/dhcpv4/setReservation/{uuid}",
                {"reservation": dhcp26.kea_reservation(fields, subnet)},
                force=force,
            )
        return await self.post(
            f"/api/dnsmasq/settings/setHost/{uuid}",
            {"host": dhcp26.dnsmasq_host(fields)},
            force=force,
        )

    async def delete_dhcp_static_mapping(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        holder = await self._static_map_holder_26(uuid)
        if holder == "kea":
            return await self.post(f"/api/kea/dhcpv4/delReservation/{uuid}", force=force)
        return await self.post(f"/api/dnsmasq/settings/delHost/{uuid}", force=force)

    async def apply_dhcp_changes(self, *, force: bool = False) -> dict[str, Any]:
        """Load the DHCP servers FreeSDN writes to (Dnsmasq, Kea) that are on.

        This reloaded ISC's dhcpd wherever the box has it (its service API exists)
        and loaded Dnsmasq and Kea only after a 404, so on a box with ISC beside
        them a static map FreeSDN wrote was saved and not loaded. FreeSDN never
        writes to ISC (see ``add_dhcp_static_mapping``).
        """
        state = await self._dhcp_state_26(networks=False)
        loaded: dict[str, Any] = {}
        refused: list[tuple[str, OPNsenseAPIError]] = []
        # Each server is loaded whatever the other answered: the change may be the
        # other's (a refused Dnsmasq left Kea unloaded).
        for name, on, reload in (
            ("dnsmasq", state["dnsmasq_on"], self.reconfigure_dnsmasq),
            ("kea", state["kea_on"], self.apply_kea_changes),
        ):
            if not on:
                continue
            try:
                loaded[name] = await reload(force=force)
            except OPNsenseAPIError as exc:
                refused.append((name, exc))
        if len(refused) == 1:
            raise refused[0][1]
        if refused:
            # Each named: two refusals may read alike.
            raise OPNsenseAPIError("; ".join(f"{name}: {exc}" for name, exc in refused))
        return {"status": "ok", "reconfigured": loaded}

    async def _routed_or_none(self, method: str, path: str) -> Any:
        """The answer, or None where this OPNsense does not route ``path`` (404)."""
        try:
            if method == "GET":
                return await self.get(path)
            return await self.post(path, {"current": 1, "rowCount": -1})
        except OPNsenseAPIError as exc:
            if exc.status_code == 404:
                return None
            raise

    async def _dhcp_state_26(self, *, networks: bool = True) -> dict[str, Any]:
        """Which 26.x DHCP servers are on and, with ``networks``, the networks
        Dnsmasq hands out addresses in and Kea's subnets (search rows)."""
        dnsmasq = await self._routed_or_none("GET", "/api/dnsmasq/settings/get")
        kea = await self._routed_or_none("GET", "/api/kea/dhcpv4/get")
        dnsmasq_settings = dnsmasq.get("dnsmasq") if isinstance(dnsmasq, dict) else None
        kea_general = (kea.get("dhcpv4") or {}).get("general") if isinstance(kea, dict) else None
        state: dict[str, Any] = {
            "dnsmasq_on": isinstance(dnsmasq_settings, dict)
            and str(dnsmasq_settings.get("enable")) == "1",
            "kea_on": isinstance(kea_general, dict) and str(kea_general.get("enabled")) == "1",
            "dnsmasq_networks": [],
            "kea_subnets": [],
        }
        if networks and state["dnsmasq_on"]:
            ranges = await self._routed_or_none("POST", "/api/dnsmasq/settings/searchRange")
            interfaces = await self.get("/api/interfaces/overview/export")
            state["dnsmasq_networks"] = dhcp26.dnsmasq_networks(
                self._search_rows(ranges), interfaces if isinstance(interfaces, list) else []
            )
        if networks and state["kea_on"]:
            subnets = await self._routed_or_none("POST", "/api/kea/dhcpv4/searchSubnet")
            state["kea_subnets"] = self._search_rows(subnets)
        return state

    @staticmethod
    def _search_rows(reply: Any) -> list[dict[str, Any]]:
        rows = reply.get("rows") if isinstance(reply, dict) else None
        return [row for row in rows or [] if isinstance(row, dict)]

    async def _static_map_server_26(
        self, ip: str, *, only: str | None = None
    ) -> tuple[str, str | None]:
        """("kea", subnet uuid) or ("dnsmasq", None): the switched-on server that
        hands out ``ip`` (Kea first: a Kea subnet names its addresses exactly).
        ``only`` limits it to the server already holding the map. Raises
        :class:`DhcpNotServedError` when none does."""
        state = await self._dhcp_state_26()
        if only in (None, "kea") and state["kea_on"]:
            subnet = dhcp26.kea_subnet_for(ip, state["kea_subnets"])
            if subnet:
                return "kea", subnet
        if only in (None, "dnsmasq") and state["dnsmasq_on"]:
            if dhcp26.serves(ip, state["dnsmasq_networks"]):
                return "dnsmasq", None
        servers = {"kea": "Kea", "dnsmasq": "Dnsmasq"}
        which = servers[only] if only else "Dnsmasq or Kea"
        raise DhcpNotServedError(
            f"No DHCP server on this OPNsense ({which}) hands out addresses in the network "
            f"of {ip}, so it would save this static map and never use it. Nothing was "
            "written. Add a DHCP range for that network under Services > Dnsmasq DNS & DHCP "
            "(or a subnet under Services > Kea DHCP) in OPNsense first.",
            status_code=409,
        )

    async def _static_map_holder_26(self, uuid: str) -> str:
        """Which 26.x server holds the static map ``uuid``: "dnsmasq" or "kea"
        (each answers its own get with the record, an unknown id with [])."""
        for server, path in (
            ("dnsmasq", f"/api/dnsmasq/settings/getHost/{uuid}"),
            ("kea", f"/api/kea/dhcpv4/getReservation/{uuid}"),
        ):
            record = await self._routed_or_none("GET", path)
            if isinstance(record, dict) and record:
                return server
        raise StaticMapNotFoundError(
            f"No Dnsmasq host or Kea reservation on this OPNsense has the id {uuid}. "
            "Nothing was written.",
            status_code=404,
        )

    # ═══════════════════════════════════════════════════════════════════════
    # DNS — Extended (domain overrides, update)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dns_override(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/unbound/settings/getHostOverride/{uuid}")

    async def update_dns_override(
        self, uuid: str, override: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        """Change a host override. An MX or TXT record stays what it is: an edit that
        would make it an address record is refused (E531)."""

        def _same_kind(held: dict[str, Any]) -> None:
            now = host_record_type(held.get("rr"))
            if override.get("rr") in _ADDRESS_RECORDS and now not in _ADDRESS_RECORDS:
                raise NotInEffectError(
                    f"This host override is a {now} record. FreeSDN edits address records "
                    "(A and AAAA) only, and this edit would have made it one, so nothing was "
                    "changed. Edit it in OPNsense (Services > Unbound DNS > Overrides).",
                    status_code=409,
                )

        return await self._set_existing(
            "/api/unbound/settings",
            "HostOverride",
            uuid,
            {"host": override},
            force=force,
            check=_same_kind,
        )

    # Domain overrides are Unbound's Query Forwarding entries (the ``dot`` model,
    # ``type`` "forward") in current OPNsense (moved in 23.x). The old ``*DomainOverride`` actions
    # answer an empty body on 26.7 (lab, 2026-12-06): the list read empty and every
    # write said done with nothing written.

    async def get_dns_domain_overrides(self) -> dict[str, Any]:
        return await self.post(
            "/api/unbound/settings/searchForward",
            {"current": 1, "rowCount": 1000},
        )

    async def add_dns_domain_override(
        self, override: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post(
            "/api/unbound/settings/addForward",
            {"dot": {**override, "type": "forward"}},
            force=force,
        )

    async def update_dns_domain_override(
        self, uuid: str, override: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self._set_existing(
            "/api/unbound/settings",
            "Forward",
            uuid,
            {"dot": {**override, "type": "forward"}},
            force=force,
        )

    async def delete_dns_domain_override(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/unbound/settings/delForward/{uuid}", force=force)

    async def get_unbound_status(self) -> dict[str, Any]:
        return await self.get("/api/unbound/service/status")

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — WireGuard (CRUD)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_wireguard_server(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/wireguard/server/getServer/{uuid}")

    async def wireguard_enabled(self) -> bool | None:
        """Whether WireGuard is switched on (Enable WireGuard, on the Instances
        page under VPN > WireGuard). None if this OPNsense does not say: no
        settings endpoint (404) or no ``enabled`` value in the reply."""
        try:
            reply = await self.get_wireguard_status()
        except OPNsenseAPIError as exc:
            if exc.status_code == 404:
                return None
            raise
        general = reply.get("general") if isinstance(reply, dict) else None
        enabled = general.get("enabled") if isinstance(general, dict) else None
        if enabled is None or str(enabled) == "":
            return None
        return str(enabled) == "1"

    async def refuse_wireguard_off(self) -> None:
        """Refuse a WireGuard server or peer write while WireGuard is off.

        With WireGuard switched off OPNsense saves the instance or peer, answers
        "saved", and brings nothing up (seen on the lab's 26.7: no wg interface
        until the switch was on): FreeSDN reported success for a tunnel that
        never ran. Deletes stay allowed; an OPNsense that does not say is not
        checked."""
        if await self.wireguard_enabled() is False:
            raise WireGuardOffError(
                "WireGuard is switched off on this OPNsense, so it would save this and "
                "never bring the tunnel up. Nothing was written. Tick Enable WireGuard on "
                "the Instances page under VPN > WireGuard in OPNsense and apply first.",
                status_code=409,
            )

    async def add_wireguard_server(
        self, server: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        await self.refuse_wireguard_off()
        return _created(
            "WireGuard server",
            await self.post("/api/wireguard/server/addServer", {"server": server}, force=force),
        )

    async def update_wireguard_server(
        self, uuid: str, server: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        await self.refuse_wireguard_off()
        return await self._set_existing(
            "/api/wireguard/server",
            "Server",
            uuid,
            {"server": server},
            force=force,
        )

    async def delete_wireguard_server(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return _deleted(
            "a WireGuard instance",
            await self.post(f"/api/wireguard/server/delServer/{uuid}", force=force),
        )

    async def get_wireguard_peer(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/wireguard/client/getClient/{uuid}")

    async def add_wireguard_peer(
        self, peer: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        await self.refuse_wireguard_off()
        return _created(
            "WireGuard peer",
            await self.post("/api/wireguard/client/addClient", {"client": peer}, force=force),
        )

    async def update_wireguard_peer(
        self, uuid: str, peer: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        """Change a peer; it stays on its servers unless ``peer`` names others in ``servers``.

        OPNsense takes a peer off every server that its change does not name
        (``ClientController::setClientAction``, lab 26.7). FreeSDN sends the changed fields
        only, so an edit of an address or the keepalive ended the tunnel and was reported as
        done.
        """
        await self.refuse_wireguard_off()
        changes = dict(peer)

        def keep_its_servers(held: dict[str, Any]) -> None:
            if "servers" not in changes and "servers" in held:
                changes["servers"] = ",".join(_chosen(held["servers"]))

        return await self._set_existing(
            "/api/wireguard/client",
            "Client",
            uuid,
            {"client": changes},
            force=force,
            check=keep_its_servers,
        )

    async def delete_wireguard_peer(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return _deleted(
            "a WireGuard peer",
            await self.post(f"/api/wireguard/client/delClient/{uuid}", force=force),
        )

    async def apply_wireguard_changes(self, *, force: bool = False) -> dict[str, Any]:
        """OPNsense follows this with a full reload of its rules and aliases when an instance
        came up or the routes of one changed (26.7, ``wg-service-control.php``): with
        everything that is saved, and with no guard (E1033)."""
        self.look_due = _LOADS_WHEN_STARTED["wireguard"]
        return _applied(
            "WireGuard", await self.post("/api/wireguard/service/reconfigure", force=force)
        )

    async def get_first(self, *paths: str) -> Any:
        """GET the first of ``paths`` this OPNsense has: a 404 ("Endpoint not
        found", the path is not routed on this version) tries the next one."""
        for path in paths[:-1]:
            try:
                return await self.get(path)
            except OPNsenseAPIError as exc:
                if exc.status_code != 404:
                    raise
        return await self.get(paths[-1])

    async def post_first(self, payload: dict[str, Any], *paths: str) -> Any:
        """``get_first`` for read-only POST searches."""
        for path in paths[:-1]:
            try:
                return await self.post(path, payload)
            except OPNsenseAPIError as exc:
                if exc.status_code != 404:
                    raise
        return await self.post(paths[-1], payload)

    async def get_wireguard_handshakes(self) -> dict[str, Any]:
        # 26.x: service/show lists interfaces and peers with their handshakes;
        # service/showhandshake is the older text dump.
        return await self.get_first(
            "/api/wireguard/service/show", "/api/wireguard/service/showhandshake"
        )

    async def get_wireguard_config(self) -> dict[str, Any]:
        return await self.get("/api/wireguard/service/showconf")

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — OpenVPN (CRUD + status)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_openvpn_instance(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/openvpn/instances/get/{uuid}")

    async def add_openvpn_instance(
        self, instance: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        # An EMPTY vpnid makes OPNsense pick the first free one (its VPNIdField, legacy
        # servers' ids reserved); a body without it is refused ("A value is required",
        # lab 26.7). Here, so the staged create and a tunnel's push send it too (E218).
        return _created(
            "OpenVPN instance",
            await self.post(
                "/api/openvpn/instances/add",
                {"instance": {"vpnid": "", **instance}},
                force=force,
            ),
        )

    async def update_openvpn_instance(
        self, uuid: str, instance: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self._set_existing(
            "/api/openvpn/instances",
            "",
            uuid,
            {"instance": instance},
            force=force,
        )

    async def delete_openvpn_instance(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return _deleted(
            "an OpenVPN instance",
            await self.post(f"/api/openvpn/instances/del/{uuid}", force=force),
        )

    async def apply_openvpn_changes(self, *, force: bool = False) -> dict[str, Any]:
        """A server or client that comes up makes OPNsense load every saved rule
        (``ovpn-linkup``, ``rc.newwanip``), as with a change to WireGuard."""
        self.look_due = "an OpenVPN change"
        return _applied("OpenVPN", await self.post("/api/openvpn/service/reconfigure", force=force))

    async def get_openvpn_sessions(self) -> dict[str, Any]:
        return await self.get("/api/openvpn/service/searchSessions")

    async def kill_openvpn_session(
        self, server_id: str, session_id: str, *, force: bool = False
    ) -> dict[str, Any]:
        """End one client's session on server (or instance) ``server_id``;
        ``session_id`` is the client's address and port, or its common name.

        ``killSession`` reads both from the body (OPNsense 21.7 to 26.7). FreeSDN
        put the session in the path with no body: OPNsense answered
        ``{"status": "invalid"}``, ended nothing, and FreeSDN said "killed" (lab
        26.7). The answer is ``killed``, or ``not_found`` / ``server_not_found``."""
        result = await self.post(
            "/api/openvpn/service/killSession",
            {"server_id": server_id, "session_id": session_id},
            force=force,
        )
        status = str(result.get("status") if isinstance(result, dict) else result).strip()
        if status in ("not_found", "server_not_found"):
            raise OPNsenseNotFoundError(
                f"OPNsense has no OpenVPN session {session_id} on server {server_id} "
                "(it may have ended already), so nothing was ended."
            )
        if status != "killed":
            raise NotAppliedError(f"OPNsense did not end the OpenVPN session: {status[:200]}")
        return result

    # ═══════════════════════════════════════════════════════════════════════
    # VPN — IPsec
    # ═══════════════════════════════════════════════════════════════════════

    async def get_ipsec_tunnels(self) -> dict[str, Any]:
        return await self.post(
            "/api/ipsec/tunnel/searchPhase1",
            {"current": 1, "rowCount": 1000},
        )

    async def get_ipsec_phase2(self) -> dict[str, Any]:
        return await self.post(
            "/api/ipsec/tunnel/searchPhase2",
            {"current": 1, "rowCount": 1000},
        )

    async def get_ipsec_status(self) -> dict[str, Any]:
        return await self.get("/api/ipsec/sad/search")

    async def get_ipsec_spd(self) -> dict[str, Any]:
        return await self.get("/api/ipsec/spd/search")

    async def get_ipsec_sa(self) -> dict[str, Any]:
        return await self.get("/api/ipsec/leases/pool")

    async def get_ipsec_connections(self) -> dict[str, Any]:
        return await self.get("/api/ipsec/connections/searchConnection")

    async def get_ipsec_children(self) -> dict[str, Any]:
        return await self.get("/api/ipsec/connections/searchChild")

    async def get_ipsec_sessions(self) -> dict[str, Any]:
        return await self.get("/api/ipsec/sessions/searchPhase1")

    async def get_ipsec_child_sessions(self, connection: str) -> dict[str, Any]:
        return await self.post("/api/ipsec/sessions/searchPhase2", {"id": connection})

    async def _ipsec_session(self, tunnel: str, *, force: bool) -> None:
        """Refuse a connect or disconnect of a tunnel the box has not loaded.

        OPNsense answers ``{"result": "ok"}`` to a connect of any name (lab 26.7,
        2026-12-05: an all-zero uuid), so a tunnel the box does not have was
        reported as connecting. The read-only gate refuses first, before the box
        is contacted."""
        _refuse_if_read_only("POST", force=force)
        raw = await self.get_ipsec_sessions()
        rows = raw.get("rows") if isinstance(raw, dict) else None
        if not isinstance(rows, list):
            raise OPNsenseAPIError(
                "OPNsense returned an invalid IPsec session list", status_code=502
            )
        if not any(isinstance(row, dict) and tunnel == row.get("name") for row in rows):
            raise OPNsenseNotFoundError(
                f"OPNsense has no IPsec tunnel {tunnel!r} loaded (enabled, with IPsec "
                "switched on), so nothing was done."
            )

    async def connect_ipsec_tunnel(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        await self._ipsec_session(uuid, force=force)
        return await self.post(f"/api/ipsec/sessions/connect/{uuid}", force=force)

    async def disconnect_ipsec_tunnel(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        await self._ipsec_session(uuid, force=force)
        return await self.post(f"/api/ipsec/sessions/disconnect/{uuid}", force=force)

    async def apply_ipsec_changes(self, *, force: bool = False) -> dict[str, Any]:
        # Only an ok says it loaded (the lab's 26.7 answered {"status": "ok"},
        # read 2026-12-15); any other answer was taken as applied.
        # A policy that takes FreeSDN's own traffic in ends its
        # connection, and nothing looked whether it still gets in (E1375).
        self.look_due = "an IPsec change"
        return _applied("IPsec", await self.post("/api/ipsec/service/reconfigure", force=force))

    # ═══════════════════════════════════════════════════════════════════════
    # Routing — Static Routes (CRUD) + Kernel Table
    # ═══════════════════════════════════════════════════════════════════════

    async def get_static_routes(self) -> dict[str, Any]:
        return await self.post(
            "/api/routes/routes/searchroute",
            {"current": 1, "rowCount": 1000},
        )

    async def get_static_route(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/routes/routes/getroute/{uuid}")

    async def _by_gateway_name(self, route: dict[str, Any], *, force: bool) -> dict[str, Any]:
        """``route`` with the name of the gateway whose address it was given: OPNsense takes
        only names there (E1052). A route by name, or without a gateway, stays as it is. So
        does one where OPNsense does not list its gateways: it then says itself what it
        takes."""
        if (address := as_address(route.get("gateway"))) is None:
            return route
        _refuse_if_read_only("POST", force=force)
        try:
            listed = await self.get_gateway_inventory()
        except OPNsenseAPIError as exc:
            logger.info("OPNsense: its gateways could not be read (%s)", exc.status_code)
            return route
        gateways = {
            str(row["name"]): row.get("gateway")
            for row in (listed.get("rows") or [] if isinstance(listed, dict) else [])
            if row.get("name")
            and row.get("ipprotocol") in (family_of(address), "", None)
            and str(row.get("disabled")).lower() not in ("1", "true")
        }
        if any(as_address(has) is None for has in gateways.values()):
            # One by DHCP: its address of the moment is in its status.
            with contextlib.suppress(OPNsenseAPIError):
                status = await self.get_gateway_status()
                for item in (status.get("items") or []) if isinstance(status, dict) else []:
                    name = str(item.get("name"))
                    if name in gateways and as_address(gateways[name]) is None:
                        gateways[name] = item.get("address")
        if (name := named_by_address(address, gateways)) is None:
            raise NoSuchGatewayError(why_not_named(address, gateways))
        return {**route, "gateway": name}

    async def add_static_route(
        self, route: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        route = await self._by_gateway_name(route, force=force)
        return await self.post("/api/routes/routes/addroute", {"route": route}, force=force)

    async def update_static_route(
        self, uuid: str, route: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        route = await self._by_gateway_name(route, force=force)
        return await self._set_existing(
            "/api/routes/routes",
            "route",
            uuid,
            {"route": route},
            force=force,
        )

    async def delete_static_route(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/routes/routes/delroute/{uuid}", force=force)

    async def apply_route_changes(self, *, force: bool = False) -> dict[str, Any]:
        # Only an ok says it loaded (lab 26.7 answers {"status": "ok"}); any other
        # answer was taken as applied.
        return _applied(
            "the routes", await self.post("/api/routes/routes/reconfigure", force=force)
        )

    async def get_routing_table(self) -> dict[str, Any]:
        return await self._get_by_right(
            "/api/diagnostics/interface/get_routes", "/api/diagnostics/interface/getRoutes"
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Interfaces — extended
    # ═══════════════════════════════════════════════════════════════════════

    async def get_ndp_table(self) -> dict[str, Any]:
        return await self._get_by_right(
            "/api/diagnostics/interface/get_ndp", "/api/diagnostics/interface/getNdp"
        )

    async def flush_arp(self, *, force: bool = False) -> dict[str, Any]:
        """Empty the ARP cache. OPNsense answers configd's text, one line per
        entry (``10.250.0.1 (10.250.0.1) deleted`` on the lab's 26.7), not JSON:
        read as JSON, a flush that worked was a connection error."""
        result = await self.post(
            "/api/diagnostics/interface/flushArp", force=force, text_reply=True
        )
        text = str(result.get("response", "")) if isinstance(result, dict) else ""
        deleted = [
            line.split()[0] for line in text.splitlines() if line.strip().endswith(" deleted")
        ]
        return {"deleted": deleted}

    async def get_vip_status(self) -> dict[str, Any]:
        """Virtual IPs (CARP, alias, etc.)."""
        return await self.get("/api/diagnostics/interface/get_vip_status")

    # ═══════════════════════════════════════════════════════════════════════
    # IDS/IPS — Suricata
    # ═══════════════════════════════════════════════════════════════════════

    async def get_ids_settings(self) -> dict[str, Any]:
        return await self.get("/api/ids/settings/get")

    async def update_ids_settings(
        self, settings: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post("/api/ids/settings/set", settings, force=force)

    async def get_ids_rules(
        self, *, page: int | None = None, page_size: int = 100, search: str = ""
    ) -> dict[str, Any]:
        """The installed IDS rules, as :meth:`get_firewall_rules` (E541). With ``page``
        that page of them alone, as OPNsense numbers them (from 1)."""
        path = "/api/ids/settings/searchInstalledRules"
        if page is None:
            return await self._search_listed(path, key="sid")
        return await self.post(
            path, {"current": page, "rowCount": page_size, "searchPhrase": search}
        )

    async def toggle_ids_rule(
        self, sid: str, enabled: bool | None = None, *, force: bool = False
    ) -> dict[str, Any]:
        # toggleRule/{sids}/{enabled}: with no state OPNsense flips the rule.
        suffix = "" if enabled is None else f"/{1 if enabled else 0}"
        result = await self.post(f"/api/ids/settings/toggleRule/{sid}{suffix}", force=force)
        if not result:
            # A SID no installed rule has: OPNsense changes nothing and answers
            # an empty list (the lab's 26.7), which passed as a changed rule. That
            # answer is its refusal: counted as a write it took, the change was kept as
            # one whose outcome is unknown (E1724). An answer that is no list stays one.
            if isinstance(result, list):
                answered_as_refused()
            raise OPNsenseNotFoundError(
                f"OPNsense has no installed IDS rule with SID {sid}, so nothing was changed."
            )
        return result

    async def get_ids_rule(self, sid: str) -> dict[str, Any]:
        """One installed rule by its signature id (``classtype``, ``msg``...), ``{}`` when
        none has it (OPNsense answers an empty list)."""
        rule = await self.get(f"/api/ids/settings/getRuleInfo/{sid}")
        return rule if isinstance(rule, dict) else {}

    async def get_ids_alerts(self, limit: int = 500) -> dict[str, Any]:
        return await self.post(
            "/api/ids/service/queryAlerts",
            {"current": 1, "rowCount": limit},
        )

    async def get_ids_alert_logs(self) -> list[dict[str, Any]]:
        """Suricata's alert logs: ``eve.json`` (the current one, listed even when
        empty) and the rotated ``eve.json.N`` that hold anything."""
        result = await self.get("/api/ids/service/getAlertLogs")
        return [row for row in result if isinstance(row, dict)] if isinstance(result, list) else []

    async def drop_ids_alert_log(
        self, filename: str = "eve.json", *, force: bool = False
    ) -> dict[str, Any]:
        """Empty Suricata's current alert log (``eve.json``) or delete a rotated one.

        ``dropAlertLog`` needs the file's name (without one it answers "failed" and
        does nothing) and answers "ok" whether or not the file exists, so the log
        is looked up first: ``dropped`` says whether there was one to clear."""
        name = filename.strip()
        if not _IDS_ALERT_LOG.fullmatch(name):
            raise ValueError("IDS alert log must be eve.json or eve.json.<number>")
        if name not in {str(row.get("filename")) for row in await self.get_ids_alert_logs()}:
            return {"status": "ok", "dropped": False, "filename": name}
        result = await self.post("/api/ids/service/dropAlertLog", {"filename": name}, force=force)
        status = result.get("status") if isinstance(result, dict) else None
        if str(status).strip().lower() != "ok":
            raise NotAppliedError(f"OPNsense did not clear the IDS alert log {name}: {status}")
        return {"status": "ok", "dropped": True, "filename": name}

    async def apply_ids_changes(self, *, force: bool = False) -> dict[str, Any]:
        """Apply the saved IDS settings (``reconfigure``): its ``status`` is "OK",
        or why not ("error installing ids rules (...)"), which passed as applied."""
        return await self._ids_service_post(
            "/api/ids/service/reconfigure",
            "OPNsense saved the IDS settings but could not apply them",
            force=force,
        )

    async def reload_ids_rules(self, *, force: bool = False) -> dict[str, Any]:
        """Install and load the rules as configured; ``status`` is configd's
        answer ("OK" with trailing newlines on the lab's 26.7)."""
        return await self._ids_service_post(
            "/api/ids/service/reloadRules",
            "OPNsense changed the IDS rules but could not reload them",
            force=force,
        )

    async def _ids_service_post(self, path: str, what: str, *, force: bool) -> dict[str, Any]:
        """An IDS service call whose answer says whether it applied: an answer refused
        in the request ({"status": "failed"}) says so with what too.
        """
        try:
            result = await self.post(path, force=force)
        except NotAppliedError as exc:
            if exc.status_code == 200:
                raise NotAppliedError(f"{what}: failed", status_code=200) from exc
            raise
        _ids_status_ok(result, what)
        return result

    async def get_ids_status(self) -> dict[str, Any]:
        return await self.get("/api/ids/service/status")

    async def start_ids(self, *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/ids/service/start", force=force)

    async def stop_ids(self, *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/ids/service/stop", force=force)

    async def restart_ids(self, *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/ids/service/restart", force=force)

    async def update_ids_rules_download(self, *, force: bool = False) -> dict[str, Any]:
        """Download the enabled rulesets and install them. Lab 26.7: OPNsense waits for
        the download; ``status`` is "OK" (with newlines) or "template error". Its configd
        action ignores errors (``errors:no``), so "OK" does not prove a download: the
        rulesets' own dates (``list_ids_rulesets``) do."""
        result = await self.post("/api/ids/service/updateRules", force=force)
        _ids_status_ok(result, "OPNsense could not update the IDS rules")
        return result

    async def list_ids_rulesets(self) -> list[dict[str, Any]]:
        """The rulesets OPNsense offers: ``filename``, ``description``, ``enabled``
        ("1"/"0") and ``modified_local`` (when its file was last downloaded, or None)."""
        raw = await self.post("/api/ids/settings/listRulesets", {"current": 1, "rowCount": -1})
        rows = raw.get("rows") if isinstance(raw, dict) else None
        return [r for r in rows or [] if isinstance(r, dict)]

    # ═══════════════════════════════════════════════════════════════════════
    # Traffic Shaper (ipfw pipes / queues / rules)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_shaper_pipes(self) -> dict[str, Any]:
        return await self.post(
            "/api/trafficshaper/settings/searchPipes",
            {"current": 1, "rowCount": 1000},
        )

    async def add_shaper_pipe(self, pipe: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/trafficshaper/settings/addPipe", {"pipe": pipe}, force=force)

    async def update_shaper_pipe(
        self, uuid: str, pipe: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self._set_existing(
            "/api/trafficshaper/settings",
            "Pipe",
            uuid,
            {"pipe": pipe},
            force=force,
        )

    async def delete_shaper_pipe(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/trafficshaper/settings/delPipe/{uuid}", force=force)

    async def get_shaper_queues(self) -> dict[str, Any]:
        return await self.post(
            "/api/trafficshaper/settings/searchQueues",
            {"current": 1, "rowCount": 1000},
        )

    async def add_shaper_queue(
        self, queue: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post(
            "/api/trafficshaper/settings/addQueue",
            {"queue": queue},
            force=force,
        )

    async def update_shaper_queue(
        self, uuid: str, queue: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self._set_existing(
            "/api/trafficshaper/settings",
            "Queue",
            uuid,
            {"queue": queue},
            force=force,
        )

    async def delete_shaper_queue(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/trafficshaper/settings/delQueue/{uuid}", force=force)

    async def get_shaper_rules(self) -> dict[str, Any]:
        return await self.post(
            "/api/trafficshaper/settings/searchRules",
            {"current": 1, "rowCount": 1000},
        )

    async def add_shaper_rule(self, rule: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        return await self.post(
            "/api/trafficshaper/settings/addRule",
            {"rule": rule},
            force=force,
        )

    async def update_shaper_rule(
        self, uuid: str, rule: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self._set_existing(
            "/api/trafficshaper/settings",
            "Rule",
            uuid,
            {"rule": rule},
            force=force,
        )

    async def delete_shaper_rule(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/trafficshaper/settings/delRule/{uuid}", force=force)

    async def apply_shaper_changes(
        self, *, force: bool = False, restore_to: ConfigRestorePoint | None = None
    ) -> dict[str, Any]:
        """Load the traffic shaper with FreeSDN's own guard, on every version.

        A pipe on traffic that includes FreeSDN's own connections can slow them
        until the firewall no longer answers in time (at 1 Kbit/s a TLS handshake
        takes tens of seconds), and OPNsense has no rollback timer for the shaper
        on any version. The load (template, ``shaper reload``, ``ipfw reload``; pf
        is not touched) goes through ``_apply_with_own_guard``: a NEW connection
        must still get an answer, otherwise the configuration from before the
        change is put back over the connection that is still open and the shaper
        reloaded. FreeSDN does not load without a configuration to put back."""
        if restore_to is None:
            raise FirewallSavepointError(
                "FreeSDN loads traffic shaper changes only when it knows the configuration "
                "to put back if they cut it off from the firewall, and OPNsense listed no "
                "configuration history entry from before the change. The change is saved "
                "but not active; apply it in the OPNsense GUI."
            )
        return await self._apply_with_own_guard(
            restore_to, force=force, apply_path=_SHAPER_LOAD.reload_path, load=_SHAPER_LOAD
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics — extended
    # ═══════════════════════════════════════════════════════════════════════

    async def dns_lookup(self, hostname: str) -> dict[str, Any]:
        """Look ``hostname`` up from the firewall (see ``diagnostic_reads``).

        An address is a reverse lookup, ``GET diagnostics/dns/reverse_lookup`` with
        ``?address=`` (as a path segment, as this sent it before, 26.7 answers an
        empty body). A name is a forward lookup through ``dns_diagnostics/set``, an
        in-memory model that writes no configuration.
        """
        try:
            ipaddress.ip_address(hostname)
        except ValueError:
            return await self.post(
                "/api/diagnostics/dns_diagnostics/set",
                {"dns": {"settings": {"hostname": hostname, "server": ""}}},
            )
        return await self.get("/api/diagnostics/dns/reverse_lookup", params={"address": hostname})

    async def ping(self, host: str, count: int = 3, *, force: bool = False) -> dict[str, Any]:
        """Ping ``host`` from the firewall, ``count`` echo requests (one a second).

        26.x runs a ping as a job: ``ping/set`` makes it, ``start`` runs it until it is
        stopped, ``searchJobs`` shows what it sent and got back. The old
        ``diagnostics/interface/ping`` answers 404 (lab, 26.7, 2026-12-06), so FreeSDN's
        ping never worked there. The job is stopped and removed once ``count`` were
        sent, it failed (``last_error``, e.g. an unknown host) or ``count + 5`` seconds
        passed; its row is returned (``send``, ``received``, ``loss`` as "0.0%",
        ``min``, ``avg``, ``max``, ``std-dev`` in ms, ``last_error``)."""
        settings = {"hostname": host, "fam": "ip6" if ":" in host else "ip"}
        made = await self.post(
            "/api/diagnostics/ping/set",
            {"ping": {"settings": {**settings, "description": "FreeSDN ping"}}},
            force=force,
        )
        job = made.get("uuid") if isinstance(made, dict) else None
        if not isinstance(job, str) or not _PING_JOB_POST.fullmatch(
            f"/api/diagnostics/ping/start/{job}"
        ):
            raise OPNsenseAPIError("OPNsense did not make the ping job", status_code=502)
        row: dict[str, Any] = {}
        try:
            await self.post(f"/api/diagnostics/ping/start/{job}", force=force)
            deadline = time.monotonic() + count + 5
            while True:
                await asyncio.sleep(1)
                jobs = await self.get("/api/diagnostics/ping/searchJobs")
                row = next((r for r in self._search_rows(jobs) if r.get("id") == job), {})
                sent = row.get("send")
                if (
                    (isinstance(sent, int) and sent >= count)
                    or row.get("last_error")
                    or time.monotonic() >= deadline
                ):
                    break
        finally:
            for verb in ("stop", "remove"):
                try:
                    await self.post(f"/api/diagnostics/ping/{verb}/{job}", force=force)
                except Exception as exc:  # the answer is already in hand
                    logger.warning("OPNsense %s: ping job %s failed: %s", self.host, verb, exc)
        return row

    async def traceroute(self, host: str, *, force: bool = False) -> dict[str, Any]:
        """Trace the route to ``host`` from the firewall (ICMP).

        26.x answers at once: ``{"result": "ok", "response": {"rows": [{"ttl",
        "address", "host", "AS", "probes"}], "notice": "traceroute to ..."}}``; an
        unknown host is no rows and the error as the notice. About 20 s when the host
        does not answer. The old ``diagnostics/interface/traceroute`` answers 404."""
        settings = {
            "hostname": host,
            "ipproto": "inet6" if ":" in host else "inet",
            "protocol": "icmp",
        }
        return await self.post(
            "/api/diagnostics/traceroute/set", {"traceroute": {"settings": settings}}, force=force
        )

    async def get_connections(self, limit: int = 1000) -> dict[str, Any]:
        """The state table: ``POST diagnostics/firewall/query_states``, a paged search
        (``rows``, ``total``). ``pf_states`` answers only the table's size."""
        return await self.post(
            "/api/diagnostics/firewall/query_states", {"current": 1, "rowCount": limit}
        )

    async def get_pf_info(self) -> dict[str, Any]:
        """PF state table counters and limits: ``{"info": ..., "memory": ...}``.

        ``pf_info`` is gone (not routed on 26.1 or 26.7); ``pf_statistics`` takes
        the section to show and answers ``[]`` without one.
        """
        info = await self.get("/api/diagnostics/firewall/pf_statistics/info")
        memory = await self.get("/api/diagnostics/firewall/pf_statistics/memory")
        return {"info": info, "memory": memory}

    async def get_pf_statistics(self) -> dict[str, Any]:
        return await self.get("/api/diagnostics/firewall/pf_statistics/info")

    async def get_memory_stats(self) -> dict[str, Any]:
        return await self.get("/api/diagnostics/system/memory")

    async def get_cpu_stats(self) -> dict[str, Any]:
        return await self.get("/api/diagnostics/cpu_usage/getCPUType")

    async def get_disk_usage(self) -> dict[str, Any]:
        return await self._get_by_right(
            "/api/diagnostics/system/system_disk", "/api/diagnostics/system/systemDisk"
        )

    async def get_temperature(self) -> dict[str, Any]:
        return await self._get_by_right(
            "/api/diagnostics/system/system_temperature",
            "/api/diagnostics/system/systemTemperature",
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Cron (scheduled tasks)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_cron_jobs(self) -> dict[str, Any]:
        return await self.post(
            "/api/cron/settings/searchJobs",
            {"current": 1, "rowCount": 1000},
        )

    async def get_cron_job(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/cron/settings/getJob/{uuid}")

    async def add_cron_job(self, job: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        return await self.post("/api/cron/settings/addJob", {"job": job}, force=force)

    async def update_cron_job(
        self, uuid: str, job: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        """Change a job. Its command and parameters always go with it: OPNsense compares
        them with those of a job a plugin made, and refuses an edit without them."""
        changes = dict(job)

        def keep_its_command(held: dict[str, Any]) -> None:
            if "command" not in changes and (command := ",".join(_chosen(held.get("command", [])))):
                changes["command"] = command
            if "parameters" not in changes and "parameters" in held:
                changes["parameters"] = str(held["parameters"] or "")

        return await self._set_existing(
            "/api/cron/settings",
            "Job",
            uuid,
            {"job": changes},
            force=force,
            check=keep_its_command,
        )

    async def delete_cron_job(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/cron/settings/delJob/{uuid}", force=force)

    async def apply_cron_changes(self, *, force: bool = False) -> dict[str, Any]:
        # Only an ok says it loaded (lab 26.7 answers {"status": "ok"}); any other
        # answer was taken as applied.
        return _applied("cron", await self.post("/api/cron/service/reconfigure", force=force))

    # ═══════════════════════════════════════════════════════════════════════
    # VLAN Interface CRUD
    # ═══════════════════════════════════════════════════════════════════════

    async def get_vlan_items(self) -> dict[str, Any]:
        """List all VLAN sub-interfaces."""
        return await self.post(
            "/api/interfaces/vlan_settings/searchItem",
            {"current": 1, "rowCount": -1},
        )

    async def get_vlan_item(self, uuid: str) -> dict[str, Any]:
        return await self.get(f"/api/interfaces/vlan_settings/getItem/{uuid}")

    async def add_vlan_item(self, vlan: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        return await self.post(
            "/api/interfaces/vlan_settings/addItem",
            {"vlan": vlan},
            force=force,
        )

    async def update_vlan_item(
        self, uuid: str, vlan: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        """Change a VLAN. Its interface and tag always go with it: OPNsense names the
        device from those two in the request, so without them a VLAN with an older name
        (``vtnet0_vlan20``) or one on another VLAN got a new device, or was refused."""
        changes = dict(vlan)

        def keep_its_device(held: dict[str, Any]) -> None:
            if "if" not in changes and (parent := ",".join(_chosen(held.get("if", [])))):
                changes["if"] = parent
            if "tag" not in changes and held.get("tag"):
                changes["tag"] = str(held["tag"])

        return await self._set_existing(
            "/api/interfaces/vlan_settings",
            "Item",
            uuid,
            {"vlan": changes},
            force=force,
            check=keep_its_device,
        )

    async def delete_vlan_item(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        return await self.post(f"/api/interfaces/vlan_settings/delItem/{uuid}", force=force)

    async def apply_vlan_changes(self, *, force: bool = False) -> dict[str, Any]:
        # Only an ok says it loaded (lab 26.7 answers {"status": "ok"}); any other
        # answer was taken as applied.
        return _applied(
            "the VLANs", await self.post("/api/interfaces/vlan_settings/reconfigure", force=force)
        )

    async def aliases_in_entry(self, backup_id: str) -> list[dict[str, Any]]:
        """The aliases one configuration history entry holds, as ``get_aliases`` lists the saved
        ones, but for what only runs (how many entries were loaded)."""
        return [
            {
                "uuid": alias.get("uuid"),
                **{
                    key: alias.findtext(key) or "" for key in ("name", "type", "enabled", "content")
                },
            }
            for alias in (await self._entry(backup_id)).findall(
                "./OPNsense/Firewall/Alias/aliases/alias"
            )
        ]

    async def assigned_devices(self, backup_id: str) -> set[str]:
        """The devices the enabled interfaces of one configuration history entry are on. The
        list of the interfaces lacks one whose device is not there now, as that of an OpenVPN
        instance that is switched off (26.7, lab)."""
        interfaces = (await self._entry(backup_id)).findall("./interfaces/*")
        return {one.findtext("if") or "" for one in interfaces if one.find("enable") is not None}

    async def _entry(self, backup_id: str) -> Any:
        document = await self.download_backup(backup_id)
        return parse_untrusted_xml(document["config_xml"], max_bytes=16 * 1024 * 1024)

    # ═══════════════════════════════════════════════════════════════════════
    # Interface Assignment
    # ═══════════════════════════════════════════════════════════════════════

    async def get_interface_list(self) -> dict[str, Any]:
        """Return all assignable interfaces and their current config."""
        return await self.get("/api/interfaces/overview/export")

    # ═══════════════════════════════════════════════════════════════════════
    # DHCPv4 Scope / Subnet
    # ═══════════════════════════════════════════════════════════════════════

    async def dhcp_scope_sources(self) -> dict[str, Any]:
        """What this OPNsense's DHCPv4 scopes are read from (``dhcp_scope_reads``):
        Dnsmasq's settings and ranges (``dnsmasq``, ``ranges``), Kea's general
        settings and subnets (``kea``, ``subnets``) and the interfaces export. A
        server whose API this box does not route (404) is None: a box before 24.1
        has neither. ISC DHCP has no settings API on any OPNsense (its
        ``dhcpv4/settings/get`` was asked first and is a 404 everywhere)."""
        dnsmasq = await self._routed_or_none("GET", "/api/dnsmasq/settings/get")
        kea = await self._routed_or_none("GET", "/api/kea/dhcpv4/get")
        settings = dnsmasq.get("dnsmasq") if isinstance(dnsmasq, dict) else None
        kea_v4 = kea.get("dhcpv4") if isinstance(kea, dict) else None
        general = kea_v4.get("general") if isinstance(kea_v4, dict) else None
        sources: dict[str, Any] = {
            "dnsmasq": settings if isinstance(settings, dict) else None,
            "ranges": [],
            "kea": general if isinstance(general, dict) else None,
            "subnets": [],
            "interfaces": [],
        }
        if sources["dnsmasq"] is not None:
            sources["ranges"] = self._search_rows(
                await self._routed_or_none("POST", "/api/dnsmasq/settings/searchRange")
            )
        if sources["kea"] is not None:
            sources["subnets"] = self._search_rows(
                await self._routed_or_none("POST", "/api/kea/dhcpv4/searchSubnet")
            )
        if any(sources[k] is not None for k in ("dnsmasq", "kea")):
            export = await self.get("/api/interfaces/overview/export")
            sources["interfaces"] = (
                [row for row in export if isinstance(row, dict)] if isinstance(export, list) else []
            )
        return sources

    async def get_kea_dhcpv4_subnets(self) -> dict[str, Any]:
        """List KEA DHCPv4 subnets."""
        return await self.post(
            "/api/kea/dhcpv4/searchSubnet",
            {"current": 1, "rowCount": -1},
        )

    async def add_kea_dhcpv4_subnet(
        self,
        subnet: dict[str, Any],
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Create a Kea DHCPv4 subnet. The item is ``subnet4``: a body under any other
        name is answered ``result: failed`` with no validations (lab, 26.7)."""
        return await self.post(
            "/api/kea/dhcpv4/addSubnet",
            {"subnet4": subnet},
            force=force,
        )

    async def set_kea_dhcpv4_subnet(
        self,
        uuid: str,
        subnet: dict[str, Any],
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Update a Kea DHCPv4 subnet (the item is ``subnet4``, as for an add)."""
        return await self._set_existing(
            "/api/kea/dhcpv4",
            "Subnet",
            uuid,
            {"subnet4": subnet},
            force=force,
        )

    async def del_kea_dhcpv4_subnet(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        """Delete a KEA DHCPv4 subnet."""
        return await self.post(f"/api/kea/dhcpv4/delSubnet/{uuid}", force=force)

    async def apply_kea_changes(self, *, force: bool = False) -> dict[str, Any]:
        """Reconfigure the KEA DHCP service: done only when it says ok (lab 26.7
        answers {"status": "ok"})."""
        return _applied("Kea", await self.post("/api/kea/service/reconfigure", force=force))

    async def get_kea_listen_interfaces(self) -> list[str]:
        """The interfaces Kea DHCPv4 listens on (empty: none). Kea serves a subnet only
        on an interface it listens on whose address is in that subnet."""
        raw = await self.get("/api/kea/dhcpv4/get")
        dhcpv4 = raw.get("dhcpv4") if isinstance(raw, dict) else None
        general = dhcpv4.get("general") if isinstance(dhcpv4, dict) else None
        field = general.get("interfaces") if isinstance(general, dict) else None
        if not isinstance(field, dict):
            return []
        return [
            str(name)
            for name, opt in field.items()
            if isinstance(opt, dict) and str(opt.get("selected", "0")) in ("1", "true", "True")
        ]

    async def set_kea_listen_interfaces(
        self, names: list[str], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post(
            "/api/kea/dhcpv4/set",
            {"dhcpv4": {"general": {"interfaces": ",".join(names)}}},
            force=force,
        )

    # ═══════════════════════════════════════════════════════════════════════
    # Dnsmasq DHCP ranges  (the DHCP server of a stock OPNsense 26.x)
    # ═══════════════════════════════════════════════════════════════════════

    async def dhcp_servers_26(self) -> dict[str, bool]:
        """Which 26.x DHCP servers are switched on: ``kea_on``, ``dnsmasq_on``.

        Both are in core and both APIs answer whether or not the server runs (the
        lab's 26.7 answers Kea's subnet search with Kea off), so only their own
        enable switch says which one hands out addresses."""
        state = await self._dhcp_state_26(networks=False)
        return {"kea_on": bool(state["kea_on"]), "dnsmasq_on": bool(state["dnsmasq_on"])}

    async def search_dnsmasq_ranges(self) -> dict[str, Any]:
        return await self.post("/api/dnsmasq/settings/searchRange", {"current": 1, "rowCount": -1})

    async def add_dnsmasq_range(
        self, dhcp_range: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post("/api/dnsmasq/settings/addRange", {"range": dhcp_range}, force=force)

    async def set_dnsmasq_range(
        self, uuid: str, dhcp_range: dict[str, Any], *, force: bool = False
    ) -> dict[str, Any]:
        """Update a Dnsmasq DHCP range (the item is ``range``, as for an add)."""
        return await self._set_existing(
            "/api/dnsmasq/settings", "Range", uuid, {"range": dhcp_range}, force=force
        )

    async def del_dnsmasq_range(self, uuid: str, *, force: bool = False) -> dict[str, Any]:
        from app.adapters.validation import validate_id

        validate_id(uuid, label="dnsmasq_range")
        return await self.post(f"/api/dnsmasq/settings/delRange/{uuid}", force=force)

    async def get_dnsmasq_listen_interfaces(self) -> list[str]:
        """The interfaces Dnsmasq is set to listen on; empty means every interface."""
        raw = await self.get("/api/dnsmasq/settings/get")
        settings = raw.get("dnsmasq") if isinstance(raw, dict) else None
        field = settings.get("interface") if isinstance(settings, dict) else None
        if not isinstance(field, dict):
            return []
        return [
            str(name)
            for name, opt in field.items()
            if isinstance(opt, dict) and str(opt.get("selected", "0")) in ("1", "true", "True")
        ]

    async def set_dnsmasq_listen_interfaces(
        self, names: list[str], *, force: bool = False
    ) -> dict[str, Any]:
        return await self.post(
            "/api/dnsmasq/settings/set", {"dnsmasq": {"interface": ",".join(names)}}, force=force
        )

    async def reconfigure_dnsmasq(self, *, force: bool = False) -> dict[str, Any]:
        # Done only when it says ok (lab 26.7 answers {"status": "ok"}).
        return _applied("Dnsmasq", await self.post("/api/dnsmasq/service/reconfigure", force=force))
