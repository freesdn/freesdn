# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Omada API client.

Supports both **local** controllers (internal API w/ session auth) and
**cloud** controllers (OpenAPI w/ OAuth2 client_credentials).
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import random
import re
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Iterable
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from typing import Any, NoReturn

import httpx

from app.adapters import io_policy
from app.adapters.apply_context import (
    DeviceWriteLedger,
    answered_as_refused,
    count_device_read,
    count_device_write,
    counting_device_writes,
    in_apply_window,
    open_write_ledger,
    write_refused,
)
from app.adapters.circuit_breaker import CircuitBreaker, CircuitOpenError
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterRateLimitError,
    AdapterTimeoutError,
)
from app.adapters.omada.constants import (
    CACHE_TTL_CLIENTS,
    CACHE_TTL_CONFIG,
    CACHE_TTL_DEVICES,
    CACHE_TTL_PORTS,
    CACHE_TTL_SITES,
    CLOUD_ACCESS_TOKEN_LIFETIME,
    CLOUD_DEFAULT_RPM,
    CLOUD_REGION_URLS,
    CLOUD_SESSION_EXPIRED_CODES,
    CONNECTION_MODE_CLOUD,
    CONNECTION_MODE_LOCAL,
    DEFAULT_OMADA_PORT,
    LOCAL_PAGE_PARAM,
    LOCAL_PAGE_SIZE_PARAM,
    LOCAL_SESSION_SUSPECT_CODES,
    MIN_SUPPORTED_MAJOR,
    OMADA_ERROR_ACL_DESTINATION_TYPE,
    OMADA_ERROR_GENERIC,
    OMADA_ERROR_INVALID_REQUEST,
    OMADA_ERROR_PERMISSION_DENIED,
    OMADA_ERROR_PRO_ONLY,
    OMADA_ERROR_QUEUE_PROFILE_NAME_EXISTS,
    OMADA_ERROR_QUEUE_PROFILE_NOT_FOUND,
    OMADA_ERROR_TO_DOMAIN,
    OMADA_ERROR_UNSUPPORTED_PATH,
    OMADA_SUCCESS,
    OPENAPI_PAGE_PARAM,
    OPENAPI_PAGE_SIZE_PARAM,
    PATH_API_PREFIX_TEMPLATE,
    PATH_CLOUD_TOKEN,
    PATH_CONTROLLER_STATUS,
    PATH_INFO,
    PATH_LOGIN_STATUS,
    PATH_LOGIN_TEMPLATE,
    PATH_LOGOUT_TEMPLATE,
    PATH_OPENAPI_PREFIX_TEMPLATE,
    PATH_SYSTEM_INFO,
    RETRYABLE_HTTP_STATUS,
)
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaAuthError,
    OmadaAuthorizationError,
    OmadaConnectionError,
    OmadaInvalidRequestError,
    OmadaNotFoundError,
    OmadaNotKeptError,
    OmadaNotReadBackError,
    OmadaNotSentError,
    OmadaNotSetUpError,
    OmadaOwnTimeoutError,
    OmadaPageAnswerError,
    OmadaPartialListError,
    OmadaPortBounceError,
    OmadaPortUnknownError,
    OmadaProOnlyError,
    OmadaRateLimitError,
    OmadaReadOnlyError,
    OmadaRefusedError,
    OmadaSaidNoError,
    OmadaSessionExpiredError,
    OmadaSiteNotNamedError,
    OmadaSiteSectionMissing,
    OmadaTimeoutError,
    OmadaUnsettledConnectionError,
    OmadaUnsettledWriteError,
    OmadaUnsupportedEndpointError,
    OmadaUnsupportedVersionError,
    OmadaValidationError,
)
from app.adapters.omada.models import OmadaApiEnvelope, OmadaControllerInfo, OmadaPaginatedData
from app.adapters.omada.utils import (
    SimpleCache,
    TokenBucketRateLimiter,
    is_version_below_fully_supported,
    normalize_mac,
    parse_version,
)
from app.adapters.sent_secrets import own_secrets, without_sent_secrets
from app.core.http_client import RedirectNotFollowed, build_async_client
from app.core.metrics import (
    adapter_errors_total,
    adapter_request_duration,
    adapter_requests_total,
)
from app.core.owned_async import complete_before_stop
from app.core.redaction import (
    SETTINGS_MARK,
    key_is_sensitive,
    only_asterisks,
    secret_values,
    without_values,
)
from app.core.url_host import url_host

logger_auth = logging.getLogger("adapter.omada.auth")
logger_http = logging.getLogger("adapter.omada.http")
logger_cache = logging.getLogger("adapter.omada.cache")

#: Methods safe to replay after an ambiguous transport failure. A mutation that
#: may already have reached the controller is transmitted exactly once and its
#: failure is surfaced, so the staged change becomes ``reconciliation_required``
#: rather than being silently applied twice.
_IDEMPOTENT_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
logger_rate_limit = logging.getLogger("adapter.omada.rate_limit")

# Mutating HTTP verbs. Omada was historically the ONE vendor whose client layer
# never gated writes on read-only mode (every other adapter — mikrotik/proxmox/
# opnsense/pfsense/unifi — refuses writes unless explicitly opted in)..
_WRITE_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _is_adapter_read_only() -> bool:
    """True (default-safe) unless read-only mode is explicitly disabled.

    Mirrors ``AdapterStagingService.is_read_only()`` EXACTLY so the client gate
    and the staging gate can never disagree: a single platform-wide
    ``ADAPTER_READ_ONLY`` flag governs every adapter (the legacy per-vendor
    ``OMADA_READ_ONLY`` is no longer OR'd in — one clear read-only ↔ read-write
    state). Code default is fail-safe True; shipped deployment default is
    read-write.
    """
    from app.core.runtime_flags import is_adapter_read_only

    return is_adapter_read_only()


def _record_metric(method: str, outcome: str) -> None:
    """Emit Prometheus counters for an Omada request. Never raises."""
    try:
        adapter_requests_total.labels(adapter="omada", method=method, outcome=outcome).inc()
    except Exception:
        pass


def _omada_mac(mac: str) -> str:
    """Convert any MAC format to Omada's dash-separated uppercase format for URL paths.

    Omada API requires ``AA-BB-CC-DD-EE-FF`` in URL path segments.
    ``normalize_mac()`` outputs ``AA:BB:CC:DD:EE:FF`` (colons), which Omada
    rejects with "Unsupported request path".
    """
    clean = re.sub(r"[^0-9A-Fa-f]", "", mac)
    if len(clean) != 12:
        return mac.upper().replace(":", "-").replace(".", "-")
    return "-".join(clean[i : i + 2] for i in range(0, 12, 2)).upper()


#: Endpoints a controller has told us it does not serve, per controller AND
#: firmware version: ``{"<base_url>|<controller id>|<version>": {"<endpoint>", ...}}``.
#: The adapter is rebuilt for every sync, so an instance attribute would forget
#: between cycles and the controller would be asked (and the failure logged)
#: every five minutes. Keyed on the version so a firmware upgrade asks again.
_UNSUPPORTED_ENDPOINTS: dict[str, set[str]] = {}

#: What ``_write_settings_whole`` answers when the 6.3 write path itself answered -1600
#: (nothing was written): the caller sends its change to the older path instead.
_NEW_FORM_UNSERVED = object()

#: For the person who asked for what this controller's version does not have.
_NOT_OFFERED = "This version of the Omada controller does not offer this function"

#: Setting names whose values a controller may not read back (it may hide or drop
#: them), so a whole-object write does not compare them after sending.
_UNREAD_SECRET_WORDS = ("password", "community", "secret")

#: The SNMP settings 6.3 added (lab 6.2.14.11, 2026-12-21: its ``setting/snmp`` has no
#: contact or location, and a PUT naming them is answered success and drops them).
_SNMP_KEYS_SINCE_6_3 = ("contact", "location")


#: The controller's sentences that say of a write to one client or device that nothing was
#: done, whatever the error number (lab 6.3.0.111, 2026-12-29: blocking, unblocking and
#: kicking a client, and rebooting, forgetting and locating a device, that it does not have;
#: the last is what it says to locating one). Whole and word for word. Not every "does not
#: exist" is one: a schedule that names an unknown time range is answered so and deleted.
_NOTHING_DONE = re.compile(
    r"(?:[A-Z][a-z]+ failed\. )?This (?:client|device) does not exist\.?"
    r"|Failed to adopt this device because the device is not connected\.?"
)


def said_no(message: str | None, sent: Any) -> bool:
    """Whether the controller's ``message`` says that the write it answers did nothing. Of a
    write that names several clients or devices it does not say it of the others."""
    several = isinstance(sent, dict) and any(
        isinstance(value, list) and len(value) > 1 for value in sent.values()
    )
    return not several and _NOTHING_DONE.fullmatch((message or "").strip()) is not None


def _refuse_snmp_keys_this_controller_lacks(stored: Any, change: dict[str, Any]) -> None:
    """Refuse, before anything is sent, a contact or location for a controller whose SNMP
    settings have none (6.3 reads both back, empty when unset): the rest of the change
    would be made and these dropped."""
    if not isinstance(stored, dict) or not stored:
        return
    lacking = [key for key in _SNMP_KEYS_SINCE_6_3 if key in change and key not in stored]
    if lacking:
        raise OmadaApiError(
            f"This controller's SNMP settings have no {' or '.join(lacking)} (Omada 6.3 "
            "added them). Nothing was sent."
        )


#: What 6.3's site settings ``site`` section says about time (the rest is the site's
#: name, key, region and the like, not time settings).
_SITE_TIME_KEYS = ("timeZone", "ntpEnable", "ntpServers", "dst")

#: The fields 6.3 needs on a new SSID that FreeSDN's request does not set: its web UI's
#: form defaults (lab 6.3.0.111, 2026-12-15). ``pmfMode`` 3 is off (1 or 2 or 3 only).
#: 6.2 also needs ``rateAndBeaconCtrl`` (lab 6.2.14.11, 2026-12-21: without it -1 "General
#: error.", a NullPointerException in its log); its web UI sends rate control off for 2.4
#: and 5 GHz. 6.2 ignores the keys only 6.3 knows.
_SSID_DEFAULTS: dict[str, Any] = {
    "type": 0,
    "guestNetEnable": False,
    "condBroadcastCtrl": {"enable": False},
    "vlanSetting": {"mode": 0},
    "wlanScheduleEnable": False,
    "macFilterEnable": False,
    "policy": 0,
    "enable11r": False,
    "pmfMode": 3,
    "rateLimit": {"downLimitEnable": False, "upLimitEnable": False},
    "ssidRateLimit": {"downLimitEnable": False, "upLimitEnable": False},
    "multiCastSetting": {
        "multiCastEnable": True,
        "channelUtil": 100,
        "arpCastEnable": False,
        "filterEnable": False,
    },
    "loadBalance": {"enable": False},
    "enhancedIotConnectivity": False,
    "rateAndBeaconCtrl": {"rate2gCtrlEnable": False, "rate5gCtrlEnable": False},
}

#: A key's settings with it: WPA2 (``versionPsk`` 2; 1 WPA, 3 WPA/WPA2) and AES
#: (``encryptionPsk`` 3; 1 auto), the web UI's default. 6.3 refuses a key alone.
_SSID_PSK_DEFAULTS: dict[str, Any] = {
    "versionPsk": 2,
    "encryptionPsk": 3,
    "gikRekeyPskEnable": False,
    "rekeyPskInterval": 0,
    "intervalPskType": 0,
}


def _pmf_for_key(psk: Any, pmf_mode: Any) -> Any:
    """The PMF mode an SSID with this key setting is sent with: WPA2-PSK/WPA3-SAE
    (``versionPsk`` 4) with PMF off (3) becomes PMF capable (2), the web UI's choice for
    it; 6.3 refuses it with PMF off (-33254). A PMF already on is kept."""
    if isinstance(psk, dict) and psk.get("versionPsk") == 4 and pmf_mode == 3:
        return 2
    return pmf_mode


#: The keys by which an answer says that it is a page of a list, or how long the list is.
_PAGING_KEYS = frozenset(
    ("totalRows", "totalCount", "currentPage", "currentSize", "page", "pageSize")
)


def _before_6_3(version: str | None) -> bool:
    """True only for a controller version known to be before 6.3; one FreeSDN could not
    read is taken as 6.3, whose rules are the recorded ones. The version may carry a
    prefix (``v6.2.10``), as the login reader allows; matching only at the start took
    such a 6.2 for 6.3 and refused its SSID on/off (12-17 evening review, Low)."""
    found = re.search(r"(\d+)\.(\d+)", version or "")
    return found is not None and (int(found[1]), int(found[2])) < (6, 3)


def _on_5(version: str | None) -> bool:
    """True only for a controller version known to be 5.x."""
    found = re.search(r"(\d+)\.(\d+)", version or "")
    return found is not None and int(found[1]) == 5


def ssid_vlan(row: dict[str, Any]) -> int | None:
    """The one VLAN of an SSID as the controller holds it, else None: also for several
    VLANs, a range or a VLAN chosen by network, which are not one number.

    ``vlanSetting`` names a custom VLAN twice: as ``customConfig.vlanId`` and in the texts
    ``vlanPoolIds`` and ``currentVlanIds``, and the texts are what is in force. They can
    differ: FreeSDN changed the first alone up to 27.01.0-beta.2 (lab 6.3.0.111)."""
    if row.get("vlanEnable") and row.get("vlanId"):
        return int(row["vlanId"])
    setting = row.get("vlanSetting") or {}
    if setting.get("mode") != 1:
        return None
    custom = setting.get("customConfig") or {}
    in_force = str(setting.get("currentVlanIds") or custom.get("vlanPoolIds") or "").strip()
    if in_force:
        return int(in_force) if in_force.isdigit() else None
    vlan_id = setting.get("currentVlanId") or setting.get("vlanId") or custom.get("vlanId")
    return int(vlan_id) if vlan_id else None


def ssid_vlans_in_force(row: dict[str, Any]) -> str | None:
    """The controller's own text of an SSID's VLANs where ``ssid_vlan`` has no one number
    for them: several (``"10,20"``), a range (``"10-12"``) or those of a network."""
    setting = row.get("vlanSetting") or {}
    if setting.get("mode") not in (1, 2) or ssid_vlan(row) is not None:
        return None
    text = setting.get("currentVlanIds")
    if not text and setting["mode"] == 1:
        # By network (2), a custom text is one left from before.
        text = (setting.get("customConfig") or {}).get("vlanPoolIds")
    return str(text or "").strip() or None


def _ssid_vlan_change(stored: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    """``change`` with a new custom VLAN named in every place the controller has it: named
    in ``vlanId`` alone, the old one stayed in the texts and in force, and the write was
    answered "Success". A text the change names itself is kept, unless it is the stored one,
    sent back beside a new number."""
    asked, setting = change.get("vlanSetting"), stored.get("vlanSetting") or {}
    custom = asked.get("customConfig") if isinstance(asked, dict) else None
    if not isinstance(asked, dict) or not isinstance(custom, dict):
        return change
    before = setting.get("customConfig") or {}
    text, number = custom.get("vlanPoolIds"), custom.get("vlanId")
    if text and text == before.get("vlanPoolIds"):
        if number and str(number) != str(before.get("vlanId")):
            text = None
        elif setting.get("mode") == 1:
            return change  # the VLAN as it is
    in_force = text or number
    if not in_force or asked.get("mode", setting.get("mode")) != 1:
        return change
    if "vlanPoolIds" in before:
        custom = {**custom, "vlanPoolIds": str(in_force)}
    named = {**asked, "customConfig": custom}
    if "currentVlanIds" in setting and asked.get("currentVlanIds") in (
        None,
        setting["currentVlanIds"],
    ):
        named["currentVlanIds"] = str(in_force)
    return {**change, "vlanSetting": named}


def _ssid_form(config: dict[str, Any]) -> dict[str, Any]:
    """FreeSDN's SSID request in the form 6.3 keeps: its VLAN (``vlanEnable`` /
    ``vlanId``) as ``vlanEnable`` and ``vlanSetting`` (mode 1, a custom VLAN; mode 0,
    none). 6.3 answers "Success" to ``vlanId`` alone and leaves the VLAN off."""
    form = {key: value for key, value in config.items() if key != "vlanId"}
    if "vlanEnable" in config or "vlanId" in config:
        vlan_id = config.get("vlanId")
        on = bool(config.get("vlanEnable", vlan_id is not None))
        if on and vlan_id is None:
            raise OmadaApiError("An SSID VLAN needs a VLAN ID; nothing was sent.")
        form["vlanEnable"] = on
        form["vlanSetting"] = (
            {"mode": 1, "customConfig": {"vlanId": int(vlan_id)}} if on else {"mode": 0}
        )
    return form


#: Where 6.3 keeps each profile list (lab 6.3.0.111, 2026-12-15): its path under
#: ``sites/{site}/setting``, whether it is paged, and the key its rows are named by; then
#: where FreeSDN read it before (-1600 or -1 "General error" on 6.3), kept for a firmware
#: without the 6.3 home. 6.3 serves no read of one profile by its id (-1600): a profile is
#: found in its list. The groups are one list by type (0 IP, 1 IP and port, 2 MAC, 3 IPv6,
#: 4 IPv6 and port, 5 country, 7 domain; the web UI's enum). Port forwarding rules,
#: static routes and gateway ACLs are such lists too; 6.3 reads the gateway's ACLs only
#: with ``type=0`` (``_PROFILE_QUERY``) and answers -1 "General error" without it.
#: The most rows a 6.3 paged list is read with (pages of 100). A longer list is refused,
#: not read in part, and a create on a list already this long is refused first, as the
#: row it made would not be read back.
_WHOLE_LIST_ROWS = 5000

#: The most devices a reboot schedule's device check reads from a firmware that pages the
#: device list (6.3 answers it in one piece): 50 pages of 200. It read 20 pages, so a
#: device past the 4,000th was refused as not in the site (SORT row 116).
_DEVICE_CHECK_ROWS = 10_000

#: The most pages that list read may take: the row bound at 200 rows a page. Bounded
#: by rows alone, a firmware answering ten rows a page needed 1,000 requests for the
#: bound, and the default 60 a minute (a burst of ten) serves about 100 in the check's
#: 90 s (F19): a device past its first thousand was never reached.
_DEVICE_CHECK_PAGES = 50

#: The most named devices asked for alone when the list read stopped short of the
#: controller's count. With the pages and the schedule reads, under 75 requests.
_DEVICE_CHECK_LOOKUPS = 20

#: How long the reads a reboot schedule's write is checked with may take together (the
#: schedules, the site's devices, the schedule read again): half the device's write turn
#: (180 s), so the write that follows them is still made within the turn. A slow
#: controller's 50 pages outlasted the turn, and another write to the device could take
#: it meanwhile (12-18 review); the schedule reads around the device read had no bound of
#: their own (12-18 recheck).
_DEVICE_CHECK_SECONDS = 90.0

_PROFILE_HOMES: dict[str, tuple[str, bool, str, str]] = {
    "ip_group": ("profiles/groups/0", False, "groupId", "firewall/ipGroups"),
    "mac_group": ("profiles/groups/2", False, "groupId", "profiles/groups/mac"),
    "domain_group": ("profiles/groups/7", False, "groupId", "profiles/groups/domain"),
    "oui_profile": ("profiles/oui-profiles", True, "id", "profiles/groups/oui"),
    "time_range": ("profiles/timeranges", False, "id", "profiles/timeRange"),
    "rate_limit": ("profiles/rateLimits", False, "id", "profiles/rateLimit"),
    "radius_profile": ("radiusProfiles", False, "radiusProfileId", "profiles/radius"),
    "port_forward": (
        "transmission/portForwardings",
        True,
        "id",
        "transmission/portForwarding",
    ),
    "static_route": ("transmission/staticRoutings", True, "id", "routing/static"),
    "gateway_acl": ("firewall/acls", True, "id", "firewall/rules"),
    # 6.3 keeps gateway and AP URL filter rules in one home, each list read by its type.
    "url_filter": ("firewall/urlfilterings", True, "id", "firewall/urlFilter"),
    "url_filter_ap": ("firewall/urlfilterings", True, "id", "firewall/urlFilter"),
    # The older reservations were per network: ``get_dhcp_reservations`` reads them.
    "dhcp_reservation": ("service/dhcp", True, "id", "lan/networks"),
    "policy_route": (
        "transmission/policyRoutings",
        True,
        "id",
        "transmission/policyRouting",
    ),
    "one_to_one_nat": ("transmission/otonats", True, "id", "transmission/oneToOneNat"),
    # 6.3's WireGuard interfaces and peers; older firmware had one WireGuard setting.
    "wireguard_interface": ("wireguard", True, "id", "vpn/wireguard"),
    "wireguard_peer": ("wireguard/peer", True, "id", "vpn/wireguard/peers"),
}

#: The query a 6.3 list is read with, besides its pages (``_PROFILE_HOMES``).
_PROFILE_QUERY: dict[str, dict[str, Any]] = {
    "gateway_acl": {"type": 0},
    "url_filter": {"type": "gateway"},
    "url_filter_ap": {"type": "ap"},
}

#: 6.3's URL filter rule (``setting/firewall/urlfilterings``, read paged by ``type``,
#: ``gateway`` or ``ap``; lab 6.3.0.111, 2026-12-16, a site with no gateway; the web UI's
#: own form): ``sourceType`` with ``sourceIds`` (0: LAN networks), ``policy``, ``status``,
#: and ``mode`` 0 with ``urls`` or 1 with ``keywords`` (or ``filterMode`` with
#: ``categories``). 6.3 answers the new rule's id, -33006 for a name the site has, -33603
#: for a source it does not hold, -33605 for a rule it does not hold and "Success" to
#: another key, which it drops; it changes a rule only whole, by PUT (PATCH -1600, a
#: partial PUT -1001), and reads none by id. Older firmware kept them at
#: ``setting/firewall/urlFilter``.
_URL_FILTER_KEYS = (
    "name",
    "status",
    "policy",
    "sourceType",
    "sourceIds",
    "mode",
    "urls",
    "keywords",
    "filterMode",
    "scenarioMode",
    "timeRangeEnable",
    "timeRangeId",
)
_URL_FILTER_KINDS = {"gateway": "url_filter", "ap": "url_filter_ap"}
_URL_FILTER_TYPES: dict[str, type | tuple[type, ...]] = {
    "name": str,
    "status": bool,
    "policy": int,
    "sourceType": int,
    "sourceIds": list,
    "mode": int,
    "urls": list,
    "keywords": list,
    "filterMode": int,
    "scenarioMode": int,
    "timeRangeEnable": bool,
    "timeRangeId": str,
}


def _refuse_a_full_list(kind: str, rows: list[dict[str, Any]]) -> None:
    """A paged list already holding as many rows as FreeSDN reads whole: a new row could
    not be read back, so the create is refused before anything is sent."""
    if _PROFILE_HOMES[kind][1] and len(rows) >= _WHOLE_LIST_ROWS:
        raise OmadaApiError(
            f"The controller's {kind.replace('_', ' ')} list holds {len(rows)} rows, the "
            "most FreeSDN reads back, so a new one could not be checked. Nothing was sent."
        )


def _refuse_a_category_rule(rule: dict[str, Any]) -> None:
    """6.3's web UI also filters by category; no real controller has shown FreeSDN how it
    keeps one, so a category rule is not written: not made, and not changed (checked on
    the rule as stored, before a change to its lists could rewrite its mode)."""
    if "categories" in rule or rule.get("mode") not in (None, 0, 1):
        raise OmadaApiError(
            "FreeSDN writes URL filter rules by urls or keywords only; this one filters "
            "by category. Nothing was sent."
        )


def _url_filter_change(config: dict[str, Any], *, made: bool) -> None:
    """A URL filter rule's keys and their types, as 6.3 takes them (``type`` only when
    the rule is made)."""
    allowed = set(_URL_FILTER_KEYS) | ({"type"} if made else set())
    other = sorted(set(config) - allowed)
    if other:
        raise OmadaApiError(
            "A URL filter rule on this controller takes only "
            f"{', '.join(_URL_FILTER_KEYS)}{' and type' if made else ''}; it named "
            f"{', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError("A change to a URL filter rule names what to change. Nothing was sent.")
    for key, value in config.items():
        kind = _URL_FILTER_TYPES.get(key, str)
        if isinstance(value, bool) and kind is not bool or not isinstance(value, kind):
            raise OmadaApiError(
                f"A URL filter rule's {key} is not a {getattr(kind, '__name__', kind)}. "
                "Nothing was sent."
            )
        if isinstance(value, list) and not all(isinstance(v, str) and v for v in value):
            raise OmadaApiError(f"A URL filter rule's {key} is a list of text. Nothing was sent.")


def _url_filter_whole(body: dict[str, Any]) -> dict[str, Any]:
    """A whole URL filter rule: refused when 6.3 would refuse it or keep it at odds
    with itself (``urls`` under ``mode`` 1, or both lists)."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    if body.get("type") not in _URL_FILTER_KINDS:
        refuse("A URL filter rule names its type, gateway or ap.")
    for key in ("name", "policy", "sourceType", "sourceIds"):
        if body.get(key) in (None, "", []):
            refuse(f"A URL filter rule needs {key}.")
    _refuse_a_category_rule(body)
    lists = [key for key in ("urls", "keywords") if key in body]
    if len(lists) != 1:
        refuse("A URL filter rule filters either urls (mode 0) or keywords (mode 1).")
    mode = 0 if lists == ["urls"] else 1
    if body.setdefault("mode", mode) != mode:
        refuse(f"A URL filter rule with {lists[0]} has mode {mode}.")
    if not body[lists[0]]:
        refuse(f"A URL filter rule's {lists[0]} names at least one.")
    return body


#: How a group kind is named in a refusal.
_GROUP_NAMES = {"ip_group": "IP group", "mac_group": "MAC group", "domain_group": "domain group"}

#: 6.3's form for the groups FreeSDN writes (the web UI's ``addGroup``; lab 6.3.0.111,
#: 2026-12-15): the type, the list it keeps, the keys of one entry and those an entry
#: needs. 6.3 answers "Success" to another key and drops it, drops a group's
#: ``description`` and a MAC entry's ``description``, rewrites a MAC to its own form, and
#: answers -1001 for an empty list and -33702 for a name the site has.
_GROUP_FORMS: dict[str, tuple[int, str, tuple[str, ...], tuple[str, ...]]] = {
    "ip_group": (0, "ipList", ("ip", "mask", "description"), ("ip", "mask")),
    "mac_group": (2, "macAddressList", ("macAddress",), ("macAddress",)),
    "domain_group": (7, "domainNamePort", ("address", "port", "description"), ("address",)),
}


def _refuse_bad_group(kind: str, config: dict[str, Any], *, whole: bool) -> None:
    """What 6.3 would take and drop, or take for something else, refused before sending.
    ``whole``: a create, which needs the name and the list."""
    kind_type, field, entry_keys, needed = _GROUP_FORMS[kind]
    what = kind.replace("_", " ")

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    other = sorted(set(config) - {"name", "type", field})
    if other:
        refuse(
            f"A {what} on this controller takes only name and {field}; it named {', '.join(other)}."
        )
    if "type" in config and (type(config["type"]) is not int or config["type"] != kind_type):
        refuse(f"A {what} is type {kind_type} on this controller, not {config['type']!r}.")
    name = config.get("name")
    if (whole or "name" in config) and not (isinstance(name, str) and name):
        refuse(f"A {what} needs a name.")
    if not whole and "name" not in config and field not in config:
        refuse(f"A change to a {what} names name or {field}.")
    if whole or field in config:
        entries = config.get(field)
        if not isinstance(entries, list) or not entries:
            refuse(f"A {what} needs at least one entry in {field}.")
        for entry in entries:
            if not isinstance(entry, dict):
                refuse(f"Each {field} entry is an object with {', '.join(entry_keys)}.")
            extra = sorted(set(entry) - set(entry_keys))
            if extra:
                refuse(
                    f"A {field} entry takes only {', '.join(entry_keys)}; "
                    f"it named {', '.join(extra)}."
                )
            missing = [key for key in needed if entry.get(key) in (None, "")]
            if missing:
                refuse(f"A {field} entry needs {', '.join(missing)}.")
            mac = entry.get("macAddress")
            if mac is not None and not (isinstance(mac, str) and _OMADA_MAC.fullmatch(mac)):
                refuse(
                    "A MAC group's macAddress is in the controller's form "
                    f"(AA-BB-CC-DD-EE-FF), not {mac!r}."
                )


def _group_unkept(sent: dict[str, Any], row: dict[str, Any], field: str) -> list[str]:
    """What a group read back did not keep of what was sent (6.3 adds ``ruleId`` to a MAC
    entry: an entry keeps every key that was sent)."""
    unkept = [] if row.get("name") == sent["name"] else ["name"]
    after = row.get(field)
    entries = sent[field]
    if not (
        isinstance(after, list)
        and len(after) == len(entries)
        and all(_setting_kept(a, e) for a, e in zip(after, entries, strict=True))
    ):
        unkept.append(field)
    return unkept


#: 6.3's port forwarding rule (``setting/transmission/portForwardings``, read paged; lab
#: 6.3.0.111, 2026-12-15). ``protocol`` 0 all, 1 TCP, 2 UDP; ``from`` 0 any source, 1 only
#: ``limitedAddresses`` (``0.0.0.0/0`` for all); ``interfaceWanPortId`` the WAN ports it
#: forwards on (``setting/wan/networks`` names them as ``portUuids``); a DMZ rule
#: (``dMZ``) forwards every port, without ports or protocol. 6.3 answers no id for a new
#: rule, keeps ports as text, keeps ``limitedAddresses`` with ``from`` 0 (and forwards from
#: any source), answers "Success" to another key and drops it, -33006 for a name the site
#: has, -34261 for an external port a WAN port already forwards and -34201 for a second
#: DMZ rule on a WAN port; it changes a rule only whole, by PUT (PATCH -1600).
_PORT_FORWARD_KEYS = (
    "name",
    "status",
    "dMZ",
    "externalPort",
    "forwardIp",
    "forwardPort",
    "protocol",
    "from",
    "limitedAddresses",
    "interfaceWanPortId",
)
_PORT_FORWARD_PORTS = ("externalPort", "forwardPort", "protocol")
_PORT_RANGE = re.compile(r"\d{1,5}(?:-\d{1,5})?")


def _refuse_other_port_forward_keys(config: dict[str, Any]) -> None:
    other = sorted(set(config) - set(_PORT_FORWARD_KEYS))
    if other:
        raise OmadaApiError(
            "A port forwarding rule on this controller takes only "
            f"{', '.join(_PORT_FORWARD_KEYS)}; it named {', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError(
            "A change to a port forwarding rule names what to change. Nothing was sent."
        )


def _port_forward_whole(config: dict[str, Any], *, keep_limited: bool = False) -> dict[str, Any]:
    """A whole port forwarding rule in 6.3's form (ports as text, as 6.3 keeps them):
    refused when 6.3 would refuse it or keep it at odds with itself."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    body: dict[str, Any] = {}
    for key in ("name", "forwardIp"):
        if not (isinstance(config.get(key), str) and config[key]):
            refuse(f"A port forwarding rule needs {key}.")
        body[key] = config[key]
    for key, default in (("status", True), ("dMZ", False)):
        body[key] = config.get(key, default)
        if not isinstance(body[key], bool):
            refuse(f"A port forwarding rule's {key} is true or false, not {body[key]!r}.")
    wans = config.get("interfaceWanPortId")
    if not (isinstance(wans, list) and wans and all(isinstance(w, str) and w for w in wans)):
        refuse(
            "A port forwarding rule names interfaceWanPortId, the WAN ports it forwards on "
            "(the controller's wan/networks lists them as portUuids)."
        )
    body["interfaceWanPortId"] = wans
    source = config.get("from", 0)
    if type(source) is not int or source not in (0, 1):
        refuse("A port forwarding rule's from is 0 (any source) or 1 (limitedAddresses).")
    body["from"] = source
    limited = config.get("limitedAddresses")
    if source == 1:
        if not (isinstance(limited, list) and limited and all(isinstance(a, str) for a in limited)):
            refuse("A port forwarding rule with from 1 names limitedAddresses (0.0.0.0/0 for all).")
        body["limitedAddresses"] = limited
    elif limited:
        if not keep_limited:
            refuse(
                "limitedAddresses apply only with from 1; 6.3 keeps them with from 0 and "
                "forwards from any source."
            )
        # The rule's own, stored with from 0 (6.3 keeps them): sent back as stored, so
        # a change of another field neither drops them nor is refused (row 121).
        if not (isinstance(limited, list) and all(isinstance(a, str) for a in limited)):
            refuse("A port forwarding rule's limitedAddresses are a list of addresses.")
        body["limitedAddresses"] = limited
    if body["dMZ"]:
        named = [key for key in _PORT_FORWARD_PORTS if config.get(key) is not None]
        if named:
            refuse(f"A DMZ rule forwards every port; it takes no {', '.join(named)}.")
        return body
    for key in ("externalPort", "forwardPort"):
        value = config.get(key)
        text = str(value) if type(value) is int else value
        if not (isinstance(text, str) and _PORT_RANGE.fullmatch(text)):
            refuse(
                f"A port forwarding rule's {key} is a port or a range (8000-8010), not {value!r}."
            )
        body[key] = text
    protocol = config.get("protocol", 0)
    if type(protocol) is not int or protocol not in (0, 1, 2):
        refuse(
            f"A port forwarding rule's protocol is 0 (all), 1 (TCP) or 2 (UDP), not {protocol!r}."
        )
    body["protocol"] = protocol
    return body


#: 6.3's static route (``setting/transmission/staticRoutings``, read paged; lab 6.3.0.111,
#: 2026-12-15): ``destinations`` (CIDRs), ``routeType`` 0 by ``nextHopIp`` or 1 out of
#: ``interfaceId`` (``interfaceType`` 0, a WAN port that ``setting/wan/networks`` names),
#: ``metric`` 0-15. 6.3 drops the interface of a next-hop route (and keeps the next hop of
#: an interface route as ""), answers "Success" to another key and drops it, -33006 for a
#: name the site has, -34256 for a destination a route with the same next hop has, and no
#: id for a new route; it changes a route only whole, by PUT (PATCH -1600). An interface
#: route carries ``nextHopIp`` "": without it 6.3 refuses it on a WAN port with a dynamic
#: or static address ("Next Hop is required ..."). 5.15 refuses the "" (-1001 "Parameter
#: [nextHopIp] Invalid.") and takes the route without the key (both lab, 2026-12-22).
_STATIC_ROUTE_KEYS = (
    "name",
    "status",
    "destinations",
    "routeType",
    "nextHopIp",
    "interfaceId",
    "interfaceType",
    "metric",
)


def _refuse_other_static_route_keys(config: dict[str, Any]) -> None:
    other = sorted(set(config) - set(_STATIC_ROUTE_KEYS))
    if other:
        raise OmadaApiError(
            "A static route on this controller takes only "
            f"{', '.join(_STATIC_ROUTE_KEYS)}; it named {', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError("A change to a static route names what to change. Nothing was sent.")


def _static_route_whole(config: dict[str, Any], version: str | None) -> dict[str, Any]:
    """A whole static route in 6.3's form: refused when 6.3 would refuse it or drop part
    of it."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    name = config.get("name")
    if not (isinstance(name, str) and name):
        refuse("A static route needs a name.")
    status = config.get("status", True)
    if not isinstance(status, bool):
        refuse(f"A static route's status is true or false, not {status!r}.")
    destinations = config.get("destinations")
    if not (
        isinstance(destinations, list)
        and destinations
        and all(isinstance(d, str) and d for d in destinations)
    ):
        refuse("A static route needs destinations, a list of networks (10.77.0.0/16).")
    metric = config.get("metric", 0)
    if type(metric) is not int or not 0 <= metric <= 15:
        refuse(f"A static route's metric is 0 to 15, not {metric!r}.")
    body: dict[str, Any] = {
        "name": name,
        "status": status,
        "destinations": destinations,
        "metric": metric,
    }
    route_type = config.get("routeType", 0)
    if route_type == 0 and type(route_type) is int:
        named = [key for key in ("interfaceId", "interfaceType") if key in config]
        if named:
            refuse(f"6.3 drops the {', '.join(named)} of a next-hop route (routeType 0).")
        hop = config.get("nextHopIp")
        if not (isinstance(hop, str) and hop):
            refuse("A next-hop route (routeType 0) needs nextHopIp.")
        return {**body, "routeType": 0, "nextHopIp": hop}
    if route_type == 1 and type(route_type) is int:
        if config.get("nextHopIp"):
            refuse("An interface route (routeType 1) has no nextHopIp.")
        interface = config.get("interfaceId")
        if not (isinstance(interface, str) and interface):
            refuse(
                "An interface route (routeType 1) needs interfaceId, a WAN port (the "
                "controller's wan/networks lists them as portUuids)."
            )
        if config.get("interfaceType", 0) != 0:
            refuse("An interface route goes out of a WAN port: interfaceType 0.")
        return {
            **body,
            "routeType": 1,
            **({} if _on_5(version) else {"nextHopIp": ""}),
            "interfaceId": interface,
            "interfaceType": 0,
        }
    refuse(f"A static route's routeType is 0 (next hop) or 1 (interface), not {route_type!r}.")


def _static_route_unkept(body: dict[str, Any], row: dict[str, Any]) -> list[str]:
    """What a static route read back does not hold of what was sent; a next hop left on
    an interface route is named too."""
    unkept = {key for key, value in body.items() if row.get(key) != value}
    if body["routeType"] == 1:
        unkept.discard("nextHopIp")
        if row.get("nextHopIp"):
            unkept.add("nextHopIp")
    return sorted(unkept)


#: 6.3's gateway ACL (``setting/firewall/acls``, read paged with ``type=0``; lab
#: 6.3.0.111, 2026-12-15): ``policy`` 0 deny or 1 permit, ``protocols`` (IP protocol
#: numbers, 256 for all), ``sourceType`` / ``destinationType`` (0 network, 1 IP group, 2 IP
#: and port group, 9 location group, 10 domain group; the web UI's enum) with
#: ``sourceIds`` / ``destinationIds``, ``direction`` (``lanToWan``, ``lanToLan``,
#: ``wanInIds``, ``vpnInIds``), ``syslog``, and ``stateMode`` 1 with the ``states`` it
#: matches. 6.3 stores a rule sent without a direction as LAN to WAN, answers "Success" to
#: another key and drops it (``ipSec``, ``biDirectional``), -33006 for a name the site
#: has, -33609 for no source or destination, -33603 for an id it does not hold, -33608 for
#: a protocol it does not know, -1001 for LAN to WAN and LAN to LAN together, and no id
#: for a new rule, which goes last; it changes a rule only whole, by PUT (PATCH -1600),
#: and the PUT keeps the rule's place.
def _ip_protocols(value: Any) -> bool:
    """6.3's protocol list for an ACL or a policy route: IP protocol numbers, or [256] for
    all (-33608 for an empty list or one it does not know)."""
    return value == [256] or (
        isinstance(value, list)
        and bool(value)
        and all(type(p) is int and 0 <= p <= 255 for p in value)
    )


_GATEWAY_ACL_KEYS = (
    "name",
    "status",
    "policy",
    "protocols",
    "sourceType",
    "sourceIds",
    "destinationType",
    "destinationIds",
    "direction",
    "syslog",
    "stateMode",
    "states",
    "type",
)
_ACL_END_TYPES = (0, 1, 2, 9, 10)
_ACL_STATES = ("new", "established", "invalid", "related")


def _refuse_other_gateway_acl_keys(config: dict[str, Any]) -> None:
    other = sorted(set(config) - set(_GATEWAY_ACL_KEYS))
    if other:
        raise OmadaApiError(
            "A gateway ACL on this controller takes only "
            f"{', '.join(_GATEWAY_ACL_KEYS)}; it named {', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError("A change to a gateway ACL names what to change. Nothing was sent.")


def _gateway_acl_whole(config: dict[str, Any]) -> dict[str, Any]:
    """A whole gateway ACL in 6.3's form: refused when 6.3 would refuse it, drop part of
    it or store it otherwise than sent."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    def number(value: Any) -> bool:
        return type(value) is int

    name = config.get("name")
    if not (isinstance(name, str) and name):
        refuse("A gateway ACL needs a name.")
    status = config.get("status", True)
    syslog = config.get("syslog", False)
    if not (isinstance(status, bool) and isinstance(syslog, bool)):
        refuse("A gateway ACL's status and syslog are true or false.")
    # 0, the gateway's: a rule read back carries it (row 122); another is a switch or
    # access point ACL, not written here.
    acl_type = config.get("type", 0)
    if not (number(acl_type) and acl_type == 0):
        refuse(f"A gateway ACL is type 0, not {acl_type!r}.")
    policy = config.get("policy")
    if not (number(policy) and policy in (0, 1)):
        refuse(f"A gateway ACL's policy is 0 (deny) or 1 (permit), not {policy!r}.")
    protocols = config.get("protocols", [256])
    if not _ip_protocols(protocols):
        refuse(
            "A gateway ACL's protocols are IP protocol numbers (6 TCP, 17 UDP) or [256] "
            f"for all, not {protocols!r}."
        )
    body: dict[str, Any] = {
        "name": name,
        "status": status,
        "policy": policy,
        "protocols": protocols,
        "syslog": syslog,
        "type": 0,
    }
    for end in ("source", "destination"):
        kind = config.get(f"{end}Type")
        ids = config.get(f"{end}Ids")
        if not (number(kind) and kind in _ACL_END_TYPES):
            refuse(
                f"A gateway ACL's {end}Type is 0 (network), 1 (IP group), 2 (IP and port "
                f"group), 9 (location group) or 10 (domain group), not {kind!r}."
            )
        if not (isinstance(ids, list) and ids and all(isinstance(i, str) and i for i in ids)):
            refuse(f"A gateway ACL needs {end}Ids, the ids of its {end} entries.")
        body[f"{end}Type"] = kind
        body[f"{end}Ids"] = ids
    direction = config.get("direction")
    if not isinstance(direction, dict):
        refuse(
            "A gateway ACL names its direction (lanToWan, lanToLan, wanInIds or vpnInIds); "
            "6.3 stores one without it as LAN to WAN."
        )
    other = sorted(set(direction) - {"lanToWan", "lanToLan", "wanInIds", "vpnInIds"})
    if other:
        refuse(f"A gateway ACL's direction takes no {', '.join(other)}.")
    lan_wan = direction.get("lanToWan", False)
    lan_lan = direction.get("lanToLan", False)
    wan_in = direction.get("wanInIds", [])
    vpn_in = direction.get("vpnInIds", [])
    if not (
        isinstance(lan_wan, bool)
        and isinstance(lan_lan, bool)
        and isinstance(wan_in, list)
        and isinstance(vpn_in, list)
        and all(isinstance(i, str) and i for i in wan_in + vpn_in)
    ):
        refuse("A gateway ACL's direction is lanToWan and lanToLan (true or false) and lists.")
    if lan_lan and (lan_wan or wan_in or vpn_in):
        refuse("A LAN to LAN gateway ACL has no other direction.")
    if not (lan_wan or lan_lan or wan_in or vpn_in):
        refuse("A gateway ACL with no direction matches no traffic.")
    body["direction"] = {
        "lanToWan": lan_wan,
        "lanToLan": lan_lan,
        "wanInIds": wan_in,
        "vpnInIds": vpn_in,
    }
    mode = config.get("stateMode")
    states = config.get("states")
    if mode is None:
        if states is not None:
            refuse("A gateway ACL's states go with stateMode 1.")
        return body
    if not (number(mode) and mode in (0, 1)):
        refuse(f"A gateway ACL's stateMode is 0 (any state) or 1 (the states named), not {mode!r}.")
    if mode == 0:
        if states is not None:
            refuse("A gateway ACL's states go with stateMode 1.")
        return {**body, "stateMode": 0}
    if not (
        isinstance(states, dict)
        and set(states) <= set(_ACL_STATES)
        and all(isinstance(v, bool) for v in states.values())
        and any(states.values())
    ):
        refuse(f"A gateway ACL with stateMode 1 names its states ({', '.join(_ACL_STATES)}).")
    return {**body, "stateMode": 1, "states": {s: states.get(s, False) for s in _ACL_STATES}}


#: 6.3's DHCP reservation (``setting/service/dhcp``: the site's in one paged list, each
#: naming its ``netId``; lab 6.3.0.111, 2026-12-15): ``mac`` (6.3's form
#: AA-BB-CC-DD-EE-FF, to which it rewrites another), ``ip``, ``netId``, ``status`` and
#: ``description``. 6.3 answers the new reservation's id, -34515 for a MAC and -34514 for an
#: IP another reservation has, -34520 for a network it does not hold and -35921 for the
#: gateway's own address. It keeps an IP outside the network (a reservation never served),
#: answers "Success" to another key and drops it, keeps ``exportToIpMacBinding`` true
#: whatever is sent, and changes or deletes a reservation only by its MAC: a DELETE by its
#: id answers "Success" and deletes nothing.
_DHCP_RESERVATION_KEYS = ("mac", "ip", "description", "status")
_MAC = re.compile(r"[0-9A-Fa-f]{2}(?:[-:]?[0-9A-Fa-f]{2}){5}")


#: 6.3's policy route (``setting/transmission/policyRoutings``, read paged; lab 6.3.0.111,
#: 2026-12-15): ``protocols`` (IP protocol numbers, 256 for all), ``sourceType`` /
#: ``sourceIds`` (0 network, 1 IP group, 2 IP and port group), ``destinationType`` /
#: ``destinationIds`` (also 9 location and 10 domain group), out of the WAN port
#: ``interfaceId`` (``interfaceType`` 0, a port ``setting/wan/networks`` names) with
#: ``backupInterface``. 6.3 answers "Success" to another key and drops it, stores
#: ``interfaceIds`` (several WANs) as none on a site with one WAN, answers -1001 for
#: another interface type, -33006 for a name the site has, -33608 for no protocol, and
#: no id for a new route, which goes last; it changes a route only whole, by PUT (PATCH
#: -1600, a partial PUT -1001), which keeps its place.
_POLICY_ROUTE_KEYS = (
    "name",
    "status",
    "protocols",
    "sourceType",
    "sourceIds",
    "destinationType",
    "destinationIds",
    "interfaceId",
    "backupInterface",
    "interfaceType",
)


def _refuse_other_policy_route_keys(config: dict[str, Any]) -> None:
    other = sorted(set(config) - set(_POLICY_ROUTE_KEYS))
    if other:
        raise OmadaApiError(
            "A policy route on this controller takes only "
            f"{', '.join(_POLICY_ROUTE_KEYS)}; it named {', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError("A change to a policy route names what to change. Nothing was sent.")


def _policy_route_whole(config: dict[str, Any]) -> dict[str, Any]:
    """A whole policy route in 6.3's form: refused when 6.3 would refuse it or drop part
    of it."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    name = config.get("name")
    if not (isinstance(name, str) and name):
        refuse("A policy route needs a name.")
    status = config.get("status", True)
    backup = config.get("backupInterface", True)
    if not (isinstance(status, bool) and isinstance(backup, bool)):
        refuse("A policy route's status and backupInterface are true or false.")
    protocols = config.get("protocols", [256])
    if not _ip_protocols(protocols):
        refuse(
            "A policy route's protocols are IP protocol numbers (6 TCP, 17 UDP) or [256] "
            f"for all, not {protocols!r}."
        )
    # 0, a WAN port: a route read back carries it (row 122); 6.3 answers -1001 for another.
    interface_type = config.get("interfaceType", 0)
    if not (type(interface_type) is int and interface_type == 0):
        refuse(f"A policy route goes out of a WAN port: interfaceType 0, not {interface_type!r}.")
    interface = config.get("interfaceId")
    if not (isinstance(interface, str) and interface):
        refuse(
            "A policy route needs interfaceId, the WAN port it goes out of (the "
            "controller's wan/networks lists them as portUuids)."
        )
    body: dict[str, Any] = {
        "name": name,
        "status": status,
        "protocols": protocols,
        "interfaceType": 0,
        "interfaceId": interface,
        "backupInterface": backup,
    }
    for end, kinds in (("source", (0, 1, 2)), ("destination", (0, 1, 2, 9, 10))):
        kind = config.get(f"{end}Type")
        ids = config.get(f"{end}Ids")
        if not (type(kind) is int and kind in kinds):
            refuse(
                f"A policy route's {end}Type is one of {', '.join(map(str, kinds))} (0 "
                "network, 1 IP group, 2 IP and port group, 9 location group, 10 domain "
                f"group), not {kind!r}."
            )
        if not (isinstance(ids, list) and ids and all(isinstance(i, str) and i for i in ids)):
            refuse(f"A policy route needs {end}Ids, the ids of its {end} entries.")
        body[f"{end}Type"] = kind
        body[f"{end}Ids"] = ids
    return body


#: 6.3's OUI profile (``setting/profiles/oui-profiles``; lab 6.3.0.111, 2026-12-15): a
#: name and ``ouiCombine``, entries of ``oui`` (6, 7 or 9 hex digits in dashed pairs:
#: ``00-11-22``, ``70-B3-D5-1``, ``70-B3-D5-30-0``), an optional ``description`` and
#: ``ouiType``, which 6.3 sets to the number of digits whatever was sent. It answers -1001
#: for a colon form, "Success" to another key (dropped) and to an empty list, -33781 for a
#: name the site has, and changes a profile only whole, by PUT (a PATCH answers -1600).
_OUI_PROFILE_KEYS = ("name", "ouiCombine")
_OUI_ENTRY_KEYS = ("oui", "description", "ouiType")
_OUI = re.compile(
    r"[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){2}"  # 6 digits
    r"(?:-[0-9A-Fa-f]|-[0-9A-Fa-f]{2}-[0-9A-Fa-f])?"  # then 1 or 3 more
)


def _refuse_other_oui_keys(config: dict[str, Any]) -> None:
    other = sorted(set(config) - set(_OUI_PROFILE_KEYS))
    if other:
        raise OmadaApiError(
            "An OUI profile on this controller takes only name and ouiCombine (entries of "
            f"oui, description, ouiType); it named {', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError("A change to an OUI profile names what to change. Nothing was sent.")


def _oui_profile_whole(config: dict[str, Any], *, keep_empty: bool = False) -> dict[str, Any]:
    """A whole OUI profile in 6.3's form, each entry with the ``ouiType`` 6.3 gives it:
    refused when 6.3 would refuse it or keep it otherwise."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    name = config.get("name")
    if not (isinstance(name, str) and name):
        refuse("An OUI profile needs a name.")
    entries = config.get("ouiCombine")
    # A profile stored empty (6.3 keeps one) can still be renamed (row 123); a caller
    # does not empty one.
    if not isinstance(entries, list) or not (entries or keep_empty):
        refuse("An OUI profile needs ouiCombine, at least one OUI (6.3 keeps an empty one).")
    whole = []
    for entry in entries:
        if not isinstance(entry, dict) or not set(entry) <= set(_OUI_ENTRY_KEYS):
            refuse(f"An OUI entry takes only {', '.join(_OUI_ENTRY_KEYS)}.")
        oui = entry.get("oui")
        if not isinstance(oui, str) or not _OUI.fullmatch(oui):
            refuse(
                "An OUI is 6, 7 or 9 hex digits in dashed pairs (00-11-22, 70-B3-D5-1, "
                f"70-B3-D5-30-0), not {oui!r}."
            )
        digits = len(oui.replace("-", ""))
        if "ouiType" in entry and entry["ouiType"] != digits:
            refuse(f"6.3 gives OUI {oui} ouiType {digits}, not {entry['ouiType']!r}.")
        description = entry.get("description", "")
        if not isinstance(description, str) or len(description) > 128:
            refuse("An OUI entry's description is text of at most 128 characters.")
        whole.append({**entry, "ouiType": digits})
    return {"name": name, "ouiCombine": whole}


def _oui_profile_unkept(sent: dict[str, Any], row: dict[str, Any]) -> list[str]:
    unkept = [] if row.get("name") == sent["name"] else ["name"]
    after = row.get("ouiCombine")
    entries = sent["ouiCombine"]
    if not (
        isinstance(after, list)
        and len(after) == len(entries)
        and all(_setting_kept(a, e) for a, e in zip(after, entries, strict=True))
    ):
        unkept.append("ouiCombine")
    return unkept


#: 6.3's time range profile (``setting/profiles/timeranges``; lab 6.3.0.111, 2026-12-15):
#: ``dayMode`` 0 every day, 1 Monday to Friday, 2 the weekend, 3 chosen days; each slot of
#: ``timeList`` carries the mode's ``dayType`` (0, -1, -2, or a day 1-7 from Monday) and its
#: hours and minutes (an end of 24:00 is the day's end). The web UI sends a switch for each
#: day with it, which 6.3 requires. 6.3 keeps a slot whose dayType disagrees with dayMode
#: and switches that disagree with both, and answers "Success" to another key and drops it.
#: It answers -33709 for a name the site has, -33731 for no slot, -33799 for an end before
#: its start and -33723 once the site has as many as it takes.
_TIME_RANGE_DAYS = ("dayMon", "dayTue", "dayWed", "dayThu", "dayFri", "daySat", "daySun")
_TIME_RANGE_KEYS = ("name", "dayMode", "timeList", *_TIME_RANGE_DAYS)
_TIME_SLOT_KEYS = ("dayType", "startTimeH", "startTimeM", "endTimeH", "endTimeM")
_TIME_RANGE_DAY_TYPES = {0: (0,), 1: (-1,), 2: (-2,), 3: (1, 2, 3, 4, 5, 6, 7)}


def _time_range_whole(config: dict[str, Any]) -> dict[str, Any]:
    """A whole time range in 6.3's form, with the day switches its web UI sends: refused
    when 6.3 would keep it at odds with itself."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    name = config.get("name")
    if not (isinstance(name, str) and name):
        refuse("A time range needs a name.")
    mode = config.get("dayMode")
    if type(mode) is not int or mode not in _TIME_RANGE_DAY_TYPES:
        refuse(
            "A time range's dayMode is 0 (every day), 1 (Monday to Friday), 2 (the weekend) "
            f"or 3 (chosen days), not {mode!r}."
        )
    slots = config.get("timeList")
    if not isinstance(slots, list) or not slots:
        refuse("A time range needs timeList, at least one slot.")
    for slot in slots:
        if not isinstance(slot, dict) or set(slot) != set(_TIME_SLOT_KEYS):
            refuse(f"A time range slot names exactly {', '.join(_TIME_SLOT_KEYS)}.")
        if any(type(slot[key]) is not int for key in _TIME_SLOT_KEYS):
            refuse("A time range slot's day, hours and minutes are whole numbers.")
        if slot["dayType"] not in _TIME_RANGE_DAY_TYPES[mode]:
            refuse(
                f"A time range with dayMode {mode} takes slots with dayType "
                f"{' or '.join(map(str, _TIME_RANGE_DAY_TYPES[mode]))}, not {slot['dayType']}."
            )
    on = {0: range(1, 8), 1: range(1, 6), 2: (6, 7)}.get(mode) or {
        slot["dayType"] for slot in slots
    }
    days = {day: number in on for number, day in enumerate(_TIME_RANGE_DAYS, start=1)}
    odd = sorted(day for day in _TIME_RANGE_DAYS if day in config and config[day] != days[day])
    if odd:
        refuse(
            f"A time range's day switches follow its dayMode and slots; {', '.join(odd)} did not."
        )
    whole = {key: config[key] for key in ("name", "dayMode")}
    whole["timeList"] = [{key: slot[key] for key in _TIME_SLOT_KEYS} for slot in slots]
    return {**whole, **days}


def _refuse_other_time_range_keys(config: dict[str, Any]) -> None:
    other = sorted(set(config) - set(_TIME_RANGE_KEYS))
    if other:
        raise OmadaApiError(
            "A time range on this controller takes only name, dayMode, timeList and the day "
            f"switches dayMon to daySun; it named {', '.join(other)}. Nothing was sent."
        )
    if not config:
        raise OmadaApiError("A change to a time range names what to change. Nothing was sent.")


def _time_range_unkept(sent: dict[str, Any], row: dict[str, Any]) -> list[str]:
    """What a time range read back did not keep (6.3 adds ``ruleId`` to each slot)."""
    unkept = [k for k, v in sent.items() if k != "timeList" and row.get(k) != v]
    after = row.get("timeList")
    slots = sent["timeList"]
    if not (
        isinstance(after, list)
        and len(after) == len(slots)
        and all(_setting_kept(a, s) for a, s in zip(after, slots, strict=True))
    ):
        unkept.append("timeList")
    return sorted(unkept)


#: 6.3's rate limit profile (``setting/profiles/rateLimits``; lab 6.3.0.111, 2026-12-15):
#: a limit in Kbps for each way, sent and read only while its switch is on. The web UI's
#: unit (``downLimitUnit``) is its own: the API takes Kbps and drops the unit, so a 5 sent
#: as Mbps is kept as 5 Kbps. 6.3 answers -33733 for a name the site has and -1001 for
#: FreeSDN's ``downKbps`` / ``upKbps``.
_RATE_LIMIT_KEYS = ("name", "downLimitEnable", "downLimit", "upLimitEnable", "upLimit")


def _refuse_bad_rate_limit(config: dict[str, Any], *, whole: bool) -> None:
    """What 6.3 would drop or read otherwise, refused before sending."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    other = sorted(set(config) - set(_RATE_LIMIT_KEYS))
    if other:
        refuse(
            f"A rate limit on this controller takes only {', '.join(_RATE_LIMIT_KEYS)} "
            f"(limits in Kbps); it named {', '.join(other)}."
        )
    if not config:
        refuse("A change to a rate limit names what to change.")
    name = config.get("name")
    if (whole or "name" in config) and not (isinstance(name, str) and name):
        refuse("A rate limit needs a name.")
    for way in ("down", "up"):
        switch, limit = f"{way}LimitEnable", f"{way}Limit"
        if whole and switch not in config:
            refuse(f"A rate limit names {switch} (true or false).")
        if switch in config and not isinstance(config[switch], bool):
            refuse(f"A rate limit's {switch} is true or false, not {config[switch]!r}.")
        value = config.get(limit)
        if limit in config and (type(value) is not int or value <= 0):
            refuse(f"A rate limit's {limit} is a whole number of Kbps above 0, not {value!r}.")
        if limit in config and config.get(switch) is False:
            refuse(f"A rate limit's {limit} is kept only while {switch} is true.")
        if whole and config.get(switch) is True and limit not in config:
            refuse(f"A rate limit with {switch} on needs {limit}.")


#: 6.3's RADIUS profile, its web UI's form (``setting/radiusProfiles``; lab 6.3.0.111,
#: 2026-12-16): ``authServer`` and, while ``radiusAccountingEnable`` is on, ``acctServer``,
#: each a list of servers (an IPv4 address, a port and a shared secret of 1 to 128
#: visible ASCII characters), and the profile's switches. 6.3 reads the secrets back in
#: clear. It answers -34004 for a name the site has, -34011 for no server, and -1001 for
#: FreeSDN's older form (``authServers`` of host, port and secret), a host name or an IPv6
#: address, a name over 64 characters, an accounting timeout outside 1 to 30 s,
#: accounting on with no server or without ``interimUpdateEnable`` (the web UI always
#: sends it), and a CoA secret; it takes ``acctServer`` with accounting off and drops it. An edit is the web UI's whole body by PATCH, with
#: ``radiusProfileId`` and each server's ``caCert`` and ``clientCert``: a partial body or
#: a key 6.3 only reads (``builtInServer``, ``coaEnable``) answers -1001, a PUT -1600.
_RADIUS_KEYS = (
    "name",
    "authServer",
    "acctServer",
    "radiusAccountingEnable",
    "wirelessVlanAssignment",
    "requireMessageAuthenticator",
    "proxy",
    "interimUpdateEnable",
    "interimUpdateInterval",
    "acctTimeout",
)
_RADIUS_SWITCHES = (
    "radiusAccountingEnable",
    "wirelessVlanAssignment",
    "requireMessageAuthenticator",
    "proxy",
    "interimUpdateEnable",
)
_RADIUS_SERVERS = {
    "authServer": ("radiusServerIp", "radiusPort", "radiusPwd"),
    "acctServer": ("accountingServerIp", "accountingServerPort", "accountingServerPwd"),
}
#: What a profile set in the web UI can carry that FreeSDN cannot send back: RadSec's
#: certificates and the CoA secret are not read back, the built-in server is the
#: controller's own, and 6.3 answers -1001 for each of these switches in an edit, so
#: whether an edit without them keeps one that is on is not known.
_RADIUS_UNSENDABLE = (
    "coaEnable",
    "builtInServer",
    "serverEnable",
    "domainEnable",
    "tunnelReplyEnable",
)


def _refuse_bad_radius(config: dict[str, Any], *, whole: bool) -> None:
    """What 6.3 would refuse, drop or keep for something else, refused before sending."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    other = sorted(set(config) - set(_RADIUS_KEYS))
    if other:
        refuse(
            f"A RADIUS profile on this controller takes only {', '.join(_RADIUS_KEYS)}; "
            f"it named {', '.join(other)}."
        )
    if not config:
        refuse("A change to a RADIUS profile names what to change.")
    name = config.get("name")
    if (whole or "name" in config) and not (isinstance(name, str) and 1 <= len(name) <= 64):
        refuse("A RADIUS profile needs a name of 1 to 64 characters.")
    if whole and "authServer" not in config:
        refuse("A RADIUS profile names its authServer list.")
    for key in _RADIUS_SWITCHES:
        if key in config and not isinstance(config[key], bool):
            refuse(f"A RADIUS profile's {key} is true or false, not {config[key]!r}.")
    for key, (address, port, secret) in _RADIUS_SERVERS.items():
        servers = config.get(key)
        if key not in config:
            continue
        if not isinstance(servers, list) or not servers:
            refuse(f"A RADIUS profile's {key} is a list of one or more servers.")
        for server in servers:
            if not isinstance(server, dict) or set(server) - {address, port, secret}:
                refuse(f"A server in {key} names {address}, {port} and {secret} only.")
            try:
                ipaddress.IPv4Address(server.get(address))
            except ValueError:
                refuse(f"A server's {address} is an IPv4 address, not {server.get(address)!r}.")
            value = server.get(port)
            if type(value) is not int or not 1 <= value <= 65535:
                refuse(f"A server's {port} is 1 to 65535, not {value!r}.")
            shared = server.get(secret)
            if not (
                isinstance(shared, str)
                and 1 <= len(shared) <= 128
                and all("!" <= ch <= "~" for ch in shared)
            ):
                refuse(f"A server's {secret} is 1 to 128 visible ASCII characters.")
    timeout = config.get("acctTimeout")
    if "acctTimeout" in config and (type(timeout) is not int or not 1 <= timeout <= 30):
        refuse(f"A RADIUS profile's acctTimeout is 1 to 30 seconds, not {timeout!r}.")
    interval = config.get("interimUpdateInterval")
    if "interimUpdateInterval" in config and (type(interval) is not int or interval <= 0):
        refuse(f"A RADIUS profile's interimUpdateInterval is seconds above 0, not {interval!r}.")
    if whole:
        _refuse_radius_accounting(config)


def _refuse_radius_accounting(body: dict[str, Any]) -> None:
    """6.3 drops ``acctServer`` while accounting is off and refuses accounting with none."""
    if body.get("radiusAccountingEnable") is True and not body.get("acctServer"):
        raise OmadaApiError(
            "A RADIUS profile with radiusAccountingEnable on needs acctServer. Nothing was sent."
        )
    if body.get("radiusAccountingEnable") is not True and "acctServer" in body:
        raise OmadaApiError(
            "A RADIUS profile's acctServer is kept only while radiusAccountingEnable is true. "
            "Nothing was sent."
        )


def _radius_body(config: dict[str, Any]) -> dict[str, Any]:
    """6.3's form: each server as its web UI sends it (no RadSec, so no certificates)."""
    body = dict(config)
    for key in _RADIUS_SERVERS:
        if key in body:
            body[key] = [
                {**server, "radSecEnable": False, "caCert": "", "clientCert": ""}
                for server in body[key]
            ]
    return body


def _radius_unkept(body: dict[str, Any], row: dict[str, Any]) -> list[str]:
    """What a RADIUS profile read back does not hold of what was sent (6.3 reads no
    certificate back, and sends none here). 5.15 has no RadSec and reads no
    ``radSecEnable`` back: missing, it is off, as sent."""
    unkept = []
    for key, sent in body.items():
        if key == "radiusProfileId":
            continue
        if key in _RADIUS_SERVERS:
            after = row.get(key)
            if not (
                isinstance(after, list)
                and len(after) == len(sent)
                and all(
                    isinstance(a, dict)
                    and all(a.get(f) == s[f] for f in _RADIUS_SERVERS[key])
                    and a.get("radSecEnable", False) == s["radSecEnable"]
                    for a, s in zip(after, sent, strict=True)
                )
            ):
                unkept.append(key)
        elif not _setting_kept(row.get(key), sent):
            unkept.append(key)
    if "acctServer" not in body and row.get("acctServer"):
        unkept.append("acctServer")
    return sorted(unkept)


def _vpn_row(row: dict[str, Any]) -> dict[str, Any]:
    """A 6.3 VPN row with the switch FreeSDN's VPN page reads: ``enabled``, from the
    controller's ``status`` (lab, 2026-12-16)."""
    out = dict(row)
    if isinstance(row.get("status"), bool):
        out.setdefault("enabled", row["status"])
    return out


def _wireguard_peer_row(row: dict[str, Any]) -> dict[str, Any]:
    """A 6.3 WireGuard peer with what the VPN page reads: ``allowedIps`` from
    ``allowAddress`` and ``endpoint`` (host:port, an IPv6 host in brackets) from
    ``endPoint`` and ``endPointPort``."""
    out = _vpn_row(row)
    if isinstance(row.get("allowAddress"), list):
        out.setdefault("allowedIps", list(row["allowAddress"]))
    host, port = row.get("endPoint"), row.get("endPointPort")
    if isinstance(host, str) and host:
        shown = f"[{host}]" if ":" in host else host
        out.setdefault("endpoint", shown if port in (None, "") else f"{shown}:{port}")
    return out


#: A WireGuard key as 6.3 takes one: 44 characters of base64 ending in ``=`` (lab).
_WG_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")
#: What 6.3 takes for a WireGuard interface (its row, less the ``publicKey`` it derives).
_WG_INTERFACE_KEYS = ("name", "status", "mtu", "listenPort", "privateKey", "localIp")
#: What 6.3 takes for a WireGuard peer (its row, less ``interfaceName``).
_WG_PEER_KEYS = (
    "name",
    "status",
    "interfaceId",
    "publicKey",
    "endPoint",
    "endPointPort",
    "allowAddress",
    "presharedKey",
    "keepAlive",
    "comment",
    "existDomain",
)
#: FreeSDN's names for a WireGuard field (create_wireguard_peer's), in 6.3's words.
_WG_ALIASES = {
    "enabled": "status",
    "allowedIps": "allowAddress",
    "persistentKeepalive": "keepAlive",
}


def _split_endpoint(value: Any) -> dict[str, Any]:
    """FreeSDN's ``endpoint`` (``host:port``, an IPv6 host in brackets; empty for none)
    as 6.3's ``endPoint`` and ``endPointPort``."""
    if value in (None, ""):
        return {"endPoint": "", "endPointPort": None}
    text = value if isinstance(value, str) else ""
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif text.count(":") == 1:
        host, _, port = text.partition(":")
    else:
        host, port = text, ""
    if not host or not port.isdigit():
        raise OmadaApiError(
            f"A WireGuard endpoint is host:port (an IPv6 host in brackets), not {value!r}. "
            "Nothing was sent."
        )
    return {"endPoint": host, "endPointPort": int(port)}


def _wireguard_form(config: dict[str, Any], keys: tuple[str, ...], what: str) -> dict[str, Any]:
    """A WireGuard change in 6.3's words (``_WG_ALIASES``; a peer's ``endpoint`` split);
    any other key is refused before sending."""
    form: dict[str, Any] = {}
    for key, value in config.items():
        if key == "endpoint" and "endPoint" in keys:
            parts = _split_endpoint(value)
        else:
            parts = {_WG_ALIASES.get(key, key): value}
        for name, part in parts.items():
            if name not in keys:
                raise OmadaApiError(
                    f"A WireGuard {what} on this controller takes only {', '.join(keys)}; "
                    f"it named {key}. Nothing was sent."
                )
            if name in form:
                raise OmadaApiError(
                    f"A WireGuard {what} change named {name} twice. Nothing was sent."
                )
            form[name] = part
    if not form:
        raise OmadaApiError(
            f"A change to a WireGuard {what} names what to change. Nothing was sent."
        )
    return form


def _refuse_bad_wireguard(form: dict[str, Any], what: str, *, whole: bool) -> None:
    """What 6.3 refuses in a WireGuard interface or peer, refused before sending. A key's
    value is never echoed.

    ``whole``: what the whole body needs (its keys; a peer's endpoint host and port set
    together). Otherwise the values the caller sent: one read back or made by the
    controller is the controller's own (and a recording holds its keys masked)."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"A WireGuard {what}'s {why} Nothing was sent.")

    if whole:
        needed = ("name", "listenPort", "localIp", "privateKey")
        if what == "peer":
            needed = ("name", "interfaceId", "publicKey", "allowAddress")
        for key in needed:
            if form.get(key) in (None, ""):
                refuse(f"{key} is needed.")
        host, port = form.get("endPoint", ""), form.get("endPointPort")
        if what == "peer" and (not isinstance(host, str) or (host == "") != (port is None)):
            refuse("endPoint and endPointPort are both set or both empty.")
        return
    name = form.get("name")
    if "name" in form and not (isinstance(name, str) and name.strip() and len(name) <= 64):
        refuse("name is 1 to 64 characters.")
    for key in ("status", "existDomain"):
        if key in form and not isinstance(form[key], bool):
            refuse(f"{key} is true or false, not {form[key]!r}.")
    for key in ("listenPort", "endPointPort"):
        value = form.get(key)
        if (
            key in form
            and value is not None
            and (type(value) is not int or not 1 <= value <= 65535)
        ):
            refuse(f"{key} is 1 to 65535, not {value!r}.")
    if "mtu" in form and (type(form["mtu"]) is not int or not 576 <= form["mtu"] <= 1500):
        refuse(f"mtu is 576 to 1500, not {form['mtu']!r}.")
    if "localIp" in form:
        try:
            ipaddress.IPv4Address(form["localIp"])
        except ValueError:
            refuse(f"localIp is an IPv4 address with no prefix, not {form['localIp']!r}.")
    for key in ("privateKey", "publicKey"):
        if key in form and not (isinstance(form[key], str) and _WG_KEY.fullmatch(form[key])):
            refuse(f"{key} is 44 characters of base64 ending in '='.")
    shared = form.get("presharedKey")
    if (
        "presharedKey" in form
        and shared != ""
        and not (isinstance(shared, str) and _WG_KEY.fullmatch(shared))
    ):
        refuse("presharedKey is empty or 44 characters of base64 ending in '='.")
    if "allowAddress" in form:
        allowed = form["allowAddress"]
        if not isinstance(allowed, list) or not allowed:
            refuse("allowAddress is a list of one or more networks.")
        for network in allowed:
            try:
                ipaddress.ip_network(network, strict=False)
            except (TypeError, ValueError):
                refuse(f"allowAddress holds networks, not {network!r}.")
    if "keepAlive" in form and (
        type(form["keepAlive"]) is not int or not 0 <= form["keepAlive"] <= 65535
    ):
        refuse(f"keepAlive is 0 to 65535 seconds, not {form['keepAlive']!r}.")
    if "comment" in form and not isinstance(form["comment"], str):
        refuse("comment is text.")


def _wireguard_unkept(body: dict[str, Any], row: dict[str, Any]) -> list[str]:
    """What a WireGuard interface or peer read back does not hold of what was sent
    (6.3 leaves ``endPointPort`` out of a peer with no endpoint)."""
    return sorted(
        key
        for key, sent in body.items()
        if not (key == "endPointPort" and sent is None and row.get(key) is None)
        and not _setting_kept(row.get(key), sent)
    )


#: 6.x's ALG switches, each required in its whole PUT at ``setting/transmission/alg``
#: (lab 6.3.0.111, 2026-12-16: a body without one answers -1001 "Alg parameter [x]
#: should not be null"; PATCH answers -1600). FreeSDN's ``ipsec`` is ``ipSec``.
_ALG_SWITCHES = ("ftp", "h323", "pptp", "sip", "ipSec")
_ALG_ALIASES = {"ipsec": "ipSec"}
#: Keys of 6.3's attack-defense row that describe the controller, never a setting.
_ATTACK_DEFENSE_READ_ONLY_PREFIXES = ("exist", "support")
_ATTACK_DEFENSE_READ_ONLY = ("featureDescription", "resource")
#: 6.3's IDS/IPS setting at ``setting/ips``: changed whole by PATCH (one key alone
#: answers -1001); ``allCategories`` is the controller's list of what can be chosen.
_IPS_KEYS = ("enable", "lowCategories", "mediumCategories", "highCategories")


def _firewall_form(config: dict[str, Any], aliases: dict[str, str], what: str) -> dict[str, Any]:
    """The caller's change in the controller's names: a key named twice is refused."""
    form: dict[str, Any] = {}
    for key, value in config.items():
        name = aliases.get(key, key)
        if name in form:
            raise OmadaApiError(f"The {what} change named {name} twice. Nothing was sent.")
        form[name] = value
    if not form:
        raise OmadaApiError(f"A change to the {what} names what to change. Nothing was sent.")
    return form


#: 6.3's site LED, the ``led`` section of its site settings (lab 6.3.0.111, 2026-12-15):
#: on or off for every device of the site, with no schedule.
_SITE_LED_KEYS = ("enable",)

#: The older firmware's LED schedule (``setting/ledSchedule``) and the type of each key.
_OLDER_LED_SCHEDULE: dict[str, type] = {"enabled": bool, "timeRangeId": str, "ledOn": bool}

#: 6.3's ``mesh`` section of its site settings (``GET setting``; lab 6.3.0.111,
#: 2026-12-16): four switches, taken only whole by PATCH of ``setting`` (one alone answers
#: -1001 "Mesh setting parameter [meshEnable] should not be null", a non-bool -1001, another
#: key "Success" and dropped).
_SITE_MESH_KEYS = ("meshEnable", "autoFailoverEnable", "defGatewayEnable", "fullSector")


#: 6.3's reboot schedule, its web UI's schedule form (``setting/service/rebootSchedules``;
#: lab 6.3.0.111, 2026-12-15): ``type`` 0 runs once and 1 repeats, both by
#: ``occurrence`` (``timingType`` 1 daily, 2 weekly, 3 monthly, 4 yearly, with ``hour``,
#: ``minute``, ``dayOfWeek``, ``dayOfMonth``, ``monthOfYear``); ``status`` on or off;
#: ``deviceMacs`` the devices it reboots. 6.3 answers "Success" to any ``type`` (2
#: included), to an unknown ``occurrence`` key (dropped) and to a malformed MAC (dropped),
#: keeps a well-formed MAC the site does not have, and never reads ``type`` back
#: (lab, 2026-12-15).
_REBOOT_SCHEDULE_KEYS = ("name", "status", "type", "occurrence", "nextExecute", "deviceMacs")
_REBOOT_OCCURRENCE_KEYS = ("timingType", "hour", "minute", "dayOfWeek", "dayOfMonth", "monthOfYear")
_REBOOT_TYPES = (0, 1)
_OMADA_MAC = re.compile(r"[0-9A-F]{2}(?:-[0-9A-F]{2}){5}")


#: 6.3 took a ``nextExecute``, went by ``occurrence`` all the same, and the schedule it had
#: made was then told as a failure (E1815).
_NEXT_RUN_IS_WORKED_OUT = (
    "The controller works out a reboot schedule's next run from its occurrence, and does not "
    "take nextExecute. Leave it out. Nothing was sent."
)


def _refuse_bad_reboot_schedule(config: dict[str, Any]) -> None:
    """What 6.3 would take and drop, or take for something else, refused before sending."""

    def refuse(why: str) -> NoReturn:
        raise OmadaApiError(f"{why} Nothing was sent.")

    other = sorted(set(config) - set(_REBOOT_SCHEDULE_KEYS))
    if other:
        refuse(
            "A reboot schedule on this controller takes only "
            f"{', '.join(_REBOOT_SCHEDULE_KEYS)}; it named {', '.join(other)}."
        )
    if "type" not in config:
        refuse(
            "This controller does not say whether a reboot schedule runs once or repeats; "
            "a schedule must name type (0 once, 1 repeating)."
        )
    kind = config["type"]
    if type(kind) is not int or kind not in _REBOOT_TYPES:
        refuse(f"A reboot schedule's type is 0 (once) or 1 (repeating), not {kind!r}.")
    if "status" in config and not isinstance(config["status"], bool):
        refuse(f"A reboot schedule's status is true or false, not {config['status']!r}.")
    occurrence = config.get("occurrence")
    if "occurrence" in config:
        if not isinstance(occurrence, dict):
            refuse("A reboot schedule's occurrence is an object.")
        other = sorted(set(occurrence) - set(_REBOOT_OCCURRENCE_KEYS))
        if other:
            refuse(
                "A reboot schedule's occurrence takes only "
                f"{', '.join(_REBOOT_OCCURRENCE_KEYS)}; it named {', '.join(other)}."
            )
        wrong = sorted(k for k, v in occurrence.items() if type(v) is not int)
        if wrong:
            refuse(f"A reboot schedule's occurrence takes whole numbers; {', '.join(wrong)} not.")
    macs = config.get("deviceMacs", [])
    if not isinstance(macs, list) or not all(
        isinstance(mac, str) and _OMADA_MAC.fullmatch(mac) for mac in macs
    ):
        refuse(
            "A reboot schedule's deviceMacs is a list of MACs in the controller's form "
            "(AA-BB-CC-DD-EE-FF)."
        )


#: A PoE schedule of 5.15.24.18 and 6.3.0.111 (their class ``PortScheduleVO`` and web form;
#: lab 6.3.0.111, 2026-12-29): ``poeScheduleType`` 0 supplies power in the time range
#: ``turnOnTime`` names, 1 restarts the PoE ports at ``occurrence`` (as in a reboot
#: schedule); ``portsMap`` is {switch MAC: [ports]}. The controller drops another key and
#: answers "Success". It takes a schedule only whole, and checks too little: a PUT that
#: names a time range it does not hold is answered -33603 and deletes the schedule, and a
#: restart without ``occurrence`` is stored and has every later read of the list fail.
_POE_SCHEDULE_KEYS = ("name", "status", "poeScheduleType", "turnOnTime", "occurrence", "portsMap")
#: The least and the most of each number of an ``occurrence``.
_OCCURRENCE_BOUNDS = {
    "timingType": (1, 4),
    "hour": (0, 23),
    "minute": (0, 59),
    "dayOfWeek": (0, 6),
    "dayOfMonth": (1, 31),
    "monthOfYear": (1, 12),
}
#: What a daily, weekly, monthly and yearly one has to name besides the time.
_OCCURRENCE_NEEDS = {
    1: (),
    2: ("dayOfWeek",),
    3: ("dayOfMonth",),
    4: ("monthOfYear", "dayOfMonth"),
}


def _poe_schedule_whole(config: dict[str, Any]) -> dict[str, Any]:
    """A whole PoE schedule in the controller's form: refused where the controller would
    refuse it, drop a part of it or be harmed by it (``_POE_SCHEDULE_KEYS``)."""

    def refuse(why: str) -> NoReturn:
        raise OmadaRefusedError(f"{why} Nothing was sent.")

    other = sorted(set(config) - set(_POE_SCHEDULE_KEYS) - {"scheduleType"})
    if other:
        refuse(
            "A PoE schedule on this controller takes only "
            f"{', '.join(_POE_SCHEDULE_KEYS)}; it named {', '.join(other)}."
        )
    if config.get("scheduleType", 0) != 0:
        refuse("A PoE schedule's scheduleType is 0.")
    name = config.get("name")
    if not (isinstance(name, str) and name == name.strip(" ") and 1 <= len(name) <= 128):
        refuse("A PoE schedule needs a name of 1 to 128 characters, no space at either end.")
    status = config.get("status", True)
    if not isinstance(status, bool):
        refuse(f"A PoE schedule's status is true or false, not {status!r}.")
    kind = config.get("poeScheduleType")
    if type(kind) is not int or kind not in (0, 1):
        refuse(
            "A PoE schedule's poeScheduleType is 0 (power in a time range) or 1 (restart at a "
            f"time), not {kind!r}."
        )
    ports = config.get("portsMap")
    if not (
        isinstance(ports, dict)
        and all(isinstance(mac, str) and _MAC.fullmatch(mac) for mac in ports)
        and all(
            isinstance(of_one, list) and of_one and all(type(port) is int for port in of_one)
            for of_one in ports.values()
        )
    ):
        refuse("A PoE schedule needs portsMap, the port numbers by the MAC of their switch.")
    body: dict[str, Any] = {
        "name": name,
        "status": status,
        "scheduleType": 0,
        "poeScheduleType": kind,
        "portsMap": {_omada_mac(mac): of_one for mac, of_one in ports.items()},
    }
    if kind == 0:
        time_range = config.get("turnOnTime")
        if not (isinstance(time_range, str) and time_range):
            refuse("A PoE schedule of type 0 needs turnOnTime, the id of a time range.")
        return body | {"turnOnTime": time_range}
    occurrence = config.get("occurrence")
    if not isinstance(occurrence, dict):
        refuse("A PoE schedule of type 1 needs occurrence, the time of the restart.")
    needed = {"timingType", "hour", "minute"}
    timing = occurrence.get("timingType")
    needed |= set(_OCCURRENCE_NEEDS.get(timing, ()) if isinstance(timing, int) else ())
    wrong = sorted(
        key
        for key in needed | set(occurrence)
        if key not in _OCCURRENCE_BOUNDS
        or type(occurrence.get(key)) is not int
        or not _OCCURRENCE_BOUNDS[key][0] <= occurrence[key] <= _OCCURRENCE_BOUNDS[key][1]
    )
    if wrong:
        refuse(f"A PoE schedule's occurrence is wrong, or not complete, in {', '.join(wrong)}.")
    return body | {"occurrence": occurrence}


#: What FreeSDN's settings reads show in place of a password
#: (``services/adapter_omada_system._scrub``): never sent as one.
_REDACTED_PASSWORD = SETTINGS_MARK


#: FreeSDN's voucher request (``VoucherCreateIn``).
_VOUCHER_REQUEST_KEYS = frozenset(
    {"quantity", "duration_hours", "speed_limit_down", "speed_limit_up", "data_limit_mb", "note"}
)


def _voucher_stamp() -> str:
    """When a voucher group is made (UTC, to the millisecond), for its name: 6.3 refuses a
    name it already has (-42059 "Duplicated voucher group name"); the note goes in the
    group's description."""
    return datetime.now(UTC).strftime("%Y%m%d-%H%M%S.%f")[:-3]


#: The longest voucher group description 6.3's web UI takes.
_VOUCHER_NOTE_MAX = 256


def _voucher_group_body(config: dict[str, Any]) -> dict[str, Any]:
    """FreeSDN's voucher request as 6.3's voucher group (its web UI's form; lab 6.3.0.111).

    One-use vouchers (``type`` 0, ``maxUsers`` 1) with six-digit codes, valid on every
    portal at any time; ``duration`` in minutes, counted from a client's first use
    (``durationType`` 1, the UI's default). Speeds go in Kbps, the unit the API takes
    (the UI turns Mbps into Kbps itself); ``trafficLimitFrequency`` 0 is the total cap
    (1 is the UI's ``Day``).
    """
    other = sorted(set(config) - _VOUCHER_REQUEST_KEYS)
    if other:
        raise OmadaApiError(
            f"A voucher request names fields Omada vouchers do not have: {', '.join(other)}. "
            "Nothing was sent."
        )
    note = str(config.get("note") or "")
    if len(note) > _VOUCHER_NOTE_MAX:
        raise OmadaApiError(
            f"A voucher note can hold at most {_VOUCHER_NOTE_MAX} characters on the "
            f"controller; this one has {len(note)}. Nothing was sent."
        )
    body: dict[str, Any] = {
        "name": f"FreeSDN {_voucher_stamp()}",
        "description": note,
        "amount": int(config.get("quantity", 1)),
        "codeLength": 6,
        "codeForm": [0],
        "type": 0,
        "maxUsers": 1,
        "logout": True,
        "durationType": 1,
        "duration": int(config.get("duration_hours", 24)) * 60,
        "upTimeLimitEnable": False,
        "voucherValidityEnable": False,
        "validityType": 0,
        "applyToAllPortals": True,
        "portalIds": [],
    }
    for key, field in (("speed_limit_down", "downLimit"), ("speed_limit_up", "upLimit")):
        value = config.get(key)
        body[f"{field}Enable"] = value is not None
        if value is not None:
            body[field] = int(value)
    data_mb = config.get("data_limit_mb")
    body["trafficLimitEnable"] = data_mb is not None
    if data_mb is not None:
        body["trafficLimit"] = int(data_mb)
        body["trafficLimitFrequency"] = 0
    return body


def _voucher_group_unkept(body: dict[str, Any], stored: dict[str, Any]) -> list[str]:
    """What a voucher group read back did not keep of what was sent."""
    unkept = [] if stored.get("totalCount") == body["amount"] else ["amount"]
    checked = ["duration", "durationType", "downLimitEnable", "upLimitEnable"]
    checked += ["trafficLimitEnable", "downLimit", "upLimit", "trafficLimit"]
    # One use per code, and the cap's period: a voucher kept otherwise lets more in.
    checked += ["type", "maxUsers", "trafficLimitFrequency", "description"]
    unkept += [k for k in checked if k in body and stored.get(k) != body[k]]
    return sorted(unkept)


#: 6.3's controller general settings (``controller/setting`` ``general``).
_GENERAL_KEYS = ("name", "timeZone", "region", "dst", "ntpEnable", "ntpServers")

#: 6.3's mail server form (``controller/setting`` ``mailServer``; the web UI's fields).
_MAIL_SERVER_KEYS = (
    "smtpEnable",
    "smtpServer",
    "smtpPort",
    "sslEnable",
    "authEnable",
    "username",
    "password",
    "senderAddress",
)


def _merged_settings(stored: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    """``stored`` with ``change`` applied, nested objects merged key by key (6.3 replaces
    a settings object whole, so what the change does not name must be sent as it is)."""
    merged = dict(stored)
    for key, value in change.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _merged_settings(merged[key], value)
        else:
            merged[key] = value
    return merged


def _shown_masked(value: Any) -> bool:
    """Whether the controller reads a value back as asterisks only."""
    return isinstance(value, str) and only_asterisks(value)


def _masked_in(body: Any, path: str = "") -> list[str]:
    """Where ``body`` holds the sign for a hidden value, the controller's asterisks or
    FreeSDN's own: sent, it would become the value."""
    if isinstance(body, dict):
        parts = [(f"{path}.{key}" if path else str(key), item) for key, item in body.items()]
    elif isinstance(body, list):
        parts = [(f"{path}[{index}]", item) for index, item in enumerate(body)]
    else:
        return [path] if body == _REDACTED_PASSWORD or _shown_masked(body) else []
    return [where for name, item in parts for where in _masked_in(item, name)]


def _without_marks(config: dict[str, Any]) -> dict[str, Any]:
    """``config`` without what FreeSDN's read of these settings shows as hidden
    (``***redacted***``): a form sending it back has no new value, so the stored one stays."""
    return {
        key: _without_marks(value) if isinstance(value, dict) else value
        for key, value in config.items()
        if value != _REDACTED_PASSWORD
    }


_MAC_ADDRESS = re.compile(r"[0-9A-Fa-f]{2}(?:[-:.]?[0-9A-Fa-f]{2}){5}")


def _same_value(after: Any, sent: Any) -> bool:
    """Equal, or the same number or MAC address in another spelling."""
    if after == sent:
        return True
    if isinstance(after, bool) or isinstance(sent, bool):
        return False
    if not isinstance(after, (int, float, str)) or not isinstance(sent, (int, float, str)):
        return False
    now, asked = str(after), str(sent)
    if _MAC_ADDRESS.fullmatch(now) and _MAC_ADDRESS.fullmatch(asked):
        return re.sub("[-:.]", "", now).lower() == re.sub("[-:.]", "", asked).lower()
    return now == asked


def _setting_kept(
    after: Any,
    sent: Any,
    key: str = "",
    *,
    secrets_read_back: bool = True,
    any_order: bool = False,
) -> bool:
    """Whether a value read back holds what was sent (a nested object: every key sent, also
    of each object in a list, to which the controller adds its own id). One read back
    masked says nothing and is not a failure.

    Without ``secrets_read_back``, a secret (by its ``key``) that is not read back says
    nothing either, and a password, community or secret is not compared at all: a hash of
    it is not what was sent. Only a text is one: a password's shortest length is a number.
    ``any_order``: a list may read back in another order."""

    def kept(now: Any, value: Any, name: str = key) -> bool:
        return _setting_kept(
            now, value, name, secrets_read_back=secrets_read_back, any_order=any_order
        )

    if not secrets_read_back and key and (sent is None or isinstance(sent, str)):
        if any(word in key.lower() for word in _UNREAD_SECRET_WORDS):
            return True
        if after in (None, "") and key_is_sensitive(key):
            return True
    if isinstance(sent, dict):
        now_there = {} if after is None else after
        return isinstance(now_there, dict) and all(
            kept(now_there.get(name), value, name) for name, value in sent.items()
        )
    if isinstance(sent, list) and isinstance(after, list) and len(after) == len(sent):
        if not any_order:
            return all(kept(now, value) for now, value in zip(after, sent, strict=True))
        left = list(after)
        for value in sent:
            at = next((i for i, now in enumerate(left) if kept(now, value)), None)
            if at is None:
                return False
            del left[at]
        return True
    return _same_value(after, sent) or _shown_masked(after)


#: One switch port as 5.15, 6.2 and 6.3 take it, at ``PATCH switches/{mac}/ports/{port}``:
#: ONE FLAT object, always sent whole (read 2026-12-22 from the request classes and web
#: pages of lab controllers 5.15.24.18, 6.2.14.11 and 6.3.0.111; no switch hangs on the
#: lab, so no write was recorded). A key the controller does not know is dropped and
#: answered "Success": ``profileOverrides``, ``enable`` and ``{"poe": {"enable": x}}``
#: changed nothing and were shown as done (E571).
#:
#: A port follows its port profile until ``profileOverrideEnable`` is on; from then on
#: every setting of ``_PORT_OWN`` is the port's own and goes along with each change.
#: ``profileVlanOverrideEnable`` is the same for ``_PORT_VLANS``. 5.15 has neither that
#: flag nor a VLAN on a port: there the VLANs are the profile's.
_PORT_OWN = (
    "poe",
    "flowControlEnable",
    "eeeEnable",
    "bandWidthCtrlType",
    "bandCtrl",
    "stormCtrl",
    "dot1x",
    "portIsolationEnable",
    "lldpMedEnable",
    "topoNotifyEnable",
    "loopbackDetectEnable",
    "loopbackDetectVlanBasedEnable",
    "spanningTreeEnable",
    "spanningTreeSetting",
    "igmpSnoopingEnable",
    "igmpFastLeaveEnable",
    "mldFastLeaveEnable",
    "fastLeaveEnable",
    "dhcpL2RelaySettings",
    "qosQueueEnable",
    "queueId",
)
_PORT_LINK = ("linkSpeed", "duplex", "fecMode", "fecLinkPeerApplyEnable")
_PORT_QOS = ("dot1pPriority", "trustMode")
_PORT_VLANS = (
    "nativeNetworkId",
    "nativeBridgeVlan",
    "networkTagsSetting",
    "tagNetworkIds",
    "tagBridgeVlanMap",
    "untagNetworkIds",
    "untagBridgeVlanMap",
    "voiceNetworkEnable",
    "voiceNetworkId",
    "voiceBridgeVlan",
    "voiceDscpEnable",
    "voiceDscp",
)
_PORT_VLAN_LISTS = ("tagNetworkIds", "tagBridgeVlanMap", "untagNetworkIds", "untagBridgeVlanMap")
#: Every field of a read port that a write of it needs.
_PORT_READ = (
    "name",
    "disable",
    "tagIds",
    "portAlertEnable",
    "profileId",
    "profileOverrideEnable",
    "profileVlanOverrideEnable",
    "operation",
    "supportPoe",
    "configStack",
    "configMlagPeerLink",
    "configMlagDad",
    "fecSupport",
    *_PORT_OWN,
    *_PORT_LINK,
    *_PORT_QOS,
    *_PORT_VLANS,
)
#: The keys of a port's nested settings (a read carries more, such as ``limitRange``) and
#: the value the page sends where the port has none; no value: the key is left out.
_PORT_NESTED: dict[str, dict[str, Any]] = {
    "bandCtrl": {
        "egressEnable": False,
        "egressLimit": None,
        "egressUnit": 1,
        "ingressEnable": False,
        "ingressLimit": None,
        "ingressUnit": 1,
    },
    "stormCtrl": {
        "rateMode": None,
        "unknownUnicastEnable": False,
        "unknownUnicast": None,
        "multicastEnable": False,
        "multicast": None,
        "broadcastEnable": False,
        "broadcast": None,
        "action": 0,
        "recoverTime": 3600,
    },
    "spanningTreeSetting": {
        "priority": 128,
        "extPathCost": 0,
        "intPathCost": 0,
        "edgePort": False,
        "p2pLink": 0,
        "loopProtect": None,
        "rootProtect": None,
        "tcGuard": None,
        "bpduProtect": None,
        "bpduFilter": None,
        "bpduForward": None,
        "instanceEnable": None,
        "instances": None,
    },
    "dhcpL2RelaySettings": dict.fromkeys(("enable", "format", "circuitId", "remoteId")),
}
#: FreeSDN's words for what is on or off on a port, and the controller's.
_PORT_SWITCHES = {
    "spanning_tree": "spanningTreeEnable",
    "loopback_detection": "loopbackDetectEnable",
    "port_isolation": "portIsolationEnable",
    "lldp_med": "lldpMedEnable",
    "flow_control": "flowControlEnable",
    "eee": "eeeEnable",
}
#: FreeSDN's words for a port's numbers, the controller's, and the highest of each.
_PORT_NUMBERS = {
    "dot1x": ("dot1x", 2),
    "link_speed": ("linkSpeed", 9),
    "duplex": ("duplex", 2),
}
_PORT_VLAN_WORDS = ("native_network_id", "tagged_network_ids", "voice_network_id")
#: Every word a change can have, and the fields a read has to show it in afterwards.
_PORT_WORDS: dict[str, tuple[str, ...]] = {
    "name": ("name",),
    "enabled": ("disable",),
    "profile_id": ("profileId",),
    "native_network_id": ("nativeNetworkId",),
    "tagged_network_ids": ("networkTagsSetting", "tagNetworkIds"),
    "voice_network_id": ("voiceNetworkEnable", "voiceNetworkId"),
    "poe_enabled": ("poe",),
    **{word: (key,) for word, key in _PORT_SWITCHES.items()},
    **{word: (key,) for word, (key, _) in _PORT_NUMBERS.items()},
    "rate_limit": ("bandWidthCtrlType", "bandCtrl"),
    "storm_control": ("bandWidthCtrlType",),
    "follow_again": ("profileOverrideEnable",),
}
_PORT_NAME = re.compile(r'[^ ?"]|[^ ?"][^?"]{0,126}[^ ?"]')
#: How long to wait before each read of a changed port, until it shows the change (seconds).
_PORT_READ_BACK_WAITS = (0, 0.5, 0.5)
#: How many ports are written from one read of the switch's list. With one request a
#: second the 48th was written from a read 40 seconds old, and a VLAN somebody had
#: changed on the controller meanwhile was put back.
_PORTS_A_READ = 5
#: Nor is a port written from a read, of it or of its profile, that is older (seconds): a
#: slow controller takes longer for five ports.
_PORT_READ_AGE = 5.0
#: How long a port that is switched off and on again stays off, and how long each further
#: try to switch it on again waits (seconds).
_PORT_OFF_SECONDS = 2.0
_PORT_ON_RETRY_WAITS = (2.0, 3.0)
#: What the whole of that may take, and of it to read the port and switch it off, and one
#: try to switch it on. No further try is begun that would not end in time: a page has the
#: answer after 60 seconds at the latest, or shows an error of its own. The switch-on never
#: has less than the switch-off: a controller that took longer than a second to read a port
#: was still told "off" and then never "on" (E1862).
_BOUNCE_SECONDS = 40.0
_BOUNCE_OFF_SECONDS = 11.0
_BOUNCE_ON_SECONDS = 11.0
#: What a port still has to have of a time limit to be begun, and what is kept of it to
#: read the written ones back (seconds).
_PORT_WRITE_SECONDS = 4.0
_PORTS_READ_BACK_SECONDS = 4.0
#: A logout inside a time limit, which may be over by then.
_LOGOUT_SECONDS = 3.0


@dataclass
class SwitchPorts:
    """Ports of one switch as read for a change, by number, and their profiles."""

    rows: dict[int, Any]
    #: They came with the switch's list, which has every setting of a port.
    whole: bool
    #: The port profiles asked for so far, by id; an error where there was no answer.
    profiles: dict[str, Any] = dataclass_field(default_factory=dict)
    #: When each of those was answered (``time.monotonic``), and the rows.
    profiles_read_at: dict[str, float] = dataclass_field(default_factory=dict)
    read_at: float = dataclass_field(default_factory=time.monotonic)
    #: How many ports were written since the rows were read.
    written: int = 0
    #: The port that was read alone last.
    alone: int | None = None


@contextlib.asynccontextmanager
async def _in_time() -> AsyncIterator[None]:
    """End what is done inside with the time limit of the page request or the schedule it
    is for (``io_policy.time_limit``), as a request that timed out."""
    try:
        async with asyncio.timeout(io_policy.time_left()) as limit:
            yield
    except TimeoutError as exc:
        kind = OmadaOwnTimeoutError if limit.expired() else OmadaTimeoutError
        raise kind("Request timed out", adapter_id="omada") from exc


def controller_gone(exc: BaseException | None) -> bool:
    """Whether what comes after ``exc`` would fail the same way: the controller does not
    answer, or does not let FreeSDN in."""
    return isinstance(
        exc,
        (
            AdapterConnectionError,
            AdapterTimeoutError,
            AdapterRateLimitError,
            AdapterAuthenticationError,
        ),
    )


#: After which waits a batch adoption is looked for in the list of the site.
_ADOPTION_READ_WAITS = (1.0, 2.0, 4.0, 8.0)


def _each_once(macs: Iterable[str]) -> list[str]:
    """Each device or client once, however its MAC is written: ``aa:bb`` and ``AA-BB`` were
    two, and one device was restarted twice (review of 2026-12-29)."""
    first: dict[str, str] = {}
    for mac in macs:
        first.setdefault(_omada_mac(mac), mac)
    return list(first.values())


def _why_not_adopted(row: dict[str, Any] | None, *, all_read: bool) -> AdapterError | None:
    """Why a device that the controller was to adopt is not adopted, by its row in the
    device list of the site; None once it is, or is being adopted. The numbers are those of
    ``DEVICE_STATUS_MAP``. ``all_read``: the list was read to its end."""
    if row is None and not all_read:
        return OmadaUnsettledWriteError(
            "The controller took the request, but it lists more devices than FreeSDN reads"
        )
    if row is None:
        return OmadaRefusedError("The controller does not list it in this site")
    status = row.get("status")
    if status in (24, 25):
        return OmadaRefusedError("The controller says that its adoption failed")
    if status in (2, 20, 21, 26, 27) or (status is None and row.get("statusCategory") in (None, 2)):
        return OmadaUnsettledWriteError(
            "The controller still lists it as waiting for its adoption, and may adopt it yet"
        )
    return None


#: Where a device of each kind is moved to another site (``cmd/<this>/move``).
_MOVED_AT = {"ap": "eaps", "switch": "switches", "gateway": "gateways", "olt": "olts"}


#: An access point's radios, as ``radioSetting<band>``, and their number in its list of
#: channels. A width goes as a code, and so does how the power is chosen (E571: the
#: request classes of 5.15.24.18 and 6.3.0.111).
_RADIO_IDS = {"2g": 0, "5g": 1, "5g2": 2, "6g": 3}
RADIO_WIDTHS = {20: "2", 40: "3", 80: "5", 160: "7", 240: "9", 320: "10"}
_RADIO_POWER = {"custom": 3, "auto": 4}
#: What the controller's page sends of a radio.
_RADIO_FIELDS = (
    "radioEnable",
    "wirelessMode",
    "channelRange",
    "channelWidth",
    "channel",
    "txPowerLevel",
    "txPower",
    "freq",
)


def radio_channel(radio: dict[str, Any]) -> Any:
    """The channel a radio's settings name. ``channel`` is a number in the controller's
    own list of channels (E571: shown as the channel, and sent back as one); the
    frequency in MHz beside it says which channel that is, and 0 is automatic."""
    freq = radio.get("freq")
    if type(freq) is not int or freq < 2412:
        return radio.get("channel")
    if freq == 2484:
        return 14
    base = 2407 if freq < 5000 else 5000 if freq < 5950 else 5950
    return (freq - base) // 5


def radio_width(code: Any) -> int | None:
    """``channelWidth`` of a radio's settings in MHz. None for 4, 6 and 8, with which the
    access point chooses a width up to 40, 80 or 160 MHz, and for a code not known."""
    return next((mhz for mhz, known in RADIO_WIDTHS.items() if str(code) == known), None)


def _refuse_write(why: str) -> NoReturn:
    """Refuse a write to a switch or gateway port or an access point before it is sent."""
    raise OmadaRefusedError(f"{why} Nothing was sent.")


#: One gateway port as ``PUT gateways/{mac}/ports`` takes it, sent whole by the controller's
#: page: mirroring, limits, loopback control and isolation that are not in the body are
#: stored as not set. The port list of ``PATCH gateways/{mac}`` replaces a port with what it
#: is sent and knows no ``poeMode``: a PoE change sent there set nothing and took the port's
#: other settings along (E1127; read in the request classes of 5.15.24.18, which has no
#: ``tagSet``, and 6.3.0.111 and in the page of 6.3; no gateway hangs on the lab, so no write
#: was recorded).
_GATEWAY_PORT = (
    "port",
    "linkSpeed",
    "duplex",
    "mirrorEnable",
    "mirroredPorts",
    "mirrorMode",
    "pvid",
    "flowControl",
    "status",
    "loopbackControl",
    "portIsolationEnable",
    "bandWidthCtrlType",
    "bandCtrl",
    "stormCtrl",
    "dslSettings",
    "poeMode",
    "tagSet",
)


def _refuse_bad_port_change(change: dict[str, Any]) -> None:
    """A change ``change_switch_port`` cannot make, refused before anything is read."""

    def is_id(value: Any) -> bool:
        return isinstance(value, str) and bool(value)

    def is_rate(value: Any) -> bool:
        return value is None or (type(value) is int and value >= 64)

    other = sorted(set(change) - set(_PORT_WORDS))
    if other or not change:
        _refuse_write(
            f"A change to a switch port can name {', '.join(_PORT_WORDS)}; it named "
            f"{', '.join(other) or 'nothing'}."
        )
    for key in ("enabled", "poe_enabled", *_PORT_SWITCHES):
        if key in change and not isinstance(change[key], bool):
            _refuse_write(f"The {key} of a switch port is true or false.")
    for key, (_, highest) in _PORT_NUMBERS.items():
        if key in change and not (type(change[key]) is int and 0 <= change[key] <= highest):
            _refuse_write(f"The {key} of a switch port is a whole number from 0 to {highest}.")
    name = change.get("name", "-")
    if not isinstance(name, str) or not _PORT_NAME.fullmatch(name):
        _refuse_write(
            "The name of a switch port has 1 to 128 characters, no question or quotation "
            "mark, and no space at either end."
        )
    for key in ("profile_id", "native_network_id"):
        if key in change and not is_id(change[key]):
            _refuse_write(f"The {key} of a switch port is an id the controller gave.")
    voice = change.get("voice_network_id")
    if voice is not None and not is_id(voice):
        _refuse_write("The voice_network_id of a switch port is a network's id, or null for none.")
    tagged = change.get("tagged_network_ids", "all")
    if tagged != "all" and not (isinstance(tagged, list) and all(map(is_id, tagged))):
        _refuse_write('The tagged_network_ids of a switch port are a list of ids, or "all".')
    limit = change.get("rate_limit")
    if limit is not None and not (
        isinstance(limit, dict)
        and limit
        and set(limit) <= {"ingress_kbps", "egress_kbps"}
        and all(map(is_rate, limit.values()))
    ):
        _refuse_write(
            "The rate_limit of a switch port is null for none, or ingress_kbps and egress_kbps: "
            "64 or more, or null for no limit that way."
        )
    if change.get("storm_control") is not None:
        _refuse_write("The storm_control of a switch port can only be null, which turns it off.")
    if "follow_again" in change and not (
        isinstance(change["follow_again"], dict)
        and set(change) == {"follow_again", "poe_enabled"}
        and change["poe_enabled"]
    ):
        _refuse_write("A switch port follows its profile again only when its PoE comes back.")


def _port_has_vlans(port: dict[str, Any]) -> bool:
    """Whether this controller keeps VLANs on a port (6.x), not only in its profile."""
    return any(port.get(k) is not None for k in ("profileVlanOverrideEnable", "networkTagsSetting"))


def _has_own_vlans(port: dict[str, Any], profile: dict[str, Any]) -> bool:
    """Whether a port's own VLANs are in force, and not its profile's: the flag says so,
    or (6.x) the profile has none. 5.15 has neither the flag nor VLANs on a port."""
    own = port.get("profileVlanOverrideEnable")
    if own is None:
        own = port.get("networkTagsSetting") is not None
    return bool(own) or profile.get("vlanConfigEnable") is False


def tagged_mode(values: dict[str, Any]) -> str | None:
    """Which networks a port or a port profile carries tagged: "all", "none", or those
    of its "list"; None when the read does not say. An empty list beside "all" is not
    "none" (E571: such a port was recorded as one without tagged VLANs)."""
    setting = values.get("networkTagsSetting")
    if type(setting) is int:
        return {0: "all", 1: "none", 2: "list"}.get(setting)
    return "list" if values.get("tagNetworkIds") else None


def profile_tagged_mode(profile: dict[str, Any]) -> str | None:
    """:func:`tagged_mode` of a port profile; None for one without VLANs (6.x).

    5.15 has lists and no setting. Its built-in profile for all networks has the type 0,
    by which its page knows it."""
    if profile.get("vlanConfigEnable") is False:
        return None
    mode = tagged_mode(profile)
    if mode or {"networkTagsSetting", "vlanConfigEnable"} & set(profile):
        return mode
    if str(profile.get("type")) == "0":
        return "all"
    return "none" if profile.get("tagNetworkIds") == [] else None


def port_as_in_force(port: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    """A port as read, with the VLANs in force on it and its ``taggedMode``: its own, or
    its profile's while it follows that, as the controller's page shows them."""
    own = _has_own_vlans(port, profile)
    vlans = port if own else profile
    mode = tagged_mode(port) if own else profile_tagged_mode(profile)
    # Never the list of the one beside the setting of the other.
    tags = (vlans.get("tagNetworkIds") or []) if mode == "list" else []
    return {**port, **_held(vlans, _PORT_VLANS), "tagNetworkIds": tags, "taggedMode": mode}


def _refuse_port_not_sent_whole(port: Any, port_id: int, change: dict[str, Any]) -> None:
    """A port whose whole object FreeSDN cannot build, or that cannot take the change.

    The object is replaced whole, so a LAG, mirror or stack port sent without its group
    could leave it."""
    if isinstance(port, AdapterError):
        raise port
    if not isinstance(port, dict) or not port.get("profileId"):
        _refuse_write(f"The controller did not answer all settings of port {port_id}.")
    operation = str(port.get("operation") or "switching").lower()
    kind = {"switching": "", "aggregating": "part of a LAG", "mirroring": "a mirror port"}.get(
        operation, f"in the mode {operation}"
    )
    if port.get("configStack"):
        kind = "a stack port"
    if port.get("configMlagPeerLink") or port.get("configMlagDad"):
        kind = "a link between M-LAG switches"
    if kind:
        _refuse_write(
            f"Port {port_id} is {kind}, and FreeSDN writes only ordinary switch ports. Change "
            "it on the controller."
        )
    if not _port_has_vlans(port) and set(_PORT_VLAN_WORDS) & set(change):
        _refuse_write(
            "On this controller version a switch port has no VLANs of its own: they come from "
            "its port profile. Give the port another profile, or change the profile."
        )
    if change.get("poe_enabled") and port.get("supportPoe") is False:
        _refuse_write(f"Port {port_id} cannot supply PoE.")


def _port_now(
    port: dict[str, Any], profile: dict[str, Any], *, own: bool, own_vlans: bool
) -> dict[str, Any]:
    """The settings in force on a port: its profile's where the port follows it, as the
    controller's page fills them in (what the profile has no value for is the port's)."""
    now = {k: port.get(k) for k in (*_PORT_OWN, *_PORT_LINK, *_PORT_QOS, *_PORT_VLANS)}
    followed: tuple[str, ...] = () if own else (*_PORT_OWN, *_PORT_QOS)
    if not own_vlans:
        followed = (*followed, *_PORT_VLANS)
        # Never the profile's networks next to the lists the port had before.
        now |= dict.fromkeys((*_PORT_VLAN_LISTS, "nativeBridgeVlan", "voiceBridgeVlan"))
    now |= {k: profile[k] for k in followed if profile.get(k) is not None}
    if not own and profile.get("poe") == 2:  # "as set on the device"
        now["poe"] = port.get("poe")
    if port.get("supportPoe") is False:
        now["poe"] = None
    return now


def _port_changed(now: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    """``now`` with ``change`` made; refused where that would switch something else off.

    Off, for what the port has no value for (its switch cannot do it), is nothing to do."""
    new = dict(now)
    for word, key in _PORT_SWITCHES.items():
        if word in change and (change[word] or now[key] is not None):
            new[key] = change[word]
    for word, (key, _) in _PORT_NUMBERS.items():
        if word in change:
            new[key] = change[word]
    if "poe_enabled" in change and (now["poe"] is not None or change["poe_enabled"]):
        new["poe"] = int(change["poe_enabled"])

    # Port based or VLAN based: FreeSDN's switch is one for both.
    if change.get("loopback_detection") is False and now["loopbackDetectVlanBasedEnable"]:
        new["loopbackDetectVlanBasedEnable"] = False
    elif change.get("loopback_detection") and now["loopbackDetectVlanBasedEnable"]:
        new["loopbackDetectEnable"] = now["loopbackDetectEnable"]

    def both(values: dict[str, Any]) -> bool:
        loops = values["loopbackDetectEnable"] or values["loopbackDetectVlanBasedEnable"]
        return bool(values["spanningTreeEnable"] and loops)

    if both(new) and not both(now):
        # One choice on the controller's page: off, loopback detection or spanning tree.
        other = "spanning tree" if now["spanningTreeEnable"] else "loopback detection"
        _refuse_write(
            "A port can have spanning tree or loopback detection on, not both. Switch "
            f"{other} off in the same change."
        )

    if change.get("link_speed") == 0 and "duplex" not in change:
        new["duplex"] = 0
    if {"link_speed", "duplex"} & set(change) and bool(new["linkSpeed"]) != bool(new["duplex"]):
        _refuse_write(
            "A port with a fixed speed needs a duplex of half or full, and one with automatic "
            "speed has an automatic duplex. Give both."
        )

    if limit := change.get("rate_limit"):
        # Off, a rate limit or storm control: one choice on the controller.
        if now["bandWidthCtrlType"] == 2 and "storm_control" not in change:
            _refuse_write(
                "This port has storm control on, and a port can have only that or a rate limit. "
                "Switch storm control off in the same change."
            )
        band = dict(now["bandCtrl"] or {}) if now["bandWidthCtrlType"] == 1 else {}
        for way in ("ingress", "egress"):
            if f"{way}_kbps" in limit:
                rate = limit[f"{way}_kbps"]
                band[f"{way}Enable"] = rate is not None
                if rate is not None:
                    band |= {f"{way}Limit": rate, f"{way}Unit": 1}
        on = bool(band.get("ingressEnable") or band.get("egressEnable"))
        new |= {"bandCtrl": band, "bandWidthCtrlType": int(on)}
    elif "rate_limit" in change and now["bandWidthCtrlType"] == 1:
        new["bandWidthCtrlType"] = 0
    if "storm_control" in change and new["bandWidthCtrlType"] == 2:
        new["bandWidthCtrlType"] = 0
    return new | _port_vlans_changed(now, change)


def _port_vlans_changed(now: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
    """The VLAN settings ``change`` changes.

    When the native network changes, the controller's page leaves the one before in the
    list of untagged networks, in sight of who edits it. Here it is taken out: the port
    would go on sending the old VLAN's traffic, and nobody was shown."""
    new: dict[str, Any] = {}
    before = now["nativeNetworkId"]
    native = change.get("native_network_id", before)
    custom = now["networkTagsSetting"] == 2
    untagged = [n for n in now["untagNetworkIds"] or [] if n != before] if custom else []
    if native != before:
        new |= {"nativeNetworkId": native, "nativeBridgeVlan": None, "untagNetworkIds": untagged}
    tagged = change.get("tagged_network_ids")
    if tagged == "all":
        new["networkTagsSetting"] = 0
    elif tagged is not None:
        tags = [n for n in dict.fromkeys(tagged) if n != native]
        untagged = [n for n in untagged if n not in (native, *tags)]
        new |= {"tagNetworkIds": tags, "untagNetworkIds": untagged}
        new["networkTagsSetting"] = 2 if tags or untagged else 1
    if "voice_network_id" in change:
        voice = change["voice_network_id"]
        if voice is not None or now["voiceNetworkEnable"] is not None:
            new["voiceNetworkEnable"] = voice is not None
        if voice is not None and voice != now["voiceNetworkId"]:
            new |= {"voiceNetworkId": voice, "voiceBridgeVlan": None}
    return new


def _can_follow_again(
    port: dict[str, Any], profile: dict[str, Any] | None, left: dict[str, Any] | None
) -> bool:
    """Whether a port whose PoE FreeSDN had switched off can follow its profile again.

    ``left`` is what the port had from the profile then (``settings_from_profile``). A port
    that shows something else was changed by somebody meanwhile and keeps its own settings.
    The profile has to supply PoE: 1 is on, 2 leaves it as the port has it."""
    if left is None or not profile or port.get("profileOverrideEnable") is not True:
        return False
    if profile.get("poe") != 1 and not (profile.get("poe") == 2 and port.get("poe") == 1):
        return False
    return all(_port_shows(v, port.get(k)) for k, v in left.items())


def _held(values: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {k: values[k] for k in keys if values.get(k) is not None}


def _port_own_part(values: dict[str, Any]) -> dict[str, Any]:
    """The settings the controller takes with ``profileOverrideEnable`` on."""
    part = _held(values, _PORT_OWN)
    if part.get("spanningTreeEnable"):
        part.setdefault("spanningTreeSetting", {})
    for key, fields in _PORT_NESTED.items():
        if key in part:
            whole = {k: part[key].get(k) for k in fields}
            whole = {k: fields[k] if v is None else v for k, v in whole.items()}
            part[key] = {k: v for k, v in whole.items() if v is not None}
    if part.get("bandWidthCtrlType") != 1:
        part.pop("bandCtrl", None)
    if part.get("bandWidthCtrlType") != 2:
        part.pop("stormCtrl", None)
    if not part.get("lldpMedEnable"):
        part.pop("topoNotifyEnable", None)
    return part


def _port_vlan_part(values: dict[str, Any]) -> dict[str, Any]:
    """The VLAN fields as the controller's page sends them: the lists only with custom
    tags (``networkTagsSetting`` 2; 0 tags every network, 1 none), the native network
    among the untagged ones and never among the tagged ones."""
    part = _held(values, _PORT_VLANS)
    native = part.get("nativeNetworkId")
    if part.get("networkTagsSetting") == 2:
        part["tagNetworkIds"] = [n for n in part.get("tagNetworkIds", []) if n != native]
        others = [n for n in part.get("untagNetworkIds", []) if n != native]
        part["untagNetworkIds"] = [*others, *([native] if native else [])]
        for ids, vlans in (
            ("tagNetworkIds", "tagBridgeVlanMap"),
            ("untagNetworkIds", "untagBridgeVlanMap"),
        ):
            if left := {n: v for n, v in part.pop(vlans, {}).items() if n in part[ids]}:
                part[vlans] = left
    else:
        for key in _PORT_VLAN_LISTS:
            part.pop(key, None)
    if not part.get("voiceNetworkEnable"):
        for key in ("voiceNetworkId", "voiceBridgeVlan", "voiceDscpEnable"):
            part.pop(key, None)
    if not part.get("voiceDscpEnable"):
        part.pop("voiceDscp", None)
    return part


def _port_body(
    port: dict[str, Any], profile: dict[str, Any], change: dict[str, Any]
) -> dict[str, Any]:
    """The whole object of a port with ``change`` made, as the controller's page builds it.

    The port goes on following its profile unless the change needs a value of its own."""
    has_vlans = _port_has_vlans(port)
    own = port.get("profileOverrideEnable") is True
    own_vlans = _has_own_vlans(port, profile)
    now = _port_now(port, profile, own=own, own_vlans=own_vlans)
    new = _port_changed(now, change)

    def link(values: dict[str, Any]) -> dict[str, Any]:
        part = _held(values, _PORT_LINK)
        if not part.get("fecMode") or port.get("fecSupport") is False:
            part.pop("fecMode", None)
            part.pop("fecLinkPeerApplyEnable", None)
        return part

    settings = _port_own_part(new)
    asked = [k for word in change for k in _PORT_WORDS[word] if k in _PORT_OWN and k != "bandCtrl"]
    own = (
        own
        or not _port_kept(settings, _port_own_part(now))
        # The profile says it is so, the port shows otherwise: asked for, it is written.
        or any(port.get(k) is not None and port[k] != new[k] for k in asked)
    )
    if not has_vlans:  # a speed is the profile's too there
        own = own or link(new) != link(now)

    body = _held(port, ("name", "disable", "tagIds", "portAlertEnable"))
    if "name" in change:
        body["name"] = change["name"]
    if "enabled" in change:
        body["disable"] = not change["enabled"]
    body["profileId"] = change.get("profile_id", port["profileId"])
    body["profileOverrideEnable"] = own
    if has_vlans:
        vlans = _port_vlan_part(new)
        own_vlans = own_vlans or not _port_kept(vlans, _port_vlan_part(now))
        body |= {"profileVlanOverrideEnable": own_vlans, **vlans}
    if has_vlans or own:
        body |= {"operation": "switching", **link(new), **_held(new, _PORT_QOS)}
    if own:
        body |= settings
    return body


def _port_kept(sent: Any, held: Any) -> bool:
    """Whether ``held`` has every value of ``sent``; a list of ids in any order."""
    if isinstance(sent, dict):
        return isinstance(held, dict) and all(_port_kept(v, held.get(k)) for k, v in sent.items())
    if isinstance(sent, list) and isinstance(held, list) and len(sent) == len(held):
        if any(isinstance(item, dict) for item in sent):
            return all(map(_port_kept, sent, held))
        return sorted(sent, key=repr) == sorted(held, key=repr)
    return bool(sent == held)


def _port_shows(sent: Any, shown: Any) -> bool:
    """:func:`_port_kept`, but for what a read has no value for: a profile names settings
    its switch does not have."""
    if shown is None:
        return True
    if isinstance(sent, dict) and isinstance(shown, dict):
        sent = {k: v for k, v in sent.items() if shown.get(k) is not None}
    return _port_kept(sent, shown)


def _port_unkept(body: dict[str, Any], port: dict[str, Any], change: dict[str, Any]) -> list[str]:
    """What a port read back does not have of what was sent.

    What it follows its profile for is not compared: the profile decides that, not the
    body. Nor is what the read has no value for, unless ``change`` asked for it: a
    profile names settings its switch does not have."""
    asked = {k for word in change for k in _PORT_WORDS[word]}
    followed: tuple[str, ...] = ()
    if not body["profileOverrideEnable"]:
        followed = _PORT_QOS
    if not body.get("profileVlanOverrideEnable"):
        followed = (*followed, *_PORT_VLANS)
    held = dict(port)
    held["operation"] = str(port["operation"]).lower() if port.get("operation") else None
    if "untagNetworkIds" in body:
        # Whether a read lists the native network there is not proven for every version.
        native = body.get("nativeNetworkId")
        others = [n for n in port.get("untagNetworkIds") or [] if n != native]
        held["untagNetworkIds"] = [*others, *([native] if native else [])]

    lost = {
        k
        for k, v in body.items()
        if k not in followed and not (_port_kept if k in asked else _port_shows)(v, held.get(k))
    }
    if "follow_again" in change and not body["profileOverrideEnable"]:
        # The profile gives it its PoE back; where the port says otherwise it has none.
        lost |= set() if _port_shows(1, port.get("poe")) else {"poe"}
    return sorted(lost)


#: The 6.x automatic backups (``autoBackup/*``): one memory per operation (the list,
#: the export, the delete, the restore), so a firmware that lacks one keeps the others.
_AUTO_BACKUP_FILES = "auto_backup_files"
_AUTO_BACKUP_EXPORT = "auto_backup_export"
_AUTO_BACKUP_DELETE = "auto_backup_delete"
_AUTO_BACKUP_RESTORE = "auto_backup_restore"


def _backup_row(row: dict[str, Any], *, automatic: bool) -> dict[str, Any]:
    """A stored backup as FreeSDN lists it: ``id`` is what names it to the controller
    (6.x: its ``fileName``, what the web UI exports, deletes and restores by),
    ``createdAt`` and ``size`` when the controller gives them."""
    out = dict(row)
    # A 6.x automatic backup is exported, deleted and restored by its fileName,
    # whatever else it carries; an older row (``/cmd/backup``) by its id.
    if automatic:
        name = row.get("fileName") or row.get("id") or row.get("backupId")
    else:
        name = row.get("id") or row.get("backupId") or row.get("fileName")
    if name is not None:
        out["id"] = str(name)
    # 6.3's other row fields are not seen yet (the lab's software controller turns
    # its schedule off, "Auto backup default path is null", so it made no file):
    # a time or size is shown only under a name it is known by.
    for key in ("createdAt", "created_at", "createTime", "backupTime", "time"):
        if row.get(key) is not None:
            out.setdefault("createdAt", row[key])
            break
    for key in ("size", "fileSize"):
        if row.get(key) is not None:
            out.setdefault("size", row[key])
            break
    return out


def _is_login_redirect(response: Any) -> bool:
    """True when the controller bounced the request to its login page.

    That is how Omada reports an expired or unknown session: HTTP 302 to
    ``/{omadacId}/login``. With redirects followed the client receives the login
    page itself (200 text/html) and the 302 sits in ``response.history``.
    """

    def _to_login(location: str) -> bool:
        return location.split("?", 1)[0].rstrip("/").endswith("/login")

    if getattr(response, "is_redirect", False) is True:
        headers = getattr(response, "headers", None) or {}
        return _to_login(str(headers.get("location") or ""))
    history = getattr(response, "history", None) or []
    if not isinstance(history, list) or not history:
        return False
    url = getattr(response, "url", None)
    final_path = str(getattr(url, "path", "") or "")
    return _to_login(final_path)


def _is_a_page(response: Any) -> bool:
    """Whether the body is an HTML page, and not JSON that was cut short."""
    return (response.text or "").lstrip()[:15].lower().startswith(("<!doctype html", "<html"))


def _own_login_redirect(exc: RedirectNotFollowed, controller_id: str | None) -> bool:
    """Whether a refused redirect is Omada's own word that a read's session expired: a
    read (GET or HEAD), answered with a redirect to the controller's login page on the
    request's own scheme, host and port, its body read (a route that could not follow it
    refused the next hop). Anything else stays refused: a write so answered may have
    been made, and a redirect elsewhere, or to another login page, is not the
    controller's answer."""
    request, response = exc.request, exc.response
    if request.method not in ("GET", "HEAD") or not response.is_redirect:
        return False
    try:
        response.content  # noqa: B018 - a redirect refused before it was read is not one
    except httpx.ResponseNotRead:
        return False
    try:
        there = request.url.join(response.headers["location"])
    except Exception:  # no location, or one httpx cannot read
        return False
    here = request.url
    if (there.scheme, (there.host or "").lower(), there.port) != (
        here.scheme,
        (here.host or "").lower(),
        here.port,
    ):
        return False
    login = there.path.rstrip("/")
    return login == f"/{controller_id}/login" if controller_id else login.endswith("/login")


async def _login_redirect_kept(
    sent: Awaitable[httpx.Response], controller_id: str | None, *, local: bool = True
) -> httpx.Response:
    """The answer to ``sent``; the controller's own login redirect, refused by a route
    that cannot follow a redirect to the address that answered it (an environment
    proxy), is that answer (:func:`_own_login_redirect`). Refused, an expired session
    read as a failed connection and never logged in again. The
    redirect is only read, never followed: logging in again goes to the controller's
    own address. Local sessions only (``local``): a cloud request carries an access
    token and has no login page of its own, so a redirect there stays refused instead
    of passing as an answer, skipping the session recovery.
    """
    try:
        return await sent
    except RedirectNotFollowed as exc:
        if local and _own_login_redirect(exc, controller_id):
            return exc.response
        raise


def _origin(url: httpx.URL) -> tuple[str, str, int | None]:
    scheme = url.scheme.lower()
    return scheme, (url.host or "").lower(), url.port or {"https": 443, "http": 80}.get(scheme)


def _is_session_redirect(response: Any, controller_id: str | None, base_url: str = "") -> bool:
    """The controller's own "no session" answer, the one redirect after which a write
    may be sent again: HTTP 302, unfollowed, to ``/{omadacId}/login`` (the lab 6.3.0.111
    sends ``https://<its address>/{omadacId}/login``). The controller checks the session
    before it handles a request, so the write was not made. A 307 or 308 asks for the
    request again elsewhere, and another login page is not this check. An absolute
    ``location`` must name the controller FreeSDN asked (``base_url``: scheme, host and
    port): the same path on another server is not this controller's session check.
    """
    if not controller_id or getattr(response, "status_code", None) != 302:
        return False
    headers = getattr(response, "headers", None) or {}
    try:
        location = httpx.URL(str(headers.get("location") or ""))
        if location.scheme or location.host:
            if not base_url or _origin(location) != _origin(httpx.URL(base_url)):
                return False
    except Exception:
        return False
    return location.path == f"/{controller_id}/login"


@dataclass
class OmadaClientConfig:
    """Configuration for Omada API client.

    **Local mode** (default):
        host + username + password → internal API via session auth.

    **Cloud mode** (mode="cloud"):
        client_id + client_secret + omada_id + cloud_region
        → OpenAPI via OAuth2 client_credentials.
    """

    # --- Connection mode ---
    mode: str = CONNECTION_MODE_LOCAL  # "local" | "cloud"

    # --- Local mode fields ---
    host: str = ""
    username: str = ""
    password: str = ""
    port: int = DEFAULT_OMADA_PORT

    # --- Cloud mode fields ---
    client_id: str = ""
    client_secret: str = ""
    omada_id: str = ""  # controller / org ID (required for cloud, auto-discovered local)
    cloud_region: str = ""  # "use1" | "euw1" | "aps1" (or alias "us" | "eu" | "asia")

    # --- Common fields ---
    use_ssl: bool = True
    verify_ssl: bool = False
    timeout: float = 30.0
    connect_timeout: float = 10.0
    max_retries: int = 3
    retry_backoff: float = 1.0
    rate_limit_rpm: int = 60
    rate_limit_concurrent: int = 5
    cache_ttl_devices: int = CACHE_TTL_DEVICES
    cache_ttl_ports: int = CACHE_TTL_PORTS
    cache_ttl_clients: int = CACHE_TTL_CLIENTS
    cache_ttl_config: int = CACHE_TTL_CONFIG
    # Circuit breaker: trip after this many consecutive failures and
    # fail-fast for ``circuit_cooldown_seconds`` before allowing a
    # probe. 5 + 30s is conservative — avoids hammering a recovering
    # controller while not over-tripping on transient blips (the
    # existing retry layer already absorbs those).
    circuit_failure_threshold: int = 5
    circuit_cooldown_seconds: float = 30.0

    @property
    def is_cloud(self) -> bool:
        return self.mode == CONNECTION_MODE_CLOUD

    def validate(self) -> None:
        """Raise OmadaNotSetUpError if required fields are missing."""
        if self.is_cloud:
            missing = [
                f
                for f in ("client_id", "client_secret", "omada_id", "cloud_region")
                if not getattr(self, f)
            ]
            if missing:
                raise OmadaNotSetUpError(f"Cloud mode requires: {', '.join(missing)}")
            if self.cloud_region not in CLOUD_REGION_URLS:
                raise OmadaNotSetUpError(
                    f"Unknown cloud region '{self.cloud_region}'. "
                    f"Valid: {', '.join(sorted(CLOUD_REGION_URLS))}"
                )
        else:
            if not self.host:
                raise OmadaNotSetUpError("FreeSDN has no address for this controller.")
            if not self.username or not self.password:
                raise OmadaNotSetUpError(
                    "FreeSDN has no complete login for this controller: enter its user name "
                    "and password in the controller's settings."
                )

    @property
    def effective_base_url(self) -> str:
        """Compute the base URL from mode + config fields."""
        if self.is_cloud:
            return CLOUD_REGION_URLS[self.cloud_region]
        host = self.host.strip()
        if host.startswith("http"):
            return host
        scheme = "https" if self.use_ssl else "http"
        return f"{scheme}://{url_host(host)}:{self.port}"


def _own_secrets(client: object) -> frozenset[str]:
    """The controller login's password and OpenAPI client secret, for the mask of what
    the controller answers (``own_secrets``)."""
    config = getattr(client, "config", None)
    return own_secrets(getattr(config, "password", None), getattr(config, "client_secret", None))


async def _read_after_delete(
    read: Awaitable[list[dict[str, Any]] | None], what: str, row_id: str
) -> list[dict[str, Any]]:
    """A list read again after a delete the controller answered. A read that fails or
    answers no list says nothing of the delete, which may have been made: its outcome
    is unknown, never failed (12-19 review: it was failed, which invites a retry of a
    delete that may be done)."""
    try:
        rows = await read
    except Exception as exc:
        raise OmadaUnsettledWriteError(
            f"The controller answered the delete of {what} {row_id} but its list could "
            f"not be read again: {exc}"
        ) from exc
    if rows is None:
        raise OmadaUnsettledWriteError(
            f"The controller answered the delete of {what} {row_id} but its list could "
            "not be read again."
        )
    return rows


class OmadaApiClient:
    """
    Low-level async Omada API client.

    Supports two connection modes:

    * **local** — Session auth against ``/{controllerId}/api/v2/...``
    * **cloud** — OAuth2 client_credentials against ``/openapi/v1/{controllerId}/...``

    The public API endpoint wrappers (``get_devices``, ``get_switch_ports``, …)
    are mode-agnostic; only the auth and URL prefix layers differ.
    """

    def __init__(self, config: OmadaClientConfig):
        config.validate()
        self.config = config
        self.base_url = config.effective_base_url

        self._controller_id: str | None = config.omada_id or None
        self._controller_version: str | None = None
        self._csrf_token: str | None = None
        self._http: httpx.AsyncClient | None = None
        self._logged_in = False
        #: The first of the controller's several sites, which pages show when nobody named
        #: one (``OmadaAdapter._ensure_site_id``). Nothing is changed in it.
        self.assumed_site: str | None = None

        # --- Cloud OAuth2 state ---
        self._access_token: str | None = None
        self._refresh_token: str | None = None
        self._token_expires_at: float = 0.0  # monotonic

        # Rate limiting — cloud has stricter limits
        rpm = config.rate_limit_rpm
        if config.is_cloud and rpm > CLOUD_DEFAULT_RPM:
            rpm = CLOUD_DEFAULT_RPM
        tokens_per_second = max(rpm / 60.0, 0.1)
        self._rate_limiter = TokenBucketRateLimiter(
            tokens_per_second=tokens_per_second,
            bucket_size=max(config.rate_limit_concurrent * 2, 1),
        )
        self._semaphore = asyncio.Semaphore(max(config.rate_limit_concurrent, 1))
        self._cache = SimpleCache(max_entries=2048)
        self._session_lock = asyncio.Lock()
        # Re-authentication bookkeeping. ``_session_generation`` goes up by one on
        # every successful re-login; a request remembers the generation it was
        # sent under, so when ten concurrent reads all bounce off a dead session
        # only the first re-logs in and the other nine just replay.
        self._reauth_lock = asyncio.Lock()
        self._session_generation = 0
        # HTTP clients replaced by a re-login. Closed at logout rather than at the
        # swap, so a read still in flight on the old client is not cut off.
        self._retired_http: list[httpx.AsyncClient] = []

        # Per-controller circuit breaker. After
        # ``circuit_failure_threshold`` consecutive _request failures,
        # the breaker trips open and rejects calls for
        # ``circuit_cooldown_seconds``. Then a single probe call
        # ("half-open") decides whether to restore or stay open.
        self._breaker = CircuitBreaker(
            name="omada",
            host=self.base_url,
            failure_threshold=config.circuit_failure_threshold,
            cooldown_seconds=config.circuit_cooldown_seconds,
        )

        self._request_count = 0
        self._error_count = 0
        self._retry_count = 0
        self._total_latency_ms = 0.0
        self._last_successful_request: datetime | None = None

    # ------------------------------------------------------------------
    # Lifecycle / auth
    # ------------------------------------------------------------------

    async def __aenter__(self) -> OmadaApiClient:
        await self.login()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.logout()

    async def login(self) -> dict[str, Any]:
        """Authenticate and initialize session state.

        * **local mode**: ``GET /api/info`` → ``POST /{id}/api/v2/login``
        * **cloud mode**: ``POST /openapi/authorize/token`` (client_credentials)
        """
        async with self._session_lock:
            if self._logged_in and self._http and not self._http.is_closed:
                return {
                    "controller_id": self._controller_id,
                    "version": self._controller_version,
                    "mode": self.config.mode,
                }

            if self._http and not self._http.is_closed:
                await self._http.aclose()

            timeout = httpx.Timeout(
                timeout=self.config.timeout,
                connect=self.config.connect_timeout,
            )
            self._http = build_async_client(
                base_url=self.base_url,
                verify=self.config.verify_ssl,
                timeout=timeout,
                follow_redirects=True,
            )

            try:
                async with _in_time():
                    if self.config.is_cloud:
                        result = await self._login_cloud()
                    else:
                        result = await self._login_local()
            except BaseException:
                # Close the httpx client if login fails to avoid resource leak
                if self._http and not self._http.is_closed:
                    await self._http.aclose()
                self._http = None
                raise
            # A new session: a request still holding the previous generation
            # replays instead of logging in yet again (see _reauthenticate).
            self._session_generation += 1
            return result

    # ---- Local auth flow ------------------------------------------------

    async def _login_local(self, http: httpx.AsyncClient | None = None) -> dict[str, Any]:
        """Local controller: /api/info → session login w/ CSRF token.

        ``http`` is the client to log in on (default: the current one). A re-login
        passes a fresh client and this method installs it as ``self._http`` in the
        same synchronous step that installs the new CSRF token, so no request can
        ever pair the new session cookie with the old token (the controller ends a
        session that receives a wrong Csrf-Token).
        """
        http = http or self._http
        assert http is not None

        try:
            info_response = await http.get(PATH_INFO)
            info_response.raise_for_status()
        except httpx.TimeoutException as exc:
            logger_auth.error("controller info request timed out: %s → %s", self.base_url, exc)
            raise OmadaTimeoutError(
                f"Controller timed out at {self.base_url} — check host/port and network connectivity",
                adapter_id="omada",
            ) from exc
        except httpx.ConnectError as exc:
            err_str = str(exc).lower()
            if "ssl" in err_str or "certificate" in err_str or "tls" in err_str:
                logger_auth.error("SSL/TLS error connecting to %s: %s", self.base_url, exc)
                raise OmadaConnectionError(
                    f"The certificate of {self.base_url} could not be checked. A new Omada "
                    "controller has one that it signed itself. Give it one that FreeSDN trusts, "
                    "or switch the certificate check off (verify_ssl): then nothing shows whether "
                    "another machine answers in its place and gets the login.",
                    adapter_id="omada",
                ) from exc
            logger_auth.error("connection refused/unreachable %s: %s", self.base_url, exc)
            raise OmadaConnectionError(
                f"Cannot connect to {self.base_url}{PATH_INFO} — "
                "verify host, port, and use_ssl settings. "
                "If running in Docker, ensure the controller IP is reachable from the container.",
                adapter_id="omada",
            ) from exc
        except httpx.HTTPError as exc:
            logger_auth.error("controller info request failed: %s → %s", self.base_url, exc)
            raise OmadaConnectionError(
                f"Failed to reach Omada controller at {self.base_url}: {exc}",
                adapter_id="omada",
            ) from exc

        info_payload = info_response.json()
        info_result = OmadaControllerInfo.model_validate(info_payload.get("result", {}))

        controller_id = info_result.omadacId
        controller_version = info_result.controllerVer or "0.0.0"
        if not controller_id:
            raise OmadaConnectionError("Controller ID missing in /api/info response")

        major, minor, _ = parse_version(controller_version)
        if major < MIN_SUPPORTED_MAJOR:
            raise OmadaUnsupportedVersionError(
                f"Unsupported Omada version {controller_version}",
                error_code=None,
            )
        # The "fully supported" floor is a property of the 5.x line (5.9+).
        # Newer majors (6.x) reset the minor, so a bare ``minor < 9`` check
        # spuriously flagged v6.2 as unsupported even though it is NEWER than
        # 5.14. Only warn for the old 5.x line below the floor.
        if is_version_below_fully_supported(major, minor):
            logger_auth.warning(
                "adapter.omada.unsupported_version",
                extra={"version": controller_version},
            )

        login_path = PATH_LOGIN_TEMPLATE.format(controller_id=controller_id)
        login_payload = {
            "username": self.config.username,
            "password": self.config.password,
        }

        try:
            login_response = await http.post(login_path, json=login_payload)
            login_response.raise_for_status()
        except httpx.TimeoutException as exc:
            logger_auth.error("login timed out")
            raise OmadaTimeoutError("Login request timed out", adapter_id="omada") from exc
        except httpx.HTTPError as exc:
            logger_auth.error("login request failed: %s", exc)
            raise OmadaAuthError("Login request failed", adapter_id="omada") from exc

        envelope = OmadaApiEnvelope.model_validate(login_response.json())
        if envelope.errorCode != OMADA_SUCCESS:
            raise OmadaAuthError(
                f"Login failed: {envelope.msg or envelope.errorCode}",
                adapter_id="omada",
            )

        result = envelope.result or {}
        self._http = http
        self._controller_id = controller_id
        self._controller_version = controller_version
        self._csrf_token = result.get("token")
        self._logged_in = True

        logger_auth.info(
            "login successful (local)",
            extra={"controller_id": controller_id, "version": controller_version},
        )
        return {
            "controller_id": controller_id,
            "version": controller_version,
            "role": result.get("roleType"),
            "mode": CONNECTION_MODE_LOCAL,
        }

    # ---- Cloud OAuth2 flow -----------------------------------------------

    async def _login_cloud(self) -> dict[str, Any]:
        """Cloud controller: OAuth2 client_credentials → access token."""
        assert self._http is not None

        token_payload = {
            "omadacId": self.config.omada_id,
            "client_id": self.config.client_id,
            "client_secret": self.config.client_secret,
        }
        try:
            token_response = await self._http.post(
                PATH_CLOUD_TOKEN,
                params={"grant_type": "client_credentials"},
                json=token_payload,
            )
            token_response.raise_for_status()
        except httpx.TimeoutException as exc:
            logger_auth.error("cloud token request timed out")
            raise OmadaTimeoutError("Cloud token request timed out", adapter_id="omada") from exc
        except httpx.HTTPError as exc:
            detail = "Cloud OAuth2 token request failed"
            if hasattr(exc, "response") and exc.response is not None:
                try:
                    err_body = exc.response.json()
                    msg = err_body.get("msg", "")
                    code = err_body.get("errorCode", "")
                    if msg:
                        detail = f"Cloud auth failed (code {code}): {msg}"
                    else:
                        detail = (
                            f"Cloud OAuth2 token request failed (HTTP {exc.response.status_code})"
                        )
                except Exception:
                    detail = f"Cloud OAuth2 token request failed (HTTP {exc.response.status_code})"
            logger_auth.error("cloud token request failed: %s — %s", exc, detail)
            raise OmadaAuthError(detail, adapter_id="omada") from exc

        body = token_response.json()
        error_code = body.get("errorCode", 0)
        if error_code != 0:
            raise OmadaAuthError(
                f"Cloud auth failed: {body.get('msg', error_code)}",
                adapter_id="omada",
            )

        result = body.get("result", body)
        access_token = result.get("accessToken")
        refresh_token = result.get("refreshToken")
        expires_in = result.get("expiresIn", CLOUD_ACCESS_TOKEN_LIFETIME)

        if not access_token:
            raise OmadaAuthError("No accessToken in cloud token response", adapter_id="omada")

        self._access_token = access_token
        self._refresh_token = refresh_token
        self._token_expires_at = time.monotonic() + max(expires_in - 300, 60)  # refresh 5 min early
        self._controller_id = self.config.omada_id
        self._logged_in = True

        logger_auth.info(
            "login successful (cloud)",
            extra={"controller_id": self._controller_id, "expires_in": expires_in},
        )
        return {
            "controller_id": self._controller_id,
            "mode": CONNECTION_MODE_CLOUD,
            "expires_in": expires_in,
        }

    async def _refresh_cloud_token(self) -> None:
        """Refresh an expired OAuth2 access token using the refresh token."""
        if not self._refresh_token or not self._http:
            # No refresh token available — full re-auth
            self._logged_in = False
            await self.login()
            return

        try:
            resp = await self._http.post(
                PATH_CLOUD_TOKEN,
                params={"grant_type": "refresh_token"},
                json={
                    "refreshToken": self._refresh_token,
                    "client_id": self.config.client_id,
                    "client_secret": self.config.client_secret,
                },
            )
            resp.raise_for_status()
            body = resp.json()
            result = body.get("result", body)
            new_access = result.get("accessToken")
            new_refresh = result.get("refreshToken")
            expires_in = result.get("expiresIn", CLOUD_ACCESS_TOKEN_LIFETIME)

            if not new_access:
                raise OmadaAuthError("Refresh returned no accessToken")

            self._access_token = new_access
            if new_refresh:
                self._refresh_token = new_refresh
            self._token_expires_at = time.monotonic() + max(expires_in - 300, 60)

            logger_auth.info("cloud token refreshed", extra={"expires_in": expires_in})
        except Exception as exc:
            logger_auth.warning("cloud token refresh failed, re-authenticating: %s", exc)
            self._logged_in = False
            await self.login()

    async def _close_retired_http(self) -> None:
        retired, self._retired_http = self._retired_http, []
        for old in retired:
            try:
                if not old.is_closed:
                    await old.aclose()
            except Exception as exc:
                logger_auth.debug("closing a replaced HTTP client failed: %s", exc)

    async def _reauthenticate(self, seen_generation: int, reason: str) -> None:
        """Replace a dead session, at most once per generation.

        ``seen_generation`` is the generation the failed request was sent under.
        If it is no longer current, another request has already logged in again
        and the caller only needs to replay.

        A local re-login happens on a FRESH HTTP client that is swapped in only
        once the login succeeded. ``login()`` used to close the shared client
        first, which cut off every read in flight on it (the soak logged those as
        ``connection_error`` retries on ``/switches/<mac>/ports``), and requests
        sent while the new login was still running went out without a session
        cookie and came back as the login page.
        """
        async with self._reauth_lock:
            if seen_generation != self._session_generation:
                return
            logger_auth.info("session refresh", extra={"reason": reason})
            if self.config.is_cloud:
                await self._refresh_cloud_token()
            else:
                async with self._session_lock:
                    old = self._http
                    fresh = build_async_client(
                        base_url=self.base_url,
                        verify=self.config.verify_ssl,
                        timeout=httpx.Timeout(
                            timeout=self.config.timeout,
                            connect=self.config.connect_timeout,
                        ),
                        follow_redirects=True,
                    )
                    try:
                        await self._login_local(http=fresh)
                    except BaseException:
                        await fresh.aclose()
                        # The old session is gone too; the next request starts over.
                        self._logged_in = False
                        raise
                    if old is not None and old is not fresh:
                        self._retired_http.append(old)
                        if len(self._retired_http) > 2:
                            stale = self._retired_http.pop(0)
                            with contextlib.suppress(Exception):
                                await stale.aclose()
            self._session_generation += 1

    async def _local_session_alive(self) -> bool | None:
        """Ask the controller whether this session is still logged in.

        ``GET loginStatus`` answers ``{"login": true|false}`` and never creates a
        session, so it settles an ambiguous error for the price of one read
        instead of a login. Returns None when the answer is unavailable.
        """
        if self.config.is_cloud or not self._http or not self._controller_id:
            return None
        headers = {"Csrf-Token": self._csrf_token} if self._csrf_token else {}
        try:
            response = await _login_redirect_kept(
                self._http.request("GET", self._api_path(PATH_LOGIN_STATUS), headers=headers),
                self._controller_id,
            )
            if _is_login_redirect(response):
                return False
            if response.status_code != 200:
                return None
            body = response.json()
        except Exception as exc:
            logger_auth.debug("loginStatus check failed: %s", exc)
            return None
        if not isinstance(body, dict) or body.get("errorCode") != 0:
            return None
        result = body.get("result")
        if isinstance(result, dict) and isinstance(result.get("login"), bool):
            return result["login"]
        return None

    # ---- Kept sessions (the controller health check) ----------------------

    def session_state(self) -> dict[str, Any] | None:
        """This local session's cookies and CSRF token, to resume it later.

        The controller health check keeps it in its own process memory (never in
        a shared store: a session cookie is a credential), so the next probe asks
        ``loginStatus`` instead of logging in again. None in cloud mode or when
        not logged in.
        """
        if self.config.is_cloud or not self._logged_in or not self._http:
            return None
        if not self._controller_id or not self._csrf_token:
            return None
        cookies = [
            {"name": c.name, "value": c.value, "domain": c.domain, "path": c.path}
            for c in self._http.cookies.jar
        ]
        if not cookies:
            return None
        return {
            "cookies": cookies,
            "csrf_token": self._csrf_token,
            "controller_id": self._controller_id,
            "version": self._controller_version,
        }

    async def resume_session(self, state: dict[str, Any]) -> bool:
        """Adopt a session from ``session_state`` if the controller says it is
        still logged in.

        One ``GET loginStatus``, which never creates a session. True: this client
        is logged in on that session, nothing else was sent. False: the session
        is gone (expired, the controller restarted, or someone logged it out) and
        this client stays logged out. A transport error is raised as it is, so a
        controller that does not answer reads as one.
        """
        if self.config.is_cloud:
            return False
        controller_id = str(state.get("controller_id") or "")
        token = str(state.get("csrf_token") or "")
        if not controller_id or not token:
            return False
        async with self._session_lock:
            http = build_async_client(
                base_url=self.base_url,
                verify=self.config.verify_ssl,
                timeout=httpx.Timeout(
                    timeout=self.config.timeout,
                    connect=self.config.connect_timeout,
                ),
                follow_redirects=True,
            )
            for cookie in state.get("cookies") or []:
                http.cookies.set(
                    str(cookie.get("name")),
                    str(cookie.get("value")),
                    domain=str(cookie.get("domain") or ""),
                    path=str(cookie.get("path") or "/"),
                )
            prefix = PATH_API_PREFIX_TEMPLATE.format(controller_id=controller_id)
            path = f"{prefix}{PATH_LOGIN_STATUS}"
            try:
                response = await _login_redirect_kept(
                    http.get(path, headers={"Csrf-Token": token}), controller_id
                )
                body = None if _is_login_redirect(response) else response.json()
            except ValueError:
                body = None
            except BaseException:
                await http.aclose()
                raise
            result = body.get("result") if isinstance(body, dict) else None
            if not (isinstance(result, dict) and result.get("login") is True):
                await http.aclose()
                return False
            if self._http and not self._http.is_closed:
                await self._http.aclose()
            self._http = http
            self._controller_id = controller_id
            self._controller_version = state.get("version") or self._controller_version
            self._csrf_token = token
            self._logged_in = True
            self._session_generation += 1
            return True

    async def close_keeping_session(self) -> None:
        """Close the HTTP client WITHOUT logging out, so the session stays valid
        on the controller for ``resume_session``."""
        await self._close_retired_http()
        http, self._http = self._http, None
        self._logged_in = False
        self._csrf_token = None
        if http is not None and not http.is_closed:
            await http.aclose()

    async def _session_lost(self, sent_generation: int) -> bool | None:
        """Whether the session a request was sent under is gone.

        True when another request has re-logged in since (the replay will use the
        new session) or loginStatus says logged out; False when loginStatus says
        the session is alive; None when the controller could not tell us.
        """
        if sent_generation != self._session_generation:
            return True
        alive = await self._local_session_alive()
        return None if alive is None else not alive

    def _unsupported_key(self) -> str:
        return f"{self.base_url}|{self._controller_id}|{self._controller_version}"

    def _endpoint_unsupported(self, endpoint: str) -> bool:
        return endpoint in _UNSUPPORTED_ENDPOINTS.get(self._unsupported_key(), set())

    def _write_unserved(self, endpoint: str, exc: OmadaUnsupportedEndpointError) -> bool:
        """Remember a write path as not served, only on -1600; True when it was. An HTTP
        404 to a delete by id can name an object already gone: taken as the path, it sent
        this delete to the older path and every later one too (tracked Medium 12)."""
        if exc.omada_error_code != OMADA_ERROR_UNSUPPORTED_PATH:
            return False
        self._mark_endpoint_unsupported(endpoint, exc)
        return True

    def _mark_endpoint_unsupported(self, endpoint: str, exc: Exception) -> None:
        if isinstance(exc, OmadaSiteSectionMissing):
            # One site's settings lack the section: the controller is not marked, or
            # every other site's read went to the older path too (tracked Medium 8).
            return
        if getattr(exc, "omada_error_code", None) == 404:
            # A proxy's answer, or an object that is gone: only the controller's -1600 says
            # that a path is not served, for as long as FreeSDN runs (E1166).
            return
        known = _UNSUPPORTED_ENDPOINTS.setdefault(self._unsupported_key(), set())
        if endpoint in known:
            return
        known.add(endpoint)
        logger_http.info(
            "endpoint not served by this controller firmware; not asking again",
            extra={
                "endpoint": endpoint,
                "controller_version": self._controller_version,
                "reason": str(exc),
            },
        )

    async def logout(self) -> None:
        """Logout and close HTTP session."""
        await self._close_retired_http()
        if not self._http:
            self._logged_in = False
            return

        try:
            if not self.config.is_cloud and self._logged_in and self._controller_id:
                path = PATH_LOGOUT_TEMPLATE.format(controller_id=self._controller_id)
                headers: dict[str, str] = {}
                if self._csrf_token:
                    headers["Csrf-Token"] = self._csrf_token
                limited = io_policy.time_left() is not None
                async with asyncio.timeout(_LOGOUT_SECONDS if limited else None):
                    await self._http.post(path, headers=headers)
            # Cloud mode: no explicit logout needed — tokens expire
        except Exception as exc:
            logger_auth.debug("Logout failed (non-critical): %s", exc)
        finally:
            await self._http.aclose()
            self._http = None
            self._logged_in = False
            self._csrf_token = None
            self._access_token = None
            self._refresh_token = None

    async def _ensure_session(self) -> None:
        if not self._logged_in or not self._http or self._http.is_closed:
            await self.login()
        # Cloud mode: proactively refresh if token is about to expire
        elif self.config.is_cloud and time.monotonic() >= self._token_expires_at:
            await self._refresh_cloud_token()

    # ------------------------------------------------------------------
    # Core request pipeline
    # ------------------------------------------------------------------

    def _api_path(self, path: str) -> str:
        """Build the full API path based on connection mode.

        * **local**: ``/{controllerId}/api/v2{path}``
        * **cloud**: ``/openapi/v1/{controllerId}{path}``

        Maintenance endpoints are no exception. They used to be sent bare
        (``/maintenance/controllerStatus``), which a real OC300 answers with HTTP
        404; its own web UI calls ``/{omadacId}/api/v2/maintenance/controllerStatus``.
        """
        if not self._controller_id:
            raise OmadaConnectionError("Controller ID missing; login required")
        if self.config.is_cloud:
            prefix = PATH_OPENAPI_PREFIX_TEMPLATE.format(controller_id=self._controller_id)
        else:
            prefix = PATH_API_PREFIX_TEMPLATE.format(controller_id=self._controller_id)
        return f"{prefix}{path}"

    def _cache_key(
        self,
        method: str,
        path: str,
        params: dict[str, Any] | None,
        payload: dict[str, Any] | None,
    ) -> str:
        return json.dumps(
            {
                "m": method.upper(),
                "p": path,
                "q": params or {},
                "b": payload or {},
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    async def _request(self, method: str, path: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """``_request_uncounted``, each write counted for the staged apply that sends
        it (``count_device_write``), and every value it sent under a secret's name (an
        SSID's ``securityKey``, a PPSK, a password) masked in the error it raises and
        the answer it returns (``without_sent_secrets``): the controller's ``msg`` can
        quote it, and it went as it came into the adapter's log.
        """
        sent = secret_values(kwargs.get("json_data")) | _own_secrets(self)

        async def in_time() -> dict[str, Any]:
            # Inside the count: a write that is cut may have been made.
            async with _in_time():
                return await self._request_uncounted(method, path, *args, **kwargs)

        send = without_sent_secrets(in_time(), sent, "The Omada controller")
        if method.upper() not in _WRITE_METHODS:
            return await count_device_read(send)
        return await count_device_write(send)

    async def _request_uncounted(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_data: dict[str, Any] | list[Any] | None = None,
        cache_ttl: int | None = None,
        retry: bool = True,
        replay_safe: bool | None = None,
    ) -> dict[str, Any]:
        """
        Execute an authenticated Omada API request.

        Returns the `result` payload from Omada envelope.
        """
        # Universal read-only write gate. Omada's client never
        # gated writes, so any direct endpoint (controller batch reboot/firmware,
        # AP radio/SSID/LAN/reboot/adopt/forget/firmware, switch port/PoE/VLAN/ACL)
        # mutated the LIVE controller even under read-only mode, bypassing the
        # staged-write safety boundary. Refuse mutating verbs while read-only is
        # engaged UNLESS we are inside an approved staged-apply window opened by
        # AdapterStagingService.apply_change (which already enforced ADAPTER_READ_ONLY
        # + force). No-op when read-only is off (live-write deployments unaffected).
        if method.upper() in _WRITE_METHODS and _is_adapter_read_only() and not in_apply_window():
            _record_metric(method.upper(), "read_only_blocked")
            raise OmadaReadOnlyError(
                "Read-only mode is on: this Omada write was refused and not sent. "
                "Switch the mode off in Settings; ADAPTER_READ_ONLY=true in the "
                "environment wins over that switch and has to be changed there.",
                adapter_id="omada",
            )

        if method.upper() in _WRITE_METHODS and self.assumed_site in path.split("/"):
            _record_metric(method.upper(), "site_not_named")
            raise OmadaSiteNotNamedError

        # Path-traversal guard (chokepoint for ALL endpoint wrappers). Path
        # segments are built from caller-supplied values (MAC, site_id,
        # ssid_id, network_id, …) that can originate from untrusted API path
        # params — e.g. /gateway-firmware/.../devices/{device_mac}. The MAC
        # normalize regex further down only matches *valid* colon-MACs and
        # would pass a hostile value like "AA../BB:CC:DD:EE:FF" or a
        # percent-encoded "%2e%2e%2f" through to the controller URL, where path
        # normalization could escape the intended resource. No legitimate Omada
        # path parameter contains "..", a backslash, or percent-encoding, so
        # reject them outright instead of trying to encode-and-forward.
        #
        # This runs BEFORE the breaker and _ensure_session(): validating an
        # argument must not cost a login round-trip to the controller. It used
        # to sit after session establishment, which meant a malformed path
        # authenticated first and only then got refused.
        # A lone "." is taken out by the HTTP client, and "?" and "#" end the path: an id
        # of one of them named the whole collection instead of one item (E1916).
        if (
            ".." in path
            or "." in path.split("/")
            or re.search(r"[\\?#]|%(?:2[eEfF3]|3[fF]|5[cC])", path)
        ):
            _record_metric(method.upper(), "invalid_path")
            raise OmadaValidationError(
                "Refusing Omada request with unsafe path segment (possible path traversal)",
            )

        # No site id: the controller answers such a path as one it does not serve
        # (-1600), and the endpoint was then remembered as missing for every site.
        if path.startswith(("/sites//", "/sites/None/")):
            _record_metric(method.upper(), "invalid_path")
            raise OmadaValidationError(
                "This request names no site of the Omada controller; nothing was sent.",
            )

        # Circuit breaker: fail-fast if we've seen N consecutive
        # failures recently. The retry layer below absorbs transient
        # blips; this protects against a hard-down controller. A
        # downed controller would otherwise eat the timeout budget on
        # every queued request and starve the worker pool.
        try:
            self._breaker.before_call()
        except CircuitOpenError as exc:
            _record_metric(method.upper(), "circuit_open")
            raise OmadaConnectionError(
                f"controller circuit breaker is open ({exc})",
                adapter_id="omada",
            ) from exc

        await self._ensure_session()
        if not self._http:
            raise OmadaConnectionError("HTTP client is not initialized")

        method_upper = method.upper()
        # Omada API requires dash-separated MACs in URL paths.
        # normalize_mac() uses colons — convert any colon-MAC segments to dashes.
        path = re.sub(
            r"(?<=/)[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}(?=/|$)",
            lambda m: m.group().replace(":", "-"),
            path,
        )
        api_path = self._api_path(path)

        cache_key: str | None = None
        if method_upper == "GET" and cache_ttl and cache_ttl > 0:
            cache_key = self._cache_key(method_upper, api_path, params, None)
            cached = self._cache.get(cache_key)
            if cached is not None:
                logger_cache.debug("cache hit", extra={"path": path})
                return cached
            logger_cache.debug("cache miss", extra={"path": path})

        reauth_attempted = False
        # Set once loginStatus confirmed the session is alive for this request, so
        # a retried -1 does not ask again on every attempt.
        session_confirmed = False
        # Retry only what is safe to replay. The per-call ``retry`` flag stays
        # (a caller may still opt out of retrying a read), but it is no longer
        # sufficient on its own: it defaults to True, so every POST/PATCH/DELETE
        # inherited the full retry budget. A controller that accepted a reboot,
        # a voucher batch, or a backup RESTORE and then failed to answer had that
        # mutation re-sent. Same rule as proxmox/freepbx/unifi.
        # The HTTP verb is a proxy for "is this safe to replay", not the answer.
        # Omada exposes a few POST endpoints that GENERATE AND RETURN a config
        # without changing state -- semantically reads -- and a verb-only rule
        # silently cost them their retries. ``replay_safe=True`` lets such a call
        # say so explicitly; one that creates something must not set it.
        is_idempotent = (
            replay_safe if replay_safe is not None else method_upper in _IDEMPOTENT_METHODS
        )
        # Two DIFFERENT jobs share this budget and must not be conflated:
        #
        #  * replaying an AMBIGUOUS TRANSPORT FAILURE -- only safe when the
        #    request is idempotent, because the controller may already have
        #    applied it. Gated below, at each transport handler.
        #  * replaying after a DEFINITIVE REJECTION (401/403, or an
        #    errorCode saying the session expired) -- always safe, including for
        #    a mutation, because a rejected request was NOT applied. Collapsing
        #    the budget to 1 for writes silently killed this: the re-auth branch
        #    ends in ``continue``, which with one iteration exits the loop and
        #    reports "Request exhausted retries" instead of re-authenticating.
        #    A controller restart or idle session expiry broke every write.
        #
        # So the LOOP keeps room for one re-auth replay; the transport handlers
        # break out for a non-idempotent request.
        max_attempts = self.config.max_retries if (retry and is_idempotent) else 2

        for attempt in range(1, max_attempts + 1):
            allowed = await self._rate_limiter.acquire(timeout=self.config.timeout)
            if not allowed:
                self._error_count += 1
                logger_rate_limit.warning("rate limit wait timed out")
                raise OmadaRateLimitError(
                    "Local rate limit timeout",
                    adapter_id="omada",
                )

            async with self._semaphore:
                headers: dict[str, str] = {}
                if self.config.is_cloud:
                    # Cloud: OAuth2 bearer-style access token
                    if self._access_token:
                        headers["Authorization"] = f"AccessToken={self._access_token}"
                else:
                    # Local: CSRF session token. Every API path needs it: without
                    # the right token the controller redirects to its login page,
                    # and a wrong token also ends the session.
                    if self._csrf_token:
                        headers["Csrf-Token"] = self._csrf_token

                # The session this attempt is sent under (see _reauthenticate).
                sent_generation = self._session_generation
                start = time.monotonic()
                try:
                    # A write follows no redirect (a 307 would send it again, a
                    # 302 would end in some other page's answer); the login-page
                    # redirect is recognised unfollowed.
                    response = await _login_redirect_kept(
                        self._http.request(
                            method_upper,
                            api_path,
                            params=params,
                            json=json_data,
                            headers=headers,
                            **(
                                {"follow_redirects": False}
                                if method_upper in _WRITE_METHODS
                                else {}
                            ),
                        ),
                        self._controller_id,
                        local=not self.config.is_cloud,
                    )
                except httpx.TimeoutException as exc:
                    if not is_idempotent:
                        # The request may already have reached the controller.
                        raise OmadaTimeoutError("Request timed out", adapter_id="omada") from exc
                    self._error_count += 1
                    # io_policy: a timeout is never retried, even for a read. A
                    # controller that did not answer in time is slow or gone, and
                    # a replay only multiplies the wait and its load.
                    self._breaker.on_failure()
                    _record_metric(method_upper, "timeout")
                    try:
                        adapter_errors_total.labels(adapter="omada", error_type="timeout").inc()
                    except Exception:
                        pass
                    raise OmadaTimeoutError("Request timed out", adapter_id="omada") from exc
                except httpx.HTTPError as exc:
                    if not is_idempotent:
                        from app.services.adapter_staging import never_sent

                        if never_sent(exc):
                            raise OmadaConnectionError(
                                "Request failed", adapter_id="omada"
                            ) from exc
                        # Sent, then the connection failed: the write may have been made.
                        raise OmadaUnsettledConnectionError(
                            "Request failed; the change may have been made, check the device",
                            adapter_id="omada",
                        ) from exc
                    self._error_count += 1
                    # Only a dropped connection is worth a second read; a refused
                    # or unreachable controller will not recover in seconds.
                    if (
                        retry
                        and attempt < max_attempts
                        and io_policy.may_retry_exception(exc, idempotent=True)
                    ):
                        await self._retry_sleep(attempt, "connection_error", path)
                        continue
                    self._breaker.on_failure()
                    _record_metric(method_upper, "connection_error")
                    try:
                        adapter_errors_total.labels(adapter="omada", error_type="connection").inc()
                    except Exception:
                        pass
                    raise OmadaConnectionError("Request failed", adapter_id="omada") from exc
                finally:
                    latency_ms = (time.monotonic() - start) * 1000
                    self._request_count += 1
                    self._total_latency_ms += latency_ms
                    if latency_ms > 5000:
                        logger_http.warning(
                            "slow request",
                            extra={"path": path, "latency_ms": round(latency_ms, 2)},
                        )

            # reject an over-large device body before .json()
            # materializes it (httpx has no default size cap). No-op for any
            # legitimate response (Content-Length absent or well under 64 MB).
            from app.adapters._response_limits import check_response_size

            check_response_size(response)

            # An expired or unknown local session: the controller redirects the
            # request to its login page. This, not an errorCode, is the signal.
            if not self.config.is_cloud and _is_login_redirect(response):
                self._error_count += 1
                if method_upper in _WRITE_METHODS and not _is_session_redirect(
                    response, self._controller_id, self.base_url
                ):
                    _record_metric(method_upper, f"http_{response.status_code}")
                    raise OmadaUnsettledWriteError(
                        f"Controller answered the write with HTTP {response.status_code} to "
                        "a login page that is not its session check; the change may have "
                        "been made, check the controller",
                        error_code=response.status_code,
                    )
                if not reauth_attempted:
                    reauth_attempted = True
                    await self._reauthenticate(sent_generation, "login_redirect")
                    continue
                _record_metric(method_upper, "session_rejected")
                raise OmadaSessionExpiredError(
                    "Controller still redirects to its login page after logging in again",
                    adapter_id="omada",
                )

            if response.status_code in RETRYABLE_HTTP_STATUS:
                self._error_count += 1
                # A 502/503/504 is ambiguous for a MUTATION: the controller may
                # have applied the change before the gateway gave up. Only replay
                # an idempotent request here; the re-auth branch below handles the
                # definitive-rejection case, which is safe to replay either way.
                if retry and is_idempotent and attempt < max_attempts:
                    await self._retry_sleep(attempt, f"http_{response.status_code}", path)
                    continue
                self._breaker.on_failure()
                _record_metric(method_upper, f"http_{response.status_code}")
                try:
                    adapter_errors_total.labels(
                        adapter="omada", error_type=f"http_{response.status_code}"
                    ).inc()
                except Exception:
                    pass
                # A write may have been made before the gateway gave up.
                wrote = method_upper in _WRITE_METHODS
                raise (OmadaUnsettledConnectionError if wrote else OmadaConnectionError)(
                    f"Controller unavailable (HTTP {response.status_code})"
                    + ("; the change may have been made, check the controller" if wrote else ""),
                    adapter_id="omada",
                )

            if response.status_code in {401, 403} and not reauth_attempted:
                # Locally a 401/403 is not proof the session died: the controller
                # also answers 401 when a web session calls an Open API path. Ask
                # loginStatus first; re-login unless the session is confirmed alive.
                if self.config.is_cloud:
                    lost: bool | None = True
                elif method_upper in _WRITE_METHODS and sent_generation != self._session_generation:
                    # Another request logged in again meanwhile, perhaps on an answer
                    # that did not prove its session ended either: the newer session says
                    # nothing about whether this write was refused.
                    # Its outcome is unknown, as below.
                    lost = None
                else:
                    lost = await self._session_lost(sent_generation)
                if lost is None and method_upper in _WRITE_METHODS:
                    # The controller could not say the session had ended, so nothing
                    # says this write was refused: it is not sent again, and its outcome
                    # is unknown.
                    raise OmadaUnsettledConnectionError(
                        f"The controller answered HTTP {response.status_code} to the change "
                        "and could not say whether its session had ended; the change may "
                        "have been made, check the controller",
                        adapter_id="omada",
                    )
                if lost is not False:
                    reauth_attempted = True
                    await self._reauthenticate(sent_generation, f"http_{response.status_code}")
                    continue

            answers = True  # the controller itself, not only a proxy in front of it
            if (
                response.status_code == 404
                and method_upper not in _WRITE_METHODS
                and not self.config.is_cloud
                and not reauth_attempted
            ):
                # A proxy in front of the controller answers 404 too while the controller is
                # down: ask loginStatus once, as for a page that is no JSON below (E1166).
                ended = await self._session_lost(sent_generation)
                if ended is True:
                    reauth_attempted = True
                    await self._reauthenticate(sent_generation, "http_404")
                    continue
                answers = ended is False

            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:
                self._error_count += 1
                # 4xx/5xx that wasn't already retried. Treat 5xx as
                # breaker failures; 4xx as application errors that
                # don't reflect controller health.
                if response.status_code >= 500:
                    self._breaker.on_failure()
                _record_metric(method_upper, f"http_{response.status_code}")
                try:
                    adapter_errors_total.labels(
                        adapter="omada", error_type=f"http_{response.status_code}"
                    ).inc()
                except Exception:
                    pass
                # 404: this firmware has no such endpoint (the bare
                # /maintenance/... paths got exactly this from an OC300).
                error_cls = (
                    OmadaUnsupportedEndpointError
                    if response.status_code == 404 and answers
                    else OmadaApiError
                )
                if method_upper in _WRITE_METHODS and not 400 <= response.status_code < 500:
                    # A server error, or a redirect other than to the login page.
                    error_cls = OmadaUnsettledWriteError
                text = f"HTTP error {response.status_code}"
                if error_cls is OmadaUnsupportedEndpointError:
                    text = f"{_NOT_OFFERED}, or what it was asked for is gone (HTTP 404)"
                raise error_cls(text, error_code=response.status_code) from exc

            if method_upper in _WRITE_METHODS and response.status_code not in (200, 201):
                # 202 is "accepted, to be done later" (or another 2xx that is no
                # verdict): the controller may still fail the change, so an errorCode
                # 0 in it is not a write made.
                self._error_count += 1
                _record_metric(method_upper, f"http_{response.status_code}")
                raise OmadaUnsettledWriteError(
                    f"Controller answered a write to {path} with HTTP "
                    f"{response.status_code}, not a finished result; the change may have "
                    "been made, check the controller",
                    error_code=response.status_code,
                )
            try:
                payload = response.json()
            except ValueError as exc:
                # raise_for_status() passed, so this is a 200 carrying a body
                # that is not JSON -- an Omada controller serves its HTML app
                # for API paths its firmware does not implement. Uncaught, the
                # JSONDecodeError escaped the adapter and the request answered
                # 500; OmadaApiError maps to a 502 that names the real cause.
                # A login page served without a redirect would look the same, so
                # ask loginStatus once before calling it an unsupported path.
                # A write is never sent again on this answer: what the session
                # says now cannot say whether the controller made the write
                # before. Only a redirect to the login page, or a 401/403, is a
                # refusal before anything was made.
                signed_out: bool | None = None  # not known
                if (
                    not self.config.is_cloud
                    and not reauth_attempted
                    and method_upper not in _WRITE_METHODS
                ):
                    signed_out = await self._session_lost(sent_generation)
                if signed_out is True:
                    reauth_attempted = True
                    await self._reauthenticate(sent_generation, "non_json_body")
                    continue
                self._error_count += 1
                _record_metric(method_upper, "non_json_body")
                snippet = (response.text or "")[:120].replace("\n", " ").strip()
                kind: type[OmadaApiError] = OmadaApiError
                if method_upper in _WRITE_METHODS:
                    kind = OmadaUnsettledWriteError
                elif signed_out is False and _is_a_page(response):
                    kind = OmadaPageAnswerError
                raise kind(
                    "Controller returned HTTP "
                    f"{response.status_code} with a non-JSON body for {path} "
                    "(the firmware most likely does not implement this path): "
                    f"{snippet!r}",
                    error_code=response.status_code,
                ) from exc
            try:
                envelope = OmadaApiEnvelope.model_validate(payload)
            except ValueError as exc:  # pydantic's ValidationError
                if method_upper not in _WRITE_METHODS:
                    raise
                raise OmadaUnsettledWriteError(
                    f"Controller answered a write to {path} with an envelope that could not "
                    "be read; the change may have been made, check the controller",
                    error_code=response.status_code,
                ) from exc
            if method_upper in _WRITE_METHODS and not (
                isinstance(payload, dict) and type(payload.get("errorCode")) is int
            ):
                # Every Omada answer carries errorCode, a number; the envelope would
                # read a missing one, or false, as 0: success for a write nothing
                # confirmed.
                raise OmadaUnsettledWriteError(
                    f"Controller answered a write to {path} without its errorCode; the "
                    "change may have been made, check the controller",
                    error_code=response.status_code,
                )
            code = envelope.errorCode

            if code == OMADA_SUCCESS:
                result: dict[str, Any]
                if isinstance(envelope.result, dict):
                    result = envelope.result
                elif envelope.result is None:
                    # Some firmware places data in top-level "data" instead of "result"
                    result = {"data": payload["data"]} if "data" in payload else {}
                else:
                    result = {"data": envelope.result}
                if cache_key:
                    self._cache.set(cache_key, result, cache_ttl or 0)
                self._last_successful_request = datetime.now(UTC)
                logger_http.debug("request complete", extra={"path": path, "attempt": attempt})
                # Metrics + breaker: success path.
                self._breaker.on_success()
                _record_metric(method_upper, "success")
                try:
                    adapter_request_duration.labels(adapter="omada", method=method_upper).observe(
                        latency_ms / 1000.0
                    )
                except Exception:
                    pass
                return result

            self._error_count += 1
            # "Unsupported request path." is an expected answer while probing for
            # the endpoint a firmware serves, so it is not worth a warning.
            log_level = (
                logging.INFO
                if code in (OMADA_ERROR_UNSUPPORTED_PATH, OMADA_ERROR_PRO_ONLY)
                else logging.WARNING
            )
            logger_http.log(
                log_level,
                "non-zero errorCode",
                extra={
                    "path": path,
                    "errorCode": code,
                    # Masked by what was sent: the msg can quote it (``_request``).
                    "omada_msg": without_values(
                        envelope.msg, secret_values(json_data) | _own_secrets(self)
                    ),
                    "attempt": attempt,
                },
            )
            # -1001 and -1600 describe the REQUEST (wrong shape, unknown path).
            # They used to be read as "session expired" (-1001 was mislabelled),
            # so every unpaged LAN-network read logged in again, replayed, failed
            # the same way, and left the previous session open on the controller.
            if code == OMADA_ERROR_INVALID_REQUEST:
                raise OmadaInvalidRequestError(
                    envelope.msg or "Invalid request parameters.", error_code=code
                )
            if code == OMADA_ERROR_UNSUPPORTED_PATH:
                raise OmadaUnsupportedEndpointError(_NOT_OFFERED, error_code=code)
            if code == OMADA_ERROR_PRO_ONLY:
                raise OmadaProOnlyError(
                    "This controller offers this function on Omada Pro only.", error_code=code
                )
            if code in LOCAL_SESSION_SUSPECT_CODES and method_upper in _WRITE_METHODS:
                # Neither "general error" nor -1002 (unverified on real hardware) says a
                # write was refused, in either mode: a write so answered is never sent
                # again, under this session or a new one, nor at another path.
                raise OmadaUnsettledWriteError(
                    f"{envelope.msg or f'Omada error {code}'}: the controller did not say "
                    f"whether the write to {path} was made; check the controller",
                    error_code=code,
                )
            if self.config.is_cloud and code in CLOUD_SESSION_EXPIRED_CODES:
                if reauth_attempted:
                    raise OmadaSessionExpiredError(
                        f"Access token still rejected after refresh: {envelope.msg or code}",
                        adapter_id="omada",
                    )
                reauth_attempted = True
                await self._reauthenticate(sent_generation, f"omada_{code}")
                continue
            if (
                not self.config.is_cloud
                and code in LOCAL_SESSION_SUSPECT_CODES
                and not reauth_attempted
                and not session_confirmed
            ):
                # -1 is what an OC300 answers for an unfiltered client list, with a
                # perfectly good session. The -1 branch re-logged in on the theory
                # that some firmware reports a lost session this way; keep that
                # recovery, but only once the controller says the session is gone.
                # (A write so answered has been raised above.)
                lost = await self._session_lost(sent_generation) is not False
                if lost:
                    reauth_attempted = True
                    await self._reauthenticate(sent_generation, f"omada_{code}")
                    continue
                session_confirmed = True
            if code == OMADA_ERROR_PERMISSION_DENIED:
                raise OmadaAuthorizationError("Insufficient permissions", error_code=code)
            # 6.3's QoS queue profile refusals (row 118): the controller's own words.
            if code == OMADA_ERROR_QUEUE_PROFILE_NAME_EXISTS:
                raise OmadaValidationError(envelope.msg or "Queue profile name already exists.")
            if code == OMADA_ERROR_QUEUE_PROFILE_NOT_FOUND:
                raise OmadaNotFoundError(
                    envelope.msg or "Queue profile ID does not exist.", adapter_id="omada"
                )
            if code == OMADA_ERROR_GENERIC and retry and attempt < max_attempts:
                await self._retry_sleep(attempt, "omada_generic", path)
                continue
            if method_upper in _WRITE_METHODS and code not in OMADA_ERROR_TO_DOMAIN:
                if said_no(envelope.msg, json_data):
                    raise OmadaSaidNoError((envelope.msg or "").strip(), error_code=code)
                raise OmadaUnsettledWriteError(
                    f"{envelope.msg or f'Omada error {code}'}: the controller answered the "
                    f"write to {path} with an error FreeSDN does not know, which does not "
                    "say whether it was made; check the controller",
                    error_code=code,
                )
            raise OmadaApiError(envelope.msg or f"Omada error {code}", error_code=code)

        raise OmadaApiError("Request exhausted retries")

    async def _retry_sleep(self, attempt: int, reason: str, path: str) -> None:
        self._retry_count += 1
        # Decorrelated jitter (uniform 0.8–1.2× the backoff) avoids
        # the thundering-herd effect when multiple FreeSDN workers
        # all retry against the same controller after a transient
        # failure.
        base = self.config.retry_backoff * (2 ** (attempt - 1))
        wait_time = base * random.uniform(0.8, 1.2)
        logger_http.warning(
            "retry request",
            extra={"path": path, "attempt": attempt, "wait": wait_time, "reason": reason},
        )
        await asyncio.sleep(wait_time)

    async def _paginated_request(
        self,
        method: str,
        path: str,
        *,
        page_size: int = 100,
        max_pages: int = 20,
        max_total_rows: int = 5000,
        cache_ttl: int | None = None,
        whole: bool = False,
        in_one_piece: bool = False,
        counted: list[int] | None = None,
        **kwargs: Any,
    ) -> list[dict[str, Any]]:
        """Fetch all pages from Omada paginated endpoint.

        ``counted`` gets the controller's own row count, which tells a read stopped at
        a bound from a complete one.

        ``whole``: a list that stops at a bound before the controller's ``totalRows``
        raises instead of returning part of it (a write checked against part of a list
        could miss its own row). ``in_one_piece``: a list that is not paged and always has
        a row. A first answer that names no count and no page, and has room left on the page,
        is then all of it.

        Defaults are bounded so a runaway controller (or a hostile
        cloud response) can't push us into an unbounded accumulate-
        in-memory loop. Callers that need more can pass explicit
        ``max_pages`` / ``max_total_rows`` overrides.

        Auto-detects pagination param names based on connection mode:
        - local:  ``currentPage`` / ``currentPageSize``
        - cloud:  ``page`` / ``pageSize``
        """
        rows: list[dict[str, Any]] = []
        current_page = 1
        # Pagination param names differ between internal API and OpenAPI
        if self.config.is_cloud:
            page_key, size_key = OPENAPI_PAGE_PARAM, OPENAPI_PAGE_SIZE_PARAM
        else:
            page_key, size_key = LOCAL_PAGE_PARAM, LOCAL_PAGE_SIZE_PARAM

        # Read the caller's own query parameters ONCE. Popping them inside the
        # loop kept them for page 1 only, so page 2 of a filtered list (e.g. the
        # client list with filters.active=true) went out unfiltered.
        base_params = dict(kwargs.pop("params", None) or {})
        total = 0
        seen: set[str] = set()
        while current_page <= max_pages:
            params = dict(base_params)
            params[page_key] = current_page
            params[size_key] = page_size
            result = await self._request(
                method,
                path,
                params=params,
                cache_ttl=cache_ttl,
                **kwargs,
            )
            if whole and not isinstance(result.get("data"), list):
                raise OmadaApiError(
                    f"The controller answered the list at {path} without its rows; FreeSDN "
                    "does not act on that."
                )
            if (
                whole
                and in_one_piece
                and current_page == 1
                and 0 < len(result["data"]) < page_size
                and not _PAGING_KEYS & result.keys()
            ):
                rows = list(result["data"])
                total = len(rows)
                break
            if whole:
                # Checked before the page is parsed: a page number the parser cannot
                # read is refused as the controller's, not raised from the parser.
                total = self._refuse_part_of_a_list(
                    path, result, result["data"], current_page, total if rows else None, seen
                )
            page_data = OmadaPaginatedData.model_validate(result)
            if not whole:
                total = page_data.totalRows
            rows.extend(page_data.data)
            if len(rows) >= page_data.totalRows:
                break
            if not page_data.data:
                break
            if len(rows) >= max_total_rows:
                logger_http.warning(
                    "_paginated_request hit max_total_rows guard "
                    "(path=%s rows=%d limit=%d) — truncating",
                    path,
                    len(rows),
                    max_total_rows,
                )
                break
            current_page += 1
        if current_page > max_pages and not whole and len(rows) < total:
            # The page bound ended the read before the controller's count: said in the
            # log as the row bound is (it stopped silently; a list read whole is
            # refused just below instead).
            logger_http.warning(
                "_paginated_request hit max_pages guard (path=%s rows=%d of %d, pages=%d): "
                "truncating",
                path,
                len(rows),
                total,
                max_pages,
            )
        if whole and len(rows) < total:
            raise OmadaApiError(
                f"The controller's list at {path} holds {total} rows and FreeSDN reads at most "
                f"{len(rows)}; it does not act on part of it."
            )
        if whole and len(rows) != total:
            raise OmadaApiError(
                f"The controller's list at {path} gave {len(rows)} rows for a count of "
                f"{total}; FreeSDN does not act on it."
            )
        if counted is not None:
            counted.append(total)
        return rows

    @staticmethod
    def _page_number(value: Any) -> int | None:
        """A page number as the controller wrote it (2, "2", 2.0), or None."""
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value.is_integer():
            return int(value)
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
        return None

    @staticmethod
    def _refuse_part_of_a_list(
        path: str,
        result: Any,
        page: list[dict[str, Any]],
        page_no: int,
        count_before: int | None,
        seen: set[str],
    ) -> int:
        """Check one page of a list read whole and return its row count. Every page names
        the same count (a page without it could be one of many, and a count that changes
        means the list changed while it was read); a page answered for another page
        number, or a row given twice, hides others. A row is told apart by its id, else
        by all it holds."""
        count = result.get("totalRows")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise OmadaApiError(
                f"The controller answered a page of the list at {path} without its row "
                "count; FreeSDN does not act on part of a list."
            )
        if count_before is not None and count != count_before:
            raise OmadaApiError(
                f"The controller's list at {path} changed its row count from {count_before} "
                f"to {count} while FreeSDN read it; it does not act on it."
            )
        # A page number the controller writes as text or as 2.0 (the cloud API, a
        # proxy) is still the page it answered: compared as an integer only, such a page
        # escaped the check (12-17 evening logic review, Medium). One that cannot be read
        # as a page number is refused; none at all is left to the other checks. The
        # OpenAPI spells it ``page``: read as ``currentPage`` only, its page escaped the
        # check (12-18 review, Medium).
        for key in ("currentPage", "page"):
            answered = result.get(key)
            if answered is not None and OmadaApiClient._page_number(answered) != page_no:
                raise OmadaApiError(
                    f"The controller answered page {answered!r} of the list at {path} when "
                    f"asked for page {page_no}; FreeSDN does not act on it."
                )
        for row in page:
            row_id = row.get("id") if isinstance(row, dict) else None
            if isinstance(row_id, bool) or not isinstance(row_id, (str, int)):
                identity = "row:" + json.dumps(row, sort_keys=True, default=str)
                shown = "a row"
            else:
                identity = f"id:{row_id}"
                shown = f"row {row_id}"
            if identity in seen:
                raise OmadaApiError(
                    f"The controller's list at {path} gave {shown} twice; FreeSDN does not "
                    "act on it."
                )
            seen.add(identity)
        return count

    # Default invalidation patterns for the generic ``_invalidate_on_write()``
    # call shape. We previously cleared the entire cache on every write,
    # which discarded long-lived metadata (sites, SSID lists, profile
    # catalogs) for changes that only affected one entity. The default
    # set below keeps the impact localised to data the controller
    # actually mutates frequently — devices, ports, switches, APs,
    # gateways, networks, clients — while preserving stable lookups.
    _DEFAULT_INVALIDATE_PATTERNS: tuple[str, ...] = (
        "*devices*",
        "*switches*",
        "*eaps*",
        "*gateways*",
        "*ports*",
        "*clients*",
        "*networks*",
        "*lags*",
        "*acl*",
        "*qos*",
        "*stp*",
        "*igmp*",
        "*mirror*",
        "*dhcp*",
        "*lldp*",
        "*vlans*",
        "*firmware*",
        # Port profiles (``setting/lan/profiles``): a write left the list cached.
        "*profiles*",
        # 802.1X (``setting/dot1x``): a write left the settings cached.
        "*dot1x*",
        # Site settings: 6.3's whole ``setting`` (remoteLog, time, LED), ``setting/snmp``
        # and the older ``setting/monitoring/*``. A write left them cached for the next
        # read. The key holds the path as a JSON string, so ``setting"`` ends it.
        '*/setting"*',
        "*/setting/snmp*",
        "*/setting/monitoring/*",
        # 6.3's controller-wide settings (``controller/setting``: mail server and others).
        "*/controller/setting*",
        # Hotspot vouchers and voucher groups: a create left the voucher list cached.
        "*voucher*",
        # SSIDs (``setting/wlans/{group}/ssids``) and the older ``setting/time``: a write
        # left the list or the time settings cached.
        "*/setting/wlans*",
        "*/setting/time*",
        # Reboot schedules (6.3 ``setting/service/rebootSchedules``, older
        # ``setting/rebootSchedule``).
        "*rebootSchedule*",
        # The older site LED schedule (``setting/ledSchedule``; 6.3's is in ``setting``).
        "*/setting/ledSchedule*",
        # The gateway's transmission lists (``setting/transmission/*``: port forwarding,
        # routes, NAT): a port forwarding write left the list cached (lab, 2026-12-15).
        "*/setting/transmission/*",
        # The older firewall and routing lists (``setting/firewall/ipGroups``,
        # ``setting/firewall/rules``, ``setting/routing/static``): a write on a firmware
        # without the 6.3 homes left them cached.
        "*/setting/firewall/*",
        # The older wireless settings (``setting/wireless/mesh`` and others): a write on a
        # firmware without 6.3's site settings left them cached.
        "*/setting/wireless/*",
        # 6.3's UPnP and IDS/IPS homes (setting/upnp, setting/ips).
        "*/setting/upnp*",
        "*/setting/ips*",
        "*/setting/routing/*",
        # 6.3's RADIUS profiles (``setting/radiusProfiles``): the match is case-sensitive,
        # so ``*profiles*`` misses them.
        "*/setting/radiusProfiles*",
        # VPN: 6.3's WireGuard and SSL VPN lists and site VPNs, the older
        # ``setting/vpn/*``. A write left them cached for the next read (lab, 2026-12-16).
        "*/setting/wireguard*",
        "*/setting/sslvpn*",
        "*/setting/vpns*",
        "*/setting/vpn/*",
    )

    def _invalidate_on_write(self, *patterns: str) -> None:
        """Invalidate cache entries matching ``patterns`` after a write.

        Without arguments, falls back to a curated list of patterns
        covering the entity types the API typically mutates. Pass
        explicit patterns (e.g. ``"*sites/{id}/networks*"``) to scope
        an invalidation tightly when the call-site knows which
        endpoints changed.
        """
        targets = patterns or self._DEFAULT_INVALIDATE_PATTERNS
        for pattern in targets:
            self._cache.invalidate(pattern)

    # ------------------------------------------------------------------
    # API endpoint wrappers
    # ------------------------------------------------------------------

    async def get_sites(self) -> list[dict[str, Any]]:
        return await self._paginated_request(
            "GET",
            "/sites",
            page_size=100,
            cache_ttl=CACHE_TTL_SITES,
        )

    async def ask_for_a_sign(self) -> None:
        """Ask for one row, never from the cache; raises without an answer. The list of all
        sites can take a controller longer than it is given here (E726)."""
        page_key, size_key = LOCAL_PAGE_PARAM, LOCAL_PAGE_SIZE_PARAM
        if self.config.is_cloud:
            page_key, size_key = OPENAPI_PAGE_PARAM, OPENAPI_PAGE_SIZE_PARAM
        await self._request("GET", "/sites", params={page_key: 1, size_key: 1}, cache_ttl=0)

    async def get_site(self, site_id: str) -> dict[str, Any]:
        return await self._request("GET", f"/sites/{site_id}", cache_ttl=CACHE_TTL_SITES)

    async def get_devices(
        self, site_id: str, *, fresh: bool = False, counted: list[int] | None = None
    ) -> list[dict[str, Any]]:
        return await self._paginated_request(
            "GET",
            f"/sites/{site_id}/devices",
            page_size=200,
            cache_ttl=0 if fresh else self.config.cache_ttl_devices,
            counted=counted,
        )

    async def get_device(self, site_id: str, mac: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/devices/{mac}",
            cache_ttl=self.config.cache_ttl_devices,
        )

    async def adopt_device(self, site_id: str, mac: str) -> dict[str, Any]:
        # The device is named in the body (E571: no version has a ``{mac}/adopt``), in the
        # controller's own form of a MAC: only the one in a path is brought into it.
        result = await self._request(
            "POST", f"/sites/{site_id}/cmd/devices/adopt", json_data={"mac": _omada_mac(mac)}
        )
        self._invalidate_on_write()
        return result

    async def forget_device(self, site_id: str, mac: str) -> dict[str, Any]:
        result = await self._request("POST", f"/sites/{site_id}/cmd/devices/{mac}/forget")
        self._invalidate_on_write()
        return result

    async def reboot_device(self, site_id: str, mac: str) -> dict[str, Any]:
        """Restart a device of any type.

        One address for all of them in 5.15.24.18, 6.2.14.11 and 6.3.0.111 (E571: none
        has the ``eaps/{mac}/reboot`` and the like this was sent to)."""
        result = await self._request("POST", f"/sites/{site_id}/cmd/devices/{mac}/reboot")
        self._invalidate_on_write()
        return result

    async def get_switch_ports(
        self, site_id: str, mac: str, *, fresh: bool = False
    ) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}/ports",
            cache_ttl=0 if fresh else self.config.cache_ttl_ports,
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    async def change_switch_port(
        self, site_id: str, mac: str, port_id: int, change: dict[str, Any]
    ) -> dict[str, Any]:
        """Change settings of one switch port and return the port read back.

        ``change`` is in FreeSDN's words, each optional:
        ``name``; ``enabled``; ``profile_id``; ``native_network_id``;
        ``tagged_network_ids`` (a list, or "all"); ``voice_network_id`` (None for off);
        ``poe_enabled``, ``spanning_tree``, ``loopback_detection``, ``port_isolation``,
        ``lldp_med``, ``flow_control``, ``eee`` (true or false); ``dot1x`` (0 nobody gets
        through, 1 everybody, 2 by login); ``link_speed`` (0 auto, 1 10M, 2 100M, 3 1G,
        4 2.5G, 5 10G, 6 5G, 7 25G, 8 100G, 9 40G); ``duplex`` (0 auto, 1 half, 2 full);
        ``rate_limit`` (None for off, or ``ingress_kbps`` and ``egress_kbps``);
        ``storm_control`` (None: off); ``follow_again`` with ``poe_enabled`` true: what
        :meth:`settings_from_profile` said before FreeSDN switched the PoE off, to put the
        port back to following its profile. Another key is refused, as the controller
        would drop it and answer "Success".

        The port is read fresh and sent whole. A port that follows its profile gets
        settings of its own only when the change needs one, and then all of them as they
        are in force. Nothing is sent when the port already is as asked. A new
        ``profile_id`` leaves the settings the port has of its own, as on the
        controller's page. A value the port does not show afterwards is a failure.
        """
        after = (await self.change_switch_ports(site_id, mac, {port_id: change}))[port_id]
        if isinstance(after, OmadaNotSentError) and isinstance(after.__cause__, AdapterError):
            raise after.__cause__  # of one port, what happened says more
        if isinstance(after, AdapterError):
            raise after
        return after

    @complete_before_stop
    async def bounce_switch_port(self, site_id: str, mac: str, port_id: int) -> dict[str, Any]:
        """Switch a port off and on again, and return the port read back.

        A port that is off is refused: somebody switched it off, and it would be on after.
        Once it was switched off, or may have been (its answer was lost), it is switched on
        again, more than once if need be. The page did it with two requests, and a page closed
        in between left the port off. A request that is cancelled, and a stop of FreeSDN,
        wait for the end of it (E1866).
        It ends within ``_BOUNCE_SECONDS``, and is not begun with less time than that."""
        left = io_policy.time_left()
        if left is not None and left < _BOUNCE_SECONDS:
            raise OmadaNotSentError(
                f"There is too little time left to restart port {port_id}. Nothing was sent."
            )
        with io_policy.time_limit(_BOUNCE_SECONDS):
            return await self._bounce_in_time(site_id, mac, port_id)

    async def _bounce_in_time(self, site_id: str, mac: str, port_id: int) -> dict[str, Any]:
        """:meth:`bounce_switch_port` inside its time limit."""
        begun = time.monotonic()
        with io_policy.time_limit(_BOUNCE_OFF_SECONDS):
            off = await self._port_is_off(site_id, mac, port_id)
        if off is None:
            _refuse_write(f"The controller does not say whether port {port_id} is switched on.")
        if off:
            _refuse_write(f"Port {port_id} is switched off, and a restart would switch it on.")
        whole = open_write_ledger()
        with counting_device_writes() as sent:
            try:
                off_by = _BOUNCE_OFF_SECONDS - (time.monotonic() - begun)
                after = await self._port_off_and_on(site_id, mac, port_id, sent, off_by)
            except BaseException:
                if whole is not None:
                    whole.accepted += sent.accepted
                    whole.lost += sent.lost
                    whole.refused += sent.refused
                raise
        if whole is not None:
            # The port was read back on: a write whose answer was lost before is settled.
            whole.accepted += sent.accepted + sent.lost
        return after

    async def _port_is_off(self, site_id: str, mac: str, port_id: int) -> bool | None:
        """Whether a port is switched off, read now; None when its row does not say."""
        row = (await self._list_ports(site_id, mac, [port_id])).rows[port_id]
        off = row.get("disable") if isinstance(row, dict) else None
        return off if isinstance(off, bool) else None

    async def _port_off_and_on(
        self, site_id: str, mac: str, port_id: int, sent: DeviceWriteLedger, off_by: float
    ) -> dict[str, Any]:
        """The two writes of :meth:`bounce_switch_port`; ``sent`` counts them, and the
        first one has ``off_by`` seconds."""

        waits = (_PORT_OFF_SECONDS, *_PORT_ON_RETRY_WAITS)

        async def switch_on(last: bool) -> dict[str, Any]:
            # The last try has all the time there is, but for the look at the port after it.
            with (
                io_policy.leaving_time(_PORTS_READ_BACK_SECONDS)
                if last
                else io_policy.time_limit(_BOUNCE_ON_SECONDS)
            ):
                return await self.change_switch_port(site_id, mac, port_id, {"enabled": True})

        confirmed = True
        still_to_come = ""
        after: dict[str, Any] | None = None
        try:
            with io_policy.time_limit(off_by):
                await self.change_switch_port(site_id, mac, port_id, {"enabled": False})
        except Exception:
            # Asked of what was sent: one whose answer was lost may be off.
            if not sent.took_any():
                raise
            confirmed = False
            if sent.lost:
                still_to_come = " The controller may still switch it off: look at it again."
        before = sent.accepted + sent.lost
        for tries, wait in enumerate(waits):
            if tries and (io_policy.time_left() or 0) < wait + _BOUNCE_ON_SECONDS:
                break
            await asyncio.sleep(wait)
            try:
                after = await switch_on(last=tries == len(waits) - 1)
                break
            except Exception as exc:  # whatever it is, the port is off: try again
                logger_http.warning(
                    "port %s is not switched on again yet: %s", port_id, type(exc).__name__
                )
        if after is None:
            try:
                off = await self._port_is_off(site_id, mac, port_id)
            except Exception:
                off = None
            if off is not False:
                raise OmadaPortBounceError(
                    f"Port {port_id} was switched off and could not be switched on again. "
                    f"It {'is' if off else 'may still be'} switched off: switch it on.",
                    left_off=True,
                )
            after = {"disable": False}
        if sent.accepted + sent.lost > before:
            confirmed = True  # "on" is written only to a port that was read as off
        if not confirmed:
            raise OmadaPortBounceError(
                f"Port {port_id} is switched on, but the controller did not confirm that it was "
                f"switched off before: what is connected may not have restarted.{still_to_come}",
                left_off=False,
            )
        return after

    async def change_switch_ports(
        self,
        site_id: str,
        mac: str,
        changes: dict[int, dict[str, Any]],
        seen: SwitchPorts | None = None,
    ) -> dict[int, dict[str, Any] | AdapterError]:
        """:meth:`change_switch_port` for ports of one switch: each port read back, or why
        it was not changed. The one place ports are written.

        The ports and their profiles are read together, only a port that is not as asked is
        written, and all are read back together. A controller gets 60 requests a minute:
        with four for every port, 48 ports took three minutes, and the request or the
        schedule was stopped half way. ``seen`` is what was read just before; it is read
        again as it gets old (``_PORTS_A_READ``).

        When the controller stops answering, or the time of the request is over
        (``io_policy.time_limit``), no further port is begun: each of them has an
        :class:`OmadaNotSentError`. A port whose answer was lost has an
        ``AdapterOutcomeUnknownError``."""
        if not changes:
            return {}
        for change in changes.values():
            _refuse_bad_port_change(change)
        if seen is None:
            seen = await self._list_ports(site_id, mac, changes)
        done: dict[int, dict[str, Any] | AdapterError] = {}
        sent: dict[int, dict[str, Any]] = {}
        stopped: OmadaNotSentError | None = None
        for port_id, change in changes.items():
            left = io_policy.time_left()
            if stopped is None and left is not None:
                if left < _PORT_WRITE_SECONDS + _PORTS_READ_BACK_SECONDS:
                    stopped = OmadaNotSentError(
                        "The time for one request was over before its turn. Nothing was sent to it."
                    )
            if stopped is not None:
                done[port_id] = stopped
                continue
            with io_policy.leaving_time(_PORTS_READ_BACK_SECONDS):
                try:
                    await self._read_ports_again(site_id, mac, seen, port_id, changes)
                    body = await self._port_to_send(site_id, seen, port_id, change)
                except AdapterError as exc:
                    if controller_gone(exc):
                        stopped = self._not_sent(exc)
                    done[port_id] = stopped or exc
                    continue
                if body is None:
                    done[port_id] = seen.rows[port_id]
                    continue
                sent[port_id] = body
                try:
                    await self._request(
                        "PATCH", f"/sites/{site_id}/switches/{mac}/ports/{port_id}", json_data=body
                    )
                except AdapterError as exc:
                    if controller_gone(exc):
                        stopped = self._not_sent(exc)
                    if write_refused(exc):
                        done[port_id] = stopped or exc
                    elif isinstance(exc, AdapterOutcomeUnknownError):
                        done[port_id] = exc
                    else:
                        lost = OmadaPortUnknownError(
                            f"The controller did not answer the change of port {port_id}: it may "
                            "have been made"
                        )
                        lost.__cause__ = exc
                        done[port_id] = lost
            seen.written += 1
            self._invalidate_on_write()

        rows = dict(seen.rows)
        unkept = {port_id: ["all of it"] for port_id in sent if port_id not in done}
        gone: AdapterError | None = None
        # After a request without an answer, the next one is not waited for as long again.
        silent = stopped is not None and stopped.__cause__ is not None
        for wait in _PORT_READ_BACK_WAITS:
            if not unkept:
                break
            await asyncio.sleep(wait)
            # Read alone, those answered before the controller had gone count.
            for part in [list(unkept)] if seen.whole else [[port_id] for port_id in unkept]:
                try:
                    if gone is None:
                        limit = io_policy.time_limit(_PORTS_READ_BACK_SECONDS)
                        with limit if silent else contextlib.nullcontext():
                            rows |= await self._read_ports(site_id, mac, part, listed=seen.whole)
                except AdapterError as exc:
                    gone = exc
                if gone is not None:
                    rows |= dict.fromkeys(part, gone)
            for port_id in list(unkept):
                row = rows[port_id]
                if isinstance(row, AdapterError):
                    failure = OmadaNotReadBackError(
                        f"The controller took the change of port {port_id}, but the port could "
                        "not be read back"
                    )
                    failure.__cause__ = row
                    done[port_id] = failure
                    del unkept[port_id]
                    continue
                row = row if isinstance(row, dict) else {}
                unkept[port_id] = _port_unkept(sent[port_id], row, changes[port_id])
                if not unkept[port_id]:
                    done[port_id] = row
                    del unkept[port_id]
        for port_id, keys in unkept.items():
            done[port_id] = OmadaNotKeptError(
                f"The controller answered the change of port {port_id} but did not keep: "
                f"{', '.join(keys)}"
            )
        again = self._ports_to_change_again(changes, sent, done, seen)
        if again:
            # From a new read: not every one of them was read back.
            known = SwitchPorts(
                rows, seen.whole, seen.profiles, seen.profiles_read_at, written=_PORTS_A_READ
            )
            second = (
                dict.fromkeys(again, stopped)
                if stopped is not None
                else await self.change_switch_ports(site_id, mac, again, known)
            )
            for port_id, after in second.items():
                if isinstance(done[port_id], AdapterError):
                    # What went wrong at the first step says more than that there was no second.
                    if not isinstance(after, OmadaNotSentError):
                        done[port_id] = after
                    continue
                if isinstance(after, AdapterError) and not isinstance(
                    after, (AdapterOutcomeUnknownError, OmadaNotKeptError)
                ):
                    # The first step was made: neither "refused" nor "not sent".
                    half = OmadaPortUnknownError(
                        f"Port {port_id} has PoE power again, but does not follow its port "
                        "profile yet"
                    )
                    half.__cause__ = after
                    after = half
                done[port_id] = after
        return {port_id: done[port_id] for port_id in changes}

    @staticmethod
    def _not_sent(why: AdapterError) -> OmadaNotSentError:
        """What a port has whose turn did not come, as the controller had gone before."""
        failure = OmadaNotSentError(
            "The controller had stopped answering before its turn. Nothing was sent to it."
        )
        failure.__cause__ = why
        return failure

    @staticmethod
    def _ports_to_change_again(
        changes: dict[int, dict[str, Any]],
        sent: dict[int, dict[str, Any]],
        done: dict[int, dict[str, Any] | AdapterError],
        seen: SwitchPorts,
    ) -> dict[int, dict[str, Any]]:
        """The second step of the ports that are to follow their profile again.

        One the controller does not let back gets its PoE switched on as a setting of its
        own: power comes first. One whose profile leaves the PoE to the port had to be
        switched on before it can go back."""
        again: dict[int, dict[str, Any]] = {}
        for port_id, body in sent.items():
            change, after = changes[port_id], done[port_id]
            if "follow_again" not in change:
                continue
            if body["profileOverrideEnable"] is False:
                if isinstance(after, AdapterError):
                    again[port_id] = {"poe_enabled": True}
            elif not isinstance(after, AdapterError):
                profile = seen.profiles.get(str(after.get("profileId")))
                if _can_follow_again(after, profile, change["follow_again"]):
                    again[port_id] = change
        return again

    async def read_switch_ports(
        self, site_id: str, mac: str, port_ids: Iterable[int]
    ) -> SwitchPorts:
        """Read ports of one switch for a change: one alone, more with the switch's list
        where it has all of a port (:meth:`_list_ports`), else each alone. A port that
        could not be read has the error in its place."""
        wanted = list(port_ids)
        seen = await self._list_ports(site_id, mac, wanted)
        if not seen.whole and len(wanted) > 1:
            left = [n for n in wanted if n not in seen.rows]
            seen.rows |= await self._read_ports(site_id, mac, left, listed=False)
            seen.alone = None
        return seen

    async def _list_ports(self, site_id: str, mac: str, port_ids: Iterable[int]) -> SwitchPorts:
        """The switch's list of its ports, if a port can be written from it.

        A port is written as a whole object, so a setting the list left out would be lost.
        Its rows are of the class one port is answered in (5.15.24.18, 6.3.0.111), and one
        port read alone makes sure of it. If the list has less, only that port is given:
        the others are read alone, each before its turn."""
        wanted = list(port_ids)
        if not wanted:
            return SwitchPorts({}, True)
        if len(wanted) == 1:
            rows = await self._read_ports(site_id, mac, wanted, listed=False)
            if isinstance(rows[wanted[0]], AdapterError):
                raise rows[wanted[0]]
            return SwitchPorts(rows, False, alone=wanted[0])
        rows = await self._read_ports(site_id, mac, wanted, listed=True)
        read_at = time.monotonic()  # what is read below makes the list no newer
        readable = [n for n in wanted if isinstance(rows[n], dict)]
        for number in readable[:3]:  # one that cannot be read alone says nothing of the list
            alone = (await self._read_ports(site_id, mac, [number], listed=False))[number]
            if not isinstance(alone, dict):
                continue
            if all(alone.get(k) is None or rows[number].get(k) is not None for k in _PORT_READ):
                return SwitchPorts(rows, True, read_at=read_at)
            refused = {n: row for n, row in rows.items() if isinstance(row, AdapterError)}
            return SwitchPorts({**refused, number: alone}, False, alone=number)
        refused = {n: row for n, row in rows.items() if n not in readable}
        return SwitchPorts(refused, not readable)

    async def _read_ports_again(
        self,
        site_id: str,
        mac: str,
        seen: SwitchPorts,
        port_id: int,
        port_ids: Iterable[int],
    ) -> None:
        """Make sure ``port_id`` is written from a new read: the switch's list, again after
        every ``_PORTS_A_READ`` ports or ``_PORT_READ_AGE``, or the port alone just before."""
        if isinstance(seen.rows.get(port_id), OmadaRefusedError):
            return
        fresh = time.monotonic() - seen.read_at < _PORT_READ_AGE
        if seen.whole:
            if fresh and seen.written < _PORTS_A_READ:
                return
            seen.rows |= await self._read_ports(site_id, mac, port_ids, listed=True)
        else:
            if fresh and seen.alone == port_id and not seen.written:
                return
            seen.rows |= await self._read_ports(site_id, mac, [port_id], listed=False)
            seen.alone = port_id
        seen.written, seen.read_at = 0, time.monotonic()

    async def _read_ports(
        self, site_id: str, mac: str, port_ids: Iterable[int], *, listed: bool
    ) -> dict[int, Any]:
        """Each port as the controller answers it now, or why it cannot be read. Raises when
        the controller is gone."""
        rows: dict[int, Any] = {}
        if not listed:
            for number in port_ids:
                try:
                    rows[number] = await self.get_switch_port_overrides(
                        site_id, mac, number, fresh=True
                    )
                except AdapterError as exc:
                    if controller_gone(exc):
                        raise
                    rows[number] = exc
            return rows
        found: dict[Any, list[dict[str, Any]]] = {}
        for row in await self.get_switch_ports(site_id, mac, fresh=True):
            found.setdefault(row.get("port"), []).append(row)
        for number in port_ids:
            there = found.get(number, [None])
            rows[number] = there[0]
            if len(there) > 1:
                rows[number] = OmadaRefusedError(
                    f"The controller lists port {number} {len(there)} times, as the switches of "
                    "a stack do, and FreeSDN cannot tell which one is meant. Nothing was sent. "
                    "Change it on the controller."
                )
        return rows

    async def _profile_of(self, site_id: str, seen: SwitchPorts, profile_id: str) -> dict[str, Any]:
        """A port profile, asked for once a change, also when the controller has no answer,
        and again when that is older than ``_PORT_READ_AGE``."""
        read_at = seen.profiles_read_at.get(profile_id)
        if read_at is None or time.monotonic() - read_at >= _PORT_READ_AGE:
            try:
                profile = await self.get_port_profile(site_id, profile_id, fresh=True)
            except AdapterError as exc:
                seen.profiles[profile_id] = exc
            else:
                seen.profiles[profile_id] = profile
            seen.profiles_read_at[profile_id] = time.monotonic()
        profile = seen.profiles[profile_id]
        if isinstance(profile, AdapterError):
            raise profile
        return profile if isinstance(profile, dict) else {}

    async def settings_from_profile(
        self, site_id: str, seen: SwitchPorts, port_id: int
    ) -> dict[str, Any] | None:
        """What a port that follows its profile has from it, but for the PoE. None for a
        port with settings of its own. Kept by who switches the PoE off for a while: the
        port then gets all of this as settings of its own, and ``follow_again`` with it
        puts the port back, unless somebody changed one of them meanwhile."""
        port = seen.rows.get(port_id)
        if not isinstance(port, dict) or not port.get("profileId"):
            return None
        if port.get("profileOverrideEnable") is True:
            return None
        profile = await self._profile_of(site_id, seen, port["profileId"])
        now = _port_now(port, profile, own=False, own_vlans=_has_own_vlans(port, profile))
        left = {"profileId": port["profileId"], **_port_own_part(now), **_held(now, _PORT_QOS)}
        if not _port_has_vlans(port):  # a speed is a setting of the same kind there
            left |= _held(port, ("linkSpeed", "duplex"))
        left.pop("poe", None)
        return left

    async def _port_to_send(
        self, site_id: str, seen: SwitchPorts, port_id: int, change: dict[str, Any]
    ) -> dict[str, Any] | None:
        """The whole object that makes ``change`` on a port; None when it is as asked."""
        port = seen.rows.get(port_id)
        _refuse_port_not_sent_whole(port, port_id, change)
        profile_id = change.get("profile_id", port["profileId"])
        own_vlans = _has_own_vlans(port, {}) or not _port_has_vlans(port)
        profile: dict[str, Any] = {}
        if (
            profile_id != port["profileId"]
            or not own_vlans
            or port.get("profileOverrideEnable") is not True
            or "follow_again" in change
        ):
            profile = await self._profile_of(site_id, seen, profile_id)
            if not profile:
                _refuse_write(f"The controller did not answer the profile of port {port_id}.")
        if (
            profile_id != port["profileId"]
            and not own_vlans
            and profile.get("vlanConfigEnable") is False
            and not {"native_network_id", "tagged_network_ids"} <= set(change)
        ):
            _refuse_write(
                "This port profile has no VLANs, and the port has none of its own. Give the "
                "native and the tagged networks in the same change."
            )
        if _can_follow_again(port, profile, change.get("follow_again")):
            return _port_body({**port, "profileOverrideEnable": False}, profile, {})
        body = _port_body(port, profile, change)
        if profile_id == port["profileId"] and _port_kept(body, _port_body(port, profile, {})):
            return None
        return body

    async def get_port_statistics(self, site_id: str, mac: str, port_id: int) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}/ports/{port_id}/stats",
            cache_ttl=self.config.cache_ttl_ports,
        )

    async def _read_first_supported(
        self,
        forms: list[tuple[str, Callable[[], Awaitable[Any]]]],
        what: str,
    ) -> Any:
        """Return the first form of a read this controller answers.

        Each form is ``(endpoint key, call)``. A form the firmware does not serve
        (-1600) is remembered per controller and firmware version and skipped from
        then on; an HTTP 404 or any other API refusal (for example -1001 for the
        wrong request shape) just moves on to the next form. A session that cannot
        be re-established is not swallowed, so a dead controller costs one login
        attempt, not one per form.
        """
        last_exc: Exception | None = None
        refused: Exception | None = None
        for endpoint, call in forms:
            if self._endpoint_unsupported(endpoint):
                continue
            try:
                return await call()
            except OmadaProOnlyError:
                raise
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported(endpoint, exc)
                last_exc = exc
            except OmadaApiError as exc:
                logger_http.debug(
                    "read form refused", extra={"endpoint": endpoint, "error": str(exc)}
                )
                refused = exc
        # A form the firmware serves but refused says more than one it does not
        # serve: the read is there and failed (502), it is not missing (501).
        if refused is not None:
            raise refused
        if last_exc is not None:
            raise last_exc
        raise OmadaUnsupportedEndpointError(
            f"this controller firmware serves no known endpoint for {what}",
            adapter_id="omada",
        )

    @staticmethod
    def _rows_of(data: Any, *keys: str) -> list[dict[str, Any]]:
        """Pull the row list out of the envelope variants Omada uses."""
        if isinstance(data, list):
            return data
        if not isinstance(data, dict):
            return []
        for key in ("data", *keys):
            value = data.get(key)
            if isinstance(value, list):
                return value
        for value in data.values():
            if isinstance(value, list):
                return value
        return []

    async def get_networks(self, site_id: str, *, whole: bool = False) -> list[dict[str, Any]]:
        """LAN networks (VLANs) of a site.

        The list is paged. An OC300 on 6.3 answers the unpaged path with -1001
        "Invalid request parameters." and the paged one with every network, and
        the 5.x reference client pages it as well, so the paged form goes first.
        The unpaged path and ``/setting/lan`` (-1600 on 6.3) stay as fallbacks.

        ``whole``: a list that failed, or has fewer rows than the controller counts,
        raises instead of answering as if there were no (other) networks. The sync takes
        a network that is not in the list for a removed one.
        """
        ttl = self.config.cache_ttl_config
        networks = f"/sites/{site_id}/setting/lan/networks"
        try:
            data = await self._read_first_supported(
                [
                    (
                        "lan_networks_paged",
                        lambda: self._paginated_request(
                            "GET", networks, page_size=100, cache_ttl=ttl, whole=whole
                        ),
                    ),
                    ("lan_networks", lambda: self._request("GET", networks, cache_ttl=ttl)),
                    (
                        "lan_setting",
                        lambda: self._request(
                            "GET", f"/sites/{site_id}/setting/lan", cache_ttl=ttl
                        ),
                    ),
                ],
                "LAN networks",
            )
        except OmadaApiError:
            if whole:
                raise
            return []
        rows = self._rows_of(data, "networks")
        if whole and isinstance(data, dict) and (data.get("totalRows") or 0) > len(rows):
            raise OmadaApiError(
                f"the controller's network list could not be read whole ({len(rows)} rows read)",
                adapter_id="omada",
            )
        return rows

    async def create_network(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/lan/networks",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_network(
        self, site_id: str, network_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/lan/networks/{network_id}",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def get_networks_fresh(self, site_id: str) -> list[dict[str, Any]]:
        """The networks as the controller holds them now: never from the cache, and a
        failed read raises (``get_networks`` answers it with an empty list).

        A 6.3 PATCH replaces the whole network: a field it leaves out goes back to
        its default (lab controller, 2026-12-15). An update sends the row back with
        its change, and an update or delete by tag needs today's tag: a cached copy
        would undo a change made since, or reach a network retagged since.

        The list is read whole or not at all: a page that comes back empty before the
        controller's ``totalRows`` raises, where the shared paged read stops (after
        20 pages, too), so a network on a page not read is never "absent". Each page
        is checked as the shared read checks a list read whole: an answer without its
        rows or its row count, a count that changes, a page answered for another page
        number or a row given twice raises. A malformed page parsed as an empty list,
        so the networks read as none (tracked Medium 12).
        """
        if self.config.is_cloud:
            page_key, size_key = OPENAPI_PAGE_PARAM, OPENAPI_PAGE_SIZE_PARAM
        else:
            page_key, size_key = LOCAL_PAGE_PARAM, LOCAL_PAGE_SIZE_PARAM
        path = f"/sites/{site_id}/setting/lan/networks"
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        total: int | None = None
        # 4094 tags at 100 a page: 41 pages; anything past that is not a whole list.
        for page in range(1, 42):
            result = await self._request(
                "GET", path, params={page_key: page, size_key: 100}, cache_ttl=0
            )
            if not isinstance(result, dict) or not isinstance(result.get("data"), list):
                raise OmadaApiError(
                    f"The controller answered the list at {path} without its rows; FreeSDN "
                    "does not act on that.",
                    adapter_id="omada",
                )
            total = self._refuse_part_of_a_list(path, result, result["data"], page, total, seen)
            data = OmadaPaginatedData.model_validate(result)
            rows.extend(data.data)
            if len(rows) >= total:
                if len(rows) != total:
                    raise OmadaApiError(
                        f"The controller's list at {path} gave {len(rows)} rows for a count "
                        f"of {total}; FreeSDN does not act on it.",
                        adapter_id="omada",
                    )
                return rows
            if not data.data:
                break
        raise OmadaApiError(
            f"the controller's network list could not be read whole ({len(rows)} rows read)",
            adapter_id="omada",
        )

    async def get_network_for_write(self, site_id: str, network_id: str) -> dict[str, Any] | None:
        """One network as the controller holds it now (``get_networks_fresh``)."""
        rows = await self.get_networks_fresh(site_id)
        return next((row for row in rows if str(row.get("id")) == str(network_id)), None)

    async def delete_network(self, site_id: str, network_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE", f"/sites/{site_id}/setting/lan/networks/{network_id}"
        )
        self._invalidate_on_write()
        return result

    async def get_wlan_groups(self, site_id: str, *, whole: bool = False) -> list[dict[str, Any]]:
        """Get WLAN groups (not individual SSIDs). ``whole``: all of them, or it raises.

        6.3, 6.2 and 5.15 give this list in one piece, with no row count (recorded); the
        primary group is always in it."""
        rows = await self._paginated_request(
            "GET",
            f"/sites/{site_id}/setting/wlans",
            page_size=100,
            cache_ttl=self.config.cache_ttl_config,
            whole=whole,
            in_one_piece=True,
        )
        return rows

    async def get_ssids(self, site_id: str) -> list[dict[str, Any]]:
        """Get ALL SSIDs across all WLAN groups.

        A group that could not be read raises once the others were: a list without its
        SSIDs read as those being gone, and the sync removed them from FreeSDN. So does a
        group whose list this controller does not serve (-1600 or HTTP 404): the SSIDs are
        there, only not told. The error (:class:`OmadaPartialListError`) holds the SSIDs of
        the groups that were.
        """
        groups = await self.get_wlan_groups(site_id, whole=True)
        all_ssids: list[dict[str, Any]] = []
        failures: list[tuple[str, Exception]] = []
        for group in groups:
            group_id = group.get("id")
            if not group_id:
                continue
            try:
                ssids = await self._paginated_request(
                    "GET",
                    f"/sites/{site_id}/setting/wlans/{group_id}/ssids",
                    page_size=100,
                    cache_ttl=self.config.cache_ttl_config,
                    whole=True,
                )
                for s in ssids:
                    s["_wlanGroupId"] = group_id
                    s["_wlanGroupName"] = group.get("name", "")
                all_ssids.extend(ssids)
            except (OmadaApiError, OmadaTimeoutError) as exc:
                failures.append((str(group.get("name") or group_id), exc))
        if failures:
            unserved = [n for n, e in failures if isinstance(e, OmadaUnsupportedEndpointError)]
            failed = [e for _, e in failures if not isinstance(e, OmadaUnsupportedEndpointError)]
            raise OmadaPartialListError(
                f"the SSIDs of {len(failures)} of {len(groups)} WLAN groups could not be read: "
                + "; ".join(f"{name}: {exc}" for name, exc in failures),
                all_ssids,
                not_served=unserved,
                read_failed=bool(failed),
            ) from (failed or [failures[0][1]])[0]
        return all_ssids

    async def _wlan_of_ssid(self, site_id: str, ssid_id: str) -> str:
        """The WLAN group that holds an SSID.

        A group that could not be read raises its failure when no other group holds the
        SSID: answered as "not found", a delete was reported done with the SSID on air.
        """
        failure: Exception | None = None
        for group in await self.get_wlan_groups(site_id):
            group_id = group.get("id")
            if not group_id:
                continue
            try:
                ssids = await self._paginated_request(
                    "GET", f"/sites/{site_id}/setting/wlans/{group_id}/ssids", page_size=100
                )
            except Exception as exc:  # noqa: BLE001 - raised below unless another group has it
                failure = failure or exc
                continue
            if any(s.get("id") == ssid_id for s in ssids):
                return str(group_id)
        if failure is not None:
            raise failure
        raise OmadaApiError("WLAN group not found for SSID", adapter_id="omada")

    async def create_ssid(
        self,
        site_id: str,
        config: dict[str, Any],
        wlan_id: str | None = None,
    ) -> dict[str, Any]:
        if not wlan_id:
            groups = await self.get_wlan_groups(site_id)
            wlan_id = groups[0]["id"] if groups else None
        if not wlan_id:
            raise OmadaApiError("No WLAN group available", adapter_id="omada")
        # 6.3 needs fields FreeSDN's request does not set (lab 6.3.0.111, 2026-12-15:
        # without them -1001 "rateLimit should not be null", "pmfMode should be 1 or 2 or
        # 3", ...): its web UI's defaults fill them. A key goes with WPA2-AES, as 6.3
        # refuses a key alone. The SSID is read back: what it did not keep is a failure.
        form = _ssid_form(config)
        body = _merged_settings(_SSID_DEFAULTS, form)
        if isinstance(body.get("pskSetting"), dict):
            body["pskSetting"] = {**_SSID_PSK_DEFAULTS, **body["pskSetting"]}
        body["pmfMode"] = _pmf_for_key(body.get("pskSetting"), body.get("pmfMode"))
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids",
            json_data=body,
        )
        self._invalidate_on_write()
        ssid_id = (result.get("ssidId") or result.get("id")) if isinstance(result, dict) else None
        if not ssid_id:
            raise OmadaApiError(
                "The controller answered the SSID create but named no SSID; check its "
                "wireless networks page for what it made."
            )
        stored = await self._ssid_row(site_id, wlan_id, ssid_id)
        unkept = sorted(k for k, v in form.items() if not _setting_kept(stored.get(k), v))
        if unkept:
            raise OmadaApiError(
                f"The controller made SSID {ssid_id} but did not keep: {', '.join(unkept)}"
            )
        # ``id``: what FreeSDN keeps as the SSID's external id (6.3 answers ``ssidId``).
        return {**result, "id": ssid_id}

    async def _ssid_row(self, site_id: str, wlan_id: str, ssid_id: str) -> dict[str, Any]:
        """One SSID as the controller holds it now (its list row: 6.3 takes it back whole)."""
        rows = await self._paginated_request(
            "GET", f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids", page_size=100, cache_ttl=0
        )
        for row in rows:
            if row.get("id") == ssid_id:
                return row
        raise OmadaNotFoundError(f"SSID {ssid_id} not found", adapter_id="omada")

    async def update_ssid(
        self,
        site_id: str,
        ssid_id: str,
        config: dict[str, Any],
        wlan_id: str | None = None,
    ) -> dict[str, Any]:
        if not wlan_id:
            wlan_id = await self._wlan_of_ssid(site_id, ssid_id)
        # 6.3 takes an SSID only whole (lab 6.3.0.111, 2026-12-15: a partial PATCH answers
        # -1001 "rateLimit should not be null | wlanScheduleEnable ..."): the change is
        # merged onto the SSID read fresh and read back. Its on/off is not a site-wide
        # setting there (``ssidEnable`` is set per access point; the PATCH keeps nothing),
        # so a change of it is refused before anything is sent. 6.2.14.11 has no SSID
        # ``enable`` either and keeps none (lab 1059, 2026-12-21). An older firmware whose
        # SSID carries ``enable`` gets it sent and read back (unrecorded; tracked Medium 10).
        path = f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids/{ssid_id}"
        stored = await self._ssid_row(site_id, wlan_id, ssid_id)
        change = _ssid_vlan_change(stored, _ssid_form(config))
        site_wide = _before_6_3(self._controller_version) and "enable" in stored
        enable = None if site_wide else change.pop("enable", None)
        if enable is not None and bool(enable) != bool(stored.get("ssidEnable", True)):
            raise OmadaApiError(
                "This controller does not turn an SSID on or off for the whole site "
                "(it is set per access point); nothing was sent."
            )
        if isinstance(change.get("pskSetting"), dict):
            change["pskSetting"] = {
                **_SSID_PSK_DEFAULTS,
                **(stored.get("pskSetting") or {}),
                **change["pskSetting"],
            }
        pmf_mode = change.get("pmfMode", stored.get("pmfMode"))
        lifted = _pmf_for_key(change.get("pskSetting") or stored.get("pskSetting"), pmf_mode)
        if lifted != pmf_mode:
            change["pmfMode"] = lifted
        result: dict[str, Any] = await self._write_settings_whole(
            "SSID",
            stored,
            change,
            send=lambda body: self._request("PATCH", path, json_data=body),
            read_back=lambda: self._ssid_row(site_id, wlan_id, ssid_id),
        )
        return result

    async def delete_ssid(
        self,
        site_id: str,
        ssid_id: str,
        wlan_id: str | None = None,
    ) -> dict[str, Any]:
        if not wlan_id:
            wlan_id = await self._wlan_of_ssid(site_id, ssid_id)
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids/{ssid_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_clients(self, site_id: str, *, or_raise: bool = False) -> list[dict[str, Any]]:
        """Connected clients of a site.

        The first form asks for active clients only. On 6.2 and later the
        unfiltered list always answers -1 "General error." (the controller fails
        while scoring client health; reported by TP-Link users on 6.2.0.17 and
        seen on an OC300 running 6.3.0.111), while ``filters.active=true`` returns
        every connected client with its Wi-Fi fields. ha-omada has long sent the
        same filter to pre-6.0 controllers. The unfiltered list and the known-clients history
        (which also lists offline clients and carries few fields) are fallbacks.

        ``or_raise``: when no form is answered, raise what the controller said instead of
        answering as if nobody were connected.
        """
        clients_path = f"/sites/{site_id}/clients"
        forms: list[tuple[str, str, dict[str, str] | None]] = [
            ("active", clients_path, {"filters.active": "true"}),
            ("all", clients_path, None),
            ("known", f"/sites/{site_id}/insight/clients", None),
            ("stat", f"/sites/{site_id}/stat/clients", None),
        ]
        # Cache the form that worked last time so subsequent calls
        # skip the (potentially 4 × timeout-seconds) fallback walk.
        working = getattr(self, "_working_clients_form", None)
        if working:
            forms = [f for f in forms if f[0] == working] + [f for f in forms if f[0] != working]

        last_exc: Exception | None = None
        refused: Exception | None = None  # by a form this firmware does serve
        answered = False
        for i, (label, path, params) in enumerate(forms):
            try:
                # Disable inner-retry on non-primary forms so each
                # fallback fails fast — we don't want to wait 4 × the
                # full retry budget when the controller has simply
                # moved the endpoint to a different location.
                retry = i == 0
                rows = await self._paginated_request(
                    "GET",
                    path,
                    page_size=500,
                    cache_ttl=self.config.cache_ttl_clients,
                    retry=retry,
                    params=params,
                )
                self._working_clients_form = label
                return rows
            except (OmadaSessionExpiredError, OmadaApiError, OmadaNotFoundError) as exc:
                last_exc = exc
                if refused is None and not isinstance(exc, OmadaUnsupportedEndpointError):
                    refused = exc
                if i < len(forms) - 1:
                    logger_http.debug(
                        "client endpoint fallback",
                        extra={"from": label, "to": forms[i + 1][0]},
                    )
                    continue

        # Paginated requests all failed — try non-paginated as last resort.
        # Some Omada firmware returns errorCode on paginated params but works
        # fine without them, returning all clients in a single response.
        for path in (clients_path,):  # Only try the primary endpoint
            try:
                data = await self._request(
                    "GET",
                    path,
                    cache_ttl=self.config.cache_ttl_clients,
                    retry=False,
                )
                if isinstance(data, dict):
                    answered = True
                    rows = data.get("data") or data.get("result") or data.get("clientList") or []
                    if isinstance(rows, list) and rows:
                        logger_http.info(
                            "client list succeeded via non-paginated fallback",
                            extra={"path": path, "count": len(rows)},
                        )
                        self._working_clients_form = "all_unpaged"
                        return rows
            except Exception as exc:
                logger_http.debug("client endpoint path failed: %s — %s", path, exc)

        logger_http.warning(
            "all client endpoint paths failed",
            extra={"last_error": str(last_exc)},
        )
        failure = refused or last_exc
        if or_raise and failure is not None and not answered:
            raise failure
        return []

    async def get_clients_enriched(
        self, site_id: str, concurrency: int = 8
    ) -> list[dict[str, Any]]:
        """Get all clients, enriching wireless ones with detail (WiFi fields).

        Rows from the known-clients fallback carry no ssid/band/channel/signal,
        so those wireless clients get a per-client detail read
        (/sites/{id}/clients/{mac}) in parallel batches, merged back in. Rows
        from the active-client list already carry ssid, rssi, signalLevel,
        channel and radioId (the detail read adds none of them), so they are
        not fetched again. Enriching all of them cost one read per wireless
        client on every sync, and that fan-out is what timed out on the rate
        limiter.

        Raises when no form of the list was answered.
        """
        clients = await self.get_clients(site_id, or_raise=True)
        if not clients:
            return clients

        # Identify wireless clients that need enrichment
        wireless_macs = [
            c["mac"]
            for c in clients
            if c.get("wireless") is True and c.get("mac") and not c.get("ssid")
        ]
        if not wireless_macs:
            return clients

        # Fetch details concurrently with a semaphore to limit load
        sem = asyncio.Semaphore(concurrency)

        async def _fetch_detail(mac: str) -> tuple[str, dict[str, Any] | None]:
            async with sem:
                try:
                    detail = await self.get_client(site_id, mac)
                    return (mac, detail)
                except Exception:
                    logger_http.debug("client detail fallback failed", extra={"mac": mac})
                    return (mac, None)

        results = await asyncio.gather(
            *[_fetch_detail(m) for m in wireless_macs],
            return_exceptions=True,
        )

        detail_map: dict[str, dict[str, Any]] = {}
        for r in results:
            if isinstance(r, tuple) and r[1] is not None:
                detail_map[r[0].upper()] = r[1]

        # Merge detail data back into list entries
        enriched: list[dict[str, Any]] = []
        for c in clients:
            mac_upper = (c.get("mac") or "").upper()
            if mac_upper in detail_map:
                # Detail response is the superset — use it, filling gaps
                merged = {**c, **detail_map[mac_upper]}
                enriched.append(merged)
            else:
                enriched.append(c)

        logger_http.info(
            "clients enriched",
            extra={"total": len(clients), "wireless_enriched": len(detail_map)},
        )
        return enriched

    async def block_client(self, site_id: str, mac: str) -> dict[str, Any]:
        result = await self._request("POST", f"/sites/{site_id}/cmd/clients/{mac}/block")
        self._invalidate_on_write()
        return result

    async def unblock_client(self, site_id: str, mac: str) -> dict[str, Any]:
        result = await self._request("POST", f"/sites/{site_id}/cmd/clients/{mac}/unblock")
        self._invalidate_on_write()
        return result

    async def kick_client(self, site_id: str, mac: str) -> dict[str, Any]:
        """Alias for reconnect_client (backwards compat)."""
        return await self.reconnect_client(site_id, mac)

    # ------------------------------------------------------------------
    # Switch-specific endpoints
    # ------------------------------------------------------------------

    async def get_switches(self, site_id: str) -> list[dict[str, Any]]:
        """Get all switches with full detail (device_capabilities, ports, uplinks).

        Per-switch detail calls fan out concurrently behind a bounded
        semaphore. The previous sequential loop made the switches
        page take O(n × per-call latency) seconds.
        """
        devices = await self.get_devices(site_id)
        switch_devices = [d for d in devices if d.get("type") == "switch"]
        sem = asyncio.Semaphore(10)

        async def _detail(d: dict[str, Any]) -> dict[str, Any]:
            async with sem:
                try:
                    return await self._request(
                        "GET",
                        f"/sites/{site_id}/switches/{d.get('mac')}",
                        cache_ttl=self.config.cache_ttl_devices,
                    )
                except Exception:
                    return d

        gathered = await asyncio.gather(
            *[_detail(d) for d in switch_devices], return_exceptions=True
        )
        return [
            r if isinstance(r, dict) else d for d, r in zip(switch_devices, gathered, strict=False)
        ]

    async def get_switch(self, site_id: str, mac: str) -> dict[str, Any]:
        """Get full switch detail: device_capabilities, ports, uplinks, downlinks."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}",
            cache_ttl=self.config.cache_ttl_devices,
        )

    async def get_switch_port_overrides(
        self, site_id: str, mac: str, port_id: int, *, fresh: bool = False
    ) -> dict[str, Any]:
        """Get current port profile override settings for a switch port."""
        port = await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}/ports/{port_id}",
            cache_ttl=0 if fresh else self.config.cache_ttl_ports,
        )
        return port

    async def get_switch_stp_config(self, site_id: str) -> dict[str, Any]:
        """Get site-level STP / RSTP global config."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/lan/stp",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_switch_stp_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Update site-level STP config (mode, priority, hello, forward delay, max age)."""
        return await self._write_whole(
            "STP settings", "PATCH", f"/sites/{site_id}/setting/lan/stp", config
        )

    async def get_switch_lag_groups(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """Get LAG / LAGG groups for a switch."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}/lags",
            cache_ttl=self.config.cache_ttl_config,
        )
        rows = data.get("data") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            # The sync removes a LAG that is not in the list: no list is not an empty one.
            raise OmadaApiError(
                "the controller answered without the switch's list of LAGs", adapter_id="omada"
            )
        if isinstance(data, dict) and (data.get("totalRows") or 0) > len(rows):
            raise OmadaApiError(
                f"the switch's list of LAGs could not be read whole ({len(rows)} rows read)",
                adapter_id="omada",
            )
        return rows

    async def delete_switch_lag(
        self,
        site_id: str,
        mac: str,
        lag_id: int,
    ) -> dict[str, Any]:
        """Delete a LAG group from a switch."""
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/switches/{mac}/lags/{lag_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_switch_igmp_config(self, site_id: str, mac: str) -> dict[str, Any]:
        """Get IGMP snooping config for a switch."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}/igmpSnooping",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def get_switch_acl_rules(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """Get ACL rules bound to a switch."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/switches/{mac}/acl",
            cache_ttl=self.config.cache_ttl_config,
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    # ------------------------------------------------------------------
    # Access Point endpoints
    # ------------------------------------------------------------------

    async def get_aps(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET", f"/sites/{site_id}/eaps", cache_ttl=self.config.cache_ttl_devices
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    async def get_ap(self, site_id: str, mac: str) -> dict[str, Any]:
        return await self._request(
            "GET", f"/sites/{site_id}/eaps/{mac}", cache_ttl=self.config.cache_ttl_devices
        )

    async def get_ap_lan_port(self, site_id: str, mac: str) -> dict[str, Any]:
        """Get AP LAN port settings (VLAN, PoE out)."""
        ap = await self.get_ap(site_id, mac)
        return ap.get("lanPortSettings", ap.get("lanPort", {}))

    async def update_ap(self, site_id: str, mac: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request("PATCH", f"/sites/{site_id}/eaps/{mac}", json_data=config)
        self._invalidate_on_write()
        return result

    async def _read_ap(self, site_id: str, mac: str) -> dict[str, Any]:
        ap = await self._request("GET", f"/sites/{site_id}/eaps/{mac}", cache_ttl=0)
        return ap if isinstance(ap, dict) else {}

    async def _write_ap(
        self,
        site_id: str,
        mac: str,
        write: tuple[str, str, dict[str, Any]],
        shows: Callable[[dict[str, Any]], bool],
        what: str,
    ) -> dict[str, Any]:
        """Send one change of an access point (method, path below it, body) and make sure
        it shows: the controller answers "Success" to a key it drops (E571)."""
        method, path, body = write
        result = await self._request(method, f"/sites/{site_id}/eaps/{mac}{path}", json_data=body)
        self._invalidate_on_write()
        try:
            kept = shows(await self._read_ap(site_id, mac))
        except AdapterError as exc:
            raise OmadaNotReadBackError(
                f"The controller took the change of {what}, but it could not be read back"
            ) from exc
        if not kept:
            raise OmadaNotKeptError(
                f"The controller answered the change of {what} but did not keep it"
            )
        return result

    async def update_ap_lan_port(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Change the LAN port of an access point: ``localVlanEnable``, ``localVlanId``,
        ``poeEnable`` (PoE out).

        The controller keeps a list of ports, sent whole as its page does; an object in
        its place was no list to it (E571)."""
        words = {
            "localVlanEnable": "localVlanEnable",
            "localVlanId": "localVlanId",
            "poeEnable": "poeOutEnable",
        }
        ports = (await self._read_ap(site_id, mac)).get("lanPortSettings")
        if not config or set(config) - set(words):
            _refuse_write(f"A change to an access point's LAN port can name {', '.join(words)}.")
        if not isinstance(ports, list) or len(ports) != 1:
            _refuse_write(
                "FreeSDN can change the LAN port of an access point that has one, and this has "
                f"{len(ports) if isinstance(ports, list) else 0}. Change it on the controller."
            )
        asked = {words[k]: v for k, v in config.items()}
        port = _held(ports[0], tuple(ports[0])) | asked
        if port.get("localVlanId") != ports[0].get("localVlanId"):
            port.pop("localVlanNetworkId", None)  # the network of the VLAN before

        def shows(ap: dict[str, Any]) -> bool:
            after = ap.get("lanPortSettings")
            return isinstance(after, list) and len(after) == 1 and _port_kept(asked, after[0])

        write = ("PATCH", "", {"lanPortSettings": [port]})
        return await self._write_ap(site_id, mac, write, shows, "the LAN port")

    async def locate_device(self, site_id: str, mac: str) -> dict[str, Any]:
        """Let a device's LED blink. The controller has on and off, and no duration."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/{mac}/locate",
            json_data={"locateEnable": True},
        )

    async def set_device_led(
        self, site_id: str, mac: str, device_type: str, setting: int = 1
    ) -> dict[str, Any]:
        """Generic LED control (0=off, 1=on, 2=site_settings). Works for any device type."""
        endpoint = {"ap": "eaps", "switch": "switches", "gateway": "gateways"}.get(
            device_type, "devices"
        )
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/{endpoint}/{mac}",
            json_data={"ledSetting": setting},
        )
        self._invalidate_on_write()
        return result

    async def get_ap_radios(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """Get detailed radio config (channels, tx power, band) for an AP."""
        ap = await self.get_ap(site_id, mac)
        radios = ap.get("radioSetting") or ap.get("radioConfig") or ap.get("radios") or []
        if isinstance(radios, dict):
            radios = [radios]
        elif not isinstance(radios, list):
            radios = []

        # Handle per-band keys: radioSetting2g, radioSetting5g, radioSetting5g2, radioSetting6g
        if not radios:
            for suffix, band_name in [("2g", "2g"), ("5g", "5g"), ("5g2", "5g-2"), ("6g", "6g")]:
                key = f"radioSetting{suffix}"
                if key in ap and ap[key]:
                    entry = dict(ap[key])
                    entry["band"] = band_name
                    entry["channel"] = radio_channel(entry)
                    # Also merge traffic stats if available
                    traffic_key = f"radioTraffic{suffix}"
                    if traffic_key in ap and ap[traffic_key]:
                        entry["traffic"] = ap[traffic_key]
                    radios.append(entry)

        return radios

    async def update_ap_radio(
        self, site_id: str, mac: str, radio_band: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Change one radio (``"2g"``, ``"5g"``, ``"5g2"``, ``"6g"``) of an access point.

        ``config``: ``enabled``; ``channel`` (its number, 0 for automatic);
        ``channelWidth`` (MHz); ``txPower`` (dBm); ``txPowerMode`` (custom or auto).
        The page sends the channel and the power with every change: the one that is as
        it was says nothing, and leaves an automatic power automatic.

        The radio is sent whole with its change, as the controller's page sends it. In
        ``{"radioSetting": {band: ...}}`` the controller knew nothing, and answered
        "Success" (E571).
        """
        words = ("enabled", "channel", "channelWidth", "txPower", "txPowerMode")
        if not config or set(config) - set(words):
            _refuse_write(f"A change to a radio can name {', '.join(words)}.")
        ap = await self._read_ap(site_id, mac)
        stored = ap.get(f"radioSetting{radio_band}")
        if radio_band not in _RADIO_IDS or not isinstance(stored, dict):
            _refuse_write(f"The controller shows no {radio_band} radio on this access point.")
        asked: dict[str, Any] = {}
        if "enabled" in config:
            asked["radioEnable"] = bool(config["enabled"])
        if "channelWidth" in config:
            if config["channelWidth"] not in RADIO_WIDTHS:
                _refuse_write(f"A channel is {', '.join(map(str, RADIO_WIDTHS))} MHz wide.")
            asked["channelWidth"] = RADIO_WIDTHS[config["channelWidth"]]
        if "channel" in config and str(config["channel"]) != str(radio_channel(stored)):
            asked |= await self._ap_channel(site_id, mac, radio_band, config["channel"])
        if "txPower" in config and str(config["txPower"]) != str(stored.get("txPower")):
            asked |= {"txPower": config["txPower"], "txPowerLevel": _RADIO_POWER["custom"]}
        if "txPowerMode" in config:
            level = _RADIO_POWER.get(str(config["txPowerMode"]).lower())
            if level is None or (level == _RADIO_POWER["auto"] and "txPower" in config):
                _refuse_write(
                    "A radio's power is a number of dBm (custom), or chosen by itself (auto)."
                )
            asked["txPowerLevel"] = level
        if all(str(stored.get(k)) == str(v) for k, v in asked.items()):
            return {}  # it is as asked

        radio = {k: v for k, v in _held(stored, _RADIO_FIELDS).items() if v != []} | asked
        # With a second 5 GHz radio the first one is written as 5g1, and still read as 5g.
        first_of_two = radio_band == "5g" and isinstance(ap.get("radioSetting5g2"), dict)
        body = _held(ap, ("afcEnable", "channelLimitType"))
        body[f"radioSetting{'5g1' if first_of_two else radio_band}"] = radio

        def shows(after: dict[str, Any]) -> bool:
            held = after.get(f"radioSetting{radio_band}") or {}
            return all(str(held.get(k)) == str(v) for k, v in asked.items())

        write = ("PUT", "/config/radios", body)
        return await self._write_ap(site_id, mac, write, shows, f"the {radio_band} radio")

    async def _ap_channel(
        self, site_id: str, mac: str, radio_band: str, channel: Any
    ) -> dict[str, Any]:
        """How the controller names a channel of a radio: its number in the list of the
        channels this access point can use, and the frequency, which it goes by."""
        if channel == 0:
            return {"channel": "0", "freq": 0}
        answer = await self._request("GET", f"/sites/{site_id}/eaps/{mac}/channelInfo", cache_ttl=0)
        radios = answer.get("data") if isinstance(answer, dict) else answer
        rows = [
            row
            for radio in radios or []
            if radio.get("radioId") == _RADIO_IDS[radio_band]
            for row in radio.get("channelList") or []
        ]
        for row in rows:
            if row.get("channelValue") == channel and row.get("freq"):
                return {"channel": str(row.get("value")), "freq": row["freq"]}
        usable = ", ".join(str(row.get("channelValue")) for row in rows) or "none"
        _refuse_write(f"This radio cannot use channel {channel}. The controller lists: {usable}.")

    async def get_ap_ssid_overrides(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """Get per-AP SSID overrides (which WLANs are enabled/disabled on this AP)."""
        ap = await self.get_ap(site_id, mac)
        return ap.get("ssidOverrides") or ap.get("wlanGroup") or []

    async def update_ap_ssid_override(
        self, site_id: str, mac: str, overrides: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Switch SSIDs on or off on one access point: ``[{"ssidId", "enabled"}]``.

        The controller takes the access point's whole list, by the SSID's number
        (``index``); an ``ssidId`` in it means nothing there (E571). By name, a change went
        to every SSID of that name: a WLAN group can have two."""
        ap = await self._read_ap(site_id, mac)
        rows = ap.get("ssidOverrides")
        if not isinstance(rows, list) or not rows or not ap.get("wlanId"):
            _refuse_write("The controller did not answer the SSIDs of this access point.")
        ssids = await self._paginated_request(
            "GET",
            f"/sites/{site_id}/setting/wlans/{ap['wlanId']}/ssids",
            page_size=100,
            cache_ttl=0,
            whole=True,
        )
        known = {str(ssid.get("id")): ssid for ssid in ssids}

        def same(row: dict[str, Any], ssid: dict[str, Any]) -> bool:
            if row.get("index") is not None and ssid.get("idInt") is not None:
                return bool(row["index"] == ssid["idInt"])
            return bool(ssid) and row.get("globalSsid") == ssid.get("name")

        asked: dict[tuple[Any, Any], bool] = {}
        for override in overrides:
            ssid = known.get(str(override.get("ssidId")), {})
            its = [(r.get("index"), r.get("globalSsid")) for r in rows if same(r, ssid)]
            if not its:
                _refuse_write("A change names an SSID that this access point does not have.")
            asked |= dict.fromkeys(its, bool(override.get("enabled")))
        if not asked:
            _refuse_write("The change names no SSID.")
        sent = [_held(row, tuple(row)) for row in rows]
        for row in sent:
            which = (row.get("index"), row.get("globalSsid"))
            row["ssidEnable"] = asked.get(which, row.get("ssidEnable", True))
            if "vlanPoolIds" not in row:
                row.setdefault("vlanId", 1)

        def shows(after: dict[str, Any]) -> bool:
            held = {
                (r.get("index"), r.get("globalSsid")): r.get("ssidEnable")
                for r in after["ssidOverrides"] or []
            }
            return all(held.get(which) is on for which, on in asked.items())

        body = {"wlanId": ap["wlanId"], "ssidOverrides": sent}
        return await self._write_ap(
            site_id, mac, ("PUT", "/config/wlans", body), shows, "the SSIDs"
        )

    async def get_ap_clients(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """Get clients connected to a specific AP."""
        all_clients = await self.get_clients(site_id, or_raise=True)
        # Compared in one form: the controller writes a MAC with dashes, the caller with
        # colons. A wired client has no apMac.
        wanted = normalize_mac(mac)
        return [c for c in all_clients if normalize_mac(c.get("apMac")) == wanted]

    async def set_ap_location(
        self, site_id: str, mac: str, latitude: float, longitude: float
    ) -> dict[str, Any]:
        """Set AP geographical location.

        The controller replaces ``location`` whole, and it holds the address someone typed
        there too: sent without it, the address was gone (E1127; read in the request classes
        of 5.15.24.18 and 6.3.0.111)."""
        place: dict[str, Any] = {"latitude": latitude, "longitude": longitude}
        now = (await self._read_ap(site_id, mac)).get("location")
        if isinstance(now, dict):
            place |= _held(now, ("address",))

        def shows(ap: dict[str, Any]) -> bool:
            held = ap.get("location")
            # A controller may round a coordinate: 0.0001 of a degree is about 10 metres.
            return isinstance(held, dict) and all(
                isinstance(there := held.get(name), int | float) and abs(there - value) <= 0.0001
                if name in ("latitude", "longitude")
                else _port_kept(value, held.get(name))
                for name, value in place.items()
            )

        write = ("PATCH", "", {"location": place})
        return await self._write_ap(site_id, mac, write, shows, "the location")

    async def get_ap_rf_scan(self, site_id: str, mac: str) -> dict[str, Any]:
        """Trigger / get last RF scan results for an AP."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/eaps/{mac}/rfscan",
            cache_ttl=self.config.cache_ttl_config,
        )

    # ------------------------------------------------------------------
    # Gateway endpoints
    # ------------------------------------------------------------------

    async def get_gateways(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/gateways",
            cache_ttl=self.config.cache_ttl_devices,
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    async def get_gateway(self, site_id: str, mac: str) -> dict[str, Any]:
        """Get full gateway details including portStats, portConfigs, poeSettings."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/gateways/{mac}",
            cache_ttl=self.config.cache_ttl_devices,
        )

    async def set_gateway_wan_port_connect_state(
        self,
        site_id: str,
        mac: str,
        port_number: int,
        connect: bool,
        ipv6: bool = False,
    ) -> dict[str, Any]:
        """Connect/disconnect a WAN port (IPv4 or IPv6)."""
        if ipv6:
            path = f"/sites/{site_id}/cmd/gateways/{mac}/ipv6State"
        else:
            path = f"/sites/{site_id}/cmd/gateways/{mac}/internetState"
        result = await self._request(
            "POST",
            path,
            json_data={"portId": port_number, "operation": int(connect)},
        )
        self._invalidate_on_write()
        return result

    async def set_gateway_port_settings(
        self,
        site_id: str,
        mac: str,
        port_number: int,
        settings: dict[str, Any],
    ) -> dict[str, Any]:
        """Change settings of one gateway port, by their names in ``_GATEWAY_PORT``.

        The port is sent whole, as it reads now with the change. A failed read raises, and
        nothing is sent."""

        async def now() -> dict[str, Any]:
            gateway = await self._request("GET", f"/sites/{site_id}/gateways/{mac}", cache_ttl=0)
            ports = gateway.get("portConfigs") if isinstance(gateway, dict) else None
            for port in ports if isinstance(ports, list) else []:
                if isinstance(port, dict) and port.get("port") == port_number:
                    return port
            return {}

        if other := sorted(set(settings) - set(_GATEWAY_PORT[1:])):
            _refuse_write(f"A gateway port has no setting named {', '.join(other)}.")
        port = await now()
        if not port:
            _refuse_write(f"The controller lists no settings for port {port_number}.")
        if "poeMode" in settings and port.get("portSupportPoe") is False:
            _refuse_write(f"Port {port_number} has no PoE.")
        stored = _held(port, _GATEWAY_PORT)
        # As the page does: the limits go along only with the kind of limit they are of.
        kind = settings.get("bandWidthCtrlType", stored.get("bandWidthCtrlType"))
        for key, of_kind in (("bandCtrl", 1), ("stormCtrl", 2)):
            if kind != of_kind:
                stored.pop(key, None)
        result: dict[str, Any] = await self._write_settings_whole(
            f"port {port_number}",
            stored,
            settings,
            send=lambda body: self._request(
                "PUT", f"/sites/{site_id}/gateways/{mac}/ports", json_data=body
            ),
            read_back=now,
        )
        return result

    # ------------------------------------------------------------------
    # WAN / LAN / DHCP config
    # ------------------------------------------------------------------

    async def get_wan_config(self, site_id: str) -> dict[str, Any]:
        """The WAN ports of a site, with their logins at the provider, and in
        ``wanLoadBalance`` how the load is shared between them and which one is the backup:
        one answer in 5.15.24.18 and 6.3.0.111. Neither has a ``setting/wan``, nor a
        ``failover`` or a ``loadBalance`` below it (E1616; -1600, lab 6.3.0.111, 2026-12-29)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wan/networks",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def get_dhcp_config(self, site_id: str) -> dict[str, Any]:
        """The site's networks, whose rows hold their DHCP settings.

        Read paged first, as :meth:`get_networks` does: 6.3 answers the unpaged path with
        -1001. A failed read raises.
        """
        ttl = self.config.cache_ttl_config
        networks = f"/sites/{site_id}/setting/lan/networks"

        async def _paged() -> dict[str, Any]:
            rows = await self._paginated_request("GET", networks, page_size=100, cache_ttl=ttl)
            return {"totalRows": len(rows), "data": rows}

        result: dict[str, Any] = await self._read_first_supported(
            [
                ("lan_networks_paged", _paged),
                ("lan_networks", lambda: self._request("GET", networks, cache_ttl=ttl)),
            ],
            "the DHCP settings",
        )
        return result

    # ------------------------------------------------------------------
    # Client endpoints (expanded)
    # ------------------------------------------------------------------

    async def get_known_clients(self, site_id: str) -> list[dict[str, Any]]:
        """Get all known clients (including previously connected / offline)."""
        return await self._paginated_request(
            "GET",
            f"/sites/{site_id}/insight/clients",
            page_size=500,
            cache_ttl=self.config.cache_ttl_clients,
        )

    async def get_client(self, site_id: str, mac: str) -> dict[str, Any]:
        """Get detailed info for a single client."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/clients/{mac}",
            cache_ttl=self.config.cache_ttl_clients,
        )

    async def update_client(
        self, site_id: str, mac: str, settings: dict[str, Any]
    ) -> dict[str, Any]:
        """Update client settings (name, lock to APs, fixed IP)."""
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/clients/{mac}",
            json_data=settings,
        )
        self._invalidate_on_write()
        return result

    async def reconnect_client(self, site_id: str, mac: str) -> dict[str, Any]:
        """Force client reconnection (distinct from kick/block)."""
        result = await self._request("POST", f"/sites/{site_id}/cmd/clients/{mac}/reconnect")
        self._invalidate_on_write()
        return result

    async def get_firewall_rules(self, site_id: str) -> list[dict[str, Any]]:
        """The gateway's ACLs: 6.3's paged list (``type=0``), else the older path."""
        return await self._profile_rows(site_id, "gateway_acl")

    async def get_vpn_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def get_port_profiles(self, site_id: str, *, whole: bool = False) -> list[dict[str, Any]]:
        """Switch port profiles of a site.

        An OC300 on 6.3 serves the full profiles at the paged
        ``/setting/lan/profiles`` (unpaged: -1001) and a short id/name/type list
        at ``/setting/lan/profileSummary``, the form the 5.x reference client
        uses. ``/setting/lan/profileOverrides`` answers -1600 there and is not in
        the controller's own web UI; it stays only as the last resort.

        ``whole``: for the sync, which takes a profile that is not in the list for a
        removed one. A list that failed or has not every row raises, where the short list,
        which has no VLANs, was read in its place. So does one without any row: every site
        has the controller's own profile "All". 5.15, 6.2 and 6.3 page this list and count
        its rows (recorded); one that names neither a page nor a count is all of it.
        """
        ttl = self.config.cache_ttl_config
        lan = f"/sites/{site_id}/setting/lan"
        if whole and not self._endpoint_unsupported("lan_profiles_paged"):
            # A firmware without this form, or with another shape of it, has the others.
            with contextlib.suppress(OmadaUnsupportedEndpointError, OmadaInvalidRequestError):
                rows = await self._paginated_request(
                    "GET",
                    f"{lan}/profiles",
                    page_size=100,
                    cache_ttl=ttl,
                    whole=True,
                    in_one_piece=True,
                )
                return self._some_profiles(rows)
        data = await self._read_first_supported(
            [
                (
                    "lan_profiles_paged",
                    lambda: self._paginated_request(
                        "GET",
                        f"{lan}/profiles",
                        page_size=100,
                        cache_ttl=ttl,
                        whole=whole,
                        in_one_piece=True,
                    ),
                ),
                (
                    "lan_profile_summary",
                    lambda: self._request("GET", f"{lan}/profileSummary", cache_ttl=ttl),
                ),
                (
                    "lan_profile_overrides",
                    lambda: self._request("GET", f"{lan}/profileOverrides", cache_ttl=ttl),
                ),
            ],
            "switch port profiles",
        )
        rows = self._rows_of(data)
        if whole and isinstance(data, dict) and (data.get("totalRows") or 0) > len(rows):
            raise OmadaApiError(
                "the controller's list of port profiles could not be read whole "
                f"({len(rows)} rows read)",
                adapter_id="omada",
            )
        return self._some_profiles(rows) if whole else rows

    @staticmethod
    def _some_profiles(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not rows:
            raise OmadaApiError(
                "the controller answered without a port profile, and every site has one",
                adapter_id="omada",
            )
        return rows

    async def get_port_profile(
        self, site_id: str, profile_id: str, *, fresh: bool = False
    ) -> dict[str, Any]:
        """Get a single port profile by ID.

        Profiles are written at ``/setting/lan/profiles``, where the controller's
        own web UI writes them; ``profileOverrides`` answers -1600 "Unsupported
        request path." to every method on 6.3 (lab controller, 2026-12-15).
        """
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/lan/profiles/{profile_id}",
            cache_ttl=0 if fresh else self.config.cache_ttl_config,
        )

    async def create_port_profile(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/lan/profiles",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_port_profile(
        self,
        site_id: str,
        profile_id: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/lan/profiles/{profile_id}",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def delete_port_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/lan/profiles/{profile_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_firmware_info(self, site_id: str, mac: str) -> dict[str, Any]:
        # The one of 5.15.24.18, 6.2.14.11 and 6.3.0.111. A second one, which none of them
        # has, was asked after any failure, so that every one read as "not offered" (E1449).
        return await self._request(
            "GET",
            f"/sites/{site_id}/devices/{mac}/firmware",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def trigger_firmware_upgrade(self, site_id: str, mac: str) -> dict[str, Any]:
        # The one of 5.15.24.18, 6.2.14.11 and 6.3.0.111 (E571: no version has a
        # ``{mac}/upgrade`` or a ``{mac}/firmware/upgrade``).
        result = await self._request("POST", f"/sites/{site_id}/cmd/devices/{mac}/onlineUpgrade")
        self._invalidate_on_write()
        return result

    async def get_controller_status(self) -> dict[str, Any]:
        """Controller identity and health (``/maintenance/controllerStatus``).

        On a 6.3 OC300 this carries controllerVersion, firmwareVersion, model,
        upTime, systemTime and storage, and no CPU or memory figures.
        """
        return await self._read_first_supported(
            [
                (
                    "controller_status",
                    lambda: self._request("GET", PATH_CONTROLLER_STATUS, cache_ttl=15),
                )
            ],
            "controller status",
        )

    async def get_system_info(self) -> dict[str, Any]:
        """Controller system information.

        ``/maintenance/sysInfo`` is asked for once per controller and firmware;
        6.3 answers -1600, and from then on the same facts are taken from the
        controller status (cached, so no extra request), with the key names the
        callers already read (``controllerVer``, ``uptime``) filled in.
        """
        try:
            return await self._read_first_supported(
                [("system_info", lambda: self._request("GET", PATH_SYSTEM_INFO, cache_ttl=15))],
                "system info",
            )
        except OmadaUnsupportedEndpointError:
            pass
        status = await self.get_controller_status()
        info = dict(status)
        if "controllerVer" not in info and status.get("controllerVersion") is not None:
            info["controllerVer"] = status["controllerVersion"]
        if "uptime" not in info and status.get("upTime") is not None:
            info["uptime"] = status["upTime"]
        return info

    # ------------------------------------------------------------------
    # Firmware Management (Enterprise)
    # ------------------------------------------------------------------

    async def get_firmware_list(self, site_id: str) -> list[dict[str, Any]]:
        """Get firmware status for ALL devices in a site at once."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/firmware",
            cache_ttl=CACHE_TTL_CONFIG,
        )
        if isinstance(data, list):
            return data
        return data.get("data", data.get("devices", []))

    async def get_firmware_upgrade_log(self, site_id: str) -> list[dict[str, Any]]:
        """Get firmware upgrade history / log."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/firmware/upgradeLog",
            cache_ttl=CACHE_TTL_CONFIG,
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    async def batch_firmware_check(self, site_id: str) -> list[dict[str, Any]]:
        """Check firmware updates for all devices.

        Fans out per-device firmware lookups concurrently with a
        bounded semaphore so we don't melt the controller. Was
        sequential — one round-trip per device — which made fleet-
        wide scans take minutes on sites with 50+ devices.
        """
        devices = await self.get_devices(site_id)
        sem = asyncio.Semaphore(10)

        async def _fetch(d: dict[str, Any]) -> dict[str, Any] | None:
            mac = d.get("mac")
            if not mac:
                return None
            async with sem:
                try:
                    fw = await self.get_firmware_info(site_id, mac)
                    fw["mac"] = mac
                    fw["name"] = d.get("name")
                    fw["model"] = d.get("model")
                    fw["type"] = d.get("type")
                    fw["currentVersion"] = d.get("firmwareVersion")
                    return fw
                except Exception:
                    return {
                        "mac": mac,
                        "name": d.get("name"),
                        "model": d.get("model"),
                        "type": d.get("type"),
                        "currentVersion": d.get("firmwareVersion"),
                        "error": True,
                    }

        gathered = await asyncio.gather(*[_fetch(d) for d in devices], return_exceptions=True)
        return [r for r in gathered if isinstance(r, dict)]

    # ------------------------------------------------------------------
    # DHCP Reservations
    # ------------------------------------------------------------------

    async def get_dhcp_reservations(self, site_id: str, network_id: str) -> list[dict[str, Any]]:
        """DHCP reservations of one network: those of 6.3's site list (``service/dhcp``)
        that name it, else the older per-network list."""
        older = f"/sites/{site_id}/setting/lan/networks/{network_id}/dhcpReservations"
        ttl = self.config.cache_ttl_config
        answered: list[str] = []

        async def _site_list() -> Any:
            data = await self._profile_home(site_id, "dhcp_reservation")
            answered.append("site")
            return data

        async def _network_list() -> Any:
            data = await self._request("GET", older, cache_ttl=ttl)
            answered.append("network")
            return data

        data = await self._read_first_supported(
            [
                ("profile_dhcp_reservation", _site_list),
                ("profile_dhcp_reservation_older", _network_list),
            ],
            "the DHCP reservations",
        )
        # The older list is one network's and its rows do not name it; 6.3's is the
        # site's, and a row there that names no network is no network's.
        older_list = answered == ["network"]
        return [
            row
            for row in self._rows_of(data)
            if str(row.get("netId")) == str(network_id) or (older_list and "netId" not in row)
        ]

    async def _dhcp_reservation_body(
        self, site_id: str, network_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """A new reservation in 6.3's form (``_DHCP_RESERVATION_KEYS``, the network as
        ``netId``): refused when 6.3 would drop part of it or keep one it never serves."""

        def refuse(why: str) -> NoReturn:
            raise OmadaApiError(f"{why} Nothing was sent.")

        other = sorted(set(config) - set(_DHCP_RESERVATION_KEYS))
        if other:
            refuse(
                "A DHCP reservation on this controller takes only "
                f"{', '.join(_DHCP_RESERVATION_KEYS)}; it named {', '.join(other)}."
            )
        mac = config.get("mac")
        if not (isinstance(mac, str) and _MAC.fullmatch(mac)):
            refuse(f"A DHCP reservation needs a MAC address, not {mac!r}.")
        ip = config.get("ip")
        try:
            address = ipaddress.IPv4Address(ip) if isinstance(ip, str) else None
        except ValueError:
            address = None
        if address is None:
            refuse(f"A DHCP reservation needs an IPv4 address, not {ip!r}.")
        status = config.get("status", True)
        description = config.get("description")
        if not isinstance(status, bool) or not (
            description is None or (isinstance(description, str) and description)
        ):
            refuse("A DHCP reservation's status is true or false and its description text.")
        networks = await self.get_networks_fresh(site_id)
        found = [n for n in networks if str(n.get("id")) == str(network_id)]
        if not found:
            raise OmadaNotFoundError(f"Network {network_id} not found", adapter_id="omada")
        subnet = found[0].get("gatewaySubnet")
        try:
            inside = not isinstance(subnet, str) or (
                address in ipaddress.ip_interface(subnet).network
            )
        except ValueError:
            inside = True
        if not inside:
            refuse(
                f"{address} is outside network {found[0].get('name') or network_id} "
                f"({subnet}); 6.3 keeps such a reservation and never serves it."
            )
        digits = re.sub(r"[-:]", "", mac).upper()
        body: dict[str, Any] = {
            "mac": "-".join(digits[n : n + 2] for n in range(0, 12, 2)),
            "ip": str(address),
            "netId": network_id,
            "status": status,
        }
        if description is not None:
            body["description"] = description
        return body

    async def create_dhcp_reservation(
        self, site_id: str, network_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3's form at ``service/dhcp``, read back; the caller's body at the older
        per-network path on a firmware without it."""
        if await self._rows_before_create(site_id, "dhcp_reservation") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_dhcp_reservation_older",
                "POST",
                f"/sites/{site_id}/setting/lan/networks/{network_id}/dhcpReservations",
                config,
                "DHCP reservations",
            )
            return older
        body = await self._dhcp_reservation_body(site_id, network_id, config)
        made = await self._request("POST", f"/sites/{site_id}/setting/service/dhcp", json_data=body)
        self._invalidate_on_write()
        made_id = await self._made_profile_id(
            site_id, "dhcp_reservation", made, body["mac"], "DHCP reservation"
        )
        row = await self._profile_now(site_id, "dhcp_reservation", made_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                f"The controller made DHCP reservation {made_id} but did not keep: "
                f"{', '.join(unkept)}"
            )
        return {"id": made_id}

    async def delete_dhcp_reservation(
        self, site_id: str, network_id: str, reservation_id: str
    ) -> dict[str, Any]:
        """6.3 deletes a reservation only by its MAC (a DELETE by its id answers
        "Success" and deletes nothing): it is found by its id in the network, deleted by
        its MAC, and the list is read again to see it gone."""
        rows = await self._group_rows_now(site_id, "dhcp_reservation")
        if rows is None:
            older: dict[str, Any] = await self._request(
                "DELETE",
                f"/sites/{site_id}/setting/lan/networks/{network_id}"
                f"/dhcpReservations/{reservation_id}",
            )
            self._invalidate_on_write()
            return older
        found = [
            row
            for row in rows
            if str(row.get("id")) == str(reservation_id)
            and str(row.get("netId")) == str(network_id)
        ]
        if not found or not found[0].get("mac"):
            raise OmadaNotFoundError(
                f"DHCP reservation {reservation_id} not found in network {network_id}",
                adapter_id="omada",
            )
        result: dict[str, Any] = await self._request(
            "DELETE", f"/sites/{site_id}/setting/service/dhcp/{found[0]['mac']}"
        )
        self._invalidate_on_write()
        left = await _read_after_delete(
            self._group_rows_now(site_id, "dhcp_reservation"), "DHCP reservation", reservation_id
        )
        if any(str(row.get("id")) == str(reservation_id) for row in left):
            raise OmadaApiError(
                f"The controller answered the delete of DHCP reservation {reservation_id} "
                "but still holds it"
            )
        return result

    # ------------------------------------------------------------------
    # IP Groups / Network Groups
    # ------------------------------------------------------------------

    async def _profile_home(self, site_id: str, kind: str) -> Any:
        """A profile list read at its 6.3 home only (``_PROFILE_HOMES``)."""
        home, paged, _key, _older = _PROFILE_HOMES[kind]
        path = f"/sites/{site_id}/setting/{home}"
        ttl = self.config.cache_ttl_config
        if paged:
            return await self._paginated_request(
                "GET",
                path,
                page_size=100,
                max_pages=_WHOLE_LIST_ROWS // 100,
                max_total_rows=_WHOLE_LIST_ROWS,
                cache_ttl=ttl,
                whole=True,
                params=_PROFILE_QUERY.get(kind),
            )
        return await self._request("GET", path, cache_ttl=ttl)

    async def _profile_rows(self, site_id: str, kind: str) -> list[dict[str, Any]]:
        """A profile list (``_PROFILE_HOMES``): the 6.3 home, else the older path."""
        _home, _paged, key, older = _PROFILE_HOMES[kind]
        setting = f"/sites/{site_id}/setting"
        ttl = self.config.cache_ttl_config
        data = await self._read_first_supported(
            [
                (f"profile_{kind}", lambda: self._profile_home(site_id, kind)),
                (
                    f"profile_{kind}_older",
                    lambda: self._request("GET", f"{setting}/{older}", cache_ttl=ttl),
                ),
            ],
            f"the {kind.replace('_', ' ')}s",
        )
        # A 6.3 row names itself by its own key (``groupId``, ``radiusProfileId``); it
        # also carries ``id``, the name every other profile and vendor uses, so a reader
        # and an edit or delete take the same field.
        return [
            {**row, "id": row[key]} if key in row and "id" not in row else row
            for row in self._rows_of(data)
        ]

    async def _profile_row(self, site_id: str, kind: str, profile_id: str) -> dict[str, Any]:
        """One profile: found in its 6.3 list (6.3 reads none by id), else read at the
        older path by its id."""
        _home, _paged, key, older = _PROFILE_HOMES[kind]

        async def _found() -> dict[str, Any]:
            for row in self._rows_of(await self._profile_home(site_id, kind)):
                if str(row.get(key, row.get("id"))) == str(profile_id):
                    return {**row, "id": row[key]} if key in row and "id" not in row else row
            raise OmadaNotFoundError(
                f"{kind.replace('_', ' ').capitalize()} {profile_id} not found", adapter_id="omada"
            )

        result: dict[str, Any] = await self._read_first_supported(
            [
                (f"profile_{kind}", _found),
                (
                    f"profile_{kind}_older_one",
                    lambda: self._request(
                        "GET",
                        f"/sites/{site_id}/setting/{older}/{profile_id}",
                        cache_ttl=self.config.cache_ttl_config,
                    ),
                ),
            ],
            f"the {kind.replace('_', ' ')}",
        )
        return result

    async def _group_rows_now(self, site_id: str, kind: str) -> list[dict[str, Any]] | None:
        """A group or profile list read fresh at its 6.3 home; None on a firmware without
        it."""
        key = f"profile_{kind}"
        if self._endpoint_unsupported(key):
            return None
        home, paged = _PROFILE_HOMES[kind][:2]
        path = f"/sites/{site_id}/setting/{home}"
        try:
            data: Any
            if paged:
                data = await self._paginated_request(
                    "GET",
                    path,
                    page_size=100,
                    max_pages=_WHOLE_LIST_ROWS // 100,
                    max_total_rows=_WHOLE_LIST_ROWS,
                    cache_ttl=0,
                    whole=True,
                    params=_PROFILE_QUERY.get(kind),
                )
            else:
                data = await self._request("GET", path, cache_ttl=0)
                if not isinstance(data, list) and not (
                    isinstance(data, dict) and any(isinstance(v, list) for v in data.values())
                ):
                    raise OmadaApiError(
                        f"The controller answered the list at {path} without its rows; "
                        "FreeSDN does not act on that."
                    )
        except OmadaProOnlyError:
            raise
        except OmadaUnsupportedEndpointError as exc:
            self._mark_endpoint_unsupported(key, exc)
            return None
        return self._rows_of(data)

    async def _holds_to_delete(self, site_id: str, kind: str, row_id: str, what: str) -> bool:
        """Whether 6.3 lists the row that is to be deleted; False on a firmware without that
        list, whose delete goes to the older path. A row it does not list is refused before
        anything is sent: 6.3 answers "Success" for an id it does not hold, no list has it
        afterwards, and the delete of nothing was reported as made (E1729)."""
        rows = await self._group_rows_now(site_id, kind)
        if rows is None:
            return False
        key = _PROFILE_HOMES[kind][2]
        if not any(str(row.get(key)) == str(row_id) for row in rows):
            raise OmadaNotFoundError(f"{what} {row_id} not found", adapter_id="omada")
        return True

    async def _confirm_gone(self, site_id: str, kind: str, row_id: str, what: str) -> None:
        """After a 6.3 delete, the kind's list read again: 6.3 answers "Success" for an id
        it does not hold (RADIUS profiles, WireGuard rows), so the answer alone does not
        say the row is gone, and a delete trusted on it was reported done (row 120).

        A row still listed is a delete not made; a list not read again leaves its
        outcome unknown (:func:`_read_after_delete`)."""
        key = _PROFILE_HOMES[kind][2]
        after = await _read_after_delete(self._group_rows_now(site_id, kind), what, row_id)
        if any(str(row.get(key)) == str(row_id) for row in after):
            raise OmadaApiError(
                f"The controller answered the delete of {what} {row_id} but still holds it."
            )

    async def _rows_before_create(self, site_id: str, kind: str) -> list[dict[str, Any]] | None:
        """``_group_rows_now`` before a create: a paged list already holding as many rows as
        FreeSDN reads whole is refused first, as the row made could not be read back."""
        rows = await self._group_rows_now(site_id, kind)
        if rows is not None:
            _refuse_a_full_list(kind, rows)
        return rows

    async def _group_now(self, site_id: str, kind: str, group_id: str) -> dict[str, Any]:
        for row in await self._group_rows_now(site_id, kind) or []:
            if str(row.get("groupId")) == str(group_id):
                return row
        raise OmadaNotFoundError(
            f"{kind.replace('_', ' ').capitalize()} {group_id} not found", adapter_id="omada"
        )

    async def _create_group(self, site_id: str, kind: str, config: dict[str, Any]) -> Any:
        """A group in 6.3's form (``_GROUP_FORMS``), POSTed to ``setting/profiles/groups``
        and read back; the caller's body at the older path on a firmware without it."""
        what = kind.replace("_", " ")
        older = _PROFILE_HOMES[kind][3]
        if await self._rows_before_create(site_id, kind) is None:
            return await self._write_older_form(
                f"profile_{kind}_older", "POST", f"/sites/{site_id}/setting/{older}", config, what
            )
        _refuse_bad_group(kind, config, whole=True)
        kind_type, field, _keys, _needed = _GROUP_FORMS[kind]
        body = {"name": config["name"], "type": kind_type, field: config[field]}
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/profiles/groups", json_data=body
        )
        self._invalidate_on_write()
        # 6.3 answers an IP or domain group's new id as the whole result (``_request``
        # hands back a result that is not an object under ``data``) and a MAC group's as
        # ``profileId`` (lab, 2026-12-15). Without one, the name finds the group: it is
        # the site's only one (-33702).
        answer = made if isinstance(made, dict) else {}
        group_id = answer.get("data") or answer.get("profileId") or answer.get("groupId")
        if not isinstance(group_id, str) or not group_id:
            named = [
                row
                for row in await self._group_rows_now(site_id, kind) or []
                if row.get("name") == body["name"]
            ]
            if len(named) != 1 or not named[0].get("groupId"):
                raise OmadaApiError(
                    f"The controller answered the {what} create but holds no group named "
                    f"{body['name']!r}; check its groups."
                )
            group_id = str(named[0]["groupId"])
        unkept = _group_unkept(body, await self._group_now(site_id, kind, group_id), field)
        if unkept:
            raise OmadaApiError(
                f"The controller made {what} {group_id} but did not keep: {', '.join(unkept)}"
            )
        return {"id": group_id, "groupId": group_id}

    async def _update_group(
        self, site_id: str, kind: str, group_id: str, config: dict[str, Any]
    ) -> Any:
        """6.3 takes a group only whole, by PATCH at ``setting/profiles/groups/{type}/{id}``
        (a partial body answers -1001, a PUT -1600): the change is merged onto the group
        read fresh and read back. The caller's body at the older path on a firmware
        without it."""
        what = kind.replace("_", " ")
        older = _PROFILE_HOMES[kind][3]
        rows = await self._group_rows_now(site_id, kind)
        if rows is None:
            return await self._write_older_form(
                f"profile_{kind}_older",
                "PATCH",
                f"/sites/{site_id}/setting/{older}/{group_id}",
                config,
                what,
            )
        _refuse_bad_group(kind, config, whole=False)
        kind_type, field, entry_keys, _needed = _GROUP_FORMS[kind]
        found = [row for row in rows if str(row.get("groupId")) == str(group_id)]
        if not found:
            raise OmadaNotFoundError(
                f"{what.capitalize()} {group_id} not found", adapter_id="omada"
            )
        stored = {
            "name": found[0].get("name"),
            field: [
                {key: entry[key] for key in entry_keys if key in entry}
                for entry in found[0].get(field) or []
                if isinstance(entry, dict)
            ],
        }
        body = {**stored, **{key: config[key] for key in ("name", field) if key in config}}
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/profiles/groups/{kind_type}/{group_id}",
            json_data={**body, "type": kind_type},
        )
        self._invalidate_on_write()
        unkept = _group_unkept(body, await self._group_now(site_id, kind, group_id), field)
        if unkept:
            raise OmadaApiError(
                f"The controller answered the {what} write but did not keep: {', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def _delete_group(self, site_id: str, kind: str, group_id: str) -> Any:
        what = kind.replace("_", " ")
        older = _PROFILE_HOMES[kind][3]
        if not await self._holds_to_delete(site_id, kind, group_id, _GROUP_NAMES[kind]):
            write_key = f"profile_{kind}_older_write"
            # Only this delete's own -1600 stops it, not the older read's memory, which
            # an HTTP 404 to the list sets too (rows 117, 119).
            if self._endpoint_unsupported(write_key):
                raise OmadaUnsupportedEndpointError(
                    f"this controller firmware serves no known endpoint for {what}s",
                    adapter_id="omada",
                )
            try:
                result = await self._request(
                    "DELETE", f"/sites/{site_id}/setting/{older}/{group_id}"
                )
            except OmadaUnsupportedEndpointError as exc:
                self._write_unserved(write_key, exc)
                raise
            self._invalidate_on_write()
            return result
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/profiles/groups/{_GROUP_FORMS[kind][0]}/{group_id}",
        )
        self._invalidate_on_write()
        await self._confirm_gone(site_id, kind, group_id, _GROUP_NAMES[kind])
        return result

    async def _profile_now(self, site_id: str, kind: str, row_id: str) -> dict[str, Any]:
        """One profile found in its list read fresh at its 6.3 home."""
        key = _PROFILE_HOMES[kind][2]
        for row in await self._group_rows_now(site_id, kind) or []:
            if str(row.get(key)) == str(row_id):
                return row
        what = kind.replace("_", " ").capitalize()
        raise OmadaNotFoundError(f"{what} {row_id} not found", adapter_id="omada")

    async def _made_profile_id(
        self, site_id: str, kind: str, made: Any, name: str, what: str
    ) -> str:
        """The id 6.3 answered a profile create with (``id``, ``profileId`` or the whole
        result, which ``_request`` hands back under ``data``), else that of the one
        profile with its name, which is the site's only one."""
        answer = made if isinstance(made, dict) else {}
        made_id = answer.get("id") or answer.get("profileId") or answer.get("data")
        if isinstance(made_id, str) and made_id:
            return made_id
        key = _PROFILE_HOMES[kind][2]
        named = [
            row
            for row in await self._group_rows_now(site_id, kind) or []
            if row.get("name") == name
        ]
        if len(named) != 1 or not named[0].get(key):
            raise OmadaApiError(
                f"The controller answered the {what} create but holds none named {name!r}; "
                f"check its {what}s."
            )
        return str(named[0][key])

    async def get_ip_groups(self, site_id: str) -> list[dict[str, Any]]:
        """IP groups for firewall / ACL rules (6.3: type 0 of ``setting/profiles/groups``)."""
        return await self._profile_rows(site_id, "ip_group")

    async def create_ip_group(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form: ``name`` and ``ipList`` (``_GROUP_FORMS``)."""
        result: dict[str, Any] = await self._create_group(site_id, "ip_group", config)
        return result

    async def update_ip_group(
        self, site_id: str, group_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        result: dict[str, Any] = await self._update_group(site_id, "ip_group", group_id, config)
        return result

    async def delete_ip_group(self, site_id: str, group_id: str) -> dict[str, Any]:
        result: dict[str, Any] = await self._delete_group(site_id, "ip_group", group_id)
        return result

    # ------------------------------------------------------------------
    # URL Filtering
    # ------------------------------------------------------------------

    async def get_url_filter(self, site_id: str) -> dict[str, Any]:
        """The site's URL filter setting: 6.3 at ``setting/firewall/globalUrlFilter``
        (on a site with no gateway it holds only ``resource``), older controllers at
        ``setting/firewall/urlFilter``."""
        return await self._firewall_setting(
            site_id, "url_filter", "firewall/globalUrlFilter", "firewall/urlFilter"
        )

    async def update_url_filter(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/firewall/urlFilter",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    # ------------------------------------------------------------------
    # Firewall Rules (full CRUD)
    # ------------------------------------------------------------------

    async def _send_gateway_acl(self, method: str, path: str, body: dict[str, Any]) -> Any:
        """A whole gateway ACL; a destination type the controller refuses in a LAN to LAN
        rule is answered with what it takes (5.15: networks only, as its web UI offers)."""
        try:
            return await self._request(method, path, json_data=body)
        except OmadaApiError as exc:
            if (
                exc.omada_error_code == OMADA_ERROR_ACL_DESTINATION_TYPE
                and body["direction"]["lanToLan"]
            ):
                raise OmadaApiError(
                    "This controller takes only networks (type 0) as the destination of a LAN "
                    f"to LAN rule, not type {body['destinationType']}. Nothing was changed.",
                    error_code=exc.omada_error_code,
                ) from exc
            raise

    async def create_firewall_rule(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_GATEWAY_ACL_KEYS``) at ``firewall/acls``, found by its name and
        read back; it goes last. The caller's body at ``firewall/rules`` on a firmware
        without it."""
        if await self._rows_before_create(site_id, "gateway_acl") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_gateway_acl_older",
                "POST",
                f"/sites/{site_id}/setting/firewall/rules",
                config,
                "firewall rules",
            )
            return older
        _refuse_other_gateway_acl_keys(config)
        body = _gateway_acl_whole(config)
        made = await self._send_gateway_acl("POST", f"/sites/{site_id}/setting/firewall/acls", body)
        self._invalidate_on_write()
        rule_id = await self._made_profile_id(
            site_id, "gateway_acl", made, body["name"], "gateway ACL"
        )
        row = await self._profile_now(site_id, "gateway_acl", rule_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                f"The controller made gateway ACL {rule_id} but did not keep: {', '.join(unkept)}"
            )
        return {"id": rule_id}

    async def update_firewall_rule(
        self, site_id: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a rule only whole, by PUT at ``firewall/acls/{id}`` (a PATCH answers
        -1600, a partial PUT -1001): the change is merged onto the rule read fresh and
        read back. A new ``direction`` replaces the rule's; ``stateMode`` 0 drops its
        states."""
        rows = await self._group_rows_now(site_id, "gateway_acl")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_gateway_acl_older",
                "PATCH",
                f"/sites/{site_id}/setting/firewall/rules/{rule_id}",
                config,
                "firewall rules",
            )
            return older
        _refuse_other_gateway_acl_keys(config)
        found = [row for row in rows if str(row.get("id")) == str(rule_id)]
        if not found:
            raise OmadaNotFoundError(f"Gateway ACL {rule_id} not found", adapter_id="omada")
        merged = {key: found[0][key] for key in _GATEWAY_ACL_KEYS if found[0].get(key) is not None}
        if config.get("stateMode") == 0 and "states" not in config:
            merged.pop("states", None)
        change = dict(config)
        stored_states = merged.get("states")
        if isinstance(change.get("states"), dict) and isinstance(stored_states, dict):
            # A change names the states it turns on or off; the others stay as stored.
            change["states"] = {
                **{k: v for k, v in stored_states.items() if k in _ACL_STATES},
                **change["states"],
            }
        merged.update(change)
        body = _gateway_acl_whole(merged)
        result = await self._send_gateway_acl(
            "PUT", f"/sites/{site_id}/setting/firewall/acls/{rule_id}", body
        )
        self._invalidate_on_write()
        row = await self._profile_now(site_id, "gateway_acl", rule_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                "The controller answered the gateway ACL write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_firewall_rule(self, site_id: str, rule_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(site_id, "gateway_acl", rule_id, "gateway ACL")
        if not on_6_3:
            path = f"/sites/{site_id}/setting/firewall/rules/{rule_id}"
        else:
            path = f"/sites/{site_id}/setting/firewall/acls/{rule_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "gateway_acl", rule_id, "gateway ACL")
        return result

    # ------------------------------------------------------------------
    # Static Routes
    # ------------------------------------------------------------------

    async def get_static_routes(self, site_id: str) -> list[dict[str, Any]]:
        """Static routes: 6.3's paged list, else the older path."""
        return await self._profile_rows(site_id, "static_route")

    async def create_static_route(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_STATIC_ROUTE_KEYS``) at ``transmission/staticRoutings``, found by
        its name and read back; the caller's body at ``routing/static`` on a firmware
        without it."""
        if await self._rows_before_create(site_id, "static_route") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_static_route_older",
                "POST",
                f"/sites/{site_id}/setting/routing/static",
                config,
                "static routes",
            )
            return older
        _refuse_other_static_route_keys(config)
        body = _static_route_whole(config, self._controller_version)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/transmission/staticRoutings", json_data=body
        )
        self._invalidate_on_write()
        route_id = await self._made_profile_id(
            site_id, "static_route", made, body["name"], "static route"
        )
        row = await self._profile_now(site_id, "static_route", route_id)
        unkept = _static_route_unkept(body, row)
        if unkept:
            raise OmadaApiError(
                f"The controller made static route {route_id} but did not keep: {', '.join(unkept)}"
            )
        return {"id": route_id}

    async def update_static_route(
        self, site_id: str, route_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a route only whole, by PUT at ``staticRoutings/{id}`` (a PATCH answers
        -1600, a partial PUT -1001): the change is merged onto the route read fresh and
        read back. Turning it into a next-hop route drops its interface; into an
        interface route, its next hop."""
        rows = await self._group_rows_now(site_id, "static_route")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_static_route_older",
                "PATCH",
                f"/sites/{site_id}/setting/routing/static/{route_id}",
                config,
                "static routes",
            )
            return older
        _refuse_other_static_route_keys(config)
        found = [row for row in rows if str(row.get("id")) == str(route_id)]
        if not found:
            raise OmadaNotFoundError(f"Static route {route_id} not found", adapter_id="omada")
        merged = {key: found[0][key] for key in _STATIC_ROUTE_KEYS if found[0].get(key) is not None}
        if config.get("routeType") == 0:
            for key in ("interfaceId", "interfaceType"):
                if key not in config:
                    merged.pop(key, None)
        if config.get("routeType") == 1 and "nextHopIp" not in config:
            merged.pop("nextHopIp", None)
        if merged.get("routeType") == 1 and merged.get("nextHopIp") == "":
            merged.pop("nextHopIp")
        merged.update(config)
        body = _static_route_whole(merged, self._controller_version)
        result = await self._request(
            "PUT",
            f"/sites/{site_id}/setting/transmission/staticRoutings/{route_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        row = await self._profile_now(site_id, "static_route", route_id)
        unkept = _static_route_unkept(body, row)
        if unkept:
            raise OmadaApiError(
                "The controller answered the static route write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_static_route(self, site_id: str, route_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(site_id, "static_route", route_id, "static route")
        if not on_6_3:
            path = f"/sites/{site_id}/setting/routing/static/{route_id}"
        else:
            path = f"/sites/{site_id}/setting/transmission/staticRoutings/{route_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "static_route", route_id, "static route")
        return result

    # ------------------------------------------------------------------
    # IP-MAC Binding
    # ------------------------------------------------------------------

    async def get_ip_mac_bindings(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/lan/ipMacBinding",
            cache_ttl=self.config.cache_ttl_config,
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    async def create_ip_mac_binding(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/lan/ipMacBinding",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def delete_ip_mac_binding(self, site_id: str, binding_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/lan/ipMacBinding/{binding_id}",
        )
        self._invalidate_on_write()
        return result

    # ------------------------------------------------------------------
    # DDNS
    # ------------------------------------------------------------------

    async def get_ddns_accounts(self, site_id: str) -> list[dict[str, Any]]:
        """The dynamic DNS accounts of a site, each with its login: a list at
        ``setting/service/ddns`` in 5.15.24.18 and 6.3.0.111 (E1616; -1600 for the
        ``setting/wan/ddns`` that was read, lab 6.3.0.111, 2026-12-29)."""
        return await self._paginated_request(
            "GET",
            f"/sites/{site_id}/setting/service/ddns",
            page_size=100,
            cache_ttl=self.config.cache_ttl_config,
        )

    # ------------------------------------------------------------------
    # Switch Advanced: MAC Table, IGMP, ACL, QoS, 802.1x, DHCP Snooping
    # ------------------------------------------------------------------

    async def get_switch_mac_table(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """Get the MAC address table from a switch.

        Tries multiple endpoint paths for compatibility across Omada versions:
        - ``/switches/{mac}/macTable`` (Omada 5.9+)
        - ``/switches/{mac}/mac-table``
        - ``/insight/switches/{mac}/macTable`` (insight API)

        Raises when none of them answered: it was an empty table (E863).
        """
        paths = [
            f"/sites/{site_id}/switches/{mac}/macTable",
            f"/sites/{site_id}/switches/{mac}/mac-table",
            f"/sites/{site_id}/insight/switches/{mac}/macTable",
        ]
        failures: list[Exception] = []
        answered = False
        for path in paths:
            try:
                return await self._paginated_request(
                    "GET",
                    path,
                    page_size=1000,
                    cache_ttl=15,
                )
            except Exception as exc:
                failures.append(exc)
                logger_http.debug(
                    "macTable path failed",
                    extra={"path": path, "error": str(exc)},
                )
            # Also try non-paginated for this path
            try:
                data = await self._request("GET", path, cache_ttl=15)
                if isinstance(data, list) and data:
                    return data
                if isinstance(data, dict):
                    rows = data.get("data", data.get("result", []))
                    if rows:
                        return rows
                answered = True
            except Exception as exc:
                logger_http.debug("macTable path failed: %s — %s", path, exc)
        if answered:
            return []
        logger_http.warning(
            "all macTable paths failed",
            extra={"mac": mac, "last_error": str(failures[-1])},
        )
        # A path that this firmware does not have says nothing of the failure of another.
        absent = (OmadaUnsupportedEndpointError, OmadaPageAnswerError)
        for failure in failures:
            if not isinstance(failure, absent):
                raise failure
        raise OmadaUnsupportedEndpointError(
            f"This controller does not serve a switch's MAC table: {failures[-1]}"
        ) from failures[-1]

    async def update_switch_igmp_config(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Update IGMP snooping config for a switch."""
        return await self._write_whole(
            "IGMP snooping settings",
            "PATCH",
            f"/sites/{site_id}/switches/{mac}/igmpSnooping",
            config,
        )

    async def create_switch_acl_rule(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Create an ACL rule on a switch."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/switches/{mac}/acl",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_switch_acl_rule(
        self, site_id: str, mac: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "switch ACL rule",
            "PATCH",
            f"/sites/{site_id}/switches/{mac}/acl",
            config,
            row_id=rule_id,
        )

    async def delete_switch_acl_rule(self, site_id: str, mac: str, rule_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/switches/{mac}/acl/{rule_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_dot1x_config(self, site_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """Get site-level 802.1x / RADIUS configuration.

        6.3 serves it at ``setting/dot1x`` and answers -1600 for ``setting/lan/dot1x``.
        ``fresh`` skips the cache: a write merges its change onto today's settings.
        """
        ttl = 0 if fresh else self.config.cache_ttl_config
        setting = f"/sites/{site_id}/setting"
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("dot1x", lambda: self._request("GET", f"{setting}/dot1x", cache_ttl=ttl)),
                ("lan_dot1x", lambda: self._request("GET", f"{setting}/lan/dot1x", cache_ttl=ttl)),
            ],
            "the 802.1X settings",
        )
        return result

    async def update_dot1x_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Write the site's 802.1X settings, whole.

        6.3 takes them at ``setting/dot1x`` (lab 6.3.0.111, 2026-12-15: ``setting/lan/dot1x``
        and a PUT answer -1600) and only as the whole object: a PATCH of one field is refused
        ("Parameter [enable] should not be null"). ``setting/lan/dot1x`` stays for a firmware
        without the first; a path the firmware does not serve wrote nothing.
        """
        setting = f"/sites/{site_id}/setting"
        for endpoint, path in (
            ("dot1x", f"{setting}/dot1x"),
            ("lan_dot1x", f"{setting}/lan/dot1x"),
        ):
            if self._endpoint_unsupported(endpoint):
                continue
            try:
                result = await self._request("PATCH", path, json_data=config)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported(endpoint, exc)
                continue
            self._invalidate_on_write()
            return result
        raise OmadaUnsupportedEndpointError(
            "this controller firmware serves no known endpoint for the 802.1X settings",
            adapter_id="omada",
        )

    async def get_qos_config(self, site_id: str) -> dict[str, Any]:
        """Get site-level QoS configuration."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/lan/qos",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_qos_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "QoS settings", "PATCH", f"/sites/{site_id}/setting/lan/qos", config
        )

    async def get_dhcp_snooping_config(self, site_id: str) -> dict[str, Any]:
        """Get DHCP snooping configuration."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/lan/dhcpSnooping",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_dhcp_snooping_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "DHCP snooping settings", "PATCH", f"/sites/{site_id}/setting/lan/dhcpSnooping", config
        )

    # ------------------------------------------------------------------
    # AP Advanced: Rogue APs, Channel Utilization, Site Radios
    # ------------------------------------------------------------------

    async def get_rogue_aps(self, site_id: str) -> list[dict[str, Any]]:
        """Get detected rogue / neighboring APs (6.3: ``insight/rogueaps``, paged)."""
        insight = f"/sites/{site_id}/insight"
        data = await self._read_first_supported(
            [
                (
                    "rogue_aps_paged",
                    lambda: self._paginated_request(
                        "GET", f"{insight}/rogueaps", page_size=100, max_pages=10, cache_ttl=60
                    ),
                ),
                ("rogue_aps", lambda: self._request("GET", f"{insight}/rogueAps", cache_ttl=60)),
            ],
            "rogue APs",
        )
        return self._rows_of(data)

    async def get_channel_utilization(self, site_id: str) -> list[dict[str, Any]]:
        """Get RF channel utilization stats across all APs.

        6.3 answers -1001 "Invalid request parameters" to every ``stat/`` path it does
        not serve (lab 6.3.0.111, 2026-12-17: ``stat/channelUtilization`` with or without
        paging or a time window, and a made-up ``stat/channel-utilization`` alike), so
        that answer here means "not served" (501), not a controller failure (502).
        """
        try:
            data = await self._request(
                "GET",
                f"/sites/{site_id}/stat/channelUtilization",
                cache_ttl=30,
            )
        except OmadaInvalidRequestError as exc:
            raise OmadaUnsupportedEndpointError(
                "this controller firmware serves no channel utilization at "
                f"stat/channelUtilization ({exc})",
                error_code=exc.omada_error_code,
            ) from exc
        if isinstance(data, list):
            return data
        return data.get("data", [])

    async def get_site_radio_settings(self, site_id: str) -> dict[str, Any]:
        """Get site-level radio settings (channel plan, tx power, etc.)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wlans/radioSetting",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_site_radio_settings(
        self, site_id: str, band: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Update site-level radio settings for a specific band."""
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/wlans/radioSetting/{band}",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    # ------------------------------------------------------------------
    # Hotspot / Captive Portal
    # ------------------------------------------------------------------

    async def get_hotspot_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/hotspot",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_hotspot_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "hotspot settings", "PATCH", f"/sites/{site_id}/setting/hotspot", config
        )

    async def get_captive_portal_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/captivePortal",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_captive_portal_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "captive portal settings", "PATCH", f"/sites/{site_id}/setting/captivePortal", config
        )

    async def get_vouchers(self, site_id: str) -> list[dict[str, Any]]:
        """Get hotspot vouchers (6.3: ``/hotspot/sites/{site}/vouchers``, paged)."""
        ttl = self.config.cache_ttl_config
        data = await self._read_first_supported(
            [
                (
                    "hotspot_vouchers_paged",
                    lambda: self._paginated_request(
                        "GET",
                        f"/hotspot/sites/{site_id}/vouchers",
                        page_size=100,
                        max_pages=10,
                        cache_ttl=ttl,
                    ),
                ),
                (
                    "site_hotspot_vouchers",
                    lambda: self._request(
                        "GET", f"/sites/{site_id}/hotspot/vouchers", cache_ttl=ttl
                    ),
                ),
            ],
            "hotspot vouchers",
        )
        return self._rows_of(data)

    async def create_vouchers(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Generate hotspot vouchers.

        ``config`` is FreeSDN's request: ``quantity``, ``duration_hours`` and, optional,
        ``speed_limit_down`` / ``speed_limit_up`` (Kbps), ``data_limit_mb`` (a total cap)
        and ``note``. 6.3 makes vouchers as a voucher group (``POST
        hotspot/sites/{site}/voucherGroups`` with its web UI's form fields; lab 6.3.0.111,
        2026-12-15): ``sites/{site}/hotspot/vouchers`` answers -1600 there, and FreeSDN's
        own field names are not a body it takes. The group is read back; a count, duration
        or limit it did not keep is a failure. A firmware without voucher groups gets the
        request at the older path, as before.
        """
        if not self._endpoint_unsupported("hotspot_voucher_groups"):
            body = _voucher_group_body(config)
            groups = f"/hotspot/sites/{site_id}/voucherGroups"
            try:
                made = await self._request("POST", groups, json_data=body)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("hotspot_voucher_groups", exc)
            else:
                self._invalidate_on_write()
                group_id = made.get("id") if isinstance(made, dict) else None
                if not group_id:
                    raise OmadaApiError(
                        "The controller answered the voucher request but named no voucher "
                        "group; check its hotspot page for what it made."
                    )
                stored = await self._request("GET", f"{groups}/{group_id}", cache_ttl=0)
                unkept = _voucher_group_unkept(body, stored if isinstance(stored, dict) else {})
                if unkept:
                    raise OmadaApiError(
                        f"The controller made voucher group {group_id} but did not keep: "
                        f"{', '.join(unkept)}"
                    )
                return {"id": group_id, "name": body["name"], "count": stored["totalCount"]}
        return await self._write_older_form(
            "site_hotspot_vouchers",
            "POST",
            f"/sites/{site_id}/hotspot/vouchers",
            config,
            "hotspot vouchers",
        )

    async def delete_voucher(self, site_id: str, voucher_id: str) -> dict[str, Any]:
        """Delete one voucher (6.3: ``DELETE hotspot/sites/{site}/vouchers/{id}``; the
        older path answers -1600 there, lab 6.3.0.111, 2026-12-15)."""
        if not self._endpoint_unsupported("hotspot_vouchers_paged_write"):
            try:
                result = await self._request(
                    "DELETE", f"/hotspot/sites/{site_id}/vouchers/{voucher_id}"
                )
            except OmadaUnsupportedEndpointError as exc:
                # Only -1600 sends the delete to the older path; a 404 is the voucher.
                if not self._write_unserved("hotspot_vouchers_paged_write", exc):
                    raise
            else:
                self._invalidate_on_write()
                return result
        if self._endpoint_unsupported("site_hotspot_vouchers_write"):
            raise OmadaUnsupportedEndpointError(
                "this controller firmware serves no known endpoint for a hotspot voucher",
                adapter_id="omada",
            )
        try:
            result = await self._request(
                "DELETE", f"/sites/{site_id}/hotspot/vouchers/{voucher_id}"
            )
        except OmadaUnsupportedEndpointError as exc:
            self._write_unserved("site_hotspot_vouchers_write", exc)
            raise
        self._invalidate_on_write()
        return result

    # ------------------------------------------------------------------
    # Events / Alerts
    # ------------------------------------------------------------------

    @staticmethod
    def _log_window() -> dict[str, int]:
        """The time window an events or alerts list needs: 6.3 answers a list without
        one "Failed to init query." (events) or -1001 (alerts)."""
        now = int(time.time() * 1000)
        return {"filters.timeStart": now - 30 * 86_400_000, "filters.timeEnd": now}

    async def get_events(self, site_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Get recent events from the controller (the last 30 days)."""
        data = await self._paginated_request(
            "GET",
            f"/sites/{site_id}/events",
            page_size=limit,
            max_pages=1,
            cache_ttl=15,
            params=self._log_window(),
        )
        return data

    async def get_alerts(
        self, site_id: str, limit: int = 100, *, counted: list[int] | None = None
    ) -> list[dict[str, Any]]:
        """Get active alerts from the controller (the last 30 days). ``counted`` gets how
        many there are, which can be more than it answers."""
        data = await self._paginated_request(
            "GET",
            f"/sites/{site_id}/alerts",
            page_size=limit,
            max_pages=1,
            cache_ttl=15,
            params=self._log_window(),
            counted=counted,
        )
        return data

    # ------------------------------------------------------------------
    # PoE Schedule
    # ------------------------------------------------------------------

    async def get_poe_schedules(self, site_id: str) -> list[dict[str, Any]]:
        """A site's PoE schedules.

        6.3 keeps the switch port schedules unpaged at ``setting/port-schedules``
        (``{data: [...]}``) and answers -1600 for ``setting/lan/poeSchedule`` (lab
        6.3.0.111, probed 2026-12-15; a row recorded 2026-12-21), which stays for a
        firmware without the first; FreeSDN read only that one, so 6.3 showed no PoE
        schedule (SORT row 62). 6.3's list holds PoE schedules (``scheduleType`` 0) and
        port on/off schedules (1): only the PoE ones are returned.
        """
        ttl = self.config.cache_ttl_config
        setting = f"/sites/{site_id}/setting"
        data = await self._read_first_supported(
            [
                (
                    "setting_port_schedules",
                    lambda: self._request("GET", f"{setting}/port-schedules", cache_ttl=ttl),
                ),
                (
                    "setting_lan_poe_schedule",
                    lambda: self._request("GET", f"{setting}/lan/poeSchedule", cache_ttl=ttl),
                ),
            ],
            "the PoE schedules",
        )
        return [
            row
            for row in self._rows_of(data)
            if isinstance(row, dict) and row.get("scheduleType", 0) == 0
        ]

    async def _poe_schedules_now(self, site_id: str) -> list[dict[str, Any]] | None:
        """The PoE schedules read fresh at ``setting/port-schedules``; None on a firmware
        without that path."""
        if self._endpoint_unsupported("setting_port_schedules"):
            return None
        try:
            answer = await self._request(
                "GET", f"/sites/{site_id}/setting/port-schedules", cache_ttl=0
            )
        except OmadaUnsupportedEndpointError as exc:
            self._mark_endpoint_unsupported("setting_port_schedules", exc)
            return None
        if not isinstance(answer.get("data"), list):
            raise OmadaApiError("The controller answered its PoE schedules without the rows.")
        return [row for row in answer["data"] if row.get("scheduleType", 0) == 0]

    async def _refuse_an_unknown_time_range(self, site_id: str, body: dict[str, Any]) -> None:
        if "turnOnTime" not in body:
            return
        ranges = await self._group_rows_now(site_id, "time_range") or []
        if body["turnOnTime"] not in [row.get("id") for row in ranges]:
            raise OmadaRefusedError(
                f"This site has no time range {body['turnOnTime']}. Nothing was sent."
            )

    @staticmethod
    def _poe_schedule_unkept(body: dict[str, Any], row: dict[str, Any]) -> list[str]:
        return sorted(
            key
            for key, value in body.items()
            if not _setting_kept(row.get(key), value, key, any_order=True)
        )

    async def create_poe_schedule(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """A PoE schedule in the controller's form (``_POE_SCHEDULE_KEYS``) at
        ``setting/port-schedules``. It was sent to ``setting/lan/poeSchedule``, which neither
        5.15.24.18 nor 6.3.0.111 has (E1419): that stays for a firmware without the first. The
        create answers no id, so the schedule is found by its name."""
        if await self._poe_schedules_now(site_id) is None:
            older: dict[str, Any] = await self._write_older_form(
                "setting_lan_poe_schedule",
                "POST",
                f"/sites/{site_id}/setting/lan/poeSchedule",
                config,
                "PoE schedules",
            )
            return older
        body = _poe_schedule_whole(config)
        await self._refuse_an_unknown_time_range(site_id, body)
        await self._request("POST", f"/sites/{site_id}/setting/port-schedules", json_data=body)
        self._invalidate_on_write()
        rows = await self._poe_schedules_now(site_id) or []
        made = [row for row in rows if row.get("name") == body["name"]]
        if len(made) != 1:
            raise OmadaApiError(
                "The controller answered the PoE schedule create but holds none named "
                f"{body['name']!r}; check its PoE schedules."
            )
        if unkept := self._poe_schedule_unkept(body, made[0]):
            raise OmadaApiError(
                f"The controller made PoE schedule {made[0].get('id')} but did not keep: "
                f"{', '.join(unkept)}"
            )
        return {"id": made[0].get("id")}

    async def _poe_schedule_now(self, site_id: str, schedule_id: str) -> dict[str, Any] | None:
        rows = await self._poe_schedules_now(site_id)
        if rows is None:
            return None
        for row in rows:
            if str(row.get("id")) == str(schedule_id):
                return row
        raise OmadaNotFoundError(f"PoE schedule {schedule_id} not found", adapter_id="omada")

    async def update_poe_schedule(
        self, site_id: str, schedule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """The change merged onto the schedule read fresh, and sent whole by PUT (a part is
        answered -1001, a PATCH -1600), then read back. One that is refused can have deleted
        the schedule (``_POE_SCHEDULE_KEYS``), so it is looked for after that, too."""
        stored = await self._poe_schedule_now(site_id, schedule_id)
        if stored is None:
            return await self._write_whole(
                "PoE schedule",
                "PATCH",
                f"/sites/{site_id}/setting/lan/poeSchedule",
                config,
                row_id=schedule_id,
            )
        merged = {key: stored[key] for key in _POE_SCHEDULE_KEYS if stored.get(key) is not None}
        body = _poe_schedule_whole(merged | config)
        await self._refuse_an_unknown_time_range(site_id, body)
        try:
            result = await self._request(
                "PUT", f"/sites/{site_id}/setting/port-schedules/0/{schedule_id}", json_data=body
            )
        except OmadaApiError as exc:
            rows = await self._poe_schedules_now(site_id) or []
            if all(str(row.get("id")) != str(schedule_id) for row in rows):
                raise OmadaNotReadBackError(
                    f"The controller did not take the change of PoE schedule {schedule_id} and "
                    "does not have the schedule any more. It has to be made again."
                ) from exc
            raise
        self._invalidate_on_write()
        after = await self._poe_schedule_now(site_id, schedule_id) or {}
        if unkept := self._poe_schedule_unkept(body, after):
            raise OmadaApiError(
                "The controller answered the PoE schedule write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result

    async def delete_poe_schedule(self, site_id: str, schedule_id: str) -> dict[str, Any]:
        path = f"/sites/{site_id}/setting/port-schedules/0/{schedule_id}"
        on_6_3 = await self._poe_schedule_now(site_id, schedule_id) is not None
        if not on_6_3:
            path = f"/sites/{site_id}/setting/lan/poeSchedule/{schedule_id}"
        result = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            rows = await _read_after_delete(
                self._poe_schedules_now(site_id), "PoE schedule", schedule_id
            )
            if any(str(row.get("id")) == str(schedule_id) for row in rows):
                raise OmadaApiError(
                    f"The controller answered the delete of PoE schedule {schedule_id} but still "
                    "holds it."
                )
        return result

    # ------------------------------------------------------------------
    # Site Settings
    # ------------------------------------------------------------------

    async def get_site_settings(self, site_id: str) -> dict[str, Any]:
        """Get comprehensive site settings."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_site_settings(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    # ------------------------------------------------------------------
    # Controller Maintenance
    # ------------------------------------------------------------------

    async def create_controller_backup(self) -> dict[str, Any]:
        """Trigger a controller backup (controllers before 6.x).

        6.x keeps no manual backup on the controller: its web UI makes one to download
        at once (``maintenance/backup/prepare``, then ``files/backup``), and the backups
        it stores are its automatic ones. 6.3 answers ``/maintenance/backup`` with
        -1600, refused before anything is done, and that is said in plain words.
        """
        try:
            result = await self._request("POST", "/maintenance/backup")
        except OmadaUnsupportedEndpointError as exc:
            raise OmadaUnsupportedEndpointError(
                "This Omada controller keeps no backup made on request: the ones it "
                "stores are its automatic backups. Turn them on in the controller "
                "(Settings, Maintenance, Auto Backup) and they show in the backups list.",
                error_code=exc.omada_error_code,
            ) from exc
        self._invalidate_on_write()
        return result

    async def get_controller_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get controller maintenance/system logs."""
        data = await self._request(
            "GET",
            "/maintenance/logs",
            params={"limit": limit},
            cache_ttl=15,
        )
        if isinstance(data, list):
            return data
        return data.get("data", [])

    # ------------------------------------------------------------------
    # Topology-enriched device queries
    # ------------------------------------------------------------------

    async def get_devices_with_topology(self, site_id: str) -> list[dict[str, Any]]:
        """Get all devices with full detail including uplink/downlink topology info.

        For each device, fetches the type-specific detail endpoint which
        contains ``uplink``, ``downlink``, and ``lldpNeighbors`` data
        that the generic ``/devices`` endpoint omits.

        Detail fetches run concurrently behind a bounded semaphore.
        Was sequential, which made topology refresh on a 50-device
        site take 50× the per-call latency.
        """
        devices = await self.get_devices(site_id)
        sem = asyncio.Semaphore(10)

        async def _enrich(d: dict[str, Any]) -> dict[str, Any]:
            mac = d.get("mac")
            dtype = d.get("type")
            if not mac:
                return d
            async with sem:
                try:
                    if dtype == "switch":
                        return await self._request(
                            "GET",
                            f"/sites/{site_id}/switches/{mac}",
                            cache_ttl=self.config.cache_ttl_devices,
                        )
                    if dtype == "ap":
                        return await self._request(
                            "GET",
                            f"/sites/{site_id}/eaps/{mac}",
                            cache_ttl=self.config.cache_ttl_devices,
                        )
                    if dtype == "gateway":
                        return await self._request(
                            "GET",
                            f"/sites/{site_id}/gateways/{mac}",
                            cache_ttl=self.config.cache_ttl_devices,
                        )
                    return d
                except Exception:
                    # Its row of the list has no links; that says nothing about them (E894).
                    return {**d, "links_not_read": True}

        gathered = await asyncio.gather(*[_enrich(d) for d in devices], return_exceptions=True)
        return [
            r if isinstance(r, dict) else {**d, "links_not_read": True}
            for d, r in zip(devices, gathered, strict=False)
        ]

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    @property
    def controller_id(self) -> str | None:
        return self._controller_id

    @property
    def controller_version(self) -> str | None:
        return self._controller_version

    def get_health(self) -> dict[str, Any]:
        """Return low-level client metrics."""
        avg_latency = self._total_latency_ms / self._request_count if self._request_count else 0.0
        error_rate = self._error_count / self._request_count if self._request_count else 0.0
        cache_stats = self._cache.stats
        return {
            "logged_in": self._logged_in,
            "mode": self.config.mode,
            "controller_id": self._controller_id,
            "controller_version": self._controller_version,
            "request_count": self._request_count,
            "error_count": self._error_count,
            "retry_count": self._retry_count,
            "error_rate": round(error_rate, 4),
            "avg_latency_ms": round(avg_latency, 2),
            "cache_hit_rate": cache_stats["hit_rate"],
            "cache_size": cache_stats["size"],
            "rate_limit_remaining": self._rate_limiter.available_tokens,
            "last_successful_request": (
                self._last_successful_request.isoformat() if self._last_successful_request else None
            ),
            "cloud_token_expires_in": (
                max(0, int(self._token_expires_at - time.monotonic()))
                if self.config.is_cloud and self._logged_in
                else None
            ),
        }

    # ------------------------------------------------------------------
    # Diagnostics
    # ------------------------------------------------------------------

    async def run_cable_test(self, site_id: str, mac: str, port: int) -> dict[str, Any]:
        """Run cable diagnostic test on a switch port."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/{mac}/cableTest",
            json_data={"port": port},
        )

    async def run_ping(self, site_id: str, mac: str, target: str, count: int = 5) -> dict[str, Any]:
        """Run ping from a device to a target host."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/{mac}/ping",
            json_data={"target": target, "count": count},
        )

    async def run_traceroute(
        self, site_id: str, mac: str, target: str, max_hops: int = 30
    ) -> dict[str, Any]:
        """Run traceroute from a device to a target host."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/{mac}/traceroute",
            json_data={"target": target, "maxHops": max_hops},
        )

    # =========================================================================
    # MILESTONE A — VPN module
    # =========================================================================
    # Omada Controller v5/v6 supports 7 VPN protocol families. Each family has
    # its own ``/setting/vpn/<type>`` collection with full CRUD semantics
    # (server config, peer/profile list, runtime stats). Endpoint shapes follow
    # what's exposed on the controller's web UI under Settings → VPN.
    #
    # Common verb pattern per family:
    #   list_<type>_<entity>(site_id)              → GET    list
    #   get_<type>_<entity>(site_id, entity_id)    → GET    single
    #   create_<type>_<entity>(site_id, config)    → POST   create
    #   update_<type>_<entity>(site_id, eid, cfg)  → PATCH  update
    #   delete_<type>_<entity>(site_id, entity_id) → DELETE remove
    #
    # Site-level "global" config (e.g. enable/disable) uses a single GET/PUT
    # pair without entity_id.

    # ── IPsec (site-to-site + IKEv1/v2 client) ──────────────────────────────

    async def get_ipsec_config(self, site_id: str) -> dict[str, Any]:
        """Site-level IPsec settings (global enable, NAT-T, MTU)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/ipsec",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_ipsec_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "IPsec settings", "PATCH", f"/sites/{site_id}/setting/vpn/ipsec", config
        )

    async def list_ipsec_policies(self, site_id: str) -> list[dict[str, Any]]:
        """Return the list of configured IPsec site-to-site / client tunnels."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/ipsec/policies",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_ipsec_policy(self, site_id: str, policy_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/ipsec/policies/{policy_id}",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def create_ipsec_policy(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create an IPsec policy.

        ``config`` mirrors the Omada UI form: ``name``, ``mode``
        (siteToSite|clientToSite), ``ikeVersion``, ``localSubnet``,
        ``remoteSubnet``, ``remoteGateway``, ``preSharedKey``, ``ikeProposal``,
        ``ipsecProposal``, ``perfectForwardSecrecy``, ``deadPeerDetection``,
        ``natTraversal``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/vpn/ipsec/policies",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_ipsec_policy(
        self, site_id: str, policy_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "IPsec policy",
            "PATCH",
            f"/sites/{site_id}/setting/vpn/ipsec/policies",
            config,
            row_id=policy_id,
        )

    async def delete_ipsec_policy(self, site_id: str, policy_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/vpn/ipsec/policies/{policy_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_ipsec_status(self, site_id: str) -> list[dict[str, Any]]:
        """Active IPsec tunnels with SA stats (peer, bytes, since)."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/ipsec/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── OpenVPN (server + client modes) ──────────────────────────────────────

    async def get_openvpn_config(self, site_id: str) -> dict[str, Any]:
        """Server-mode OpenVPN settings: protocol, port, subnet, cipher, auth."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/openVpn",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_openvpn_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "OpenVPN settings", "PATCH", f"/sites/{site_id}/setting/vpn/openVpn", config
        )

    async def list_openvpn_users(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/openVpn/users",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_openvpn_user(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create an OpenVPN user. ``config``: ``username``, ``password``,
        ``maxConnections``, ``allowedSubnets``."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/vpn/openVpn/users",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_openvpn_user(
        self, site_id: str, user_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "OpenVPN user",
            "PATCH",
            f"/sites/{site_id}/setting/vpn/openVpn/users",
            config,
            row_id=user_id,
        )

    async def delete_openvpn_user(self, site_id: str, user_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/vpn/openVpn/users/{user_id}",
        )
        self._invalidate_on_write()
        return result

    async def export_openvpn_client_config(self, site_id: str, user_id: str) -> dict[str, Any]:
        """Generate the OpenVPN ``.ovpn`` profile for a user (returned inline)."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/vpn/openVpn/users/{user_id}/exportConfig",
            # Generates and returns a profile; changes nothing on the controller.
            replay_safe=True,
        )

    async def get_openvpn_status(self, site_id: str) -> list[dict[str, Any]]:
        """Connected OpenVPN clients with bytes/since stats."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/openVpn/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── L2TP (over IPsec, server mode) ───────────────────────────────────────

    async def get_l2tp_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/l2tp",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_l2tp_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """L2TP server: ``enabled``, ``ipPoolStart``, ``ipPoolEnd``,
        ``preSharedKey``, ``primaryDns``, ``secondaryDns``, ``mppe``."""
        return await self._write_whole(
            "L2TP settings", "PATCH", f"/sites/{site_id}/setting/vpn/l2tp", config
        )

    async def list_l2tp_users(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/l2tp/users",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_l2tp_user(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/vpn/l2tp/users",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_l2tp_user(
        self, site_id: str, user_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "L2TP user", "PATCH", f"/sites/{site_id}/setting/vpn/l2tp/users", config, row_id=user_id
        )

    async def delete_l2tp_user(self, site_id: str, user_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/vpn/l2tp/users/{user_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_l2tp_status(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/l2tp/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── PPTP (legacy; still used in the field, marked deprecated by Omada) ──

    async def get_pptp_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/pptp",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_pptp_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "PPTP settings", "PATCH", f"/sites/{site_id}/setting/vpn/pptp", config
        )

    async def list_pptp_users(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/pptp/users",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_pptp_user(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/vpn/pptp/users",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_pptp_user(
        self, site_id: str, user_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "PPTP user", "PATCH", f"/sites/{site_id}/setting/vpn/pptp/users", config, row_id=user_id
        )

    async def delete_pptp_user(self, site_id: str, user_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/vpn/pptp/users/{user_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_pptp_status(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/pptp/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── WireGuard (added in Omada v5.14+) ───────────────────────────────────

    async def get_wireguard_config(self, site_id: str) -> dict[str, Any]:
        """WireGuard settings.

        6.3 has no one WireGuard setting: a site has WireGuard interfaces, a paged list
        at ``setting/wireguard`` of {id, name, status, mtu, listenPort, localIp,
        privateKey, publicKey}, returned here as ``interfaces`` (the private key in
        clear: the service redacts it). Older controllers answer
        ``setting/vpn/wireguard`` (lab, 2026-12-16).
        """

        async def _interfaces() -> dict[str, Any]:
            rows = await self._paginated_request(
                "GET",
                f"/sites/{site_id}/setting/wireguard",
                cache_ttl=self.config.cache_ttl_config,
                whole=True,
            )
            return {"interfaces": [_vpn_row(row) for row in rows if isinstance(row, dict)]}

        async def _older() -> dict[str, Any]:
            data: dict[str, Any] = await self._request(
                "GET",
                f"/sites/{site_id}/setting/vpn/wireguard",
                cache_ttl=self.config.cache_ttl_config,
            )
            return data

        config: dict[str, Any] = await self._read_first_supported(
            [("vpn_wireguard_interfaces", _interfaces), ("vpn_wireguard_older", _older)],
            "WireGuard settings",
        )
        return config

    async def update_wireguard_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """The one WireGuard setting of firmware before 6.3. A 6.3 controller has
        WireGuard interfaces instead (``create_wireguard_interface`` and the rest), so the
        change is refused there."""
        if await self._group_rows_now(site_id, "wireguard_interface") is not None:
            raise OmadaApiError(
                "This controller keeps WireGuard as interfaces, not one setting: change "
                "an interface (vpn.wireguard.interface). Nothing was sent."
            )
        result: dict[str, Any] = await self._write_older_form(
            "vpn_wireguard_older",
            "PATCH",
            f"/sites/{site_id}/setting/vpn/wireguard",
            config,
            "WireGuard settings",
        )
        return result

    async def _wireguard_rows(self, site_id: str, kind: str) -> list[dict[str, Any]]:
        """A 6.3 WireGuard list read fresh; a firmware without it is refused."""
        rows = await self._group_rows_now(site_id, kind)
        if rows is None:
            raise OmadaUnsupportedEndpointError(
                "this controller firmware has no WireGuard interfaces (Omada 6.x has them)",
                adapter_id="omada",
            )
        return rows

    async def _wireguard_written(
        self, site_id: str, kind: str, row_id: str, body: dict[str, Any], did: str
    ) -> dict[str, Any]:
        """A WireGuard interface or peer read back after a write; what it does not hold
        is named (never its value: a key is a secret)."""
        row = await self._profile_now(site_id, kind, row_id)
        unkept = _wireguard_unkept(body, row)
        if unkept:
            what = kind.replace("_", " ")
            raise OmadaApiError(
                f"The controller {did} {what} {row_id} but did not keep: {', '.join(unkept)}"
            )
        return row

    async def _wireguard_deleted(self, site_id: str, kind: str, row_id: str) -> dict[str, Any]:
        """Delete a 6.3 WireGuard interface or peer that is there (6.3 answers success for
        an id it does not hold) and read the list again to see it gone."""
        what = kind.replace("_", " ")
        if not any(
            str(row.get("id")) == str(row_id) for row in await self._wireguard_rows(site_id, kind)
        ):
            raise OmadaNotFoundError(f"WireGuard {what} {row_id} not found", adapter_id="omada")
        home = _PROFILE_HOMES[kind][0]
        result: dict[str, Any] = await self._request(
            "DELETE", f"/sites/{site_id}/setting/{home}/{row_id}"
        )
        self._invalidate_on_write()
        if any(
            str(row.get("id")) == str(row_id) for row in await self._wireguard_rows(site_id, kind)
        ):
            raise OmadaApiError(
                f"The controller answered the delete of WireGuard {what} {row_id} but still "
                "holds it."
            )
        return result

    async def create_wireguard_interface(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """A 6.3 WireGuard interface (``name``, ``listenPort``, ``localIp``, ``mtu``
        1420 and ``status`` on unless named), POSTed to ``setting/wireguard`` and read
        back. Without a ``privateKey`` the controller's own ``setting/wireguard/key``
        makes the pair. Answers the new id and the interface's public key."""
        if await self._rows_before_create(site_id, "wireguard_interface") is None:
            await self._wireguard_rows(site_id, "wireguard_interface")  # refused there
        form = _wireguard_form(config, _WG_INTERFACE_KEYS, "interface")
        _refuse_bad_wireguard(form, "interface", whole=False)
        body: dict[str, Any] = {"mtu": 1420, "status": True, **form}
        if "privateKey" not in body:
            pair = await self._request(
                "GET", f"/sites/{site_id}/setting/wireguard/key", cache_ttl=0
            )
            body["privateKey"] = pair.get("privateKey") if isinstance(pair, dict) else None
        _refuse_bad_wireguard(body, "interface", whole=True)
        made = await self._request("POST", f"/sites/{site_id}/setting/wireguard", json_data=body)
        self._invalidate_on_write()
        interface_id = await self._made_profile_id(
            site_id, "wireguard_interface", made, body["name"], "WireGuard interface"
        )
        row = await self._wireguard_written(
            site_id, "wireguard_interface", interface_id, body, "made"
        )
        return {"id": interface_id, "publicKey": row.get("publicKey")}

    async def update_wireguard_interface(
        self, site_id: str, interface_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a WireGuard interface only whole, by PUT at ``wireguard/{id}`` (a
        partial body answers -1001, PATCH -1600): the change is merged onto the
        interface read fresh and read back."""
        rows = await self._wireguard_rows(site_id, "wireguard_interface")
        form = _wireguard_form(config, _WG_INTERFACE_KEYS, "interface")
        _refuse_bad_wireguard(form, "interface", whole=False)
        found = [row for row in rows if str(row.get("id")) == str(interface_id)]
        if not found:
            raise OmadaNotFoundError(
                f"WireGuard interface {interface_id} not found", adapter_id="omada"
            )
        body = {key: found[0][key] for key in _WG_INTERFACE_KEYS if key in found[0]} | form
        _refuse_bad_wireguard(body, "interface", whole=True)
        await self._request(
            "PUT", f"/sites/{site_id}/setting/wireguard/{interface_id}", json_data=body
        )
        self._invalidate_on_write()
        await self._wireguard_written(site_id, "wireguard_interface", interface_id, body, "changed")
        return {"id": interface_id}

    async def delete_wireguard_interface(self, site_id: str, interface_id: str) -> dict[str, Any]:
        """Delete a 6.3 WireGuard interface. 6.3 deletes its peers with it, so one that
        still has peers is refused: they go first, each by its own change."""
        peers = await self._wireguard_rows(site_id, "wireguard_peer")
        if any(row.get("interfaceId") in (None, "") for row in peers):
            raise OmadaApiError(
                "The controller listed a WireGuard peer without its interface, so FreeSDN "
                f"cannot tell whether interface {interface_id} has peers the controller would "
                "delete with it. Nothing was sent."
            )
        held = [row for row in peers if str(row.get("interfaceId")) == str(interface_id)]
        if held:
            raise OmadaApiError(
                f"WireGuard interface {interface_id} has {len(held)} peer(s), which the "
                "controller would delete with it; delete or move them first. Nothing was sent."
            )
        return await self._wireguard_deleted(site_id, "wireguard_interface", interface_id)

    async def _wireguard_interface_named(self, site_id: str, form: dict[str, Any]) -> None:
        """The peer's interface: the one the change names, which the site must have. It is
        never picked for the caller: a change staged while the site had one interface
        would otherwise land on whichever replaced it."""
        if form.get("interfaceId") in (None, ""):
            raise OmadaApiError(
                "A WireGuard peer on this controller names its interfaceId. Nothing was sent."
            )
        interfaces = await self._wireguard_rows(site_id, "wireguard_interface")
        if str(form["interfaceId"]) not in {str(row.get("id")) for row in interfaces}:
            raise OmadaNotFoundError(
                f"WireGuard interface {form['interfaceId']} not found", adapter_id="omada"
            )

    async def list_wireguard_peers(self, site_id: str) -> list[dict[str, Any]]:
        """WireGuard peers: 6.3 pages them at ``setting/wireguard/peer`` ({id, name,
        status, interfaceId, interfaceName, publicKey, endPoint, endPointPort,
        allowAddress, presharedKey, keepAlive, comment}); older controllers list
        ``setting/vpn/wireguard/peers``."""

        async def _peers() -> list[dict[str, Any]]:
            rows = await self._paginated_request(
                "GET",
                f"/sites/{site_id}/setting/wireguard/peer",
                cache_ttl=self.config.cache_ttl_config,
                whole=True,
            )
            return [_wireguard_peer_row(row) for row in rows if isinstance(row, dict)]

        async def _older() -> list[dict[str, Any]]:
            data = await self._request(
                "GET",
                f"/sites/{site_id}/setting/vpn/wireguard/peers",
                cache_ttl=self.config.cache_ttl_config,
            )
            rows: list[dict[str, Any]] = data if isinstance(data, list) else data.get("data", [])
            return rows

        peers: list[dict[str, Any]] = await self._read_first_supported(
            [("vpn_wireguard_peers", _peers), ("vpn_wireguard_peers_older", _older)],
            "WireGuard peers",
        )
        return peers

    async def get_wireguard_peer(self, site_id: str, peer_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/wireguard/peers/{peer_id}",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def create_wireguard_peer(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create a WireGuard peer.

        ``config``: ``name``, ``publicKey`` (the peer's), ``presharedKey`` (optional),
        ``allowedIps`` (CIDR list), ``persistentKeepalive`` seconds, ``endpoint``
        (host:port) for site-to-site mode.

        On 6.3 the peer is POSTed to ``setting/wireguard/peer`` in its form
        (``_WG_PEER_KEYS``; the names above are taken too) and read back. It belongs to an
        interface, named by ``interfaceId``; the controller's web UI defaults fill the
        rest (no endpoint, keepalive 25, on).
        """
        if await self._rows_before_create(site_id, "wireguard_peer") is None:
            older: dict[str, Any] = await self._write_older_form(
                "vpn_wireguard_peers_older",
                "POST",
                f"/sites/{site_id}/setting/vpn/wireguard/peers",
                config,
                "WireGuard peers",
            )
            return older
        form = _wireguard_form(config, _WG_PEER_KEYS, "peer")
        _refuse_bad_wireguard(form, "peer", whole=False)
        await self._wireguard_interface_named(site_id, form)
        body: dict[str, Any] = {
            "endPoint": "",
            "endPointPort": None,
            "presharedKey": "",
            "keepAlive": 25,
            "comment": "",
            "status": True,
            "existDomain": False,
            **form,
        }
        _refuse_bad_wireguard(body, "peer", whole=True)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/wireguard/peer", json_data=body
        )
        self._invalidate_on_write()
        peer_id = await self._made_profile_id(
            site_id, "wireguard_peer", made, body["name"], "WireGuard peer"
        )
        await self._wireguard_written(site_id, "wireguard_peer", peer_id, body, "made")
        return {"id": peer_id}

    async def update_wireguard_peer(
        self, site_id: str, peer_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a peer only whole, by PUT at ``wireguard/peer/{id}`` (a partial body
        answers -1001, PATCH -1600): the change is merged onto the peer read fresh (an
        ``endpoint`` sets host and port together) and read back. It may move the peer to
        another of the site's interfaces."""
        rows = await self._group_rows_now(site_id, "wireguard_peer")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "vpn_wireguard_peers_older",
                "PATCH",
                f"/sites/{site_id}/setting/vpn/wireguard/peers/{peer_id}",
                config,
                "WireGuard peers",
            )
            return older
        form = _wireguard_form(config, _WG_PEER_KEYS, "peer")
        _refuse_bad_wireguard(form, "peer", whole=False)
        found = [row for row in rows if str(row.get("id")) == str(peer_id)]
        if not found:
            raise OmadaNotFoundError(f"WireGuard peer {peer_id} not found", adapter_id="omada")
        if "interfaceId" in form:
            await self._wireguard_interface_named(site_id, form)
        body: dict[str, Any] = {"endPointPort": None}
        body |= {key: found[0][key] for key in _WG_PEER_KEYS if key in found[0]} | form
        _refuse_bad_wireguard(body, "peer", whole=True)
        await self._request(
            "PUT", f"/sites/{site_id}/setting/wireguard/peer/{peer_id}", json_data=body
        )
        self._invalidate_on_write()
        await self._wireguard_written(site_id, "wireguard_peer", peer_id, body, "changed")
        return {"id": peer_id}

    async def delete_wireguard_peer(self, site_id: str, peer_id: str) -> dict[str, Any]:
        """Delete a WireGuard peer: on 6.3 at ``wireguard/peer/{id}`` (one it holds, read
        again to see it gone), else at the older path."""
        if await self._group_rows_now(site_id, "wireguard_peer") is None:
            result: dict[str, Any] = await self._request(
                "DELETE", f"/sites/{site_id}/setting/vpn/wireguard/peers/{peer_id}"
            )
            self._invalidate_on_write()
            return result
        return await self._wireguard_deleted(site_id, "wireguard_peer", peer_id)

    async def export_wireguard_peer_config(self, site_id: str, peer_id: str) -> dict[str, Any]:
        """Generate the ``wg-quick`` peer config (and QR code) for a peer."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/vpn/wireguard/peers/{peer_id}/exportConfig",
            # Generates and returns a config; changes nothing on the controller.
            replay_safe=True,
        )

    async def get_wireguard_status(self, site_id: str) -> list[dict[str, Any]]:
        """Per-peer handshake/transfer stats (latest handshake, bytes rx/tx)."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/wireguard/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── SSL-VPN (browser-friendly remote access; HTTPS-tunneled) ────────────

    async def get_sslvpn_config(self, site_id: str) -> dict[str, Any]:
        """SSL VPN server settings: 6.3 at ``setting/sslvpn/server`` ({status,
        supportRadius, existRadius, ...}); older controllers at
        ``setting/vpn/sslVpn``."""

        async def _server() -> dict[str, Any]:
            data = await self._request(
                "GET",
                f"/sites/{site_id}/setting/sslvpn/server",
                cache_ttl=self.config.cache_ttl_config,
            )
            return _vpn_row(data) if isinstance(data, dict) else {}

        async def _older() -> dict[str, Any]:
            data: dict[str, Any] = await self._request(
                "GET",
                f"/sites/{site_id}/setting/vpn/sslVpn",
                cache_ttl=self.config.cache_ttl_config,
            )
            return data

        config: dict[str, Any] = await self._read_first_supported(
            [("vpn_sslvpn_server", _server), ("vpn_sslvpn_older", _older)],
            "SSL VPN settings",
        )
        return config

    async def update_sslvpn_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "SSL VPN settings", "PATCH", f"/sites/{site_id}/setting/vpn/sslVpn", config
        )

    async def list_sslvpn_users(self, site_id: str) -> list[dict[str, Any]]:
        """SSL VPN users: 6.3 pages them at ``setting/sslvpn/users``; older
        controllers list ``setting/vpn/sslVpn/users``."""

        async def _users() -> list[dict[str, Any]]:
            rows = await self._paginated_request(
                "GET",
                f"/sites/{site_id}/setting/sslvpn/users",
                cache_ttl=self.config.cache_ttl_config,
                whole=True,
            )
            return [_vpn_row(row) for row in rows if isinstance(row, dict)]

        async def _older() -> list[dict[str, Any]]:
            data = await self._request(
                "GET",
                f"/sites/{site_id}/setting/vpn/sslVpn/users",
                cache_ttl=self.config.cache_ttl_config,
            )
            rows: list[dict[str, Any]] = data if isinstance(data, list) else data.get("data", [])
            return rows

        users: list[dict[str, Any]] = await self._read_first_supported(
            [("vpn_sslvpn_users", _users), ("vpn_sslvpn_users_older", _older)],
            "SSL VPN users",
        )
        return users

    async def create_sslvpn_user(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/vpn/sslVpn/users",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_sslvpn_user(
        self, site_id: str, user_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "SSL VPN user",
            "PATCH",
            f"/sites/{site_id}/setting/vpn/sslVpn/users",
            config,
            row_id=user_id,
        )

    async def delete_sslvpn_user(self, site_id: str, user_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/vpn/sslVpn/users/{user_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_sslvpn_status(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/sslVpn/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── GRE tunnels (encapsulation only — pair with IPsec for transport sec) ─

    async def list_gre_tunnels(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/gre",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_gre_tunnel(self, site_id: str, tunnel_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/vpn/gre/{tunnel_id}",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def create_gre_tunnel(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create a GRE tunnel.

        ``config``: ``name``, ``localAddress``, ``remoteAddress``,
        ``tunnelLocalIp``, ``tunnelRemoteIp``, ``ttl``, ``mtu``,
        ``keepalive`` (bool), ``keepaliveInterval``, ``keepaliveRetries``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/vpn/gre",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_gre_tunnel(
        self, site_id: str, tunnel_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "GRE tunnel", "PATCH", f"/sites/{site_id}/setting/vpn/gre", config, row_id=tunnel_id
        )

    async def delete_gre_tunnel(self, site_id: str, tunnel_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/vpn/gre/{tunnel_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_gre_status(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/vpn/gre/status",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # =========================================================================
    # MILESTONE B — Profile / Group layer (foundational object catalog)
    # =========================================================================
    # Many Omada features (URL filter, app control, ACLs, bandwidth control,
    # captive portal, RADIUS-backed SSIDs) reference REUSABLE OBJECTS rather
    # than embedding raw IPs/MACs/schedules. Without these primitives we can't
    # author the higher-level features above.
    #
    # Object types covered:
    #   - IP groups        (groups of IPv4/IPv6 hosts/subnets)
    #   - MAC groups       (groups of client MACs)
    #   - Domain groups    (groups of FQDNs/wildcards for URL filtering)
    #   - OUI profiles     (vendor-OUI groups for surveillance/voice VLAN)
    #   - Time ranges      (recurring schedule objects)
    #   - Rate limit       (bandwidth profiles for SSID/voucher/client)
    #   - PPSK profiles    (per-user pre-shared keys for WiFi)
    #   - RADIUS profiles  (auth/acct server config)
    #   - LDAP profiles    (directory backend for portal/802.1X)

    # ── IP groups: see existing get_ip_groups / create_ip_group / etc.
    #    (The existing client already covers IP groups via the older
    #    ``setting/firewall/ipGroups`` endpoint — those work in production
    #    and we keep them as-is. The v6 controller exposes the same data
    #    under ``setting/profiles/groups/ip`` but the older path remains
    #    backward-compatible, so no duplicate definitions here.)

    # ── MAC groups ──────────────────────────────────────────────────────────

    async def list_mac_groups(self, site_id: str) -> list[dict[str, Any]]:
        return await self._profile_rows(site_id, "mac_group")

    async def get_mac_group(self, site_id: str, group_id: str) -> dict[str, Any]:
        return await self._profile_row(site_id, "mac_group", group_id)

    async def create_mac_group(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form: ``name`` and ``macAddressList`` (``_GROUP_FORMS``)."""
        result: dict[str, Any] = await self._create_group(site_id, "mac_group", config)
        return result

    async def update_mac_group(
        self, site_id: str, group_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        result: dict[str, Any] = await self._update_group(site_id, "mac_group", group_id, config)
        return result

    async def delete_mac_group(self, site_id: str, group_id: str) -> dict[str, Any]:
        result: dict[str, Any] = await self._delete_group(site_id, "mac_group", group_id)
        return result

    # ── Domain groups (used by URL filter + walled garden) ──────────────────

    async def list_domain_groups(self, site_id: str) -> list[dict[str, Any]]:
        return await self._profile_rows(site_id, "domain_group")

    async def get_domain_group(self, site_id: str, group_id: str) -> dict[str, Any]:
        return await self._profile_row(site_id, "domain_group", group_id)

    async def create_domain_group(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form: ``name`` and ``domainNamePort`` (``_GROUP_FORMS``)."""
        result: dict[str, Any] = await self._create_group(site_id, "domain_group", config)
        return result

    async def update_domain_group(
        self, site_id: str, group_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        result: dict[str, Any] = await self._update_group(site_id, "domain_group", group_id, config)
        return result

    async def delete_domain_group(self, site_id: str, group_id: str) -> dict[str, Any]:
        result: dict[str, Any] = await self._delete_group(site_id, "domain_group", group_id)
        return result

    # ── OUI profiles (used by surveillance VLAN, voice VLAN) ────────────────

    async def list_oui_profiles(self, site_id: str) -> list[dict[str, Any]]:
        return await self._profile_rows(site_id, "oui_profile")

    async def create_oui_profile(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``name``, ``ouiCombine``) at ``profiles/oui-profiles``, read back; the
        caller's body at ``profiles/groups/oui`` on a firmware without it."""
        if await self._rows_before_create(site_id, "oui_profile") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_oui_profile_older",
                "POST",
                f"/sites/{site_id}/setting/profiles/groups/oui",
                config,
                "OUI profiles",
            )
            return older
        _refuse_other_oui_keys(config)
        body = _oui_profile_whole(config)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/profiles/oui-profiles", json_data=body
        )
        self._invalidate_on_write()
        profile_id = await self._made_profile_id(
            site_id, "oui_profile", made, body["name"], "OUI profile"
        )
        row = await self._profile_now(site_id, "oui_profile", profile_id)
        unkept = _oui_profile_unkept(body, row)
        if unkept:
            raise OmadaApiError(
                f"The controller made OUI profile {profile_id} but did not keep: "
                f"{', '.join(unkept)}"
            )
        return {"id": profile_id}

    async def update_oui_profile(
        self, site_id: str, profile_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes an OUI profile only whole, by PUT at ``oui-profiles/{id}`` (a PATCH
        answers -1600, a partial PUT -1): the change is merged onto the profile read
        fresh and read back."""
        rows = await self._group_rows_now(site_id, "oui_profile")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_oui_profile_older",
                "PATCH",
                f"/sites/{site_id}/setting/profiles/groups/oui/{profile_id}",
                config,
                "OUI profiles",
            )
            return older
        _refuse_other_oui_keys(config)
        found = [row for row in rows if str(row.get("id")) == str(profile_id)]
        if not found:
            raise OmadaNotFoundError(f"OUI profile {profile_id} not found", adapter_id="omada")
        merged = {key: found[0][key] for key in _OUI_PROFILE_KEYS if key in found[0]}
        merged.update(config)
        body = _oui_profile_whole(merged, keep_empty="ouiCombine" not in config)
        result = await self._request(
            "PUT",
            f"/sites/{site_id}/setting/profiles/oui-profiles/{profile_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        unkept = _oui_profile_unkept(
            body, await self._profile_now(site_id, "oui_profile", profile_id)
        )
        if unkept:
            raise OmadaApiError(
                f"The controller answered the OUI profile write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_oui_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(site_id, "oui_profile", profile_id, "OUI profile")
        if not on_6_3:
            path = f"/sites/{site_id}/setting/profiles/groups/oui/{profile_id}"
        else:
            path = f"/sites/{site_id}/setting/profiles/oui-profiles/{profile_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "oui_profile", profile_id, "OUI profile")
        return result

    # ── Time range profiles ─────────────────────────────────────────────────

    async def list_time_ranges(self, site_id: str) -> list[dict[str, Any]]:
        return await self._profile_rows(site_id, "time_range")

    async def get_time_range(self, site_id: str, range_id: str) -> dict[str, Any]:
        return await self._profile_row(site_id, "time_range", range_id)

    async def create_time_range(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_TIME_RANGE_KEYS``; the day switches follow dayMode and the slots)
        at ``profiles/timeranges``, read back; the caller's body at ``profiles/timeRange``
        on a firmware without it."""
        if await self._rows_before_create(site_id, "time_range") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_time_range_older",
                "POST",
                f"/sites/{site_id}/setting/profiles/timeRange",
                config,
                "time ranges",
            )
            return older
        _refuse_other_time_range_keys(config)
        body = _time_range_whole(config)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/profiles/timeranges", json_data=body
        )
        self._invalidate_on_write()
        range_id = await self._made_profile_id(
            site_id, "time_range", made, body["name"], "time range"
        )
        unkept = _time_range_unkept(body, await self._profile_now(site_id, "time_range", range_id))
        if unkept:
            raise OmadaApiError(
                f"The controller made time range {range_id} but did not keep: {', '.join(unkept)}"
            )
        return {"id": range_id}

    async def update_time_range(
        self, site_id: str, range_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a time range only whole, by PATCH at ``profiles/timeranges/{id}`` (a
        partial body answers -1001, a PUT -1600): the change is merged onto the range read
        fresh, its day switches follow the result, and it is read back."""
        rows = await self._group_rows_now(site_id, "time_range")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_time_range_older",
                "PATCH",
                f"/sites/{site_id}/setting/profiles/timeRange/{range_id}",
                config,
                "time ranges",
            )
            return older
        _refuse_other_time_range_keys(config)
        found = [row for row in rows if str(row.get("id")) == str(range_id)]
        if not found:
            raise OmadaNotFoundError(f"Time range {range_id} not found", adapter_id="omada")
        stored = found[0]
        slots = stored.get("timeList")
        merged = {
            "name": stored.get("name"),
            "dayMode": stored.get("dayMode"),
            "timeList": [
                {key: slot.get(key) for key in _TIME_SLOT_KEYS}
                for slot in (slots if isinstance(slots, list) else [])
                if isinstance(slot, dict)
            ],
        }
        merged.update(config)
        body = _time_range_whole(merged)
        if not {"dayMode", "timeList"} & set(config):
            # 6.3 keeps day switches at odds with the mode (one made elsewhere); a change
            # of neither the mode nor the slots keeps those it does not name as stored
            # rather than rewrite them unasked.
            body.update(
                {
                    day: stored[day]
                    for day in _TIME_RANGE_DAYS
                    if day not in config and isinstance(stored.get(day), bool)
                }
            )
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/profiles/timeranges/{range_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        unkept = _time_range_unkept(body, await self._profile_now(site_id, "time_range", range_id))
        if unkept:
            raise OmadaApiError(
                f"The controller answered the time range write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_time_range(self, site_id: str, range_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(site_id, "time_range", range_id, "time range")
        if not on_6_3:
            path = f"/sites/{site_id}/setting/profiles/timeRange/{range_id}"
        else:
            path = f"/sites/{site_id}/setting/profiles/timeranges/{range_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "time_range", range_id, "time range")
        return result

    # ── Rate limit profiles ─────────────────────────────────────────────────

    async def list_rate_limit_profiles(self, site_id: str) -> list[dict[str, Any]]:
        return await self._profile_rows(site_id, "rate_limit")

    async def create_rate_limit_profile(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3's form (``_RATE_LIMIT_KEYS``, limits in Kbps) at ``profiles/rateLimits``,
        read back; the caller's body at ``profiles/rateLimit`` on a firmware without it."""
        if await self._rows_before_create(site_id, "rate_limit") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_rate_limit_older",
                "POST",
                f"/sites/{site_id}/setting/profiles/rateLimit",
                config,
                "rate limit profiles",
            )
            return older
        _refuse_bad_rate_limit(config, whole=True)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/profiles/rateLimits", json_data=config
        )
        self._invalidate_on_write()
        profile_id = await self._made_profile_id(
            site_id, "rate_limit", made, config["name"], "rate limit"
        )
        row = await self._profile_now(site_id, "rate_limit", profile_id)
        unkept = sorted(k for k, v in config.items() if not _setting_kept(row.get(k), v))
        if unkept:
            raise OmadaApiError(
                f"The controller made rate limit {profile_id} but did not keep: {', '.join(unkept)}"
            )
        return {"id": profile_id}

    async def update_rate_limit_profile(
        self, site_id: str, profile_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a rate limit only whole, by PATCH at ``profiles/rateLimits/{id}`` (a
        partial body answers -1001, a PUT -1600): the change is merged onto the profile
        read fresh and read back. A switch turned off takes its limit with it."""
        rows = await self._group_rows_now(site_id, "rate_limit")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_rate_limit_older",
                "PATCH",
                f"/sites/{site_id}/setting/profiles/rateLimit/{profile_id}",
                config,
                "rate limit profiles",
            )
            return older
        _refuse_bad_rate_limit(config, whole=False)
        found = [row for row in rows if str(row.get("id")) == str(profile_id)]
        if not found:
            raise OmadaNotFoundError(f"Rate limit {profile_id} not found", adapter_id="omada")
        body = {key: found[0][key] for key in _RATE_LIMIT_KEYS if key in found[0]}
        body.update(config)
        for way in ("down", "up"):
            if body.get(f"{way}LimitEnable") is not True:
                if f"{way}Limit" in config:
                    raise OmadaApiError(
                        f"A rate limit's {way}Limit is kept only while {way}LimitEnable is "
                        "true, and this one's is off. Nothing was sent."
                    )
                body.pop(f"{way}Limit", None)
            elif f"{way}Limit" not in body:
                raise OmadaApiError(
                    f"A rate limit with {way}LimitEnable on needs {way}Limit. Nothing was sent."
                )
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/profiles/rateLimits/{profile_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        row = await self._profile_now(site_id, "rate_limit", profile_id)
        unkept = sorted(k for k, v in body.items() if not _setting_kept(row.get(k), v))
        for way in ("down", "up"):
            if f"{way}Limit" not in body and row.get(f"{way}Limit") is not None:
                unkept.append(f"{way}Limit")
        if unkept:
            raise OmadaApiError(
                "The controller answered the rate limit write but did not keep: "
                f"{', '.join(sorted(unkept))}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_rate_limit_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(
            site_id, "rate_limit", profile_id, "rate limit profile"
        )
        if not on_6_3:
            path = f"/sites/{site_id}/setting/profiles/rateLimit/{profile_id}"
        else:
            path = f"/sites/{site_id}/setting/profiles/rateLimits/{profile_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "rate_limit", profile_id, "rate limit profile")
        return result

    # ── PPSK (Private PSK) profiles — per-user WiFi pre-shared keys ─────────

    async def list_ppsk_profiles(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/profiles/ppsk",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_ppsk_profile(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create PPSK profile. ``config``, on 6.3: ``profileName``, ``type`` (0 without a
        RADIUS server, 1 with the built-in one), ``ppsk`` (list of ``{name, psk, vlan,
        mac}``) and ``rateLimit`` (``{rateLimitId}``)."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/profiles/ppsk",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def get_ppsk_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        """One profile with its keys (``ppsk``), which 6.3's list leaves out."""
        found: dict[str, Any] = await self._request(
            "GET", f"/sites/{site_id}/setting/profiles/ppsk/{profile_id}", cache_ttl=0
        )
        return found

    async def update_ppsk_profile(
        self, site_id: str, profile_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a changed profile whole, by POST, and refuses one without its keys, so
        it is read by itself first (E1639, lab 6.3.0.111, 2026-12-29); firmware that does not
        serve one profile gets the older PATCH of the list's row."""
        path = f"/sites/{site_id}/setting/profiles/ppsk"
        try:
            stored = await self.get_ppsk_profile(site_id, profile_id)
        except OmadaUnsupportedEndpointError:
            return await self._write_whole("PPSK profile", "PATCH", path, config, row_id=profile_id)
        result: dict[str, Any] = await self._write_settings_whole(
            "PPSK profile",
            stored,
            dict(config),
            send=lambda body: self._request("POST", f"{path}/{profile_id}", json_data=body),
            read_back=lambda: self.get_ppsk_profile(site_id, profile_id),
        )
        return result

    async def delete_ppsk_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/profiles/ppsk/{profile_id}",
        )
        self._invalidate_on_write()
        return result

    # ── RADIUS profiles (auth + accounting servers) ─────────────────────────

    async def list_radius_profiles(self, site_id: str) -> list[dict[str, Any]]:
        return await self._profile_rows(site_id, "radius_profile")

    async def get_radius_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        return await self._profile_row(site_id, "radius_profile", profile_id)

    async def create_radius_profile(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_RADIUS_KEYS``: ``name``, ``authServer`` of {radiusServerIp,
        radiusPort, radiusPwd}, ``radiusAccountingEnable`` and ``acctServer``, ...) at
        ``setting/radiusProfiles``, read back; the caller's body at ``profiles/radius``
        on a firmware without it. VLAN assignment, accounting and interim updates are off
        unless named."""
        if await self._rows_before_create(site_id, "radius_profile") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_radius_profile_older",
                "POST",
                f"/sites/{site_id}/setting/profiles/radius",
                config,
                "RADIUS profiles",
            )
            return older
        _refuse_bad_radius(config, whole=True)
        body = _radius_body(
            {
                "wirelessVlanAssignment": False,
                "radiusAccountingEnable": False,
                "interimUpdateEnable": False,
                **config,
            }
        )
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/radiusProfiles", json_data=body
        )
        self._invalidate_on_write()
        profile_id = await self._made_profile_id(
            site_id, "radius_profile", made, config["name"], "RADIUS profile"
        )
        row = await self._profile_now(site_id, "radius_profile", profile_id)
        unkept = _radius_unkept(body, row)
        if unkept:
            raise OmadaApiError(
                f"The controller made RADIUS profile {profile_id} but did not keep: "
                f"{', '.join(unkept)}"
            )
        return {"id": profile_id}

    async def update_radius_profile(
        self, site_id: str, profile_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a RADIUS profile only whole, by PATCH at ``radiusProfiles/{id}``: the
        change is merged onto the profile read fresh (its secrets included, which 6.3
        reads back) and read back. A server list named replaces the one held; accounting
        turned off takes its servers with it."""
        rows = await self._group_rows_now(site_id, "radius_profile")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_radius_profile_older",
                "PATCH",
                f"/sites/{site_id}/setting/profiles/radius/{profile_id}",
                config,
                "RADIUS profiles",
            )
            return older
        _refuse_bad_radius(config, whole=False)
        found = [row for row in rows if str(row.get("radiusProfileId")) == str(profile_id)]
        if not found:
            raise OmadaNotFoundError(f"RADIUS profile {profile_id} not found", adapter_id="omada")
        held = [key for key in _RADIUS_UNSENDABLE if found[0].get(key)]
        if any(
            isinstance(server, dict) and server.get("radSecEnable")
            for key in _RADIUS_SERVERS
            for server in found[0].get(key) or []
        ):
            held.append("RadSec")
        if held:
            raise OmadaApiError(
                f"RADIUS profile {profile_id} has {', '.join(held)} on, which the controller "
                "does not read back for FreeSDN to send again; change it in the controller. "
                "Nothing was sent."
            )
        merged = {key: found[0][key] for key in _RADIUS_KEYS if key in found[0]}
        for key, fields in _RADIUS_SERVERS.items():
            if key in merged:
                merged[key] = [
                    {field: server.get(field) for field in fields} for server in merged[key]
                ]
        merged.update(config)
        # 6.3 reads interimUpdateEnable back only when it was sent, and refuses accounting
        # without it.
        merged.setdefault("interimUpdateEnable", False)
        if merged.get("radiusAccountingEnable") is not True and "acctServer" not in config:
            merged.pop("acctServer", None)
        _refuse_radius_accounting(merged)
        body = {"radiusProfileId": found[0]["radiusProfileId"], **_radius_body(merged)}
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/radiusProfiles/{profile_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        row = await self._profile_now(site_id, "radius_profile", profile_id)
        unkept = _radius_unkept(body, row)
        if unkept:
            raise OmadaApiError(
                "The controller answered the RADIUS profile write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_radius_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        """6.3 answers success for an id it does not hold, so the profile is looked up
        first and the list read again after."""
        rows = await self._group_rows_now(site_id, "radius_profile")
        if rows is None:
            older: dict[str, Any] = await self._request(
                "DELETE", f"/sites/{site_id}/setting/profiles/radius/{profile_id}"
            )
            self._invalidate_on_write()
            return older

        def held(rows: list[dict[str, Any]] | None) -> bool:
            return any(str(row.get("radiusProfileId")) == str(profile_id) for row in rows or [])

        if not held(rows):
            raise OmadaNotFoundError(f"RADIUS profile {profile_id} not found", adapter_id="omada")
        result: dict[str, Any] = await self._request(
            "DELETE", f"/sites/{site_id}/setting/radiusProfiles/{profile_id}"
        )
        self._invalidate_on_write()
        after = await _read_after_delete(
            self._group_rows_now(site_id, "radius_profile"), "RADIUS profile", profile_id
        )
        if held(after):
            raise OmadaApiError(
                f"The controller answered the delete of RADIUS profile {profile_id} but "
                "still holds it."
            )
        return result

    async def test_radius_profile(
        self, site_id: str, profile_id: str, username: str, password: str
    ) -> dict[str, Any]:
        """Send a probe Access-Request to verify the RADIUS profile."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/profiles/radius/{profile_id}/test",
            json_data={"username": username, "password": password},
        )

    # ── LDAP profiles (auth backend for captive portal + 802.1X) ────────────

    async def list_ldap_profiles(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/profiles/ldap",
            cache_ttl=self.config.cache_ttl_config,
        )
        rows: list[dict[str, Any]] = data if isinstance(data, list) else data.get("data", [])
        # A 6.3 row names itself by ``ldapProfileId`` only; ``id`` is what a page and a
        # staged change name (E1640).
        return [
            {**row, "id": row["ldapProfileId"]} if row.get("ldapProfileId") else row for row in rows
        ]

    async def create_ldap_profile(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create LDAP profile.

        ``config``, on 6.3: ``name``, ``status``, ``bindType``, ``server``, ``dstPort``,
        ``useSsl``, ``cn``, ``baseDn``, and where the server asks for a login ``regularDn``
        and ``regularPassword``; optional ``filter`` and ``groupDn``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/profiles/ldap",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_ldap_profile(
        self, site_id: str, profile_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "LDAP profile",
            "PATCH",
            f"/sites/{site_id}/setting/profiles/ldap",
            config,
            row_id=profile_id,
            id_key="ldapProfileId",  # 6.3's name of it (E1640)
        )

    async def delete_ldap_profile(self, site_id: str, profile_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/profiles/ldap/{profile_id}",
        )
        self._invalidate_on_write()
        return result

    async def test_ldap_profile(
        self, site_id: str, profile_id: str, username: str, password: str
    ) -> dict[str, Any]:
        """Verify LDAP bind + user lookup with credentials."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/profiles/ldap/{profile_id}/test",
            json_data={"username": username, "password": password},
        )

    # =========================================================================
    # MILESTONE C — Firewall depth
    # =========================================================================
    # Beyond the basic "Firewall Rules" CRUD already in this client we add
    # URL filtering, application/DPI control, port forwarding (DNAT), DMZ,
    # one-to-one NAT, UPnP toggling + dynamic mappings inspection, attack
    # defense (DDoS/anomaly), and ALG (NAT helpers).

    # ── URL filter rules ────────────────────────────────────────────────────

    async def list_url_filter_rules(self, site_id: str) -> list[dict[str, Any]]:
        """URL filter rules: 6.3's gateway and AP lists (each read by its type), else the
        older path."""
        rows = await self._profile_rows(site_id, "url_filter")
        if self._endpoint_unsupported("profile_url_filter"):
            return rows
        try:
            of_aps = await self._profile_home(site_id, "url_filter_ap")
        except OmadaUnsupportedEndpointError:
            return rows  # firmware without this list: the rows above came from the older path
        return rows + self._rows_of(of_aps)

    async def get_url_filter_rule(self, site_id: str, rule_id: str) -> dict[str, Any]:
        """One rule, found in its list (6.3 reads none by id); older firmware reads it at
        ``urlFilter/{id}``."""
        rows = await self.list_url_filter_rules(site_id)
        if self._endpoint_unsupported("profile_url_filter"):
            older: dict[str, Any] = await self._request(
                "GET",
                f"/sites/{site_id}/setting/firewall/urlFilter/{rule_id}",
                cache_ttl=self.config.cache_ttl_config,
            )
            return older
        return self._one_url_filter_rule(rows, rule_id)

    @staticmethod
    def _one_url_filter_rule(rows: list[dict[str, Any]], rule_id: str) -> dict[str, Any]:
        """The one row with ``rule_id`` in both lists: none is not found, two (a gateway
        and an AP rule with one id) are refused, as FreeSDN would not know which to read,
        change or delete."""
        found = [row for row in rows if str(row.get("id")) == str(rule_id)]
        if len(found) > 1:
            raise OmadaApiError(
                f"The controller holds {len(found)} URL filter rules with id {rule_id}; "
                "FreeSDN does not pick one. Nothing was sent."
            )
        if not found:
            raise OmadaNotFoundError(f"URL filter rule {rule_id} not found", adapter_id="omada")
        return found[0]

    async def _url_filter_rows_now(self, site_id: str) -> list[dict[str, Any]] | None:
        """Both 6.3 URL filter lists read fresh; None on a firmware without them."""
        gateway = await self._group_rows_now(site_id, "url_filter")
        if gateway is None:
            return None
        return gateway + (await self._group_rows_now(site_id, "url_filter_ap") or [])

    async def _url_filter_read_back(
        self, site_id: str, rule_id: str, body: dict[str, Any], what: str
    ) -> None:
        kind = _URL_FILTER_KINDS[body["type"]]
        row = await self._profile_now(site_id, kind, rule_id)
        unkept = sorted(
            [
                key
                for key, value in body.items()
                if (key in _URL_FILTER_KEYS or key == "type") and row.get(key) != value
            ]
            # A rule filters urls or keywords: the list it no longer names must be gone.
            + [key for key in ("urls", "keywords") if key not in body and row.get(key)]
        )
        if unkept:
            raise OmadaApiError(f"The controller {what} but did not keep: {', '.join(unkept)}")

    async def create_url_filter_rule(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_URL_FILTER_KEYS`` and ``type``, gateway or ap; ``status``
        defaults to on, ``mode`` follows ``urls`` or ``keywords``) at
        ``firewall/urlfilterings``, read back; the caller's body at
        ``firewall/urlFilter`` on a firmware without it."""
        gateway = await self._group_rows_now(site_id, "url_filter")
        if gateway is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_url_filter_older",
                "POST",
                f"/sites/{site_id}/setting/firewall/urlFilter",
                config,
                "URL filter",
            )
            return older
        _url_filter_change(config, made=True)
        body = _url_filter_whole({"status": True, **config})
        kind = _URL_FILTER_KINDS[body["type"]]
        rows = gateway if kind == "url_filter" else await self._group_rows_now(site_id, kind)
        if rows is None:
            raise OmadaApiError(
                "This controller serves no AP URL filter list, so an AP rule made there "
                "could not be read back. Nothing was sent."
            )
        _refuse_a_full_list(kind, rows)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/firewall/urlfilterings", json_data=body
        )
        self._invalidate_on_write()
        rule_id = await self._made_profile_id(site_id, kind, made, body["name"], "URL filter rule")
        await self._url_filter_read_back(site_id, rule_id, body, f"made URL filter rule {rule_id}")
        return {"id": rule_id}

    async def update_url_filter_rule(
        self, site_id: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a rule only whole, by PUT at ``urlfilterings/{id}`` (a PATCH answers
        -1600, a partial PUT -1001): the change is merged onto the rule read fresh, as the
        web UI sends it, and read back. Filtering keywords drops the rule's urls and the
        other way round; a rule keeps its type."""
        rows = await self._url_filter_rows_now(site_id)
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_url_filter_older",
                "PATCH",
                f"/sites/{site_id}/setting/firewall/urlFilter/{rule_id}",
                config,
                "URL filter",
            )
            return older
        _url_filter_change(config, made=False)
        stored = self._one_url_filter_rule(rows, rule_id)
        _refuse_a_category_rule(stored)
        merged = {key: value for key, value in stored.items() if key != "id"}
        for named, other, mode in (("keywords", "urls", 1), ("urls", "keywords", 0)):
            if named in config and other not in config:
                merged.pop(other, None)
                merged["mode"] = mode
        merged.update(config)
        body = _url_filter_whole(merged)
        result = await self._request(
            "PUT",
            f"/sites/{site_id}/setting/firewall/urlfilterings/{rule_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        await self._url_filter_read_back(
            site_id, rule_id, body, "answered the URL filter rule write"
        )
        return result if isinstance(result, dict) else {}

    async def delete_url_filter_rule(self, site_id: str, rule_id: str) -> dict[str, Any]:
        """6.3: a rule it holds, at ``urlfilterings/{id}``; older firmware at
        ``urlFilter/{id}``."""
        rows = await self._url_filter_rows_now(site_id)
        if rows is None:
            older: dict[str, Any] = await self._request(
                "DELETE", f"/sites/{site_id}/setting/firewall/urlFilter/{rule_id}"
            )
            self._invalidate_on_write()
            return older

        def held(rows: list[dict[str, Any]] | None) -> bool:
            return any(str(row.get("id")) == str(rule_id) for row in rows or [])

        kind = _URL_FILTER_KINDS.get(str(self._one_url_filter_rule(rows, rule_id).get("type")))
        result: dict[str, Any] = await self._request(
            "DELETE", f"/sites/{site_id}/setting/firewall/urlfilterings/{rule_id}"
        )
        self._invalidate_on_write()
        # 6.3 answers success before a rule is gone as readily as after: its own list,
        # read again, says which.
        after = await _read_after_delete(
            self._group_rows_now(site_id, kind) if kind else self._url_filter_rows_now(site_id),
            "URL filter rule",
            rule_id,
        )
        if held(after):
            raise OmadaApiError(
                f"The controller answered the delete of URL filter rule {rule_id} but "
                "still holds it."
            )
        return result

    # ── Application control / DPI ───────────────────────────────────────────

    async def get_app_categories(self, site_id: str) -> list[dict[str, Any]]:
        """Fetch the catalog of DPI categories the controller can identify
        (BitTorrent, TikTok, Zoom, Slack, …). Required to author appFilter rules."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/firewall/appCategories",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def list_app_filter_rules(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/firewall/appFilter",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_app_filter_rule(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create app-control rule.

        ``config``: ``name``, ``policy``, ``sourceType``, ``sourceId``,
        ``categoryIds`` (list of category IDs from get_app_categories),
        ``appIds`` (list of specific app IDs, optional), ``timeRangeId``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/firewall/appFilter",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_app_filter_rule(
        self, site_id: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "application filter rule",
            "PATCH",
            f"/sites/{site_id}/setting/firewall/appFilter",
            config,
            row_id=rule_id,
        )

    async def delete_app_filter_rule(self, site_id: str, rule_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/firewall/appFilter/{rule_id}",
        )
        self._invalidate_on_write()
        return result

    # ── Port forwarding (DNAT / Virtual Server) ─────────────────────────────

    async def list_port_forwards(self, site_id: str) -> list[dict[str, Any]]:
        """Port forwarding rules: 6.3's paged list, else the older path."""
        return await self._profile_rows(site_id, "port_forward")

    async def get_port_forward(self, site_id: str, rule_id: str) -> dict[str, Any]:
        """One rule, found in 6.3's list (6.3 reads none by id), else read by its id."""
        return await self._profile_row(site_id, "port_forward", rule_id)

    async def create_port_forward(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_PORT_FORWARD_KEYS``) at ``transmission/portForwardings``, read back;
        the caller's body at ``transmission/portForwarding`` on a firmware without it."""
        if await self._rows_before_create(site_id, "port_forward") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_port_forward_older",
                "POST",
                f"/sites/{site_id}/setting/transmission/portForwarding",
                config,
                "port forwarding",
            )
            return older
        _refuse_other_port_forward_keys(config)
        body = _port_forward_whole(config)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/transmission/portForwardings", json_data=body
        )
        self._invalidate_on_write()
        rule_id = await self._made_profile_id(
            site_id, "port_forward", made, body["name"], "port forwarding rule"
        )
        row = await self._profile_now(site_id, "port_forward", rule_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                f"The controller made port forwarding rule {rule_id} but did not keep: "
                f"{', '.join(unkept)}"
            )
        return {"id": rule_id}

    async def update_port_forward(
        self, site_id: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a rule only whole, by PUT at ``portForwardings/{id}`` (a PATCH answers
        -1600, a partial PUT -1001): the change is merged onto the rule read fresh and read
        back. Turning the source to any drops the addresses; making it a DMZ rule drops its
        ports and protocol."""
        rows = await self._group_rows_now(site_id, "port_forward")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_port_forward_older",
                "PATCH",
                f"/sites/{site_id}/setting/transmission/portForwarding/{rule_id}",
                config,
                "port forwarding",
            )
            return older
        _refuse_other_port_forward_keys(config)
        found = [row for row in rows if str(row.get("id")) == str(rule_id)]
        if not found:
            raise OmadaNotFoundError(
                f"Port forwarding rule {rule_id} not found", adapter_id="omada"
            )
        merged = {key: found[0][key] for key in _PORT_FORWARD_KEYS if found[0].get(key) is not None}
        # A switch to from 0 drops the addresses of from 1; a rule already stored with
        # from 0 keeps its own, also when an edit repeats from 0 (12-17 evening logic
        # review, Medium: they were dropped from the whole-rule write).
        if (
            config.get("from") == 0
            and found[0].get("from") != 0
            and "limitedAddresses" not in config
        ):
            merged.pop("limitedAddresses", None)
        if config.get("dMZ") is True:
            for key in _PORT_FORWARD_PORTS:
                if key not in config:
                    merged.pop(key, None)
        merged.update(config)
        body = _port_forward_whole(merged, keep_limited="limitedAddresses" not in config)
        result = await self._request(
            "PUT",
            f"/sites/{site_id}/setting/transmission/portForwardings/{rule_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        row = await self._profile_now(site_id, "port_forward", rule_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                "The controller answered the port forwarding write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_port_forward(self, site_id: str, rule_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(site_id, "port_forward", rule_id, "port forward")
        if not on_6_3:
            path = f"/sites/{site_id}/setting/transmission/portForwarding/{rule_id}"
        else:
            path = f"/sites/{site_id}/setting/transmission/portForwardings/{rule_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "port_forward", rule_id, "port forward")
        return result

    # ── DMZ ─────────────────────────────────────────────────────────────────

    async def get_dmz_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/transmission/dmz",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_dmz_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Set DMZ host. ``config``: ``enabled``, ``dmzHost`` (LAN IP)."""
        return await self._write_whole(
            "DMZ settings", "PUT", f"/sites/{site_id}/setting/transmission/dmz", config
        )

    # ── One-to-One NAT ──────────────────────────────────────────────────────

    async def list_one_to_one_nat(self, site_id: str) -> list[dict[str, Any]]:
        """1:1 NAT rules: 6.3's paged list (``transmission/otonats``), else the older
        path. 6.3 makes one only on a WAN port with a static IP (-34282), which the lab
        controller has not got, so the writes below are not yet in 6.3's form."""
        return await self._profile_rows(site_id, "one_to_one_nat")

    async def create_one_to_one_nat(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Create 1:1 NAT mapping.

        ``config``: ``name``, ``wanInterface``, ``externalIp``, ``internalIp``,
        ``portMode`` (all|range), ``portRangeStart``, ``portRangeEnd``,
        ``allowDmzPassthrough``, ``enabled``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/transmission/oneToOneNat",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_one_to_one_nat(
        self, site_id: str, mapping_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "1:1 NAT mapping",
            "PATCH",
            f"/sites/{site_id}/setting/transmission/oneToOneNat",
            config,
            row_id=mapping_id,
        )

    async def delete_one_to_one_nat(self, site_id: str, mapping_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/transmission/oneToOneNat/{mapping_id}",
        )
        self._invalidate_on_write()
        return result

    # ── UPnP ────────────────────────────────────────────────────────────────

    async def _firewall_setting(
        self, site_id: str, key: str, home: str, older: str
    ) -> dict[str, Any]:
        """A firewall setting at its 6.3 home (``setting/{home}``) first, else where older
        firmware kept it (``setting/{older}``)."""

        def form(path: str) -> Callable[[], Awaitable[Any]]:
            async def call() -> Any:
                return await self._request(
                    "GET",
                    f"/sites/{site_id}/setting/{path}",
                    cache_ttl=self.config.cache_ttl_config,
                )

            return call

        data: dict[str, Any] = await self._read_first_supported(
            [(f"firewall_{key}", form(home)), (f"firewall_{key}_older", form(older))],
            f"the {key.replace('_', ' ')} setting",
        )
        return data

    async def _firewall_now(
        self, site_id: str, key: str, home: str, what: str
    ) -> dict[str, Any] | None:
        """A firewall setting read fresh at its 6.3 home before a write. None only when
        this firmware answers -1600 there, so the write goes to the older path; any other
        answer stops the write, as an HTTP 404 or a refusal says nothing of where the
        setting lives."""
        try:
            data = await self._request("GET", f"/sites/{site_id}/setting/{home}", cache_ttl=0)
        except OmadaUnsupportedEndpointError as exc:
            if exc.omada_error_code != OMADA_ERROR_UNSUPPORTED_PATH:
                raise
            self._mark_endpoint_unsupported(f"firewall_{key}", exc)
            return None
        if not isinstance(data, dict) or not data:
            raise OmadaApiError(
                f"The controller's {what} setting is not one object. Nothing was sent."
            )
        return data

    async def _setting_read_back(
        self, path: str, sent: dict[str, Any], what: str, if_held: tuple[str, ...] = ()
    ) -> None:
        """Read a setting again after a write: every key sent must hold what was sent (a
        list of plain values in any order); a key in ``if_held`` only where the setting
        read back holds it. A key not kept is named, never its value."""

        def same(held: Any, value: Any) -> bool:
            if (
                isinstance(held, list)
                and isinstance(value, list)
                and not any(isinstance(v, (dict, list)) for v in [*held, *value])
            ):
                return sorted(held, key=repr) == sorted(value, key=repr)
            return bool(held == value)

        after = await self._request("GET", path, cache_ttl=0)
        unkept = sorted(
            key
            for key, value in sent.items()
            if not isinstance(after, dict)
            or (key in after and not same(after[key], value))
            or (key not in after and key not in if_held)
        )
        if unkept:
            raise OmadaApiError(
                f"The controller answered the {what} change but did not keep: {', '.join(unkept)}"
            )

    async def get_upnp_config(self, site_id: str) -> dict[str, Any]:
        """UPnP: 6.3 at ``setting/upnp`` ({enable, wanPortIds, networkIds, resource});
        older controllers at ``setting/transmission/upnp``."""
        return await self._firewall_setting(site_id, "upnp", "upnp", "transmission/upnp")

    async def update_upnp_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Toggle UPnP. 6.3 takes ``setting/upnp`` by PUT of {enable, wanPortIds,
        networkIds} (``enabled`` is taken for ``enable``); turning it on names the WAN
        ports and networks and needs an adopted gateway (-33001 without one). The setting
        is read fresh first and the change read back. A firmware that answers -1600 there
        gets the caller's body at ``setting/transmission/upnp`` (``config``: ``enabled``,
        ``wanInterface``)."""
        now = await self._firewall_now(site_id, "upnp", "upnp", "UPnP")
        if now is None:
            return await self._write_older_form(
                "firewall_upnp_older",
                "PUT",
                f"/sites/{site_id}/setting/transmission/upnp",
                config,
                "UPnP",
            )
        form = _firewall_form(config, {"enabled": "enable"}, "UPnP setting")
        other = sorted(set(form) - {"enable", "wanPortIds", "networkIds"})
        if other:
            raise OmadaApiError(
                "UPnP on this controller takes only enable, wanPortIds and networkIds; it "
                f"named {', '.join(other)}. Nothing was sent."
            )
        if "enable" in form and not isinstance(form["enable"], bool):
            raise OmadaApiError("UPnP's enable is true or false. Nothing was sent.")
        for key in ("wanPortIds", "networkIds"):
            if key in form and not (
                isinstance(form[key], list) and all(isinstance(v, str) and v for v in form[key])
            ):
                raise OmadaApiError(f"UPnP's {key} is a list of ids. Nothing was sent.")
        body = {k: now[k] for k in ("enable", "wanPortIds", "networkIds") if k in now} | form
        if not isinstance(body.get("enable"), bool):
            raise OmadaApiError("The controller's UPnP setting holds no switch. Nothing was sent.")
        if body["enable"] and not (body.get("wanPortIds") and body.get("networkIds")):
            raise OmadaApiError(
                "UPnP turned on names its wanPortIds and networkIds. Nothing was sent."
            )
        named = sorted({"wanPortIds", "networkIds"} & set(form))
        if not body["enable"] and named:
            raise OmadaApiError(
                f"UPnP left off keeps no {' or '.join(named)}; 6.3 drops them. Nothing was sent."
            )
        path = f"/sites/{site_id}/setting/upnp"
        result = await self._request("PUT", path, json_data=body)
        self._invalidate_on_write()
        # 6.3 reads no ports or networks back while UPnP is off.
        await self._setting_read_back(
            path, body, "UPnP setting", if_held=("wanPortIds", "networkIds")
        )
        return result if isinstance(result, dict) else {}

    async def list_upnp_mappings(self, site_id: str) -> list[dict[str, Any]]:
        """Inspect dynamic UPnP mappings created by clients."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/upnpMappings",
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def delete_upnp_mapping(self, site_id: str, mapping_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/insight/upnpMappings/{mapping_id}",
        )
        self._invalidate_on_write()
        return result

    # ── Attack defense (gateway DDoS protection) ────────────────────────────

    async def get_attack_defense_config(self, site_id: str) -> dict[str, Any]:
        """Attack defense: 6.3 at ``setting/firewall/attackdefense`` (lower-case d);
        older controllers at ``setting/firewall/attackDefense``."""
        return await self._firewall_setting(
            site_id, "attack_defense", "firewall/attackdefense", "firewall/attackDefense"
        )

    async def update_attack_defense_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Configure attack defenses. 6.3 keeps them at ``setting/firewall/attackdefense``
        and takes them only whole by PUT (one key alone answers -1001, PATCH -1600): the
        change, in the row's own names and types, is merged onto a fresh read and every
        settable key read back. A firmware that answers -1600 there gets the caller's body
        at ``setting/firewall/attackDefense`` (``config``: per-attack toggles for
        ``synFlood``, ``udpFlood``, ``icmpFlood``, ``smurf``, ``pingOfDeath``,
        ``teardrop``, ``land``, ``winNuke``, ``portScan``, ``ipSpoof``)."""
        now = await self._firewall_now(
            site_id, "attack_defense", "firewall/attackdefense", "attack defense"
        )
        if now is None:
            return await self._write_older_form(
                "firewall_attack_defense_older",
                "PUT",
                f"/sites/{site_id}/setting/firewall/attackDefense",
                config,
                "attack defense",
            )
        settable = {
            key
            for key in now
            if key not in _ATTACK_DEFENSE_READ_ONLY
            and not key.startswith(_ATTACK_DEFENSE_READ_ONLY_PREFIXES)
        }
        form = _firewall_form(config, {}, "attack defense setting")
        other = sorted(set(form) - settable)
        if other:
            raise OmadaApiError(
                f"The attack defense setting on this controller has no {', '.join(other)} "
                "that FreeSDN can change. Nothing was sent."
            )
        wrong = sorted(key for key in form if type(form[key]) is not type(now[key]))
        if wrong:
            raise OmadaApiError(
                f"The attack defense setting's {', '.join(wrong)} takes "
                + ", ".join(type(now[key]).__name__ for key in wrong)
                + ". Nothing was sent."
            )
        body = now | form
        path = f"/sites/{site_id}/setting/firewall/attackdefense"
        result = await self._request("PUT", path, json_data=body)
        self._invalidate_on_write()
        await self._setting_read_back(
            path, {k: v for k, v in body.items() if k in settable}, "attack defense setting"
        )
        return result if isinstance(result, dict) else {}

    # ── ALG (Application Layer Gateway helpers) ─────────────────────────────

    async def get_alg_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/transmission/alg",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_alg_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Toggle NAT helpers. 6.x takes its five switches (``_ALG_SWITCHES``) only
        whole, by PUT: the change is merged onto a fresh read and all five read back
        (``ipsec`` is taken for ``ipSec``). A controller whose setting holds the older
        per-protocol switches instead (``sip``, ``h323``, ``ftp``, ``pptp``, ``ipsec``,
        ``l2tp``) gets the caller's body as before; anything else stops the write."""
        path = f"/sites/{site_id}/setting/transmission/alg"
        now = await self._request("GET", path, cache_ttl=0)
        if not (isinstance(now, dict) and all(isinstance(now.get(k), bool) for k in _ALG_SWITCHES)):
            older_keys = {"sip", "h323", "ftp", "pptp", "ipsec", "l2tp"}
            if not (
                isinstance(now, dict)
                and {"ipsec", "l2tp"} & set(now)
                and all(isinstance(now[k], bool) for k in older_keys & set(now))
            ):
                raise OmadaApiError(
                    "The controller's ALG setting holds neither the five switches of 6.x nor "
                    "the older per-protocol ones. Nothing was sent."
                )
            older: dict[str, Any] = await self._request("PUT", path, json_data=config)
            self._invalidate_on_write()
            return older
        form = _firewall_form(config, _ALG_ALIASES, "ALG setting")
        other = sorted(set(form) - set(_ALG_SWITCHES))
        if other:
            raise OmadaApiError(
                f"The ALG setting on this controller takes only {', '.join(_ALG_SWITCHES)}; "
                f"it named {', '.join(other)}. Nothing was sent."
            )
        wrong = sorted(key for key, value in form.items() if not isinstance(value, bool))
        if wrong:
            raise OmadaApiError(
                f"The ALG switches are true or false; {', '.join(wrong)} is not. Nothing was sent."
            )
        body = {k: now[k] for k in _ALG_SWITCHES} | form
        result = await self._request("PUT", path, json_data=body)
        self._invalidate_on_write()
        await self._setting_read_back(path, body, "ALG setting")
        return result if isinstance(result, dict) else {}

    # ── IDS / IPS (intrusion detection / prevention) ────────────────────────

    async def get_ids_ips_config(self, site_id: str) -> dict[str, Any]:
        """IDS/IPS: 6.3 at ``setting/ips`` ({enable, lowCategories, mediumCategories,
        highCategories, allCategories}); older controllers at
        ``setting/firewall/idsIps``."""
        return await self._firewall_setting(site_id, "ids_ips", "ips", "firewall/idsIps")

    async def update_ids_ips_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Configure IDS/IPS. 6.3 keeps it at ``setting/ips`` and takes it whole by
        PATCH (``_IPS_KEYS``): the change is merged onto a fresh read and all of it read
        back, as 6.3 answers success for a category change on a site without a gateway
        and keeps nothing. A firmware that answers -1600 there gets the caller's body at
        ``setting/firewall/idsIps`` (``config``: ``mode`` (off|detect|prevent),
        ``severityThreshold``, ``categories``)."""
        now = await self._firewall_now(site_id, "ids_ips", "ips", "IDS/IPS")
        if now is None:
            return await self._write_older_form(
                "firewall_ids_ips_older",
                "PUT",
                f"/sites/{site_id}/setting/firewall/idsIps",
                config,
                "IDS/IPS",
            )
        form = _firewall_form(config, {"enabled": "enable"}, "IDS/IPS setting")
        other = sorted(set(form) - set(_IPS_KEYS))
        if other:
            raise OmadaApiError(
                f"IDS/IPS on this controller takes only {', '.join(_IPS_KEYS)}; it named "
                f"{', '.join(other)}. Nothing was sent."
            )
        if "enable" in form and not isinstance(form["enable"], bool):
            raise OmadaApiError("IDS/IPS's enable is true or false. Nothing was sent.")
        for key in _IPS_KEYS[1:]:
            if key in form and not (
                isinstance(form[key], list) and all(type(v) is int for v in form[key])
            ):
                raise OmadaApiError(
                    f"IDS/IPS's {key} is a list of category numbers. Nothing was sent."
                )
        missing = [key for key in _IPS_KEYS if key not in now]
        if missing:
            raise OmadaApiError(
                f"The controller's IDS/IPS setting holds no {', '.join(missing)}, which 6.3 "
                "takes whole. Nothing was sent."
            )
        body = {k: now[k] for k in _IPS_KEYS if k in now} | form
        path = f"/sites/{site_id}/setting/ips"
        result = await self._request("PATCH", path, json_data=body)
        self._invalidate_on_write()
        await self._setting_read_back(path, body, "IDS/IPS setting")
        return result if isinstance(result, dict) else {}

    async def update_ids_ips_signatures(self, site_id: str) -> dict[str, Any]:
        """Trigger an on-demand signature DB refresh from the cloud."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/idsIps/updateDb",
        )

    async def get_ids_ips_events(self, site_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        """Recent IDS/IPS detections."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/idsIps/events",
            params={"limit": limit},
        )
        return data if isinstance(data, list) else data.get("data", [])

    # =========================================================================
    # MILESTONE D — WiFi advanced
    # =========================================================================
    # The basic SSID CRUD already in this client doesn't expose the knobs
    # WiFi engineers actually tune: band steering, fast roaming (802.11r/k/v),
    # WPA3 modes, MU-MIMO, beacon/DTIM, RSSI thresholds, multicast handling,
    # mesh tuning, and per-SSID MAC filters.
    #
    # Most settings live in two scopes:
    #   - WLAN GROUP-level (radio defaults, band steering, fast roaming)
    #     PATCH /sites/{siteId}/setting/wlans/{wlanId}
    #   - SSID-level (security mode, encryption, schedule, MAC filter)
    #     PATCH /sites/{siteId}/setting/wlans/{wlanId}/ssids/{ssidId}
    #
    # The methods below are explicit thin wrappers so callers do not have to
    # juggle the schema themselves. They forward whatever fields the caller
    # supplies — the controller validates the rest.

    # ── WLAN group advanced ─────────────────────────────────────────────────

    async def update_wlan_group_advanced(
        self, site_id: str, wlan_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Update WLAN-group-level advanced settings.

        Supported fields:
          ``bandSteering``         (true|false)
          ``bandSteeringStrategy`` (preferGhz5|forceGhz5|balanced)
          ``airtimeFairness``      (true|false)
          ``loadBalance``          (true|false)
          ``loadBalanceClientLimit`` (int)
          ``minRssiAssociate``     (dBm threshold for association)
          ``minRssiKick``          (dBm threshold for client kick)
          ``broadcastFiltering``   (true|false — drops unknown broadcast)
          ``multicastFiltering``   (true|false)
          ``mesh``                 (true|false)
          ``meshAutoFailover``     (true|false)

        6.3 takes this object only whole: a PATCH replaces it, so a field left out goes
        back to its default, and a partial SSID PATCH is refused (-1001, lab 6.3.0.111,
        2026-12-15). The change is merged onto the object read fresh and read back; a
        value not kept is a failure, never a change made (tracked Omada follow-up).
        """
        path = f"/sites/{site_id}/setting/wlans/{wlan_id}"
        result: dict[str, Any] = await self._write_settings_whole(
            "WLAN group",
            await self._request("GET", path, cache_ttl=0),
            dict(config),
            send=lambda body: self._request("PATCH", path, json_data=body),
            read_back=lambda: self._request("GET", path, cache_ttl=0),
        )
        return result

    async def get_wlan_group_advanced(self, site_id: str, wlan_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wlans/{wlan_id}",
            cache_ttl=self.config.cache_ttl_config,
        )

    # ── SSID advanced ───────────────────────────────────────────────────────

    async def update_ssid_advanced(
        self,
        site_id: str,
        wlan_id: str,
        ssid_id: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        """Update SSID-level advanced settings.

        Notable fields:
          ``securityMode``       (none|wpa-personal|wpa-enterprise|wpa3-personal|
                                  wpa3-enterprise|wpa2wpa3-personal|owe)
          ``wpaVersion``         (wpa|wpa2|wpa2wpa3|wpa3)
          ``wpaCipher``          (auto|tkip|aes|tkipAes)
          ``encryption``         (encryption mode for WPA-Enterprise)
          ``ssidBroadcast``      (false to hide SSID)
          ``apIsolation``        (true|false — block client-to-client)
          ``guestPolicy``        (true|false — apply guest network policy)
          ``rateLimitProfileId`` (per-SSID rate cap; from list_rate_limit_profiles)
          ``vlanId``             (tag VLAN for SSID traffic)
          ``vlanEnabled``        (true|false)
          ``scheduleId``         (time-range profile)
          ``ssid80211r``         (true|false — Fast BSS Transition)
          ``ssid80211k``         (true|false — neighbor reports)
          ``ssid80211v``         (true|false — BSS transition mgmt)
          ``ssid80211w``         (disabled|optional|required — PMF)
          ``muMimo``             (true|false)
          ``ofdma``              (true|false — Wi-Fi 6)
          ``twtSupport``         (true|false — Target Wake Time, Wi-Fi 6)
          ``beaconInterval``     (ms, 25-2000)
          ``dtim24g`` ``dtim5g`` ``dtim6g``  (1-15)
          ``minDataRate24g``     (Mbps; 0 disables; raise to drop legacy)
          ``minDataRate5g``      (Mbps)
          ``radiusProfileId``    (for WPA-Enterprise)
          ``ppskProfileId``      (for per-user PSK)
          ``portalEnabled``      (route via captive portal)
          ``walledGardenIds``    (list of allowed domain group IDs pre-auth)

        6.3 takes this object only whole: a PATCH replaces it, so a field left out goes
        back to its default, and a partial SSID PATCH is refused (-1001, lab 6.3.0.111,
        2026-12-15). The change is merged onto the object read fresh and read back; a
        value not kept is a failure, never a change made (tracked Omada follow-up).
        """
        path = f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids/{ssid_id}"
        stored = await self._ssid_row(site_id, wlan_id, ssid_id)
        result: dict[str, Any] = await self._write_settings_whole(
            "SSID",
            stored,
            _ssid_vlan_change(stored, dict(config)),
            send=lambda body: self._request("PATCH", path, json_data=body),
            read_back=lambda: self._ssid_row(site_id, wlan_id, ssid_id),
        )
        return result

    async def get_ssid_advanced(self, site_id: str, wlan_id: str, ssid_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids/{ssid_id}",
            cache_ttl=self.config.cache_ttl_config,
        )

    # ── Per-SSID MAC filter (whitelist / blacklist) ─────────────────────────

    async def get_ssid_mac_filter(self, site_id: str, wlan_id: str, ssid_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids/{ssid_id}/macFilter",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_ssid_mac_filter(
        self,
        site_id: str,
        wlan_id: str,
        ssid_id: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        """Update SSID MAC filter.

        ``config``: ``mode`` (disabled|whitelist|blacklist),
        ``macGroupId`` (from list_mac_groups), ``macList`` (inline MACs).

        6.3 takes this object only whole: a PATCH replaces it, so a field left out goes
        back to its default, and a partial SSID PATCH is refused (-1001, lab 6.3.0.111,
        2026-12-15). The change is merged onto the object read fresh and read back; a
        value not kept is a failure, never a change made (tracked Omada follow-up).
        """
        path = f"/sites/{site_id}/setting/wlans/{wlan_id}/ssids/{ssid_id}/macFilter"
        result: dict[str, Any] = await self._write_settings_whole(
            "SSID MAC filter",
            await self._request("GET", path, cache_ttl=0),
            dict(config),
            send=lambda body: self._request("PATCH", path, json_data=body),
            read_back=lambda: self._request("GET", path, cache_ttl=0),
        )
        return result

    # ── Surveillance VLAN (auto-tag camera OUIs) ────────────────────────────

    async def get_surveillance_vlan_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/surveillanceVlan",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_surveillance_vlan_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``vlanId``, ``ouiProfileIds``,
        ``priority`` (802.1p)."""
        return await self._write_whole(
            "surveillance VLAN settings",
            "PUT",
            f"/sites/{site_id}/setting/surveillanceVlan",
            config,
        )

    # ── Walled garden (captive-portal pre-auth domain whitelist) ────────────

    async def list_walled_garden_entries(
        self, site_id: str, portal_id: str
    ) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/portal/{portal_id}/walledGarden",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_walled_garden_entry(
        self, site_id: str, portal_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``type`` (domain|ip|domainGroup|ipGroup),
        ``value``, ``description``."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/portal/{portal_id}/walledGarden",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_walled_garden_entry(
        self,
        site_id: str,
        portal_id: str,
        entry_id: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        return await self._write_whole(
            "walled garden entry",
            "PATCH",
            f"/sites/{site_id}/setting/portal/{portal_id}/walledGarden",
            config,
            row_id=entry_id,
        )

    async def delete_walled_garden_entry(
        self, site_id: str, portal_id: str, entry_id: str
    ) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/portal/{portal_id}/walledGarden/{entry_id}",
        )
        self._invalidate_on_write()
        return result

    # ── Voucher templates (printable splash branding) ───────────────────────

    async def list_voucher_templates(self, site_id: str, portal_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/portal/{portal_id}/voucher/templates",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_voucher_template(
        self, site_id: str, portal_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``name``, ``logoUrl``, ``headerColor``, ``footerText``,
        ``vouchersPerPage``, ``paperSize``."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/portal/{portal_id}/voucher/templates",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_voucher_template(
        self,
        site_id: str,
        portal_id: str,
        template_id: str,
        config: dict[str, Any],
    ) -> dict[str, Any]:
        return await self._write_whole(
            "voucher template",
            "PATCH",
            f"/sites/{site_id}/setting/portal/{portal_id}/voucher/templates",
            config,
            row_id=template_id,
        )

    async def delete_voucher_template(
        self, site_id: str, portal_id: str, template_id: str
    ) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/portal/{portal_id}/voucher/templates/{template_id}",
        )
        self._invalidate_on_write()
        return result

    # ── Wi-Fi 6E / 6 GHz radio band ─────────────────────────────────────────

    async def update_radio_6ghz(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """:meth:`update_ap_radio` of the 6 GHz radio (it has no address of its own)."""
        return await self.update_ap_radio(site_id, mac, "6g", config)

    # ── AP locate (blink LED for field tech) ────────────────────────────────

    async def locate_ap(
        self, site_id: str, mac: str, *, duration_seconds: int = 60
    ) -> dict[str, Any]:
        """:meth:`locate_device`; the controller takes no duration. A device that the site
        does not list is refused before anything is sent: the controller answers for it that
        it failed to adopt the device, under an error number of its own, and the change was
        kept as one that may have been made (E1729)."""
        counted: list[int] = []
        rows = await self.get_devices(site_id, fresh=True, counted=counted)
        listed = {_omada_mac(str(row.get("mac") or "")) for row in rows}
        if len(rows) >= max(counted, default=0) and _omada_mac(mac) not in listed:
            raise OmadaNotFoundError(f"Device {mac} not found", adapter_id="omada")
        return await self.locate_device(site_id, mac)

    # =========================================================================
    # MILESTONE E — Firmware management
    # =========================================================================
    # The existing client has reboot_device but cannot upgrade firmware. These
    # methods cover per-device upgrade, fleet-wide auto-upgrade schedules, and
    # available-version queries. Operators need this to patch CVEs without
    # dropping into the Omada UI.

    async def get_device_firmware_info(self, site_id: str, mac: str) -> dict[str, Any]:
        """Current firmware + available upgrade for a device.

        Response includes: ``currentVersion``, ``upgradeAvailable``,
        ``latestVersion``, ``releaseNotes``, ``checksum``.
        """
        return await self._request(
            "GET",
            f"/sites/{site_id}/devices/{mac}/firmware",
        )

    async def upgrade_device_firmware(
        self, site_id: str, mac: str, *, version: str | None = None
    ) -> dict[str, Any]:
        """Trigger an immediate firmware upgrade on a device.

        Pass ``version=None`` to pull the latest. Pass an explicit version
        string when staying on a specific train. Operation is async on the
        controller; poll ``get_device_firmware_info`` for completion.
        """
        body: dict[str, Any] = {}
        if version is not None:
            body["version"] = version
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/{mac}/upgrade",
            json_data=body,
        )

    async def upgrade_devices_firmware_batch(
        self, site_id: str, macs: list[str], *, version: str | None = None
    ) -> dict[str, Any]:
        """Upgrade multiple devices in one call. Controller queues them
        internally and reports progress via the events stream."""
        body: dict[str, Any] = {"macList": macs}
        if version is not None:
            body["version"] = version
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/batch/upgrade",
            json_data=body,
        )

    async def get_available_firmware(
        self, site_id: str, model: str | None = None
    ) -> list[dict[str, Any]]:
        """List firmware images available for adopted devices on this site.

        ``model`` filters to a specific hardware model (e.g. ``EAP670``).
        """
        params = {"model": model} if model else None
        data = await self._request(
            "GET",
            f"/sites/{site_id}/firmware/available",
            params=params,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def list_firmware_upgrade_schedules(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/firmwareUpgradeSchedule",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_firmware_upgrade_schedule(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Create an auto-upgrade schedule.

        ``config``: ``name``, ``deviceModels`` (list, or ``["all"]``),
        ``deviceMacs`` (list, optional explicit set), ``cron`` or
        ``recurrence`` (``daily|weekly|monthly``), ``timeOfDay``, ``timezone``,
        ``stableOnly`` (true|false), ``maintenanceWindowMinutes``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/firmwareUpgradeSchedule",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_firmware_upgrade_schedule(
        self, site_id: str, schedule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "firmware upgrade schedule",
            "PATCH",
            f"/sites/{site_id}/setting/firmwareUpgradeSchedule",
            config,
            row_id=schedule_id,
        )

    async def delete_firmware_upgrade_schedule(
        self, site_id: str, schedule_id: str
    ) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/firmwareUpgradeSchedule/{schedule_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_firmware_upgrade_history(
        self, site_id: str, *, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Recent firmware upgrade attempts (success/fail/in-progress)."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/firmwareUpgradeHistory",
            params={"limit": limit},
        )
        return data if isinstance(data, list) else data.get("data", [])

    # =========================================================================
    # MILESTONE F — Insights / Analytics
    # =========================================================================
    # The dashboard widgets shipped in v2.6.0 need richer feed data. Today we
    # only have channel utilization and a basic events feed. These add per-app
    # traffic stats, top talkers, historical session data, and RF heatmap.

    async def get_app_traffic_stats(
        self,
        site_id: str,
        *,
        period: str = "1h",
        top_n: int = 10,
    ) -> list[dict[str, Any]]:
        """Per-application bytes sent/received for the most recent ``period``.

        ``period``: ``1h|24h|7d|30d``. Returns top ``top_n`` by volume.
        """
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/appStat",
            params={"period": period, "topN": top_n},
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_app_traffic_history(
        self,
        site_id: str,
        app_id: str,
        *,
        granularity: str = "hour",
        period: str = "24h",
    ) -> list[dict[str, Any]]:
        """Time-series data for a specific app over ``period``."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/appStat/history",
            params={
                "appId": app_id,
                "granularity": granularity,
                "period": period,
            },
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_top_talkers(
        self,
        site_id: str,
        *,
        period: str = "1h",
        top_n: int = 10,
        kind: str = "client",
    ) -> list[dict[str, Any]]:
        """Top-N traffic generators.

        ``kind``: ``client`` (per device) | ``ssid`` | ``ap``.
        """
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/{kind}Stat",
            params={"period": period, "topN": top_n, "sort": "trafficDesc"},
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_past_connections(
        self,
        site_id: str,
        *,
        client_mac: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Historical client connections (associate/disconnect events)."""
        params: dict[str, Any] = {"limit": limit}
        if client_mac is not None:
            params["clientMac"] = client_mac
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/pastConn",
            params=params,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_rf_heatmap(self, site_id: str) -> dict[str, Any]:
        """RF coverage map for the site (per-AP RSSI grid)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/insight/rfHeatmap",
        )

    async def get_wifi_survey(self, site_id: str, mac: str) -> list[dict[str, Any]]:
        """On-demand survey of nearby BSSIDs/channels from one AP."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/wifiSurvey/{mac}",
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_anomalies(self, site_id: str, *, period: str = "24h") -> list[dict[str, Any]]:
        """Omada v6 AI-flagged anomalies (traffic spikes, RF interference,
        connect failures clustered above baseline)."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/anomaly",
            params={"period": period},
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_ai_suggestions(self, site_id: str) -> list[dict[str, Any]]:
        """Controller-generated optimisation suggestions (channel changes,
        radio power tweaks, security warnings)."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/aiSuggestions",
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_mesh_topology_tree(self, site_id: str) -> dict[str, Any]:
        """Logical mesh tree: root APs + child uplinks. Distinct from the
        L2 network topology already exposed via ``get_devices_with_topology``."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/insight/meshTopology",
        )

    async def get_cable_diag_history(
        self, site_id: str, mac: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Past cable test results for a switch (vs. live ``run_cable_test``)."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/cableDiagHistory/{mac}",
            params={"limit": limit},
        )
        return data if isinstance(data, list) else data.get("data", [])

    # =========================================================================
    # CROSS-CUTTING — Switch features
    # =========================================================================
    # Filling out switch-side gaps: voice VLAN, DHCP relay, storm control,
    # jumbo frames, ARP inspection, port-based 802.1X (per-port, distinct
    # from the existing site-level dot1x), MAC-based auth.

    # ── Voice VLAN (auto-tag IP phones via OUI) ─────────────────────────────

    async def get_voice_vlan_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/voiceVlan",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_voice_vlan_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``vlanId``, ``priority`` (0-7),
        ``ouiProfileIds`` (from list_oui_profiles)."""
        return await self._write_whole(
            "voice VLAN settings", "PUT", f"/sites/{site_id}/setting/voiceVlan", config
        )

    # ── DHCP Relay (forward DHCP to upstream server) ────────────────────────

    async def get_dhcp_relay_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/dhcpRelay",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_dhcp_relay_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``servers`` (list of upstream IPs),
        ``circuitId``, ``insertOption82``."""
        return await self._write_whole(
            "DHCP relay settings", "PUT", f"/sites/{site_id}/setting/dhcpRelay", config
        )

    # ── Storm control (per-switch) ──────────────────────────────────────────

    async def get_switch_storm_control(self, site_id: str, mac: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/switch/{mac}/stormControl",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_switch_storm_control(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Per-port storm control thresholds. ``config``: ``ports`` (list of
        ``{portId, broadcastPps, multicastPps, unknownUnicastPps, action}``)."""
        return await self._write_whole(
            "storm control settings",
            "PUT",
            f"/sites/{site_id}/setting/switch/{mac}/stormControl",
            config,
        )

    # ── Jumbo frames ────────────────────────────────────────────────────────

    async def get_switch_jumbo_frame(self, site_id: str, mac: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/switch/{mac}/jumboFrame",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_switch_jumbo_frame(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``mtu`` (e.g. 9216)."""
        return await self._write_whole(
            "jumbo frame settings",
            "PUT",
            f"/sites/{site_id}/setting/switch/{mac}/jumboFrame",
            config,
        )

    # ── ARP inspection (DAI) ────────────────────────────────────────────────

    async def get_switch_arp_inspection(self, site_id: str, mac: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/switch/{mac}/arpInspection",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_switch_arp_inspection(
        self, site_id: str, mac: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``trustedPorts`` (list), ``rateLimitPps``,
        ``logViolations``."""
        return await self._write_whole(
            "ARP inspection settings",
            "PUT",
            f"/sites/{site_id}/setting/switch/{mac}/arpInspection",
            config,
        )

    # ── Port-based 802.1X (per-port, vs site-level) ────────────────────────

    async def get_port_dot1x_config(self, site_id: str, mac: str, port_id: int) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/switch/{mac}/ports/{port_id}/dot1x",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_port_dot1x_config(
        self, site_id: str, mac: str, port_id: int, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``mode`` (single|multi|both),
        ``radiusProfileId``, ``guestVlanId``, ``authVlanId``, ``failVlanId``,
        ``reauthIntervalSec``, ``maxReauthAttempts``."""
        return await self._write_whole(
            "port 802.1X settings",
            "PUT",
            f"/sites/{site_id}/setting/switch/{mac}/ports/{port_id}/dot1x",
            config,
        )

    # ── MAC-based authentication ────────────────────────────────────────────

    async def get_port_mac_auth_config(
        self, site_id: str, mac: str, port_id: int
    ) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/switch/{mac}/ports/{port_id}/macAuth",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_port_mac_auth_config(
        self, site_id: str, mac: str, port_id: int, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``enabled``, ``radiusProfileId``, ``passwordFormat``
        (mac|custom), ``customPassword``, ``reauthIntervalSec``."""
        return await self._write_whole(
            "port MAC authentication settings",
            "PUT",
            f"/sites/{site_id}/setting/switch/{mac}/ports/{port_id}/macAuth",
            config,
        )

    # =========================================================================
    # CROSS-CUTTING — Routing + Bandwidth
    # =========================================================================

    # ── Policy-based routing (the closest Omada gets to SD-WAN) ─────────────

    async def list_policy_routes(self, site_id: str) -> list[dict[str, Any]]:
        """Policy routes: 6.3's paged list, else the older path."""
        return await self._profile_rows(site_id, "policy_route")

    async def create_policy_route(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """6.3's form (``_POLICY_ROUTE_KEYS``) at ``transmission/policyRoutings``, found
        by its name and read back; it goes last. The caller's body at the older path on a
        firmware without it."""
        if await self._rows_before_create(site_id, "policy_route") is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_policy_route_older",
                "POST",
                f"/sites/{site_id}/setting/transmission/policyRouting",
                config,
                "policy routes",
            )
            return older
        _refuse_other_policy_route_keys(config)
        body = _policy_route_whole(config)
        made = await self._request(
            "POST", f"/sites/{site_id}/setting/transmission/policyRoutings", json_data=body
        )
        self._invalidate_on_write()
        route_id = await self._made_profile_id(
            site_id, "policy_route", made, body["name"], "policy route"
        )
        row = await self._profile_now(site_id, "policy_route", route_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                f"The controller made policy route {route_id} but did not keep: {', '.join(unkept)}"
            )
        return {"id": route_id}

    async def update_policy_route(
        self, site_id: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """6.3 takes a route only whole, by PUT at ``policyRoutings/{id}`` (a PATCH
        answers -1600, a partial PUT -1001): the change is merged onto the route read
        fresh and read back."""
        rows = await self._group_rows_now(site_id, "policy_route")
        if rows is None:
            older: dict[str, Any] = await self._write_older_form(
                "profile_policy_route_older",
                "PATCH",
                f"/sites/{site_id}/setting/transmission/policyRouting/{rule_id}",
                config,
                "policy routes",
            )
            return older
        _refuse_other_policy_route_keys(config)
        found = [row for row in rows if str(row.get("id")) == str(rule_id)]
        if not found:
            raise OmadaNotFoundError(f"Policy route {rule_id} not found", adapter_id="omada")
        merged = {key: found[0][key] for key in _POLICY_ROUTE_KEYS if found[0].get(key) is not None}
        merged.update(config)
        body = _policy_route_whole(merged)
        result = await self._request(
            "PUT",
            f"/sites/{site_id}/setting/transmission/policyRoutings/{rule_id}",
            json_data=body,
        )
        self._invalidate_on_write()
        row = await self._profile_now(site_id, "policy_route", rule_id)
        unkept = sorted(k for k, v in body.items() if row.get(k) != v)
        if unkept:
            raise OmadaApiError(
                "The controller answered the policy route write but did not keep: "
                f"{', '.join(unkept)}"
            )
        return result if isinstance(result, dict) else {}

    async def delete_policy_route(self, site_id: str, rule_id: str) -> dict[str, Any]:
        on_6_3 = await self._holds_to_delete(site_id, "policy_route", rule_id, "policy route")
        if not on_6_3:
            path = f"/sites/{site_id}/setting/transmission/policyRouting/{rule_id}"
        else:
            path = f"/sites/{site_id}/setting/transmission/policyRoutings/{rule_id}"
        result: dict[str, Any] = await self._request("DELETE", path)
        self._invalidate_on_write()
        if on_6_3:
            await self._confirm_gone(site_id, "policy_route", rule_id, "policy route")
        return result

    # ── OSPF ────────────────────────────────────────────────────────────────

    async def get_ospf_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/routing/ospf",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_ospf_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``enabled``, ``routerId``, ``areas`` (list of
        ``{areaId, type, networks, authMode, authKey}``), ``redistribute``."""
        return await self._write_whole(
            "OSPF settings", "PUT", f"/sites/{site_id}/setting/routing/ospf", config
        )

    async def get_ospf_neighbors(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/routing/ospf/neighbors",
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ── RIP ─────────────────────────────────────────────────────────────────

    async def get_rip_config(self, site_id: str) -> dict[str, Any]:
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/routing/rip",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_rip_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``enabled``, ``version`` (1|2), ``networks``,
        ``authMode``, ``redistribute``."""
        return await self._write_whole(
            "RIP settings", "PUT", f"/sites/{site_id}/setting/routing/rip", config
        )

    # ── Bandwidth control (per-IP / per-VLAN gateway rate caps) ─────────────

    async def list_bandwidth_control_rules(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/transmission/bandwidthControl",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_bandwidth_control_rule(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Create a bandwidth control rule.

        ``config``: ``name``, ``targetType`` (ip|ipGroup|vlan|all),
        ``targetId``, ``downKbps``, ``upKbps``, ``priority``, ``enabled``.
        """
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/transmission/bandwidthControl",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_bandwidth_control_rule(
        self, site_id: str, rule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/transmission/bandwidthControl/{rule_id}",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def delete_bandwidth_control_rule(self, site_id: str, rule_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/transmission/bandwidthControl/{rule_id}",
        )
        self._invalidate_on_write()
        return result

    # ── DHCP options (43, 60, 82, 138, custom) ──────────────────────────────

    async def update_network_dhcp_options(
        self, site_id: str, network_id: str, options: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Set DHCP options on a LAN/VLAN.

        ``options``: list of ``{code, type, value}``. Common:
          - 43 (vendor-specific, e.g. AP zero-touch URLs)
          - 60 (vendor class identifier)
          - 66 (TFTP server)
          - 138 (CAPWAP AP controller)
          - 150 (TFTP servers, VoIP)
        """
        result = await self._request(
            "PATCH",
            f"/sites/{site_id}/setting/lan/{network_id}",
            json_data={"dhcpOptions": options},
        )
        self._invalidate_on_write()
        return result

    # =========================================================================
    # MILESTONE G — Open API client (OAuth2 /openapi/v1/...)
    # =========================================================================
    # Omada v5.12+ exposes an OFFICIAL, documented API at /openapi/v1/...
    # secured by OAuth2 client-credentials. The current client uses the
    # reverse-engineered v2 web-UI API which can break across controller
    # upgrades. The Open API is stable and forward-compatible.
    #
    # Strategy: Open API is layered ALONGSIDE the v2 client — not a
    # replacement. Each Open API call uses its own token/refresh flow. We
    # gate routes behind a feature-flag so production callers can opt in.
    #
    # The full Open API surface mirrors the v2 surface but with different
    # paths. Today we expose just the bootstrap (token + introspect + sites)
    # so the migration path is real but progressive — adapters can move
    # individual methods over as the Open API matures.

    async def open_api_get_token(self, *, client_id: str, client_secret: str) -> dict[str, Any]:
        """Obtain a bearer token via OAuth2 client-credentials.

        The Open API authorize endpoint sits at the controller root, NOT
        under ``/api/v2/...``. Use a one-shot httpx call rather than
        ``self._request`` so we don't re-enter the v2 cookie-auth flow.

        Returns ``{accessToken, refreshToken, expiresInSec, tokenType}``.
        """
        await self._ensure_session()
        if not self._http:
            raise OmadaConnectionError("HTTP client is not initialized")

        url = f"{self.base_url.rstrip('/')}/openapi/authorize/token"
        body = {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        }
        resp = await self._http.post(
            url,
            params={"grant_type": "client_credentials"},
            json=body,
        )
        resp.raise_for_status()
        payload = resp.json()
        # Both wrapped and unwrapped responses occur in the wild.
        return payload.get("result", payload)

    async def open_api_refresh_token(
        self,
        *,
        client_id: str,
        client_secret: str,
        refresh_token: str,
    ) -> dict[str, Any]:
        """Refresh an Open API access token without re-authenticating."""
        await self._ensure_session()
        if not self._http:
            raise OmadaConnectionError("HTTP client is not initialized")

        url = f"{self.base_url.rstrip('/')}/openapi/authorize/token"
        body = {
            "grant_type": "refresh_token",
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
        }
        resp = await self._http.post(url, json=body)
        resp.raise_for_status()
        payload = resp.json()
        return payload.get("result", payload)

    async def open_api_get_sites(
        self, *, access_token: str, page: int = 1, page_size: int = 100
    ) -> list[dict[str, Any]]:
        """List sites via the documented Open API. Useful as a probe to
        confirm the OAuth2 token works before migrating any reads."""
        await self._ensure_session()
        if not self._http:
            raise OmadaConnectionError("HTTP client is not initialized")

        url = f"{self.base_url.rstrip('/')}/openapi/v1/sites"
        resp = await self._http.get(
            url,
            params={"page": page, "pageSize": page_size},
            headers={"Authorization": f"AccessToken={access_token}"},
        )
        resp.raise_for_status()
        payload = resp.json()
        result = payload.get("result", payload)
        if isinstance(result, dict):
            return result.get("data", [])
        return result if isinstance(result, list) else []

    async def open_api_introspect(self, *, access_token: str) -> dict[str, Any]:
        """Inspect a token's scopes + remaining lifetime (debugging aid)."""
        await self._ensure_session()
        if not self._http:
            raise OmadaConnectionError("HTTP client is not initialized")

        url = f"{self.base_url.rstrip('/')}/openapi/authorize/introspect"
        resp = await self._http.post(
            url,
            json={"access_token": access_token},
        )
        resp.raise_for_status()
        payload = resp.json()
        return payload.get("result", payload)

    # =========================================================================
    # ENTERPRISE COMPLETION — covers the remaining Omada surface
    # =========================================================================
    # Methods below fill in the rest of what an enterprise operator
    # would expect: bulk operations, controller/system management,
    # WiFi WIDS-WIPS / mesh detail / regulatory domain, hotspot
    # operator accounts / SMS / free-auth, advanced routing (VRRP /
    # IPv6 / BGP), site time / NTP / notifications, site cloning,
    # reboot schedules, and a final raw-passthrough escape hatch.

    # ─────────────────────────────────────────────────────────────────
    # BULK operations on devices (across an entire site)
    # ─────────────────────────────────────────────────────────────────

    # What became of each device or client: None when the controller took it, else the
    # error that says why not, or that it is not known.

    async def _for_each(
        self, macs: list[str], command: Callable[[str], Awaitable[Any]]
    ) -> dict[str, AdapterError | None]:
        """``command`` for each of ``macs``, one after the other.

        5.15.24.18 and 6.3.0.111 have no batch of these: the ``batch/forget`` and the like
        that they were sent to are the route of one device, or client, with "batch" for its
        MAC, or none at all (E772; the controllers' own route list, and "This device does not
        exist" on the lab one, 2026-12-29)."""
        done: dict[str, AdapterError | None] = {}
        gone: AdapterError | None = None
        for mac in _each_once(macs):
            if gone is not None:
                done[mac] = self._not_sent(gone)
                continue
            try:
                await command(mac)
                done[mac] = None
            except AdapterError as exc:
                done[mac] = exc
                gone = exc if controller_gone(exc) else None
        return done

    async def bulk_adopt_devices(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        """Have the controller adopt many devices at once.

        5.15.24.18 and 6.3.0.111 take that at ``cmd/devices/batchAdopt``, with ``macs`` (their
        class ``BatchAdoptDeviceVO``); neither has the ``batch/adopt`` this was sent to. The
        answer is "Success." at once and names no device: the adoptions run on after it, and
        a device that the controller does not find, or may not adopt, is left out in silence
        (lab 6.3.0.111, 2026-12-29, a MAC it did not know). What became of each goes to its own
        page only, so it is read from the list of the site (E772)."""
        macs = _each_once(macs)
        await self._request(
            "POST",
            f"/sites/{site_id}/cmd/devices/batchAdopt",
            json_data={"macs": [_omada_mac(mac) for mac in macs]},
        )
        self._invalidate_on_write()
        done: dict[str, AdapterError | None] = {
            mac: OmadaUnsettledWriteError(
                "The controller took the request, but its device list could not be read"
            )
            for mac in macs
        }
        for wait in _ADOPTION_READ_WAITS:
            await asyncio.sleep(wait)
            counted: list[int] = []
            try:
                rows = await self.get_devices(site_id, fresh=True, counted=counted)
            except AdapterError as exc:
                if controller_gone(exc):
                    break
                continue
            all_read = len(rows) >= max(counted, default=0)
            listed = {_omada_mac(str(row.get("mac") or "")): row for row in rows}
            done = {
                mac: _why_not_adopted(listed.get(_omada_mac(mac)), all_read=all_read)
                for mac in macs
            }
            if not any(done.values()):
                break
        if done and all(isinstance(why, OmadaRefusedError) for why in done.values()):
            answered_as_refused()
        return done

    async def bulk_forget_devices(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        return await self._for_each(macs, lambda mac: self.forget_device(site_id, mac))

    async def bulk_reboot_devices(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        return await self._for_each(macs, lambda mac: self.reboot_device(site_id, mac))

    async def bulk_move_devices_to_site(
        self,
        site_id: str,
        macs: list[str],
        *,
        target_site_id: str,
    ) -> dict[str, AdapterError | None]:
        """Move devices from this site to the controller's site ``target_site_id``.

        5.15.24.18 and 6.3.0.111 take that for each kind of device, with ``deviceMacs`` and
        ``site`` (their class ``MoveToSiteVO``); neither has the ``batch/moveSite`` this was
        sent to (E1615). They answer before the move is made and name it (``moveSiteId``):
        what became of it is asked for after that, as their own page does. No device hangs
        on the lab controller, so no move was recorded; one that it does not know it
        refused."""
        counted: list[int] = []
        rows = await self.get_devices(site_id, fresh=True, counted=counted)
        unlisted = "The controller does not list it in this site"
        if len(rows) < max(counted, default=0):
            unlisted = "It is not in the part of the controller's list that FreeSDN reads"
        kinds = {
            _omada_mac(str(row.get("mac") or "")): _MOVED_AT.get(str(row.get("type")))
            for row in rows
        }
        moves: dict[str, str | None] = {}

        async def move(mac: str) -> None:
            kind = kinds.get(_omada_mac(mac))
            if kind is None:
                raise OmadaRefusedError(unlisted)
            answer = await self._request(
                "POST",
                f"/sites/{site_id}/cmd/{kind}/move",
                json_data={"deviceMacs": [_omada_mac(mac)], "site": target_site_id},
            )
            moves[mac] = answer.get("moveSiteId")

        done = await self._for_each(macs, move)
        self._invalidate_on_write()
        for mac in moves:
            done[mac] = OmadaUnsettledWriteError(
                "The controller took the request, but does not say yet that it was moved"
            )
        for wait in _ADOPTION_READ_WAITS:
            if not moves:
                break
            await asyncio.sleep(wait)
            for mac, move_id in list(moves.items()):
                try:
                    moved = await self._was_moved(site_id, target_site_id, _omada_mac(mac), move_id)
                except AdapterError as exc:
                    if controller_gone(exc):
                        return done
                    continue
                if moved is None:
                    continue
                del moves[mac]
                done[mac] = None
                if not moved:
                    answered_as_refused()
                    done[mac] = OmadaRefusedError("The controller says that the move failed")
        return done

    async def _was_moved(
        self, site_id: str, target: str, mac: str, move_id: str | None
    ) -> bool | None:
        """Whether a device was moved to the site ``target``; None while that is not told."""
        if move_id is None:
            rows = await self.get_devices(target, fresh=True)
            return any(_omada_mac(str(row.get("mac") or "")) == mac for row in rows) or None
        state = await self._request(
            "GET", f"/sites/{site_id}/devices/move/{move_id}/status", cache_ttl=0
        )
        for row in state.get("moveSiteResult") or []:
            if _omada_mac(str(row.get("mac") or "")) == mac:
                # 0: it is being moved.
                return {1: True, 2: False}.get(row.get("moveSiteStatus"))
        return None

    async def bulk_locate_devices(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        return await self._for_each(macs, lambda mac: self.locate_device(site_id, mac))

    async def bulk_set_ssid_state(
        self, site_id: str, ssid_ids: list[str], *, enabled: bool
    ) -> dict[str, AdapterError | None]:
        """Turn SSIDs on or off for the whole site, where the controller can: only an SSID
        that has an ``enable``. Those of 5.15.24.18, 6.2.14.11 and 6.3.0.111 have none, nor is
        there a ``ssids/batch/state`` (E1615)."""

        async def switch(ssid_id: str) -> None:
            wlan_id = await self._wlan_of_ssid(site_id, ssid_id)
            if "enable" not in await self._ssid_row(site_id, wlan_id, ssid_id):
                raise OmadaRefusedError(
                    "This controller does not turn an SSID on or off for the whole site "
                    "(it is set per access point)"
                )
            await self.update_ssid(site_id, ssid_id, {"enable": enabled}, wlan_id)

        return await self._for_each(ssid_ids, switch)

    async def bulk_block_clients(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        return await self._for_each(macs, lambda mac: self.block_client(site_id, mac))

    async def bulk_unblock_clients(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        return await self._for_each(macs, lambda mac: self.unblock_client(site_id, mac))

    async def bulk_kick_clients(
        self, site_id: str, macs: list[str]
    ) -> dict[str, AdapterError | None]:
        return await self._for_each(macs, lambda mac: self.kick_client(site_id, mac))

    # ─────────────────────────────────────────────────────────────────
    # SITE cloning + templates
    # ─────────────────────────────────────────────────────────────────

    async def clone_site(
        self,
        source_site_id: str,
        *,
        new_name: str,
        copy_devices: bool = False,
    ) -> dict[str, Any]:
        """Create a new site with the settings of this one.

        ``migrate/copySite`` in the pages of 5.15.24.18 and 6.3.0.111, which answers with the
        id of the new site (lab 6.3.0.111, 2026-12-29; -1600 for the ``cmd/clone`` that this was
        sent to, E1615). It copies no devices."""
        if copy_devices:
            _refuse_write("The controller copies the settings of a site, and never its devices.")
        answer = await self._request(
            "POST",
            "/migrate/copySite",
            json_data={"name": new_name, "copiedSiteId": source_site_id},
        )
        self._invalidate_on_write()
        made = answer.get("data")
        sites = await self._paginated_request("GET", "/sites", page_size=100, cache_ttl=0)
        if not any(made and row.get("id") == made for row in sites):
            raise OmadaNotReadBackError(
                "The controller took the request, but does not list the new site"
            )
        return {"siteId": made, "name": new_name}

    async def list_site_templates(self) -> list[dict[str, Any]]:
        """The site templates: ``sitetemplates`` in 5.15.24.18 and 6.3.0.111 (E1615)."""
        return await self._paginated_request("GET", "/sitetemplates", page_size=100)

    async def delete_site_template(self, template_id: str) -> dict[str, Any]:
        """One that the controller does not list is refused before anything is sent, as in
        :meth:`locate_ap`."""
        counted: list[int] = []
        rows = await self._paginated_request(
            "GET", "/sitetemplates", page_size=100, cache_ttl=0, counted=counted
        )
        listed = any(str(template_id) in map(str, row.values()) for row in rows)
        if len(rows) >= max(counted, default=0) and not listed:
            raise OmadaNotFoundError(f"Site template {template_id} not found", adapter_id="omada")
        result = await self._request("DELETE", f"/sitetemplates/{template_id}")
        self._invalidate_on_write()
        return result

    # ─────────────────────────────────────────────────────────────────
    # CONTROLLER / SYSTEM management
    # ─────────────────────────────────────────────────────────────────

    async def list_controller_backups(self) -> list[dict[str, Any]]:
        """The config backups the controller stores.

        On 6.x they are its automatic backups, a paged list at
        ``autoBackup/gridAutoBackupFiles`` named by file name (``id`` is set to it
        for FreeSDN's list); older controllers list ``/cmd/backup``.
        """

        async def _automatic() -> list[dict[str, Any]]:
            rows = await self._paginated_request(
                "GET", "/autoBackup/gridAutoBackupFiles", page_size=100, whole=True
            )
            return [_backup_row(row, automatic=True) for row in rows if isinstance(row, dict)]

        async def _older() -> list[dict[str, Any]]:
            data = await self._request("GET", "/cmd/backup")
            rows = data if isinstance(data, list) else self._rows_of(data, "data")
            return [_backup_row(row, automatic=False) for row in rows if isinstance(row, dict)]

        backups: list[dict[str, Any]] = await self._read_first_supported(
            [(_AUTO_BACKUP_FILES, _automatic), ("cmd_backup", _older)],
            "controller backups",
        )
        return backups

    async def _backup_write(
        self,
        endpoint: str,
        new: Callable[[], Awaitable[dict[str, Any]]],
        old: Callable[[], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        """A backup write at the 6.x path, else at the older one. Only errorCode -1600
        moves on: the controller refuses an unknown path before it does anything, so the
        write was not made. Any other answer stands, an HTTP 404 included (nothing says
        what answered it): a write is never sent twice."""
        if not self._endpoint_unsupported(endpoint):
            try:
                result = await new()
            except OmadaUnsupportedEndpointError as exc:
                if exc.omada_error_code != OMADA_ERROR_UNSUPPORTED_PATH:
                    raise
                self._mark_endpoint_unsupported(endpoint, exc)
            else:
                self._invalidate_on_write()
                return result
        result = await old()
        self._invalidate_on_write()
        return result

    async def download_controller_backup(self, backup_id: str) -> bytes:
        """A stored backup's bytes (the caller saves them; they hold the controller's
        whole configuration, secrets included, so they are never logged)."""
        if not self._endpoint_unsupported(_AUTO_BACKUP_EXPORT):
            try:
                return await self._download_file(
                    "/autoBackup/autoBackupFile", params={"fileName": backup_id}
                )
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported(_AUTO_BACKUP_EXPORT, exc)
        return await self._download_file(f"/cmd/backup/{backup_id}/download")

    async def _download_file(self, path: str, params: dict[str, str] | None = None) -> bytes:
        """GET a file the controller sends as bytes.

        A login-page redirect is a session that ended: logged in again once, as a read
        is. A JSON answer is the controller's refusal, not the file (6.3 answers a
        file name it does not have with an error envelope and HTTP 200), so it raises;
        so do a text or HTML page (a login page served in place), an empty body and a
        body shorter than its Content-Length: none of them is a backup.
        """
        from app.adapters._response_limits import check_response_size

        for attempt in (1, 2):
            await self._ensure_session()
            if not self._http:
                raise OmadaConnectionError("HTTP client not initialized")
            headers: dict[str, str] = {}
            if self.config.is_cloud:
                if self._access_token:
                    headers["Authorization"] = f"AccessToken={self._access_token}"
            elif self._csrf_token:
                headers["Csrf-Token"] = self._csrf_token
            sent_generation = self._session_generation
            try:
                response = await _login_redirect_kept(
                    self._http.request("GET", self._api_path(path), params=params, headers=headers),
                    self._controller_id,
                    local=not self.config.is_cloud,
                )
            except httpx.TimeoutException as exc:
                raise OmadaTimeoutError("Request timed out", adapter_id="omada") from exc
            except httpx.HTTPError as exc:
                raise OmadaConnectionError("Request failed", adapter_id="omada") from exc
            check_response_size(response)
            if not self.config.is_cloud and _is_login_redirect(response):
                if attempt == 1:
                    await self._reauthenticate(sent_generation, "login_redirect")
                    continue
                raise OmadaSessionExpiredError(
                    "Controller still redirects to its login page after logging in again",
                    adapter_id="omada",
                )
            if response.status_code != 200:
                raise OmadaApiError(
                    f"The controller answered the download with HTTP {response.status_code}",
                    error_code=response.status_code,
                )
            if "json" in response.headers.get("content-type", "").lower():
                try:
                    envelope = response.json()
                except ValueError:
                    envelope = {}
                code = envelope.get("errorCode") if isinstance(envelope, dict) else None
                msg = str(envelope.get("msg") or "") if isinstance(envelope, dict) else ""
                if code == OMADA_ERROR_UNSUPPORTED_PATH:
                    raise OmadaUnsupportedEndpointError(_NOT_OFFERED, error_code=code)
                raise OmadaApiError(
                    f"The controller sent no file: {msg or f'Omada error {code}'}",
                    error_code=code if isinstance(code, int) else None,
                )
            kind = response.headers.get("content-type", "").lower()
            if kind.startswith("text/") or "html" in kind:
                raise OmadaApiError(
                    f"The controller sent a page ({kind.split(';')[0]}), not a backup"
                )
            content = response.content
            # Content-Length counts the bytes sent: a compressed body is longer once
            # decoded, so only a plain one is measured against it.
            declared = response.headers.get("content-length")
            if response.headers.get("content-encoding", "identity").lower() != "identity":
                declared = None
            if not content or (
                declared is not None and declared.isdigit() and int(declared) != len(content)
            ):
                raise OmadaApiError(
                    f"The controller's backup came {len(content)} bytes long"
                    + (f", not the {declared} it announced" if declared else "")
                    + "; it is not kept"
                )
            return content
        raise OmadaSessionExpiredError(
            "Controller session could not be renewed", adapter_id="omada"
        )

    async def restore_controller_backup(self, backup_id: str) -> dict[str, Any]:
        """Restore a stored backup. The controller restarts: handle the disconnect.
        6.x restores an automatic backup by file name, devices' settings included
        (``skipDevice`` false, as its web UI sends by default)."""
        return await self._backup_write(
            _AUTO_BACKUP_RESTORE,
            lambda: self._request(
                "POST",
                "/autoBackup/restore",
                json_data={"fileName": backup_id, "skipDevice": False},
            ),
            lambda: self._request("POST", f"/cmd/backup/{backup_id}/restore"),
        )

    async def delete_controller_backup(self, backup_id: str) -> dict[str, Any]:
        """Delete a stored backup (6.x: an automatic backup, by file name)."""
        return await self._backup_write(
            _AUTO_BACKUP_DELETE,
            lambda: self._request(
                "DELETE", "/autoBackup/autoBackupFile", params={"fileName": backup_id}
            ),
            lambda: self._request("DELETE", f"/cmd/backup/{backup_id}"),
        )

    async def get_controller_smtp_config(self) -> dict[str, Any]:
        """SMTP server settings for outbound notification email.

        6.3 keeps them as the ``mailServer`` section of its controller settings (``GET
        controller/setting``) and answers -1600 for ``setting/system/email`` (lab
        6.3.0.111, 2026-12-15), which stays for a firmware without the first.
        """
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("controller_setting_mail", lambda: self._controller_section("mailServer")),
                ("system_email", lambda: self._request("GET", "/setting/system/email")),
            ],
            "the mail server settings",
        )
        return result

    async def update_controller_smtp_config(self, config: dict[str, Any]) -> dict[str, Any]:
        """Change the controller's mail server settings.

        6.3 takes the ``mailServer`` section of ``controller/setting`` only whole, by PATCH
        (lab 6.3.0.111, 2026-12-15: a partial one answers -1001 "smtpEnable should not be
        null"; ``setting/system/email`` answers -1600). The change is merged onto the
        section read fresh and read back. The read holds the SMTP password, so a change
        keeps it; a section sent without it clears it. 6.3's keys are its form's
        (``_MAIL_SERVER_KEYS``); another key is refused before anything is sent, as 6.3
        drops it silently. A firmware without the section gets the caller's body
        (``server``, ``port``, ``security``, ``username``, ``password``, ``fromAddress``,
        ``replyTo``) at ``setting/system/email``.

        A password of ``***redacted***`` (what FreeSDN's read shows in its place) is not
        a new password: it is dropped, so a form sending the read back keeps the stored one.
        """
        config = _without_marks(config)
        if not self._endpoint_unsupported("controller_setting_mail"):
            try:
                stored = await self._controller_section("mailServer", fresh=True)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("controller_setting_mail", exc)
            else:
                other = sorted(set(config) - set(_MAIL_SERVER_KEYS) - set(stored))
                if other:
                    raise OmadaApiError(
                        "A mail server change on this controller may set only "
                        f"{', '.join(_MAIL_SERVER_KEYS)}; it named {', '.join(other)}. "
                        "Nothing was sent."
                    )
                written = await self._write_settings_whole(
                    "mail server settings",
                    stored,
                    config,
                    send=lambda body: self._request(
                        "PATCH", "/controller/setting", json_data={"mailServer": body}
                    ),
                    # 6.3 reads the password back: a password change it did not keep is
                    # a failure, not a success.
                    secrets_read_back=True,
                    read_back=lambda: self._controller_section("mailServer", fresh=True),
                    fallback_key="controller_setting_mail_write",
                )
                if written is not _NEW_FORM_UNSERVED:
                    return written
        return await self._write_older_form(
            "system_email", "PUT", "/setting/system/email", config, "the mail server settings"
        )

    async def test_controller_smtp(self, recipient: str) -> dict[str, Any]:
        """Send a probe email to ``recipient`` — verifies SMTP works."""
        return await self._request(
            "POST",
            "/cmd/system/email/test",
            json_data={"recipient": recipient},
        )

    async def get_controller_notification_settings(self) -> dict[str, Any]:
        return await self._request("GET", "/setting/system/notifications")

    async def update_controller_notification_settings(
        self, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: per-event-class subscription map +
        ``recipients`` (list of emails / webhook URLs)."""
        return await self._write_whole(
            "notification settings", "PUT", "/setting/system/notifications", config
        )

    async def get_controller_ssl_cert(self) -> dict[str, Any]:
        # 6.3: the ``certificate`` section of its controller settings; -1600 for
        # ``setting/system/sslCert`` (lab 6.3.0.111, 2026-12-15).
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("controller_setting_cert", lambda: self._controller_section("certificate")),
                ("system_ssl_cert", lambda: self._request("GET", "/setting/system/sslCert")),
            ],
            "the controller certificate settings",
        )
        return result

    async def upload_controller_ssl_cert(
        self,
        *,
        cert_pem: str,
        key_pem: str,
        ca_chain_pem: str | None = None,
    ) -> dict[str, Any]:
        """Replace the controller's HTTPS cert. Triggers a brief
        listener restart."""
        body: dict[str, Any] = {"cert": cert_pem, "key": key_pem}
        if ca_chain_pem is not None:
            body["caChain"] = ca_chain_pem
        result = await self._request("PUT", "/setting/system/sslCert", json_data=body)
        self._invalidate_on_write()
        return result

    async def get_controller_admins(self) -> list[dict[str, Any]]:
        """Local admin accounts on the controller (separate from FreeSDN): all of them, of
        which it gives ten when no page is named (lab 6.3.0.111, 2026-12-29)."""
        return await self._paginated_request("GET", "/users", page_size=100)

    async def get_own_account(self) -> dict[str, Any]:
        """The administrator that FreeSDN is signed in as (5.15.24.18 and 6.3.0.111)."""
        return await self._request("GET", "/users/current", cache_ttl=0)

    async def create_controller_admin(self, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``username``, ``password``, ``email``, ``role``
        (admin|viewer|operator), ``sites`` (scope list)."""
        result = await self._request("POST", "/users", json_data=config)
        self._invalidate_on_write()
        return result

    async def update_controller_admin(self, user_id: str, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "administrator account",
            "PATCH",
            "/users",
            config,
            row_id=user_id,
            # Read back as a hash, which a new e-mail address then made the password.
            only_if_named=("password", "passwordHash"),
        )

    async def delete_controller_admin(self, user_id: str) -> dict[str, Any]:
        result = await self._request("DELETE", f"/users/{user_id}")
        self._invalidate_on_write()
        return result

    async def get_controller_global_settings(self) -> dict[str, Any]:
        """Controller-wide preferences: language, theme, login banner,
        session timeout, idle timeout, log retention, etc.

        6.3 has no ``setting/global`` (-1600, lab 6.3.0.111, 2026-12-15); its controller-wide
        general settings are the ``general`` section of ``controller/setting`` (controller
        name, time zone, region, NTP, daylight saving), read there first.
        """
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("controller_setting_general", lambda: self._controller_section("general")),
                ("setting_global", lambda: self._request("GET", "/setting/global")),
            ],
            "the controller's general settings",
        )
        return result

    async def _controller_section(self, name: str, *, fresh: bool = False) -> dict[str, Any]:
        """One section of 6.3's controller settings (``GET controller/setting``: general,
        mailServer, certificate, webPort, the built-in RADIUS server and others)."""
        ttl = 0 if fresh else self.config.cache_ttl_config
        settings = await self._request("GET", "/controller/setting", cache_ttl=ttl)
        section = settings.get(name) if isinstance(settings, dict) else None
        if not isinstance(section, dict):
            raise OmadaUnsupportedEndpointError(
                f"this controller's settings hold no {name} section", adapter_id="omada"
            )
        return section

    async def update_controller_global_settings(self, config: dict[str, Any]) -> dict[str, Any]:
        """Change the controller's general settings.

        6.3 takes the ``general`` section of ``controller/setting`` only whole, by PATCH
        (lab 6.3.0.111, 2026-12-15: a partial one answers -1 "General error";
        ``setting/global`` answers -1600). The change is merged onto the section read
        fresh and read back, so a value the controller drops is a failure: the lab, a
        software controller (``hardware: false``), keeps the name but not the NTP fields,
        which are most likely a hardware controller's (OC300). A server name is sent as
        ``{"address": name}``, the form 6.3 uses. Only the section's keys
        (``_GENERAL_KEYS``); another key is refused before anything is sent. A firmware
        without the section gets the caller's body at ``setting/global``.
        """
        if not self._endpoint_unsupported("controller_setting_general"):
            try:
                stored = await self._controller_section("general", fresh=True)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("controller_setting_general", exc)
            else:
                other = sorted(set(config) - set(_GENERAL_KEYS))
                if other:
                    raise OmadaApiError(
                        "A general settings change on this controller may set only "
                        f"{', '.join(_GENERAL_KEYS)}; it named {', '.join(other)}. "
                        "Nothing was sent."
                    )
                change = dict(config)
                if isinstance(change.get("ntpServers"), list):
                    change["ntpServers"] = [
                        {"address": s} if isinstance(s, str) else s for s in change["ntpServers"]
                    ]
                written = await self._write_settings_whole(
                    "general settings",
                    stored,
                    change,
                    send=lambda body: self._request(
                        "PATCH", "/controller/setting", json_data={"general": body}
                    ),
                    read_back=lambda: self._controller_section("general", fresh=True),
                    fallback_key="controller_setting_general_write",
                )
                if written is not _NEW_FORM_UNSERVED:
                    return written
        return await self._write_older_form(
            "setting_global", "PUT", "/setting/global", config, "the controller's general settings"
        )

    async def get_controller_maintenance_window(self) -> dict[str, Any]:
        return await self._request("GET", "/setting/system/maintenance")

    async def update_controller_maintenance_window(self, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``enabled``, ``cron``, ``durationMinutes``,
        ``actions`` (list: firmware|reboot|both)."""
        return await self._write_whole(
            "maintenance window", "PUT", "/setting/system/maintenance", config
        )

    async def get_cloud_access_status(self) -> dict[str, Any]:
        """Whether the controller is bonded to TP-Link Cloud, status,
        cloud-user assignments."""
        return await self._request("GET", "/setting/cloudAccess")

    async def update_cloud_access(self, config: dict[str, Any]) -> dict[str, Any]:
        return await self._write_whole(
            "cloud access settings", "PUT", "/setting/cloudAccess", config
        )

    # ─────────────────────────────────────────────────────────────────
    # SITE-level system: NTP / time / LED schedule / reboot schedule
    # ─────────────────────────────────────────────────────────────────

    async def get_site_time_config(self, site_id: str) -> dict[str, Any]:
        """A site's time zone, NTP and daylight saving settings.

        6.3 keeps them in the ``site`` section of its site settings (``GET setting``:
        timeZone, ntpEnable, ntpServers, dst) and answers -1600 for ``setting/time`` (lab
        6.3.0.111, 2026-12-15), which stays for a firmware without the first.
        """
        ttl = self.config.cache_ttl_config

        async def site_section() -> dict[str, Any]:
            site = await self._site_section(site_id)
            return {key: site[key] for key in _SITE_TIME_KEYS if key in site}

        result: dict[str, Any] = await self._read_first_supported(
            [
                ("setting_site_time", site_section),
                (
                    "setting_time",
                    lambda: self._request("GET", f"/sites/{site_id}/setting/time", cache_ttl=ttl),
                ),
            ],
            "the site time settings",
        )
        return result

    async def _site_section(self, site_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """The ``site`` section of 6.3's site settings (``GET setting``): the site's name,
        key, region and scenario with its time zone, NTP and daylight saving."""
        ttl = 0 if fresh else self.config.cache_ttl_config
        settings = await self._request("GET", f"/sites/{site_id}/setting", cache_ttl=ttl)
        site = settings.get("site") if isinstance(settings, dict) else None
        if not isinstance(site, dict) or "timeZone" not in site:
            raise OmadaSiteSectionMissing(
                "this controller's site settings hold no time zone", adapter_id="omada"
            )
        return site

    async def update_site_time_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Change a site's time zone, NTP or daylight saving settings.

        6.3 takes them only as the whole ``site`` section, by PATCH of ``setting`` (lab
        6.3.0.111, 2026-12-15: a partial section answers -1001 "Parameter [region] is
        null"), so the change is merged onto the section read fresh and read back after
        the write. It may name only the keys the read returns (timeZone, ntpEnable,
        ntpServers, dst), never the site's name or region; an NTP server may be a name
        or the {"address": ...} the read gives. A firmware without it gets the
        caller's body (``timezone``, ``ntpServers``, ``manualTime``, ``mode``) at
        ``setting/time``.
        """
        if not self._endpoint_unsupported("setting_site_time"):
            try:
                stored = await self._site_section(site_id, fresh=True)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("setting_site_time", exc)
            else:
                other = sorted(set(config) - set(_SITE_TIME_KEYS))
                if other:
                    raise OmadaApiError(
                        "A site time change on this controller may set only "
                        f"{', '.join(_SITE_TIME_KEYS)}; it named {', '.join(other)}. "
                        "Nothing was sent."
                    )
                change = dict(config)
                if isinstance(change.get("ntpServers"), list):
                    # 6.3 keeps a server as {"address": ...} and stores a bare name that
                    # way too (lab, 2026-12-15), so a name is sent as the read gives it.
                    change["ntpServers"] = [
                        {"address": server} if isinstance(server, str) else server
                        for server in change["ntpServers"]
                    ]
                written = await self._write_settings_whole(
                    "site time settings",
                    stored,
                    change,
                    send=lambda body: self._request(
                        "PATCH", f"/sites/{site_id}/setting", json_data={"site": body}
                    ),
                    read_back=lambda: self._site_section(site_id, fresh=True),
                    fallback_key="setting_site_time_write",
                )
                if written is not _NEW_FORM_UNSERVED:
                    return written
        return await self._write_older_form(
            "setting_time",
            "PUT",
            f"/sites/{site_id}/setting/time",
            config,
            "the site time settings",
        )

    async def _site_led(self, site_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """The ``led`` section of 6.3's site settings (``GET setting``)."""
        ttl = 0 if fresh else self.config.cache_ttl_config
        settings = await self._request("GET", f"/sites/{site_id}/setting", cache_ttl=ttl)
        if not isinstance(settings, dict) or not settings:
            raise OmadaApiError("The controller's site settings could not be read")
        if "led" not in settings:
            raise OmadaSiteSectionMissing(
                "this controller's site settings hold no LED setting", adapter_id="omada"
            )
        # A section there but not in the 6.3 form is this firmware answering oddly, not a
        # firmware without it: it fails this request and leaves the 6.3 path in use.
        led = settings["led"]
        if not isinstance(led, dict) or not isinstance(led.get("enable"), bool):
            raise OmadaApiError("The controller's site LED setting could not be read")
        return led

    async def get_led_schedule(self, site_id: str) -> dict[str, Any]:
        """A site's device LEDs.

        6.3 keeps them as the ``led`` section of its site settings (``enable``: on or off
        for every device of the site, with no schedule) and answers -1600 for
        ``setting/ledSchedule`` (lab 6.3.0.111, 2026-12-15), which stays for a firmware
        without the first.
        """
        ttl = self.config.cache_ttl_config
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("setting_site_led", lambda: self._site_led(site_id)),
                (
                    "setting_led_schedule",
                    lambda: self._request(
                        "GET", f"/sites/{site_id}/setting/ledSchedule", cache_ttl=ttl
                    ),
                ),
            ],
            "the site LED settings",
        )
        return result

    async def update_led_schedule(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Turn a site's device LEDs on or off.

        6.3 takes ``enable`` in the ``led`` section of its site settings, by PATCH of
        ``setting`` (lab 6.3.0.111, 2026-12-15: an empty section answers -1001; an unknown
        key is answered "Success" and dropped), so another key is refused before anything
        is sent and the section is read back; 6.3 has no LED schedule. A firmware without
        the section gets the caller's body (``enabled``, ``timeRangeId``, ``ledOn``) at
        ``setting/ledSchedule``; a body in 6.3's form is refused there.
        """
        # A firmware known to refuse 6.3's write goes to the older form before 6.3's
        # check refuses the older body (12-17 evening logic review, Medium).
        refused = self._endpoint_unsupported("setting_site_led_write")
        if not self._endpoint_unsupported("setting_site_led") and not refused:
            try:
                stored = await self._site_led(site_id, fresh=True)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("setting_site_led", exc)
            else:
                other = sorted(set(config) - set(_SITE_LED_KEYS))
                if other or not config:
                    raise OmadaApiError(
                        "The site LED setting on this controller takes only enable (on or "
                        "off for every device; it has no schedule); it named "
                        f"{', '.join(other) or 'nothing'}. Nothing was sent."
                    )
                if not isinstance(config["enable"], bool):
                    raise OmadaApiError(
                        f"The site LED setting's enable is true or false, not "
                        f"{config['enable']!r}. Nothing was sent."
                    )
                written = await self._write_settings_whole(
                    "site LED setting",
                    stored,
                    config,
                    send=lambda body: self._request(
                        "PATCH", f"/sites/{site_id}/setting", json_data={"led": body}
                    ),
                    read_back=lambda: self._site_led(site_id, fresh=True),
                    fallback_key="setting_site_led_write",
                )
                if written is not _NEW_FORM_UNSERVED:
                    return written
        # 6.3's form is not the older schedule's: sent there, enable is a key the
        # controller may answer "Success" for and drop (12-17 evening logic review). A
        # mixed body (enable with timeRangeId) passed a check that refused 6.3's keys
        # only when they were all it named (12-18 review): the older form's own keys
        # and types are checked.
        other = sorted(set(config) - set(_OLDER_LED_SCHEDULE))
        if other or not config:
            raise OmadaApiError(
                "The site LED schedule on this controller takes enabled, timeRangeId and "
                f"ledOn; it named {', '.join(other) or 'nothing'}. Nothing was changed."
            )
        for key, kind in _OLDER_LED_SCHEDULE.items():
            if key in config and type(config[key]) is not kind:
                raise OmadaApiError(
                    f"The site LED schedule's {key} is a {kind.__name__}, not "
                    f"{config[key]!r}. Nothing was changed."
                )
        return await self._write_older_form(
            "setting_led_schedule",
            "PUT",
            f"/sites/{site_id}/setting/ledSchedule",
            config,
            "the site LED schedule",
        )

    async def list_reboot_schedules(self, site_id: str) -> list[dict[str, Any]]:
        """A site's device reboot schedules.

        6.3 serves them paged at ``setting/service/rebootSchedules`` and answers -1600 for
        ``setting/rebootSchedule`` (lab 6.3.0.111, 2026-12-15), which stays for a firmware
        without the first.
        """
        ttl = self.config.cache_ttl_config
        setting = f"/sites/{site_id}/setting"
        data = await self._read_first_supported(
            [
                (
                    "service_reboot_schedules_paged",
                    lambda: self._paginated_request(
                        "GET",
                        f"{setting}/service/rebootSchedules",
                        page_size=100,
                        max_pages=10,
                        cache_ttl=ttl,
                    ),
                ),
                (
                    "setting_reboot_schedule",
                    lambda: self._request("GET", f"{setting}/rebootSchedule", cache_ttl=ttl),
                ),
            ],
            "the reboot schedules",
        )
        return self._rows_of(data)

    async def _reboot_schedules_now(self, site_id: str) -> list[dict[str, Any]] | None:
        """The site's reboot schedules read fresh from 6.3's path, or None on a firmware
        without it (remembered, so the older path is used from then on)."""
        if self._endpoint_unsupported("service_reboot_schedules_paged"):
            return None
        try:
            return await self._paginated_request(
                "GET",
                f"/sites/{site_id}/setting/service/rebootSchedules",
                page_size=100,
                max_pages=10,
                cache_ttl=0,
            )
        except OmadaUnsupportedEndpointError as exc:
            self._mark_endpoint_unsupported("service_reboot_schedules_paged", exc)
            return None

    async def create_reboot_schedule(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """A device reboot schedule.

        6.3 takes its web UI's form (``_REBOOT_SCHEDULE_KEYS``) at
        ``setting/service/rebootSchedules`` and answers -1600 at ``setting/rebootSchedule``
        (lab 6.3.0.111, 2026-12-15: without ``type`` -1 "General error"; a name the site
        has, -33006). Another key is refused before anything is sent. The create answers
        no id: the schedule is found by its name and read back. A firmware without the 6.3
        path gets the caller's body at ``setting/rebootSchedule``.
        """

        async def _check() -> bool:
            if await self._reboot_schedules_now(site_id) is None:
                return False
            _refuse_bad_reboot_schedule(config)
            if config.get("nextExecute") is not None:
                raise OmadaApiError(_NEXT_RUN_IS_WORKED_OUT)
            await self._refuse_devices_not_in_site(site_id, config.get("deviceMacs", []))
            return True

        if not await self._checked_before_write(_check):
            return await self._write_older_form(
                "setting_reboot_schedule",
                "POST",
                f"/sites/{site_id}/setting/rebootSchedule",
                config,
                "reboot schedules",
            )
        body = {"deviceMacs": [], **config}
        result = await self._request(
            "POST", f"/sites/{site_id}/setting/service/rebootSchedules", json_data=body
        )
        self._invalidate_on_write()
        rows = await self._reboot_schedules_now(site_id) or []
        made = [row for row in rows if row.get("name") == body.get("name")]
        if len(made) != 1:
            raise OmadaApiError(
                "The controller answered the reboot schedule create but holds no schedule "
                f"named {body.get('name')!r}; check its reboot schedules."
            )
        unkept = sorted(
            key
            for key, value in body.items()
            if key != "type" and not _setting_kept(made[0].get(key), value)
        )
        if unkept:
            raise OmadaApiError(
                f"The controller made reboot schedule {made[0].get('id')} but did not keep: "
                f"{', '.join(unkept)}"
            )
        return {**(result if isinstance(result, dict) else {}), "id": made[0].get("id")}

    async def _checked_before_write[T](self, check: Callable[[], Awaitable[T]]) -> T:
        """``check``: every read a reboot schedule's write is checked with, within
        ``_DEVICE_CHECK_SECONDS`` together. Only the device read was bounded, and the
        schedule reads before and after it could take the write past the device's turn
        (12-18 recheck, High). A check that runs out of time sends nothing, and says so
        to the staged apply (``count_device_read``): the timeout it was raised from is
        the check's, which the apply read as a write whose answer was lost (12-18
        recheck, Medium)."""

        async def _bounded() -> T:
            bound = asyncio.timeout(_DEVICE_CHECK_SECONDS)
            try:
                async with bound:
                    return await check()
            except TimeoutError:
                if not bound.expired():
                    raise
                raise OmadaApiError(
                    "The reboot schedules and the site's devices could not be read within "
                    f"{_DEVICE_CHECK_SECONDS:.0f} s to check a reboot schedule. Nothing was "
                    "sent."
                ) from None

        return await count_device_read(_bounded())

    async def _refuse_devices_not_in_site(self, site_id: str, macs: list[str]) -> None:
        """6.3 keeps a reboot schedule for a MAC the site does not have (lab, 2026-12-15):
        it would reboot nothing, so it is refused before anything is sent. Read within the
        check's bound (``_checked_before_write``)."""
        if not macs:
            return
        counted: list[int] = []
        # Bounded by pages that fit the default rate (``_DEVICE_CHECK_PAGES``): a
        # firmware answering fewer rows than asked for is read in part, and the named
        # devices past that part are asked for alone below (F19). The time bound still
        # ends a slow one.
        devices = await self._paginated_request(
            "GET",
            f"/sites/{site_id}/devices",
            page_size=200,
            max_pages=_DEVICE_CHECK_PAGES,
            max_total_rows=_DEVICE_CHECK_ROWS,
            cache_ttl=0,
            counted=counted,
        )
        known = {str(d.get("mac", "")).upper() for d in devices if isinstance(d, dict)}
        unknown = sorted(set(macs) - known)
        # The read stopped at its bound when the controller counts more than it gave:
        # a device not seen may be past it. Told by the row count alone, a site of
        # exactly 10,000 devices, read whole, was said to have more (12-18 review).
        if unknown and counted and len(devices) < counted[-1]:
            asked = len(unknown) <= _DEVICE_CHECK_LOOKUPS
            if asked:
                unknown = await self._devices_not_confirmed_alone(site_id, unknown)
            if not unknown:
                return
            alone = ", nor confirmed when asked for alone" if asked else ""
            raise OmadaApiError(
                f"The site has {counted[-1]} devices and FreeSDN read {len(devices)} of them "
                f"to check a reboot schedule's devices ({', '.join(unknown)} not among them"
                f"{alone}). Nothing was sent."
            )
        if unknown:
            raise OmadaApiError(
                "A reboot schedule names devices this site does not have: "
                f"{', '.join(unknown)}. Nothing was sent."
            )

    async def _devices_not_confirmed_alone(self, site_id: str, macs: list[str]) -> list[str]:
        """Of ``macs``, those the controller does not answer as this site's device when
        each is asked for alone (``GET /sites/{site}/devices/{mac}``, fresh). Only an
        answer naming the MAC confirms one; an error or any other answer leaves it
        unconfirmed, and the write is refused as before. No lab recording of this read
        exists (6.3 answers the device list in one piece and never comes here), so no
        error is taken to mean the device is absent."""
        unconfirmed: list[str] = []
        for mac in macs:
            try:
                answer = await self._request("GET", f"/sites/{site_id}/devices/{mac}", cache_ttl=0)
            except (OmadaApiError, OmadaNotFoundError):
                unconfirmed.append(mac)
                continue
            named = answer.get("mac") if isinstance(answer, dict) else None
            if str(named or "").upper() != mac.upper():
                unconfirmed.append(mac)
        return unconfirmed

    async def update_reboot_schedule(
        self, site_id: str, schedule_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Change a reboot schedule.

        6.3 takes it only whole, by PUT (lab 6.3.0.111, 2026-12-15: a partial PUT answers
        -1001, a PATCH -1600): the change is merged onto the schedule read fresh and read
        back, the whole schedule compared. 6.3 does not read back ``type`` (once or
        repeating), so a change names it, and a change of it alone is refused: it could
        not be confirmed. A firmware without the 6.3 path gets the caller's body
        at ``setting/rebootSchedule/{id}``.
        """
        checked = await self._checked_before_write(
            lambda: self._check_reboot_schedule_update(site_id, schedule_id, config)
        )
        if checked is None:
            return await self._write_older_form(
                "setting_reboot_schedule",
                "PATCH",
                f"/sites/{site_id}/setting/rebootSchedule/{schedule_id}",
                config,
                "reboot schedules",
            )
        stored, whole, change = checked
        path = f"/sites/{site_id}/setting/service/rebootSchedules/{schedule_id}"

        async def _read_back() -> dict[str, Any]:
            for row in await self._reboot_schedules_now(site_id) or []:
                if row.get("id") == schedule_id:
                    return row
            raise OmadaNotFoundError(f"Reboot schedule {schedule_id} not found", adapter_id="omada")

        # The whole schedule is compared, not only what changed: a PUT that dropped the
        # devices of a renamed schedule is a failure. The controller works out
        # ``nextExecute`` itself, so it is compared only when the change names it.
        if "nextExecute" not in change:
            whole.pop("nextExecute", None)
        result = await self._write_settings_whole(
            "reboot schedule",
            stored,
            whole,
            send=lambda body: self._request(
                "PUT", path, json_data={**body, "type": config["type"]}
            ),
            read_back=_read_back,
        )
        return result if isinstance(result, dict) else {}

    async def _check_reboot_schedule_update(
        self, site_id: str, schedule_id: str, config: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]] | None:
        """What :meth:`update_reboot_schedule` sends, checked: the schedule as stored, the
        whole schedule to send and the change; None on a firmware without 6.3's path."""
        rows = await self._reboot_schedules_now(site_id)
        if rows is None:
            return None
        _refuse_bad_reboot_schedule(config)
        change = {key: value for key, value in config.items() if key != "type"}
        if not change:
            raise OmadaApiError(
                "This controller does not read back whether a reboot schedule runs once or "
                "repeats, so a change of that alone could not be confirmed. Nothing was sent."
            )
        found = [row for row in rows if row.get("id") == schedule_id]
        if not found:
            raise OmadaNotFoundError(f"Reboot schedule {schedule_id} not found", adapter_id="omada")
        stored = {key: found[0][key] for key in _REBOOT_SCHEDULE_KEYS if key in found[0]}
        # As it was read it is no change, and may be another time after this one.
        if change.pop("nextExecute", stored.get("nextExecute")) != stored.get("nextExecute"):
            raise OmadaApiError(_NEXT_RUN_IS_WORKED_OUT)
        whole = _merged_settings(stored, change)
        # A schedule left on must reboot devices the site has, those it had included (one
        # may have left the site since); one turned off is checked for the MACs it names.
        macs = (
            whole.get("deviceMacs") or [] if whole.get("status") else config.get("deviceMacs", [])
        )
        if not macs:
            # No device to read: nothing slow stands between the read and the write, so
            # it is not read again (the lab recording of this write has no re-read). The
            # schedules come in pages of 100 (up to ten): a change made between the read
            # of this schedule's page and the write, a later page's read included, is the
            # whole-object PUT's own race, which a second read would only move, not close
            # (kept as a Low; corrected this note). FreeSDN's own applies
            # to one controller take its write turn one at a time (``acquire_write_turn``
            # on the controller's slot), so only a change made on the controller itself
            # can fall in it, and 6.3's rows carry no version to refuse that with (F18).
            return stored, whole, change
        await self._refuse_devices_not_in_site(site_id, macs)
        # Read again after the check: the schedule is sent whole, so a change another
        # operator made while the devices were read (one turning it off) was reversed
        # by the copy read before (12-18 review).
        again = [
            row
            for row in await self._reboot_schedules_now(site_id) or []
            if row.get("id") == schedule_id
        ]
        if not again:
            raise OmadaNotFoundError(f"Reboot schedule {schedule_id} not found", adapter_id="omada")
        if {key: again[0][key] for key in _REBOOT_SCHEDULE_KEYS if key in again[0]} != stored:
            raise OmadaApiError(
                f"Reboot schedule {schedule_id} changed on the controller while its devices "
                "were checked. Nothing was sent; read it again and retry."
            )
        return stored, whole, change

    async def delete_reboot_schedule(self, site_id: str, schedule_id: str) -> dict[str, Any]:
        """6.3 deletes at ``setting/service/rebootSchedules/{id}``; a firmware without that
        path at ``setting/rebootSchedule/{id}``."""
        rows = await self._reboot_schedules_now(site_id)
        if rows is not None:
            # 6.3 answers -1001 ("Invalid request parameters.") for an id it does not have,
            # which said that the values were wrong (E1729). It reads ten pages of 100.
            if len(rows) < 1000 and not any(row.get("id") == schedule_id for row in rows):
                raise OmadaNotFoundError(
                    f"Reboot schedule {schedule_id} not found", adapter_id="omada"
                )
            result = await self._request(
                "DELETE", f"/sites/{site_id}/setting/service/rebootSchedules/{schedule_id}"
            )
            self._invalidate_on_write()
            return result
        if self._endpoint_unsupported("setting_reboot_schedule_write"):
            raise OmadaUnsupportedEndpointError(
                "this controller firmware serves no known endpoint for reboot schedules",
                adapter_id="omada",
            )
        try:
            result = await self._request(
                "DELETE", f"/sites/{site_id}/setting/rebootSchedule/{schedule_id}"
            )
        except OmadaUnsupportedEndpointError as exc:
            self._write_unserved("setting_reboot_schedule_write", exc)
            raise
        self._invalidate_on_write()
        return result

    async def get_site_notifications_subscription(self, site_id: str) -> dict[str, Any]:
        """Per-site subscription to controller-level notification classes."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/notifications",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_site_notifications_subscription(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "site notification settings", "PUT", f"/sites/{site_id}/setting/notifications", config
        )

    # ─────────────────────────────────────────────────────────────────
    # WiFi: WIDS/WIPS, mesh detail, regulatory domain, DFS
    # ─────────────────────────────────────────────────────────────────

    async def get_wids_wips_config(self, site_id: str) -> dict[str, Any]:
        """Wireless intrusion detection / prevention configuration."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wireless/widsWips",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_wids_wips_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: per-attack toggles (deauth flood, beacon flood,
        karma, evil twin, ...) + ``mode`` (detect|prevent)."""
        return await self._write_whole(
            "WIDS/WIPS settings", "PUT", f"/sites/{site_id}/setting/wireless/widsWips", config
        )

    async def get_wids_wips_events(self, site_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/wireless/widsWipsEvents",
            params={"limit": limit},
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def _site_mesh(self, site_id: str, *, fresh: bool = False) -> dict[str, Any] | None:
        """The ``mesh`` section of 6.3's site settings (``GET setting``), or None when
        this site's settings hold none (a firmware before 6.3). That is asked of each site
        every time, never remembered for the controller; a failed read fails the request
        (only -1600 for ``setting`` itself means a firmware without it)."""
        ttl = 0 if fresh else self.config.cache_ttl_config
        try:
            settings = await self._request("GET", f"/sites/{site_id}/setting", cache_ttl=ttl)
        except OmadaUnsupportedEndpointError as exc:
            if exc.omada_error_code == OMADA_ERROR_UNSUPPORTED_PATH:
                return None
            raise
        if not isinstance(settings, dict) or not settings:
            raise OmadaApiError("The controller's site settings could not be read")
        if "mesh" not in settings:
            return None
        mesh = settings["mesh"]
        if not isinstance(mesh, dict) or not all(
            isinstance(mesh.get(key), bool) for key in _SITE_MESH_KEYS
        ):
            raise OmadaApiError("The controller's site mesh setting could not be read")
        return {key: mesh[key] for key in _SITE_MESH_KEYS}

    async def get_mesh_detail_config(self, site_id: str) -> dict[str, Any]:
        """A site's mesh setting. 6.3 keeps it as the ``mesh`` section of its site
        settings (``_SITE_MESH_KEYS``) and answers -1600 for ``setting/wireless/mesh``,
        which stays for a firmware without the first."""
        mesh = await self._site_mesh(site_id)
        if mesh is not None:
            return mesh
        older: dict[str, Any] = await self._request(
            "GET",
            f"/sites/{site_id}/setting/wireless/mesh",
            cache_ttl=self.config.cache_ttl_config,
        )
        return older

    async def update_mesh_detail_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """Change a site's mesh setting. 6.3 takes its four switches (``_SITE_MESH_KEYS``)
        only whole, in the ``mesh`` section of its site settings by PATCH of ``setting``:
        the change is merged onto the section read fresh and all four switches are read
        back (one the change did not name must not move either); another key or a value
        that is not true or false is refused before anything is sent. A site whose
        settings hold no such section (a firmware before 6.3) gets the caller's body at
        ``setting/wireless/mesh`` (``enabled``, ``rootSelection``, ``rootMacs``,
        ``maxHops``, ``meshOnlyApMacs``, ``minLinkRssi``, ``autoFailoverThreshold``,
        ``failoverGraceSec``)."""
        stored = await self._site_mesh(site_id, fresh=True)
        if stored is not None:
            other = sorted(set(config) - set(_SITE_MESH_KEYS))
            if other or not config:
                raise OmadaApiError(
                    "The site mesh setting on this controller takes only "
                    f"{', '.join(_SITE_MESH_KEYS)}; it named "
                    f"{', '.join(other) or 'nothing'}. Nothing was sent."
                )
            wrong = sorted(k for k, v in config.items() if not isinstance(v, bool))
            if wrong:
                raise OmadaApiError(
                    f"The site mesh switches are true or false; {', '.join(wrong)} is "
                    "not. Nothing was sent."
                )
            return await self._write_settings_whole(
                "site mesh setting",
                stored,
                {**stored, **config},
                send=lambda body: self._request(
                    "PATCH", f"/sites/{site_id}/setting", json_data={"mesh": body}
                ),
                read_back=lambda: self._site_mesh(site_id, fresh=True),
            )
        return await self._write_older_form(
            "setting_wireless_mesh",
            "PUT",
            f"/sites/{site_id}/setting/wireless/mesh",
            config,
            "the site mesh setting",
        )

    async def get_regulatory_domain(self, site_id: str) -> dict[str, Any]:
        """Country code / regulatory domain (per site)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wireless/regulatory",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_regulatory_domain(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``country`` (ISO 3166), ``allowDfs``, ``allowOutdoor``."""
        return await self._write_whole(
            "regulatory domain settings",
            "PUT",
            f"/sites/{site_id}/setting/wireless/regulatory",
            config,
        )

    async def get_dfs_config(self, site_id: str) -> dict[str, Any]:
        """DFS (Dynamic Frequency Selection) on 5 GHz radar bands."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wireless/dfs",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_dfs_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``enabled``, ``preferDfsChannels``,
        ``dfsHoldOffMinutes``, ``radarDetectionAction``."""
        return await self._write_whole(
            "DFS settings", "PUT", f"/sites/{site_id}/setting/wireless/dfs", config
        )

    async def get_channel_pilot_schedule(self, site_id: str) -> dict[str, Any]:
        """Auto-pilot channel scanning schedule (when to redo channel
        selection across the fleet)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/wireless/channelPilot",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_channel_pilot_schedule(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "channel optimization settings",
            "PUT",
            f"/sites/{site_id}/setting/wireless/channelPilot",
            config,
        )

    async def trigger_channel_optimization(self, site_id: str) -> dict[str, Any]:
        """Force an immediate channel-pilot run across the site."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/wireless/channelPilot/run",
        )

    # ─────────────────────────────────────────────────────────────────
    # HOTSPOT: operator accounts, SMS, form-auth, free-auth policies
    # ─────────────────────────────────────────────────────────────────

    async def list_hotspot_operators(self, site_id: str) -> list[dict[str, Any]]:
        """Hotspot operator accounts (separate from controller admins —
        can issue vouchers but not change site config).

        6.3 serves them at ``/hotspot/sites/{site}/operators``, paged, and answers -1600
        for ``setting/hotspot/operators`` (lab 6.3.0.111, 2026-12-15), which stays for a
        firmware without the first."""
        ttl = self.config.cache_ttl_config
        data = await self._read_first_supported(
            [
                (
                    "hotspot_operators_paged",
                    lambda: self._paginated_request(
                        "GET",
                        f"/hotspot/sites/{site_id}/operators",
                        page_size=100,
                        max_pages=10,
                        cache_ttl=ttl,
                    ),
                ),
                (
                    "setting_hotspot_operators",
                    lambda: self._request(
                        "GET", f"/sites/{site_id}/setting/hotspot/operators", cache_ttl=ttl
                    ),
                ),
            ],
            "hotspot operators",
        )
        return self._rows_of(data)

    async def create_hotspot_operator(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``username``, ``password``, ``portalIds`` (scope),
        ``permissions`` (issueVouchers|viewLogs|extendVouchers|...)."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/hotspot/operators",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_hotspot_operator(
        self, site_id: str, operator_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "hotspot operator",
            "PATCH",
            f"/sites/{site_id}/setting/hotspot/operators",
            config,
            row_id=operator_id,
        )

    async def delete_hotspot_operator(self, site_id: str, operator_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/hotspot/operators/{operator_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_sms_gateway_config(self, site_id: str) -> dict[str, Any]:
        """SMS provider settings used for SMS-auth captive portals."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/hotspot/smsGateway",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_sms_gateway_config(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``provider`` (twilio|aliyun|nexmo|...), ``apiKey``,
        ``apiSecret``, ``fromNumber``, ``messageTemplate``."""
        return await self._write_whole(
            "SMS gateway settings", "PUT", f"/sites/{site_id}/setting/hotspot/smsGateway", config
        )

    async def test_sms_gateway(
        self, site_id: str, *, recipient: str, message: str
    ) -> dict[str, Any]:
        """Send a probe SMS to ``recipient``."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/hotspot/smsGateway/test",
            json_data={"recipient": recipient, "message": message},
        )

    async def get_form_auth_fields(self, site_id: str, portal_id: str) -> list[dict[str, Any]]:
        """Custom form fields the captive-portal splash page asks for."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/portal/{portal_id}/formFields",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def update_form_auth_fields(
        self, site_id: str, portal_id: str, fields: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """``fields``: ordered list of ``{name, label, type
        (text|email|tel|select|checkbox), required, options[]}``."""
        result = await self._request(
            "PUT",
            f"/sites/{site_id}/setting/portal/{portal_id}/formFields",
            json_data={"fields": fields},
        )
        self._invalidate_on_write()
        return result

    async def list_free_auth_policies(self, site_id: str) -> list[dict[str, Any]]:
        """Pre-auth pass-through rules — like walled garden but for
        groups of clients (e.g. employees) that bypass the portal."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/portal/freeAuthPolicies",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_free_auth_policy(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``name``, ``sourceType`` (mac|macGroup|ipGroup|all),
        ``sourceId``, ``destType``, ``destId``, ``protocol``, ``ports``."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/portal/freeAuthPolicies",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_free_auth_policy(
        self, site_id: str, policy_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "free authentication policy",
            "PATCH",
            f"/sites/{site_id}/setting/portal/freeAuthPolicies",
            config,
            row_id=policy_id,
        )

    async def delete_free_auth_policy(self, site_id: str, policy_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/portal/freeAuthPolicies/{policy_id}",
        )
        self._invalidate_on_write()
        return result

    # ─────────────────────────────────────────────────────────────────
    # ADVANCED routing: VRRP / HA, static IPv6, BGP
    # ─────────────────────────────────────────────────────────────────

    async def get_vrrp_config(self, site_id: str) -> dict[str, Any]:
        """Virtual Router Redundancy Protocol — for HA gateway pairs."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/routing/vrrp",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_vrrp_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``enabled``, ``groups`` (list of {id, virtualIp,
        priority, advertInterval, authMode, authKey, preempt})."""
        return await self._write_whole(
            "VRRP settings", "PUT", f"/sites/{site_id}/setting/routing/vrrp", config
        )

    async def list_static_ipv6_routes(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/setting/routing/staticIpv6",
            cache_ttl=self.config.cache_ttl_config,
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def create_static_ipv6_route(
        self, site_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        """``config``: ``name``, ``destinationCidr``, ``nextHop``,
        ``interface``, ``metric``, ``enabled``."""
        result = await self._request(
            "POST",
            f"/sites/{site_id}/setting/routing/staticIpv6",
            json_data=config,
        )
        self._invalidate_on_write()
        return result

    async def update_static_ipv6_route(
        self, site_id: str, route_id: str, config: dict[str, Any]
    ) -> dict[str, Any]:
        return await self._write_whole(
            "static IPv6 route",
            "PATCH",
            f"/sites/{site_id}/setting/routing/staticIpv6",
            config,
            row_id=route_id,
        )

    async def delete_static_ipv6_route(self, site_id: str, route_id: str) -> dict[str, Any]:
        result = await self._request(
            "DELETE",
            f"/sites/{site_id}/setting/routing/staticIpv6/{route_id}",
        )
        self._invalidate_on_write()
        return result

    async def get_bgp_config(self, site_id: str) -> dict[str, Any]:
        """BGP config (Omada gateways with ER/ER-X firmware)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/setting/routing/bgp",
            cache_ttl=self.config.cache_ttl_config,
        )

    async def update_bgp_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """``config``: ``enabled``, ``asn``, ``routerId``, ``neighbors``
        (list of {peerIp, remoteAsn, password, holdTimer, keepalive,
        importPolicy, exportPolicy}), ``redistribute``."""
        return await self._write_whole(
            "BGP settings", "PUT", f"/sites/{site_id}/setting/routing/bgp", config
        )

    async def get_bgp_neighbors(self, site_id: str) -> list[dict[str, Any]]:
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/routing/bgp/neighbors",
        )
        return data if isinstance(data, list) else data.get("data", [])

    async def get_routing_table(
        self, site_id: str, *, family: str = "ipv4"
    ) -> list[dict[str, Any]]:
        """The routes that the site's gateway uses now: ``id``, ``destinationIp`` (a list),
        ``nextHop``, ``interfaceName`` and ``metric`` (class ``OsgRoutingVO``).

        ``insight/routing/{type}`` takes ``gateway`` or ``switch`` for its type, in 5.15.24.18
        as in 6.3.0.111, and answers -1001 to the "table" this asked for (E1313; lab 6.3.0.111,
        2026-12-29, a site without a gateway: an empty list). It knows no address family, so
        that is told by the destination."""
        rows = await self._paginated_request("GET", f"/sites/{site_id}/insight/routing/gateway")

        def of_family(row: dict[str, Any]) -> bool:
            to = row.get("destinationIp")
            first = to[0] if isinstance(to, list) and to else to
            return (":" in str(first or row.get("nextHop"))) == (family == "ipv6")

        return [row for row in rows if of_family(row)]

    # ─────────────────────────────────────────────────────────────────
    # Speed test, ALG verbs, advanced gateway features
    # ─────────────────────────────────────────────────────────────────

    async def run_gateway_speed_test(self, site_id: str, mac: str) -> dict[str, Any]:
        """Trigger a one-shot speed test from the gateway WAN."""
        return await self._request(
            "POST",
            f"/sites/{site_id}/cmd/gateways/{mac}/speedTest",
        )

    async def get_gateway_speed_test_result(self, site_id: str, mac: str) -> dict[str, Any]:
        """Last speed test result (download Mbps, upload Mbps, ping ms)."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/insight/gateways/{mac}/speedTestResult",
        )

    async def get_gateway_session_stats(self, site_id: str, mac: str) -> dict[str, Any]:
        """Active NAT session count, pps, top destinations."""
        return await self._request(
            "GET",
            f"/sites/{site_id}/insight/gateways/{mac}/sessions",
        )

    async def get_gateway_active_sessions(
        self, site_id: str, mac: str, *, limit: int = 200
    ) -> list[dict[str, Any]]:
        """Detailed connection table: src/dst/proto/state/age."""
        data = await self._request(
            "GET",
            f"/sites/{site_id}/insight/gateways/{mac}/sessions/list",
            params={"limit": limit},
        )
        return data if isinstance(data, list) else data.get("data", [])

    # ─────────────────────────────────────────────────────────────────
    # SNMP / Syslog forwarding (controller-level monitoring agents)
    # ─────────────────────────────────────────────────────────────────

    async def get_snmp_config(self, site_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """A site's SNMP settings.

        6.3 serves them at ``setting/snmp`` and answers -1600 for
        ``setting/monitoring/snmp`` (lab 6.3.0.111, 2026-12-15), which stays for a firmware
        without the first. ``fresh`` skips the cache: a write merges onto today's settings.
        """
        ttl = 0 if fresh else self.config.cache_ttl_config
        setting = f"/sites/{site_id}/setting"
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("snmp", lambda: self._request("GET", f"{setting}/snmp", cache_ttl=ttl)),
                (
                    "monitoring_snmp",
                    lambda: self._request("GET", f"{setting}/monitoring/snmp", cache_ttl=ttl),
                ),
            ],
            "the SNMP settings",
        )
        return result

    async def update_snmp_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Change a site's SNMP settings.

        6.3 takes them only whole, by PUT at ``setting/snmp`` (lab 6.3.0.111, 2026-12-15: a
        PATCH answers -1600, a PUT of one field -1001 "must not be null"), so the change is
        merged onto the settings read fresh and read back after the write. A firmware
        without ``setting/snmp`` gets the caller's body at ``setting/monitoring/snmp``.
        A contact or location for a controller without them (6.2) is refused unsent.

        A community or password of ``***redacted***`` (what FreeSDN's read shows in its
        place) is not a new one: it is dropped, so the stored one stays.
        """
        config = _without_marks(config)
        setting = f"/sites/{site_id}/setting"
        if not self._endpoint_unsupported("snmp"):
            try:
                stored = await self._request("GET", f"{setting}/snmp", cache_ttl=0)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("snmp", exc)
            else:
                _refuse_snmp_keys_this_controller_lacks(stored, config)
                written = await self._write_settings_whole(
                    "SNMP settings",
                    stored,
                    config,
                    send=lambda body: self._request("PUT", f"{setting}/snmp", json_data=body),
                    read_back=lambda: self._request("GET", f"{setting}/snmp", cache_ttl=0),
                    fallback_key="snmp_write",
                )
                if written is not _NEW_FORM_UNSERVED:
                    return written
        return await self._write_older_form(
            "monitoring_snmp", "PUT", f"{setting}/monitoring/snmp", config, "the SNMP settings"
        )

    async def _remote_log(self, site_id: str, *, fresh: bool = False) -> dict[str, Any]:
        """The ``remoteLog`` section of 6.3's site settings (``GET setting``)."""
        ttl = 0 if fresh else self.config.cache_ttl_config
        settings = await self._request("GET", f"/sites/{site_id}/setting", cache_ttl=ttl)
        section = settings.get("remoteLog") if isinstance(settings, dict) else None
        if not isinstance(section, dict):
            raise OmadaSiteSectionMissing(
                "this controller's site settings hold no remote log section", adapter_id="omada"
            )
        return section

    async def get_syslog_config(self, site_id: str) -> dict[str, Any]:
        """A site's remote logging (syslog) settings.

        6.3 keeps them in its site settings as ``remoteLog`` (enable, port, moreClientLog,
        and the server once it is on) and answers -1600 for ``setting/monitoring/syslog``
        (lab 6.3.0.111, 2026-12-15), which stays for a firmware without the first.
        """
        ttl = self.config.cache_ttl_config
        result: dict[str, Any] = await self._read_first_supported(
            [
                ("setting_remote_log", lambda: self._remote_log(site_id)),
                (
                    "monitoring_syslog",
                    lambda: self._request(
                        "GET", f"/sites/{site_id}/setting/monitoring/syslog", cache_ttl=ttl
                    ),
                ),
            ],
            "the remote logging settings",
        )
        return result

    async def update_syslog_config(self, site_id: str, config: dict[str, Any]) -> dict[str, Any]:
        """Change a site's remote logging (syslog) settings.

        6.3 takes ``remoteLog`` only whole, by PATCH of the site settings (lab 6.3.0.111,
        2026-12-15: one field alone answers -1001 "Remote log parameter [enable] should not
        be null"), so the change is merged onto the section read fresh and read back after
        the write. A firmware without it gets the caller's body at
        ``setting/monitoring/syslog``.
        """
        if not self._endpoint_unsupported("setting_remote_log"):
            try:
                stored = await self._remote_log(site_id, fresh=True)
            except OmadaUnsupportedEndpointError as exc:
                self._mark_endpoint_unsupported("setting_remote_log", exc)
            else:
                written = await self._write_settings_whole(
                    "remote logging settings",
                    stored,
                    config,
                    send=lambda body: self._request(
                        "PATCH", f"/sites/{site_id}/setting", json_data={"remoteLog": body}
                    ),
                    read_back=lambda: self._remote_log(site_id, fresh=True),
                    fallback_key="setting_remote_log_write",
                )
                if written is not _NEW_FORM_UNSERVED:
                    return written
        return await self._write_older_form(
            "monitoring_syslog",
            "PUT",
            f"/sites/{site_id}/setting/monitoring/syslog",
            config,
            "the remote logging settings",
        )

    async def _write_settings_whole(
        self,
        what: str,
        stored: Any,
        change: dict[str, Any],
        *,
        send: Callable[[dict[str, Any]], Awaitable[Any]],
        read_back: Callable[[], Awaitable[Any]],
        secrets_read_back: bool = False,
        fallback_key: str | None = None,
        may_be_unset: bool = False,
    ) -> Any:
        """Send ``change`` merged onto ``stored`` (the whole object the controller wants)
        and read it back: a value the controller did not keep is a failure, never a change
        made. Secret values (a password or community the controller may not read back) are
        not compared, unless ``secrets_read_back`` says this object reads them back (the
        failure names the key, never the value). A list read back in another order is not
        confirmed: whether its order means something is the setting's own.

        A secret the controller itself reads back masked is not sent as one, whether it
        stands in ``stored`` or came back in ``change``: the change is refused unsent.

        ``may_be_unset``: ``stored`` was read, so an empty one is an object nobody has set
        yet, and the change is sent alone.

        ``fallback_key`` is given by a caller with an older path for the change: a send
        this firmware answers -1600 wrote nothing, so it is remembered under that key and
        ``_NEW_FORM_UNSERVED`` answered (a 6.3 read served with its write refused went
        nowhere, tracked Medium 13); any other refusal is raised."""
        if not isinstance(stored, dict) or not (stored or may_be_unset):
            raise OmadaRefusedError(f"The controller's {what} could not be read; nothing was sent")
        if fallback_key is not None and self._endpoint_unsupported(fallback_key):
            return _NEW_FORM_UNSERVED
        body = _merged_settings(stored, change)
        if masked := sorted(_masked_in(body)):
            # Without a colon: a reply hides a text with a secret's name before one.
            raise OmadaRefusedError(
                f"The controller shows {', '.join(masked)} of the {what} only masked, and takes "
                "the whole object, so it has to be sent with the change. Nothing was sent."
            )
        try:
            result = await send(body)
        except OmadaUnsupportedEndpointError as exc:
            if fallback_key is None or not self._write_unserved(fallback_key, exc):
                raise
            return _NEW_FORM_UNSERVED
        self._invalidate_on_write()
        after = await read_back()

        def not_kept(*, any_order: bool) -> list[str]:
            return sorted(
                key
                for key, value in change.items()
                if not _setting_kept(
                    after.get(key) if isinstance(after, dict) else None,
                    value,
                    key,
                    secrets_read_back=secrets_read_back,
                    any_order=any_order,
                )
            )

        if unkept := not_kept(any_order=True):
            raise OmadaApiError(
                f"The controller answered the {what} write but did not keep: {', '.join(unkept)}"
            )
        if moved := not_kept(any_order=False):
            raise OmadaNotReadBackError(
                f"The controller took the {what} write but reads {', '.join(moved)} back in "
                "another order, so the change could not be confirmed"
            )
        return result

    async def _write_whole(
        self,
        what: str,
        method: str,
        path: str,
        config: dict[str, Any],
        *,
        row_id: str | None = None,
        id_key: str = "id",
        only_if_named: Collection[str] = (),
    ) -> dict[str, Any]:
        """Change the settings object at ``path``, or with ``row_id`` one row of the list
        there, sent whole (``_write_settings_whole``): 6.3 replaces what it is sent, so what
        a change does not name went back to its default. ``id_key``: what a row calls its id,
        where that is not ``id``.

        ``only_if_named``: keys that are read as something else than what a write takes, sent
        only when the change names them."""

        async def now() -> Any:
            answer = await self._request("GET", path, cache_ttl=0)
            if row_id is None:
                # ``data`` alone is how an answer that is no object arrives (``_request``).
                if isinstance(answer, dict) and answer.keys() == {"data"}:
                    return None if answer["data"] else {}
                return answer
            rows = self._rows_of(answer)
            if isinstance(answer, dict) and int(answer.get("totalRows") or 0) > len(rows):
                # Ten when no page is named (``/users``, lab 6.3.0.111; E1636).
                rows = await self._paginated_request("GET", path, page_size=100, cache_ttl=0)
            for row in rows:
                if isinstance(row, dict) and str(row_id) in (
                    str(row.get(id_key)),
                    str(row.get("id")),
                ):
                    return row
            raise OmadaNotFoundError(
                f"The {what} {row_id} is not on the controller", adapter_id="omada"
            )

        stored = await now()
        if only_if_named and isinstance(stored, dict):
            stored = {key: value for key, value in stored.items() if key not in only_if_named}
        target = path if row_id is None else f"{path}/{row_id}"
        result: dict[str, Any] = await self._write_settings_whole(
            what,
            stored,
            dict(config),
            send=lambda body: self._request(method, target, json_data=body),
            read_back=now,
            may_be_unset=row_id is None,
        )
        return result

    async def _write_older_form(
        self, endpoint: str, method: str, path: str, config: dict[str, Any], what: str
    ) -> Any:
        """The caller's body at the path firmware before 6.3 used, unless a write of this
        method there was answered -1600. Only -1600 is remembered, under the write's own
        method: an HTTP 404 can name a stale object, and a refused change says nothing
        of a create. The older read's memory (``endpoint``) is not consulted: a list GET
        answered HTTP 404 is remembered too, and it stopped every later older write on
        the controller until the process restarted (rows 117, 119)."""
        write_key = f"{endpoint}_write_{method.lower()}"
        if self._endpoint_unsupported(write_key):
            raise OmadaUnsupportedEndpointError(
                f"this controller firmware serves no known endpoint for {what}",
                adapter_id="omada",
            )
        try:
            result = await self._request(method, path, json_data=config)
        except OmadaUnsupportedEndpointError as exc:
            if exc.omada_error_code == OMADA_ERROR_UNSUPPORTED_PATH:
                self._mark_endpoint_unsupported(write_key, exc)
            raise
        self._invalidate_on_write()
        return result

    # =========================================================================
    # RAW PASSTHROUGH — escape hatch for any Omada API we have not typed
    # =========================================================================
    # The Omada Controller surface evolves faster than we can wrap it.
    # Operators who need an endpoint not exposed by a typed method can
    # call ``raw_call(method, path, body=...)`` and get the result.
    # The wrapper still goes through our auth + retry + reauth layer
    # so callers do not have to manage the cookie themselves.
    #
    # This is intentionally narrowly typed — body and response are both
    # ``dict | list`` with no schema validation. A real production caller
    # should validate the response shape with their own Pydantic model.

    async def raw_call(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | list[Any] | None = None,
        cache_ttl: int | None = None,
    ) -> Any:
        """Direct Omada v2 API call.

        ``path`` is relative to the controller's API root (e.g.
        ``/sites/{siteId}/setting/foo/bar``). The wrapper handles auth,
        retry on 401, and the standard response envelope unwrap.

        Examples::

            # GET an unwrapped endpoint:
            data = await client.raw_call("GET", f"/sites/{sid}/setting/exotic/v6Feature")

            # POST a config:
            await client.raw_call(
                "POST",
                f"/sites/{sid}/setting/foo/bar",
                body={"enabled": True, "name": "x"},
            )

        For unsupported methods (anything other than GET/POST/PUT/PATCH/
        DELETE) raise ``ValueError`` immediately so we don't open holes.
        """
        method_upper = method.upper()
        if method_upper not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise ValueError(f"raw_call only supports GET/POST/PUT/PATCH/DELETE; got {method!r}")
        # Normalise leading slash for callers
        if not path.startswith("/"):
            path = "/" + path
        # GET requests can opt into the existing cache layer.
        # ``body`` may legitimately be a JSON array (some Omada endpoints take
        # a top-level list, e.g. bulk port/setting payloads). httpx's ``json=``
        # serialises both dict and list, so forward either rather than silently
        # dropping a list to ``None`` (which would send an empty-body write).
        return await self._request(
            method_upper,
            path,
            params=params,
            json_data=body if isinstance(body, (dict, list)) else None,
            cache_ttl=cache_ttl if method_upper == "GET" else None,
        )
