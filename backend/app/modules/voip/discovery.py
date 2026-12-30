# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - VoIP Network Discovery Scanner
=============================================

GDMS-style network device discovery engine.

Scans networks for VoIP devices using multiple methods:
  - ARP scan: Fast MAC-based discovery using subnet sweep
  - HTTP probe: Detect Grandstream/Yealink web UIs
  - SIP OPTIONS: Probe SIP endpoints for registration info
  - Combined full scan: All methods merged & deduplicated

Designed for enterprise safety:
  - Respects concurrency limits (semaphore-bounded)
  - Timeout-guarded per-host probes
  - Non-intrusive (read-only queries)
  - Results stored in DB for review before onboarding
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import math
import re
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiohttp

from app.adapters.grandstream.constants import MAX_SIP_ACCOUNT, sip_account_p_values
from app.core.http_client import build_aiohttp_session, checked_connector
from app.core.security_utils import is_ssrf_blocked_ip
from app.core.tls_errors import failure_in_words
from app.core.url_host import url_host
from app.modules.voip.setting_secrets import CREDENTIAL_PVALUES

logger = logging.getLogger(__name__)

#: The factory default web login of Grandstream and Yealink phones. Tried ONLY
#: when an operator opts in for one scan (try_default_credentials): every wrong
#: guess counts toward the phone's admin lockout.
FACTORY_DEFAULT_LOGIN: dict[str, str] = {"username": "admin", "password": "admin"}

# =============================================================================
# Constants
# =============================================================================

# The ARP scan asks the operating system: Windows and Linux (the shipped image) differ.
_ON_WINDOWS = sys.platform == "win32"
_PROC_NET_ARP = Path("/proc/net/arp")
_PROC_NET_ROUTE = Path("/proc/net/route")

# Maximum concurrent probes to avoid network saturation
_MAX_CONCURRENT_PROBES = 50

# Per-host probe timeout (seconds)
_PROBE_TIMEOUT = 4.0

# Known VoIP vendor OUI prefixes (first 3 octets of MAC)
_VOIP_OUI_MAP: dict[str, str] = {
    # Grandstream
    "000b82": "grandstream",
    "c074ad": "grandstream",
    "7c2f80": "grandstream",
    # Yealink
    "805ec0": "yealink",
    "001565": "yealink",
    "805e4a": "yealink",
    # Polycom / Poly
    "0004f2": "polycom",
    "64167f": "polycom",
    # Cisco / Linksys IP Phones
    "001bd4": "cisco",
    "fcfbfb": "cisco",
    "0023eb": "cisco",
    # Fanvil
    "0c383e": "fanvil",
    # Snom
    "000413": "snom",
    # Obihai / Obi
    "9cadef": "obihai",
    # Digium/Sangoma
    "001fc6": "sangoma",
}

# The columns of voip.phones these are stored in (models.py)
_KEPT_LENGTHS = {
    "vendor": 100,
    "model": 100,
    "firmware_version": 50,
    "serial_number": 100,
    "sip_account": 255,
    "sip_registrar": 255,
}
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")

# HTTP paths to probe for VoIP phone web UIs
_HTTP_PROBE_PATHS = [
    # Grandstream
    ("/cgi-bin/api.values.get?request=P35", "grandstream"),
    # Yealink
    ("/servlet?m=mod_data&p=status-dev&q=load", "yealink"),
    # Generic SIP phone
    ("/", None),
]

# SIP OPTIONS request template
_SIP_OPTIONS_TEMPLATE = (
    "OPTIONS sip:{host}:{port} SIP/2.0\r\n"
    "Via: SIP/2.0/UDP {local_ip}:5060;branch=z9hG4bK-freesdn-disc\r\n"
    "From: <sip:scanner@freesdn.local>;tag=freesdn-scan\r\n"
    "To: <sip:{host}:{port}>\r\n"
    "Call-ID: freesdn-discovery@{local_ip}\r\n"
    "CSeq: 1 OPTIONS\r\n"
    "Max-Forwards: 0\r\n"
    "Content-Length: 0\r\n"
    "\r\n"
)


# =============================================================================
# Data Classes
# =============================================================================


@dataclass
class DiscoveredPhone:
    """Result from a single device probe."""

    ip_address: str
    mac_address: str | None = None
    vendor: str | None = None
    model: str | None = None
    firmware_version: str | None = None
    serial_number: str | None = None
    discovery_methods: list[str] = field(default_factory=list)
    sip_registered: bool = False
    sip_user_agent: str | None = None
    sip_account: str | None = None
    sip_registrar: str | None = None
    http_reachable: bool = False
    http_title: str | None = None
    authenticated: bool = False
    raw_data: dict[str, Any] = field(default_factory=dict)

    def merge(self, other: DiscoveredPhone) -> None:
        """Merge another probe result into this one (same IP)."""
        if other.mac_address and not self.mac_address:
            self.mac_address = other.mac_address
        if other.vendor and not self.vendor:
            self.vendor = other.vendor
        if other.model and not self.model:
            self.model = other.model
        if other.firmware_version and not self.firmware_version:
            self.firmware_version = other.firmware_version
        if other.serial_number and not self.serial_number:
            self.serial_number = other.serial_number
        if other.sip_registered:
            self.sip_registered = True
        if other.sip_user_agent:
            self.sip_user_agent = other.sip_user_agent
        if other.sip_account and not self.sip_account:
            self.sip_account = other.sip_account
        if other.sip_registrar and not self.sip_registrar:
            self.sip_registrar = other.sip_registrar
        if other.http_reachable:
            self.http_reachable = True
        if other.http_title:
            self.http_title = other.http_title
        if other.authenticated:
            self.authenticated = True
        for method in other.discovery_methods:
            if method not in self.discovery_methods:
                self.discovery_methods.append(method)
        self.raw_data.update(other.raw_data)

    def trim(self) -> None:
        """Keep what the phone's record can hold of what the device says of itself: one
        over-long model name, or a zero byte in it, failed the whole scan (E1500)."""
        for name, limit in _KEPT_LENGTHS.items():
            value = getattr(self, name)
            if value is not None:
                kept = str(value).replace("\x00", "").strip()[:limit]
                setattr(self, name, kept or None)
        if self.mac_address and not _MAC.fullmatch(self.mac_address):
            self.mac_address = None


# =============================================================================
# OUI / Vendor Detection
# =============================================================================


def identify_vendor_by_mac(mac: str) -> str | None:
    """Identify VoIP vendor from MAC address OUI prefix."""
    clean = mac.replace(":", "").replace("-", "").replace(".", "").lower()
    if len(clean) < 6:
        return None
    oui = clean[:6]
    return _VOIP_OUI_MAP.get(oui)


def is_voip_device_mac(mac: str) -> bool:
    """Check if MAC address belongs to a known VoIP vendor."""
    return identify_vendor_by_mac(mac) is not None


# =============================================================================
# ARP Scanner
# =============================================================================


async def arp_scan_subnet(
    subnet: str,
    semaphore: asyncio.Semaphore | None = None,
    until: float | None = None,
) -> list[DiscoveredPhone]:
    """
    Scan a subnet for VoIP devices using ARP table inspection.

    Strategy:
    1. Ping the subnet's hosts on this machine's own networks to fill the ARP table
    2. Read ARP table and filter for known VoIP OUIs
    3. Return discovered phones

    This is cross-platform (uses subprocess for arp commands). No ping is started after
    ``until`` (``time.monotonic``); the table is read then as well.
    """
    sem = semaphore or asyncio.Semaphore(_MAX_CONCURRENT_PROBES)
    results: list[DiscoveredPhone] = []

    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        logger.error("Invalid subnet: %s", subnet)
        return results

    # Limit scan to /16 max (65534 hosts) to prevent abuse
    if network.num_addresses > 65536:
        logger.error("Subnet too large: %s (%d hosts)", subnet, network.num_addresses)
        return results

    # Step 1: Concurrent ping sweep to populate ARP cache
    logger.info("Starting ARP scan of %s (%d hosts)", subnet, network.num_addresses - 2)

    # One request, a short wait: Windows counts it in milliseconds, Linux in seconds.
    # Windows' options on Linux made ping refuse every address (E198).
    ping_options = ("-n", "1", "-w", "500") if _ON_WINDOWS else ("-c", "1", "-W", "1")

    async def ping_host(ip: str) -> None:
        async with sem:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ping",
                    *ping_options,
                    str(ip),
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except (TimeoutError, OSError):
                pass

    # Ping all hosts concurrently
    # SSRF guard: drop loopback / link-local / metadata / multicast / reserved
    # IPs before any credentialed probe, even if a network slipped past the
    # schema validator. RFC1918 LAN hosts (the real targets) pass through.
    hosts = [str(h) for h in network.hosts() if not is_ssrf_blocked_ip(str(h))]
    hosts = await _hosts_seen_by_arp(hosts)
    # Process in batches to avoid overwhelming the system
    batch_size = 200
    for i in range(0, len(hosts), batch_size):
        if until is not None and time.monotonic() >= until:
            break
        batch = hosts[i : i + batch_size]
        await asyncio.gather(*[ping_host(ip) for ip in batch])

    # Step 2: Read ARP table
    arp_entries = await _read_arp_table()

    # Step 3: Filter for VoIP OUIs
    for ip, mac in arp_entries.items():
        # Only consider IPs in our target subnet
        try:
            if ipaddress.ip_address(ip) not in network:
                continue
        except ValueError:
            continue

        vendor = identify_vendor_by_mac(mac)
        if vendor:
            results.append(
                DiscoveredPhone(
                    ip_address=ip,
                    mac_address=_normalize_mac(mac),
                    vendor=vendor,
                    discovery_methods=["arp_scan"],
                )
            )

    logger.info("ARP scan of %s found %d VoIP devices", subnet, len(results))
    return results


async def _hosts_seen_by_arp(hosts: list[str]) -> list[str]:
    """The hosts on this machine's own networks: an ARP table never holds another.

    In the shipped stack the worker is on Docker's network, not on the LAN: pinging a
    /18 of phones took more than half of the scan's time and could find nothing (E198).
    All of them where the networks cannot be read (Windows).
    """
    if _ON_WINDOWS:
        return hosts
    try:
        table = await asyncio.to_thread(_PROC_NET_ROUTE.read_text)
    except OSError as exc:
        logger.warning("Failed to read this machine's networks: %s", exc)
        return hosts
    networks = _parse_proc_net_route(table)
    return [h for h in hosts if any(ipaddress.ip_address(h) in net for net in networks)]


def _parse_proc_net_route(text: str) -> list[ipaddress.IPv4Network]:
    """The networks Linux reaches without a gateway (``/proc/net/route``).

    Columns: interface, destination, gateway, flags, ..., mask (the 8th); addresses are
    hexadecimal in the machine's byte order. Flag 0x2 is a route through a gateway.
    """
    networks: list[ipaddress.IPv4Network] = []
    for line in text.splitlines()[1:]:
        columns = line.split()
        with contextlib.suppress(ValueError, IndexError):
            address, mask = (
                ipaddress.IPv4Address(int(columns[i], 16).to_bytes(4, sys.byteorder))
                for i in (1, 7)
            )
            if int(mask) and not int(columns[3], 16) & 0x2:
                networks.append(ipaddress.IPv4Network(f"{address}/{mask}"))
    return networks


async def _read_arp_table() -> dict[str, str]:
    """Read the system ARP table. Returns {ip: mac} dict."""
    entries: dict[str, str] = {}

    if not _ON_WINDOWS:
        # The kernel's own table: Linux's ``arp -a`` prints another layout, which the
        # pattern below never matched (E198).
        try:
            return _parse_proc_net_arp(await asyncio.to_thread(_PROC_NET_ARP.read_text))
        except OSError as exc:
            logger.warning("Failed to read ARP table: %s", exc)
            return entries

    try:
        # Windows: arp -a
        proc = await asyncio.create_subprocess_exec(
            "arp",
            "-a",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=10.0)
        output = stdout.decode("utf-8", errors="replace")

        # Parse Windows ARP output: "  192.168.1.1     00-0b-82-xx-xx-xx     dynamic"
        for line in output.splitlines():
            match = re.match(
                r"\s*([\d.]+)\s+([\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2}[:-]"
                r"[\da-fA-F]{2}[:-][\da-fA-F]{2}[:-][\da-fA-F]{2})\s+",
                line,
            )
            if match:
                ip_addr = match.group(1)
                mac_addr = match.group(2)
                if mac_addr.lower() not in ("ff-ff-ff-ff-ff-ff", "00-00-00-00-00-00"):
                    entries[ip_addr] = mac_addr

    except (TimeoutError, OSError, FileNotFoundError) as exc:
        logger.warning("Failed to read ARP table: %s", exc)

    return entries


def _parse_proc_net_arp(text: str) -> dict[str, str]:
    """Linux's own ARP table (``/proc/net/arp``) as {ip: mac}.

    Columns: address, hardware type, flags, hardware address, mask, device. Flag 0x2 is
    a complete entry; one still being asked for reads 00:00:00:00:00:00.
    """
    entries: dict[str, str] = {}
    for line in text.splitlines()[1:]:
        columns = line.split()
        if len(columns) < 4 or columns[3] == "00:00:00:00:00:00":
            continue
        with contextlib.suppress(ValueError):
            if int(columns[2], 16) & 0x2:
                entries[columns[0]] = columns[3]
    return entries


# =============================================================================
# HTTP Probe
# =============================================================================


async def http_probe_host(
    ip: str,
    semaphore: asyncio.Semaphore | None = None,
    timeout: float = _PROBE_TIMEOUT,
    credentials: dict[str, str] | None = None,
    try_default_credentials: bool = False,
) -> DiscoveredPhone | None:
    """
    Probe a single IP for VoIP phone web UI via HTTP.

    Tries known vendor-specific paths and falls back to generic detection.

    Args:
        credentials: {"username": ..., "password": ...} for phone web UI login.
            Without them the probe only IDENTIFIES the phone from unauthenticated
            requests and never attempts a login.
        try_default_credentials: explicit per-scan opt-in to also try the
            factory default login (admin/admin). Off by default: phones lock
            their admin account after failed logins, and a scan would otherwise
            spray a default password across the network.
    """
    sem = semaphore or asyncio.Semaphore(_MAX_CONCURRENT_PROBES)
    creds = credentials or (dict(FACTORY_DEFAULT_LOGIN) if try_default_credentials else None)
    async with sem:
        conn = checked_connector(ssl=False)
        client_timeout = aiohttp.ClientTimeout(total=timeout, connect=2.0)
        # CookieJar(unsafe=True) required for Grandstream phones — they set
        # session-role / session-identity cookies over plain HTTP and the
        # default safe jar rejects non-HTTPS Set-Cookie headers.
        jar = aiohttp.CookieJar(unsafe=True)

        async with build_aiohttp_session(
            connector=conn,
            timeout=client_timeout,
            cookie_jar=jar,
            same_host_redirects=True,
        ) as session:
            # Try Grandstream API first (most reliable detection)
            result = await _probe_grandstream(session, ip, creds, try_default_credentials)
            if result:
                return result

            # Try Yealink
            result = await _probe_yealink(session, ip, creds)
            if result:
                return result

            # Try generic HTTP (check page title for phone keywords)
            result = await _probe_generic_http(session, ip)
            if result:
                return result

    return None


async def _probe_grandstream(
    session: aiohttp.ClientSession,
    ip: str,
    credentials: dict[str, str] | None = None,
    try_default_credentials: bool = False,
) -> DiscoveredPhone | None:
    """Probe for Grandstream phone web UI with full login support.

    Multi-phase discovery approach (based on reverse-engineered GWT/SJCL flow):

    Phase 1: Unauthenticated device identification
      - P67 = MAC address (always accessible)
      - P68 = firmware version (always accessible)
      - /cgi-bin/metaconfig_get = full config schema (model inference)

    Phase 2: Challenge-response login via /cgi-bin/access + /cgi-bin/dologin
      - Step 1: POST /cgi-bin/access  body=access=SHA256(username) → challenge token
      - Step 2: POST /cgi-bin/dologin body=username=<user>&password=SHA256(password+token) → SID
      - Session cookies (session-role, session-identity) stored via CookieJar

    Phase 3: Authenticated data retrieval
      - SIP account P-values (P35/userid, P47/server, P3/subscriber, P270/name)
      - /cgi-bin/api-get_accounts?registered=true for SIP registration

    Phase 4: GWT JavaScript fallback for model detection
    """
    import hashlib
    import json as _json

    # No credentials: identify only (phase 1 and 4), never log in.
    username = (credentials or {}).get("username") or ""
    password = (credentials or {}).get("password") or ""

    phone = DiscoveredPhone(
        ip_address=ip,
        vendor="grandstream",
        http_reachable=True,
        discovery_methods=["http_probe"],
    )

    # Correct P-value map (verified by /cgi-bin/metaconfig_get analysis):
    # P67  = MAC address (always accessible without auth)
    # P68  = firmware version (always accessible without auth)
    # P35  = account.1.sip.userid (SIP User ID for account 1)
    # P47  = account.1.sip.server.1.address (SIP server)
    # P3   = account.1.sip.subscriber.name
    # P270 = account.1.name (account display name)
    # P36  = account.1.sip.subscriber.userid
    # P34  = account.1.sip.subscriber.password
    # P31  = account.1.sip.registration (Yes/No)
    # P130 = account.1.sip.transport (UDP/TCP/TLS)
    _IDENTITY_PVALUES = "P67:P68"
    _SIP_PVALUES = "P35:P47:P3:P270:P271:P31:P130:P36"
    _ALL_PVALUES = f"{_IDENTITY_PVALUES}:{_SIP_PVALUES}"

    # Browser-like headers required by Grandstream lighttpd CGI
    _BROWSER_HEADERS = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"http://{url_host(ip)}/",
        "Origin": f"http://{url_host(ip)}",
        "User-Agent": "Mozilla/5.0 (FreeSDN VoIP Discovery)",
    }

    def _apply_pvalues(body_text: str) -> None:
        """Extract P-values from JSON or key=value format."""
        try:
            data = _json.loads(body_text)
            if isinstance(data, dict) and "body" in data:
                body_dict = data["body"]
                if isinstance(body_dict, dict):
                    for key, val in body_dict.items():
                        if not val:
                            continue
                        key_upper = key.strip().upper()
                        # Device identity
                        if key_upper == "P67":
                            phone.mac_address = _normalize_mac(val)
                        elif key_upper == "P68":
                            phone.firmware_version = val
                        # SIP account 1
                        elif key_upper == "P35":
                            # account.1.sip.userid
                            if not phone.sip_account:
                                phone.sip_account = val
                        elif key_upper == "P47":
                            # account.1.sip.server.1.address
                            phone.sip_registrar = val
                        elif key_upper in ("P3", "P270", "P271"):
                            # subscriber name / account name
                            if not phone.sip_account and val:
                                phone.sip_account = val
                        elif key_upper == "P31":
                            # account.1.sip.registration = "Yes"/"No"
                            if val.lower() == "yes":
                                phone.sip_registered = True
                        elif key_upper == "P36":
                            # subscriber userid — fallback for sip_account
                            if not phone.sip_account and val:
                                phone.sip_account = val
                        phone.raw_data[key_upper] = val
                    return
        except (ValueError, KeyError):
            pass

        # Fallback: line-based key=value (older firmware)
        for line in body_text.splitlines():
            line = line.strip()
            if "=" in line:
                key, _, val = line.partition("=")
                key, val = key.strip().upper(), val.strip()
                if not val:
                    continue
                if key == "P67":
                    phone.mac_address = _normalize_mac(val)
                elif key == "P68":
                    phone.firmware_version = val
                elif key == "P35":
                    if not phone.sip_account:
                        phone.sip_account = val
                elif key == "P47":
                    phone.sip_registrar = val
                elif key in ("P3", "P270", "P271"):
                    if not phone.sip_account and val:
                        phone.sip_account = val
                elif key == "P31" and val.lower() == "yes":
                    phone.sip_registered = True
                phone.raw_data[key] = val

    def _infer_model_from_metaconfig(mc_data: list[dict]) -> str | None:
        """Infer Grandstream model from metaconfig_get config schema.

        Different models expose different numbers of SIP accounts and features:
        - GXP2170: 6 accounts, 209 VPK entries, Bluetooth
        - GXP2160: 6 accounts, fewer VPKs, no Bluetooth
        - GXP2140: 4 accounts
        - GXP1625: 2 accounts
        - GRP2614: 4 accounts, Wi-Fi
        """
        if not mc_data:
            return None
        aliases = {item.get("alias", "") for item in mc_data}
        num_accounts = sum(1 for a in aliases if a.startswith("account.") and a.endswith(".name"))
        has_bluetooth = any("bluetooth" in a for a in aliases)
        has_vpk = sum(1 for a in aliases if a.startswith("pks.vpk"))
        has_wifi = any("wifi" in a.lower() for a in aliases)

        if num_accounts >= 6:
            if has_bluetooth and has_vpk > 200:
                return "GXP2170"
            return "GXP2160"
        elif num_accounts >= 4:
            if has_wifi:
                return "GRP2614"
            return "GXP2140"
        elif num_accounts >= 2:
            return "GXP1625"
        return "Grandstream"

    try:
        api_url = f"http://{url_host(ip)}/cgi-bin/api.values.get"

        # ── Phase 1: Unauthenticated device identification ──────────────
        # P67 (MAC) and P68 (firmware) are always accessible
        async with session.get(api_url, params={"request": _IDENTITY_PVALUES}) as resp:
            if resp.status != 200:
                return None
            body = await resp.text()
            _apply_pvalues(body)

        # Any web server answers 200 to some URL. Only a device that returned a
        # Grandstream MAC or firmware value is a Grandstream phone; nothing
        # credentialed (the challenge login, which hands a hash of the password
        # to the device, or Basic auth) goes anywhere else (found in review of
        # 26.11.3).
        if not (phone.mac_address or phone.firmware_version):
            return None

        if phone.mac_address:
            logger.debug(
                "Grandstream %s: MAC=%s FW=%s (unauthenticated P67/P68)",
                ip,
                phone.mac_address,
                phone.firmware_version,
            )

        # Try metaconfig_get for model inference (no auth required)
        try:
            async with session.get(f"http://{url_host(ip)}/cgi-bin/metaconfig_get") as mc_resp:
                if mc_resp.status == 200:
                    mc_text = await mc_resp.text()
                    try:
                        mc_data = _json.loads(mc_text)
                        if isinstance(mc_data, list) and len(mc_data) > 100:
                            phone.model = _infer_model_from_metaconfig(mc_data)
                            phone.raw_data["_metaconfig_items"] = len(mc_data)
                            logger.debug(
                                "Grandstream %s: model=%s (inferred from %d config items)",
                                ip,
                                phone.model,
                                len(mc_data),
                            )
                    except (ValueError, KeyError):
                        pass
        except (TimeoutError, aiohttp.ClientError):
            pass

        # Try to get SIP P-values (may work without auth on some firmware)
        try:
            async with session.get(api_url, params={"request": _SIP_PVALUES}) as sip_resp:
                if sip_resp.status == 200:
                    sip_body = await sip_resp.text()
                    _apply_pvalues(sip_body)
        except (TimeoutError, aiohttp.ClientError):
            pass

        # If we have model and SIP info, we're done (no auth needed)
        if phone.model and phone.sip_account:
            return phone

        # ── Phase 2: Challenge-response login ───────────────────────
        # Reverse-engineered from GWT/SJCL JavaScript (SignInPresenter):
        # Step 1: POST /cgi-bin/access  body=access=SHA256(username)
        #         → {"response":"success","body":"<31-char-token>"}
        # Step 2: POST /cgi-bin/dologin body=username=<user>&password=SHA256(password+token)
        #         → {"response":"success","body":{"sid":"...","role":"admin",...}}
        # The phone also sets session-role + session-identity cookies via
        # Set-Cookie headers; subsequent authenticated requests rely on these.
        passwords_to_try = [password] if username and password else []
        if try_default_credentials and FACTORY_DEFAULT_LOGIN["password"] not in passwords_to_try:
            # Only on the operator's explicit opt-in, and only for the default
            # account name: a wrong guess counts toward the phone's lockout.
            if not username:
                username = FACTORY_DEFAULT_LOGIN["username"]
            passwords_to_try.append(FACTORY_DEFAULT_LOGIN["password"])

        sid = ""
        for pw in passwords_to_try:
            try:
                login_headers = {
                    **_BROWSER_HEADERS,
                    "Content-Type": "application/x-www-form-urlencoded",
                }

                # Step 1: Request challenge token from /cgi-bin/access
                access_hash = hashlib.sha256(username.encode("utf-8")).hexdigest()
                async with session.post(
                    f"http://{url_host(ip)}/cgi-bin/access",
                    data=f"access={access_hash}",
                    headers=login_headers,
                ) as access_resp:
                    if access_resp.status != 200:
                        continue
                    access_text = await access_resp.text()
                    access_data = _json.loads(access_text)
                    if access_data.get("response") != "success":
                        continue
                    token = access_data.get("body", "")
                    if not token or not isinstance(token, str):
                        continue

                # Step 2: Login with SHA256(password + token)
                login_hash = hashlib.sha256((pw + token).encode("utf-8")).hexdigest()
                login_body = f"username={username}&password={login_hash}"

                async with session.post(
                    f"http://{url_host(ip)}/cgi-bin/dologin",
                    data=login_body,
                    headers=login_headers,
                ) as login_resp:
                    if login_resp.status != 200:
                        continue
                    login_text = await login_resp.text()
                    login_data = _json.loads(login_text)
                    if login_data.get("response") != "success":
                        continue
                    resp_body = login_data.get("body", {})
                    if isinstance(resp_body, dict):
                        sid = resp_body.get("sid", "")
                        # session cookies are set automatically by CookieJar

                if sid:
                    phone.authenticated = True
                    logger.debug("Grandstream %s: login success (sid=%s...)", ip, sid[:8])
                    break
            except (TimeoutError, aiohttp.ClientError, OSError, ValueError, KeyError):
                continue

        # ── Phase 3: Authenticated data retrieval ───────────────────────
        # Session cookies (session-role, session-identity) are already stored
        # in the CookieJar from the dologin Set-Cookie headers.
        if sid:
            # Fetch SIP P-values — cookies sent automatically by CookieJar
            try:
                async with session.get(
                    api_url,
                    params={"request": _ALL_PVALUES},
                    headers=_BROWSER_HEADERS,
                ) as auth_resp:
                    if auth_resp.status == 200:
                        auth_body = await auth_resp.text()
                        _apply_pvalues(auth_body)
            except (TimeoutError, aiohttp.ClientError):
                pass

            # Try api-get_accounts for SIP registration status
            try:
                async with session.get(
                    f"http://{url_host(ip)}/cgi-bin/api-get_accounts",
                    params={"registered": "true"},
                    headers=_BROWSER_HEADERS,
                ) as acct_resp:
                    if acct_resp.status == 200:
                        acct_text = await acct_resp.text()
                        try:
                            acct_data = _json.loads(acct_text)
                            if isinstance(acct_data, dict):
                                acct_body = acct_data.get("body", {})
                                if isinstance(acct_body, list):
                                    # An empty list is an answer too: none is registered.
                                    phone.sip_registered = bool(acct_body)
                                    phone.raw_data["_registered_accounts"] = acct_body
                                elif isinstance(acct_body, dict):
                                    phone.raw_data["_accounts_info"] = acct_body
                        except (ValueError, KeyError):
                            pass
            except (TimeoutError, aiohttp.ClientError):
                pass
        else:
            # No session — try HTTP Basic Auth as fallback
            for pw in passwords_to_try:
                try:
                    basic_auth = aiohttp.BasicAuth(username, pw)
                    async with session.get(
                        api_url,
                        params={"request": _ALL_PVALUES},
                        auth=basic_auth,
                    ) as auth_resp:
                        if auth_resp.status == 200:
                            auth_body = await auth_resp.text()
                            _apply_pvalues(auth_body)
                            if phone.sip_account:
                                phone.authenticated = True
                                break
                except (TimeoutError, aiohttp.ClientError):
                    pass

        if phone.model and (phone.mac_address or phone.sip_account):
            logger.debug(
                "Grandstream %s: model=%s mac=%s sip=%s auth=%s",
                ip,
                phone.model,
                phone.mac_address,
                phone.sip_account,
                phone.authenticated,
            )
            return phone

        # ── Phase 4: GWT JavaScript fallback for model detection ────────
        if not phone.model:
            try:
                async with session.get(f"http://{url_host(ip)}/") as root_resp:
                    if root_resp.status == 200:
                        html = await root_resp.text()
                        import re as _re

                        # Check if this is a Grandstream GWT app
                        if "webapp.nocache.js" in html:
                            # Find the GWT permutation JS file
                            nocache_url = f"http://{url_host(ip)}/webapp/webapp.nocache.js"
                            try:
                                async with session.get(nocache_url) as nc_resp:
                                    if nc_resp.status == 200:
                                        nc_text = await nc_resp.text()
                                        perm_match = _re.search(r"([A-F0-9]{32})", nc_text)
                                        if perm_match:
                                            perm_hash = perm_match.group(1)
                                            cache_url = (
                                                f"http://{url_host(ip)}/webapp/{perm_hash}.cache.js"
                                            )
                                            async with session.get(cache_url) as cache_resp:
                                                if cache_resp.status == 200:
                                                    cache_text = await cache_resp.text()
                                                    model_match = _re.search(
                                                        r"\b(GXP\d{4}|GRP\d{4}"
                                                        r"|GXV\d{4}|DP\d{3,4}"
                                                        r"|WP\d{3,4}|HT\d{3})\b",
                                                        cache_text,
                                                    )
                                                    if model_match:
                                                        phone.model = model_match.group(1)
                            except (TimeoutError, aiohttp.ClientError):
                                pass

                        # Also check generic JS files
                        if not phone.model:
                            js_files = _re.findall(r'src="([^"]*\.js[^"]*)"', html)
                            for js_path in js_files[:3]:
                                js_url = (
                                    f"http://{url_host(ip)}/{js_path}"
                                    if not js_path.startswith("/")
                                    else f"http://{url_host(ip)}{js_path}"
                                )
                                try:
                                    async with session.get(js_url) as js_resp:
                                        if js_resp.status == 200:
                                            js_text = await js_resp.text()
                                            model_match = _re.search(
                                                r"\b(GXP\d{4}|GRP\d{4}"
                                                r"|GXV\d{4}|DP\d{3,4}"
                                                r"|WP\d{3,4}|HT\d{3})\b",
                                                js_text,
                                            )
                                            if model_match:
                                                phone.model = model_match.group(1)
                                                break
                                except (TimeoutError, aiohttp.ClientError):
                                    pass
            except (TimeoutError, aiohttp.ClientError, OSError):
                pass

        # Always return the phone — we at least know it's Grandstream
        if phone.model:
            logger.debug("Grandstream %s: model=%s (GWT JS fallback)", ip, phone.model)
        elif phone.mac_address or phone.firmware_version:
            logger.debug(
                "Grandstream %s: identified (MAC=%s, FW=%s) but model unknown",
                ip,
                phone.mac_address,
                phone.firmware_version,
            )
        else:
            logger.debug(
                "Grandstream %s: vendor detected but no details retrieved",
                ip,
            )

        return phone

    except (TimeoutError, aiohttp.ClientError, OSError):
        pass
    return None


async def _probe_yealink(
    session: aiohttp.ClientSession,
    ip: str,
    credentials: dict[str, str] | None = None,
) -> DiscoveredPhone | None:
    """Probe for Yealink phone web UI; logs in only with the credentials given."""
    attempts: list[aiohttp.BasicAuth | None] = [None]
    if credentials and credentials.get("username") and credentials.get("password"):
        attempts.append(aiohttp.BasicAuth(credentials["username"], credentials["password"]))
    try:
        url = f"http://{url_host(ip)}/servlet"
        params = {"m": "mod_data", "p": "status-dev", "q": "load"}

        # Try unauthenticated first, then with basic auth if we were given any
        # -- but only to a device whose unauthenticated answer names Yealink:
        # the scan's credentials used to go to every host on the network that
        # did not answer with a Yealink page (found in review of 26.11.3).
        looks_like_yealink = False
        for auth in attempts:
            if auth is not None and not looks_like_yealink:
                break
            try:
                async with session.get(url, params=params, auth=auth) as resp:
                    if auth is None and resp.status == 401:
                        hint = " ".join(
                            (
                                resp.headers.get("WWW-Authenticate", ""),
                                resp.headers.get("Server", ""),
                            )
                        ).lower()
                        looks_like_yealink = "yealink" in hint
                    if resp.status == 200:
                        body = await resp.text()
                        if "Yealink" in body or "yealink" in body:
                            phone = DiscoveredPhone(
                                ip_address=ip,
                                vendor="yealink",
                                http_reachable=True,
                                authenticated=auth is not None,
                                discovery_methods=["http_probe"],
                            )
                            # Try to extract model/firmware from response
                            model_match = re.search(r'"model"\s*:\s*"([^"]+)"', body)
                            if model_match:
                                phone.model = model_match.group(1)
                            fw_match = re.search(r'"firmware"\s*:\s*"([^"]+)"', body)
                            if fw_match:
                                phone.firmware_version = fw_match.group(1)
                            mac_match = re.search(r'"mac"\s*:\s*"([^"]+)"', body)
                            if mac_match:
                                phone.mac_address = _normalize_mac(mac_match.group(1))
                            # SIP registration status from Yealink servlet
                            sip_match = re.search(r'"sip_server"\s*:\s*"([^"]+)"', body)
                            if sip_match:
                                phone.sip_registrar = sip_match.group(1)
                            reg_match = re.search(r'"sip_register"\s*:\s*"([^"]+)"', body)
                            if reg_match and reg_match.group(1).lower() in (
                                "registered",
                                "yes",
                                "1",
                            ):
                                phone.sip_registered = True
                            acct_match = re.search(r'"sip_user"\s*:\s*"([^"]+)"', body)
                            if acct_match:
                                phone.sip_account = acct_match.group(1)
                            return phone
                    elif resp.status == 401 and auth is None:
                        continue  # Try with auth
                    else:
                        break
            except (TimeoutError, aiohttp.ClientError):
                break  # Network issue, don't retry
    except (TimeoutError, aiohttp.ClientError, OSError):
        pass
    return None


async def _probe_generic_http(session: aiohttp.ClientSession, ip: str) -> DiscoveredPhone | None:
    """Generic HTTP probe — check page title for VoIP keywords."""
    try:
        # No redirects: a device answering the scan could point the probe at
        # any internal address the scan's own address check excluded.
        async with session.get(f"http://{url_host(ip)}/", allow_redirects=False) as resp:
            if resp.status == 200:
                body = await resp.text(encoding="utf-8", errors="replace")
                body_lower = body.lower()

                # Check for phone-related keywords in title or body
                phone_keywords = [
                    "ip phone",
                    "sip phone",
                    "voip phone",
                    "grandstream",
                    "yealink",
                    "polycom",
                    "fanvil",
                    "cisco ip phone",
                    "snom",
                ]
                for keyword in phone_keywords:
                    if keyword in body_lower:
                        # Try to extract title
                        title_match = re.search(r"<title>([^<]+)</title>", body, re.I)
                        title = title_match.group(1).strip() if title_match else None

                        # Guess vendor from keyword
                        vendor = None
                        for v in ("grandstream", "yealink", "polycom", "fanvil", "cisco", "snom"):
                            if v in body_lower:
                                vendor = v
                                break

                        return DiscoveredPhone(
                            ip_address=ip,
                            vendor=vendor,
                            http_reachable=True,
                            http_title=title,
                            discovery_methods=["http_probe"],
                        )
    except (TimeoutError, aiohttp.ClientError, OSError):
        pass
    return None


# =============================================================================
# SIP OPTIONS Probe
# =============================================================================


async def sip_probe_host(
    ip: str,
    port: int = 5060,
    semaphore: asyncio.Semaphore | None = None,
    timeout: float = _PROBE_TIMEOUT,
) -> DiscoveredPhone | None:
    """
    Send SIP OPTIONS to a host and parse the response.

    Extracts User-Agent (device model/firmware) and contact info
    from the SIP response headers.
    """
    sem = semaphore or asyncio.Semaphore(_MAX_CONCURRENT_PROBES)
    async with sem:
        try:
            # Get local IP for Via header
            local_ip = await _get_local_ip()

            message = _SIP_OPTIONS_TEMPLATE.format(
                host=url_host(ip), port=port, local_ip=local_ip
            ).encode("utf-8")

            transport, protocol = await asyncio.wait_for(
                asyncio.get_running_loop().create_datagram_endpoint(
                    lambda: _SIPProbeProtocol(),
                    remote_addr=(ip, port),
                ),
                timeout=2.0,
            )
            try:
                transport.sendto(message)
                response = await asyncio.wait_for(protocol.response_future, timeout=timeout)
            finally:
                transport.close()

            if response:
                return _parse_sip_response(ip, response)

        except (TimeoutError, OSError, Exception) as exc:
            logger.debug("SIP probe failed for %s:%d: %s", ip, port, exc)

    return None


class _SIPProbeProtocol(asyncio.DatagramProtocol):
    """Simple UDP protocol for SIP OPTIONS probe."""

    def __init__(self) -> None:
        self.response_future: asyncio.Future[bytes | None] = (
            asyncio.get_running_loop().create_future()
        )

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.response_future.done():
            self.response_future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.response_future.done():
            self.response_future.set_result(None)

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.response_future.done():
            self.response_future.set_result(None)


def _parse_sip_response(ip: str, data: bytes) -> DiscoveredPhone | None:
    """Parse a SIP response for device info.

    Extracts:
    - User-Agent (vendor/model/firmware)
    - Server header
    - Contact header (the account it answers as)
    - Allow header (supported SIP methods)
    - Response status code (200=responsive, 401=auth required, etc.)

    Not whether it is registered: a phone answers OPTIONS and names its contact with no
    PBX in reach as well, and every one that answered was shown as registered (E1508).
    """
    try:
        text = data.decode("utf-8", errors="replace")
        lines = text.split("\r\n")

        if not lines or not lines[0].startswith("SIP/2.0"):
            return None

        # Parse status code from first line: "SIP/2.0 200 OK"
        status_parts = lines[0].split(" ", 2)
        sip_status_code = int(status_parts[1]) if len(status_parts) >= 2 else 0

        phone = DiscoveredPhone(
            ip_address=ip,
            discovery_methods=["sip_probe"],
        )
        phone.raw_data["sip_status_code"] = sip_status_code

        for line in lines[1:]:
            if ":" not in line:
                continue
            header, _, value = line.partition(":")
            header = header.strip().lower()
            value = value.strip()

            if header == "user-agent":
                phone.sip_user_agent = value
                vendor, model, fw = _parse_sip_user_agent(value)
                if vendor:
                    phone.vendor = vendor
                if model:
                    phone.model = model
                if fw:
                    phone.firmware_version = fw
            elif header == "server":
                phone.raw_data["sip_server"] = value
                # Also parse server header for vendor/model if User-Agent missing
                if not phone.sip_user_agent:
                    phone.sip_user_agent = value
                    vendor, model, fw = _parse_sip_user_agent(value)
                    if vendor and not phone.vendor:
                        phone.vendor = vendor
                    if model and not phone.model:
                        phone.model = model
                    if fw and not phone.firmware_version:
                        phone.firmware_version = fw
            elif header == "contact":
                # e.g. <sip:1001@192.0.2.10:5060>
                phone.raw_data["sip_contact"] = value
                contact_match = re.search(r"sip:([^@]+)@", value)
                if contact_match:
                    phone.sip_account = contact_match.group(1)
            elif header == "allow":
                phone.raw_data["sip_allow"] = value

        return phone

    except Exception:
        return None


def _parse_sip_user_agent(ua: str) -> tuple[str | None, str | None, str | None]:
    """Extract vendor, model, firmware from SIP User-Agent header."""
    ua_lower = ua.lower()
    vendor = None
    model = None
    firmware = None

    # Grandstream: "Grandstream GXP2170 1.0.11.44"
    gs_match = re.match(r"grandstream\s+(\S+)\s+(\S+)", ua, re.I)
    if gs_match:
        return "grandstream", gs_match.group(1), gs_match.group(2)

    # Yealink: "Yealink SIP-T46U 108.86.0.30"
    yl_match = re.match(r"yealink\s+(\S+)\s+(\S+)", ua, re.I)
    if yl_match:
        return "yealink", yl_match.group(1), yl_match.group(2)

    # Polycom: "PolycomSoundPointIP-SPIP_550-UA/4.0.15.1009"
    poly_match = re.match(r"polycom\S*[\s/-]+(\S+)[\s/-]+(\S+)", ua, re.I)
    if poly_match:
        return "polycom", poly_match.group(1), poly_match.group(2)

    # Cisco: "Cisco-CP7841/12.7(1)"
    cisco_match = re.match(r"cisco[.-](\S+)/(\S+)", ua, re.I)
    if cisco_match:
        return "cisco", cisco_match.group(1), cisco_match.group(2)

    # Generic: try first word as vendor
    parts = ua.split()
    if parts:
        for known in ("grandstream", "yealink", "polycom", "cisco", "fanvil", "snom"):
            if known in ua_lower:
                vendor = known
                break
        if len(parts) >= 2:
            model = parts[1] if not vendor else parts[1]
        if len(parts) >= 3:
            firmware = parts[-1]

    return vendor, model, firmware


# =============================================================================
# Full Discovery Scan (Orchestrator)
# =============================================================================


async def run_discovery_scan(
    subnet: str,
    scan_type: str = "full",
    sip_ports: list[int] | None = None,
    on_progress: Any | None = None,
    credentials: dict[str, str] | None = None,
    try_default_credentials: bool = False,
    time_limit: float | None = None,
) -> list[DiscoveredPhone]:
    """
    Run a full network discovery scan combining multiple methods.

    Args:
        subnet: CIDR subnet to scan (e.g. "192.168.1.0/24")
        scan_type: "full", "arp", "sip", "http"
        sip_ports: SIP ports to probe (default: [5060])
        on_progress: Async callback(phase, detail_dict) for live progress
        credentials: {"username": ..., "password": ...} for phone web UI login.
            Without them phones are identified but never logged into.
        try_default_credentials: explicit opt-in to also try admin/admin.
        time_limit: seconds after which no further address is probed. Each method that
            had to stop says so with an ``out_of_time`` progress, and what was found is
            returned.

    Returns:
        Deduplicated list of discovered phones, merged across methods.
    """
    start = time.monotonic()
    sip_ports = sip_ports or [5060]
    semaphore = asyncio.Semaphore(_MAX_CONCURRENT_PROBES)

    async def _emit(phase: str, **kwargs: Any) -> None:
        if on_progress:
            with contextlib.suppress(Exception):
                await on_progress(phase, kwargs)

    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        logger.error("Invalid subnet for discovery: %s", subnet)
        return []

    if network.num_addresses > 65536:
        logger.error("Subnet too large for discovery: %s", subnet)
        return []

    # SSRF guard: drop loopback / link-local / metadata / multicast / reserved
    # IPs before any credentialed probe, even if a network slipped past the
    # schema validator. RFC1918 LAN hosts (the real targets) pass through.
    hosts = [str(h) for h in network.hosts() if not is_ssrf_blocked_ip(str(h))]
    total_hosts = len(hosts)
    all_results: dict[str, DiscoveredPhone] = {}  # ip -> merged result

    def _found(phone: DiscoveredPhone) -> None:
        phone.trim()
        if phone.ip_address in all_results:
            all_results[phone.ip_address].merge(phone)
        else:
            all_results[phone.ip_address] = phone

    # When each method has to stop. In a full scan ARP leaves time for the two others, and
    # the HTTP probe what the SIP probe needs for addresses that do not answer, or half.
    ends = start + time_limit if time_limit is not None else math.inf
    arp_ends = http_ends = ends
    if scan_type == "full" and time_limit is not None:
        arp_ends = start + time_limit / 4
        sip_needs = total_hosts / _MAX_CONCURRENT_PROBES * _PROBE_TIMEOUT
        http_ends = max(start + time_limit / 2, ends - sip_needs)

    await _emit("init", total_hosts=total_hosts, scan_type=scan_type, subnet=subnet)

    # --- ARP Scan ---
    if scan_type in ("full", "arp") and not await _hosts_seen_by_arp(hosts):
        logger.info("Phase 1: no ARP scan of %s, it is not on this machine's network", subnet)
        await _emit("arp_skipped")
    elif scan_type in ("full", "arp"):
        logger.info("Phase 1: ARP scan of %s", subnet)
        await _emit("arp_start", total_hosts=total_hosts)
        arp_results = await arp_scan_subnet(subnet, semaphore, arp_ends)
        for phone in arp_results:
            _found(phone)
        if time.monotonic() >= arp_ends:
            await _emit("out_of_time", step="ARP sweep")
        await _emit(
            "arp_done",
            found=len(arp_results),
            total_devices=len(all_results),
            devices=[_phone_summary(p) for p in arp_results],
        )

    # --- HTTP Probe ---
    http_found = 0
    if scan_type in ("full", "http"):
        # Every host, also after ARP found some: ARP knows only the phone makers' own
        # addresses, and the phones of another maker were left out (E198).
        probe_ips = hosts
        logger.info("Phase 2: HTTP probe of %d hosts", len(probe_ips))
        await _emit("http_start", hosts_to_probe=len(probe_ips))

        async def _http_task(ip: str) -> tuple[str, DiscoveredPhone | None]:
            result = await http_probe_host(
                ip, semaphore, _PROBE_TIMEOUT, credentials, try_default_credentials
            )
            return ip, result

        batch_size = 100
        for i in range(0, len(probe_ips), batch_size):
            if time.monotonic() >= http_ends:
                await _emit("out_of_time", step="HTTP probe", probed=i, total=len(probe_ips))
                break
            batch = probe_ips[i : i + batch_size]
            tasks = [_http_task(ip) for ip in batch]
            batch_results = await asyncio.gather(*tasks, return_exceptions=True)
            for item in batch_results:
                if isinstance(item, Exception):
                    continue
                ip, phone = item
                if phone:
                    http_found += 1
                    _found(phone)
            await _emit(
                "http_progress",
                probed=min(i + batch_size, len(probe_ips)),
                total=len(probe_ips),
                found=http_found,
                total_devices=len(all_results),
            )

        await _emit(
            "http_done",
            found=http_found,
            total_devices=len(all_results),
        )

    # --- SIP Probe ---
    if scan_type in ("full", "sip"):
        # Every host here too: once one phone's web page was found, the phones without one
        # were left out (E1507). The known ones first, should the time not be enough.
        probe_ips = [*all_results, *(ip for ip in hosts if ip not in all_results)]
        logger.info("Phase 3: SIP OPTIONS probe of %d hosts", len(probe_ips))
        await _emit("sip_start", hosts_to_probe=len(probe_ips))

        sip_found = 0

        async def _sip_task(ip: str) -> tuple[str, DiscoveredPhone | None]:
            for port in sip_ports:
                result = await sip_probe_host(ip, port, semaphore, _PROBE_TIMEOUT)
                if result:
                    return ip, result
            return ip, None

        batch_size = 100
        for i in range(0, len(probe_ips), batch_size):
            if time.monotonic() >= ends:
                await _emit("out_of_time", step="SIP probe", probed=i, total=len(probe_ips))
                break
            batch = probe_ips[i : i + batch_size]
            tasks = [_sip_task(ip) for ip in batch]
            batch_results = await asyncio.gather(*tasks, return_exceptions=True)
            for item in batch_results:
                if isinstance(item, Exception):
                    continue
                ip, phone = item
                if phone:
                    sip_found += 1
                    _found(phone)
            await _emit(
                "sip_progress",
                probed=min(i + batch_size, len(probe_ips)),
                total=len(probe_ips),
                found=sip_found,
                total_devices=len(all_results),
            )

        await _emit(
            "sip_done",
            found=sip_found,
            total_devices=len(all_results),
        )

    elapsed = time.monotonic() - start
    logger.info(
        "Discovery scan completed: %d devices in %.1fs",
        len(all_results),
        elapsed,
    )
    await _emit(
        "complete",
        total_devices=len(all_results),
        elapsed=round(elapsed, 1),
        devices=[_phone_summary(p) for p in all_results.values()],
    )

    return list(all_results.values())


def _phone_summary(p: DiscoveredPhone) -> dict[str, Any]:
    """Compact summary dict for progress events."""
    return {
        "ip": p.ip_address,
        "mac": p.mac_address,
        "vendor": p.vendor,
        "model": p.model,
        "methods": p.discovery_methods,
        "sip_registered": p.sip_registered,
        "sip_account": p.sip_account,
        "sip_registrar": p.sip_registrar,
        "authenticated": p.authenticated,
    }


# =============================================================================
# Utilities
# =============================================================================


def _normalize_mac(mac: str) -> str:
    """Normalize MAC address to colon-separated lowercase."""
    clean = mac.replace("-", "").replace(":", "").replace(".", "").lower()
    if len(clean) != 12:
        return mac.lower()
    return ":".join(clean[i : i + 2] for i in range(0, 12, 2))


async def _get_local_ip() -> str:
    """Get the local IP address for SIP Via headers."""
    try:
        # Create a UDP socket and connect to a remote address
        # to determine the local IP (no actual traffic is sent)
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol,
            remote_addr=("8.8.8.8", 53),
        )
        try:
            local_addr = transport.get_extra_info("sockname")
            return local_addr[0] if local_addr else "127.0.0.1"
        finally:
            transport.close()
    except OSError:
        return "127.0.0.1"


# =============================================================================
# Phone Connection Test
# =============================================================================

# Grandstream P-values that hold a credential, the one list of setting_secrets.py. The
# connection test returns every config value it reads, so these must never be read into
# it; stored SIP secrets are write-only everywhere else in FreeSDN.
_CREDENTIAL_PVALUES = CREDENTIAL_PVALUES


#: What the connection test reads of each SIP account after the first: never its password.
_ACCOUNT_READ_KEYS = ("enable", "account_name", "server", "user_id", "auth_id", "display_name")


def _account_pvalues(number: int) -> dict[str, str]:
    """The P-values (without the ``P``) the connection test reads of SIP account
    ``number``, from the account map the provisioner writes by."""
    p = sip_account_p_values(number)
    return {key: p[key][1:] for key in _ACCOUNT_READ_KEYS}


def _is_credential_pvalue(pvalue: object, alias: object) -> bool:
    """True when a config_get item carries a password, by number or by alias."""
    p = str(pvalue or "").strip().upper().removeprefix("P")
    if p in _CREDENTIAL_PVALUES:
        return True
    return "password" in str(alias or "").lower()


async def test_phone_connection(
    ip: str,
    username: str,
    password: str,
    timeout: float = 8.0,
    *,
    use_ssl: bool = True,
    allow_plaintext: bool = False,
) -> dict[str, Any]:
    """Test connectivity and login to a specific phone.

    HTTPS first (``use_ssl``), plain HTTP only when HTTPS does not answer; the login
    goes over plain HTTP only with ``allow_plaintext`` (the phone record's
    ``acknowledge_plaintext``), the rule every phone action follows
    (``GrandstreamPhoneClient``).

    Performs a comprehensive probe of a single phone:
    1. HTTP reachability check
    2. Unauthenticated device identification (MAC, firmware via P67/P68)
    3. Model inference via metaconfig_get
    4. Lockout status check
    5. Challenge-response login (access + dologin)
    6. Authenticated config read (network, SIP, system via config_get)
    7. SIP registration status via api-get_accounts

    Returns:
        dict with success, status, device info, and error details.
    """
    import hashlib
    import json as _json

    # ── P-value map (verified via config_get alias scan) ────────────────
    # Network addresses are stored as individual octets:
    #   IP:      P9.P10.P11.P12    (network.port.eth.1.address.1-4)
    #   Subnet:  P13.P14.P15.P16   (network.port.eth.1.mask.1-4)
    #   Gateway: P17.P18.P19.P20   (network.port.eth.1.gateway.1-4)
    #   DNS1:    P21.P22.P23.P24   (network.dns.1.ip.1-4)
    #   DNS2:    P25.P26.P27.P28   (network.dns.2.ip.1-4)
    # Other network:
    #   P8   = network.port.eth.1.type (0=Static, 1=DHCP, 2=PPPoE)
    #   P30  = NTP server
    #   P51  = VLAN tag
    #   P87  = VLAN priority
    #   P229 = PC port VLAN tag
    #   P244 = MTU
    # SIP Account 1:
    #   P271 = enable, P270 = name, P47 = sip server
    #   P35  = sip userid, P36 = auth userid, P3 = subscriber name
    #   P34  = subscriber password, P33 = voicemail number
    #   P31  = registration, P130 = transport, P40 = local SIP port
    #   P48  = outbound proxy
    # SIP Accounts 2 to 6: constants.sip_account_p_values (base 100 * n + 200: +1 enable,
    #   +2 server, +4 userid, +5 auth id, +7 display name, +17 account name; read from
    #   the aliases of a GXP2170). This read once took P402 for the name, P407 for the
    #   server, P405 for the user id and P404 for the auth id and display name, and
    #   never read accounts 5 and 6 (SORT E98).

    # P-values for comprehensive authenticated config_get read. Credential
    # P-values (_CREDENTIAL_PVALUES) are deliberately absent: nothing here needs
    # them, and every non-empty value read lands in the HTTP response.
    _AUTH_CONFIG_PVALS = [
        # Device identity
        "67",
        "68",
        "89",
        # Network — IP octets
        "8",
        "9",
        "10",
        "11",
        "12",
        # Network — subnet octets
        "13",
        "14",
        "15",
        "16",
        # Network — gateway octets
        "17",
        "18",
        "19",
        "20",
        # Network — DNS1 octets
        "21",
        "22",
        "23",
        "24",
        # Network — DNS2 octets
        "25",
        "26",
        "27",
        "28",
        # Network — misc
        "30",
        "51",
        "87",
        "229",
        "244",
        # Network — preferred DNS
        "92",
        "93",
        "94",
        "95",
        # SIP Account 1
        "271",
        "270",
        "47",
        "35",
        "36",
        "3",
        "33",
        "31",
        "130",
        "40",
        "48",
        # SIP Accounts 2 to MAX_SIP_ACCOUNT (never their passwords)
        *(
            value
            for number in range(2, MAX_SIP_ACCOUNT + 1)
            for value in _account_pvalues(number).values()
        ),
        # System / provisioning
        "64",
        "148",
        "192",
        "276",
        # Named parameters (config_get supports these)
        "vendor_name",
        "phone_model",
    ]

    result: dict[str, Any] = {
        "success": False,
        "status": "unknown",
        "ip_address": ip,
        "mac_address": None,
        "model": None,
        "firmware_version": None,
        "vendor": None,
        "authenticated": False,
        "api_accessible": False,
        "sip_registered": False,
        "sip_account": None,
        "sip_registrar": None,
        "sip_accounts": [],
        "lockout_status": None,
        "config_items": None,
        "network_info": {},
        "auth_note": None,
        "error": None,
        "raw_data": {},
    }

    # SSRF guard: refuse credentialed probes to loopback / link-local / cloud
    # metadata / multicast / reserved targets before the host is interpolated
    # into any request URL. RFC1918 LAN phones (the real targets) pass through.
    # Mirrors the subnet-sweep guard above (arp_scan_subnet / run_discovery_scan).
    # An IP literal only: a host NAME passes is_ssrf_blocked_ip (which judges
    # addresses) and could resolve anywhere (found in review of 26.11.3).
    try:
        ipaddress.ip_address(ip.strip().strip("[]"))
    except ValueError:
        result["status"] = "blocked"
        result["error"] = "Target must be an IP address"
        return result
    if is_ssrf_blocked_ip(ip):
        result["status"] = "blocked"
        result["error"] = "Target IP is not permitted (SSRF guard)"
        return result

    _BROWSER_HEADERS = {
        "X-Requested-With": "XMLHttpRequest",
        "Referer": f"http://{url_host(ip)}/",
        "Origin": f"http://{url_host(ip)}",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    }

    def _join_octets(*pvals: str, data: dict[str, str]) -> str:
        """Join P-value octets into a dotted address (e.g. 192.0.2.1)."""
        parts = [data.get(p, "") for p in pvals]
        if all(parts):
            return ".".join(parts)
        return ""

    def _extract_sip_account(
        data: dict[str, str],
        acct_num: int,
        p_enable: str,
        p_name: str,
        p_server: str,
        p_userid: str,
        p_authid: str,
        p_display: str,
    ) -> dict[str, str] | None:
        """Extract a SIP account from config_get data."""
        acct: dict[str, str] = {}
        enable = data.get(p_enable, "")
        name = data.get(p_name, "")
        server = data.get(p_server, "")
        userid = data.get(p_userid, "")
        authid = data.get(p_authid, "")
        display = data.get(p_display, "")

        if enable:
            acct["active"] = enable
        if name:
            acct["name"] = name
        if server:
            acct["server"] = server
        if userid:
            acct["user_id"] = userid
        if authid:
            acct["auth_id"] = authid
        if display:
            acct["display_name"] = display
        if acct:
            acct["account"] = str(acct_num)
        return acct if acct else None

    conn = checked_connector(ssl=False)
    client_timeout = aiohttp.ClientTimeout(total=timeout, connect=3.0)
    jar = aiohttp.CookieJar(unsafe=True)

    try:
        async with build_aiohttp_session(
            connector=conn,
            timeout=client_timeout,
            cookie_jar=jar,
            same_host_redirects=True,
        ) as session:
            # Step 1: reachability, HTTPS first. Every step used plain HTTP: a phone that
            # serves its web interface over HTTPS answers that with a redirect, the GETs
            # followed it, but the login's POST turned into a GET and never reached the
            # phone (the lab GXP2170, firmware 1.0.11.106, 2026-12-09). Plain HTTP only
            # when HTTPS does not answer; Origin and Referer name the scheme used (the
            # phone checks them).
            base = ""
            for scheme in ("https", "http") if use_ssl else ("http",):
                try:
                    async with session.get(f"{scheme}://{url_host(ip)}/") as resp:
                        if resp.status != 200:
                            result["status"] = "unreachable"
                            result["error"] = f"HTTP {resp.status}"
                            return result
                        html = await resp.text()
                        if "webapp.nocache.js" in html:
                            result["vendor"] = "grandstream"
                        elif "yealink" in html.lower():
                            result["vendor"] = "yealink"
                    base = f"{scheme}://{url_host(ip)}"
                    break
                except (TimeoutError, aiohttp.ClientError, OSError) as exc:
                    result["status"] = "unreachable"
                    result["error"] = f"Connection failed ({failure_in_words(exc)})"
            if not base:
                return result
            result["status"], result["error"] = "unknown", None
            _BROWSER_HEADERS["Referer"] = f"{base}/"
            _BROWSER_HEADERS["Origin"] = base
            login_allowed = base.startswith("https://") or allow_plaintext
            if not login_allowed:
                result["auth_note"] = (
                    "The phone answers only plain HTTP, and FreeSDN does not send a login "
                    "over plain HTTP unless the phone record allows it."
                )

            # Step 2: Unauthenticated P67/P68 (MAC + firmware — always accessible)
            try:
                async with session.get(
                    f"{base}/cgi-bin/api.values.get",
                    params={"request": "P67:P68"},
                ) as pv_resp:
                    if pv_resp.status == 200:
                        pv_data = _json.loads(await pv_resp.text())
                        body = pv_data.get("body", {})
                        if isinstance(body, dict):
                            result["api_accessible"] = True
                            mac = body.get("P67", "")
                            fw = body.get("P68", "")
                            if mac:
                                result["mac_address"] = _normalize_mac(mac)
                            if fw:
                                result["firmware_version"] = fw
                            result["raw_data"].update({k: v for k, v in body.items() if v})
            except (TimeoutError, aiohttp.ClientError, ValueError):
                pass

            # Step 3: Metaconfig for model inference (no auth required)
            try:
                async with session.get(
                    f"{base}/cgi-bin/metaconfig_get",
                ) as mc_resp:
                    if mc_resp.status == 200:
                        mc_text = await mc_resp.text()
                        mc_data = _json.loads(mc_text)
                        if isinstance(mc_data, list):
                            result["config_items"] = len(mc_data)
                            aliases = {item.get("alias", "") for item in mc_data}
                            num_accounts = sum(
                                1
                                for a in aliases
                                if a.startswith("account.") and a.endswith(".name")
                            )
                            has_bt = any("bluetooth" in a for a in aliases)
                            has_vpk = sum(1 for a in aliases if a.startswith("pks.vpk"))
                            if num_accounts >= 6:
                                result["model"] = (
                                    "GXP2170" if has_bt and has_vpk > 200 else "GXP2160"
                                )
                            elif num_accounts >= 4:
                                result["model"] = "GXP2140"
                            elif num_accounts >= 2:
                                result["model"] = "GXP1625"
                            else:
                                result["model"] = "Grandstream"
            except (TimeoutError, aiohttp.ClientError, ValueError):
                pass

            # Step 4: Lockout check
            try:
                async with session.get(
                    f"{base}/cgi-bin/api-get_lockout",
                    headers=_BROWSER_HEADERS,
                ) as lock_resp:
                    if lock_resp.status == 200:
                        lock_data = _json.loads(await lock_resp.text())
                        lock_body = lock_data.get("body", "")
                        result["lockout_status"] = lock_body
                        if lock_body != "ok":
                            result["status"] = "locked_out"
                            result["error"] = f"Phone is locked out: {lock_body}"
                            result["success"] = True
                            return result
            except (TimeoutError, aiohttp.ClientError, ValueError):
                pass

            # Step 5: Challenge-response login
            sid = ""
            if login_allowed:
                try:
                    login_headers = {
                        **_BROWSER_HEADERS,
                        "Content-Type": "application/x-www-form-urlencoded",
                    }
                    access_hash = hashlib.sha256(username.encode("utf-8")).hexdigest()
                    async with session.post(
                        f"{base}/cgi-bin/access",
                        data=f"access={access_hash}",
                        headers=login_headers,
                    ) as access_resp:
                        if access_resp.status == 200:
                            access_data = _json.loads(await access_resp.text())
                            if access_data.get("response") == "success":
                                token = access_data.get("body", "")
                                if token and isinstance(token, str):
                                    login_hash = hashlib.sha256(
                                        (password + token).encode("utf-8")
                                    ).hexdigest()
                                    async with session.post(
                                        f"{base}/cgi-bin/dologin",
                                        data=f"username={username}&password={login_hash}",
                                        headers=login_headers,
                                    ) as login_resp:
                                        if login_resp.status == 200:
                                            login_data = _json.loads(await login_resp.text())
                                            if login_data.get("response") == "success":
                                                body = login_data.get("body", {})
                                                if isinstance(body, dict):
                                                    sid = body.get("sid", "")
                except (TimeoutError, aiohttp.ClientError, ValueError, KeyError):
                    pass

            if sid:
                result["authenticated"] = True

            # Step 6: Authenticated config read via config_get
            # P-values require auth — only P67/P68 work without login.
            # config_get returns aliases that make the values self-documenting.
            if sid:
                try:
                    async with session.get(
                        f"{base}/cgi-bin/config_get",
                        params={
                            "pvalues": ",".join(_AUTH_CONFIG_PVALS),
                            "sid": "",
                        },
                        headers=_BROWSER_HEADERS,
                    ) as cfg_resp:
                        if cfg_resp.status == 200:
                            cfg_data = _json.loads(await cfg_resp.text())
                            configs = cfg_data.get("configs", [])
                            # Build pvalue→value lookup (strip "P" prefix)
                            pv: dict[str, str] = {}
                            pv_with_alias: dict[str, dict] = {}
                            for item in configs:
                                pval = str(item.get("pvalue", ""))
                                val = str(item.get("value", ""))
                                alias = item.get("alias", "")
                                # Firmware can answer with more than was asked
                                # for, and _config below is returned verbatim.
                                if _is_credential_pvalue(pval, alias):
                                    continue
                                pv[pval] = val
                                if val:
                                    pv_with_alias[pval] = {
                                        "value": val,
                                        "alias": alias,
                                    }

                            # --- Device identity ---
                            if pv.get("67"):
                                result["mac_address"] = _normalize_mac(pv["67"])
                            if pv.get("68"):
                                result["firmware_version"] = pv["68"]
                            if pv.get("phone_model"):
                                result["model"] = pv["phone_model"]
                            if pv.get("vendor_name"):
                                result["vendor"] = pv["vendor_name"].lower()

                            # --- Network info (reconstruct from octets) ---
                            net = result["network_info"]
                            ip_addr = _join_octets("9", "10", "11", "12", data=pv)
                            if ip_addr:
                                net["ip_address"] = ip_addr
                            subnet = _join_octets("13", "14", "15", "16", data=pv)
                            if subnet:
                                net["subnet_mask"] = subnet
                            gateway = _join_octets("17", "18", "19", "20", data=pv)
                            if gateway:
                                net["gateway"] = gateway
                            dns1 = _join_octets("21", "22", "23", "24", data=pv)
                            if dns1:
                                net["dns_server_1"] = dns1
                            dns2 = _join_octets("25", "26", "27", "28", data=pv)
                            if dns2:
                                net["dns_server_2"] = dns2
                            pref_dns = _join_octets("92", "93", "94", "95", data=pv)
                            if pref_dns:
                                net["preferred_dns"] = pref_dns

                            ntp = pv.get("30", "")
                            if ntp:
                                net["ntp_server"] = ntp
                            vlan = pv.get("51", "")
                            if vlan:
                                net["vlan_id"] = vlan
                            vlan_pri = pv.get("87", "")
                            if vlan_pri:
                                net["vlan_priority"] = vlan_pri
                            pc_vlan = pv.get("229", "")
                            if pc_vlan:
                                net["pc_port_vlan"] = pc_vlan
                            mtu = pv.get("244", "")
                            if mtu:
                                net["mtu"] = mtu
                            eth_type_val = pv.get("8", "")
                            if eth_type_val:
                                eth_map = {"0": "Static", "1": "DHCP", "2": "PPPoE"}
                                net["address_type"] = eth_map.get(eth_type_val, eth_type_val)

                            # --- SIP accounts ---
                            acct1 = _extract_sip_account(
                                pv,
                                1,
                                p_enable="271",
                                p_name="270",
                                p_server="47",
                                p_userid="35",
                                p_authid="36",
                                p_display="3",
                            )
                            if acct1:
                                # Extra fields for account 1
                                for p, field in [
                                    ("33", "voicemail"),
                                    ("31", "registration"),
                                    ("130", "transport"),
                                    ("40", "local_port"),
                                    ("48", "outbound_proxy"),
                                ]:
                                    v = pv.get(p, "")
                                    if v:
                                        acct1[field] = v
                                result["sip_accounts"].append(acct1)
                                if acct1.get("user_id"):
                                    result["sip_account"] = acct1["user_id"]
                                if acct1.get("server"):
                                    result["sip_registrar"] = acct1["server"]

                            for number in range(2, MAX_SIP_ACCOUNT + 1):
                                p = _account_pvalues(number)
                                acct = _extract_sip_account(
                                    pv,
                                    number,
                                    p_enable=p["enable"],
                                    p_name=p["account_name"],
                                    p_server=p["server"],
                                    p_userid=p["user_id"],
                                    p_authid=p["auth_id"],
                                    p_display=p["display_name"],
                                )
                                if acct:
                                    result["sip_accounts"].append(acct)

                            # --- System info ---
                            tz = pv.get("64", "")
                            if tz:
                                net["timezone"] = tz
                            dhcp_vendor = pv.get("148", "")
                            if dhcp_vendor:
                                result["raw_data"]["_dhcp_vendor_id"] = dhcp_vendor

                            # Store all non-empty config values in raw_data
                            result["raw_data"]["_config"] = pv_with_alias

                except (TimeoutError, aiohttp.ClientError, ValueError):
                    pass

            # Step 7: api-get_accounts for live SIP registration
            if sid:
                try:
                    async with session.get(
                        f"{base}/cgi-bin/api-get_accounts",
                        params={"registered": "true"},
                        headers=_BROWSER_HEADERS,
                    ) as acct_resp:
                        if acct_resp.status == 200:
                            acct_data = _json.loads(await acct_resp.text())
                            acct_body = acct_data.get("body", {})
                            if isinstance(acct_body, list) and acct_body:
                                result["sip_registered"] = True
                                result["raw_data"]["_registered_accounts"] = acct_body
                                # Enrich sip_accounts with live registration data
                                for reg in acct_body:
                                    reg_id = reg.get("id")
                                    for sa in result["sip_accounts"]:
                                        if sa.get("account") == str(reg_id):
                                            sa["registered"] = str(reg.get("reg", 0))
                                            if reg.get("sip_id"):
                                                sa.setdefault("user_id", reg["sip_id"])
                                            if reg.get("sip_server"):
                                                sa.setdefault("server", reg["sip_server"])
                                            if reg.get("name"):
                                                sa.setdefault("display_name", reg["name"])
                                            break
                                    else:
                                        # Account from api-get_accounts not in config_get
                                        result["sip_accounts"].append(
                                            {
                                                "account": str(reg_id),
                                                "server": reg.get("sip_server", ""),
                                                "user_id": reg.get("sip_id", ""),
                                                "display_name": reg.get("name", ""),
                                                "registered": str(reg.get("reg", 0)),
                                            }
                                        )

                                # Set top-level SIP from first registered
                                if not result["sip_account"] and acct_body:
                                    first = acct_body[0]
                                    result["sip_account"] = first.get("sip_id", "")
                                    result["sip_registrar"] = first.get("sip_server", "")
                except (TimeoutError, aiohttp.ClientError, ValueError):
                    pass

            # Step 8: api-get_phone_status + api-get_line_status
            if sid:
                try:
                    async with session.get(
                        f"{base}/cgi-bin/api-get_phone_status",
                        headers=_BROWSER_HEADERS,
                    ) as ps_resp:
                        if ps_resp.status == 200:
                            ps_data = _json.loads(await ps_resp.text())
                            ps_body = ps_data.get("body", "")
                            if ps_body:
                                result["raw_data"]["_phone_status"] = ps_body
                except (TimeoutError, aiohttp.ClientError, ValueError):
                    pass

                try:
                    async with session.get(
                        f"{base}/cgi-bin/api-get_line_status",
                        headers=_BROWSER_HEADERS,
                    ) as ls_resp:
                        if ls_resp.status == 200:
                            ls_data = _json.loads(await ls_resp.text())
                            ls_body = ls_data.get("body", [])
                            if ls_body:
                                result["raw_data"]["_line_status"] = ls_body
                except (TimeoutError, aiohttp.ClientError, ValueError):
                    pass

            # Determine final status
            if result["authenticated"]:
                result["success"] = True
                result["status"] = "connected"
            elif result["mac_address"] or result["model"]:
                result["success"] = True
                result["status"] = "identified"
            else:
                result["success"] = True
                result["status"] = "reachable"

    except Exception as exc:
        result["status"] = "error"
        result["error"] = f"Connection test error ({failure_in_words(exc)})"

    return result
