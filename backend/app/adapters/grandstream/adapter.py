# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Grandstream Adapter
===================================

High-level adapter for Grandstream IP phones.

Unlike the FreePBX adapter (single PBX server), the Grandstream adapter
manages a *fleet* of phones.  Each phone is accessed individually via its
HTTP admin interface.  Provisioning is done via XML files served by FreeSDN.

Architecture::

    GrandstreamAdapter  (BaseAdapter)
        ├── phone_clients: dict[mac, GrandstreamPhoneClient]  (per-phone HTTP)
        └── provisioner:   GrandstreamProvisioner              (XML generation)
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import logging
from typing import Any

import aiohttp
import httpx

from app.adapters.base import (
    OUTCOME_UNKNOWN,
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import AdapterReadOnlyError as _BaseAdapterReadOnlyError
from app.adapters.http_utils import CircuitBreaker
from app.core.controller_diagnostics import NOTHING_CONTACTED
from app.core.http_client import build_async_client
from app.core.url_secrets import exception_text

from .client import GrandstreamPhoneClient
from .constants import MAX_SIP_ACCOUNT, sip_account_p_values
from .exceptions import (
    GrandstreamConnectionError,
    GrandstreamError,
    GrandstreamTimeoutError,
    GrandstreamUnsettledWriteError,
)
from .models import (
    LineKeyConfig,
    PhoneConfig,
    SIPAccountConfig,
)
from .provisioner import LINE_KEY_TABLE_MODES, GrandstreamProvisioner
from .utils import (
    normalize_mac,
)

logger = logging.getLogger("freesdn.adapters.grandstream")

# ── Gold-standard adapter contract ─────────────────────────────────────────
# Same pattern as the FreePBX / Omada / Proxmox adapters: dry-run by
# default (ADAPTER_READ_ONLY env var), per-call ``force=True`` to opt out.


class GrandstreamReadOnlyError(GrandstreamError, _BaseAdapterReadOnlyError):
    """Raised when a write operation is attempted in read-only mode.

    Also subclasses the canonical AdapterReadOnlyError so the central handler
    maps a Grandstream write-refusal to 403, not the 502 catch-all.
    """


# ── P-value allowlist for ``set_phone_config`` ────────────────────────────
# The raw ``set_config`` channel can write ANY Grandstream P-value
# including the admin password (P2), SIP auth password (P34), and the
# user password (P196). The audit found callers using ``set_phone_config``
# to push arbitrary p-values which is a stomp-the-credentials primitive.
#
# Restrict to read-or-display-only P-values that don't compromise the
# device's authentication or security posture. Any caller that needs to
# rotate credentials should call the explicit ``configure_sip_account``
# / ``provision_phone`` methods (which gate on the write-gate).
_SAFE_P_VALUE_ALLOWLIST: frozenset[str] = frozenset(
    {
        # Each checked against the lab GXP2170's own name for it (firmware 1.0.11.106,
        # config_get alias, 2026-12-09). The list used to hold P14 as "ringtone" (the
        # phone's network.port.eth.1.mask.2), P276 as "default ringtone" (security.ssh),
        # P78 / P79 as ring and speaker volume (network.rtp.useRandomPort,
        # account.1.codec.payloadType.dtmf), line-key "labels" P325-P329 and P3251-P3253
        # that are no setting at all, and the phonebook download server URL (P331).
        "P270",  # account.1.name: the account's label on the screen
        "P1362",  # language.gui
        "P64",  # dateTime.timezone
        "P30",  # dateTime.ntp.server.1
        "P207",  # maintain.syslog.server
        "P208",  # maintain.syslog.level
        # account.2.name ... account.6.name (P417 ... P817): the same label for the other
        # accounts. configure_sip_account writes it with the display name; without these
        # a label it set on account 2 or later could not be changed or put back.
        *(sip_account_p_values(n)["account_name"] for n in range(2, MAX_SIP_ACCOUNT + 1)),
    }
)

# Never written through set_phone_config, and masked when get_phone_config reads them:
# the passwords, and the URLs the phone fetches from. By the phone's own names (lab
# GXP2170, 2026-12-09); the SIP password of account N > 1 is P(100N + 206).
_FORBIDDEN_P_VALUES: frozenset[str] = frozenset(
    {
        "P2",  # the admin password
        "P196",  # the user password
        "P34",  # account 1 SIP password
        "P406",  # account 2 SIP password (account.2.sip.subscriber.password)
        "P506",  # account 3
        "P606",  # account 4
        "P706",  # account 5
        "P806",  # account 6
        "P1359",  # provisioning.config.filePassword (the config file password)
        "P237",  # provisioning.config.serverPath: only set through provisioning
        "P192",  # provisioning.firmware.serverPath: the same
        "P234",  # provisioning.config.filePrefix: the same
        "P145",  # provisioning.override.dhcp.allowCommonOptions: DHCP may move the server
        "P331",  # phonebook.download.server: a URL the phone fetches
        "P337",  # xmlApplication.serverPath: the same
        "P934",  # lcd.screensaver.serverPath: the same
    }
)


def _forbidden(p_value: str) -> bool:
    """True for a forbidden P-value however it is spelled: the phone answers ``34``,
    FreeSDN writes ``P34``."""
    return "P" + str(p_value).strip().upper().removeprefix("P") in _FORBIDDEN_P_VALUES


def _key_number(row: dict[str, Any]) -> int:
    """A key table row's key number (``VKID``); -1 when it has none."""
    try:
        return int(row.get("VKID", -1))
    except (TypeError, ValueError):
        return -1


class GrandstreamAdapter(BaseAdapter):
    """
    Grandstream IP phone fleet adapter.

    Manages Grandstream phones discovered on the network.  Each phone is
    contacted directly via its HTTP admin API for status and config.

    The ``host`` parameter for this adapter is used as the FreeSDN server
    address (for provisioning URLs), not a phone address.  Individual
    phones are added via ``add_phone()``.

    Usage::

        adapter = GrandstreamAdapter(
            host="192.168.1.105",    # FreeSDN server for provisioning
            username="admin",
            password="admin",
            provision_base_url="http://192.168.1.105:8080/provision",
        )
        await adapter.connect()
        adapter.add_phone("192.168.1.100", mac="00:0B:82:12:34:56")
        devices = await adapter.discover_devices()
    """

    manifest = AdapterManifest(
        id="grandstream",
        name="Grandstream IP Phones",
        vendor="Grandstream",
        version="1.0.0",
        description=(
            "Adapter for Grandstream GRP, GXP, GXV, DP, and HT series phones. "
            "Provides per-phone configuration, BLF/line keys, provisioning, "
            "and fleet management."
        ),
        controller_type=None,
        supports_controller=False,
        supports_direct=True,
        supported_versions=["GRP26xx", "GXP21xx", "GXP16xx", "DP7xx", "GXV34xx", "HT8xx"],
        device_types={
            "phone": DeviceTypeCapabilities(
                module="voip",
                capabilities=[
                    Capability.PHONE_PROVISIONING,
                    Capability.PHONE_CONFIG,
                    Capability.PHONE_REBOOT,
                    Capability.PHONE_STATUS,
                    Capability.PHONE_LINE_CONFIG,
                    Capability.PHONE_BLF,
                    Capability.PHONE_DIRECTORY,
                ],
                models=["GRP*", "GXP*", "GXV*", "DP*", "HT*"],
            ),
        },
        auth_methods=["password"],
        rate_limit_calls_per_minute=120,
        rate_limit_concurrent=20,  # many phones in parallel
        default_sync_interval=600,  # 10 min
        min_sync_interval=120,
        supports_webhooks=False,
        supports_real_time_events=False,
        supports_bulk_operations=True,  # bulk provisioning via XML
    )

    # Concurrency limiter for phone fleet operations
    _MAX_CONCURRENT_PHONES = 20

    def __init__(
        self,
        host: str,
        username: str = "admin",
        password: str = "admin",
        *,
        provision_base_url: str = "",
        provision_protocol: str = "HTTP",
        phone_port: int | None = None,  # None: the scheme's own (443 or 80)
        # ``phone_use_ssl`` now defaults to True. Brownfield phones that
        # only accept HTTP must set this False AND set
        # ``acknowledge_plaintext=True`` on the Phone row.
        phone_use_ssl: bool = True,
        # SSRF allowlist: passed in by the service layer from
        # ``Site.subnets`` so the adapter can validate every phone IP
        # against the site's known subnets before connecting. Empty
        # tuple disables the check (used by unit tests with mock IPs).
        allowed_subnets: tuple[str, ...] = (),
        read_only: bool | None = None,
        **kwargs: Any,
    ):
        super().__init__(host, username, password, **kwargs)

        self._provision_base_url = provision_base_url
        self._phone_port = phone_port
        self._phone_use_ssl = phone_use_ssl
        # None ⇒ the write gate resolves the LIVE runtime flag per call.
        self._read_only = read_only
        self._allowed_subnets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
            net for net in (_parse_subnet(s) for s in allowed_subnets) if net is not None
        )

        # Per-phone clients:  mac_address → (client, phone_ip)
        self._phones: dict[str, _PhoneEntry] = {}

        # Provisioner
        self._provisioner = GrandstreamProvisioner(
            freesdn_provision_url=provision_base_url,
            provision_protocol=provision_protocol,
        )

        # Tagged breaker for the fleet — host label is the provisioning URL
        # so dashboards can group all phones reaching the same provisioning
        # endpoint. Individual phone failures still count toward this
        # breaker because they all share the same upstream provisioning
        # config.
        self._circuit = CircuitBreaker(
            failure_threshold=10,  # higher than PBX — fleet of N phones
            reset_timeout=30.0,
            name="grandstream",
            host=host or "fleet",
        )

    # ── SSRF validation ────────────────────────────────────────────────
    def _validate_phone_ip(self, ip: str) -> None:
        """Reject phone IPs that don't pass the SSRF safety checks.

        Rejects:
          - Loopback (127.0.0.0/8, ::1)
          - Link-local (169.254.0.0/16, fe80::/10)
          - Multicast (224.0.0.0/4)
          - Unspecified (0.0.0.0, ::)
          - IPv6 unique-local (fc00::/7)
          - Any IP outside the allowed_subnets (when configured).

        RFC1918 addresses are PERMITTED — phones live on management
        VLANs which are RFC1918 by default.
        """
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise GrandstreamConnectionError(f"Invalid IP address for phone: {ip!r}") from exc
        if (
            addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_unspecified
            or addr.is_reserved
        ):
            raise GrandstreamConnectionError(
                f"Refusing to connect to disallowed phone address {ip!r} "
                "(loopback / link-local / multicast / reserved)"
            )
        # IPv6 unique-local
        if addr.version == 6 and addr in ipaddress.IPv6Network("fc00::/7"):
            raise GrandstreamConnectionError(
                f"Refusing to connect to IPv6 unique-local address {ip!r}"
            )
        # If a subnet allowlist is configured, enforce it
        if self._allowed_subnets and not any(addr in net for net in self._allowed_subnets):
            raise GrandstreamConnectionError(f"Phone IP {ip!r} is not in any allowed Site subnet")

    # ── Write-gate (read-only mode + per-call force=True) ──────────────
    def _check_write_allowed(self, force: bool, op: str) -> None:
        # Resolve the LIVE runtime read-only flag when the caller didn't pin it,
        # so an operator's live "freeze writes" toggle is honored (parity with
        # the other adapters + staging service; no worker restart needed).
        if self._read_only is None:
            from app.core.runtime_flags import is_adapter_read_only

            effective_ro = is_adapter_read_only()
        else:
            effective_ro = self._read_only
        from app.adapters.apply_context import (
            FORCE_DOES_NOT_LIFT_READ_ONLY,
            read_only_refuses_write,
        )

        # Every gated op here changes the phone (config, provisioning, reboot,
        # factory reset, firmware, SIP/BLF keys), so force=True does not lift
        # read-only mode; only an approved staged apply runs under it.
        if read_only_refuses_write(effective_ro):
            raise GrandstreamReadOnlyError(
                f"Refusing {op}: adapter is in read-only mode "
                "(set ADAPTER_READ_ONLY=false and pass force=True to override)"
                + (FORCE_DOES_NOT_LIFT_READ_ONLY if force else "")
            )

    # ── properties ─────────────────────────────────────────────────────

    @property
    def provisioner(self) -> GrandstreamProvisioner:
        return self._provisioner

    @property
    def phone_count(self) -> int:
        return len(self._phones)

    # ═══════════════════════════════════════════════════════════════════
    # BaseAdapter — Connection lifecycle
    # ═══════════════════════════════════════════════════════════════════

    async def connect(self) -> bool:
        """
        Initialize the adapter.

        For Grandstream, "connect" just marks the adapter as ready.
        Actual phone connections happen on-demand.
        """
        self._connected = True
        logger.info(
            "Grandstream adapter initialized — %d phones registered",
            len(self._phones),
        )
        return True

    async def disconnect(self) -> None:
        """Disconnect all phone clients."""
        for entry in self._phones.values():
            if entry.client:
                with contextlib.suppress(GrandstreamError, ConnectionError, TimeoutError, OSError):
                    await entry.client.disconnect()
        self._phones.clear()
        self._connected = False
        logger.info("Grandstream adapter disconnected")

    async def test_connection(self) -> AdapterResult:
        """
        Test that we can reach at least one registered phone.
        """
        if not self._phones:
            # It was a success, and so any address was "Connection successful" (E1790).
            return AdapterResult.fail(NOTHING_CONTACTED, error_code="NOTHING_CONTACTED")

        successes = 0
        errors: list[str] = []
        for mac, entry in self._phones.items():
            try:
                client = await self._get_or_connect(mac)
                info = await client.get_phone_info()
                if info.model:
                    successes += 1
            except Exception as exc:
                errors.append(f"{entry.ip}: {exception_text(exc)}")

        if successes > 0:
            return AdapterResult.ok(
                data={"reachable": successes, "total": len(self._phones)},
                message=f"{successes}/{len(self._phones)} phones reachable",
            )
        return AdapterResult.fail(error=f"No phones reachable: {'; '.join(errors[:3])}")

    # ═══════════════════════════════════════════════════════════════════
    # BaseAdapter — Discovery
    # ═══════════════════════════════════════════════════════════════════

    async def discover_devices(self) -> list[DiscoveredDevice]:
        """
        Query all registered phones for their status (concurrently).
        """
        devices: list[DiscoveredDevice] = []
        sem = asyncio.Semaphore(self._MAX_CONCURRENT_PHONES)

        async def _discover_one(mac: str, entry: _PhoneEntry) -> DiscoveredDevice:
            async with sem:
                try:
                    client = await self._get_or_connect(mac)
                    status = await client.get_status()

                    return DiscoveredDevice(
                        mac_address=mac,
                        ip_address=entry.ip,
                        name=status.info.model or f"Grandstream @ {entry.ip}",
                        vendor="Grandstream",
                        model=status.info.model,
                        firmware_version=status.info.firmware_version,
                        device_type="phone",
                        status="online",
                        serial_number=status.info.serial_number or None,
                        capabilities=[
                            Capability.PHONE_PROVISIONING,
                            Capability.PHONE_CONFIG,
                            Capability.PHONE_REBOOT,
                            Capability.PHONE_STATUS,
                            Capability.PHONE_LINE_CONFIG,
                            Capability.PHONE_BLF,
                        ],
                        raw_data={
                            "accounts": [a.model_dump() for a in status.accounts],
                            "active_calls": status.active_calls,
                        },
                    )

                except Exception as exc:
                    logger.warning("Cannot reach phone %s (%s): %s", mac, entry.ip, exc)
                    return DiscoveredDevice(
                        mac_address=mac,
                        ip_address=entry.ip,
                        name=f"Grandstream @ {entry.ip}",
                        vendor="Grandstream",
                        model="unknown",
                        firmware_version=None,
                        device_type="phone",
                        status="offline",
                    )

        results = await asyncio.gather(
            *(_discover_one(mac, entry) for mac, entry in self._phones.items()),
            return_exceptions=True,
        )
        for i, r in enumerate(results):
            if isinstance(r, Exception):
                mac_list = list(self._phones.keys())
                logger.error("Unexpected error discovering phone %s: %s", mac_list[i], r)
                entry = list(self._phones.values())[i]
                results[i] = DiscoveredDevice(
                    mac_address=mac_list[i],
                    ip_address=entry.ip,
                    name=f"Grandstream @ {entry.ip}",
                    vendor="Grandstream",
                    model="unknown",
                    firmware_version=None,
                    device_type="phone",
                    status="offline",
                )
        devices.extend(results)

        return devices

    async def get_device_status(self, device_id: str) -> dict[str, Any]:
        """Get phone status by MAC address (or the key ``add_phone`` returned)."""
        mac = self._key(device_id)
        try:
            return await self.read_device_status(device_id)
        except Exception as exc:
            # Some exceptions (TimeoutError, etc.) have an empty
            # ``str()`` — fall back to the class name so the operator
            # sees something useful instead of ``error: ""``.
            err = exception_text(exc) or type(exc).__name__
            return {"mac": mac, "status": "offline", "error": err}

    async def read_device_status(self, device_id: str) -> dict[str, Any]:
        """``get_device_status``, raising what went wrong: a poll has to tell a refused login
        from a phone that is away (E1497)."""
        client = await self._get_or_connect(self._key(device_id))
        return (await client.get_status()).model_dump()

    async def get_device_info(self, device_id: str) -> DiscoveredDevice | None:
        """Get device info for a specific phone."""
        mac = normalize_mac(device_id)
        entry = self._phones.get(mac)
        if not entry:
            return None

        try:
            client = await self._get_or_connect(mac)
            status = await client.get_status()
            return DiscoveredDevice(
                mac_address=mac,
                ip_address=entry.ip,
                name=status.info.model or f"Grandstream @ {entry.ip}",
                vendor="Grandstream",
                model=status.info.model,
                firmware_version=status.info.firmware_version,
                device_type="phone",
                status="online",
                serial_number=status.info.serial_number,
            )
        except (GrandstreamError, ConnectionError, TimeoutError, OSError):
            return None

    # ═══════════════════════════════════════════════════════════════════
    # Phone fleet management
    # ═══════════════════════════════════════════════════════════════════

    def add_phone(
        self,
        ip: str,
        *,
        mac: str = "",
        password: str | None = None,
        acknowledge_plaintext: bool = False,
    ) -> str:
        """
        Register a phone to be managed.

        Validates the phone IP through the SSRF guard before accepting
        the registration. Returns the normalized MAC address (or a
        placeholder if unknown).
        """
        self._validate_phone_ip(ip)
        mac_norm = normalize_mac(mac) if mac else f"pending:{ip}"
        pwd = password or self.password

        self._phones[mac_norm] = _PhoneEntry(
            ip=ip,
            password=pwd,
            client=None,
            acknowledge_plaintext=acknowledge_plaintext,
        )
        logger.info("Phone registered: %s at %s", mac_norm, ip)
        return mac_norm

    def _key(self, device_id: str) -> str:
        """The key a phone was added under: ``add_phone``'s own answer as given (a phone
        added without a MAC is ``pending:<ip>``, which normalizing can mangle), else the
        normalized MAC."""
        return device_id if device_id in self._phones else normalize_mac(device_id)

    def remove_phone(self, mac: str) -> bool:
        """Remove a phone from management."""
        mac_norm = normalize_mac(mac)
        entry = self._phones.pop(mac_norm, None)
        if entry:
            logger.info("Phone removed: %s", mac_norm)
            return True
        return False

    def list_registered_phones(self) -> dict[str, str]:
        """Return {mac: ip} of all registered phones."""
        return {mac: entry.ip for mac, entry in self._phones.items()}

    # ═══════════════════════════════════════════════════════════════════
    # Phone configuration
    # ═══════════════════════════════════════════════════════════════════

    async def get_phone_config(self, mac: str, p_values: list[str] | None = None) -> AdapterResult:
        """Read P-values from a phone."""
        try:
            client = await self._get_or_connect(normalize_mac(mac))
            config = await client.get_config(p_values)
            # (B): the P-value map is keyed by opaque P-codes that the
            # central redactor can't recognise, so a future read endpoint would
            # leak SIP auth / admin / XML passwords and provisioning URLs. Mask
            # the exact P-codes set_phone_config already blocks on write — the
            # read path must be symmetric with the write block.
            if isinstance(config, dict):
                config = {k: ("***" if _forbidden(k) else v) for k, v in config.items()}
            return AdapterResult.ok(data=config)
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def set_phone_config(
        self, mac: str, p_values: dict[str, str], *, force: bool = False
    ) -> AdapterResult:
        """Write P-values to a phone.

        The generic P-value write channel is now restricted to the
        ``_SAFE_P_VALUE_ALLOWLIST`` — display, locale, NTP, syslog
        settings only. Credential / SIP-auth / provisioning P-values
        are explicitly blocked because the previous unrestricted
        version was a credential-stomping primitive.

        Use :meth:`configure_sip_account` to rotate SIP creds and
        :meth:`provision_phone` for full template-driven config push.
        """
        try:
            self._check_write_allowed(force, "set_phone_config")
            blocked = sorted(k for k in p_values if _forbidden(k))
            if blocked:
                raise GrandstreamError(
                    "set_phone_config refuses to write protected P-values "
                    f"{blocked}. Use the dedicated provisioning API instead."
                )
            unknown = sorted(k for k in p_values if k not in _SAFE_P_VALUE_ALLOWLIST)
            if unknown:
                raise GrandstreamError(
                    "set_phone_config refuses to write P-values outside the "
                    f"safe allowlist: {unknown}"
                )
            client = await self._get_or_connect(normalize_mac(mac))
            if not await client.set_config(p_values):
                # The request reached the phone and the phone answered -- the
                # transport is healthy, the write was rejected. Record it as a
                # success for circuit-breaker purposes so a bad P-value cannot
                # trip the breaker and cut off reads to a perfectly reachable
                # phone; the caller still gets a failed AdapterResult.
                self._circuit.record_success()
                return AdapterResult.fail(error=f"Phone {mac} refused the config write")
            self._circuit.record_success()
            return AdapterResult.ok(message=f"Config pushed to {mac}")
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamError as exc:
            self._circuit.record_failure()
            return AdapterResult.fail(error=exception_text(exc))

    async def provision_phone(
        self, mac: str, config: PhoneConfig, *, force: bool = False
    ) -> AdapterResult:
        """
        Provision a phone with a full config.

        Generates XML and pushes P-values directly if the phone is reachable.
        Write-gated.
        """
        try:
            self._check_write_allowed(force, "provision_phone")
            # Generate XML (for serving via provisioning endpoint)
            xml = self._provisioner.generate_config_xml(config)
            filename = self._provisioner.get_config_filename(mac)

            # Also push directly to the phone if reachable. Direct push is
            # best-effort: an *unreachable* phone legitimately degrades to
            # XML-only provisioning (direct_push=False). But genuine failures
            # (auth, API rejection, validation, read-only) must NOT be swallowed
            # as "success" — let them bubble to the outer GrandstreamError handler
            # so the caller gets AdapterResult.fail() instead of a false success.
            try:
                client = await self._get_or_connect(normalize_mac(mac))
                # Extract P-values from config and push
                p_values = self._config_to_p_values(config)
                if not await client.set_config(p_values):
                    # An explicit refusal is an API rejection, not an
                    # unreachable phone -- it must not degrade quietly to
                    # "XML only". Raise so the outer handler fails the call.
                    raise GrandstreamError(f"Phone {mac} refused the config write")
                if config.line_keys:
                    # Keys written as P-values are stored but never reach the keys, and
                    # the phone drops them at the next boot (lab GXP2170, 2026-12-09):
                    # they go through its key API.
                    keys = await self.configure_blf_keys(mac, config.line_keys, force=force)
                    if not keys.success:
                        raise GrandstreamError(keys.error or f"Phone {mac} refused the keys")
                direct_push = True
            except (
                GrandstreamConnectionError,
                GrandstreamTimeoutError,
                TimeoutError,
                ConnectionError,
                OSError,
            ) as exc:
                logger.warning("Direct push to %s failed (%s), XML provisioning only", mac, exc)
                direct_push = False

            return AdapterResult.ok(
                data={
                    "xml": xml,
                    "filename": filename,
                    "direct_push": direct_push,
                },
                message=f"Phone {mac} provisioned"
                + (" (direct push)" if direct_push else " (XML only)"),
            )
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def reboot_phone(self, mac: str, *, force: bool = False) -> AdapterResult:
        """Reboot a phone. Write-gated."""
        try:
            self._check_write_allowed(force, "reboot_phone")
            client = await self._get_or_connect(self._key(mac))
            if not await client.reboot():
                return AdapterResult.fail(error=f"Reboot of {mac} could not be confirmed")
            return AdapterResult.ok(message=f"Reboot sent to {mac}")
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamUnsettledWriteError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=OUTCOME_UNKNOWN)
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def factory_reset_phone(self, mac: str, *, force: bool = False) -> AdapterResult:
        """Factory reset a phone. Strictly gated.

        The client returns False on transport errors so a typo can't
        masquerade as success. We propagate that as ``AdapterResult.fail``.
        """
        try:
            self._check_write_allowed(force, "factory_reset")
            client = await self._get_or_connect(normalize_mac(mac))
            ok = await client.factory_reset()
            if not ok:
                return AdapterResult.fail(error=f"Factory reset to {mac} could not be confirmed")
            return AdapterResult.ok(message=f"Factory reset issued to {mac}")
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamUnsettledWriteError as exc:
            return AdapterResult.fail(error=exception_text(exc), error_code=OUTCOME_UNKNOWN)
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def firmware_upgrade(
        self,
        mac: str,
        firmware_url: str,
        expected_sha256: str,
        *,
        force: bool = False,
    ) -> AdapterResult:
        """Push a firmware upgrade to a phone with checksum verification.

        Requires HTTPS firmware URL + caller-supplied sha256 of the
        firmware blob. The adapter downloads + verifies the blob
        before instructing the phone to apply it. A checksum mismatch
        aborts the operation (the phone never sees the firmware).
        """
        try:
            self._check_write_allowed(force, "firmware_upgrade")
            if not firmware_url.startswith("https://"):
                raise GrandstreamError(f"Firmware URL must use HTTPS, got: {firmware_url!r}")
            if not expected_sha256 or len(expected_sha256) != 64:
                raise GrandstreamError("Firmware upgrade requires a 64-char hex sha256 checksum")

            # Download firmware blob and verify checksum. Every connection goes to
            # a checked address; with the userspace overlay the proxy is asked for
            # that address, not the name (N5, 27.01: it was asked for the name,
            # unchecked). A redirect is followed on the URL's own origin only.
            async with build_async_client(timeout=120.0, follow_redirects=True) as http:
                resp = await http.get(firmware_url)
                if resp.status_code != 200:
                    raise GrandstreamError(f"Firmware download returned HTTP {resp.status_code}")
                blob = resp.content
            actual = hashlib.sha256(blob).hexdigest().lower()
            if actual != expected_sha256.lower():
                raise GrandstreamError(
                    f"Firmware checksum mismatch: expected {expected_sha256}, got {actual}"
                )
            logger.info(
                "Firmware blob verified (%d bytes, sha256=%s); instructing phone %s",
                len(blob),
                actual,
                mac,
            )

            # Tell phone to fetch the (now-verified) firmware. The
            # phone will re-fetch via its own HTTPS connection — we
            # cannot push the blob over the CGI interface.
            client = await self._get_or_connect(normalize_mac(mac))
            if not await client.set_config(
                {
                    "P192": firmware_url.rsplit("/", 1)[0],  # upgrade server (URL minus filename)
                    "P145": "1",  # firmware upgrade enabled
                    "P237": firmware_url.rsplit("/", 1)[0],  # provision server (same path)
                }
            ):
                return AdapterResult.fail(
                    error=f"Phone {mac} refused the firmware upgrade settings"
                )
            return AdapterResult.ok(
                data={"firmware_url": firmware_url, "sha256": actual},
                message=f"Firmware upgrade scheduled on {mac}",
            )
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except (aiohttp.ClientError, httpx.HTTPError) as exc:
            return AdapterResult.fail(error=f"Firmware download failed: {exception_text(exc)}")

    async def configure_sip_account(
        self,
        mac: str,
        sip_server: str,
        extension: str,
        password: str,
        *,
        display_name: str = "",
        account_index: int = 0,
        force: bool = False,
    ) -> AdapterResult:
        """Quick SIP registration setup for a phone. Write-gated.

        Pushes live SIP auth credentials to the phone, so it is gated
        exactly like the other Grandstream write methods (set_phone_config,
        reboot_phone, …): refused under ADAPTER_READ_ONLY unless force=True.
        """
        try:
            self._check_write_allowed(force, "configure_sip_account")
            client = await self._get_or_connect(normalize_mac(mac))
            xml = self._provisioner.generate_minimal_registration_xml(
                sip_server=sip_server,
                extension=extension,
                password=password,
                display_name=display_name,
                account_index=account_index,
            )
            # Parse the XML back to P-values and push directly
            config = PhoneConfig(
                accounts=[
                    SIPAccountConfig(
                        account_index=account_index,
                        active=True,
                        sip_server=sip_server,
                        sip_user_id=extension,
                        auth_id=extension,
                        auth_password=password,
                        display_name=display_name or extension,
                    )
                ]
            )
            # The account's own P-values only. A whole-config push here also sent the
            # network section, whose IP mode defaults to DHCP: a phone with a static
            # address would have lost it with every SIP account write.
            p_values = self._provisioner._account_to_p_values(config.accounts[0])
            if not await client.set_config(p_values):
                return AdapterResult.fail(error=f"Phone {mac} refused the SIP account write")

            return AdapterResult.ok(
                data={"xml": xml, "extension": extension},
                message=f"SIP account {extension} configured on {mac}",
            )
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def configure_blf_keys(
        self, mac: str, keys: list[LineKeyConfig], *, force: bool = False
    ) -> AdapterResult:
        """Set line keys (BLF, speed dial, ...) through the phone's own key API. Write-gated.

        Reads the live key table, changes the named keys, saves the whole table back
        (``api-save_mpk``, as the phone's web app does) and reads it again: a key the
        phone kept differently fails the call. ``data["before"]`` is the table as it was,
        for ``restore_line_keys``. Proven on the lab GXP2170 (2026-12-09): a BLF key for
        another extension made the PBX hold the phone's dialog subscription for it.
        This wrote P-values with ``set_config`` before, which that phone stores without
        changing a key, at numbers that are not its key settings.
        """
        try:
            self._check_write_allowed(force, "configure_blf_keys")
            if not keys:
                return AdapterResult.fail(error="No line keys given")
            wanted: dict[int, dict[str, Any]] = {}
            for key in keys:
                code = LINE_KEY_TABLE_MODES.get(key.mode)
                if code is None:
                    return AdapterResult.fail(
                        error=f"Line key mode {key.mode!s} is not one the phone offers"
                    )
                wanted[key.key_index] = {
                    "TypeMode": code,
                    "Account": key.account_index,
                    "Description": key.label,
                    "ValueName": key.value,
                }
            client = await self._get_or_connect(self._key(mac))
            before = await client.get_line_keys()
            table = [dict(row) for row in before]
            by_key = {_key_number(row): row for row in table}
            missing = sorted(set(wanted) - set(by_key))
            if missing:
                return AdapterResult.fail(error=f"Phone {mac} has no line key {missing}")
            for number, fields in wanted.items():
                by_key[number].update(fields)
            if not await client.save_line_keys(table):
                return AdapterResult.fail(error=f"Phone {mac} refused the line-key write")
            after = {_key_number(row): row for row in await client.get_line_keys()}
            differ = sorted(
                n
                for n, f in wanted.items()
                if any(after.get(n, {}).get(k) != v for k, v in f.items())
            )
            if differ:
                return AdapterResult(
                    success=False,
                    error=f"Phone {mac} kept line keys {differ} differently",
                    data={"before": before},
                )
            return AdapterResult.ok(
                data={"before": before, "keys": sorted(wanted)},
                message=f"{len(wanted)} line keys configured on {mac}",
            )
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    async def restore_line_keys(
        self, mac: str, table: list[dict[str, Any]], *, force: bool = False
    ) -> AdapterResult:
        """Put a phone's key table back as ``configure_blf_keys`` found it (its
        ``data["before"]``). Write-gated; the table must name the phone's own keys, and
        the phone must answer with exactly that table afterwards."""
        try:
            self._check_write_allowed(force, "restore_line_keys")
            client = await self._get_or_connect(self._key(mac))
            current = await client.get_line_keys()
            if sorted(map(_key_number, table)) != sorted(map(_key_number, current)):
                return AdapterResult.fail(error=f"That key table is not phone {mac}'s")
            if not await client.save_line_keys([dict(row) for row in table]):
                return AdapterResult.fail(error=f"Phone {mac} refused the line-key write")
            after = {_key_number(row): row for row in await client.get_line_keys()}
            differ = sorted(
                _key_number(row)
                for row in table
                if any(after.get(_key_number(row), {}).get(k) != v for k, v in row.items())
            )
            if differ:
                return AdapterResult.fail(error=f"Phone {mac} kept line keys {differ} differently")
            return AdapterResult.ok(message=f"Line keys restored on {mac}")
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))
        except GrandstreamError as exc:
            return AdapterResult.fail(error=exception_text(exc))

    # ═══════════════════════════════════════════════════════════════════
    # Bulk operations
    # ═══════════════════════════════════════════════════════════════════

    async def bulk_reboot(
        self, mac_list: list[str] | None = None, *, force: bool = False
    ) -> AdapterResult:
        """Reboot multiple phones concurrently. Write-gated."""
        try:
            self._check_write_allowed(force, "bulk_reboot")
        except GrandstreamReadOnlyError as exc:
            return AdapterResult.fail(error=exception_text(exc))

        targets = mac_list or list(self._phones.keys())
        sem = asyncio.Semaphore(self._MAX_CONCURRENT_PHONES)
        results: dict[str, bool] = {}

        async def _reboot_one(mac: str) -> None:
            async with sem:
                try:
                    client = await self._get_or_connect(normalize_mac(mac))
                    results[mac] = await client.reboot()
                except Exception as exc:
                    logger.warning("Reboot failed for %s: %s", mac, exc)
                    results[mac] = False

        gather_results = await asyncio.gather(
            *(_reboot_one(mac) for mac in targets),
            return_exceptions=True,
        )
        for i, r in enumerate(gather_results):
            if isinstance(r, Exception):
                logger.error("Unexpected error rebooting phone %s: %s", targets[i], r)
                results[targets[i]] = False

        success_count = sum(1 for v in results.values() if v)
        return AdapterResult.ok(
            data=results,
            message=f"Rebooted {success_count}/{len(targets)} phones",
        )

    async def generate_all_configs(self, configs: dict[str, PhoneConfig]) -> dict[str, str]:
        """
        Generate XML config files for multiple phones.

        Args:
            configs: {mac_address: PhoneConfig}

        Returns:
            {filename: xml_content}
        """
        result: dict[str, str] = {}
        for mac, config in configs.items():
            filename = self._provisioner.get_config_filename(mac)
            xml = self._provisioner.generate_config_xml(config)
            result[filename] = xml
        return result

    # ═══════════════════════════════════════════════════════════════════
    # Internal helpers
    # ═══════════════════════════════════════════════════════════════════

    async def _get_or_connect(self, mac: str) -> GrandstreamPhoneClient:
        """Get or create + connect a phone client.

        Re-validates the phone IP through the SSRF guard on every
        reconnect so a tampered ``_PhoneEntry.ip`` can't be exploited.
        """
        entry = self._phones.get(mac)
        if not entry:
            raise GrandstreamConnectionError(f"Phone {mac} not registered")

        # Re-validate IP on every connect — defense in depth.
        self._validate_phone_ip(entry.ip)

        if entry.client and entry.client.connected:
            return entry.client

        # The saved login's username: without it every phone was logged in to as
        # "admin" with the password saved for another user, a failed login each poll
        # (the phone locks its admin after five).
        client = GrandstreamPhoneClient(
            host=entry.ip,
            password=entry.password,
            username=self.username,
            port=self._phone_port,
            use_ssl=self._phone_use_ssl,
            acknowledge_plaintext=entry.acknowledge_plaintext,
        )
        await client.connect()
        entry.client = client
        return client

    def _config_to_p_values(self, config: PhoneConfig) -> dict[str, str]:
        """The P-values ``provision_phone`` pushes: the provisioning file's own, but its
        line keys (they go through the key API) and the provisioning server settings.

        This left out the general settings (ring volume, brightness, time zone, NTP,
        passwords): provision_phone reported a direct push while the lab phone's
        brightness never changed (2026-12-09).
        """
        return self._provisioner.generate_p_values(
            config.model_copy(update={"line_keys": []}), include_provisioning=False
        )


class _PhoneEntry:
    """Internal record for a registered phone."""

    __slots__ = ("ip", "password", "client", "acknowledge_plaintext")

    def __init__(
        self,
        ip: str,
        password: str,
        client: GrandstreamPhoneClient | None,
        *,
        acknowledge_plaintext: bool = False,
    ):
        self.ip = ip
        self.password = password
        self.client = client
        self.acknowledge_plaintext = acknowledge_plaintext


def _parse_subnet(
    cidr: str,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse a subnet string for the SSRF allowlist; return None on failure."""
    if not cidr:
        return None
    try:
        return ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        logger.warning("Ignoring invalid subnet in Grandstream allowlist: %r", cidr)
        return None
