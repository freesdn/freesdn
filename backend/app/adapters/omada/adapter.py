# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""FreeSDN - TP-Link Omada Controller Adapter."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Collection
from datetime import UTC, datetime
from typing import Any, ClassVar

from app.adapters import io_policy
from app.adapters.apply_context import counting_device_writes, write_refused
from app.adapters.base import (
    NOT_SENT,
    OUTCOME_UNKNOWN,
    AdapterDevice,
    AdapterManifest,
    AdapterResult,
    BaseAdapter,
    DeviceTypeCapabilities,
    DiscoveredDevice,
)
from app.adapters.capabilities import Capability
from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConnectionError,
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterOutOfTimeError,
)
from app.adapters.omada.client import (
    OmadaApiClient,
    OmadaClientConfig,
    controller_gone,
    port_as_in_force,
    profile_tagged_mode,
    radio_channel,
    radio_width,
    ssid_vlan,
    ssid_vlans_in_force,
)
from app.adapters.omada.constants import (
    DEVICE_STATUS_CATEGORY_MAP,
    DEVICE_STATUS_MAP,
    DEVICE_TYPE_ENDPOINT,
    DEVICE_TYPE_MAP,
    REBOOT_COOLDOWN_SECONDS,
)
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaAuthError,
    OmadaAuthorizationError,
    OmadaLoginCutShortError,
    OmadaNotFoundError,
    OmadaNotKeptError,
    OmadaNotSentError,
    OmadaPartialListError,
    OmadaPortUnknownError,
    OmadaRateLimitError,
    OmadaReadOnlyError,
    OmadaRefusedError,
    OmadaSessionExpiredError,
    OmadaSiteNotNamedError,
    OmadaTimeoutError,
    OmadaUnsupportedEndpointError,
    OmadaValidationError,
)
from app.adapters.omada.exceptions import (
    OmadaConnectionError as OmadaClientConnectionError,
)
from app.adapters.omada.models import (
    NormalizedACLRule,
    NormalizedAPDetail,
    NormalizedChannelUtil,
    NormalizedClient,
    NormalizedDHCPReservation,
    NormalizedEvent,
    NormalizedFirewallRule,
    NormalizedFirmwareOverview,
    NormalizedFirmwareStatus,
    NormalizedGatewayDetail,
    NormalizedGatewayPort,
    NormalizedIPGroup,
    NormalizedIPMACBinding,
    NormalizedMACTableEntry,
    NormalizedPoESchedule,
    NormalizedPort,
    NormalizedPortProfile,
    NormalizedRogueAP,
    NormalizedSsid,
    NormalizedStaticRoute,
    NormalizedSwitchDetail,
    NormalizedTopologyDevice,
    NormalizedVlan,
    OmadaDeviceMetrics,
)
from app.adapters.omada.utils import normalize_mac
from app.core.device_slot import begin_cooldown, end_cooldown
from app.core.redaction import REDACTED_MARK, mask_config
from app.core.url_host import url_host
from app.core.url_secrets import exception_text, reply_text

logger = logging.getLogger(__name__)

#: After the first try, how long a PoE cycle waits before each further try to switch the
#: port on again (seconds).
_POE_ON_RETRY_WAITS = (2, 5)
#: What a device of a batch still has to have of a time limit to be looked up and given its
#: command (seconds).
_COMMAND_SECONDS = 8.0
#: How long a controller that left a request without an answer has to answer another one.
_STILL_ANSWERS_SECONDS = 10.0

#: Said of a port that followed its port profile before its PoE was switched off.
OWN_SETTINGS_NOW = "it has settings of its own now and no longer follows its port profile"

#: In no Omada version is a LAG or a mirror an object of its own that can be made: it is
#: a mode of its ports, sent with all their settings (E571: both were sent to addresses
#: that do not exist, or as a part of a LAG that is replaced whole).
_LAG_WRITES = (
    "FreeSDN cannot make or change a LAG on an Omada switch yet: it is a mode of its "
    "ports, and all settings of each port have to go along. Nothing was sent. "
    "Do it on the controller."
)

#: What names the account at a provider beside its password, in the WAN ports and the dynamic
#: DNS accounts of 5.15.24.18 and 6.3.0.111; and an update address of one's own, which can hold
#: its key anywhere, and a DHCP option, in which some providers take the login.
_PROVIDER_LOGIN = frozenset({"username", "userName", "merUsername", "updateUrl", "dhcpOptions"})


def _without_logins(value: Any) -> Any:
    """``value``, of the WAN or dynamic DNS settings, with every login in it hidden: it goes
    into a stored configuration (E1616). By the rule for every stored configuration, which
    knows passwords, PINs and addresses with a login in them, and ``_PROVIDER_LOGIN``."""

    def hide(part: Any) -> Any:
        if isinstance(part, dict):
            return {
                key: REDACTED_MARK if item and key in _PROVIDER_LOGIN else hide(item)
                for key, item in part.items()
            }
        return [hide(item) for item in part] if isinstance(part, list) else part

    return mask_config(hide(value), REDACTED_MARK)


#: What the site's WAN answer holds of its settings; the rest is what each model can do, and
#: whether its ports are up.
_WAN_SETTINGS = (
    "enable",
    "portUuids",
    "interval",
    "unit",
    "wanPortSettings",
    "usbLteSettings",
    "lteWanSettings",
    "wanLoadBalance",
)
#: Of ``wanLoadBalance``: which WAN port steps in for which. The rest shares the load.
_WAN_BACKUP = ("linkBackup", "primaryWan", "backupWan", "method", "mode", "timeRangeId")

_NO_DDNS_WRITE = (
    "FreeSDN cannot change the dynamic DNS accounts of an Omada controller. Nothing was sent. "
    "Change them on the controller."
)

#: What FreeSDN sent for the WAN settings, the failover and the load balancing went to
#: addresses that neither 5.15.24.18 nor 6.3.0.111 has. The controller's own page sends the
#: settings of all WAN ports at once (``PATCH wan/networks``), and a part of them could cut
#: a site off (E1127).
_NO_WAN_WRITE = (
    "FreeSDN cannot change the WAN settings of an Omada controller. Nothing was sent. "
    "Change them on the controller."
)

#: The controller's numbers for a port's speed and duplex.
_LINK_SPEEDS = {"auto": 0, "10m": 1, "100m": 2, "1g": 3, "2.5g": 4, "5g": 6, "10g": 5}
_DUPLEX = {"auto": 0, "half": 1, "full": 2}


#: What of a port's change is an id of the controller's, which one site gives.
_IDS_OF_A_SITE = {"profile_id", "native_network_id", "tagged_network_ids", "voice_network_id"}


def _refused_unsent(exc: Exception) -> bool:
    """Whether FreeSDN itself refused a change and sent nothing: then the error's text is
    its own and is the reason to show (E1537). An error of the controller's has a code of
    the controller's, and its words are left out of a reply."""
    return (
        isinstance(exc, OmadaApiError)
        and exc.omada_error_code is None
        and any(words in str(exc) for words in ("othing was sent", "othing was changed"))
    )


def _names_ids(change: dict[str, Any]) -> bool:
    """Whether a port's change names a network or a profile by its id (not "all" or none)."""
    return any(change.get(key) not in (None, "all", []) for key in _IDS_OF_A_SITE)


def _compute_snr(rssi: int | float | None, noise_floor: int | float | None) -> int | None:
    """Compute SNR from RSSI and noise floor (both in dBm)."""
    if rssi is None:
        return None
    nf = noise_floor if noise_floor is not None else -95  # typical 2.4/5GHz floor
    try:
        return int(rssi) - int(nf)
    except (ValueError, TypeError):
        return None


def _awaits_adoption(raw_data: dict[str, Any]) -> bool:
    """Whether a site lists a device that waits to be adopted: 2 is "pending", as the status
    of older controllers and as the ``statusCategory`` of newer ones."""
    return 2 in (raw_data.get("status"), raw_data.get("statusCategory"))


def _resolve_device_status(raw_data: dict[str, Any]) -> str:
    """Resolve device status while tolerating inconsistent statusCategory payloads."""
    status = DEVICE_STATUS_MAP.get(raw_data.get("status"), "unknown")
    status_category = raw_data.get("statusCategory")
    category_status = DEVICE_STATUS_CATEGORY_MAP.get(status_category)
    if category_status == "offline" and status == "online":
        return status
    if status == "adoption_failed":  # its category says "pending" only
        return status
    return category_status or status


# Canonical radio band codes the Omada controller accepts as the radioSetting key.
_RADIO_BAND_ALIASES = {
    "2g": "2g",
    "2.4g": "2g",
    "2.4 ghz": "2g",
    "2.4ghz": "2g",
    "5g": "5g",
    "5 ghz": "5g",
    "5ghz": "5g",
    "5g2": "5g2",
    "5g-2": "5g2",
    "5g_2": "5g2",
    "5 ghz-2": "5g2",
    "5ghz-2": "5g2",
    "6g": "6g",
    "6 ghz": "6g",
    "6ghz": "6g",
}


def _canonical_radio_band(band: str) -> str:
    """Map any band label/alias to the canonical Omada radio key (2g|5g|5g2|6g).

    The AP-detail producer, the list-summary, and live ``radioConfig`` payloads
    have historically used inconsistent band identifiers (human labels, ``5g-2``
    with a hyphen, etc.). The controller's ``radioSetting`` write key must be one
    of ``2g|5g|5g2|6g``, so normalize here before sending. Unknown values are
    passed through unchanged so a genuinely new band is not silently dropped.
    """
    return _RADIO_BAND_ALIASES.get(str(band).strip().lower(), band)


#: The fields of the controller's own 802.1X form (6.3.0.111 web UI); the read leaves
#: out the ones not set while 802.1X is off.
_DOT1X_FORM_FIELDS = frozenset(
    {
        "enable",
        "nasId",
        "radiusProfileId",
        "authMode",
        "authType",
        "vlanAssign",
        "switches",
        "macFormat",
        "resource",
        "guestVlan",
    }
)


#: 6.3's gateway ACL ends (``sourceType`` / ``destinationType``), protocols and policy
#: (the web UI's enums; lab 6.3.0.111, 2026-12-15).
_ACL_END_KINDS = {
    0: "network",
    1: "ipGroup",
    2: "ipPortGroup",
    9: "locationGroup",
    10: "domainGroup",
}
_ACL_PROTOCOL_NAMES = {256: "all", 1: "icmp", 6: "tcp", 17: "udp"}
_ACL_ACTIONS = {0: "drop", 1: "accept"}


def _gateway_acl_rule(row: dict[str, Any]) -> NormalizedFirewallRule:
    """One 6.3 gateway ACL. Its source and destination are ids of the kind ``src_type`` /
    ``dst_type`` names (networks or groups), carried in ``*_ip_group_id`` as a comma
    list; the direction reads as ``lan_to_wan``, ``lan_to_lan``, ``wan_in:<id>`` or
    ``vpn_in:<id>``."""

    def ids(key: str) -> str | None:
        found = row.get(key)
        return ", ".join(str(i) for i in found) if isinstance(found, list) and found else None

    def kind(key: str) -> str | None:
        value = row.get(key)
        return _ACL_END_KINDS.get(value) if type(value) is int else None

    protocols = row.get("protocols")
    direction = row.get("direction")
    ways: list[str] = []
    if isinstance(direction, dict):
        ways += ["lan_to_wan"] if direction.get("lanToWan") else []
        ways += ["lan_to_lan"] if direction.get("lanToLan") else []
        ways += [f"wan_in:{i}" for i in direction.get("wanInIds") or []]
        ways += [f"vpn_in:{i}" for i in direction.get("vpnInIds") or []]
    policy = row.get("policy")
    return NormalizedFirewallRule(
        id=row.get("id"),
        name=row.get("name"),
        enabled=row.get("status", True),
        index=row.get("index"),
        action=_ACL_ACTIONS.get(policy) if type(policy) is int else None,
        protocol=(
            ", ".join(_ACL_PROTOCOL_NAMES.get(p, str(p)) for p in protocols)
            if isinstance(protocols, list) and protocols
            else None
        ),
        src_type=kind("sourceType"),
        src_ip_group_id=ids("sourceIds"),
        dst_type=kind("destinationType"),
        dst_ip_group_id=ids("destinationIds"),
        direction=", ".join(ways) or None,
        log=row.get("syslog") is True,
    )


def _static_route(row: dict[str, Any]) -> dict[str, Any]:
    """One static route, from 6.3's row (``status``, ``destinations``, ``nextHopIp``,
    ``interfaceId``) or an older one. Several destinations read as one comma list."""
    destinations = row.get("destinations")
    if isinstance(destinations, list):
        destination: Any = ", ".join(str(d) for d in destinations)
    else:
        destination = row.get("destination") or row.get("dest")
    metric = row.get("metric")
    return NormalizedStaticRoute(
        id=row.get("id"),
        name=row.get("name"),
        enabled=row.get("status", row.get("enable", True)),
        destination=destination,
        subnet_mask=row.get("subnetMask") or row.get("mask"),
        gateway=row.get("nextHopIp") or row.get("gateway") or row.get("nexthop"),
        interface=row.get("interfaceId") or row.get("interface"),
        metric=metric if metric is not None else row.get("distance"),
    ).model_dump()


def _ip_group_type(value: Any) -> str | None:
    """6.3 names an IP group's type by number (0, a group of subnets: ``{ip, mask}``)."""
    if isinstance(value, str):
        return value
    return "ip_subnet" if value == 0 and not isinstance(value, bool) else None


def _ip_group_entry(entry: Any) -> str:
    """6.3 keeps an IP group's entry as ``{ip, mask}``; older firmware as a string."""
    if isinstance(entry, dict):
        mask = entry.get("mask")
        return f"{entry.get('ip')}" + (f"/{mask}" if mask is not None else "")
    return str(entry)


class OmadaAdapter(BaseAdapter):
    """
    Adapter for TP-Link Omada SDN Controller.

    Supports:
    - Switches (TL-SG series)
    - Access Points (EAP series)
    - Routers/Gateways (ER series)
    """

    # Adapter manifest
    manifest: ClassVar[AdapterManifest] = AdapterManifest(
        id="omada",
        name="TP-Link Omada SDN Controller",
        vendor="TP-Link",
        version="1.0.0",
        description="Enterprise-grade Omada integration for switches, APs, and gateways",
        controller_type="omada",
        supports_controller=True,
        supports_direct=False,
        # 6.2 validated live against an OC300; the 6.x line shares the same
        # core API surface (a few advanced endpoints differ across versions —
        # the client degrades gracefully on those). 5.9–5.14 remain supported.
        supported_versions=["5.9", "5.12", "5.13", "5.14", "6.0", "6.1", "6.2", "6.3"],
        device_types={
            "switch": DeviceTypeCapabilities(
                module="network",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.DEVICE_LOCATE,
                    Capability.DEVICE_METRICS,
                    Capability.SWITCH_PORT_CONFIG,
                    Capability.SWITCH_PORT_ENABLE,
                    Capability.SWITCH_PORT_STATUS,
                    Capability.VLAN_MANAGEMENT,
                    Capability.POE_CONTROL,
                    Capability.POE_STATUS,
                    Capability.PORT_STATISTICS,
                    Capability.SPANNING_TREE,
                    Capability.LINK_AGGREGATION,
                    Capability.MAC_TABLE,
                    Capability.STORM_CONTROL,
                    Capability.LLDP_NEIGHBORS,
                    Capability.DEVICE_FIRMWARE_CHECK,
                    Capability.DEVICE_FIRMWARE_UPGRADE,
                    # Enterprise additions
                    Capability.FIRMWARE_BATCH,
                    Capability.SWITCH_ACL,
                    Capability.DOT1X_AUTH,
                    Capability.DHCP_SNOOPING,
                    Capability.EVENTS_ALERTS,
                ],
                models=["TL-SG3428", "TL-SG2428P", "TL-SG2210P", "TL-SG3210", "*"],
            ),
            "access_point": DeviceTypeCapabilities(
                module="network",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.DEVICE_LOCATE,
                    Capability.DEVICE_METRICS,
                    Capability.WIFI_SSID_MANAGEMENT,
                    Capability.WIFI_CLIENT_LIST,
                    Capability.WIFI_CLIENT_KICK,
                    Capability.WIFI_CLIENT_BLOCK,
                    Capability.WIFI_RADIO_CONFIG,
                    Capability.WIFI_STATISTICS,
                    Capability.BAND_STEERING,
                    Capability.CLIENT_ISOLATION,
                    Capability.MESH_NETWORKING,
                    Capability.WIFI_ROAMING,
                    Capability.DEVICE_FIRMWARE_CHECK,
                    Capability.DEVICE_FIRMWARE_UPGRADE,
                    # Enterprise additions
                    Capability.FIRMWARE_BATCH,
                    Capability.ROGUE_AP_DETECTION,
                    Capability.CHANNEL_UTILIZATION,
                    Capability.SITE_RADIO_SETTINGS,
                    Capability.CAPTIVE_PORTAL,
                    Capability.HOTSPOT_VOUCHERS,
                    Capability.EVENTS_ALERTS,
                    # v26.05 wifi-advanced
                    Capability.WIFI_WIDS_WIPS,
                    Capability.WIFI_MESH_DETAIL,
                    Capability.WIFI_REGULATORY,
                    Capability.WIFI_DFS,
                    Capability.WIFI_CHANNEL_PILOT,
                    Capability.WIFI_LOCATE_AP,
                ],
                models=["EAP225", "EAP245", "EAP620", "EAP660", "EAP670", "*"],
            ),
            "gateway": DeviceTypeCapabilities(
                module="network",
                capabilities=[
                    Capability.DEVICE_INFO,
                    Capability.DEVICE_REBOOT,
                    Capability.DEVICE_METRICS,
                    Capability.ROUTING_STATIC,
                    Capability.NAT,
                    Capability.DHCP_SERVER,
                    Capability.DNS,
                    Capability.WAN_FAILOVER,
                    Capability.LOAD_BALANCING,
                    Capability.VPN_IPSEC,
                    Capability.VPN_L2TP,
                    Capability.VPN_PPTP,
                    Capability.VPN_OPENVPN,
                    Capability.VPN_WIREGUARD,
                    Capability.FIREWALL_BASIC,
                    Capability.DEVICE_FIRMWARE_CHECK,
                    Capability.DEVICE_FIRMWARE_UPGRADE,
                    # Enterprise additions
                    Capability.FIRMWARE_BATCH,
                    Capability.DHCP_RESERVATIONS,
                    Capability.IP_GROUPS,
                    Capability.URL_FILTERING,
                    Capability.STATIC_ROUTES,
                    Capability.IP_MAC_BINDING,
                    Capability.DDNS,
                    Capability.SITE_SETTINGS,
                    Capability.CONTROLLER_BACKUP,
                    Capability.EVENTS_ALERTS,
                    # v26.05 deepening — gateway-* feature modules
                    Capability.CONTROLLER_SMTP,
                    Capability.CONTROLLER_SSL_CERT,
                    Capability.CONTROLLER_ADMINS,
                    Capability.CONTROLLER_NOTIFICATIONS,
                    Capability.CONTROLLER_GLOBAL_SETTINGS,
                    Capability.CONTROLLER_MAINTENANCE,
                    Capability.CONTROLLER_CLOUD_ACCESS,
                    Capability.SITE_TIME_NTP,
                    Capability.SITE_LED_SCHEDULE,
                    Capability.SITE_REBOOT_SCHEDULE,
                    Capability.SITE_NOTIFICATIONS,
                    Capability.MONITORING_SNMP,
                    Capability.MONITORING_SYSLOG,
                    Capability.SITE_TEMPLATES,
                    Capability.SITE_CLONE,
                    Capability.BULK_DEVICE_OPS,
                    Capability.BULK_CLIENT_OPS,
                    Capability.BULK_SSID_OPS,
                    Capability.HOTSPOT_OPERATORS,
                    Capability.HOTSPOT_SMS_GATEWAY,
                    Capability.HOTSPOT_FREE_AUTH,
                    Capability.ROUTING_VRRP,
                    Capability.ROUTING_BGP,
                    Capability.ROUTING_IPV6_STATIC,
                    Capability.ROUTING_TABLE_VIEW,
                    Capability.GATEWAY_SPEED_TEST,
                    Capability.GATEWAY_SESSION_STATS,
                ],
                models=["ER605", "ER7206", "ER8411", "*"],
            ),
        },
        auth_methods=["username_password", "oauth2_client_credentials"],
        rate_limit_calls_per_minute=60,
        rate_limit_concurrent=5,
        default_sync_interval=300,
        min_sync_interval=60,
        supports_webhooks=False,
        supports_real_time_events=False,
        supports_bulk_operations=True,
    )

    def __init__(self, host: str = "", username: str = "", password: str = "", **kwargs: Any):
        super().__init__(host, username, password, **kwargs)
        mode = kwargs.get("mode", "local")
        self.verify_ssl = kwargs.get("verify_ssl", False)
        self.controller_id: str | None = None
        self.csrf_token: str | None = None
        self.base_url = (
            f"https://{url_host(host)}" if host and not host.startswith("http") else host
        )
        self._client = OmadaApiClient(
            OmadaClientConfig(
                mode=mode,
                # Local mode fields
                host=host,
                username=username or "",
                password=password or "",
                port=kwargs.get("port", 8043),
                # Cloud mode fields
                client_id=kwargs.get("client_id", ""),
                client_secret=kwargs.get("client_secret", ""),
                omada_id=kwargs.get("omada_id", ""),
                cloud_region=kwargs.get("cloud_region", ""),
                # Common fields
                use_ssl=kwargs.get("use_ssl", True),
                verify_ssl=self.verify_ssl,
                timeout=kwargs.get("timeout", 30.0),
                connect_timeout=kwargs.get("connect_timeout", 10.0),
                max_retries=kwargs.get("max_retries", 3),
                retry_backoff=kwargs.get("retry_backoff", 1.0),
                rate_limit_rpm=kwargs.get("rate_limit_rpm", 60),
                rate_limit_concurrent=kwargs.get("rate_limit_concurrent", 5),
                cache_ttl_devices=kwargs.get("cache_ttl_devices", 30),
                cache_ttl_ports=kwargs.get("cache_ttl_ports", 15),
                cache_ttl_clients=kwargs.get("cache_ttl_clients", 30),
                cache_ttl_config=kwargs.get("cache_ttl_config", 60),
            )
        )
        self._site_id: str | None = kwargs.get("site_id")
        #: Whether that is only the first of the controller's sites (``_ensure_site_id``).
        self._site_is_a_guess = False
        #: The site each device was found in, by MAC, for the writes to it.
        self._site_of_device: dict[str, str] = {}
        #: Told a device's MAC and the site it was found in. Only an adapter that was built
        #: for a device has it (``build_adapter_for_controller`` keeps the site with the
        #: device), and only that one looks for a device outside its own site.
        self.on_site_found: Callable[[str, str], Awaitable[None]] | None = None
        #: Whether a site of the controller is the FreeSDN site of the device that is to be
        #: adopted (``choose_site_to_adopt``). None: whoever asks named the site.
        self.is_site_of_device: Callable[[str], bool] | None = None
        #: The controller's mapped sites, when nobody said into which one the device is to be
        #: adopted: then it is the only one of them that lists it. None: somebody said it.
        self.sites_nobody_chose: Collection[str] | None = None
        #: The sites whose devices the last read of the inventory could not get.
        self.sites_not_read: set[str] = set()
        self._last_reboot_by_device: dict[str, float] = {}

    @property
    def connection_mode(self) -> str:
        """Return 'local' or 'cloud'."""
        return self._client.config.mode

    async def test_connection(self) -> AdapterResult:
        """Test if Omada controller is reachable (local or cloud)."""
        try:
            info = await self._client.login()
            await self._client.logout()
            return AdapterResult.ok(
                {
                    "controller_id": info.get("controller_id"),
                    "controller_version": info.get("version"),
                    "mode": info.get("mode"),
                },
                message="Connection successful",
            )
        except Exception as e:
            logger.error("Connection test failed: %s", e)
            return AdapterResult.fail(
                exception_text(e), error_code="CONNECTION_FAILED", message=reply_text(e)
            )

    async def connect(self) -> bool:
        """Connect to Omada controller (local session or cloud OAuth2)."""
        try:
            info = await self._client.login()
            self.controller_id = info.get("controller_id")
            self._connected = True
            logger.info("Connected to Omada controller at %s", self.host)
            return True

        except (AdapterConnectionError, AdapterAuthenticationError):
            raise
        except OmadaAuthError as e:
            raise AdapterAuthenticationError(str(e), adapter_id="omada") from e
        except Exception as e:
            logger.error("Failed to connect to Omada controller: %s", e)
            self._connected = False
            own = isinstance(e, AdapterOutOfTimeError)
            kind = OmadaLoginCutShortError if own else AdapterConnectionError
            raise kind(f"Omada connection failed: {e}", adapter_id="omada")

    async def disconnect(self) -> None:
        """Logout and close session."""
        try:
            await self._client.logout()
        finally:
            self._connected = False

    async def _api_request(self, method: str, endpoint: str, **kwargs: Any) -> dict[str, Any]:
        """Make authenticated API request to Omada controller."""
        if not self._connected:
            await self.connect()

        params = kwargs.pop("params", None)
        json_data = kwargs.pop("json", None)
        cache_ttl = kwargs.pop("cache_ttl", None)
        retry = kwargs.pop("retry", True)
        if kwargs:
            logger.debug("Ignoring unsupported _api_request kwargs: %s", list(kwargs.keys()))

        return await self._client._request(
            method,
            endpoint,
            params=params,
            json_data=json_data,
            cache_ttl=cache_ttl,
            retry=retry,
        )

    def _fail_from_exception(
        self,
        exc: Exception,
        *,
        default_error_code: str,
        default_message: str | None = None,
    ) -> AdapterResult:
        """Translate Omada/client exceptions into stable adapter error results."""
        text = exception_text(exc)
        if isinstance(exc, OmadaRefusedError):
            # FreeSDN's own refusal: its text is the reason.
            code = "NO_SITE" if isinstance(exc, OmadaSiteNotNamedError) else "CONFLICT"
            error = message = text
        elif isinstance(exc, OmadaReadOnlyError):
            # Read-only mode's refusal, not the controller's (403, not 502).
            code = "READ_ONLY"
            error = "read_only"
            message = default_message or text
        elif isinstance(exc, OmadaValidationError):
            code = "VALIDATION_ERROR"
            error = "invalid_configuration"
            message = default_message or text
        elif isinstance(exc, OmadaAuthorizationError):
            code = "PERMISSION_DENIED"
            error = "insufficient_permissions"
            message = default_message or text
        elif isinstance(exc, (OmadaAuthError, OmadaSessionExpiredError)):
            code = "AUTHENTICATION_FAILED"
            error = "authentication_failed"
            message = default_message or text
        elif isinstance(exc, OmadaNotFoundError):
            code = "NOT_FOUND"
            error = "resource_not_found"
            message = default_message or text
        elif isinstance(exc, OmadaRateLimitError):
            code = "RATE_LIMITED"
            error = "rate_limited"
            message = default_message or text
        elif isinstance(exc, (OmadaTimeoutError, OmadaClientConnectionError)):
            code = "CONNECTION_ERROR"
            error = "controller_unreachable"
            message = default_message or text
        elif isinstance(exc, OmadaNotKeptError) or _refused_unsent(exc):
            code = default_error_code
            error = message = text
        elif isinstance(exc, OmadaApiError):
            code = default_error_code
            error = "controller_error"
            message = default_message or text
        else:
            code = default_error_code
            error = text
            message = default_message or text

        logger.warning(
            "adapter.omada.error_translated",
            extra={
                "source": exc.__class__.__name__,
                "error_code": code,
                "error": error,
            },
        )
        return AdapterResult.fail(error, error_code=code, message=message)

    def _setting_not_written(
        self, exc: Exception, what: str, *, default_error_code: str
    ) -> AdapterResult:
        """What a write of one settings object that failed answers. This firmware having no
        such setting is "not supported", not a failure of the controller (E1522)."""
        if isinstance(exc, OmadaUnsupportedEndpointError):
            why = f"This Omada controller's firmware does not serve {what}. Nothing was changed."
            return AdapterResult.fail(why, error_code="NOT_SUPPORTED", message=why)
        return self._fail_from_exception(exc, default_error_code=default_error_code)

    # =========================================================================
    # Discovery Methods
    # =========================================================================

    async def get_sites(self) -> list[dict[str, Any]]:
        """Get all sites from controller.

        Raises on failure so callers (e.g. probe endpoint) can surface
        the real error instead of silently returning an empty list.
        """
        sites = await self._client.get_sites()
        return [
            {"id": site.get("siteId") or site.get("id"), "name": site.get("name")} for site in sites
        ]

    async def still_answers(self) -> bool | None:
        """Whether the controller answers anything, asked after a request that had no
        answer: one switch that hangs is not a controller that is gone. None: it had less
        than its time to answer, as that of the task was over (E722)."""
        left = io_policy.time_left()
        try:
            with io_policy.time_limit(_STILL_ANSWERS_SECONDS):
                await self._client.ask_for_a_sign()
        except AdapterError as exc:
            if isinstance(exc, AdapterOutOfTimeError):
                return None if left is not None and left < _STILL_ANSWERS_SECONDS else False
            return not controller_gone(exc)
        return True

    async def _ensure_site_id(self) -> str | None:
        """Resolve active site ID, defaulting to first discovered site."""
        if self._site_id:
            return self._site_id
        sites = await self.get_sites()
        if sites:
            self._site_id = sites[0].get("id")
            self._site_is_a_guess = len(sites) > 1
            self._client.assumed_site = self._site_id if self._site_is_a_guess else None
        return self._site_id

    def _drop_the_guess(self) -> None:
        """A device is looked for in every site, and the one it is found in is no guess."""
        if self._site_is_a_guess:
            self._site_id, self._site_is_a_guess = None, False
            self._client.assumed_site = None

    def set_active_site(self, site_id: str | None) -> None:
        """Explicitly set the active site for all subsequent operations. None: no site is
        named, and only a device that is found in one can be changed."""
        self._site_id = site_id
        self._site_is_a_guess = False
        self._client.assumed_site = None
        logger.info("adapter.omada.site_changed", extra={"site_id": site_id})

    def get_active_site_id(self) -> str | None:
        """Return the currently active site ID (may be None if not yet resolved)."""
        return self._site_id

    async def _find_device_site(self, device_id: str) -> tuple[str, dict[str, Any]] | None:
        """
        Find device by MAC address: in the active site, else in the controller's others
        (it can have been moved there on the controller). Not in others when the site was
        set for whoever asks: a user who may use one site of the controller names any MAC.
        Several sites can list a device that waits to be adopted, which says nothing of the
        one it belongs to: only the site it is known in counts then, or the only one.

        Returns:
            (site_id, raw_device) tuple when found.
        """
        target = normalize_mac(device_id)
        self._drop_the_guess()
        own = self._site_id
        row = await self._device_in_site(own, target) if own else None
        if row is not None and not _awaits_adoption(row):
            return await self._site_was_found(target, own), row
        waiting = (own, row) if own and row is not None else None
        if own and self.on_site_found is None:
            return waiting
        sites = [site["id"] for site in await self.get_sites() if site.get("id")]
        for site_id in sites:
            if site_id == own:
                continue
            row = await self._device_in_site(site_id, target)
            if row is not None and not _awaits_adoption(row):
                return await self._site_was_found(target, site_id), row
            if row is not None and waiting is None:
                waiting = (site_id, row)
        return waiting if waiting and (waiting[0] == own or len(sites) == 1) else None

    async def _device_in_site(self, site_id: str, target: str) -> dict[str, Any] | None:
        """The device ``target`` (a normalized MAC) as this site lists it, or None."""
        try:
            rows = await self._client.get_devices(site_id)
        except Exception as exc:
            if controller_gone(exc):
                raise  # the next site would be asked in vain, for as long
            logger.warning("Failed to enumerate devices for site %s: %s", site_id, exc)
            return None
        return next((row for row in rows if normalize_mac(row.get("mac")) == target), None)

    async def _site_was_found(self, target: str, site_id: str) -> str:
        if self.on_site_found is not None:
            await self.on_site_found(target, site_id)  # may refuse it: not remembered then
        self._site_of_device[target] = site_id
        return site_id

    async def _enter_site_of(self, target: str, site_id: str) -> str:
        """:meth:`_site_was_found`, and what is asked next is asked there."""
        await self._site_was_found(target, site_id)
        self.set_active_site(site_id)
        return site_id

    async def _site_to_write(self, device_mac: str, *, names_ids: bool = False) -> str | None:
        """The site a write to this device goes to: the one it is in, else the one that is
        stored with it, else the only one the controller has; None without any.

        Never a guess: a device stored without its site was written to in the first of the
        controller's sites. ``names_ids``: the write names networks, profiles or SSIDs by
        the controller's ids, which were looked up for the site the device was known in, so
        it is refused when the device is in another.
        """
        target = normalize_mac(device_mac)
        self._drop_the_guess()
        known = self._site_id
        site_id = self._site_of_device.get(target)
        if site_id is None:
            try:
                found = await self._find_device_site(target)
            except AdapterError as exc:
                if known is None or controller_gone(exc) or isinstance(exc, OmadaRefusedError):
                    raise
                found = None
            if found is None and known is not None and self.on_site_found is not None:
                await self.on_site_found(target, known)  # may refuse this one, too (E1618)
            site_id = found[0] if found else known
        if site_id is not None and (site_id == known or not names_ids):
            return site_id
        sites = [site["id"] for site in await self.get_sites() if site.get("id")]
        if len(sites) < 2:
            return site_id or next(iter(sites), None)
        if site_id is None:
            raise OmadaRefusedError(
                "FreeSDN does not know in which site of the controller this device is, and "
                "could not find it in any of them. Nothing was sent. Run a sync and try again."
            )
        raise OmadaRefusedError(
            "This device is in another site of the controller than FreeSDN knew, and the "
            "networks and profiles of this change were looked up for that one. Nothing was "
            "sent. FreeSDN knows the site now: try again."
        )

    async def _site_to_adopt(self, device_mac: str) -> str | None:
        """:meth:`_site_to_write` for a device that waits for its adoption, which several
        sites can list: the active site if it lists the device, else the only one that does
        and is the device's site in FreeSDN, too. When neither tells, the active one, which
        somebody named, or none at all. ``sites_nobody_chose``: the only mapped one that
        lists it.
        """
        target = normalize_mac(device_mac)
        self._drop_the_guess()
        named = self._site_id
        sites = [site["id"] for site in await self.get_sites() if site.get("id")]
        if len(sites) < 2:
            return next(iter(sites), named)
        if named and self.on_site_found is None:  # set for whoever asks
            return await self._enter_site_of(target, named)
        listing: list[str] = []
        for site_id in sorted(sites, key=lambda one: one != named):  # the named one first
            # A site that cannot be read ends it: that one may list the device as well.
            rows = await self._client.get_devices(site_id)
            row = next((r for r in rows if normalize_mac(r.get("mac")) == target), None)
            if row is not None and (site_id == named or not _awaits_adoption(row)):
                return await self._enter_site_of(target, site_id)  # it has a site by now
            if row is not None:
                listing.append(site_id)
        is_its_site = self.is_site_of_device or (lambda _site_id: named is None)
        own = [site_id for site_id in listing if is_its_site(site_id)]
        if self.sites_nobody_chose is not None:
            mapped = [one for one in listing if one in self.sites_nobody_chose] or listing
            own = [one for one in mapped if one in own] or own
            if len(own) == 1 and own != mapped:
                raise OmadaSiteNotNamedError(OmadaSiteNotNamedError.NOBODY_CHOSE)
        if len(own) == 1:
            return await self._enter_site_of(target, own[0])
        if named:
            return await self._enter_site_of(target, named)
        if len(listing) > 1:
            raise OmadaSiteNotNamedError(OmadaSiteNotNamedError.SEVERAL_LIST_IT)
        if listing:
            raise OmadaSiteNotNamedError
        return await self._site_to_write(device_mac)  # says that no site has it

    async def discover_devices(self) -> list[DiscoveredDevice]:
        """Discover all devices managed by Omada controller.

        Each discovered device's ``raw_data`` includes ``_omada_site_id`` and
        ``_omada_site_name`` so the caller can resolve site mappings.

        Raises when the controller could not be read: an empty list there made a
        failed discovery a success with no devices. One site that fails leaves the
        others' devices.
        """
        devices, failure = await self._read_inventory()
        if failure is not None and not devices:
            raise failure
        return devices

    async def _read_inventory(self) -> tuple[list[DiscoveredDevice], Exception | None]:
        """The devices of every site that answered, and the failure of one that did not."""
        devices: list[DiscoveredDevice] = []
        failure: Exception | None = None
        self.sites_not_read = set()
        for site in await self.get_sites():
            site_id = site.get("id")
            site_name = site.get("name", "")
            if self._site_id and site_id != self._site_id:
                continue

            try:
                site_devices = await self._client.get_devices(site_id)

                for device_data in site_devices:
                    # Tag device with its Omada site origin
                    device_data["_omada_site_id"] = site_id
                    device_data["_omada_site_name"] = site_name
                    device = self._normalize_to_discovered(device_data)
                    devices.append(device)
            except Exception as e:
                logger.error("Failed to get devices for site %s: %s", site_id, e)
                failure = e
                self.sites_not_read.add(str(site_id))

        return devices, failure

    async def get_device_status(self, device_id: str) -> dict[str, Any]:
        """Get current status of a device."""
        return self._status_of(await self.get_device_info(device_id))

    async def get_device_statuses(self, device_ids: list[str]) -> dict[str, dict[str, Any]]:
        """The status of each of ``device_ids`` (a MAC or a serial, as
        :meth:`get_device_status` takes it) from one read of the inventory, by the id it
        was asked by. Each lookup read and normalized the whole inventory: 300 devices
        on a controller made 90,000 normalizations a status pass (baseline review B35).
        An id not found while a site could not be read is left out: it may be there."""
        devices, failure = await self._read_inventory()
        if failure is not None and not devices:
            raise failure
        by_mac: dict[str, int] = {}
        by_serial: dict[str, int] = {}
        for index, device in enumerate(devices):
            by_mac.setdefault(device.mac_address, index)
            by_serial.setdefault(device.serial_number, index)
        statuses: dict[str, dict[str, Any]] = {}
        for device_id in device_ids:
            # The first device of the inventory either names, as get_device_info finds it.
            found = [
                index
                for index in (by_mac.get(normalize_mac(device_id)), by_serial.get(device_id))
                if index is not None
            ]
            if found or failure is None:
                statuses[device_id] = self._status_of(devices[min(found)] if found else None)
        return statuses

    @staticmethod
    def _status_of(device: DiscoveredDevice | None) -> dict[str, Any]:
        if device:
            # "adopting" is said of a device the controller adopts and of one that waits to
            # be adopted (DEVICE_STATUS_MAP). The second one needs somebody to ask for it.
            code = device.raw_data.get("status")
            waiting = code in (20, 21)
            # An older controller has one number for "pending", 2. No recording shows what it
            # says of a device that it is adopting, so only a person has an adoption sent
            # again on that word, as for UniFi (E833).
            may_wait = code in (2, None) and _awaits_adoption(device.raw_data)
            return {
                "status": device.status,
                "ip_address": device.ip_address,
                "mac_address": device.mac_address,
                **({"waits_for_adoption": True} if waiting else {}),
                **({"may_wait_for_adoption": True} if may_wait else {}),
            }
        return {"status": "unknown"}

    async def get_device_info(self, device_id: str) -> DiscoveredDevice | None:
        """Get detailed info about specific device; None when the controller does not
        list it. Raises when that could not be read."""
        target = normalize_mac(device_id)
        devices, failure = await self._read_inventory()
        for device in devices:
            if device.mac_address == target or device.serial_number == device_id:
                return device
        if failure is not None:
            raise failure
        return None

    def _normalize_to_discovered(self, raw_data: dict) -> DiscoveredDevice:
        """Convert Omada device data to DiscoveredDevice."""
        omada_type = str(raw_data.get("type", "unknown"))
        device_type = DEVICE_TYPE_MAP.get(omada_type, omada_type)
        status = _resolve_device_status(raw_data)
        mac = normalize_mac(raw_data.get("mac"))

        # Get capabilities for device type
        caps = self.get_capabilities(device_type)

        return DiscoveredDevice(
            mac_address=mac,
            ip_address=raw_data.get("ip"),
            name=raw_data.get("name", mac or "Unknown"),
            vendor="TP-Link",
            model=raw_data.get("model", "unknown"),
            firmware_version=raw_data.get("firmwareVersion"),
            device_type=device_type,
            status=status,
            serial_number=raw_data.get("serialNumber") or mac.replace(":", ""),
            capabilities=caps,
            raw_data=raw_data,
        )

    # =========================================================================
    # Legacy Support (get_devices returns AdapterDevice for backwards compat)
    # =========================================================================

    def _normalize_device(self, raw_data: dict, site_info: dict) -> AdapterDevice:
        """Convert Omada device data to AdapterDevice (legacy)."""
        omada_type = str(raw_data.get("type", "unknown"))
        device_type = DEVICE_TYPE_MAP.get(omada_type, omada_type)
        status = _resolve_device_status(raw_data)
        mac = normalize_mac(raw_data.get("mac"))

        capabilities = {}
        if device_type == "access_point":
            capabilities["wifi"] = {"ssid": True, "band_24": True, "band_5": True}
        if device_type == "switch":
            capabilities["switch"] = {
                "poe": raw_data.get("poe", False),
                "ports": raw_data.get("portNum", 0),
            }

        return AdapterDevice(
            vendor="TP-Link",
            model=raw_data.get("model", "unknown"),
            device_type=device_type,
            serial=raw_data.get("serialNumber") or mac.replace(":", ""),
            mac=mac,
            ip=raw_data.get("ip", ""),
            name=raw_data.get("name", mac or "Unknown"),
            hostname=raw_data.get("name"),
            firmware_version=raw_data.get("firmwareVersion"),
            status=status,
            capabilities=capabilities,
            vendor_data=raw_data,
        )

    # =========================================================================
    # Normalization Helpers (raw Omada dict → typed model)
    # =========================================================================

    @staticmethod
    def _normalize_port(raw: dict[str, Any]) -> NormalizedPort:
        """Normalize a single Omada port dict to cross-vendor representation."""
        poe_raw = raw.get("poe")
        operation = (raw.get("operation") or "switching").lower()
        port_type_int = raw.get("type")
        if isinstance(port_type_int, str):
            port_type_name = port_type_int
        else:
            port_type_name = {1: "copper", 2: "combo", 3: "sfp"}.get(port_type_int or 0, "copper")

        # Resolve port status from nested portStatus or top-level fields
        port_status = raw.get("portStatus") or {}
        stp_discarding = raw.get("stpDiscarding") or port_status.get("stpDiscarding", False)
        rx_bytes = raw.get("rxBytes") or port_status.get("rx", 0)
        tx_bytes = raw.get("txBytes") or port_status.get("tx", 0)
        rx_packets = port_status.get("rxPkt")
        tx_packets = port_status.get("txPkt")

        link_status_raw = raw.get("linkStatus")
        if link_status_raw is None and port_status:
            link_status_raw = port_status.get("linkStatus")

        # Negotiated speed: portStatus.linkSpeed is an Omada enum:
        # 0=Auto, 1=10M, 2=100M, 3=1G, 4=2.5G, 5=10G
        # Top-level linkSpeed is always 0 (configured auto-negotiate), NOT the negotiated speed.
        _OMADA_SPEED_MAP = {0: None, 1: 10, 2: 100, 3: 1000, 4: 2500, 5: 10000}
        negotiated_speed_enum = port_status.get("linkSpeed")
        negotiated_speed = _OMADA_SPEED_MAP.get(negotiated_speed_enum)
        if negotiated_speed is None and isinstance(link_status_raw, bool):
            raw_link_speed = raw.get("linkSpeed")
            if isinstance(raw_link_speed, int) and raw_link_speed > 5:
                negotiated_speed = raw_link_speed
        # Only report speed when port is actually linked up
        if not link_status_raw:
            negotiated_speed = None

        # PoE: Omada returns poe as an int (0=disabled, 1=enabled) or a dict
        if isinstance(poe_raw, dict):
            poe_enabled = poe_raw.get("enable")
            poe_max_power = poe_raw.get("maxPower")
            poe_power = poe_raw.get("power", port_status.get("poePower", 0.0) or 0.0)
        elif isinstance(poe_raw, int):
            # 0=disabled, 1=enabled (PoE mode enum)
            poe_enabled = poe_raw >= 1
            poe_max_power = None
            poe_power = port_status.get("poePower", 0.0) or 0.0
        else:
            poe_enabled = None
            poe_max_power = None
            poe_power = port_status.get("poePower", 0.0) or 0.0

        # Port based or VLAN based: one switch in FreeSDN.
        loops = [raw.get(f"loopbackDetect{kind}Enable") for kind in ("", "VlanBased")]

        # A key the read does not have is not known. As "off", the sync recorded it, and
        # the page asked to confirm switching off what may be on (E571).
        return NormalizedPort(
            port_number=raw.get("port", 0),
            port_id=raw.get("id") or raw.get("portId"),
            name=raw.get("name"),
            # The controller's word is ``disable``: read as ``enable``, every port was on.
            enabled=not raw["disable"] if raw.get("disable") is not None else raw.get("enable"),
            status="up" if link_status_raw else "down",
            speed=negotiated_speed,
            duplex=raw.get("duplex"),
            port_type=port_type_name,
            operation=operation,
            is_lag_member=(operation == "aggregating"),
            is_mirror_port=(operation == "mirroring"),
            # PoE
            poe_supported=raw.get("supportPoe", False),
            poe_enabled=poe_enabled,
            poe_power=poe_power,
            poe_max_power=poe_max_power,
            # VLAN
            native_vlan=raw.get("pvid") or raw.get("nativeVlan"),
            tagged_vlans=raw.get("taggedVlans", []),
            tagged_mode=raw.get("taggedMode"),
            native_network_id=raw.get("nativeNetworkId"),
            tagged_network_ids=raw.get("tagNetworkIds") or [],
            untagged_network_ids=raw.get("untagNetworkIds") or [],
            # Profile
            profile_id=raw.get("profileId"),
            profile_name=raw.get("profileName"),
            profile_override_enabled=raw.get("profileOverrideEnable", False),
            # L2 features
            stp_enabled=raw.get("spanningTreeEnable"),
            stp_discarding=stp_discarding,
            lldp_med_enabled=raw.get("lldpMedEnable"),
            loopback_detect_enabled=True if any(loops) else loops[0],
            port_isolation_enabled=raw.get("portIsolationEnable"),
            flow_control_enabled=raw.get("flowControlEnable"),
            eee_enabled=raw.get("eeeEnable"),
            dot1x_mode=raw.get("dot1x"),
            # Voice VLAN
            voice_vlan_enabled=raw.get("voiceNetworkEnable"),
            voice_vlan_id=raw.get("voiceNetworkId"),
            # Bandwidth/storm
            bandwidth_limit_mode=raw.get("bandWidthCtrlType"),
            bandwidth_ctrl=raw.get("bandCtrl"),
            storm_ctrl=raw.get("stormCtrl"),
            # SFP module info (clamp sensor values to reasonable ranges)
            sfp_vendor=port_status.get("sfpVendor") or raw.get("sfpVendor"),
            sfp_part_number=port_status.get("sfpPartNumber") or raw.get("sfpPartNumber"),
            sfp_serial=port_status.get("sfpSerialNumber") or raw.get("sfpSerialNumber"),
            sfp_type=port_status.get("sfpType") or raw.get("sfpType"),
            sfp_temperature=max(-40.0, min(125.0, float(v)))
            if (v := port_status.get("sfpTemperature") or raw.get("sfpTemperature")) is not None
            else None,
            sfp_tx_power=max(-40.0, min(10.0, float(v)))
            if (v := port_status.get("sfpTxPower") or raw.get("sfpTxPower")) is not None
            else None,
            sfp_rx_power=max(-40.0, min(10.0, float(v)))
            if (v := port_status.get("sfpRxPower") or raw.get("sfpRxPower")) is not None
            else None,
            sfp_wavelength=max(400, min(2000, int(v)))
            if (v := port_status.get("sfpWavelength") or raw.get("sfpWavelength")) is not None
            else None,
            # Traffic
            rx_bytes=rx_bytes,
            tx_bytes=tx_bytes,
            rx_packets=rx_packets,
            tx_packets=tx_packets,
        )

    @staticmethod
    def _normalize_vlan(raw: dict[str, Any]) -> NormalizedVlan:
        """Normalize a single Omada network/VLAN dict."""
        # Extract gateway and subnet from gatewaySubnet "ip/mask" format
        gw_subnet = raw.get("gatewaySubnet")
        gateway = raw.get("gateway")
        subnet = raw.get("subnet") or raw.get("subnetMask")
        cidr: str | None = None
        if isinstance(gw_subnet, str) and "/" in gw_subnet:
            gateway = gateway or gw_subnet.split("/")[0]
            subnet = subnet or gw_subnet
            cidr = gw_subnet
        # DHCP settings can be a nested dict
        dhcp_settings = raw.get("dhcpSettings") or {}
        dhcp_enabled = raw.get("dhcpEnable") or raw.get("dhcp_enabled")
        dhcp_range = raw.get("dhcpRange")
        dhcp_lease_time: int | None = None
        dhcp_dns_servers: list[str] | None = None
        dhcp_pool_start: str | None = None
        dhcp_pool_end: str | None = None
        if isinstance(dhcp_settings, dict):
            dhcp_enabled = dhcp_enabled or dhcp_settings.get("enable", False)
            dhcp_lease_time = dhcp_settings.get("leaseTime")
            dns1 = dhcp_settings.get("primaryDns") or dhcp_settings.get("dnsServer1")
            dns2 = dhcp_settings.get("secondaryDns") or dhcp_settings.get("dnsServer2")
            if dns1:
                dhcp_dns_servers = [s for s in [dns1, dns2] if s]
            # The range is ipaddrStart/ipaddrEnd, and ipRangePool lists every range with
            # those same names (6.2 and 6.3).
            pools = [
                (pool.get("ipaddrStart"), pool.get("ipaddrEnd"))
                for pool in dhcp_settings.get("ipRangePool") or []
                if isinstance(pool, dict) and pool.get("ipaddrStart") and pool.get("ipaddrEnd")
            ]
            dhcp_pool_start, dhcp_pool_end = (
                (dhcp_settings.get("ipaddrStart"), dhcp_settings.get("ipaddrEnd"))
                if dhcp_settings.get("ipaddrStart")
                else next(iter(pools), (dhcp_settings.get("startIp"), dhcp_settings.get("endIp")))
            )
            if len(pools) > 1 and not dhcp_range:
                # The start and end above are the first range's; all of them are kept here.
                dhcp_range = ", ".join(f"{start}-{end}" for start, end in pools)
        # Parse range string "start-end" if no structured pool
        if not dhcp_pool_start and isinstance(dhcp_range, str) and "-" in dhcp_range:
            parts = dhcp_range.split("-", 1)
            dhcp_pool_start = parts[0].strip()
            dhcp_pool_end = parts[1].strip()
        return NormalizedVlan(
            id=raw.get("id") or raw.get("networkId"),
            vlan_id=raw.get("vlanId") or raw.get("vlan_id") or raw.get("vlan"),
            name=raw.get("name"),
            gateway=gateway,
            subnet=subnet,
            cidr=cidr,
            dhcp_enabled=dhcp_enabled,
            dhcp_range=dhcp_range,
            dhcp_lease_time=dhcp_lease_time,
            dhcp_dns_servers=dhcp_dns_servers,
            dhcp_pool_start=dhcp_pool_start,
            dhcp_pool_end=dhcp_pool_end,
            igmp_snooping=raw.get("igmpSnooping") or raw.get("igmpSnoopingEnable"),
            domain=raw.get("domain"),
            internet_access=raw.get("internetAccess")
            if raw.get("internetAccess") is not None
            else True,
            purpose=raw.get("purpose"),
        )

    # Omada security enum → string mapping
    # Omada's ``security`` (6.3 web UI, lab 2026-12-15): 0 none, 2 WPA-Enterprise,
    # 3 WPA-Personal, 4 PPSK without RADIUS, 5 PPSK with RADIUS. A PPSK SSID reads as
    # ppsk (it read as enterprise, SORT row 60), which an SSID write refuses, so an edit
    # in FreeSDN never sends it as another mode. 2 was read as WPA/WPA2 personal, so a
    # rename made an enterprise SSID a personal one.
    _OMADA_SECURITY_MAP = {
        0: "open",
        1: "wep",
        2: "wpa2_enterprise",
        3: "wpa2_personal",  # refine by pskSetting.versionPsk
        4: "ppsk",  # PPSK without RADIUS
        5: "ppsk",  # PPSK with RADIUS
    }
    # ``pskSetting.versionPsk`` (6.3 web UI, 2.4/5 GHz): 1 WPA-PSK, 2 WPA2-PSK,
    # 3 WPA/WPA2-PSK, 4 WPA2-PSK/WPA3-SAE.
    _OMADA_PSK_VERSION_MAP = {
        1: "wpa_personal",
        2: "wpa2_personal",
        3: "wpa_wpa2_personal",
        4: "wpa2_wpa3_personal",
        5: "wpa3_personal",
    }
    # Omada band enum → string  (for SSIDs)
    _OMADA_BAND_MAP = {
        0: "both",
        1: "2.4ghz",
        2: "5ghz",
        3: "both",  # 2.4+5
        7: "all",  # 2.4+5+6
    }
    # Client RadioId enum → band string  (per Omada firmware)
    _OMADA_RADIO_MAP: dict[int, str] = {
        0: "2.4GHz",  # FREQ_2_4
        1: "5GHz",  # FREQ_5_1
        2: "5GHz",  # FREQ_5_2  (second 5 GHz radio)
        3: "6GHz",  # FREQ_6
    }

    @staticmethod
    def _normalize_ssid(raw: dict[str, Any]) -> NormalizedSsid:
        """Normalize a single Omada SSID dict (from wlans/{id}/ssids)."""
        # --- Security ---
        sec_raw = raw.get("security")
        if isinstance(sec_raw, int):
            security = OmadaAdapter._OMADA_SECURITY_MAP.get(sec_raw, "wpa2_personal")
            # Refine PSK-based security by versionPsk
            if sec_raw == 3:
                psk = raw.get("pskSetting") or {}
                vpsk = psk.get("versionPsk")
                if vpsk is not None:
                    security = OmadaAdapter._OMADA_PSK_VERSION_MAP.get(vpsk, security)
        else:
            security = sec_raw or "wpa2_personal"

        # --- Band ---
        band_raw = raw.get("band")
        if isinstance(band_raw, int):
            # A number without a name is not "both": the page showed 2.4 and 5 GHz (E1101).
            band = OmadaAdapter._OMADA_BAND_MAP.get(band_raw, "unknown")
        else:
            band = band_raw or "both"

        # --- Rate limit ---
        rl = raw.get("rateLimit") or {}
        ssid_rl = raw.get("ssidRateLimit") or {}
        rl.get("upLimitKbps") if rl.get("upLimitEnable") else None
        rl.get("downLimitKbps") if rl.get("downLimitEnable") else None
        bool(
            rl.get("upLimitEnable")
            or rl.get("downLimitEnable")
            or ssid_rl.get("upLimitEnable")
            or ssid_rl.get("downLimitEnable")
        )

        # --- VLAN ---
        vlan_id = ssid_vlan(raw)

        return NormalizedSsid(
            id=raw.get("id"),
            name=raw.get("name") or raw.get("ssid"),
            # 6.3's row says ``ssidEnable``; an older one ``enable``.
            enabled=raw["enable"] if "enable" in raw else raw.get("ssidEnable", True),
            vlan_id=vlan_id,
            security=security,
            band=band,
            guest_network=raw.get("guestNetEnable", False),
            client_isolation=raw.get("clientIsolation", False),
            band_steering=raw.get("bandSteering", False),
            broadcast=raw.get("broadcast", True),
        )

    @staticmethod
    def _normalize_client(raw: dict[str, Any]) -> NormalizedClient:
        """Normalize a single Omada client dict.

        Handles both list-endpoint (minimal) and detail-endpoint (full) payloads.

        SNR is computed from RSSI - noise_floor when the controller doesn't
        provide it directly.
        """
        is_wireless = raw.get("wireless")
        if is_wireless is None:
            conn_type = "wired" if raw.get("switchMac") else "wireless"
        else:
            conn_type = "wireless" if is_wireless else "wired"

        # Band / channel / wifi mode (wireless clients)
        band: str | None = None
        channel: int | None = None
        wifi_mode: str | None = None
        radio_id = raw.get("radioId")
        if radio_id is not None:
            band = OmadaAdapter._OMADA_RADIO_MAP.get(radio_id)
        channel = raw.get("channel")
        wifi_mode_raw = raw.get("wifiMode") or raw.get("dot11Protocol")
        if isinstance(wifi_mode_raw, int):
            _WIFI_MODE_MAP = {0: "a", 1: "b", 2: "g", 3: "na", 4: "ng", 5: "ac", 6: "axa", 7: "axg"}
            wifi_mode = _WIFI_MODE_MAP.get(wifi_mode_raw)
        else:
            wifi_mode = wifi_mode_raw

        # Timestamps — convert epoch-millis → ISO string (model expects str)
        def _epoch_to_iso(val: int | None) -> str | None:
            if val is None:
                return None
            try:
                ts = val / 1000.0 if val > 1e12 else float(val)
                return datetime.fromtimestamp(ts, tz=UTC).isoformat()
            except (OSError, ValueError, OverflowError):
                return None

        last_seen = _epoch_to_iso(raw.get("lastSeen") or raw.get("lastSeenTime"))
        first_seen = _epoch_to_iso(raw.get("firstSeen") or raw.get("firstSeenTime"))

        # Traffic — detail endpoint uses trafficDown/trafficUp, list uses download/upload
        download = raw.get("trafficDown") or raw.get("download") or 0
        upload = raw.get("trafficUp") or raw.get("upload") or 0

        return NormalizedClient(
            mac_address=raw.get("mac", ""),
            name=raw.get("name") or raw.get("hostName"),
            hostname=raw.get("hostName"),
            ip_address=raw.get("ip"),
            connection_type=conn_type,
            ssid=raw.get("ssid"),
            ap_mac=raw.get("apMac"),
            ap_name=raw.get("apName"),
            switch_mac=raw.get("switchMac"),
            switch_port=raw.get("switchPort") or raw.get("port"),
            vlan_id=raw.get("vlanId") or raw.get("vid"),
            uptime=raw.get("uptime"),
            signal=raw.get("signalLevel"),
            rssi=raw.get("rssi"),
            snr=raw.get("snr") or (_compute_snr(raw.get("rssi"), raw.get("noiseFloor"))),
            activity=raw.get("activity"),
            rx_rate=raw.get("rxRate"),
            tx_rate=raw.get("txRate"),
            download=download,
            upload=upload,
            blocked=raw.get("blocked") or raw.get("block", False),
            guest=raw.get("guest", False),
            os_type=raw.get("osName") or raw.get("osType") or raw.get("os"),
            device_category=raw.get("deviceCategory") or raw.get("deviceType"),
            channel=channel,
            band=band,
            wifi_mode=wifi_mode,
            last_seen=last_seen,
            first_seen=first_seen,
        )

    @staticmethod
    def _normalize_firewall_rule(raw: dict[str, Any]) -> NormalizedFirewallRule:
        """Normalize a single Omada firewall rule dict: 6.3's gateway ACL row or an older
        one."""
        if "policy" in raw and "sourceIds" in raw:
            return _gateway_acl_rule(raw)
        return NormalizedFirewallRule(
            id=raw.get("id"),
            name=raw.get("name"),
            enabled=raw.get("enabled", True),
            action=raw.get("action"),
            protocol=raw.get("protocol"),
            src_ip=raw.get("srcIp"),
            src_port=raw.get("srcPort"),
            dst_ip=raw.get("dstIp"),
            dst_port=raw.get("dstPort"),
            direction=raw.get("direction"),
            index=raw.get("index") or raw.get("priority"),
            src_type=raw.get("srcType"),
            src_ip_group_id=raw.get("srcIpGroupId"),
            dst_type=raw.get("dstType"),
            dst_ip_group_id=raw.get("dstIpGroupId"),
            log=raw.get("log", False),
            schedule=raw.get("schedule") or raw.get("timeRange"),
            comment=raw.get("comment") or raw.get("description"),
        )

    @staticmethod
    def _normalize_port_profile(raw: dict[str, Any]) -> NormalizedPortProfile:
        """Normalize a single Omada port profile dict."""

        def _flag(*keys: str) -> bool | None:
            # Only a real boolean is a yes/no. 6.x profiles carry ``poe`` as a
            # mode number and the model would reject it outright, which threw
            # away every profile on the page.
            for key in keys:
                value = raw.get(key)
                if isinstance(value, bool):
                    return value
            return None

        poe_enabled = _flag("poe", "poeEnable")
        if poe_enabled is None and raw.get("poe") in (0, 1):
            poe_enabled = raw["poe"] == 1  # 2 is "use the device's settings": neither
        # Switched off, a network can still be there.
        voice = raw.get("voiceNetworkId") if raw.get("voiceNetworkEnable") is not False else None
        mode = profile_tagged_mode(raw)
        profile_type = raw.get("type")
        bandwidth = raw.get("bandwidthLimit") or raw.get("rateLimit")
        return NormalizedPortProfile(
            id=raw.get("id") or raw.get("profileId"),
            name=raw.get("name"),
            native_vlan=raw.get("nativeVlan") or raw.get("pvid"),
            tagged_vlans=raw.get("taggedVlans", []),
            tagged_mode=mode,
            untagged_vlans=raw.get("untaggedVlans", []),
            native_network_id=raw.get("nativeNetworkId") or None,
            tagged_network_ids={"list": raw.get("tagNetworkIds") or [], "none": []}.get(mode or ""),
            voice_network_id=voice or None,
            type=None if profile_type is None else str(profile_type),
            poe_enabled=poe_enabled,
            stp_enabled=_flag("stpEnable", "spanningTreeEnable"),
            lldp_enabled=_flag("lldpMedEnable"),
            bandwidth_limit=bandwidth if isinstance(bandwidth, dict) else None,
        )

    @staticmethod
    def _normalize_gateway_port_status(raw: dict[str, Any]) -> NormalizedGatewayPort:
        """Normalize a single gateway portStats entry."""
        ipv6_cfg = raw.get("wanPortIpv6Config") or {}
        port_type_map = {0: "wan", 1: "wan_lan", 2: "lan", 3: "sfp_wan"}
        mode_map = {0: "wan", 1: "lan"}
        return NormalizedGatewayPort(
            port_number=raw.get("port", 0),
            name=raw.get("name"),
            display_name=raw.get("portDesc") or raw.get("name") or f"Port {raw.get('port', '?')}",
            port_type=port_type_map.get(raw.get("type", -1), "unknown"),
            mode=mode_map.get(raw.get("mode", -1), "unknown"),
            link_status="up" if raw.get("status") == 1 else "down",
            speed=raw.get("speed"),
            duplex={0: "auto", 1: "half", 2: "full"}.get(raw.get("duplex", -1)),
            # PoE
            poe_active=raw.get("poe", False),
            # WAN-specific
            wan_connected=raw.get("internetState") == 1,
            ipv6_wan_connected=ipv6_cfg.get("internetState", 0) == 1,
            online_detection=raw.get("onlineDetection") == 1,
            ip_address=raw.get("ip"),
            ipv6_enabled=ipv6_cfg.get("enable", False),
            ipv6_address=ipv6_cfg.get("addr"),
            wan_protocol=raw.get("proto"),
            gateway_ip=raw.get("gateway"),
            # Mirroring
            mirror_enabled=False,
            mirrored_ports=raw.get("mirroredPorts", []),
            # Traffic counters
            bytes_tx=raw.get("tx", 0),
            bytes_rx=raw.get("rx", 0),
            packets_tx=raw.get("txPkt"),
            packets_rx=raw.get("rxPkt"),
            tx_rate=raw.get("txRate"),
            rx_rate=raw.get("rxRate"),
        )

    @staticmethod
    def _normalize_gateway_port_config(
        raw_config: dict[str, Any],
        raw_status: dict[str, Any] | None = None,
    ) -> NormalizedGatewayPort:
        """Normalize a gateway portConfigs entry, merged with portStats if available."""
        base = (
            OmadaAdapter._normalize_gateway_port_status(raw_status)
            if raw_status
            else NormalizedGatewayPort(
                port_number=raw_config.get("port", 0),
            )
        )
        poe_mode_map = {-1: "none", 0: "disabled", 1: "enabled", 2: "use_device_settings"}
        poe_mode = raw_config.get("poeMode") or raw_config.get("poe")
        base.poe_mode = poe_mode_map.get(poe_mode) if poe_mode is not None else None
        base.mirror_enabled = raw_config.get("mirrorEnable", False)
        return base

    # =========================================================================
    # Switch / Port Methods
    # =========================================================================

    async def get_ports(self, device_id: str) -> list[dict[str, Any]]:
        """Get port information for a switch.

        Enriches each port with resolved VLAN numbers by cross-referencing
        network IDs against the site's network definitions.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return []

        # A failed read raises: an empty answer read as none there (E1446).
        raw_ports = await self._client.get_switch_ports(site_id, normalize_mac(device_id))

        # Build network_id → vlan_id lookup for resolving Omada network IDs
        net_id_to_vlan: dict[str, int] = {}
        try:
            networks = await self._client.get_networks(site_id)
            for net in networks:
                nid = net.get("id") or net.get("networkId")
                vid = net.get("vlan") or net.get("vid")
                if nid and vid is not None:
                    net_id_to_vlan[str(nid)] = int(vid)
        except Exception:
            logger.debug("Could not fetch networks for VLAN resolution")
        try:
            profiles = {p.get("id"): p for p in await self._client.get_port_profiles(site_id)}
        except Exception:
            logger.debug("Could not fetch port profiles for the VLANs of their ports")
            profiles = {}

        # Also try to get LLDP neighbor info from the switch detail
        lldp_by_port: dict[int, dict[str, str]] = {}
        try:
            switch_detail = await self._client.get_switch(site_id, normalize_mac(device_id))
            if not isinstance(switch_detail, dict):
                switch_detail = {}
            # Omada returns port details with LLDP in the switch detail response
            for p_detail in switch_detail.get("portConfigs", []):
                port_num = p_detail.get("port")
                lldp_name = p_detail.get("lldpNeighborName") or p_detail.get("connectedDeviceName")
                lldp_port = p_detail.get("lldpNeighborPort") or p_detail.get("connectedPort")
                if port_num and lldp_name:
                    lldp_by_port[port_num] = {"name": lldp_name, "port": lldp_port or ""}
            # Also check downlinks / uplinks for device name resolution
            for dl in switch_detail.get("downlinkList", []):
                port_num = dl.get("port") or dl.get("localPort")
                name = dl.get("name") or dl.get("deviceName")
                if port_num and name and port_num not in lldp_by_port:
                    lldp_by_port[port_num] = {"name": name, "port": ""}
            uplink_port = switch_detail.get("uplinkPort")
            uplink_name = switch_detail.get("uplinkDeviceName") or switch_detail.get("gatewayName")
            if uplink_port and uplink_name:
                lldp_by_port[uplink_port] = {"name": uplink_name, "port": ""}
        except Exception:
            logger.debug("Could not fetch switch detail for LLDP data")

        result = []
        for raw_port in raw_ports:
            profile = profiles.get(raw_port.get("profileId")) or {}
            np = self._normalize_port(port_as_in_force(raw_port, profile))
            d = np.model_dump()

            # Resolve nativeNetworkId → native_vlan integer
            if not d.get("native_vlan") and d.get("native_network_id"):
                resolved = net_id_to_vlan.get(str(d["native_network_id"]))
                if resolved is not None:
                    d["native_vlan"] = resolved

            # Resolve tagNetworkIds → tagged_vlans integers
            tag_net_ids = d.get("tagged_network_ids") or []
            if tag_net_ids and not d.get("tagged_vlans"):
                resolved_tags = []
                for tnid in tag_net_ids:
                    vid = net_id_to_vlan.get(str(tnid))
                    if vid is not None:
                        resolved_tags.append(vid)
                d["tagged_vlans"] = resolved_tags

            # From what the port tags, never from its profile's name (E571: a port that
            # allows all was an access port under any other name).
            tags = bool(tag_net_ids or d["tagged_vlans"])
            d["vlan_mode"] = {
                "all": "trunk",
                "none": "access",
                "list": "trunk" if tags else "access",
            }.get(d["tagged_mode"] or "")

            # Inject LLDP neighbor data
            port_num = d.get("port_number")
            if port_num and port_num in lldp_by_port:
                d["lldpNeighborDevice"] = lldp_by_port[port_num]["name"]
                d["lldpNeighborPort"] = lldp_by_port[port_num]["port"]

            result.append(d)
        return result

    async def get_switch_ports(self, device_mac: str) -> list[dict[str, Any]]:
        """Alias used by network service wiring matrix."""
        return await self.get_ports(device_mac)

    async def get_port_statistics(self, device_id: str, port: int) -> dict[str, Any]:
        """Get statistics for a switch port."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}

        try:
            return await self._client.get_port_statistics(site_id, normalize_mac(device_id), port)
        except Exception as e:
            logger.error("Failed to get port statistics: %s", e)
            return {}

    async def change_switch_port(
        self, device_mac: str, port: int, change: dict[str, Any]
    ) -> AdapterResult:
        """Change settings of one switch port, the only way a port is written.

        ``change`` is in FreeSDN's words, each optional: name, enabled, profile_id,
        native_network_id, tagged_network_ids (a list, or "all"), voice_network_id,
        poe_enabled, spanning_tree, loopback_detection, port_isolation, lldp_med,
        flow_control, eee, dot1x, link_speed, duplex, rate_limit, storm_control (their
        values: ``OmadaApiClient.change_switch_port``). Any other key is refused.
        """
        try:
            site_id = await self._site_to_write(device_mac, names_ids=_names_ids(change))
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            after = await self._client.change_switch_port(
                site_id, normalize_mac(device_mac), port, change
            )
            return self._port_result(port, change, after)
        except Exception as e:
            logger.error("Failed to change port: %s", e)
            return self._port_failed(e)

    async def change_switch_ports(
        self, device_mac: str, changes: dict[int, dict[str, Any]], seen: Any = None
    ) -> dict[int, AdapterResult]:
        """:meth:`change_switch_port` for many ports of one switch, read and read back
        together; the result of each. ``seen``: what :meth:`read_switch_ports` gave. One
        that failed because the controller gave no answer says so in its data
        (``controller_gone``), and so does one FreeSDN had no time left for (``time_over``):
        that is no failure of the switch or the controller."""
        try:
            if not changes:
                return {}
            site_id = await self._site_to_write(
                device_mac, names_ids=any(map(_names_ids, changes.values()))
            )
            if not site_id:
                none = AdapterResult.fail("No site available", error_code="NO_SITE")
                return dict.fromkeys(changes, none)
            done = await self._client.change_switch_ports(
                site_id, normalize_mac(device_mac), changes, seen
            )
        except AdapterError as e:
            done = dict.fromkeys(changes, e)
        results: dict[int, AdapterResult] = {}
        for port, after in done.items():
            if not isinstance(after, AdapterError):
                results[port] = self._port_result(port, changes[port], after)
                continue
            results[port] = self._port_failed(after)
            why: BaseException | None = after
            while why is not None:
                if isinstance(why, AdapterOutOfTimeError) or (
                    isinstance(why, OmadaNotSentError) and why.__cause__ is None
                ):
                    results[port].data = {"time_over": True}
                    break
                if controller_gone(why):
                    results[port].data = {"controller_gone": True}
                    break
                why = why.__cause__
        return results

    def _port_failed(self, exc: Exception) -> AdapterResult:
        """Why a port is not as asked: not sent, unknown (its answer was lost, or it was
        taken and the port does not show it), else refused, with the controller's reason in
        ``message``: a reply shows ``error``."""
        result = self._fail_from_exception(exc, default_error_code="PORT_UPDATE_FAILED")
        if isinstance(exc, OmadaNotSentError):
            result.error_code = NOT_SENT
        elif isinstance(exc, (AdapterOutcomeUnknownError, OmadaNotKeptError)):
            result.error_code = OUTCOME_UNKNOWN
        if isinstance(exc, (OmadaNotSentError, OmadaPortUnknownError)):
            result.error = result.message  # FreeSDN's own words, none of the controller's
        return result

    @staticmethod
    def _port_result(port: int, change: dict[str, Any], after: Any) -> AdapterResult:
        """A changed port's result: one that was to follow its profile again and does not
        says so."""
        if "follow_again" in change and after.get("profileOverrideEnable") is True:
            return AdapterResult.ok(
                {"port": port, "own_settings": True}, message=f"Port {port}: {OWN_SETTINGS_NOW}"
            )
        return AdapterResult.ok({"port": port}, message="Port updated")

    async def read_switch_ports(
        self, device_mac: str, ports: list[int]
    ) -> tuple[Any, dict[int, dict[str, Any]]]:
        """Ports as they are now, for :meth:`change_switch_ports`, and what each of those
        that follow their port profile has from it (``follow_again``)."""
        site_id = await self._site_to_write(device_mac)
        if not site_id:
            raise AdapterConnectionError("No site available", adapter_id="omada")
        seen = await self._client.read_switch_ports(site_id, normalize_mac(device_mac), ports)
        follows: dict[int, dict[str, Any]] = {}
        for port in ports:
            # A port whose profile was not answered is refused with that when it is written.
            with contextlib.suppress(AdapterError):
                left = await self._client.settings_from_profile(site_id, seen, port)
                if left is not None:
                    follows[port] = left
        return seen, follows

    async def configure_switch_port(
        self, device_mac: str, port: int, config: dict[str, Any]
    ) -> AdapterResult:
        """:meth:`change_switch_port` under its older name."""
        return await self.change_switch_port(device_mac, port, config)

    async def set_port_enabled(self, device_id: str, port: int, enabled: bool) -> AdapterResult:
        """Enable or disable a switch port."""
        result = await self.change_switch_port(device_id, port, {"enabled": enabled})
        if not result.success:
            return result
        return AdapterResult.ok({"port": port, "enabled": enabled}, message="Port updated")

    async def set_port_poe(
        self,
        device_id: str,
        port: int,
        enabled: bool,
    ) -> AdapterResult:
        """Enable or disable PoE on a switch port."""
        result = await self.change_switch_port(device_id, port, {"poe_enabled": enabled})
        if not result.success:
            return result
        return AdapterResult.ok({"port": port, "poe_enabled": enabled}, message="PoE updated")

    @staticmethod
    def _without_poe(seen: Any, port: int) -> AdapterResult | None:
        """The refusal of a PoE change for a port that has none, by what was read of it."""
        now = seen.rows.get(port) or {}
        if now.get("supportPoe") or (now.get("supportPoe") is None and now.get("poe") is not None):
            return None
        return AdapterResult.fail(
            f"Port {port} has no PoE. Nothing was sent.", error_code="CONFLICT"
        )

    async def port_without_poe(self, device_id: str, port: int) -> AdapterResult | None:
        """Read whether a port has PoE: the refusal to answer with if not, else None. To
        switch PoE off where there is none is nothing to do for a write, and somebody who
        asked for it would be told that it is done."""
        try:
            seen, _ = await self.read_switch_ports(device_id, [port])
        except Exception as e:
            return self._port_failed(e)
        return self._without_poe(seen, port)

    async def cycle_poe_port(
        self,
        device_id: str,
        port: int,
        duration: int = 5,
    ) -> AdapterResult:
        """Cycle PoE power on a switch port.

        Once it was switched off (or may have been: its answer was lost) the port is
        switched on again, more than once if need be: one failed write left what hangs
        on the port without power, and the error did not say so.

        A port that follows its port profile has settings of its own while it is off, and
        follows the profile again after; where the controller does not let it, the message
        of the result says so.
        """
        try:
            site_id = await self._site_to_write(device_id)
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            seen, follows = await self.read_switch_ports(device_id, [port])
            if none := self._without_poe(seen, port):
                return none
            back: dict[str, Any] = {"poe_enabled": True}
            if port in follows:
                back["follow_again"] = follows[port]
            switched_off = "was"
            with counting_device_writes() as sent:
                off = await self.set_port_poe(device_id, port, False)
            if not off.success:
                # Asked of what was sent: a result does not tell a change that was taken
                # and not confirmed, or one whose answer was lost, from one never sent.
                if not sent.took_any():
                    return off
                switched_off = "may have been"

            for wait in (duration, *_POE_ON_RETRY_WAITS):
                await asyncio.sleep(wait)
                on = await self.change_switch_port(device_id, port, back)
                if not on.success:
                    continue
                if switched_off == "was":
                    return on
                return AdapterResult.fail(
                    f"Port {port} has PoE power, but the controller did not confirm that it "
                    "was switched off before: what is connected may not have restarted",
                    error_code=OUTCOME_UNKNOWN,
                )
            return AdapterResult.fail(
                f"Port {port} {switched_off} switched off and could not be switched on "
                "again; it may have no PoE power now, switch it on: "
                f"{on.error or on.message}",
                error_code=on.error_code,
                message=on.message,
            )
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="POE_CYCLE_FAILED")

    async def get_poe_status(self, device_id: str) -> dict[str, Any]:
        """Get PoE status for all ports on a device."""
        ports = await self.get_ports(device_id)
        return {
            "device_id": device_id,
            "ports": [
                {
                    "port": p["port_number"],
                    "poe_enabled": p["poe_enabled"],
                    "poe_power": p["poe_power"],
                    "poe_supported": p.get("poe_supported", False),
                    "poe_max_power": p.get("poe_max_power"),
                }
                for p in ports
            ],
        }

    # =========================================================================
    # Switch Detail Methods
    # =========================================================================

    async def get_switches(self) -> list[dict[str, Any]]:
        """Get all switches with full detail (capabilities, ports, uplinks)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            return await self._client.get_switches(site_id)
        except Exception as e:
            logger.error("Failed to get switches: %s", e)
            return []

    async def get_switch_detail(self, device_mac: str) -> dict[str, Any]:
        """Get detailed switch info: ports, device_capabilities, uplinks, downlinks."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        # A failed read raises: an empty answer read as none there (E1446).
        raw = await self._client.get_switch(site_id, normalize_mac(device_mac))
        caps = raw.get("deviceCaps") or raw.get("deviceCapabilities") or {}
        uplink = raw.get("uplink") or {}
        downlinks = raw.get("downlink") or raw.get("downlinks") or []

        # PoE power budget
        poe_budget = caps.get("poePower") or raw.get("poePower") or raw.get("poeTotalPower")
        poe_consumed = raw.get("poeConsumedPower") or raw.get("poeConsumption")
        poe_remaining: float | None = None
        # Derive consumed from remaining if not directly available
        if poe_consumed is None and poe_budget is not None and raw.get("poeRemain") is not None:
            with contextlib.suppress(ValueError, TypeError):
                poe_consumed = float(poe_budget) - float(raw["poeRemain"])
        if poe_budget is not None and poe_consumed is not None:
            with contextlib.suppress(ValueError, TypeError):
                poe_remaining = float(poe_budget) - float(poe_consumed)

        detail = NormalizedSwitchDetail(
            mac=normalize_mac(raw.get("mac", "")),
            name=raw.get("name"),
            model=raw.get("model") or raw.get("showModel"),
            ip=raw.get("ip"),
            status=DEVICE_STATUS_MAP.get(raw.get("status"), "unknown"),
            firmware_version=raw.get("firmwareVersion"),
            hardware_version=raw.get("hardwareVersion"),
            serial_number=raw.get("serialNumber") or raw.get("sn"),
            number_of_ports=raw.get("portNum", 0),
            poe_ports=caps.get("poePorts", 0),
            supports_poe=caps.get("supportPoe", False),
            poe_budget_watts=poe_budget,
            poe_consumed_watts=poe_consumed,
            poe_remaining_watts=poe_remaining,
            lldp_enabled=raw.get("lldpEnable", False),
            temperature=raw.get("temperature"),
            uplink_device_mac=uplink.get("mac"),
            uplink_device_name=uplink.get("name"),
            uplink_port=uplink.get("port"),
            downlinks=[
                {
                    "mac": dl.get("mac"),
                    "name": dl.get("name"),
                    "type": dl.get("type"),
                    "port": dl.get("port"),
                    "model": dl.get("model"),
                }
                for dl in (downlinks if isinstance(downlinks, list) else [])
            ],
            uptime=raw.get("uptimeLong"),
            cpu_usage=raw.get("cpuUtil"),
            memory_usage=raw.get("memUtil"),
            led_setting=raw.get("ledSetting"),
        ).model_dump()

        # Add extra fields not in the model but useful for display
        detail["ipv6_address"] = raw.get("ipv6Address") or raw.get("ipv6")
        detail["controller_connection_ip"] = raw.get("controllerIp") or raw.get(
            "connectControllerIp"
        )
        detail["model_version"] = raw.get("showModel") or raw.get("model")
        fan_info = raw.get("fanStatus") or raw.get("fans") or []
        detail["fan_status"] = (
            fan_info if isinstance(fan_info, list) else [fan_info] if fan_info else []
        )
        detail["poe_total_power"] = poe_budget
        detail["client_count"] = raw.get("clientNum") or 0
        return detail

    async def get_switch_port_overrides(self, device_mac: str, port_id: int) -> dict[str, Any]:
        """Get port profile override settings for a specific switch port."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_switch_port_overrides(
                site_id, normalize_mac(device_mac), port_id
            )
        except Exception as e:
            logger.error("Failed to get port overrides: %s", e)
            return {}

    async def set_switch_port_stp(
        self, device_mac: str, port_id: int, enabled: bool
    ) -> AdapterResult:
        """Enable / disable STP on a single switch port."""
        result = await self.change_switch_port(device_mac, port_id, {"spanning_tree": enabled})
        if result.success:
            result.message = f"STP {'enabled' if enabled else 'disabled'}"
        return result

    async def set_switch_port_lldp(
        self, device_mac: str, port_id: int, enabled: bool
    ) -> AdapterResult:
        """Enable / disable LLDP-MED on a single switch port."""
        result = await self.change_switch_port(device_mac, port_id, {"lldp_med": enabled})
        if result.success:
            result.message = f"LLDP {'enabled' if enabled else 'disabled'}"
        return result

    async def set_switch_port_isolation(
        self, device_mac: str, port_id: int, enabled: bool
    ) -> AdapterResult:
        """Enable / disable port isolation."""
        result = await self.change_switch_port(device_mac, port_id, {"port_isolation": enabled})
        if result.success:
            result.message = f"Port isolation {'enabled' if enabled else 'disabled'}"
        return result

    async def set_switch_port_speed_duplex(
        self,
        device_mac: str,
        port_id: int,
        speed: str = "auto",
        duplex: str = "auto",
    ) -> AdapterResult:
        """Set link speed / duplex on a switch port."""
        numbers = {
            "link_speed": _LINK_SPEEDS.get(speed.strip().lower()),
            "duplex": _DUPLEX.get(duplex.strip().lower()),
        }
        if None in numbers.values():
            return AdapterResult.fail(
                f"A port's speed is one of {', '.join(_LINK_SPEEDS)}, and its duplex "
                f"{', '.join(_DUPLEX)}. Nothing was sent.",
                error_code="INVALID_CONFIG",
            )
        result = await self.change_switch_port(device_mac, port_id, numbers)
        if result.success:
            result.message = f"Speed/duplex set to {speed}/{duplex}"
        return result

    async def get_switch_stp_config(self) -> dict[str, Any]:
        """Get site-level STP / RSTP global config."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_switch_stp_config(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve spanning tree settings: {e}"
            ) from e

    async def update_switch_stp_config(self, config: dict[str, Any]) -> AdapterResult:
        """Update site-level STP config (mode, priority, hello, max_age)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_switch_stp_config(site_id, config)
            return AdapterResult.ok(data, message="STP config updated")
        except Exception as e:
            return self._setting_not_written(
                e, "spanning tree settings", default_error_code="STP_CONFIG_FAILED"
            )

    async def get_switch_lag_groups(self, device_mac: str) -> list[dict[str, Any]]:
        """A switch's LAGs: all of them, or it raises. The sync takes a LAG that is not in
        the list for one that is gone (E1181)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError("The controller lists no site to read the LAGs of")
        try:
            return await self._client.get_switch_lag_groups(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError as e:
            raise NotImplementedError("This controller does not serve the LAGs of a switch") from e

    async def create_switch_lag(self, device_mac: str, config: dict[str, Any]) -> AdapterResult:
        """Refused: see ``_LAG_WRITES``."""
        return AdapterResult.fail(_LAG_WRITES, error_code="NOT_SUPPORTED")

    async def update_switch_lag(
        self, device_mac: str, lag_id: int, config: dict[str, Any]
    ) -> AdapterResult:
        """Refused: see ``_LAG_WRITES``."""
        return AdapterResult.fail(_LAG_WRITES, error_code="NOT_SUPPORTED")

    async def delete_switch_lag(self, device_mac: str, lag_id: int) -> AdapterResult:
        """Delete a LAG group from a switch."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.delete_switch_lag(site_id, normalize_mac(device_mac), lag_id)
            return AdapterResult.ok(data, message="LAG deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="LAG_DELETE_FAILED")

    # =========================================================================
    # Gateway / WAN / LAN Port Methods
    # =========================================================================

    async def get_gateways(self) -> list[dict[str, Any]]:
        """Get all gateways for active site."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            return await self._client.get_gateways(site_id)
        except Exception as e:
            logger.error("Failed to get gateways: %s", e)
            return []

    async def get_gateway_detail(self, device_mac: str) -> dict[str, Any]:
        """Get full gateway detail: normalized with ports, metrics, features."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        # A failed read raises: an empty answer read as none there (E1446).
        raw = await self._client.get_gateway(site_id, normalize_mac(device_mac))
        caps = raw.get("deviceCaps") or raw.get("deviceCapabilities") or {}
        uplink = raw.get("uplink") or {}
        port_stats = raw.get("portStats") or []
        raw.get("portConfigs") or []

        # Classify WAN / LAN ports
        wan_ports: list[dict[str, Any]] = []
        lan_ports: list[dict[str, Any]] = []
        for ps in port_stats:
            mode_val = ps.get("mode", -1)
            summary = {
                "port": ps.get("port"),
                "name": ps.get("name") or ps.get("portDesc"),
                "link_status": "up" if ps.get("status") == 1 else "down",
                "speed": ps.get("speed"),
                "ip": ps.get("ip"),
                "gateway": ps.get("gateway"),
                "poe_active": ps.get("poe", False),
                "rx_bytes": ps.get("rx"),
                "tx_bytes": ps.get("tx"),
            }
            if mode_val == 0:  # WAN
                wan_ports.append(summary)
            else:
                lan_ports.append(summary)

        # WAN public IP (from first up WAN port)
        wan_ipv4: str | None = None
        public_ip: str | None = None
        for wp in wan_ports:
            if wp.get("link_status") == "up":
                wan_ipv4 = wp.get("ip")
                break
        # public IP from raw device field
        public_ip = raw.get("publicIp") or raw.get("wanIp")

        return NormalizedGatewayDetail(
            mac=normalize_mac(raw.get("mac", "")),
            name=raw.get("name"),
            model=raw.get("model") or raw.get("showModel"),
            ip=raw.get("ip"),
            status=DEVICE_STATUS_MAP.get(raw.get("status"), "unknown"),
            firmware_version=raw.get("firmwareVersion"),
            hardware_version=raw.get("hardwareVersion"),
            serial_number=raw.get("serialNumber") or raw.get("sn"),
            number_of_ports=len(port_stats),
            wan_port_count=len(wan_ports),
            lan_port_count=len(lan_ports),
            supports_poe=caps.get("supportPoe", False),
            poe_budget_watts=caps.get("poePower")
            or raw.get("poePower")
            or raw.get("poeTotalPower"),
            poe_consumed_watts=raw.get("poeConsumedPower") or raw.get("poeConsumption"),
            wan_ipv4=wan_ipv4,
            public_ip=public_ip,
            uplink_ip=uplink.get("ip"),
            uplink_device_mac=uplink.get("mac"),
            uplink_device_name=uplink.get("name"),
            combined_gateway=raw.get("combinedGateway", False),
            lldp_enabled=raw.get("lldpEnable", False),
            echo_server=raw.get("echoServer"),
            led_setting=raw.get("ledSetting"),
            uptime=raw.get("uptimeLong"),
            cpu_usage=raw.get("cpuUtil"),
            memory_usage=raw.get("memUtil"),
            wan_ports=wan_ports,
            lan_ports=lan_ports,
        ).model_dump()

    async def get_gateway_ports(self, device_mac: str) -> list[dict[str, Any]]:
        """Get ALL gateway ports with full status (WAN/LAN, PoE, IP, IPv6, link, traffic)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            gw = await self._client.get_gateway(site_id, normalize_mac(device_mac))
            port_stats = gw.get("portStats", [])
            port_configs = gw.get("portConfigs", [])

            # Build a config lookup by port number
            config_by_port: dict[int, dict[str, Any]] = {}
            for cfg in port_configs:
                config_by_port[cfg.get("port", -1)] = cfg

            # Merge poeSettings into configs
            poe_settings = gw.get("poeSettings", [])
            for poe in poe_settings:
                port_num = poe.get("port")
                if port_num is not None and port_num in config_by_port:
                    config_by_port[port_num]["poeMode"] = poe.get("poe")

            results: list[dict[str, Any]] = []
            for ps in port_stats:
                port_num = ps.get("port", -1)
                cfg = config_by_port.get(port_num, {})
                normalized = self._normalize_gateway_port_config(cfg, ps)
                results.append(normalized.model_dump())

            return results
        except Exception as e:
            logger.error("Failed to get gateway ports for %s: %s", device_mac, e)
            return []

    async def get_wan_ports(self, device_mac: str) -> list[dict[str, Any]]:
        """Get only WAN ports from gateway (filtered from get_gateway_ports)."""
        all_ports = await self.get_gateway_ports(device_mac)
        return [p for p in all_ports if p.get("mode") == "wan"]

    async def get_lan_ports(self, device_mac: str) -> list[dict[str, Any]]:
        """Get only LAN ports from gateway (filtered from get_gateway_ports)."""
        all_ports = await self.get_gateway_ports(device_mac)
        return [p for p in all_ports if p.get("mode") == "lan"]

    async def set_gateway_wan_connect(
        self,
        device_mac: str,
        port_number: int,
        connect: bool,
        ipv6: bool = False,
    ) -> AdapterResult:
        """Connect/disconnect a WAN port on gateway (IPv4 or IPv6)."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            data = await self._client.set_gateway_wan_port_connect_state(
                site_id, normalize_mac(device_mac), port_number, connect, ipv6=ipv6
            )
            return AdapterResult.ok(
                data,
                message=f"WAN port {'connected' if connect else 'disconnected'}",
            )
        except Exception as e:
            logger.error("Failed to set WAN connect state: %s", e)
            return self._fail_from_exception(e, default_error_code="WAN_CONTROL_FAILED")

    async def set_gateway_port_poe(
        self, device_mac: str, port_number: int, enabled: bool
    ) -> AdapterResult:
        """Enable/disable PoE on a gateway port."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            data = await self._client.set_gateway_port_settings(
                site_id,
                normalize_mac(device_mac),
                port_number,
                {"poeMode": 1 if enabled else 0},
            )
            return AdapterResult.ok(data, message="Gateway PoE updated")
        except Exception as e:
            logger.error("Failed to set gateway PoE: %s", e)
            return self._fail_from_exception(e, default_error_code="POE_FAILED")

    # =========================================================================
    # Access Point Methods
    # =========================================================================

    async def get_access_points(self) -> list[dict[str, Any]]:
        """Get all APs for active site with full detail."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            return await self._client.get_aps(site_id)
        except Exception as e:
            logger.error("Failed to get access points: %s", e)
            return []

    async def get_ap_detail(self, device_mac: str) -> dict[str, Any]:
        """Get detailed AP info: radio config, LAN port, mesh, LED."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            raw = await self._client.get_ap(site_id, normalize_mac(device_mac))
            lan_settings = raw.get("lanPortSettings") or raw.get("lanPort") or {}
            if isinstance(lan_settings, list) and len(lan_settings) == 1:
                lan_settings = lan_settings[0]  # a row per port, and FreeSDN shows one
            radios = raw.get("radioConfig") or raw.get("radios") or []
            if isinstance(radios, dict):
                radios = [radios]
            elif not isinstance(radios, list):
                radios = []

            # Handle per-band keys: radioSetting2g, radioSetting5g, etc.
            # Band codes are canonical (2g|5g|5g2|6g) so the FE channel dropdown
            # and the update_ap_radio apply path round-trip the same identifier.
            if not radios:
                for suffix, band_name in [
                    ("2g", "2g"),
                    ("5g", "5g"),
                    ("5g2", "5g2"),
                    ("6g", "6g"),
                ]:
                    key = f"radioSetting{suffix}"
                    if key in raw and raw[key]:
                        entry = dict(raw[key])
                        entry["band"] = band_name
                        radios.append(entry)

            return NormalizedAPDetail(
                mac=normalize_mac(raw.get("mac", "")),
                name=raw.get("name"),
                model=raw.get("model") or raw.get("showModel"),
                ip=raw.get("ip"),
                status=DEVICE_STATUS_MAP.get(raw.get("status"), "unknown"),
                firmware_version=raw.get("firmwareVersion"),
                clients=raw.get("clientNum"),
                radios=[
                    {
                        "band": r.get("band"),
                        "channel": radio_channel(r),
                        "channel_width": radio_width(r.get("channelWidth")),
                        "tx_power": r.get("txPower"),
                        "tx_power_mode": r.get("txPowerMode"),
                        "clients": r.get("clients", raw.get(f"clientNum{r.get('band')}")),
                    }
                    for r in radios
                ],
                mesh_enabled=raw.get("isMeshStatus", raw.get("meshEnabled", False)),
                led_enabled=raw.get("ledSetting") == 1
                if raw.get("ledSetting") is not None
                else None,
                lan_port_vlan_enabled=lan_settings.get("localVlanEnable", False)
                if isinstance(lan_settings, dict)
                else False,
                lan_port_vlan_id=lan_settings.get("localVlanId")
                if isinstance(lan_settings, dict)
                else None,
                lan_port_poe_enabled=lan_settings.get("poeOutEnable", lan_settings.get("poeEnable"))
                if isinstance(lan_settings, dict)
                else None,
                uptime=raw.get("uptimeLong"),
                cpu_usage=raw.get("cpuUtil"),
                memory_usage=raw.get("memUtil"),
            ).model_dump()
        except OmadaUnsupportedEndpointError:
            return {}  # this firmware has none; any other failure is raised

    async def get_ap_lan_port(self, device_mac: str) -> dict[str, Any]:
        """Get AP LAN port settings (VLAN, PoE passthrough)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_ap_lan_port(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError:
            return {}  # this firmware has none; any other failure is raised

    async def configure_ap_lan_port(self, device_mac: str, config: dict[str, Any]) -> AdapterResult:
        """Configure AP LAN port (VLAN tagging, PoE passthrough)."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            data = await self._client.update_ap_lan_port(site_id, normalize_mac(device_mac), config)
            return AdapterResult.ok(data, message="AP LAN port updated")
        except Exception as e:
            logger.error("Failed to configure AP LAN port: %s", e)
            return self._fail_from_exception(e, default_error_code="AP_CONFIG_FAILED")

    async def get_ap_radios(self, device_mac: str) -> list[dict[str, Any]]:
        """Get radio config for an AP (channels, tx power, band, width)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            return await self._client.get_ap_radios(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError:
            return []  # this firmware has none; any other failure is raised

    async def update_ap_radio(
        self, device_mac: str, radio_band: str, config: dict[str, Any]
    ) -> AdapterResult:
        """Update radio settings for a specific band (2g, 5g, 5g2, 6g)."""
        # Normalize whatever band identifier the caller produced (human label,
        # hyphenated 5g-2, etc.) to the canonical key the controller expects.
        radio_band = _canonical_radio_band(radio_band)
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.update_ap_radio(
                site_id, normalize_mac(device_mac), radio_band, config
            )
            return AdapterResult.ok(data, message=f"Radio {radio_band} updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="RADIO_CONFIG_FAILED")

    async def get_ap_ssid_overrides(self, device_mac: str) -> list[dict[str, Any]]:
        """Get per-AP SSID overrides (which WLANs enabled/disabled)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            return await self._client.get_ap_ssid_overrides(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError:
            return []  # this firmware has none; any other failure is raised

    async def update_ap_ssid_override(
        self, device_mac: str, overrides: list[dict[str, Any]]
    ) -> AdapterResult:
        """Set per-AP SSID overrides."""
        try:
            site_id = await self._site_to_write(device_mac, names_ids=True)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.update_ap_ssid_override(
                site_id, normalize_mac(device_mac), overrides
            )
            return AdapterResult.ok(data, message="SSID overrides updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="SSID_OVERRIDE_FAILED")

    async def get_ap_clients(self, device_mac: str) -> list[dict[str, Any]]:
        """Get clients connected to a specific AP."""
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError(
                "The controller lists no site to read the clients of an access point of"
            )
        try:
            rows = await self._client.get_ap_clients(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: it said that nobody is connected (E1522).
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve its client list: {e}"
            ) from e
        clients = [self._normalize_client(row).model_dump() for row in rows]
        for client in clients:
            # The access point page shows dBm: Omada's own signal is a percentage.
            if client["rssi"] is not None:
                client["signal"] = client["rssi"]
        return clients

    async def update_ap_name(self, device_mac: str, name: str) -> AdapterResult:
        """Rename an AP on the controller."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.update_ap(site_id, normalize_mac(device_mac), {"name": name})
            return AdapterResult.ok(data, message="Name updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="AP_RENAME_FAILED")

    async def set_ap_mesh(self, device_mac: str, enabled: bool) -> AdapterResult:
        """Refused: ``meshEnabled`` was dropped by the controller and shown as done (E571)."""
        why = (
            "Omada has no mesh switch for one access point: mesh is a setting of the site. "
            "Nothing was sent. Change it on the controller."
        )
        return AdapterResult.fail(why, error_code="NOT_SUPPORTED", message=why)

    async def set_ap_location(
        self, device_mac: str, latitude: float, longitude: float
    ) -> AdapterResult:
        """Set AP geographical location."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.set_ap_location(
                site_id, normalize_mac(device_mac), latitude, longitude
            )
            return AdapterResult.ok(data, message="AP location set")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="LOCATION_FAILED")

    async def get_ap_rf_scan(self, device_mac: str) -> dict[str, Any]:
        """Get RF scan results for an AP."""
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError("The controller lists no site to read an RF scan of")
        try:
            return await self._client.get_ap_rf_scan(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: it said that the scan found nothing (E1523).
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve an RF scan: {e}"
            ) from e

    # =========================================================================
    # Known Clients / Client Details
    # =========================================================================

    async def get_known_clients(self, site_id: str | None = None) -> list[dict[str, Any]]:
        """Get all known clients (including previously connected / offline)."""
        site = site_id or await self._ensure_site_id()
        if not site:
            return []
        try:
            rows = await self._client.get_known_clients(site)
            return [self._normalize_client(c).model_dump() for c in rows]
        except Exception as e:
            logger.error("Failed to get known clients: %s", e)
            return []

    async def get_client_detail(self, client_mac: str) -> dict[str, Any]:
        """Get detailed info for a single client."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_client(site_id, normalize_mac(client_mac))
        except Exception as e:
            logger.error("Failed to get client detail: %s", e)
            return {}

    async def update_client_settings(
        self, client_mac: str, settings: dict[str, Any]
    ) -> AdapterResult:
        """Update client settings (name, lock to APs, fixed IP)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            data = await self._client.update_client(site_id, normalize_mac(client_mac), settings)
            return AdapterResult.ok(data, message="Client settings updated")
        except Exception as e:
            logger.error("Failed to update client settings: %s", e)
            return self._fail_from_exception(e, default_error_code="CLIENT_UPDATE_FAILED")

    async def reconnect_client(self, client_mac: str) -> AdapterResult:
        """Force client reconnection (distinct from kick/block)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            await self._client.reconnect_client(site_id, normalize_mac(client_mac))
            return AdapterResult.ok(
                {"client_mac": normalize_mac(client_mac)},
                message="Client reconnected",
            )
        except Exception as e:
            logger.error("Failed to reconnect client: %s", e)
            return self._fail_from_exception(e, default_error_code="CLIENT_RECONNECT_FAILED")

    # =========================================================================
    # LED Control (generic — any device type)
    # =========================================================================

    async def set_device_led(self, device_id: str, setting: int = 1) -> AdapterResult:
        """Set device LED mode (0=off, 1=on, 2=site_settings). Works for any device type."""
        try:
            found = await self._find_device_site(device_id)
        except OmadaRefusedError as e:
            return self._fail_from_exception(e, default_error_code="LED_FAILED")
        if not found:
            return AdapterResult.fail("Device not found", error_code="NOT_FOUND")
        site_id, raw = found
        mac = normalize_mac(raw.get("mac"))
        device_type = raw.get("type", "")
        try:
            await self._client.set_device_led(site_id, mac, device_type, setting)
            return AdapterResult.ok(
                {"device_id": mac, "led_setting": setting},
                message="LED setting updated",
            )
        except Exception as e:
            logger.error("Failed to set device LED: %s", e)
            return self._fail_from_exception(e, default_error_code="LED_FAILED")

    async def adopt_device(self, device_id: str) -> AdapterResult:
        """Adopt a pending device into the controller.

        ``device_id`` is a MAC here, but the parameter keeps the BaseAdapter
        name so a vendor-neutral caller can pass it by keyword.
        """
        try:
            site_id = await self._site_to_adopt(device_id)
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            mac = normalize_mac(device_id)
            await self._client.adopt_device(site_id, mac)
            return AdapterResult.ok(
                {"device_mac": mac, "action": "adopt"},
                message="Device adoption initiated",
            )
        except Exception as e:
            logger.error("Failed to adopt device %s: %s", device_id, e)
            return self._fail_from_exception(e, default_error_code="ADOPT_FAILED")

    async def forget_device(self, device_mac: str) -> AdapterResult:
        """Forget (remove) a device from the controller."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site available", error_code="NO_SITE")
            mac = normalize_mac(device_mac)
            await self._client.forget_device(site_id, mac)
            return AdapterResult.ok(
                {"device_mac": mac, "action": "forget"},
                message="Device forgotten",
            )
        except Exception as e:
            logger.error("Failed to forget device %s: %s", device_mac, e)
            return self._fail_from_exception(e, default_error_code="FORGET_FAILED")

    # =========================================================================
    # VLAN / Network Methods
    # =========================================================================

    async def get_vlans(self, site_id: str | None = None) -> list[dict[str, Any]]:
        """Get VLAN/network definitions from active site: all of them, or it raises. The
        sync takes a VLAN that is not in the list for one that is gone."""
        site = site_id or await self._ensure_site_id()
        if not site:
            raise OmadaApiError("The controller lists no site to read the VLANs of")
        rows = await self._client.get_networks(site, whole=True)
        # The site goes along, as in a discovered device: a switch port takes only the
        # networks of its own site.
        return [{**self._normalize_vlan(row).model_dump(), "_omada_site_id": site} for row in rows]

    @staticmethod
    def _written_back(row: dict[str, Any]) -> dict[str, Any]:
        """A row as read, as the body of a 6.3 update.

        A 6.3 PATCH of a network or a port profile replaces the whole object: a
        field it leaves out goes back to its default, and a body of only the
        changed field is refused ("must not be null"). The controller also refuses
        an empty object it reads back (a network's ``dhcpGuard: {}``) and its own
        ids (lab controller, 2026-12-15).
        """

        def clean(value: Any) -> Any:
            if isinstance(value, dict):
                return {k: clean(v) for k, v in value.items() if v is not None}
            if isinstance(value, list):
                return [clean(v) for v in value]
            return value

        return {
            key: clean(value)
            for key, value in row.items()
            if key not in ("id", "site", "resource") and value is not None and value != {}
        }

    @classmethod
    def _merged(cls, stored: dict[str, Any], change: dict[str, Any]) -> dict[str, Any]:
        """``stored`` with ``change`` applied, nested objects merged key by key: a
        change to one spanning-tree setting keeps the others (6.3 replaces the whole
        object it is sent)."""
        merged = dict(stored)
        for key, value in change.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = cls._merged(merged[key], value)
            else:
                merged[key] = value
        return merged

    @staticmethod
    def _network_body(payload: dict[str, Any]) -> dict[str, Any]:
        """FreeSDN's names for a network's fields, as the controller names them.

        An Omada network's purpose is ``interface`` (routed by the gateway) or
        ``vlan``; FreeSDN's own purposes (general, guest, iot, ...) say what the
        VLAN is for and become ``vlan``.
        """
        body = dict(payload)
        for alias in ("vlanId", "vlan_id"):
            if alias in body:
                value = body.pop(alias)
                body.setdefault("vlan", value)
        if "subnet_mask" in body and "subnetMask" not in body:
            body["subnetMask"] = body.pop("subnet_mask")
        if "purpose" in body:
            purpose = str(body["purpose"]).lower()
            body["purpose"] = purpose if purpose in ("interface", "vlan") else "vlan"
        return body

    async def _network_now(self, site_id: str, vlan_id: str | int) -> dict[str, Any] | None:
        """The network with this id or tag as the controller holds it now."""
        rows = await self._client.get_networks_fresh(site_id)
        wanted = str(vlan_id)
        by_id = next((row for row in rows if str(row.get("id")) == wanted), None)
        if by_id is not None:
            return by_id
        return next(
            (row for row in rows if str(row.get("vlan", row.get("vlanId"))) == wanted), None
        )

    async def create_vlan(
        self,
        vlan_id: int | dict[str, Any],
        name: str | None = None,
        **kwargs: Any,
    ) -> AdapterResult:
        """Create VLAN with idempotent behavior for duplicates.

        6.3 takes the tag as ``vlan`` (``vlanId`` is ignored) and refuses a
        network without ``purpose`` or ``igmpSnoopEnable`` (lab, 2026-12-15).
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")

        if isinstance(vlan_id, dict):
            payload = dict(vlan_id)
            target_vlan = int(
                payload.get("vlanId") or payload.get("vlan_id") or payload.get("vlan") or 0
            )
        else:
            payload = {"vlan": vlan_id, "name": name, **kwargs}
            target_vlan = int(vlan_id)

        try:
            existing = await self.get_vlans(site_id)
        except Exception as e:
            # Not created without knowing whether it is there already.
            logger.error("Failed to create VLAN: %s", e)
            return self._fail_from_exception(e, default_error_code="VLAN_CREATE_FAILED")
        existing_match = next(
            (row for row in existing if int(row.get("vlan_id") or -1) == target_vlan),
            None,
        )
        if existing_match:
            return AdapterResult.ok(existing_match, message="VLAN already exists")

        payload = self._network_body(payload)
        payload.setdefault("purpose", "vlan")
        payload.setdefault("igmpSnoopEnable", False)

        try:
            data = await self._client.create_network(site_id, payload)
            return AdapterResult.ok(data, message="VLAN created")
        except Exception as e:
            logger.error("Failed to create VLAN: %s", e)
            return self._fail_from_exception(e, default_error_code="VLAN_CREATE_FAILED")

    async def update_vlan(self, vlan_id: str, config: dict[str, Any]) -> AdapterResult:
        """Update VLAN by network ID or VLAN number."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")

        try:
            # Found by today's id or tag, and sent whole with the change: 6.3 resets
            # what a PATCH leaves out.
            stored = await self._network_now(site_id, vlan_id)
            if stored is None:
                return AdapterResult.fail("VLAN not found", error_code="NOT_FOUND")
            network_id = str(stored.get("id"))
            payload = self._merged(self._written_back(stored), self._network_body(config))
            data = await self._client.update_network(site_id, network_id, payload)
            return AdapterResult.ok(data, message="VLAN updated")
        except Exception as e:
            logger.error("Failed to update VLAN: %s", e)
            return self._fail_from_exception(e, default_error_code="VLAN_UPDATE_FAILED")

    async def delete_vlan(self, vlan_id: str | int) -> AdapterResult:
        """Delete VLAN by network ID or VLAN number (idempotent)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")

        try:
            # By today's id or tag: a cached tag could name a network retagged since.
            # A failed read is a failure, never "already absent".
            target = await self._network_now(site_id, vlan_id)
            if target is None:
                return AdapterResult.ok(None, message="VLAN already absent")
            network_id = str(target.get("id"))
            await self._client.delete_network(site_id, network_id)
            return AdapterResult.ok(None, message="VLAN deleted")
        except Exception as e:
            logger.error("Failed to delete VLAN: %s", e)
            return self._fail_from_exception(e, default_error_code="VLAN_DELETE_FAILED")

    # =========================================================================
    # WiFi / Client Methods
    # =========================================================================

    async def get_clients(self, site_id: str | None = None) -> list[dict[str, Any]]:
        """Get connected clients with full WiFi detail for wireless clients. Raises when
        they could not be read: an empty list says that nobody is connected."""
        site = site_id or await self._ensure_site_id()
        if not site:
            raise OmadaApiError("The controller lists no site to read the clients of")
        get_clients_enriched = getattr(self._client, "get_clients_enriched", None)
        rows: Any = None
        if callable(get_clients_enriched):
            rows = await get_clients_enriched(site)
        if not isinstance(rows, list):
            rows = await self._client.get_clients(site, or_raise=True)
        return [self._normalize_client(c).model_dump() for c in rows]

    async def get_ssids(self, site_id: str | None = None) -> list[dict[str, Any]]:
        """Get all SSIDs across all WLAN groups: all of them, or it raises. The error for a
        WLAN group that could not be read holds the other groups' SSIDs
        (:class:`OmadaPartialListError`)."""
        site = site_id or await self._ensure_site_id()
        if not site:
            raise OmadaApiError("The controller lists no site to read the SSIDs of")
        try:
            return self._ssid_rows(await self._client.get_ssids(site))
        except OmadaPartialListError as exc:
            exc.rows = self._ssid_rows(exc.rows)
            raise

    def _ssid_rows(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The controller's SSIDs as the sync and the WiFi pages read them."""
        results = []
        for s in rows:
            normalized = self._normalize_ssid(s).model_dump()
            # Carry through Omada-specific metadata for sync
            normalized["_raw"] = s
            normalized["wlan_group_id"] = s.get("_wlanGroupId")
            normalized["wlan_group_name"] = s.get("_wlanGroupName")
            normalized["vlan_in_force"] = ssid_vlans_in_force(s)
            normalized["fast_roaming"] = bool(s.get("enable11r", False))
            normalized["schedule_enabled"] = bool(s.get("wlanScheduleEnable", False))
            normalized["mac_filter_enabled"] = bool(s.get("macFilterEnable", False))
            normalized["portal_enabled"] = bool(s.get("portalEnable", False))
            # Rate limit info
            rl = s.get("rateLimit") or {}
            ssid_rl = s.get("ssidRateLimit") or {}
            normalized["rate_limit_enabled"] = bool(
                rl.get("upLimitEnable")
                or rl.get("downLimitEnable")
                or ssid_rl.get("upLimitEnable")
                or ssid_rl.get("downLimitEnable")
            )
            normalized["rate_limit_up"] = rl.get("upLimitKbps") if rl.get("upLimitEnable") else None
            normalized["rate_limit_down"] = (
                rl.get("downLimitKbps") if rl.get("downLimitEnable") else None
            )
            results.append(normalized)
        return results

    async def toggle_ssid(self, ssid_id: str, enabled: bool) -> AdapterResult:
        """Enable or disable an SSID."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")

        try:
            await self._client.update_ssid(site_id, ssid_id, {"enable": enabled})
            return AdapterResult.ok(
                {"ssid_id": ssid_id, "enabled": enabled},
                message="SSID updated",
            )
        except Exception as e:
            logger.error("Failed to toggle SSID: %s", e)
            return self._fail_from_exception(e, default_error_code="SSID_FAILED")

    async def create_ssid(self, config: dict[str, Any]) -> AdapterResult:
        """Create WiFi SSID with duplicate-name protection."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")

        wlan_id = config.pop("wlan_group_id", None)

        # Idempotency: reject duplicate SSID name
        ssid_name = config.get("name") or config.get("ssid")
        if ssid_name:
            existing: list[dict[str, Any]] = []
            try:
                existing = await self._client.get_ssids(site_id)
            except OmadaPartialListError as exc:
                existing = exc.rows  # the groups that were read
            except Exception:
                pass  # proceed anyway — Omada will reject duplicates too
            for row in existing:
                existing_name = row.get("name") or row.get("ssid")
                if existing_name and existing_name.lower() == ssid_name.lower():
                    return AdapterResult.fail(
                        f"SSID '{ssid_name}' already exists", error_code="DUPLICATE_SSID"
                    )

        try:
            data = await self._client.create_ssid(site_id, config, wlan_id=wlan_id)
            return AdapterResult.ok(data, message="SSID created")
        except Exception as e:
            logger.error("Failed to create SSID: %s", e)
            return self._fail_from_exception(e, default_error_code="SSID_CREATE_FAILED")

    async def update_ssid(self, ssid_id: str, config: dict[str, Any]) -> AdapterResult:
        """Update WiFi SSID."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")

        wlan_id = config.pop("wlan_group_id", None)
        try:
            data = await self._client.update_ssid(site_id, ssid_id, config, wlan_id=wlan_id)
            return AdapterResult.ok(data, message="SSID updated")
        except Exception as e:
            logger.error("Failed to update SSID: %s", e)
            return self._fail_from_exception(e, default_error_code="SSID_UPDATE_FAILED")

    async def delete_ssid(self, ssid_id: str, wlan_id: str | None = None) -> AdapterResult:
        """Delete WiFi SSID with idempotent behavior."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            await self._client.delete_ssid(site_id, ssid_id, wlan_id=wlan_id)
            return AdapterResult.ok(None, message="SSID deleted")
        except OmadaNotFoundError:
            return AdapterResult.ok(None, message="SSID already absent")
        except Exception as e:
            if isinstance(e, OmadaApiError) and "not found" in str(e).lower():
                return AdapterResult.ok(None, message="SSID already absent")
            logger.error("Failed to delete SSID: %s", e)
            return self._fail_from_exception(e, default_error_code="SSID_DELETE_FAILED")

    async def get_wifi_clients(self) -> list[dict[str, Any]]:
        """Alias used by network service matrix."""
        return await self.get_clients()

    async def kick_client(self, client_mac: str) -> AdapterResult:
        """Disconnect (kick) WiFi client."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            normalized = normalize_mac(client_mac)
            await self._client.kick_client(site_id, normalized)
            return AdapterResult.ok(
                {"client_mac": normalize_mac(client_mac)},
                message="Client disconnected",
            )
        except Exception as e:
            logger.error("Failed to kick client: %s", e)
            return self._fail_from_exception(e, default_error_code="CLIENT_KICK_FAILED")

    async def block_client(self, client_mac: str) -> AdapterResult:
        """Block WiFi client (idempotent — already blocked returns ok)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            normalized = normalize_mac(client_mac)
            await self._client.block_client(site_id, normalized)
            return AdapterResult.ok(
                {"client_mac": normalized},
                message="Client blocked",
            )
        except OmadaNotFoundError:
            return AdapterResult.ok(
                {"client_mac": normalize_mac(client_mac)},
                message="Client already blocked or not found",
            )
        except Exception as e:
            # Omada sometimes returns generic error if already blocked
            if isinstance(e, OmadaApiError) and "already" in str(e).lower():
                return AdapterResult.ok(
                    {"client_mac": normalize_mac(client_mac)},
                    message="Client already blocked",
                )
            logger.error("Failed to block client: %s", e)
            return self._fail_from_exception(e, default_error_code="CLIENT_BLOCK_FAILED")

    async def unblock_client(self, client_mac: str) -> AdapterResult:
        """Unblock WiFi client."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            normalized = normalize_mac(client_mac)
            await self._client.unblock_client(site_id, normalized)
            return AdapterResult.ok(
                {"client_mac": normalize_mac(client_mac)},
                message="Client unblocked",
            )
        except OmadaNotFoundError:
            return AdapterResult.ok(
                {"client_mac": normalize_mac(client_mac)},
                message="Client already unblocked",
            )
        except Exception as e:
            if isinstance(e, OmadaApiError) and "not found" in str(e).lower():
                return AdapterResult.ok(
                    {"client_mac": normalize_mac(client_mac)},
                    message="Client already unblocked",
                )
            logger.error("Failed to unblock client: %s", e)
            return self._fail_from_exception(e, default_error_code="CLIENT_UNBLOCK_FAILED")

    # =========================================================================
    # Device Control Methods
    # =========================================================================

    async def reboot_device(self, device_id: str) -> AdapterResult:
        """Reboot a device."""
        try:
            found = await self._find_device_site(device_id)
        except OmadaRefusedError as e:
            return self._fail_from_exception(e, default_error_code="REBOOT_FAILED")
        if not found:
            return AdapterResult.fail("Device not found", error_code="NOT_FOUND")
        site_id, raw = found
        normalized_mac = normalize_mac(raw.get("mac"))

        now = time.monotonic()
        last_reboot = self._last_reboot_by_device.get(normalized_mac)
        too_soon = AdapterResult.fail(
            "Device reboot requested too recently", error_code="RATE_LIMITED"
        )
        if last_reboot is not None and (now - last_reboot) < REBOOT_COOLDOWN_SECONDS:
            return too_soon

        endpoint = DEVICE_TYPE_ENDPOINT.get(DEVICE_TYPE_MAP.get(raw.get("type"), raw.get("type")))
        if not endpoint:
            return AdapterResult.fail("Unknown device type", error_code="NOT_SUPPORTED")

        # Every request has an adapter of its own: the next one learns it from Valkey.
        box = f"omada:{self.controller_id or self.host}:{normalized_mac}"
        if not await begin_cooldown(box, "reboot", REBOOT_COOLDOWN_SECONDS):
            return too_soon
        try:
            await self._client.reboot_device(site_id, normalized_mac)
            self._last_reboot_by_device[normalized_mac] = now
            return AdapterResult.ok(
                {"device_id": normalized_mac, "action": "reboot"},
                message="Reboot initiated",
            )
        except Exception as e:
            logger.error("Failed to reboot device: %s", e)
            failed = self._command_failed(e, default_error_code="REBOOT_FAILED")
            if failed.error_code == OUTCOME_UNKNOWN:
                self._last_reboot_by_device[normalized_mac] = now
            else:
                await end_cooldown(box, "reboot")
            return failed

    def _command_failed(self, exc: Exception, *, default_error_code: str) -> AdapterResult:
        """Why a device did not take a command. One whose answer was lost it may have taken:
        read as a failure it was given again, and the device restarted twice."""
        result = self._fail_from_exception(exc, default_error_code=default_error_code)
        if not write_refused(exc):
            result.error_code = OUTCOME_UNKNOWN
            result.error = result.message = (
                "The controller gave no clear answer: the device may have taken the command. "
                "Look at the device before you give it again."
            )
        return result

    async def locate_device(self, device_id: str, duration: int = 30) -> AdapterResult:
        """Let an access point's LED blink. It blinks until somebody ends that: the
        controller has on and off, and no ``duration``."""
        try:
            found = await self._find_device_site(device_id)
        except OmadaRefusedError as e:
            return self._fail_from_exception(e, default_error_code="LOCATE_FAILED")
        if not found:
            return AdapterResult.fail("Device not found", error_code="NOT_FOUND")
        site_id, raw = found
        normalized_mac = normalize_mac(raw.get("mac"))

        if raw.get("type") != "ap":
            return AdapterResult.fail(
                "Locate is supported for access points", error_code="NOT_SUPPORTED"
            )

        try:
            await self._client.locate_device(site_id, normalized_mac)
            return AdapterResult.ok(
                {"device_id": normalized_mac, "action": "locate"},
                message="The LED blinks until Locate is ended on the controller",
            )
        except Exception as e:
            logger.error("Failed to locate device: %s", e)
            return self._fail_from_exception(e, default_error_code="LOCATE_FAILED")

    # =========================================================================
    # Port profiles / gateway / firmware / health
    # =========================================================================

    async def get_port_profiles(self) -> list[dict[str, Any]]:
        """Get switch port profiles for active site.

        Raises when they could not be read, or the networks they name: without those the
        sync would take the VLANs of every stored profile for unknown. NotImplementedError
        when this controller has no such list: the sync takes a profile that is not in the
        list for one that is gone (E1182).
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError("The controller lists no site to read the port profiles of")
        try:
            rows = await self._client.get_port_profiles(site_id, whole=True)
            profiles = [self._normalize_port_profile(r).model_dump() for r in rows]
        except OmadaUnsupportedEndpointError as e:
            # The client already logged this once at INFO and stopped asking.
            logger.debug("Port profiles not served by this controller: %s", e)
            raise NotImplementedError("This controller does not serve its port profiles") from e
        if any("nativeNetworkId" in r or "tagNetworkIds" in r for r in rows):
            networks = map(self._normalize_vlan, await self._client.get_networks_fresh(site_id))
            vlans = {network.id: network.vlan_id for network in networks}
            for p in profiles:
                p["native_vlan"] = p["native_vlan"] or vlans.get(p["native_network_id"])
                p["voice_vlan"] = vlans.get(p["voice_network_id"])
                if tags := p["tagged_network_ids"]:
                    p["tagged_vlans"] = [vlans[t] for t in tags if vlans.get(t)]
        return profiles

    async def create_port_profile(self, config: dict[str, Any]) -> AdapterResult:
        """Create switch port profile."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            data = await self._client.create_port_profile(site_id, config)
            return AdapterResult.ok(data, message="Port profile created")
        except Exception as e:
            logger.error("Failed to create port profile: %s", e)
            return self._fail_from_exception(e, default_error_code="PORT_PROFILE_CREATE_FAILED")

    async def update_port_profile(self, profile_id: str, config: dict[str, Any]) -> AdapterResult:
        """Update switch port profile."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            # The whole profile with the change: 6.3 refuses a partial one.
            stored = await self._client.get_port_profile(site_id, profile_id, fresh=True)
            if not stored:
                return AdapterResult.fail("Port profile not found", error_code="NOT_FOUND")
            payload = self._merged(self._written_back(stored), config)
            data = await self._client.update_port_profile(site_id, profile_id, payload)
            return AdapterResult.ok(data, message="Port profile updated")
        except Exception as e:
            logger.error("Failed to update port profile: %s", e)
            return self._fail_from_exception(e, default_error_code="PORT_PROFILE_UPDATE_FAILED")

    async def delete_port_profile(self, profile_id: str) -> AdapterResult:
        """Delete switch port profile."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site available", error_code="NO_SITE")
        try:
            await self._client.delete_port_profile(site_id, profile_id)
            return AdapterResult.ok(None, message="Port profile deleted")
        except Exception as e:
            logger.error("Failed to delete port profile: %s", e)
            return self._fail_from_exception(e, default_error_code="PORT_PROFILE_DELETE_FAILED")

    async def get_wan_status(self) -> dict[str, Any]:
        """Get WAN settings for active site, without the logins at the provider."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            wan = await self._client.get_wan_config(site_id)
            settings = {key: wan[key] for key in _WAN_SETTINGS if key in wan}
            hidden: dict[str, Any] = _without_logins(settings)
            return hidden
        except Exception as e:
            logger.error("Failed to get WAN status: %s", e)
            return {}

    async def get_dhcp_config(self) -> dict[str, Any]:
        """Get DHCP settings for active site. Raises when they could not be read: an empty
        answer showed a site with DHCP as one without."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        return await self._client.get_dhcp_config(site_id)

    async def get_firewall_rules(self) -> list[dict[str, Any]]:
        """Get firewall rules for active site."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        # A failed read raises: an empty answer read as none there (E1446).
        rows = await self._client.get_firewall_rules(site_id)
        return [self._normalize_firewall_rule(r).model_dump() for r in rows]

    async def get_vpn_config(self) -> dict[str, Any]:
        """Get VPN settings for active site."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_vpn_config(site_id)
        except Exception as e:
            logger.error("Failed to get VPN config: %s", e)
            return {}

    async def get_firmware_info(self, device_mac: str) -> dict[str, Any]:
        """Get firmware info for a device — normalized into NormalizedFirmwareStatus."""
        found = await self._find_device_site(device_mac)
        if not found:
            return {}
        site_id, raw = found
        # A failed read raises: an empty answer read as none there (E1446).
        fw = await self._client.get_firmware_info(site_id, normalize_mac(raw.get("mac")))
        current = (
            fw.get("curFwVer")
            or fw.get("currentVersion")
            or fw.get("firmwareVersion")
            or raw.get("firmwareVersion")
        )
        latest = fw.get("latestFwVer") or fw.get("latestVersion") or fw.get("newFwVer")
        need_upgrade = fw.get("needUpgrade", False)
        # Infer need_upgrade from version comparison if API doesn't set it
        if not need_upgrade and current and latest and current != latest:
            need_upgrade = True
        release_notes = fw.get("fwReleaseLog") or fw.get("releaseNotes")
        normalized = NormalizedFirmwareStatus(
            mac=normalize_mac(raw.get("mac", "")),
            device_name=raw.get("name") or raw.get("showModel"),
            device_type=DEVICE_TYPE_MAP.get(raw.get("type"), "unknown"),
            model=raw.get("model") or raw.get("showModel"),
            current_version=current,
            latest_version=latest,
            needs_upgrade=need_upgrade,
            auto_upgrade=fw.get("autoUpgrade", False),
            release_notes=release_notes,
            last_upgrade_time=fw.get("lastUpgradeTime"),
        ).model_dump()
        normalized["needUpgrade"] = normalized["needs_upgrade"]
        normalized["latestVersion"] = normalized["latest_version"]
        normalized["currentVersion"] = normalized["current_version"]
        return normalized

    async def upgrade_firmware(self, device_id: str) -> AdapterResult:
        """Trigger firmware upgrade for a device (``device_id`` is a MAC)."""
        try:
            found = await self._find_device_site(device_id)
        except OmadaRefusedError as e:
            return self._fail_from_exception(e, default_error_code="FIRMWARE_UPGRADE_FAILED")
        if not found:
            return AdapterResult.fail("Device not found", error_code="NOT_FOUND")
        site_id, raw = found
        try:
            data = await self._client.trigger_firmware_upgrade(
                site_id,
                normalize_mac(raw.get("mac")),
            )
            return AdapterResult.ok(data, message="Firmware upgrade initiated")
        except Exception as e:
            logger.error("Failed to upgrade firmware: %s", e)
            return self._command_failed(e, default_error_code="FIRMWARE_UPGRADE_FAILED")

    async def get_device_metrics(self, device_mac: str) -> dict[str, Any]:
        """Get CPU/memory/traffic metrics from cached device payload."""
        found = await self._find_device_site(device_mac)
        if not found:
            return {}
        _, raw = found
        metrics = OmadaDeviceMetrics(
            mac=normalize_mac(raw.get("mac")),
            cpu=raw.get("cpuUtil"),
            memory=raw.get("memUtil"),
            uptime=raw.get("uptimeLong"),
            clients=raw.get("clientNum"),
            download=raw.get("download"),
            upload=raw.get("upload"),
            temperature=raw.get("temperature"),
        )
        return metrics.model_dump()

    async def batch_reboot(self, device_macs: list[str]) -> list[AdapterResult]:
        """Batch reboot devices sequentially."""
        return await self._one_by_one(device_macs, self.reboot_device, "REBOOT_FAILED")

    async def batch_firmware_upgrade(self, device_macs: list[str]) -> list[AdapterResult]:
        """Batch firmware upgrades sequentially."""
        return await self._one_by_one(device_macs, self.upgrade_firmware, "FIRMWARE_UPGRADE_FAILED")

    async def _one_by_one(
        self,
        device_macs: list[str],
        command: Callable[[str], Awaitable[AdapterResult]],
        error_code: str,
    ) -> list[AdapterResult]:
        """``command`` for each device, and what became of each. One that could not be looked
        up ended the batch without a word of those before it, which had taken the command:
        whoever tried again made them restart, or upgrade, twice. So did a page whose answer
        came too late: with a time limit (``io_policy.time_limit``) the last are not begun."""
        results: list[AdapterResult] = []
        gone = False
        for mac in device_macs:
            left = io_policy.time_left()
            stopped = ""
            if gone:
                stopped = "The controller had stopped answering before its turn."
            elif left is not None and left < _COMMAND_SECONDS:
                stopped = "The time for one request was over before its turn."
            if stopped:
                results.append(
                    AdapterResult.fail(f"{stopped} Nothing was sent to it.", error_code=NOT_SENT)
                )
                continue
            try:
                results.append(await command(mac))
            except Exception as exc:  # the lookup's: a command that fails is a result
                gone = controller_gone(exc)
                why = f"It could not be looked up ({exception_text(exc)}). Nothing was sent to it."
                results.append(
                    self._fail_from_exception(
                        exc, default_error_code=error_code, default_message=why
                    )
                )
        return results

    async def run_compatibility_probe(self) -> dict[str, Any]:
        """
        Probe key Omada endpoints for runtime compatibility validation.

        This is intended for live-controller validation during rollout.
        """
        site_id = await self._ensure_site_id()
        checks: dict[str, dict[str, Any]] = {}

        async def _probe(name: str, call: Any) -> None:
            try:
                await call
                checks[name] = {"ok": True}
            except Exception as exc:
                if isinstance(exc, OmadaPartialListError) and not exc.read_failed:
                    checks[name] = {"ok": True}  # answered: a part it does not serve is no fault
                    return
                checks[name] = {
                    "ok": False,
                    "error": exc.__class__.__name__,
                    "message": reply_text(exc),
                }

        await _probe("sites", self._client.get_sites())

        if site_id:
            await _probe("devices", self._client.get_devices(site_id))
            await _probe("networks", self._client.get_networks(site_id))
            await _probe("ssids", self._client.get_ssids(site_id))
            await _probe("clients", self._client.get_clients(site_id))
        else:
            checks["site_resolution"] = {
                "ok": False,
                "error": "NO_SITE",
                "message": "No site available",
            }

        passed = all(check.get("ok") for check in checks.values())
        return {
            "controller_id": self._client.controller_id,
            "controller_version": self._client.controller_version,
            "site_id": site_id,
            "passed": passed,
            "checks": checks,
        }

    async def health_check(self) -> dict[str, Any]:
        """Adapter-level health summary."""
        health = self._client.get_health()
        sites = await self.get_sites()
        devices_count = 0
        for site in sites:
            site_id = site.get("id")
            if not site_id:
                continue
            try:
                devices_count += len(await self._client.get_devices(site_id))
            except Exception:
                continue

        payload = {
            "adapter_id": "omada",
            "connected": self._connected,
            "controller_version": health.get("controller_version"),
            "controller_id": health.get("controller_id"),
            "uptime_seconds": 0,
            "sites_count": len(sites),
            "devices_count": devices_count,
            "request_count": health.get("request_count", 0),
            "error_count": health.get("error_count", 0),
            "error_rate": health.get("error_rate", 0.0),
            "avg_latency_ms": health.get("avg_latency_ms", 0.0),
            "cache_hit_rate": health.get("cache_hit_rate", 0.0),
            "rate_limit_remaining": health.get("rate_limit_remaining", 0),
            "last_successful_request": health.get("last_successful_request"),
        }
        logger.info("adapter.omada.health", extra=payload)
        return payload

    # =========================================================================
    # Running Config & Drift Detection
    # =========================================================================

    async def get_running_config(self, device_id: str) -> dict[str, Any]:
        """
        Read the actual running configuration from an Omada device.

        Detects device type (switch/AP/gateway) and gathers all relevant
        config sections into a normalized dict for reconciliation.

        Args:
            device_id: Device MAC address or external ID.

        Returns:
            dict with config sections keyed by category.
        """
        mac = normalize_mac(device_id)
        device_info = await self.get_device_info(mac)
        if not device_info:
            logger.warning("get_running_config: device %s not found", mac)
            return {}

        device_type = device_info.device_type
        config: dict[str, Any] = {
            "device": {
                "mac": mac,
                "name": device_info.name,
                "model": device_info.model,
                "firmware_version": device_info.firmware_version,
                "device_type": device_type,
            },
        }

        # The VLANs, and an access point's SSIDs, are read or the whole read fails: a copy
        # without them reads as a device that has none.
        if device_type == "switch":
            config.update(await self._get_switch_config(mac))
        elif device_type == "access_point":
            config.update(await self._get_ap_config(mac))
        elif device_type == "gateway":
            config.update(await self._get_gateway_config(mac))

        # Shared config sections (site-level)
        try:
            config["vlans"] = await self.get_vlans()
        except OmadaUnsupportedEndpointError:
            config["vlans"] = []

        try:
            config["port_profiles"] = await self.get_port_profiles()
        except Exception:
            config["port_profiles"] = []

        return await self.normalize_config(config)

    async def _get_switch_config(self, mac: str) -> dict[str, Any]:
        """Gather switch-specific config sections (enterprise-enriched)."""
        sections: dict[str, Any] = {}

        try:
            detail = await self.get_switch_detail(mac)
            sections["switch_detail"] = {
                k: v for k, v in detail.items() if k not in {"uptime", "cpu_usage", "memory_usage"}
            }
        except Exception:
            sections["switch_detail"] = {}

        try:
            sections["ports"] = await self.get_ports(mac)
        except Exception:
            sections["ports"] = []

        try:
            sections["stp_config"] = await self.get_switch_stp_config()
        except Exception:
            sections["stp_config"] = {}

        try:
            sections["lag_groups"] = await self.get_switch_lag_groups(mac)
        except Exception:
            sections["lag_groups"] = []

        # Enterprise enrichments
        try:
            sections["mac_table"] = await self.get_switch_mac_table(mac)
        except Exception:
            sections["mac_table"] = []

        try:
            sections["acl_rules"] = await self.get_switch_acl_rules(mac)
        except Exception:
            sections["acl_rules"] = []

        try:
            sections["igmp_config"] = await self.get_switch_igmp_config(mac)
        except Exception:
            sections["igmp_config"] = {}

        try:
            sections["dot1x_config"] = await self.get_dot1x_config()
        except Exception:
            sections["dot1x_config"] = {}

        try:
            sections["qos_config"] = await self.get_qos_config()
        except Exception:
            sections["qos_config"] = {}

        try:
            sections["dhcp_snooping"] = await self.get_dhcp_snooping_config()
        except Exception:
            sections["dhcp_snooping"] = {}

        return sections

    async def _get_ap_config(self, mac: str) -> dict[str, Any]:
        """Gather AP-specific config sections (enterprise-enriched)."""
        sections: dict[str, Any] = {}

        try:
            detail = await self.get_ap_detail(mac)
            sections["ap_detail"] = {
                k: v
                for k, v in detail.items()
                if k not in {"uptime", "cpu_usage", "memory_usage", "client_count"}
            }
        except Exception:
            sections["ap_detail"] = {}

        try:
            sections["ssids"] = await self.get_ssids()
        except OmadaPartialListError as exc:
            if exc.read_failed:
                raise  # a copy without its SSIDs reads as an access point that has none
            sections["ssids"] = exc.rows
        except OmadaUnsupportedEndpointError:
            sections["ssids"] = []

        # Enterprise enrichments
        try:
            sections["rogue_aps"] = await self.get_rogue_aps()
        except Exception:
            sections["rogue_aps"] = []

        try:
            sections["channel_utilization"] = await self.get_channel_utilization()
        except Exception:
            sections["channel_utilization"] = []

        try:
            sections["site_radio_settings"] = await self.get_site_radio_settings()
        except Exception:
            sections["site_radio_settings"] = {}

        try:
            sections["hotspot_config"] = await self.get_hotspot_config()
        except Exception:
            sections["hotspot_config"] = {}

        try:
            sections["captive_portal"] = await self.get_captive_portal_config()
        except Exception:
            sections["captive_portal"] = {}

        return sections

    async def _get_gateway_config(self, mac: str) -> dict[str, Any]:
        """Gather gateway-specific config sections (enterprise-enriched)."""
        sections: dict[str, Any] = {}

        try:
            detail = await self.get_gateway_detail(mac)
            sections["gateway_detail"] = {
                k: v for k, v in detail.items() if k not in {"uptime", "cpu_usage", "memory_usage"}
            }
        except Exception:
            sections["gateway_detail"] = {}

        try:
            sections["firewall_rules"] = await self.get_firewall_rules()
        except Exception:
            sections["firewall_rules"] = []

        try:
            sections["dhcp_config"] = await self.get_dhcp_config()
        except Exception:
            sections["dhcp_config"] = {}

        try:
            sections["wan_status"] = await self.get_wan_status()
        except Exception:
            sections["wan_status"] = {}

        # Enterprise enrichments
        try:
            sections["static_routes"] = await self.get_static_routes()
        except Exception:
            sections["static_routes"] = []

        try:
            sections["ip_groups"] = await self.get_ip_groups()
        except Exception:
            sections["ip_groups"] = []

        try:
            sections["ip_mac_bindings"] = await self.get_ip_mac_bindings()
        except Exception:
            sections["ip_mac_bindings"] = []

        try:
            sections["url_filter"] = await self.get_url_filter()
        except Exception:
            sections["url_filter"] = {}

        try:
            sections["ddns_config"] = await self.get_ddns_config()
        except Exception:
            sections["ddns_config"] = {}

        try:
            sections["wan_failover"] = await self.get_wan_failover_config()
        except Exception:
            sections["wan_failover"] = {}

        try:
            sections["wan_load_balance"] = await self.get_wan_load_balance_config()
        except Exception:
            sections["wan_load_balance"] = {}

        try:
            sections["site_settings"] = await self.get_site_settings()
        except Exception:
            sections["site_settings"] = {}

        return sections

    async def normalize_config(self, config: dict[str, Any]) -> dict[str, Any]:
        """
        Normalize an Omada config dict for drift comparison.

        Strips volatile/ephemeral fields (uptime, counters, traffic stats,
        CPU/memory, PoE power draw) so that only meaningful config state
        is compared.
        """
        # Top-level volatile keys to strip everywhere
        volatile_keys = {
            "uptime",
            "uptimeLong",
            "uptime_seconds",
            "last_seen",
            "lastSeen",
            "timestamp",
            "boot_time",
            "sys_time",
            "sysTime",
            "cpuUtil",
            "cpu_usage",
            "cpu_utilization",
            "memUtil",
            "memory_usage",
            "mem_utilization",
            "clientNum",
            "client_count",
            "clients",
            "rx_bytes",
            "tx_bytes",
            "rx_packets",
            "tx_packets",
            "rx_rate",
            "tx_rate",
            "rx_errors",
            "tx_errors",
            "tx_dropped",
            "rx_dropped",
            "latency",
            "avg_latency_ms",
            "request_count",
            "error_count",
            "poe_power",
            "poe_power_watts",
            "power_consumption",
            "led_setting",  # cosmetic, not config
        }

        def _strip(obj: Any) -> Any:
            if isinstance(obj, dict):
                return {k: _strip(v) for k, v in obj.items() if k not in volatile_keys}
            if isinstance(obj, list):
                return [_strip(item) for item in obj]
            return obj

        return _strip(config)

    # =========================================================================
    # Enterprise: Firmware Management
    # =========================================================================

    async def get_firmware_overview(self) -> dict[str, Any]:
        """Get fleet-wide firmware compliance overview.

        Returns a summary with per-device firmware status including
        which devices need upgrades and overall compliance percentage.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return NormalizedFirmwareOverview().model_dump()

        # A failed read raises: an empty answer read as none there (E1446).
        devices = await self.discover_devices()
        statuses: list[dict[str, Any]] = []
        up_to_date = 0
        needs_upgrade = 0
        upgrading = 0
        unknown = 0

        for device in devices:
            mac = device.mac_address
            fw_status = NormalizedFirmwareStatus(
                mac=mac,
                device_name=device.name,
                device_type=device.device_type,
                model=device.model,
                current_version=device.firmware_version,
            )

            raw = device.raw_data or {}
            if raw.get("needUpgrade"):
                fw_status.needs_upgrade = True
                fw_status.latest_version = raw.get("fwDownload") or raw.get("latestFirmwareVersion")
                needs_upgrade += 1
            elif raw.get("status") == 5:  # Omada "upgrading" status
                fw_status.is_upgrading = True
                upgrading += 1
            elif device.firmware_version:
                up_to_date += 1
            else:
                unknown += 1

            # Try to get detailed firmware info
            try:
                fw_info = await self.get_firmware_info(mac)
                if fw_info:
                    fw_status.latest_version = fw_info.get("latestVersion") or fw_info.get(
                        "latestFirmwareVersion"
                    )
                    fw_status.release_notes = fw_info.get("releaseNotes") or fw_info.get(
                        "releaseLog"
                    )
                    fw_status.release_date = fw_info.get("releaseDate")
                    fw_status.download_url = fw_info.get("downloadUrl") or fw_info.get("fwUrl")
                    fw_status.file_size = fw_info.get("fileSize") or fw_info.get("fwSize")
                    if (
                        fw_status.latest_version
                        and fw_status.latest_version != fw_status.current_version
                    ):
                        if not fw_status.needs_upgrade:
                            fw_status.needs_upgrade = True
                            needs_upgrade += 1
                            up_to_date = max(0, up_to_date - 1)
            except Exception:
                pass

            statuses.append(fw_status.model_dump())

        total = len(devices)
        compliance = (up_to_date / total * 100) if total > 0 else 100.0

        return NormalizedFirmwareOverview(
            total_devices=total,
            up_to_date=up_to_date,
            needs_upgrade=needs_upgrade,
            upgrading=upgrading,
            unknown=unknown,
            compliance_percent=round(compliance, 1),
            devices=statuses,
        ).model_dump()

    async def batch_firmware_check(self) -> list[dict[str, Any]]:
        """Check firmware updates for all devices in one call."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        return await self._client.batch_firmware_check(site_id)

    async def get_firmware_upgrade_log(self) -> list[dict[str, Any]]:
        """Get firmware upgrade history. A failed read raises: as an empty list a controller
        that refuses it (no lab version serves it) read as one without any upgrade (E1399)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        return await self._client.get_firmware_upgrade_log(site_id)

    # =========================================================================
    # Enterprise: DHCP Reservations
    # =========================================================================

    async def get_dhcp_reservations(self, network_id: str) -> list[dict[str, Any]]:
        """Get DHCP static reservations for a network/VLAN."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_dhcp_reservations(site_id, network_id)
            return [
                NormalizedDHCPReservation(
                    id=r.get("id"),
                    mac_address=r.get("mac") or r.get("clientMac"),
                    ip_address=r.get("ip") or r.get("fixedIp"),
                    hostname=r.get("hostname") or r.get("clientName"),
                    description=r.get("description"),
                    # 6.3 names it ``status``: a turned-off reservation read as on.
                    enabled=r.get("status", r.get("enable", True)),
                    network_id=r.get("netId") or network_id,
                ).model_dump()
                for r in rows
            ]
        except Exception as e:
            logger.error("Failed to get DHCP reservations: %s", e)
            return []

    async def create_dhcp_reservation(
        self, network_id: str, config: dict[str, Any]
    ) -> AdapterResult:
        """Create a DHCP static reservation."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_dhcp_reservation(site_id, network_id, config)
            return AdapterResult.ok(data, message="DHCP reservation created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="DHCP_RESERVATION_FAILED")

    async def delete_dhcp_reservation(self, network_id: str, reservation_id: str) -> AdapterResult:
        """Delete a DHCP static reservation."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_dhcp_reservation(site_id, network_id, reservation_id)
            return AdapterResult.ok(None, message="DHCP reservation deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="DHCP_RESERVATION_DELETE_FAILED")

    # =========================================================================
    # Enterprise: IP Groups
    # =========================================================================

    async def get_ip_groups(self) -> list[dict[str, Any]]:
        """Get IP groups for firewall/ACL rules."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_ip_groups(site_id)
            return [
                NormalizedIPGroup(
                    id=r.get("id") or r.get("groupId"),
                    name=r.get("name"),
                    type=_ip_group_type(r.get("type")),
                    ip_list=[_ip_group_entry(e) for e in r.get("ipList") or []],
                    subnet=r.get("subnet"),
                ).model_dump()
                for r in rows
            ]
        except Exception as e:
            logger.error("Failed to get IP groups: %s", e)
            return []

    async def create_ip_group(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_ip_group(site_id, config)
            return AdapterResult.ok(data, message="IP group created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="IP_GROUP_CREATE_FAILED")

    async def update_ip_group(self, group_id: str, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_ip_group(site_id, group_id, config)
            return AdapterResult.ok(data, message="IP group updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="IP_GROUP_UPDATE_FAILED")

    async def delete_ip_group(self, group_id: str) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_ip_group(site_id, group_id)
            return AdapterResult.ok(None, message="IP group deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="IP_GROUP_DELETE_FAILED")

    # =========================================================================
    # Enterprise: URL Filtering
    # =========================================================================

    async def get_url_filter(self) -> dict[str, Any]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_url_filter(site_id)
        except Exception as e:
            logger.error("Failed to get URL filter: %s", e)
            return {}

    async def update_url_filter(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_url_filter(site_id, config)
            return AdapterResult.ok(data, message="URL filter updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="URL_FILTER_FAILED")

    # =========================================================================
    # Enterprise: Firewall Rules (full CRUD)
    # =========================================================================

    async def create_firewall_rule(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_firewall_rule(site_id, config)
            return AdapterResult.ok(data, message="Firewall rule created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="FIREWALL_RULE_CREATE_FAILED")

    async def update_firewall_rule(self, rule_id: str, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_firewall_rule(site_id, rule_id, config)
            return AdapterResult.ok(data, message="Firewall rule updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="FIREWALL_RULE_UPDATE_FAILED")

    async def delete_firewall_rule(self, rule_id: str) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_firewall_rule(site_id, rule_id)
            return AdapterResult.ok(None, message="Firewall rule deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="FIREWALL_RULE_DELETE_FAILED")

    # =========================================================================
    # Enterprise: Static Routes
    # =========================================================================

    async def get_static_routes(self) -> list[dict[str, Any]]:
        """The site's static routes. A read that failed was answered as "none" (E863)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_static_routes(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve static routes: {e}"
            ) from e
        return [_static_route(r) for r in rows]

    async def create_static_route(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_static_route(site_id, config)
            return AdapterResult.ok(data, message="Static route created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="ROUTE_CREATE_FAILED")

    async def update_static_route(self, route_id: str, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_static_route(site_id, route_id, config)
            return AdapterResult.ok(data, message="Static route updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="ROUTE_UPDATE_FAILED")

    async def delete_static_route(self, route_id: str) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_static_route(site_id, route_id)
            return AdapterResult.ok(None, message="Static route deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="ROUTE_DELETE_FAILED")

    # =========================================================================
    # Enterprise: IP-MAC Binding
    # =========================================================================

    async def get_ip_mac_bindings(self) -> list[dict[str, Any]]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_ip_mac_bindings(site_id)
            return [
                NormalizedIPMACBinding(
                    id=r.get("id"),
                    mac_address=r.get("mac"),
                    ip_address=r.get("ip"),
                    hostname=r.get("hostname") or r.get("name"),
                    enabled=r.get("enable", True),
                ).model_dump()
                for r in rows
            ]
        except Exception as e:
            logger.error("Failed to get IP-MAC bindings: %s", e)
            return []

    async def create_ip_mac_binding(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_ip_mac_binding(site_id, config)
            return AdapterResult.ok(data, message="IP-MAC binding created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="BINDING_CREATE_FAILED")

    async def delete_ip_mac_binding(self, binding_id: str) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_ip_mac_binding(site_id, binding_id)
            return AdapterResult.ok(None, message="IP-MAC binding deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="BINDING_DELETE_FAILED")

    # =========================================================================
    # Enterprise: DDNS
    # =========================================================================

    async def get_ddns_config(self) -> dict[str, Any]:
        """The dynamic DNS accounts of the active site, without their logins."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return {"accounts": _without_logins(await self._client.get_ddns_accounts(site_id))}
        except Exception as e:
            logger.error("Failed to get DDNS config: %s", e)
            return {}

    async def update_ddns_config(self, config: dict[str, Any]) -> AdapterResult:
        """Refused, see ``_NO_DDNS_WRITE``: they went to a path that no controller has, and
        the lab one takes none without a gateway, so that no write could be tried (E1616)."""
        return AdapterResult.fail(
            _NO_DDNS_WRITE, error_code="NOT_SUPPORTED", message=_NO_DDNS_WRITE
        )

    # =========================================================================
    # Enterprise: WAN Failover / Load Balancing
    # =========================================================================

    async def _get_wan_load_balance(self) -> dict[str, Any]:
        """``wanLoadBalance`` of the WAN settings; a site with one WAN port has none."""
        return (await self.get_wan_status()).get("wanLoadBalance") or {}

    async def get_wan_failover_config(self) -> dict[str, Any]:
        shared = await self._get_wan_load_balance()
        return {key: shared[key] for key in _WAN_BACKUP if key in shared}

    async def update_wan_failover_config(self, config: dict[str, Any]) -> AdapterResult:
        """Refused, see ``_NO_WAN_WRITE``."""
        return AdapterResult.fail(_NO_WAN_WRITE, error_code="NOT_SUPPORTED", message=_NO_WAN_WRITE)

    async def get_wan_load_balance_config(self) -> dict[str, Any]:
        shared = await self._get_wan_load_balance()
        return {key: item for key, item in shared.items() if key not in _WAN_BACKUP}

    async def update_wan_load_balance_config(self, config: dict[str, Any]) -> AdapterResult:
        """Refused, see ``_NO_WAN_WRITE``."""
        return AdapterResult.fail(_NO_WAN_WRITE, error_code="NOT_SUPPORTED", message=_NO_WAN_WRITE)

    async def get_switch_clients(self, device_mac: str) -> list[dict[str, Any]]:
        """Get clients connected to a specific switch.

        Tries Omada switch-specific client endpoint first, then falls back
        to filtering the full client list by switchMac OR by apMac matching
        APs that are downlinks of this switch (wireless clients served by
        APs plugged into this switch).

        Raises when nobody was found and one of the two lists that name them, the clients
        and the MAC table, could not be read: an empty list says that nobody is connected
        (E856).
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError("The controller lists no site to read the switch's clients of")
        mac = normalize_mac(device_mac)
        # Try switch-specific client endpoints
        for path in [
            f"/sites/{site_id}/switches/{mac}/clients",
            f"/sites/{site_id}/stat/switches/{mac}/clients",
        ]:
            try:
                rows = await self._client._paginated_request(
                    "GET", path, page_size=500, cache_ttl=15
                )
                if rows:
                    logger.info("Switch clients via %s: %d", path.split("/")[-1], len(rows))
                    return [self._normalize_client(c).model_dump() for c in rows]
            except Exception:
                pass
            try:
                data = await self._client._request("GET", path, cache_ttl=15)
                rows = (
                    data.get("data", [])
                    if isinstance(data, dict)
                    else data
                    if isinstance(data, list)
                    else []
                )
                if rows:
                    return [self._normalize_client(c).model_dump() for c in rows]
            except Exception:
                pass

        # Fallback: get all clients and match by switchMac, MAC table, or AP downlinks
        try:
            # Build set of AP MACs that are downlinks of this switch
            downlink_ap_macs: set[str] = set()
            try:
                detail = await self._client.get_switch(site_id, mac)
                for dl in (
                    detail.get("downlink")
                    or detail.get("downlinks")
                    or detail.get("downlinkList")
                    or []
                ):
                    dl_mac = dl.get("mac", "")
                    if dl_mac:
                        downlink_ap_macs.add(normalize_mac(dl_mac))
                logger.info("Switch %s has %d downlink device MACs", mac, len(downlink_ap_macs))
            except Exception:
                logger.debug("Could not fetch switch detail for downlink AP discovery")

            unread: Exception | None = None
            try:
                all_clients = await self.get_clients(site_id)
            except AdapterError as e:  # the MAC table below still names what is there
                logger.warning("Clients of switch %s not listed: %s", mac, e)
                unread, all_clients = e, []
            norm_switch = normalize_mac(mac)

            # Build a MAC→client lookup for cross-referencing
            client_by_mac: dict[str, dict[str, Any]] = {}
            for c in all_clients:
                c_mac = normalize_mac(c.get("mac_address") or "")
                if c_mac:
                    client_by_mac[c_mac] = c

            matched_macs: set[str] = set()
            matched: list[dict[str, Any]] = []

            # Match by switchMac (wired clients directly on this switch)
            for c in all_clients:
                c_switch = normalize_mac(c.get("switch_mac") or "")
                if c_switch == norm_switch:
                    c_mac = normalize_mac(c.get("mac_address") or "")
                    if c_mac not in matched_macs:
                        matched_macs.add(c_mac)
                        matched.append(c)
                    continue
                # Match by apMac (wireless clients on APs plugged into this switch)
                if downlink_ap_macs:
                    c_ap = normalize_mac(c.get("ap_mac") or "")
                    if c_ap in downlink_ap_macs:
                        c_mac = normalize_mac(c.get("mac_address") or "")
                        if c_mac not in matched_macs:
                            matched_macs.add(c_mac)
                            matched.append(c)

            # Cross-reference with MAC table to catch wired clients missing switchMac
            # (Omada often doesn't populate switchMac in the client list for wired devices)
            if len(matched) == 0 or not any(c.get("connection_type") == "wired" for c in matched):
                try:
                    mac_table = await self._client.get_switch_mac_table(site_id, mac)
                    for entry in mac_table or []:
                        entry_mac = normalize_mac(entry.get("mac", ""))
                        if entry_mac and entry_mac not in matched_macs:
                            # Check if we know this MAC from the client list
                            if entry_mac in client_by_mac:
                                client = dict(client_by_mac[entry_mac])
                                client["switch_mac"] = norm_switch
                                client["switch_port"] = entry.get("port")
                                client["connection_type"] = "wired"
                                if entry.get("vlanId") or entry.get("vid"):
                                    client["vlan_id"] = entry.get("vlanId") or entry.get("vid")
                                matched_macs.add(entry_mac)
                                matched.append(client)
                            else:
                                # MAC table entry with no matching client — create minimal entry
                                matched_macs.add(entry_mac)
                                matched.append(
                                    {
                                        "mac_address": entry_mac,
                                        "name": None,
                                        "hostname": None,
                                        "ip_address": None,
                                        "connection_type": "wired",
                                        "switch_mac": norm_switch,
                                        "switch_port": entry.get("port"),
                                        "vlan_id": entry.get("vlanId") or entry.get("vid"),
                                    }
                                )
                except OmadaUnsupportedEndpointError:
                    logger.debug("MAC table cross-reference unavailable for %s", mac)
                except Exception as e:  # the wired clients may be in it alone
                    logger.warning("MAC table of %s not read for its clients: %s", mac, e)
                    unread = unread or e

            if unread is not None and not matched:
                raise unread

            logger.info(
                "Switch %s client fallback: %d matched (switchMac=%d, mac_table=%d, ap_downstream=%d)",
                mac,
                len(matched),
                sum(1 for c in matched if normalize_mac(c.get("switch_mac") or "") == norm_switch),
                sum(
                    1
                    for c in matched
                    if c.get("mac_address")
                    and normalize_mac(c["mac_address"]) in matched_macs
                    and normalize_mac(c.get("ap_mac") or "") not in downlink_ap_macs
                    and normalize_mac(c.get("switch_mac") or "") != norm_switch
                ),
                sum(1 for c in matched if normalize_mac(c.get("ap_mac") or "") in downlink_ap_macs),
            )
            return matched
        except Exception as e:
            logger.error("Failed to get switch clients fallback: %s", e)
            raise

    # =========================================================================
    # Enterprise: Switch Advanced (MAC Table, IGMP, ACL, QoS, 802.1x)
    # =========================================================================

    async def get_switch_mac_table(self, device_mac: str) -> list[dict[str, Any]]:
        """Get MAC address table from a switch.

        Tries the Omada macTable API first.  If the firmware doesn't support
        it, builds a synthetic table from connected clients (both wired
        clients on this switch and wireless clients on downstream APs). Raises when
        the clients name none either: that was an empty table. NotImplementedError says
        that this firmware has no MAC table (E1523), any other error that the read failed
        (E863). The client list alone does not tell: Omada often leaves out on which switch
        a wired client is.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError("The controller lists no site to read the MAC table of")
        mac = normalize_mac(device_mac)
        logger.info("Fetching MAC table for %s (site=%s)", mac, site_id)

        # Try real macTable API first
        failure: Exception | None = None
        try:
            rows = await self._client.get_switch_mac_table(site_id, mac)
            logger.info("MAC table returned %d rows for %s", len(rows) if rows else 0, mac)
            if rows:
                return [
                    NormalizedMACTableEntry(
                        mac_address=r.get("mac", ""),
                        vlan_id=r.get("vlanId") or r.get("vid"),
                        port=r.get("port"),
                        type=r.get("type", "dynamic"),
                    ).model_dump()
                    for r in rows
                ]
        except OmadaUnsupportedEndpointError as e:
            logger.debug("macTable API unavailable for %s: %s", mac, e)
            failure = NotImplementedError(
                f"This Omada controller's firmware does not serve the MAC table of a switch: {e}"
            )
        except Exception as e:
            logger.warning("MAC table of %s not read: %s", mac, e)
            failure = e

        # Fallback: build synthetic MAC table from connected clients
        clients = await self.get_switch_clients(device_mac)
        entries = []
        for c in clients:
            c_mac = c.get("mac_address") or ""
            if not c_mac:
                continue
            entries.append(
                NormalizedMACTableEntry(
                    mac_address=c_mac,
                    vlan_id=c.get("vlan_id"),
                    port=c.get("switch_port"),
                    type="dynamic",
                ).model_dump()
            )
        logger.info("Synthetic MAC table for %s: %d entries from clients", mac, len(entries))
        if failure is not None and not entries:
            raise failure
        return entries

    async def get_switch_igmp_config(self, device_mac: str) -> dict[str, Any]:
        """Get IGMP snooping config for a switch."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_switch_igmp_config(site_id, normalize_mac(device_mac))
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve IGMP snooping: {e}"
            ) from e

    async def update_switch_igmp_config(
        self, device_mac: str, config: dict[str, Any]
    ) -> AdapterResult:
        """Update IGMP snooping config for a switch."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.update_switch_igmp_config(
                site_id, normalize_mac(device_mac), config
            )
            return AdapterResult.ok(data, message="IGMP config updated")
        except Exception as e:
            return self._setting_not_written(
                e, "IGMP snooping settings", default_error_code="IGMP_FAILED"
            )

    async def get_switch_acl_rules(self, device_mac: str) -> list[dict[str, Any]]:
        """Get ACL rules for a switch."""
        site_id = await self._ensure_site_id()
        if not site_id:
            raise OmadaApiError("The controller lists no site to read the ACL rules of a switch of")
        try:
            rows = await self._client.get_switch_acl_rules(site_id, normalize_mac(device_mac))
            return [
                NormalizedACLRule(
                    id=r.get("id"),
                    name=r.get("name"),
                    enabled=r.get("enable", True),
                    index=r.get("index"),
                    action=r.get("action"),
                    protocol=r.get("protocol"),
                    src_ip=r.get("srcIp"),
                    src_mask=r.get("srcMask"),
                    dst_ip=r.get("dstIp"),
                    dst_mask=r.get("dstMask"),
                    src_port=r.get("srcPort"),
                    dst_port=r.get("dstPort"),
                    direction=r.get("direction"),
                ).model_dump()
                for r in rows
            ]
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: it said that the switch has no rules (E1523).
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve switch ACL rules: {e}"
            ) from e

    async def create_switch_acl_rule(
        self, device_mac: str, config: dict[str, Any]
    ) -> AdapterResult:
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.create_switch_acl_rule(
                site_id, normalize_mac(device_mac), config
            )
            return AdapterResult.ok(data, message="ACL rule created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="ACL_CREATE_FAILED")

    async def update_switch_acl_rule(
        self, device_mac: str, rule_id: str, config: dict[str, Any]
    ) -> AdapterResult:
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.update_switch_acl_rule(
                site_id, normalize_mac(device_mac), rule_id, config
            )
            return AdapterResult.ok(data, message="ACL rule updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="ACL_UPDATE_FAILED")

    async def delete_switch_acl_rule(self, device_mac: str, rule_id: str) -> AdapterResult:
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            await self._client.delete_switch_acl_rule(site_id, normalize_mac(device_mac), rule_id)
            return AdapterResult.ok(None, message="ACL rule deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="ACL_DELETE_FAILED")

    async def get_dot1x_config(self) -> dict[str, Any]:
        """Get 802.1x / RADIUS authentication config."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_dot1x_config(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve 802.1X settings: {e}"
            ) from e

    async def update_dot1x_config(self, config: dict[str, Any]) -> AdapterResult:
        """Change the site's 802.1X settings.

        The controller takes them whole, so the change goes onto today's settings, read
        fresh. A field that is neither in those settings nor in the controller's own 802.1X
        form is refused before anything is sent (the RADIUS push's own field names are not
        Omada's). The settings are read back after the write: with 802.1X off, 6.3 answers
        "Success." to a change and keeps nothing (lab 6.3.0.111, 2026-12-15), so a value
        not kept is a failure, never a change made.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            stored = await self._client.get_dot1x_config(site_id, fresh=True)
            if not isinstance(stored, dict) or not stored:
                unread = "The controller's 802.1X settings could not be read; nothing was sent"
                return AdapterResult.fail(unread, error_code="DOT1X_FAILED", message=unread)
            current = {k: v for k, v in stored.items() if k not in ("id", "site")}
            unknown = sorted(set(config) - set(current) - _DOT1X_FORM_FIELDS)
            if unknown:
                refused = (
                    "Not settings of this controller's 802.1X: "
                    f"{', '.join(unknown)}; nothing was sent"
                )
                return AdapterResult.fail(
                    refused, error_code="DOT1X_UNKNOWN_FIELDS", message=refused
                )
            data = await self._client.update_dot1x_config(site_id, self._merged(current, config))
            after = await self._client.get_dot1x_config(site_id, fresh=True)
            unkept = sorted(k for k, v in config.items() if after.get(k) != v)
            if unkept:
                hint = (
                    " (6.3 keeps 802.1X settings only while 802.1X is on)"
                    if not after.get("enable")
                    else ""
                )
                lost = (
                    "The controller answered the 802.1X write but did not keep: "
                    f"{', '.join(unkept)}{hint}"
                )
                return AdapterResult.fail(lost, error_code="DOT1X_NOT_KEPT", message=lost)
            return AdapterResult.ok(data, message="802.1x config updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="DOT1X_FAILED")

    async def get_qos_config(self) -> dict[str, Any]:
        """Get site-level QoS configuration."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_qos_config(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve QoS settings: {e}"
            ) from e

    async def update_qos_config(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_qos_config(site_id, config)
            return AdapterResult.ok(data, message="QoS config updated")
        except Exception as e:
            return self._setting_not_written(e, "QoS settings", default_error_code="QOS_FAILED")

    async def get_dhcp_snooping_config(self) -> dict[str, Any]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_dhcp_snooping_config(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve DHCP snooping settings: {e}"
            ) from e

    async def update_dhcp_snooping_config(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_dhcp_snooping_config(site_id, config)
            return AdapterResult.ok(data, message="DHCP snooping config updated")
        except Exception as e:
            return self._setting_not_written(
                e, "DHCP snooping settings", default_error_code="DHCP_SNOOPING_FAILED"
            )

    # =========================================================================
    # Enterprise: AP Advanced (Rogue APs, Channel Util, Site Radios)
    # =========================================================================

    async def get_rogue_aps(self) -> list[dict[str, Any]]:
        """Get detected rogue / neighboring APs."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_rogue_aps(site_id)
            return [
                NormalizedRogueAP(
                    mac_address=r.get("mac") or r.get("bssid"),
                    ssid=r.get("ssid"),
                    channel=r.get("channel"),
                    band=r.get("band") or r.get("radioType"),
                    signal=r.get("signal") or r.get("rssi"),
                    security=r.get("security") or r.get("encryption"),
                    first_seen=r.get("firstSeen"),
                    last_seen=r.get("lastSeen"),
                    detecting_ap_mac=r.get("apMac") or r.get("radioMac"),
                    detecting_ap_name=r.get("apName") or r.get("radioName"),
                    classification=r.get("classification", "unknown"),
                ).model_dump()
                for r in rows
            ]
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve rogue APs: {e}"
            ) from e

    async def get_channel_utilization(self) -> list[dict[str, Any]]:
        """Get RF channel utilization stats across all APs for optimization."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_channel_utilization(site_id)
            return [
                NormalizedChannelUtil(
                    ap_mac=r.get("mac") or r.get("apMac", ""),
                    ap_name=r.get("name") or r.get("apName"),
                    band=r.get("band") or r.get("radioType"),
                    channel=r.get("channel"),
                    channel_width=r.get("channelWidth"),
                    utilization_percent=r.get("utilization"),
                    interference_percent=r.get("interference"),
                    noise_floor_dbm=r.get("noiseFloor"),
                    client_count=r.get("clientNum"),
                    tx_utilization=r.get("txUtil"),
                    rx_utilization=r.get("rxUtil"),
                    timestamp=r.get("timestamp"),
                ).model_dump()
                for r in rows
            ]
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve channel utilization: {e}"
            ) from e

    async def get_site_radio_settings(self) -> dict[str, Any]:
        """Get site-level radio settings (global channel plan, tx power, etc.)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_site_radio_settings(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve site radio settings: {e}"
            ) from e

    async def update_site_radio_settings(self, band: str, config: dict[str, Any]) -> AdapterResult:
        """Update site-level radio settings for a specific band (2g, 5g, 6g)."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_site_radio_settings(site_id, band, config)
            return AdapterResult.ok(data, message=f"Site radio {band} settings updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="SITE_RADIO_FAILED")

    # =========================================================================
    # Enterprise: Hotspot / Captive Portal
    # =========================================================================

    async def get_hotspot_config(self) -> dict[str, Any]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_hotspot_config(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve hotspot settings: {e}"
            ) from e

    async def update_hotspot_config(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_hotspot_config(site_id, config)
            return AdapterResult.ok(data, message="Hotspot config updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="HOTSPOT_FAILED")

    async def get_captive_portal_config(self) -> dict[str, Any]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_captive_portal_config(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve captive portal settings: {e}"
            ) from e

    async def update_captive_portal_config(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_captive_portal_config(site_id, config)
            return AdapterResult.ok(data, message="Captive portal config updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="PORTAL_FAILED")

    async def get_vouchers(self) -> list[dict[str, Any]]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            return await self._client.get_vouchers(site_id)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve hotspot vouchers: {e}"
            ) from e

    async def create_vouchers(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_vouchers(site_id, config)
            return AdapterResult.ok(data, message="Vouchers created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="VOUCHER_CREATE_FAILED")

    async def delete_voucher(self, voucher_id: str) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_voucher(site_id, voucher_id)
            return AdapterResult.ok(None, message="Voucher deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="VOUCHER_DELETE_FAILED")

    # =========================================================================
    # Enterprise: Events / Alerts
    # =========================================================================

    async def get_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get recent events from the controller."""
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        try:
            rows = await self._client.get_events(site_id, limit=limit)
            return [
                NormalizedEvent(
                    id=r.get("id"),
                    timestamp=r.get("timestamp") or r.get("time"),
                    level=r.get("level") or r.get("type"),
                    category=r.get("category") or r.get("module"),
                    message=r.get("msg") or r.get("message"),
                    device_mac=r.get("deviceMac"),
                    device_name=r.get("deviceName"),
                    client_mac=r.get("clientMac"),
                ).model_dump()
                for r in rows
            ]
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve events: {e}"
            ) from e

    async def get_alerts(
        self, limit: int = 100, *, strict: bool = False, counted: list[int] | None = None
    ) -> list[dict[str, Any]]:
        """Get active alerts from the controller. ``strict``: a site that cannot be
        resolved is an error, not an empty log (the alert monitor: an empty log
        announced the alerts it held and forgot the ones it knew, which came back
        announced again; piece OM). ``counted`` gets the controller's own
        number of alerts."""
        site_id = await self._ensure_site_id()
        if not site_id:
            if strict:
                raise AdapterConnectionError(
                    "The controller's site could not be resolved: its alert log was not read.",
                    adapter_id="omada",
                )
            return []
        try:
            rows = await self._client.get_alerts(site_id, limit=limit, counted=counted)
            return [
                NormalizedEvent(
                    id=r.get("id"),
                    timestamp=r.get("timestamp") or r.get("time"),
                    level=r.get("level") or "warning",
                    category=r.get("category") or r.get("module"),
                    message=r.get("msg") or r.get("message"),
                    device_mac=r.get("deviceMac"),
                    device_name=r.get("deviceName"),
                    client_mac=r.get("clientMac"),
                ).model_dump()
                for r in rows
            ]
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve alerts: {e}"
            ) from e

    # =========================================================================
    # Enterprise: 802.1X Auth Events
    # =========================================================================

    async def get_dot1x_auth_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """
        Pull 802.1X authentication events from the controller.

        Filters the generic event stream for authentication-related
        events and normalises them into the format expected by the
        RADIUS service: {client_mac, auth_result, username, timestamp, ...}.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return []

        # Omada auth-related event categories / keywords
        _AUTH_KEYWORDS = {"802.1x", "dot1x", "radius", "eap-", "eapol", "authentication"}

        try:
            raw_events = await self._client.get_events(site_id, limit=limit * 3)
        except OmadaUnsupportedEndpointError as e:
            # Not an empty answer: this firmware has no such read (501). Any other
            # failure is the controller's (502), not "nothing configured".
            raise NotImplementedError(
                f"This Omada controller's firmware does not serve events: {e}"
            ) from e

        auth_events: list[dict[str, Any]] = []
        for ev in raw_events:
            msg = (ev.get("msg") or ev.get("message") or "").lower()
            category = (ev.get("category") or ev.get("module") or "").lower()
            (ev.get("level") or ev.get("type") or "").lower()

            # Check if this event is auth-related
            is_auth = any(kw in msg or kw in category for kw in _AUTH_KEYWORDS)
            if not is_auth:
                continue

            # Determine auth result from message content
            if any(w in msg for w in ("success", "authenticated", "accepted")):
                auth_result = "success"
            elif any(w in msg for w in ("reject", "denied", "failed", "timeout")):
                auth_result = "reject"
            else:
                auth_result = "unknown"

            client_mac = ev.get("clientMac")
            if not client_mac:
                continue

            auth_events.append(
                {
                    "client_mac": normalize_mac(client_mac),
                    "auth_result": auth_result,
                    "username": ev.get("userName") or ev.get("username"),
                    "reject_reason": msg if auth_result == "reject" else None,
                    "device_id": None,
                    "timestamp": ev.get("timestamp") or ev.get("time"),
                }
            )

            if len(auth_events) >= limit:
                break

        return auth_events

    # =========================================================================
    # Enterprise: SSID Config (Roaming / Band Steering)
    # =========================================================================

    async def update_ssid_config(
        self,
        ssid_id: str,
        config: dict[str, Any],
    ) -> AdapterResult:
        """
        Update SSID-level config for roaming/band steering.

        Maps FreeSDN roaming fields to Omada's SSID update payload:
        - fast_roaming -> enable11r (802.11r)
        - roaming_protocol -> enable11k, enable11v, enable11r
        - minimum_rssi -> minRssi / rssiThreshold
        """
        omada_payload: dict[str, Any] = {}

        # Map roaming protocol to Omada flags
        roaming_protocol = config.get("roaming_protocol")
        if roaming_protocol:
            proto_lower = roaming_protocol.lower().replace(" ", "")
            omada_payload["enable11r"] = "11r" in proto_lower
            omada_payload["enable11k"] = "11k" in proto_lower
            omada_payload["enable11v"] = "11v" in proto_lower

        # Fast roaming flag (overrides enable11r if set)
        if "fast_roaming" in config:
            omada_payload["enable11r"] = bool(config["fast_roaming"])

        # Minimum RSSI for band steering
        if "minimum_rssi" in config and config["minimum_rssi"] is not None:
            omada_payload["rssiThreshold"] = config["minimum_rssi"]
            omada_payload["bandSteeringEnabled"] = True

        if not omada_payload:
            return AdapterResult.ok(None, message="No SSID config changes to apply")

        # Delegate to the existing update_ssid method
        return await self.update_ssid(ssid_id, omada_payload)

    # =========================================================================
    # Enterprise: PoE Schedules
    # =========================================================================

    async def get_poe_schedules(self) -> list[dict[str, Any]]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        # A failed read raises: as an empty list the page said "no PoE schedules" (E1399).
        rows = await self._client.get_poe_schedules(site_id)
        return [self._normalize_poe_schedule(r).model_dump() for r in rows]

    #: 6.3's ``poeScheduleType`` (web UI form, lab 6.3.0.111, 2026-12-15): 0 PoE is
    #: supplied in a time range, 1 the PoE ports are restarted at a time.
    _OMADA_POE_SCHEDULE_ACTION = {0: "supply", 1: "reboot"}

    @staticmethod
    def _normalize_poe_schedule(r: dict[str, Any]) -> NormalizedPoESchedule:
        """A PoE schedule row. 6.3's (recorded 2026-12-21, SORT E71) has ``status``,
        ``poeScheduleType``, ``turnOnTime`` (a time-range profile id, supply only),
        ``occurrence`` (reboot only) and ``portsMap`` ({switch MAC: [ports]}), and none of
        the older row's ``enable``, ``ports``, ``days``, ``startTime``, ``endTime`` or
        ``action``: read as the older row, a schedule turned off read as on, with no
        port and no time (SORT row 62)."""
        if "portsMap" not in r and "poeScheduleType" not in r:
            return NormalizedPoESchedule(
                id=r.get("id"),
                name=r.get("name"),
                enabled=r.get("enable", True),
                ports=r.get("ports", []),
                days=r.get("days", []),
                start_time=r.get("startTime"),
                end_time=r.get("endTime"),
                action=r.get("action", "disable"),
            )
        ports_map = r.get("portsMap")
        by_switch = {
            str(mac).upper(): sorted(
                p for p in ports if isinstance(p, int) and not isinstance(p, bool)
            )
            for mac, ports in (ports_map.items() if isinstance(ports_map, dict) else [])
            if isinstance(ports, list)
        }
        kind = r.get("poeScheduleType")
        known = isinstance(kind, int) and not isinstance(kind, bool)
        action = (
            OmadaAdapter._OMADA_POE_SCHEDULE_ACTION.get(kind, "unknown") if known else "unknown"
        )
        time_range = r.get("turnOnTime") if action == "supply" else None
        occurrence = r.get("occurrence") if action == "reboot" else None
        return NormalizedPoESchedule(
            id=r.get("id"),
            name=r.get("name"),
            enabled=r.get("status") is True,
            ports=next(iter(by_switch.values())) if len(by_switch) == 1 else [],
            action=action,
            ports_by_switch=by_switch,
            time_range_id=str(time_range) if time_range not in (None, "") else None,
            occurrence=occurrence if isinstance(occurrence, dict) else None,
        )

    async def create_poe_schedule(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.create_poe_schedule(site_id, config)
            return AdapterResult.ok(data, message="PoE schedule created")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="POE_SCHEDULE_CREATE_FAILED")

    async def update_poe_schedule(self, schedule_id: str, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_poe_schedule(site_id, schedule_id, config)
            return AdapterResult.ok(data, message="PoE schedule updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="POE_SCHEDULE_UPDATE_FAILED")

    async def delete_poe_schedule(self, schedule_id: str) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            await self._client.delete_poe_schedule(site_id, schedule_id)
            return AdapterResult.ok(None, message="PoE schedule deleted")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="POE_SCHEDULE_DELETE_FAILED")

    # =========================================================================
    # Enterprise: Site Settings
    # =========================================================================

    async def get_site_settings(self) -> dict[str, Any]:
        site_id = await self._ensure_site_id()
        if not site_id:
            return {}
        try:
            return await self._client.get_site_settings(site_id)
        except Exception as e:
            logger.error("Failed to get site settings: %s", e)
            return {}

    async def update_site_settings(self, config: dict[str, Any]) -> AdapterResult:
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            data = await self._client.update_site_settings(site_id, config)
            return AdapterResult.ok(data, message="Site settings updated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="SITE_SETTINGS_FAILED")

    # =========================================================================
    # Enterprise: Controller Maintenance
    # =========================================================================

    async def create_controller_backup(self) -> AdapterResult:
        """Trigger a controller backup."""
        try:
            data = await self._client.create_controller_backup()
            return AdapterResult.ok(data, message="Controller backup initiated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="BACKUP_FAILED")

    async def get_controller_logs(self, limit: int = 100) -> list[dict[str, Any]]:
        """Get controller maintenance/system logs. A failed read raises (E1399)."""
        return await self._client.get_controller_logs(limit=limit)

    # =========================================================================
    # Enterprise: Full Topology with uplink/downlink/client mapping
    # =========================================================================

    async def get_topology_data(self) -> dict[str, Any]:
        """Build comprehensive topology data with device connections.

        Unlike the basic ``discover_devices()`` which only returns per-device
        metadata, this method fetches type-specific detail endpoints to extract
        the ``uplink``, ``downlink``, and ``lldpNeighbors`` arrays that reveal
        the actual physical connections between devices.

        Returns:
            dict with ``devices``, ``links``, and ``clients`` arrays suitable for
            the TopologyService to persist as TopologyLink records. ``not_read``: the MACs
            of the devices whose detail, which has their links, could not be read.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return {"devices": [], "links": [], "clients": []}

        try:
            enriched = await self._client.get_devices_with_topology(site_id)
        except Exception as e:
            logger.error("Failed to get topology data: %s", e)
            return {"devices": [], "links": [], "clients": []}

        # Build MAC → device index
        mac_index: dict[str, dict[str, Any]] = {}
        topo_devices: list[dict[str, Any]] = []
        links: list[dict[str, Any]] = []
        not_read: list[str] = []

        for raw in enriched:
            mac = normalize_mac(raw.get("mac"))
            if not mac:
                continue
            if raw.get("links_not_read"):
                not_read.append(mac)

            dtype = DEVICE_TYPE_MAP.get(str(raw.get("type", "")), str(raw.get("type", "unknown")))
            status_cat = raw.get("statusCategory")
            if status_cat is not None:
                status = DEVICE_STATUS_CATEGORY_MAP.get(status_cat, "unknown")
            else:
                status = DEVICE_STATUS_MAP.get(raw.get("status"), "unknown")

            # Extract uplink info (available in type-specific detail)
            uplink = raw.get("uplink") or {}
            uplink_mac = normalize_mac(uplink.get("mac")) if isinstance(uplink, dict) else None
            uplink_port = uplink.get("port") if isinstance(uplink, dict) else None
            uplink_name = uplink.get("name") if isinstance(uplink, dict) else None

            # Extract downlinks
            downlinks = raw.get("downlink") or raw.get("downlinks") or []
            if not isinstance(downlinks, list):
                downlinks = []

            # Determine layer
            layer = 2  # default: endpoint/AP
            if dtype == "gateway":
                layer = 0
            elif dtype == "switch":
                layer = 1

            device = NormalizedTopologyDevice(
                mac=mac,
                name=raw.get("name"),
                model=raw.get("model") or raw.get("showModel"),
                device_type=dtype,
                ip=raw.get("ip"),
                status=status,
                uplink_mac=uplink_mac,
                uplink_port=uplink_port,
                uplink_name=uplink_name,
                downlinks=[
                    {
                        "mac": normalize_mac(dl.get("mac", "")),
                        "name": dl.get("name"),
                        "type": dl.get("type"),
                        "port": dl.get("port"),
                        "model": dl.get("model"),
                    }
                    for dl in downlinks
                ],
                connected_clients=raw.get("clientNum", 0),
                layer=layer,
            ).model_dump()

            mac_index[mac] = device
            topo_devices.append(device)

        # Build links from uplinks (authoritative) and downlinks (supplementary)
        seen_links: set[str] = set()

        for device in topo_devices:
            src_mac = device["mac"]
            uplink_mac = device.get("uplink_mac")

            # Uplink → link from this device to its uplink
            if uplink_mac and uplink_mac in mac_index:
                link_key = f"{src_mac}->{uplink_mac}"
                reverse_key = f"{uplink_mac}->{src_mac}"
                if link_key not in seen_links and reverse_key not in seen_links:
                    links.append(
                        {
                            "source_mac": src_mac,
                            "target_mac": uplink_mac,
                            "source_port": str(device.get("uplink_port"))
                            if device.get("uplink_port")
                            else None,
                            "target_port": None,
                            "status": "up" if device["status"] == "online" else "down",
                            "link_type": "ethernet",
                            "discovered_via": "controller",
                        }
                    )
                    seen_links.add(link_key)

            # Downlinks → supplementary links
            for dl in device.get("downlinks", []):
                dl_mac = normalize_mac(dl.get("mac", ""))
                if dl_mac and dl_mac in mac_index:
                    link_key = f"{src_mac}->{dl_mac}"
                    reverse_key = f"{dl_mac}->{src_mac}"
                    if link_key not in seen_links and reverse_key not in seen_links:
                        links.append(
                            {
                                "source_mac": src_mac,
                                "target_mac": dl_mac,
                                "source_port": str(dl.get("port")) if dl.get("port") else None,
                                "target_port": None,
                                "status": "up",
                                "link_type": "ethernet",
                                "discovered_via": "controller_downlink",
                            }
                        )
                        seen_links.add(link_key)

        # Get client → device mapping for topology overlay
        try:
            raw_clients = await self._client.get_clients(site_id)
            client_links: list[dict[str, Any]] = []
            for c in raw_clients:
                client_mac = normalize_mac(c.get("mac", ""))
                # Wireless client → connected AP
                connected_ap = normalize_mac(c.get("apMac", ""))
                connected_switch = normalize_mac(c.get("switchMac", ""))
                connected_port = c.get("switchPort")

                target_mac = connected_ap or connected_switch
                if client_mac and target_mac and target_mac in mac_index:
                    client_links.append(
                        {
                            "client_mac": client_mac,
                            "client_name": c.get("name") or c.get("hostName"),
                            "client_ip": c.get("ip"),
                            "target_device_mac": target_mac,
                            "target_port": connected_port,
                            "connection_type": "wireless" if connected_ap else "wired",
                            "ssid": c.get("ssid"),
                            "vlan_id": c.get("vlanId"),
                            "signal": c.get("signalLevel"),
                        }
                    )
        except Exception:
            client_links = []

        return {
            "devices": topo_devices,
            "links": links,
            "clients": client_links,
            "not_read": not_read,
            "stats": {
                "total_devices": len(topo_devices),
                "total_links": len(links),
                "total_clients": len(client_links) if client_links else 0,
                "gateways": sum(1 for d in topo_devices if d.get("layer") == 0),
                "switches": sum(1 for d in topo_devices if d.get("layer") == 1),
                "access_points": sum(1 for d in topo_devices if d.get("layer") == 2),
            },
        }

    # =========================================================================
    # Enterprise: Firmware Fleet Overview
    # =========================================================================

    async def get_firmware_list(self) -> list[dict[str, Any]]:
        """Get firmware status for ALL devices at once (efficient single call).

        Returns a list of NormalizedFirmwareStatus dicts for every device. A failed read
        raises (E1399).
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return []
        rows = await self._client.get_firmware_list(site_id)
        results: list[dict[str, Any]] = []
        for fw in rows:
            current = fw.get("curFwVer") or fw.get("firmwareVersion")
            latest = fw.get("latestFwVer") or fw.get("newFwVer")
            need_upgrade = fw.get("needUpgrade", False)
            if not need_upgrade and current and latest and current != latest:
                need_upgrade = True
            results.append(
                NormalizedFirmwareStatus(
                    mac=normalize_mac(fw.get("mac", "")),
                    device_name=fw.get("name") or fw.get("showModel"),
                    device_type=DEVICE_TYPE_MAP.get(fw.get("type"), "unknown"),
                    model=fw.get("model") or fw.get("showModel"),
                    current_version=current,
                    latest_version=latest,
                    needs_upgrade=need_upgrade,
                    auto_upgrade=fw.get("autoUpgrade", False),
                    release_notes=fw.get("fwReleaseLog"),
                    last_upgrade_time=fw.get("lastUpgradeTime"),
                ).model_dump()
            )
        return results

    async def get_firmware_overview_fast(self) -> dict[str, Any]:
        """Get a fast fleet-wide firmware summary using single API call.

        Less detailed than get_firmware_overview() but much faster — one API
        call instead of N+1 per-device lookups.
        """
        fw_list = await self.get_firmware_list()
        up_to_date = [f for f in fw_list if not f.get("needs_upgrade")]
        upgradable = [f for f in fw_list if f.get("needs_upgrade")]
        return NormalizedFirmwareOverview(
            total_devices=len(fw_list),
            up_to_date=len(up_to_date),
            needs_upgrade=len(upgradable),
            devices=fw_list,
        ).model_dump()

    # =========================================================================
    # Enterprise: Controller / System Info
    # =========================================================================

    async def get_controller_status(self) -> dict[str, Any]:
        """Get Omada controller health / status (no site required)."""
        try:
            return await self._client.get_controller_status()
        except OmadaUnsupportedEndpointError as e:
            logger.debug("Controller status not served by this controller: %s", e)
            return {}

    async def get_system_info(self) -> dict[str, Any]:
        """Get Omada controller system information (version, uptime, etc.)."""
        try:
            return await self._client.get_system_info()
        except OmadaUnsupportedEndpointError as e:
            logger.debug("System info not served by this controller: %s", e)
            return {}

    # =========================================================================
    # Enterprise: WAN Configuration
    # =========================================================================

    async def update_wan_config(self, config: dict[str, Any]) -> AdapterResult:
        """Refused, see ``_NO_WAN_WRITE``."""
        return AdapterResult.fail(_NO_WAN_WRITE, error_code="NOT_SUPPORTED", message=_NO_WAN_WRITE)

    # =========================================================================
    # Enterprise: Switch Port Advanced Controls
    # =========================================================================

    async def set_switch_port_loopback_detect(
        self, device_mac: str, port_id: int, enabled: bool
    ) -> AdapterResult:
        """Enable / disable loopback detection on a switch port."""
        result = await self.change_switch_port(device_mac, port_id, {"loopback_detection": enabled})
        if result.success:
            result.message = f"Loopback detection {'enabled' if enabled else 'disabled'}"
        return result

    async def set_switch_port_flow_control(
        self, device_mac: str, port_id: int, enabled: bool
    ) -> AdapterResult:
        """Enable / disable 802.3x flow control on a switch port."""
        result = await self.change_switch_port(device_mac, port_id, {"flow_control": enabled})
        if result.success:
            result.message = f"Flow control {'enabled' if enabled else 'disabled'}"
        return result

    @staticmethod
    def port_rate_limit(config: dict[str, Any]) -> AdapterResult:
        """A rate limit as :meth:`change_switch_port` takes it, in ``data``, or why it is none.

        config keys: bandWidthCtrlType (0=off, 1=rate_limit), bandCtrl (dict with
        ingressRate, egressRate in kbps). A way with 0 gets no limit, as the port window says
        (E1864); one that is not in it stays as the port has it.
        """
        rates = config.get("bandCtrl") or {}
        limit = {
            f"{way}_kbps": rates[f"{way}Rate"] or None
            for way in ("ingress", "egress")
            if rates.get(f"{way}Rate") is not None
        }
        if config.get("bandWidthCtrlType", 1) not in (0, 1) or (
            config.get("bandWidthCtrlType") != 0 and not any(limit.values())
        ):
            return AdapterResult.fail(
                "Bandwidth control is 0 for off, or 1 with an ingress or egress rate in kbps, "
                "where 0 is no limit that way. Nothing was sent.",
                error_code="INVALID_CONFIG",
            )
        off = config.get("bandWidthCtrlType") == 0
        return AdapterResult.ok({"rate_limit": None if off else limit})

    async def set_switch_port_bandwidth(
        self, device_mac: str, port_id: int, config: dict[str, Any]
    ) -> AdapterResult:
        """Set bandwidth control (rate limiting) on a switch port (:meth:`port_rate_limit`)."""
        limit = self.port_rate_limit(config)
        if not limit.success:
            return limit
        result = await self.change_switch_port(device_mac, port_id, limit.data)
        if result.success:
            result.message = "Bandwidth control updated"
        return result

    @staticmethod
    def port_storm_control(config: dict[str, Any]) -> AdapterResult:
        """Storm control as :meth:`change_switch_port` takes it, in ``data``: only off.

        config keys: broadcastEnable, multicastEnable, unknownUnicastEnable, and
        broadcastRate, multicastRate, unknownUnicastRate in packets per second, a unit an
        Omada switch does not have: with one of them on, nothing is sent.
        """
        switches = ("broadcastEnable", "multicastEnable", "unknownUnicastEnable")
        if any(config.get(key, True) for key in switches):
            return AdapterResult.fail(
                "FreeSDN can only switch storm control off on an Omada port, all three kinds "
                "together: Omada takes these limits in units of its own (kbps or percent), not "
                "in packets per second. Nothing was sent. Set them on the controller.",
                error_code="NOT_SUPPORTED",
            )
        return AdapterResult.ok({"storm_control": None})

    async def set_switch_port_storm_control(
        self, device_mac: str, port_id: int, config: dict[str, Any]
    ) -> AdapterResult:
        """Switch storm control off on a switch port (:meth:`port_storm_control`)."""
        off = self.port_storm_control(config)
        if not off.success:
            return off
        result = await self.change_switch_port(device_mac, port_id, off.data)
        if result.success:
            result.message = "Storm control updated"
        return result

    async def update_switch_port_overrides(
        self, device_mac: str, port_id: int, overrides: dict[str, Any]
    ) -> AdapterResult:
        """:meth:`change_switch_port` under its older name."""
        return await self.change_switch_port(device_mac, port_id, overrides)

    # ═══════════════════════════════════════════════════════════════════════
    # Diagnostics (cable test, ping, traceroute)
    # ═══════════════════════════════════════════════════════════════════════

    async def run_cable_test(self, device_mac: str, port: int) -> AdapterResult:
        """Run cable diagnostic test on a switch port."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.run_cable_test(site_id, normalize_mac(device_mac), port)
            return AdapterResult.ok(data, message="Cable test initiated")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="CABLE_TEST_FAILED")

    async def run_ping(self, device_mac: str, target: str, count: int = 5) -> AdapterResult:
        """Run ping from a device to a target host."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.run_ping(site_id, normalize_mac(device_mac), target, count)
            return AdapterResult.ok(data, message="Ping test completed")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="PING_FAILED")

    async def run_traceroute(
        self, device_mac: str, target: str, max_hops: int = 30
    ) -> AdapterResult:
        """Run traceroute from a device to a target host."""
        try:
            site_id = await self._site_to_write(device_mac)
            if not site_id:
                return AdapterResult.fail("No site", error_code="NO_SITE")
            data = await self._client.run_traceroute(
                site_id, normalize_mac(device_mac), target, max_hops
            )
            return AdapterResult.ok(data, message="Traceroute completed")
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="TRACEROUTE_FAILED")

    # ═══════════════════════════════════════════════════════════════════════
    # DHCP Suppression  (Orchestration)
    # ═══════════════════════════════════════════════════════════════════════

    async def get_dhcp_server_status(self) -> AdapterResult:
        """
        Return the DHCP server status for all networks at the active site.

        Returns a list of networks with their DHCP enabled/disabled state.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            networks = await self._client.get_networks(site_id)
            dhcp_statuses: list[dict[str, Any]] = []
            for net in networks:
                if not isinstance(net, dict):
                    continue
                dhcp_settings = net.get("dhcpSettings", net.get("dhcpSetting", {}))
                if isinstance(dhcp_settings, dict):
                    enabled = dhcp_settings.get("dhcpEnable", False)
                else:
                    enabled = False
                dhcp_statuses.append(
                    {
                        "network_id": net.get("id", ""),
                        "name": net.get("name", ""),
                        "vlan_id": net.get("vlan", 0),
                        "dhcp_enabled": enabled,
                        "purpose": net.get("purpose", ""),
                    }
                )
            return AdapterResult.ok(
                data={
                    "networks": dhcp_statuses,
                    "count": len(dhcp_statuses),
                }
            )
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="DHCP_STATUS_FAILED")

    async def suppress_dhcp_on_network(
        self, network_id: str, *, vlan_id: int | None = None
    ) -> AdapterResult:
        """
        Disable the DHCP server on a specific Omada network.

        This is used by the orchestration layer to ensure that
        limb devices (Omada gateways) don't serve DHCP when the
        brain (e.g. OPNsense) is authoritative for a VLAN's DHCP.

        Parameters
        ----------
        network_id : str
            Omada network/VLAN ID.
        vlan_id : int, optional
            VLAN tag — used to auto-find the network if *network_id*
            is not known.
        """
        site_id = await self._ensure_site_id()
        if not site_id:
            return AdapterResult.fail("No site", error_code="NO_SITE")
        try:
            # If network_id not provided, find by VLAN tag
            if not network_id and vlan_id is not None:
                networks = await self._client.get_networks(site_id)
                match = next(
                    (n for n in networks if isinstance(n, dict) and n.get("vlan") == vlan_id),
                    None,
                )
                if match is None:
                    return AdapterResult.fail(
                        f"No Omada network found for VLAN {vlan_id}",
                        error_code="NETWORK_NOT_FOUND",
                    )
                network_id = match.get("id", "")

            data = await self._client.update_network(
                site_id,
                network_id,
                {"dhcpSettings": {"dhcpEnable": False}},
            )
            return AdapterResult.ok(
                data,
                message=f"DHCP disabled on network {network_id}",
            )
        except Exception as e:
            return self._fail_from_exception(e, default_error_code="DHCP_SUPPRESS_FAILED")
