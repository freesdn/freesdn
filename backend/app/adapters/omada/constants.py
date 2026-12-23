# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Omada adapter constants.

All magic numbers, endpoint paths, error code mappings, device type/status
translations, rate-limit defaults, and cache TTLs live here.
"""

from __future__ import annotations

from typing import Final

# ============================================================================
# Connection Modes
# ============================================================================

CONNECTION_MODE_LOCAL: Final[str] = "local"
CONNECTION_MODE_CLOUD: Final[str] = "cloud"

# ============================================================================
# Default Connection Parameters
# ============================================================================

DEFAULT_OMADA_PORT: Final[int] = 8043
DEFAULT_TIMEOUT: Final[float] = 30.0
DEFAULT_CONNECT_TIMEOUT: Final[float] = 10.0

# ============================================================================
# Rate Limiting & Idempotency Defaults
# ============================================================================

DEFAULT_RATE_LIMIT_RPM: Final[int] = 60
DEFAULT_RATE_LIMIT_CONCURRENT: Final[int] = 5
DEFAULT_MAX_RETRIES: Final[int] = 3
DEFAULT_RETRY_BACKOFF: Final[float] = 1.0
REBOOT_COOLDOWN_SECONDS: Final[int] = 60

# ============================================================================
# Session / Auth
# ============================================================================

SESSION_COOKIE_NEW: Final[str] = "TPOMADA_SESSIONID"
SESSION_COOKIE_LEGACY: Final[str] = "TPEAP_SESSIONID"

# ============================================================================
# Cloud / OpenAPI
# ============================================================================

# Regional cloud controller base URLs (northbound OpenAPI)
CLOUD_REGION_URLS: Final[dict[str, str]] = {
    "use1": "https://use1-omada-northbound.tplinkcloud.com",
    "euw1": "https://euw1-omada-northbound.tplinkcloud.com",
    "aps1": "https://aps1-omada-northbound.tplinkcloud.com",
    # Aliases for convenience
    "us": "https://use1-omada-northbound.tplinkcloud.com",
    "eu": "https://euw1-omada-northbound.tplinkcloud.com",
    "asia": "https://aps1-omada-northbound.tplinkcloud.com",
}

# OAuth2 token endpoints (cloud)
PATH_CLOUD_TOKEN: Final[str] = "/openapi/authorize/token"
PATH_CLOUD_CODE_LOGIN: Final[str] = "/openapi/authorize/login"

# OpenAPI prefix (used for both local-openapi and cloud)
PATH_OPENAPI_PREFIX_TEMPLATE: Final[str] = "/openapi/v1/{controller_id}"

# Cloud OAuth2 defaults
CLOUD_ACCESS_TOKEN_LIFETIME: Final[int] = 7200  # 2 hours
CLOUD_REFRESH_TOKEN_LIFETIME: Final[int] = 1209600  # 14 days
CLOUD_RATE_LIMIT_RPS: Final[int] = 10  # 10 req/sec per controller
CLOUD_DEFAULT_RPM: Final[int] = 300  # conservative: 5 req/sec

# Cloud-specific Omada error codes
OMDADA_ERROR_AUTH_CODE_ONLY: Final[int] = -44118  # endpoint requires authorization_code mode

# ============================================================================
# Omada API Error Codes
# ============================================================================

# What a real controller says, verified on an OC300 running 6.3.0.111 and against
# TP-Link's Open API error table:
#
#   -1     "General error."               a server-side failure. On 6.2+ the
#                                         unfiltered client list always answers it
#                                         (the controller fails while scoring client
#                                         health); ``filters.active=true`` avoids it.
#   -1001  "Invalid request parameters."  the request shape is wrong, e.g. a list
#                                         endpoint called without currentPage /
#                                         currentPageSize. It is NOT a session error.
#   -1600  "Unsupported request path."    this firmware has no such endpoint.
#
# An expired or unknown local session is not an errorCode at all: the controller
# answers HTTP 302 to ``/{omadacId}/login``, which a redirect-following client sees
# as a 200 HTML login page. A request without the right Csrf-Token gets the same
# redirect, and a wrong token also ends that session on the controller.
OMADA_SUCCESS: Final[int] = 0
OMADA_ERROR_GENERIC: Final[int] = -1
OMADA_ERROR_INVALID_REQUEST: Final[int] = -1001
OMADA_ERROR_UNSUPPORTED_PATH: Final[int] = -1600
# Unverified on real hardware; kept as a session SUSPECT that is confirmed with
# loginStatus before any re-login (local mode).
OMADA_ERROR_CSRF_INVALID: Final[int] = -1002
OMADA_ERROR_PERMISSION_DENIED: Final[int] = -1003
OMADA_ERROR_LOGIN_FAILED: Final[int] = -30101
OMADA_ERROR_ACCOUNT_LOCKED: Final[int] = -30109
#: -40001..-40005 are 6.3's QoS queue profile and switch QoS rule refusals, which
#: FreeSDN does not write (read from the lab 6.3.0.111 controller's own error table,
#: 2026-12-19). They were named INVALID_PARAMS, NOT_FOUND, DUPLICATE, DEVICE_BUSY and
#: DEVICE_OFFLINE and answered with FreeSDN's own words; the controller's are shown.
OMADA_ERROR_QUEUE_PROFILE_NAME_EXISTS: Final[int] = -40001
OMADA_ERROR_QUEUE_PROFILE_NOT_FOUND: Final[int] = -40002
OMADA_ERROR_QUEUE_PROFILE_NAME_NOT_FOUND: Final[int] = -40003
OMADA_ERROR_COS_SETTING_NOT_FOUND: Final[int] = -40004
OMADA_ERROR_SWITCH_QOS_RULE_NOT_FOUND: Final[int] = -40005
#: 6.x refuses to export or delete an automatic backup while their schedule is off
#: ("Backup Schedule is disabled."; lab 6.3.0.111, 2026-12-16): a refusal, nothing done.
OMADA_ERROR_AUTO_BACKUP_OFF: Final[int] = -30313
#: "Invalid Destination Type." (lab 5.15.24.18, 2026-12-21).
OMADA_ERROR_ACL_DESTINATION_TYPE: Final[int] = -33601
#: "This interface applies to the Omada Pro only. Please do not use it for non-Pro
#: controllers or sites." (lab 5.15.24.18, 2026-12-21, its OUI profiles).
OMADA_ERROR_PRO_ONLY: Final[int] = -44119
#: Refusals of the 6.3 WireGuard and RADIUS forms (lab 6.3.0.111, 2026-12-16), each
#: answered before anything is made: a name the site has (-33006; RADIUS -34004), a
#: RADIUS profile with no server (-34011), a listen port in use (-43204), a public key
#: the interface has (-43205), a host-name endpoint on a gateway without domain support
#: (-43206), an endpoint without its port (-43207), a gateway without WireGuard
#: (-43208, DEVICE_NOT_SUPPORT_WG, read from the 6.3.0.111 controller's own error table),
#: allowed addresses that overlap another peer's (-43209); a gateway setting on a site
#: with no adopted gateway (-33001);
#: a URL filter rule whose source the site does not hold (-33603) or that it does not hold
#: (-33605); a gateway ACL's source or destination type (-33600, -33601: 5.15 takes only
#: networks in a LAN to LAN rule), its protocols (-33608) or a missing end (-33609), read
#: from the lab 5.15.24.18 controller's own error table.
OMADA_ERROR_KNOWN_REFUSALS: Final[tuple[int, ...]] = (
    -33001,
    -33006,
    -33600,
    OMADA_ERROR_ACL_DESTINATION_TYPE,
    -33603,
    -33605,
    -33608,
    -33609,
    -34004,
    -34011,
    -43204,
    -43205,
    -43206,
    -43207,
    -43208,
    -43209,
)

# Mapping from Omada error codes to domain exception class names.
# Used by OmadaApiClient._handle_error_code() for structured translation.
OMADA_ERROR_TO_DOMAIN: Final[dict[int, str]] = {
    OMADA_ERROR_INVALID_REQUEST: "OmadaInvalidRequestError",
    OMADA_ERROR_UNSUPPORTED_PATH: "OmadaUnsupportedEndpointError",
    OMADA_ERROR_CSRF_INVALID: "OmadaSessionExpiredError",
    OMADA_ERROR_PERMISSION_DENIED: "OmadaAuthorizationError",
    OMADA_ERROR_LOGIN_FAILED: "OmadaAuthError",
    OMADA_ERROR_ACCOUNT_LOCKED: "OmadaAuthError",
    OMADA_ERROR_QUEUE_PROFILE_NAME_EXISTS: "OmadaValidationError",
    OMADA_ERROR_QUEUE_PROFILE_NOT_FOUND: "OmadaNotFoundError",
    OMADA_ERROR_QUEUE_PROFILE_NAME_NOT_FOUND: "OmadaApiError",
    OMADA_ERROR_COS_SETTING_NOT_FOUND: "OmadaApiError",
    OMADA_ERROR_SWITCH_QOS_RULE_NOT_FOUND: "OmadaApiError",
    OMADA_ERROR_AUTO_BACKUP_OFF: "OmadaApiError",
    **dict.fromkeys(OMADA_ERROR_KNOWN_REFUSALS, "OmadaApiError"),
}

# Retryable HTTP status codes (gateway/server errors)
RETRYABLE_HTTP_STATUS: Final[set[int]] = {429, 502, 503, 504}

# Open API (cloud) access-token errors, from TP-Link's published Open API error
# table. A token refresh is the right answer to these and nothing else.
OMADA_ERROR_CLOUD_TOKEN_EXPIRED: Final[int] = -44112
OMADA_ERROR_CLOUD_TOKEN_INVALID: Final[int] = -44113

# Cloud mode: error codes that mean "refresh the access token and replay".
CLOUD_SESSION_EXPIRED_CODES: Final[frozenset[int]] = frozenset(
    {OMADA_ERROR_CLOUD_TOKEN_EXPIRED, OMADA_ERROR_CLOUD_TOKEN_INVALID, OMADA_ERROR_CSRF_INVALID}
)

# Local mode: error codes that MIGHT mean the session is gone. The client asks
# the controller (GET loginStatus, which never logs in) before it re-logs in, so a
# code that turns out to mean something else on some firmware costs one cheap
# read instead of a login and a fresh controller session.
LOCAL_SESSION_SUSPECT_CODES: Final[frozenset[int]] = frozenset(
    {OMADA_ERROR_GENERIC, OMADA_ERROR_CSRF_INVALID}
)

# ============================================================================
# Device Type & Status Maps
# ============================================================================

# Omada API type strings → FreeSDN canonical type IDs
DEVICE_TYPE_MAP: Final[dict[str, str]] = {
    "ap": "access_point",
    "switch": "switch",
    "gateway": "gateway",
}

# Reverse mapping: FreeSDN type → Omada API type
FREESDN_TO_OMADA_TYPE: Final[dict[str, str]] = {
    "access_point": "ap",
    "switch": "switch",
    "gateway": "gateway",
}

# Omada numeric device status → human-readable label
# Newer Omada firmware uses statusCategory (0=offline, 1=online) for high-level,
# while status field has fine-grained values (0-5 for legacy, 14=connected for v5+).
DEVICE_STATUS_MAP: Final[dict[int, str]] = {
    0: "offline",
    1: "online",
    2: "provisioning",  # Omada "pending" → closest valid DeviceStatus
    3: "adopting",
    4: "provisioning",
    5: "online",  # Omada "upgrading" → treat as online (still reachable)
    14: "online",  # Omada v5+ "connected/running"
    20: "adopting",  # pending: the controller lists it and waits for its adoption
    21: "adopting",  # pending, over wireless
    22: "adopting",
    23: "adopting",  # over wireless
    24: "adoption_failed",
    25: "adoption_failed",  # over wireless
    26: "adopting",  # managed by another controller: pending here
    27: "adopting",  # the same, over wireless
}

# statusCategory is a simpler/more reliable indicator on newer firmware
DEVICE_STATUS_CATEGORY_MAP: Final[dict[int, str]] = {
    0: "offline",
    1: "online",
    2: "adopting",  # "pending": FreeSDN has no word of its own for it (E583)
}

# Omada device-type → API endpoint prefix (for type-specific endpoints)
DEVICE_TYPE_ENDPOINT: Final[dict[str, str]] = {
    "ap": "eaps",
    "switch": "switches",
    "gateway": "gateways",
    "access_point": "eaps",
}

# ============================================================================
# Endpoint Path Templates
# ============================================================================

# Controller-level paths (no site context) — local internal API
PATH_INFO: Final[str] = "/api/info"
PATH_LOGIN_TEMPLATE: Final[str] = "/{controller_id}/api/v2/login"
PATH_LOGOUT_TEMPLATE: Final[str] = "/{controller_id}/api/v2/logout"
# Answers {"login": bool} for the caller's session and never creates one, so it
# is the cheap way to ask "is my session still alive?" (seen on 5.x and 6.3).
PATH_LOGIN_STATUS: Final[str] = "/loginStatus"
PATH_API_PREFIX_TEMPLATE: Final[str] = "/{controller_id}/api/v2"

# Controller maintenance endpoints. These live under the controller API prefix
# like everything else (``/{omadacId}/api/v2/maintenance/...``); the bare path
# answers HTTP 404. ``sysInfo`` is not served by 6.3 (-1600).
PATH_CONTROLLER_STATUS: Final[str] = "/maintenance/controllerStatus"
PATH_SYSTEM_INFO: Final[str] = "/maintenance/sysInfo"

# Site-scoped path templates  (/sites/{site_id}/...)
PATH_SITES: Final[str] = "/sites"
PATH_SITE: Final[str] = "/sites/{site_id}"
PATH_DEVICES: Final[str] = "/sites/{site_id}/devices"
PATH_DEVICE: Final[str] = "/sites/{site_id}/devices/{mac}"

# Switch endpoints
PATH_SWITCH_PORTS: Final[str] = "/sites/{site_id}/switches/{mac}/ports"
PATH_SWITCH_PORT: Final[str] = "/sites/{site_id}/switches/{mac}/ports/{port_id}"
PATH_SWITCH_PORT_STATS: Final[str] = "/sites/{site_id}/switches/{mac}/ports/{port_id}/stats"

# AP endpoints
PATH_APS: Final[str] = "/sites/{site_id}/eaps"
PATH_AP: Final[str] = "/sites/{site_id}/eaps/{mac}"
PATH_AP_LED: Final[str] = "/sites/{site_id}/eaps/{mac}/led"

# Gateway endpoints
PATH_GATEWAYS: Final[str] = "/sites/{site_id}/gateways"
PATH_GATEWAY: Final[str] = "/sites/{site_id}/gateways/{mac}"

# Network / VLAN endpoints
PATH_NETWORKS: Final[str] = "/sites/{site_id}/setting/lan/networks"
PATH_NETWORK: Final[str] = "/sites/{site_id}/setting/lan/networks/{network_id}"

# WiFi / SSID endpoints
PATH_SSIDS: Final[str] = "/sites/{site_id}/setting/wlans"
PATH_SSID: Final[str] = "/sites/{site_id}/setting/wlans/{ssid_id}"

# Client endpoints
PATH_CLIENTS: Final[str] = "/sites/{site_id}/clients"
PATH_CLIENT_HISTORY: Final[str] = "/sites/{site_id}/insight/clients"
PATH_CLIENT_CMD: Final[str] = "/sites/{site_id}/cmd/clients/{mac}"

# Port profile endpoints
PATH_PORT_PROFILES: Final[str] = "/sites/{site_id}/setting/lan/profiles"
PATH_PORT_PROFILE: Final[str] = "/sites/{site_id}/setting/lan/profiles/{profile_id}"

# Gateway config endpoints
PATH_WAN_CONFIG: Final[str] = "/sites/{site_id}/setting/wan"
PATH_FIREWALL_RULES: Final[str] = "/sites/{site_id}/setting/firewall/rules"
PATH_VPN_CONFIG: Final[str] = "/sites/{site_id}/setting/vpn"

# Device command endpoints (fallback paths for version compatibility)
PATH_DEVICE_REBOOT: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/reboot"
PATH_DEVICE_ADOPT: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/adopt"
PATH_DEVICE_FORGET: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/forget"

# Firmware endpoints (with fallback paths)
PATH_FIRMWARE_INFO: Final[str] = "/sites/{site_id}/devices/{mac}/firmware"
PATH_FIRMWARE_INFO_ALT: Final[str] = "/sites/{site_id}/firmware/devices/{mac}"
PATH_FIRMWARE_UPGRADE: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/upgrade"
PATH_FIRMWARE_UPGRADE_ALT: Final[str] = "/sites/{site_id}/devices/{mac}/firmware/upgrade"
PATH_FIRMWARE_LIST: Final[str] = "/sites/{site_id}/firmware"
PATH_FIRMWARE_LOG: Final[str] = "/sites/{site_id}/firmware/upgradeLog"

# Diagnostic endpoints
PATH_DEVICE_CABLE_TEST: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/cableTest"
PATH_DEVICE_PING: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/ping"
PATH_DEVICE_TRACEROUTE: Final[str] = "/sites/{site_id}/cmd/devices/{mac}/traceroute"

# Switch advanced endpoints
PATH_SWITCH_IGMP: Final[str] = "/sites/{site_id}/switches/{mac}/igmpSnooping"
PATH_SWITCH_ACL: Final[str] = "/sites/{site_id}/switches/{mac}/acl"
PATH_SWITCH_LAGS: Final[str] = "/sites/{site_id}/switches/{mac}/lags"
PATH_SWITCH_MIRROR: Final[str] = "/sites/{site_id}/switches/{mac}/mirror"
PATH_SWITCH_MAC_TABLE: Final[str] = "/sites/{site_id}/switches/{mac}/macTable"
PATH_SWITCH_DOT1X: Final[str] = "/sites/{site_id}/setting/lan/dot1x"

# Site-level switch settings
PATH_STP_CONFIG: Final[str] = "/sites/{site_id}/setting/lan/stp"
PATH_QOS_CONFIG: Final[str] = "/sites/{site_id}/setting/lan/qos"
PATH_DHCP_SNOOPING: Final[str] = "/sites/{site_id}/setting/lan/dhcpSnooping"
PATH_JUMBO_FRAME: Final[str] = "/sites/{site_id}/setting/lan/jumboFrame"

# AP advanced endpoints
PATH_AP_RADIOS: Final[str] = "/sites/{site_id}/eaps/{mac}/radios"
PATH_AP_RF_SCAN: Final[str] = "/sites/{site_id}/eaps/{mac}/rfscan"
PATH_AP_ROGUE: Final[str] = "/sites/{site_id}/insight/rogueAps"
PATH_AP_CHANNEL_UTIL: Final[str] = "/sites/{site_id}/stat/channelUtilization"

# Site-level radio settings
PATH_SITE_RADIO_SETTINGS: Final[str] = "/sites/{site_id}/setting/wlans/radioSetting"
PATH_SITE_RADIO_2G: Final[str] = "/sites/{site_id}/setting/wlans/radioSetting/2g"
PATH_SITE_RADIO_5G: Final[str] = "/sites/{site_id}/setting/wlans/radioSetting/5g"
PATH_SITE_RADIO_6G: Final[str] = "/sites/{site_id}/setting/wlans/radioSetting/6g"

# Hotspot / captive portal
PATH_HOTSPOT: Final[str] = "/sites/{site_id}/setting/hotspot"
PATH_PORTAL: Final[str] = "/sites/{site_id}/setting/captivePortal"
PATH_PORTAL_VOUCHERS: Final[str] = "/sites/{site_id}/hotspot/vouchers"

# IP group / network group
PATH_IP_GROUPS: Final[str] = "/sites/{site_id}/setting/firewall/ipGroups"
PATH_IP_GROUP: Final[str] = "/sites/{site_id}/setting/firewall/ipGroups/{group_id}"

# URL filtering
PATH_URL_FILTER: Final[str] = "/sites/{site_id}/setting/firewall/urlFilter"

# DHCP reservations
PATH_DHCP_RESERVATIONS: Final[str] = (
    "/sites/{site_id}/setting/lan/networks/{network_id}/dhcpReservations"
)

# Static routes
PATH_STATIC_ROUTES: Final[str] = "/sites/{site_id}/setting/routing/static"
PATH_STATIC_ROUTE: Final[str] = "/sites/{site_id}/setting/routing/static/{route_id}"

# IP-MAC binding
PATH_IP_MAC_BINDINGS: Final[str] = "/sites/{site_id}/setting/lan/ipMacBinding"

# DDNS
PATH_DDNS_CONFIG: Final[str] = "/sites/{site_id}/setting/wan/ddns"

# Gateway advanced endpoints
PATH_GATEWAY_WAN_FAILOVER: Final[str] = "/sites/{site_id}/setting/wan/failover"
PATH_GATEWAY_LOAD_BALANCE: Final[str] = "/sites/{site_id}/setting/wan/loadBalance"

# Controller maintenance
PATH_CONTROLLER_BACKUP: Final[str] = "/maintenance/backup"
PATH_CONTROLLER_RESTORE: Final[str] = "/maintenance/restore"
PATH_CONTROLLER_LOGS: Final[str] = "/maintenance/logs"

# Site settings
PATH_SITE_SETTINGS: Final[str] = "/sites/{site_id}/setting"
PATH_SITE_COUNTRY: Final[str] = "/sites/{site_id}/setting/country"
PATH_SITE_TIME: Final[str] = "/sites/{site_id}/setting/time"

# Events / alerts
PATH_EVENTS: Final[str] = "/sites/{site_id}/events"
PATH_ALERTS: Final[str] = "/sites/{site_id}/alerts"
PATH_NOTIFICATIONS: Final[str] = "/sites/{site_id}/setting/notification"

# PoE schedule
PATH_POE_SCHEDULE: Final[str] = "/sites/{site_id}/setting/lan/poeSchedule"

# ============================================================================
# Cache TTL Defaults (seconds)
# ============================================================================

CACHE_TTL_SITES: Final[int] = 60
CACHE_TTL_DEVICES: Final[int] = 30
CACHE_TTL_PORTS: Final[int] = 15
CACHE_TTL_CLIENTS: Final[int] = 30
CACHE_TTL_CONFIG: Final[int] = 60
CACHE_TTL_CONTROLLER: Final[int] = 15
CACHE_TTL_FIRMWARE: Final[int] = 300
CACHE_TTL_EVENTS: Final[int] = 15
CACHE_TTL_ROGUE_APS: Final[int] = 60
CACHE_TTL_CHANNEL_UTIL: Final[int] = 30
CACHE_TTL_MAC_TABLE: Final[int] = 15

# ============================================================================
# Minimum Supported Controller Versions
# ============================================================================

MIN_SUPPORTED_MAJOR: Final[int] = 5
FULLY_SUPPORTED_MINOR_MIN: Final[int] = 9

# ============================================================================
# Pagination Defaults
# ============================================================================

DEFAULT_PAGE_SIZE_DEVICES: Final[int] = 200
DEFAULT_PAGE_SIZE_CLIENTS: Final[int] = 500
DEFAULT_PAGE_SIZE_SSIDS: Final[int] = 100
DEFAULT_PAGE_SIZE_SITES: Final[int] = 100

# OpenAPI uses different pagination param names
OPENAPI_PAGE_PARAM: Final[str] = "page"
OPENAPI_PAGE_SIZE_PARAM: Final[str] = "pageSize"
LOCAL_PAGE_PARAM: Final[str] = "currentPage"
LOCAL_PAGE_SIZE_PARAM: Final[str] = "currentPageSize"
