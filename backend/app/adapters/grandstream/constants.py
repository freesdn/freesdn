# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Grandstream Adapter Constants
=============================================

P-value configuration keys, API endpoints, model families, etc.
Reference: Grandstream GXP/GRP/GXV/DP phone admin guides.
"""

from typing import Any

ModelFamily = dict[str, Any]

# ═══════════════════════════════════════════════════════════════════════════════
# Phone API endpoints (HTTP on phone's web interface)
# ═══════════════════════════════════════════════════════════════════════════════
#
# All paths reverse-engineered from a live GXP2170 (firmware 1.0.11.106).
# The OLD
# constants (``/cgi-bin/api-send_request``, ``/cgi-bin/api-get_cfg``, etc.)
# were from a much older firmware family and silently 404'd on every GXP we
# tested against a lab fleet of GXP2170 phones. The full endpoint catalog was
# extracted from the GWT permutation bundle ``4FA19191A40777C152A6F77FF1743AF9.cache.js``.
#
# Auth flow (challenge-response, SHA-256 via sjcl.js):
#   1. POST /cgi-bin/access     body: access=sha256_hex(username)        → token
#   2. POST /cgi-bin/dologin    body: username=&password=sha256_hex(pw + token) → sid
#   3. Every subsequent request: append ``&sid=<sid>`` as a query param
#   4. POST /cgi-bin/dorefresh every ~30 s to keep the session alive
#
# Required headers on EVERY request:
#   Origin:  http://<phone-ip>
#   Referer: http://<phone-ip>/

# ── Auth lifecycle ──────────────────────────────────────────────────
PHONE_API_ACCESS = "/cgi-bin/access"  # Step 1: get nonce/token
PHONE_API_DOLOGIN = "/cgi-bin/dologin"  # Step 2: submit hashed password
PHONE_API_DOREFRESH = "/cgi-bin/dorefresh"  # Keep-alive (every ~30 s)
PHONE_API_DOLOGOUT = "/cgi-bin/dologout"  # Tear down session
PHONE_API_GET_LOCKOUT = "/cgi-bin/api-get_lockout"  # "ok" or "lockout"

# ── Config read / write ────────────────────────────────────────────
PHONE_API_CONFIG_GET = "/cgi-bin/config_get"  # GET ?pvalues=K1,K2,…&sid=
PHONE_API_CONFIG_UPDATE = (
    "/cgi-bin/config_update"  # POST [{"alias":"","pvalue":"P35","value":"203"}, …]
)
PHONE_API_METACONFIG = "/cgi-bin/metaconfig_get"  # Meta/UI config

# ── System operations ──────────────────────────────────────────────
# api-sys_operation handles reboot/factory_reset/etc. via "request"
# JSON body. Anti-replay stamp is bound to the request and tracked
# server-side.
PHONE_API_SYS_OPERATION = "/cgi-bin/api-sys_operation"
PHONE_API_GET_SYSTEM_STATUS = "/cgi-bin/api-get_system_status"
PHONE_API_GET_DATABASE = "/cgi-bin/api-get_database_status"
PHONE_API_GET_SECURITY_VER = "/cgi-bin/api-get_security_version"
PHONE_API_GET_USER_SPACE = "/cgi-bin/api-get_user_space_info"
PHONE_API_GET_TIME = "/cgi-bin/api-get_time"
PHONE_API_CHECK_PROCESS = "/cgi-bin/api-check_process_running"

# ── Phone control + presence ───────────────────────────────────────
PHONE_API_GET_PHONE_STATUS = "/cgi-bin/api-get_phone_status"
PHONE_API_GET_LINE_STATUS = "/cgi-bin/api-get_line_status"
PHONE_API_GET_ACCOUNTS = "/cgi-bin/api-get_accounts"
PHONE_API_PHONE_OPERATION = "/cgi-bin/api-phone_operation"  # answer/hangup/hold/transfer
PHONE_API_MAKE_CALL = "/cgi-bin/api-make_call"
PHONE_API_SWAP_ACCOUNT = "/cgi-bin/api-swap_account"
PHONE_API_SEND_IM = "/cgi-bin/api-send_instant_message"

# ── Multi-Purpose Keys (BLF, speed-dial, side-keys) ─────────────────
# Types 1-5 map to: 1=Line Key, 2=Programmable Key, 3=Side Key (ext),
# 4=Softkey, 5=Idle Key. Paged in chunks of 6 (GXP2170 has 48 line keys).
PHONE_API_MPK_DOWNLOAD = "/cgi-bin/api-mpk_download"  # GET ?type=N&page=N[&status=1]
PHONE_API_MPK_SAVE = "/cgi-bin/api-save_mpk"  # POST write

# ── Contacts / phonebook ───────────────────────────────────────────
PHONE_API_PHONEBOOK_DOWNLOAD = "/cgi-bin/phonebook_download"
PHONE_API_SAVE_CONTACT = "/cgi-bin/api-save_contact"
PHONE_API_DELETE_CONTACT = "/cgi-bin/api-delete_contact"
PHONE_API_DELETE_ALL_CONTACT = "/cgi-bin/api-delete_all_contact"
PHONE_API_CONTACT_GROUP = "/cgi-bin/api-add_group"
PHONE_API_CONTACT_GROUP_EDIT = "/cgi-bin/api-edit_delete_group"

# ── Call history / dialplan / ringtone ─────────────────────────────
PHONE_API_CALL_HISTORIES = "/cgi-bin/callhistories"
PHONE_API_DIALPLAN = "/cgi-bin/dialplan"
PHONE_API_RINGTONE = "/cgi-bin/ringtone"

# ── Diagnostics ────────────────────────────────────────────────────
PHONE_API_GET_RTP_INFO = "/cgi-bin/api-get_rtp_info"
PHONE_API_GET_PCAP_LIST = "/cgi-bin/api-get_pcap_list"
PHONE_API_GET_PACKET_STATUS = "/cgi-bin/api-get_packet_status"
PHONE_API_PCAP_CONTROL = "/cgi-bin/api-pcap"
PHONE_API_GET_RECORD_LIST = "/cgi-bin/api-get_record_list"
PHONE_API_GET_DUMP_LIST = "/cgi-bin/api-get_dump_list"
PHONE_API_DELETE_DUMPS = "/cgi-bin/api-delete_core_dumps"
PHONE_API_GET_SCREENSHOT = "/cgi-bin/api-get_screenshot"
PHONE_API_DELETE_SCREENS = "/cgi-bin/api-delete_screens"
PHONE_API_TRACEROUTE_PING = "/cgi-bin/api-traceroute_and_ping"
PHONE_API_PRINT_LOG = "/cgi-bin/printlog"

# ── Firmware + certificates ────────────────────────────────────────
PHONE_API_FIRMWARE_UPGRADE = "/cgi-bin/firmware-upgrade"
PHONE_API_FIRMWARE_UPGRADE_SETUP = "/cgi-bin/setup-firmware-upgrade"
PHONE_API_UPLOAD_CA = "/cgi-bin/upload_CA"
PHONE_API_DELETE_CA = "/cgi-bin/delete_CA"

# ── Password management ────────────────────────────────────────────
PHONE_API_CHANGE_PASSWORD = "/cgi-bin/api-change_password"
PHONE_API_CHANGE_DEFAULT_PASSWORD = "/cgi-bin/api-change_default_password"

# ── Defaults ───────────────────────────────────────────────────────
PHONE_DEFAULT_PORT = 80  # HTTP
PHONE_DEFAULT_HTTPS_PORT = 443
PHONE_DEFAULT_ADMIN_PASSWORD = "admin"
PHONE_DEFAULT_USERNAME = "admin"
PHONE_REQUEST_TIMEOUT = 10.0
PHONE_MAX_RETRIES = 2
PHONE_KEEPALIVE_INTERVAL = 30.0  # seconds — dorefresh cadence (browser uses ~30 s)
PHONE_LOGIN_LOCKOUT_LIMIT = 5  # phone locks user after 5 failed dologins

# ── Legacy aliases (kept so older code paths keep importing) ───────
# These were the old endpoint constants. We keep the names but point
# them at the correct paths — anything importing the OLD names now
# transparently uses the right endpoint.
PHONE_API_LOGIN = PHONE_API_DOLOGIN  # was /cgi-bin/api-send_request
PHONE_API_GET_CONFIG = PHONE_API_CONFIG_GET  # was /cgi-bin/api-get_cfg
PHONE_API_SET_CONFIG = PHONE_API_CONFIG_UPDATE  # was /cgi-bin/api-set_cfg
PHONE_API_REBOOT = PHONE_API_SYS_OPERATION  # unchanged path, different semantics
PHONE_API_GET_STATUS = PHONE_API_GET_PHONE_STATUS  # was /cgi-bin/api-get_status
PHONE_API_PHONEBOOK = PHONE_API_PHONEBOOK_DOWNLOAD


# ═══════════════════════════════════════════════════════════════════════════════
# P-value mapping: SIP Account 1  (prefix P for Account 1)
#
# Multi-account phones use P-value ranges:
#   Account 1: P-values as listed
#   Account 2: typically offset by a known delta (varies by model)
#
# These are the most common P-values across GXP/GRP series.
# ═══════════════════════════════════════════════════════════════════════════════

# ── Account / SIP registration ───────────────────────────────────────

P_ACCOUNT_ACTIVE = "P271"  # 0=No, 1=Yes
P_ACCOUNT_NAME = "P270"  # Account Name (display label)
P_SIP_SERVER = "P47"  # SIP Server: host, or host:port when the port is not 5060
# The account's outbound proxy (account.1.sip.outboundProxy.1.address on the GXP2170,
# firmware 1.0.11.106). It was taken for the SIP server port, and P2327 for the proxy
# (P2327 has no alias on that firmware): a push wrote 5060 here and the phone never
# registered (lab, 2026-12-09).
P_OUTBOUND_PROXY = "P48"
P_SIP_USER_ID = "P35"  # SIP User ID (extension number)
P_AUTH_ID = "P36"  # Authenticate ID
P_AUTH_PASSWORD = "P34"  # Authenticate Password
P_DISPLAY_NAME = "P3"  # Display Name (caller ID)
P_SIP_TRANSPORT = "P130"  # 0=UDP, 1=TCP, 2=TLS
P_REGISTER_EXPIRY = "P32"  # Registration Expiration (seconds)

# ── Audio / Codec ────────────────────────────────────────────────────

P_PREFERRED_CODEC_1 = "P57"  # Preferred Vocoder
P_PREFERRED_CODEC_2 = "P58"
P_PREFERRED_CODEC_3 = "P59"
P_PREFERRED_CODEC_4 = "P60"
P_PREFERRED_CODEC_5 = "P61"

# Codec values: 0=PCMU, 2=G726-32, 4=G723, 8=PCMA, 9=G722, 18=G729, 98=iLBC


# ── Network ──────────────────────────────────────────────────────────

# Checked against the lab GXP2170's own names (firmware 1.0.11.106, 2026-12-09). The
# phone keeps each IPv4 address as four octets, one P-value each: the address P9-P12
# (network.port.eth.1.address.1-4), the mask P13-P16, the gateway P17-P20, DNS 1
# P21-P24 and DNS 2 P25-P28. FreeSDN wrote each whole address into one octet (the mask
# into the address's second, DNS 2 into the mask's first), and the voice VLAN into DNS
# octets (P22, P23).
P_IP_MODE = "P8"  # network.port.eth.1.type: 0=DHCP, 1=Static, 2=PPPoE
P_STATIC_IP_OCTET_1 = 9
P_SUBNET_MASK_OCTET_1 = 13
P_DEFAULT_GATEWAY_OCTET_1 = 17
P_DNS_1_OCTET_1 = 21
P_DNS_2_OCTET_1 = 25
P_VLAN_TAG = "P51"  # network.port.eth.1.vlan.tag: the phone's own (voice) VLAN
P_VLAN_PRIORITY = "P87"  # network.port.eth.1.vlan.priority
P_PC_VLAN_TAG = "P229"  # network.port.pc.vlan.tag: the PC port (data VLAN)
P_PC_VLAN_PRIORITY = "P230"  # network.port.pc.vlan.priority

# ── Provisioning ─────────────────────────────────────────────────────

P_CONFIG_SERVER_PATH = "P237"  # Config Server Path (TFTP/HTTP/HTTPS)
P_FIRMWARE_SERVER_PATH = "P192"  # Firmware Server Path
P_PROVISION_PROTOCOL = "P212"  # 0=TFTP, 1=HTTP, 2=HTTPS, 4=FTP
P_PROVISION_SERVER = "P237"  # Provisioning Server Address
P_CONFIG_FILE_PREFIX = "P234"  # provisioning.config.filePrefix
P_XML_CONFIG_PASSWORD = "P1359"  # provisioning.config.filePassword
# provisioning.auto.mode: No, every P193 minutes, hour of day, day of week (0-3). P8465,
# used before, is a BroadSoft setting on the lab phone.
P_AUTO_PROVISION = "P194"
P_PROVISION_INTERVAL = "P193"  # provisioning.auto.minute: 60-86400

# ── Phone behavior ──────────────────────────────────────────────────

P_ADMIN_PASSWORD = "P2"  # Admin Password
P_USER_PASSWORD = "P196"  # User Password
P_PHONE_LANGUAGE = "P1362"  # Language (0=English, etc.)
P_TIME_ZONE = "P64"  # Time Zone (e.g., "GMT-5")
P_NTP_SERVER = "P30"  # NTP Server
# By the lab phone's own names. Before: the ring volume went to P145 (whether DHCP may
# replace the provisioning server), the brightness to P726 (account 5's voicemail
# number), the screensaver to P2916 (the wallpaper source); the phone has no speaker
# volume or call log switch to write.
P_SCREEN_SAVER_TIMEOUT = "P2919"  # lcd.screensaver.timeout
P_LCD_BRIGHTNESS = "P334"  # lcd.backlight.brightness.active: 10-100
P_RING_VOLUME = "P8352"  # audio.volume.ring: 0-7

# ── BLF / Line Keys ─────────────────────────────────────────────────

# The phone's own key settings, its "virtual multi-purpose keys" (pks.vpk.N.keyMode,
# .account, .description and .value), read from the lab GXP2170 (firmware 1.0.11.106,
# 2026-12-09) by their alias names. Keys 1-6 sit in two pairs of rows with a stride of 2
# (mode P1363, account P1364; description P1465, value P1466); keys 7-48 in one block of
# four from P23800. There is no key 49. FreeSDN used P323 / P301 / P302 / P305 with a
# stride of 6 before: on this phone P301-P305 are not settings at all, and P323 is the
# mode of a multi-purpose key the GXP2170 does not have.
LINE_KEY_FIRST_PAIRED = (1363, 1465)  # keys 1-6: (mode, description); +1 = account, value
LINE_KEY_PAIRED_COUNT = 6
LINE_KEY_BLOCK_BASE = 23800  # key 7: mode; +1 account, +2 description, +3 value
LINE_KEY_MAX = 48


# ═══════════════════════════════════════════════════════════════════════════════
# Model families and their characteristics
# ═══════════════════════════════════════════════════════════════════════════════

GRANDSTREAM_MODEL_FAMILIES: dict[str, ModelFamily] = {
    "GRP26xx": {
        "models": [
            "GRP2601",
            "GRP2602",
            "GRP2603",
            "GRP2604",
            "GRP2612",
            "GRP2613",
            "GRP2614",
            "GRP2615",
            "GRP2616",
            "GRP2624",
        ],
        "type": "ip_phone",
        "max_accounts": 4,
        "max_line_keys": 24,
        "has_color_lcd": True,
        "has_bluetooth": False,
        "has_wifi": False,
        "poe": True,
    },
    "GXP21xx": {
        "models": ["GXP2135", "GXP2140", "GXP2160", "GXP2170"],
        "type": "ip_phone",
        "max_accounts": 4,
        "max_line_keys": 48,
        "has_color_lcd": True,
        "has_bluetooth": True,
        "has_wifi": False,
        "poe": True,
    },
    "GXP16xx": {
        "models": ["GXP1610", "GXP1615", "GXP1620", "GXP1625", "GXP1628", "GXP1630"],
        "type": "ip_phone",
        "max_accounts": 2,
        "max_line_keys": 8,
        "has_color_lcd": False,
        "has_bluetooth": False,
        "has_wifi": False,
        "poe": True,
    },
    "DP7xx": {
        "models": ["DP720", "DP722", "DP730", "DP750", "DP752", "DP760"],
        "type": "dect",
        "max_accounts": 10,
        "max_line_keys": 0,
        "has_color_lcd": True,
        "has_bluetooth": False,
        "has_wifi": False,
        "poe": False,
    },
    "GXV34xx": {
        "models": ["GXV3450", "GXV3470", "GXV3480"],
        "type": "video_phone",
        "max_accounts": 16,
        "max_line_keys": 0,
        "has_color_lcd": True,
        "has_bluetooth": True,
        "has_wifi": True,
        "poe": True,
    },
    "HT8xx": {
        "models": ["HT801", "HT802", "HT812", "HT813", "HT814", "HT818"],
        "type": "ata",
        "max_accounts": 8,
        "max_line_keys": 0,
        "has_color_lcd": False,
        "has_bluetooth": False,
        "has_wifi": False,
        "poe": False,
    },
    "GWN70xx": {
        "models": ["GWN7000", "GWN7001", "GWN7002", "GWN7003"],
        "type": "gateway",
        "max_accounts": 0,
        "max_line_keys": 0,
        "has_color_lcd": False,
        "has_bluetooth": False,
        "has_wifi": False,
        "poe": True,
    },
}


def get_model_family(model: str) -> ModelFamily | None:
    """Look up the family info for a given model string."""
    model_upper = model.upper()
    for _family_name, family_info in GRANDSTREAM_MODEL_FAMILIES.items():
        models = family_info.get("models")
        if isinstance(models, list) and model_upper in [str(m).upper() for m in models]:
            return family_info
    return None


# ═══════════════════════════════════════════════════════════════════════════════
# XML provisioning constants
# ═══════════════════════════════════════════════════════════════════════════════

# Default config file naming: cfg{MAC}.xml  (MAC lowercase, no colons)
XML_CONFIG_PREFIX = "cfg"
XML_CONFIG_EXTENSION = ".xml"

# Provisioning protocols
PROVISION_PROTOCOL_TFTP = 0
PROVISION_PROTOCOL_HTTP = 1
PROVISION_PROTOCOL_HTTPS = 2
PROVISION_PROTOCOL_FTP = 4

# Directory endpoints
PHONEBOOK_XML_PATH = "/gs_phonebook.xml"

# Codecs
CODEC_MAP = {
    "PCMU": 0,
    "ulaw": 0,
    "G726-32": 2,
    "g726": 2,
    "G723": 4,
    "g723": 4,
    "PCMA": 8,
    "alaw": 8,
    "G722": 9,
    "g722": 9,
    "G729": 18,
    "g729": 18,
    "iLBC": 98,
    "ilbc": 98,
    "opus": 123,
}


def sip_server_value(host: str, port: int | None) -> str:
    """P47's value: the host, with ``:port`` when the port is not SIP's 5060 (P47 holds
    the port; P48 is the outbound proxy)."""
    from app.core.url_host import url_host

    if not port or int(port) == 5060:
        return host
    return f"{url_host(host)}:{int(port)}"


# A SIP account's own P-values. Account 1 is the old scattered block (P271, P47, ...);
# account N from 2 is the block at 100 * N + 200 (account 2: P401 enable, P402 server,
# ..., P425 auto-answer). Read from the aliases of a GXP2170, firmware 1.0.11.106
# (2026-12-09): account.2.enable is P401, account.3.enable P501, account.4.enable P601,
# account.N.sip.subscriber.password the block's +6. The provisioner used to write nothing
# for any account but the first, and the push refused it.
MAX_SIP_ACCOUNT = 6
_ACCOUNT_1_KEYS = {
    "enable": P_ACCOUNT_ACTIVE,
    "server": P_SIP_SERVER,
    "outbound_proxy": P_OUTBOUND_PROXY,
    "user_id": P_SIP_USER_ID,
    "auth_id": P_AUTH_ID,
    "password": P_AUTH_PASSWORD,
    "display_name": P_DISPLAY_NAME,
    "account_name": P_ACCOUNT_NAME,
    "auto_answer": "P90",
}
_ACCOUNT_N_OFFSETS = {
    "enable": 1,
    "server": 2,
    "outbound_proxy": 3,
    "user_id": 4,
    "auth_id": 5,
    "password": 6,
    "display_name": 7,
    "account_name": 17,
    "auto_answer": 25,
}


def sip_account_p_values(account: int) -> dict[str, str]:
    """Each setting's P-value for SIP account ``account`` (1-based, 1 to MAX_SIP_ACCOUNT)."""
    if account == 1:
        return dict(_ACCOUNT_1_KEYS)
    if not 2 <= account <= MAX_SIP_ACCOUNT:
        raise ValueError(f"SIP account {account} is not mapped (1 to {MAX_SIP_ACCOUNT})")
    base = 100 * account + 200
    return {key: f"P{base + offset}" for key, offset in _ACCOUNT_N_OFFSETS.items()}
