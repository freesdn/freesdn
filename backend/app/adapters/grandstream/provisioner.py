# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Grandstream XML Provisioner
===========================================

Generates XML configuration files for Grandstream phones.

Grandstream phones can be provisioned via XML files served over TFTP/HTTP(S).
File naming convention: ``cfg{MAC}.xml`` where MAC is lowercase, no colons.

XML format::

    <?xml version="1.0" encoding="UTF-8"?>
    <gs_provision version="1">
      <config version="1">
        <P35>1001</P35>
        <P34>password</P34>
        ...
      </config>
    </gs_provision>
"""

from __future__ import annotations

import ipaddress
import logging
import re
from xml.etree.ElementTree import Element, SubElement, indent, tostring

from .constants import (
    CODEC_MAP,
    LINE_KEY_BLOCK_BASE,
    LINE_KEY_FIRST_PAIRED,
    LINE_KEY_MAX,
    LINE_KEY_PAIRED_COUNT,
    P_ACCOUNT_ACTIVE,
    P_ACCOUNT_NAME,
    P_ADMIN_PASSWORD,
    P_AUTH_ID,
    P_AUTH_PASSWORD,
    P_AUTO_PROVISION,
    P_DEFAULT_GATEWAY_OCTET_1,
    P_DISPLAY_NAME,
    P_DNS_1_OCTET_1,
    P_DNS_2_OCTET_1,
    P_IP_MODE,
    P_LCD_BRIGHTNESS,
    P_NTP_SERVER,
    P_OUTBOUND_PROXY,
    P_PC_VLAN_PRIORITY,
    P_PC_VLAN_TAG,
    P_PREFERRED_CODEC_1,
    P_PROVISION_INTERVAL,
    P_PROVISION_PROTOCOL,
    P_PROVISION_SERVER,
    P_REGISTER_EXPIRY,
    P_RING_VOLUME,
    P_SIP_SERVER,
    P_SIP_TRANSPORT,
    P_SIP_USER_ID,
    P_STATIC_IP_OCTET_1,
    P_SUBNET_MASK_OCTET_1,
    P_TIME_ZONE,
    P_USER_PASSWORD,
    P_VLAN_PRIORITY,
    P_VLAN_TAG,
    P_XML_CONFIG_PASSWORD,
    XML_CONFIG_EXTENSION,
    XML_CONFIG_PREFIX,
    sip_account_p_values,
    sip_server_value,
)
from .models import (
    LineKeyConfig,
    LineKeyMode,
    PhoneConfig,
    SIPAccountConfig,
)

logger = logging.getLogger("freesdn.adapters.grandstream.provisioner")

# A key mode as the phone's CONFIG holds it (pks.vpk.N.keyMode; the provisioning file).
# Read back on the lab GXP2170 (2026-12-09) after saving each mode through the phone's
# own key API. SPEED_DIAL_BLF is not a mode this phone offers, so it has no entry.
LINE_KEY_CONFIG_MODES: dict[LineKeyMode, str] = {
    LineKeyMode.NONE: "-1",
    LineKeyMode.LINE: "0",
    LineKeyMode.SPEED_DIAL: "10",
    LineKeyMode.BLF: "11",
    LineKeyMode.PRESENCE: "12",
    LineKeyMode.DIAL_DTMF: "15",
}

# The same modes as the phone's live key table numbers them (api-mpk_download and
# api-save_mpk "TypeMode"). Not the config codes: BLF is 3 here and 11 in the config,
# and table code 11 is Call Park (config 19), found by saving it on the lab phone.
LINE_KEY_TABLE_MODES: dict[LineKeyMode, int] = {
    LineKeyMode.NONE: -1,
    LineKeyMode.LINE: 0,
    LineKeyMode.SPEED_DIAL: 2,
    LineKeyMode.BLF: 3,
    LineKeyMode.PRESENCE: 4,
    LineKeyMode.DIAL_DTMF: 7,
}


def _octets(first: int, address: str) -> dict[str, str]:
    """An IPv4 address as the phone keeps it: four P-values from ``first``, one octet each."""
    try:
        octets = ipaddress.IPv4Address(address.strip()).packed
    except ValueError:
        raise ValueError(f"{address!r} is not an IPv4 address") from None
    return {f"P{first + i}": str(octet) for i, octet in enumerate(octets)}


def line_key_p_values(key_index: int) -> tuple[str, str, str, str]:
    """The (mode, account, description, value) P-values of line key ``key_index`` (1-48)."""
    if not 1 <= key_index <= LINE_KEY_MAX:
        raise ValueError(f"Line key {key_index} is outside 1-{LINE_KEY_MAX}")
    if key_index <= LINE_KEY_PAIRED_COUNT:
        mode, description = (p + 2 * (key_index - 1) for p in LINE_KEY_FIRST_PAIRED)
        return f"P{mode}", f"P{mode + 1}", f"P{description}", f"P{description + 1}"
    base = LINE_KEY_BLOCK_BASE + 4 * (key_index - LINE_KEY_PAIRED_COUNT - 1)
    return f"P{base}", f"P{base + 1}", f"P{base + 2}", f"P{base + 3}"


# Transport → P-value
_TRANSPORT_MAP = {
    "UDP": "0",
    "TCP": "1",
    "TLS": "2",
}


class GrandstreamProvisioner:
    """
    Generates XML provisioning files for Grandstream phones.

    Usage::

        provisioner = GrandstreamProvisioner(
            freesdn_provision_url="http://192.168.1.105:8080/provision",
        )
        config = PhoneConfig(
            accounts=[SIPAccountConfig(sip_server="pbx.local", sip_user_id="1001", ...)],
            line_keys=[LineKeyConfig(key_index=1, mode=LineKeyMode.BLF, value="1002")],
        )
        xml = provisioner.generate_config_xml(config)
        filename = provisioner.get_config_filename("00:0B:82:12:34:56")
    """

    def __init__(
        self,
        freesdn_provision_url: str = "",
        provision_protocol: str = "HTTP",
    ):
        self.freesdn_provision_url = freesdn_provision_url
        self.provision_protocol = provision_protocol

    # ── main entry point ───────────────────────────────────────────────

    def generate_config_xml(
        self,
        config: PhoneConfig,
        *,
        include_provisioning: bool = True,
        pretty: bool = True,
    ) -> str:
        """
        Generate a complete XML provisioning file.

        Returns:
            XML string ready to serve to the phone.
        """
        p_values = self.generate_p_values(config, include_provisioning=include_provisioning)
        return self._build_xml(p_values, pretty=pretty)

    def generate_p_values(
        self, config: PhoneConfig, *, include_provisioning: bool = True
    ) -> dict[str, str]:
        """The P-values of ``config``: what the provisioning file holds, and what
        ``GrandstreamAdapter.provision_phone`` pushes to a reachable phone."""
        p_values: dict[str, str] = {}

        # Accounts
        for account in config.accounts:
            p_values.update(self._account_to_p_values(account))

        # Line keys
        for key in config.line_keys:
            p_values.update(self._line_key_to_p_values(key))

        # Network
        if config.network:
            p_values.update(self._network_to_p_values(config))

        # General settings
        if config.admin_password:
            p_values[P_ADMIN_PASSWORD] = config.admin_password
        if config.user_password:
            p_values[P_USER_PASSWORD] = config.user_password
        if config.timezone:
            p_values[P_TIME_ZONE] = config.timezone
        if config.ntp_server:
            p_values[P_NTP_SERVER] = config.ntp_server
        if config.ring_volume is not None:
            p_values[P_RING_VOLUME] = str(config.ring_volume)
        if config.lcd_brightness is not None:
            p_values[P_LCD_BRIGHTNESS] = str(config.lcd_brightness)

        # Provisioning settings
        if include_provisioning and self.freesdn_provision_url:
            p_values.update(self._provisioning_p_values(config))

        # Raw overrides (last, so they win)
        if config.raw_p_values:
            p_values.update(config.raw_p_values)

        return p_values

    def generate_minimal_registration_xml(
        self,
        sip_server: str,
        extension: str,
        password: str,
        *,
        display_name: str = "",
        account_index: int = 0,
        pretty: bool = True,
    ) -> str:
        """
        Generate a minimal XML file that just registers an extension.

        Useful for quick provisioning without full PhoneConfig.
        """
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
        return self.generate_config_xml(config, include_provisioning=False, pretty=pretty)

    # ── filename helpers ───────────────────────────────────────────────

    @staticmethod
    def get_config_filename(mac_address: str) -> str:
        """
        Get the config filename for a MAC address.

        E.g. ``00:0B:82:12:34:56`` → ``cfg000b82123456.xml``
        """
        mac_clean = re.sub(r"[^0-9a-fA-F]", "", mac_address).lower()
        return f"{XML_CONFIG_PREFIX}{mac_clean}{XML_CONFIG_EXTENSION}"

    @staticmethod
    def normalize_mac(mac_address: str) -> str:
        """Normalize MAC to lowercase no-separator format."""
        return re.sub(r"[^0-9a-fA-F]", "", mac_address).lower()

    # ── internal: P-value converters ───────────────────────────────────

    def _account_to_p_values(self, account: SIPAccountConfig) -> dict[str, str]:
        """Convert a SIPAccountConfig to P-values."""
        # Account 1 uses base P-values; additional accounts use offsets
        # For simplicity, account 0 = base values, account 1+ need model-specific offsets
        # This implementation covers Account 1 (index 0) directly
        idx = account.account_index

        p: dict[str, str] = {}

        if idx == 0:
            p[P_ACCOUNT_ACTIVE] = "1" if account.active else "0"
            p[P_ACCOUNT_NAME] = account.account_name or account.display_name
            p[P_SIP_SERVER] = sip_server_value(account.sip_server, account.sip_server_port)
            if account.outbound_proxy:
                p[P_OUTBOUND_PROXY] = account.outbound_proxy
            p[P_SIP_USER_ID] = account.sip_user_id
            p[P_AUTH_ID] = account.auth_id or account.sip_user_id
            p[P_AUTH_PASSWORD] = account.auth_password
            p[P_DISPLAY_NAME] = account.display_name or account.sip_user_id
            p[P_SIP_TRANSPORT] = _TRANSPORT_MAP.get(account.transport.upper(), "0")
            p[P_REGISTER_EXPIRY] = str(account.register_expiry)

            # Codecs
            codec_p_values = [P_PREFERRED_CODEC_1, "P58", "P59", "P60", "P61"]
            for i, codec_name in enumerate(account.preferred_codecs[:5]):
                codec_val = CODEC_MAP.get(codec_name)
                if codec_val is not None and i < len(codec_p_values):
                    p[codec_p_values[i]] = str(codec_val)
        else:
            # Accounts 2 to 6 have their own block (sip_account_p_values); this used to
            # write nothing for them. Transport, expiry and codecs keep the account's own
            # defaults there (not mapped). Past the mapped accounts this raises.
            keys = sip_account_p_values(idx + 1)
            p[keys["enable"]] = "1" if account.active else "0"
            p[keys["account_name"]] = account.account_name or account.display_name
            p[keys["server"]] = sip_server_value(account.sip_server, account.sip_server_port)
            if account.outbound_proxy:
                p[keys["outbound_proxy"]] = account.outbound_proxy
            p[keys["user_id"]] = account.sip_user_id
            p[keys["auth_id"]] = account.auth_id or account.sip_user_id
            p[keys["password"]] = account.auth_password
            p[keys["display_name"]] = account.display_name or account.sip_user_id

        return p

    def _line_key_to_p_values(self, key: LineKeyConfig) -> dict[str, str]:
        """Convert a LineKeyConfig to the phone's key P-values (see ``line_key_p_values``).

        A mode the phone does not offer, or a key it does not have, raises ValueError:
        an unknown mode used to become "0", which on this phone makes the key a line.
        These values reach the phone's keys through provisioning; a live change goes
        through the phone's key API instead (``GrandstreamAdapter.configure_blf_keys``).
        """
        mode = LINE_KEY_CONFIG_MODES.get(key.mode)
        if mode is None:
            raise ValueError(f"Line key mode {key.mode!s} is not one the phone offers")
        mode_p, account_p, description_p, value_p = line_key_p_values(key.key_index)
        return {
            mode_p: mode,
            account_p: str(key.account_index),
            description_p: key.label,
            value_p: key.value,
        }

    def _network_to_p_values(self, config: PhoneConfig) -> dict[str, str]:
        """Convert network config to P-values."""
        p: dict[str, str] = {}
        net = config.network

        ip_mode_map = {"DHCP": "0", "Static": "1", "PPPoE": "2"}
        p[P_IP_MODE] = ip_mode_map.get(net.ip_mode, "0")

        if net.ip_mode == "Static":
            if net.static_ip:
                p.update(_octets(P_STATIC_IP_OCTET_1, net.static_ip))
            if net.subnet_mask:
                p.update(_octets(P_SUBNET_MASK_OCTET_1, net.subnet_mask))
            if net.gateway:
                p.update(_octets(P_DEFAULT_GATEWAY_OCTET_1, net.gateway))
        if net.dns1:
            p.update(_octets(P_DNS_1_OCTET_1, net.dns1))
        if net.dns2:
            p.update(_octets(P_DNS_2_OCTET_1, net.dns2))

        if net.voice_vlan_id is not None:
            p[P_VLAN_TAG] = str(net.voice_vlan_id)
        if net.voice_vlan_priority is not None:
            p[P_VLAN_PRIORITY] = str(net.voice_vlan_priority)
        if net.data_vlan_id is not None:
            p[P_PC_VLAN_TAG] = str(net.data_vlan_id)
        if net.data_vlan_priority is not None:
            p[P_PC_VLAN_PRIORITY] = str(net.data_vlan_priority)

        return p

    def _provisioning_p_values(self, config: PhoneConfig) -> dict[str, str]:
        """Build P-values for auto-provisioning settings."""
        p: dict[str, str] = {}

        protocol_map = {"TFTP": "0", "HTTP": "1", "HTTPS": "2", "FTP": "4"}
        p[P_PROVISION_PROTOCOL] = protocol_map.get(self.provision_protocol.upper(), "1")
        p[P_PROVISION_SERVER] = self.freesdn_provision_url
        p[P_AUTO_PROVISION] = "1"
        p[P_PROVISION_INTERVAL] = str(config.provisioning.provision_interval)

        if config.provisioning.xml_password:
            p[P_XML_CONFIG_PASSWORD] = config.provisioning.xml_password

        return p

    # ── internal: XML builder ──────────────────────────────────────────

    @staticmethod
    def _build_xml(p_values: dict[str, str], *, pretty: bool = True) -> str:
        """
        Build the Grandstream provisioning XML from P-values.

        Output format::

            <?xml version="1.0" encoding="UTF-8"?>
            <gs_provision version="1">
              <config version="1">
                <P35>1001</P35>
                ...
              </config>
            </gs_provision>
        """
        # Raw overrides are user-controlled. ElementTree escapes text, but does
        # not validate tag names or reject XML 1.0 control characters itself.
        for key, value in p_values.items():
            if re.fullmatch(r"P[0-9]{1,10}", key) is None:
                raise ValueError("Provisioning keys must be P followed by 1-10 digits")
            if any(
                not (
                    char in "\t\n\r"
                    or 0x20 <= ord(char) <= 0xD7FF
                    or 0xE000 <= ord(char) <= 0xFFFD
                    or 0x10000 <= ord(char) <= 0x10FFFF
                )
                for char in value
            ):
                raise ValueError("Provisioning values must contain valid XML 1.0 characters")

        root = Element("gs_provision", version="1")
        config_el = SubElement(root, "config", version="1")

        for key in sorted(p_values.keys(), key=_p_sort_key):
            el = SubElement(config_el, key)
            el.text = p_values[key]

        if pretty:
            # Format the tree we constructed; do not reparse serialized XML.
            indent(root, space="  ")
        return tostring(root, encoding="unicode", xml_declaration=True)


def _p_sort_key(p_name: str) -> int:
    """Sort P-values numerically (P2 < P10 < P35)."""
    digits = re.sub(r"[^0-9]", "", p_name)
    return int(digits) if digits else 0
