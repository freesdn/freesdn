# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Application Classifier (DPI)
==========================================

Port+protocol based traffic classification with O(1) lookup.
Classifies NetFlow records into application names and categories.
"""

import logging
from collections.abc import Sequence
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.collector.models import (
    AppCategory,
    ApplicationClassificationRule,
)

logger = logging.getLogger(__name__)


# Built-in classification rules: (protocol, port) → (app_name, category)
BUILTIN_RULES: list[tuple[int, int, str, str]] = [
    # Web
    (6, 80, "HTTP", AppCategory.WEB),
    (6, 443, "HTTPS", AppCategory.WEB),
    (6, 8080, "HTTP Proxy", AppCategory.WEB),
    (6, 8443, "HTTPS Alt", AppCategory.WEB),
    # DNS
    (17, 53, "DNS", AppCategory.DNS),
    (6, 53, "DNS/TCP", AppCategory.DNS),
    (6, 853, "DNS-over-TLS", AppCategory.DNS),
    (17, 853, "DNS-over-TLS", AppCategory.DNS),
    # Email
    (6, 25, "SMTP", AppCategory.EMAIL),
    (6, 465, "SMTPS", AppCategory.EMAIL),
    (6, 587, "SMTP Submission", AppCategory.EMAIL),
    (6, 110, "POP3", AppCategory.EMAIL),
    (6, 995, "POP3S", AppCategory.EMAIL),
    (6, 143, "IMAP", AppCategory.EMAIL),
    (6, 993, "IMAPS", AppCategory.EMAIL),
    # Conferencing / VoIP
    (17, 3478, "STUN/TURN", AppCategory.CONFERENCING),
    (17, 3479, "STUN/TURN", AppCategory.CONFERENCING),
    (17, 3480, "STUN/TURN", AppCategory.CONFERENCING),
    (17, 19302, "Google STUN", AppCategory.CONFERENCING),
    (17, 8801, "Zoom Media", AppCategory.CONFERENCING),
    (17, 8802, "Zoom Media", AppCategory.CONFERENCING),
    (6, 8801, "Zoom Signaling", AppCategory.CONFERENCING),
    # VoIP
    (6, 5060, "SIP", AppCategory.VOIP),
    (17, 5060, "SIP", AppCategory.VOIP),
    (6, 5061, "SIP/TLS", AppCategory.VOIP),
    (17, 5004, "RTP", AppCategory.VOIP),
    # Streaming
    (6, 1935, "RTMP", AppCategory.STREAMING),
    (6, 554, "RTSP", AppCategory.STREAMING),
    (17, 554, "RTSP", AppCategory.STREAMING),
    # File Transfer
    (6, 21, "FTP", AppCategory.FILE_TRANSFER),
    (6, 22, "SSH/SFTP", AppCategory.FILE_TRANSFER),
    (6, 445, "SMB", AppCategory.FILE_TRANSFER),
    (6, 139, "NetBIOS/SMB", AppCategory.FILE_TRANSFER),
    (6, 2049, "NFS", AppCategory.FILE_TRANSFER),
    # Database
    (6, 3306, "MySQL", AppCategory.DATABASE),
    (6, 5432, "PostgreSQL", AppCategory.DATABASE),
    (6, 27017, "MongoDB", AppCategory.DATABASE),
    (6, 6379, "Redis", AppCategory.DATABASE),
    (6, 1433, "MSSQL", AppCategory.DATABASE),
    (6, 1521, "Oracle", AppCategory.DATABASE),
    # VPN
    (17, 1194, "OpenVPN", AppCategory.VPN_TUNNEL),
    (17, 4500, "IPsec NAT-T", AppCategory.VPN_TUNNEL),
    (17, 500, "IKE", AppCategory.VPN_TUNNEL),
    (17, 51820, "WireGuard", AppCategory.VPN_TUNNEL),
    # Infrastructure
    (17, 123, "NTP", AppCategory.INFRASTRUCTURE),
    (17, 161, "SNMP", AppCategory.INFRASTRUCTURE),
    (17, 162, "SNMP Trap", AppCategory.INFRASTRUCTURE),
    (6, 179, "BGP", AppCategory.INFRASTRUCTURE),
    (17, 514, "Syslog", AppCategory.INFRASTRUCTURE),
    (17, 67, "DHCP Server", AppCategory.INFRASTRUCTURE),
    (17, 68, "DHCP Client", AppCategory.INFRASTRUCTURE),
    (17, 69, "TFTP", AppCategory.INFRASTRUCTURE),
    # Security
    (6, 1812, "RADIUS Auth", AppCategory.SECURITY),
    (17, 1812, "RADIUS Auth", AppCategory.SECURITY),
    (6, 1813, "RADIUS Acct", AppCategory.SECURITY),
    (17, 1813, "RADIUS Acct", AppCategory.SECURITY),
    (6, 389, "LDAP", AppCategory.SECURITY),
    (6, 636, "LDAPS", AppCategory.SECURITY),
    (6, 88, "Kerberos", AppCategory.SECURITY),
    # Gaming
    (17, 27015, "Steam/Valve", AppCategory.GAMING),
    (17, 3074, "Xbox Live", AppCategory.GAMING),
    (17, 3478, "PlayStation", AppCategory.GAMING),
    # IoT
    (6, 1883, "MQTT", AppCategory.IOT),
    (6, 8883, "MQTT/TLS", AppCategory.IOT),
    (17, 5683, "CoAP", AppCategory.IOT),
]


#: (destination, protocol or None for any, ports or none for any, (name, category))
_DestRule = tuple[IPv4Network | IPv6Network, int | None, list[range], tuple[str, str]]


def _dest_rule(rule: ApplicationClassificationRule) -> _DestRule:
    ports = []
    if rule.port is not None:
        ports.append(range(rule.port, rule.port + 1))
    if rule.port_range_start is not None and rule.port_range_end is not None:
        ports.append(range(rule.port_range_start, rule.port_range_end + 1))
    network = ip_network(str(rule.dest_ip_pattern), strict=False)
    return network, rule.protocol, ports, (rule.name, rule.app_category)


class ApplicationClassifier:
    """
    Port+protocol based traffic classification with O(1) lookup.

    Usage:
        classifier = ApplicationClassifier()
        await classifier.load_rules(session)
        app_name, app_category = classifier.classify(6, 443)
        # → ("HTTPS", "web")
    """

    def __init__(self) -> None:
        # (protocol, port) → (app_name, app_category). Built-ins plus any
        # system-wide custom rules; the fallback for every organization.
        self._port_map: dict[tuple[int, int], tuple[str, str]] = {}
        # organization_id → its own overrides, consulted before _port_map.
        #
        # The NetFlow receiver is ONE process-wide UDP listener serving every
        # organization, so it has no single org to load rules for. It called
        # ``load_rules(db)`` with no organization_id, which takes the
        # ``else`` branch below and filters to ``is_system`` only -- so every
        # rule an operator created through the API was loaded by nothing and
        # classified nothing. The rule appeared in the list, said "enabled",
        # and did not exist as far as traffic was concerned.
        #
        # A per-org map is what lets one shared listener honour them without
        # letting org A's naming leak onto org B's flows.
        self._org_port_maps: dict[UUID, dict[tuple[int, int], tuple[str, str]]] = {}
        # Rules for one destination, by organization (None: the system's), best first:
        # they cannot be a key of the maps above, and there they named every flow of
        # their port, whatever its destination (E391).
        self._dest_rules: dict[UUID | None, list[_DestRule]] = {}
        self._loaded: bool = False

    async def load_rules(self, session: AsyncSession, organization_id: UUID | None = None) -> None:
        """Load all rules into memory, in place of the ones loaded before.

        Called at startup and after each write of flows, so a rule made, changed or
        deleted in the API counts from the next minute (E391). A read that fails keeps
        the rules in use.
        """
        custom_rules: Sequence[ApplicationClassificationRule] = ()
        try:
            query = (
                select(ApplicationClassificationRule)
                .where(ApplicationClassificationRule.enabled)
                .order_by(
                    ApplicationClassificationRule.priority.desc()
                )  # higher priority last = overrides
            )
            if organization_id is not None:
                query = query.where(
                    or_(
                        ApplicationClassificationRule.is_system,
                        ApplicationClassificationRule.organization_id == organization_id,
                    )
                )
            # No organization_id means "load for everyone" -- the shared
            # NetFlow listener's case. It used to mean "system rules only",
            # which is what made every operator-created rule inert.
            result = await session.execute(query)
            custom_rules = result.scalars().all()
        except Exception:
            logger.warning("Failed to load custom DPI rules from DB", exc_info=True)
            if self._loaded:
                return

        # 1. Built-in rules
        self._port_map = {(p, port): (name, cat) for p, port, name, cat in BUILTIN_RULES}
        self._org_port_maps = {}
        self._dest_rules = {}

        # 2. Custom rules from the DB (override built-in by priority)
        try:
            for rule in custom_rules:
                # A system rule is the global fallback; an org's rule goes in
                # that org's own map so it cannot rename another tenant's
                # traffic.
                if rule.is_system or rule.organization_id is None:
                    target = self._port_map
                elif organization_id is not None:
                    # Loading for one specific org: keep the historical
                    # behaviour of folding its rules into the flat map.
                    target = self._port_map
                else:
                    target = self._org_port_maps.setdefault(rule.organization_id, {})

                # A rule without a protocol is for TCP and UDP.
                protocols = (6, 17) if rule.protocol is None else (rule.protocol,)
                if rule.dest_ip_pattern:
                    shared = target is self._port_map
                    owner = None if shared else rule.organization_id
                    self._dest_rules.setdefault(owner, []).insert(0, _dest_rule(rule))
                    continue
                if rule.port is not None:
                    for proto in protocols:
                        target[(proto, rule.port)] = (rule.name, rule.app_category)
                # Handle port ranges
                if rule.port_range_start is not None and rule.port_range_end is not None:
                    range_size = rule.port_range_end - rule.port_range_start + 1
                    if range_size > 1000:
                        logger.warning(
                            "Skipping rule %s: port range too large (%d)", rule.name, range_size
                        )
                        continue
                    for proto in protocols:
                        for p in range(rule.port_range_start, rule.port_range_end + 1):
                            target[(proto, p)] = (rule.name, rule.app_category)

            logger.debug(
                "Application classifier loaded: %d rules (%d built-in + %d custom)",
                len(self._port_map),
                len(BUILTIN_RULES),
                len(custom_rules),
            )
        except Exception:
            logger.warning("Failed to apply custom DPI rules", exc_info=True)

        self._loaded = True

    def classify(
        self,
        protocol: int,
        dest_port: int | None,
        organization_id: UUID | None = None,
        dest_ip: str | None = None,
    ) -> tuple[str | None, str | None]:
        """
        O(1) lookup: returns (app_name, app_category) or (None, None).

        A rule for one destination is asked first, before the same organization's
        rules for a port.

        An organization's own rules win over the built-in / system map, which
        is the point of letting an operator define one. Passing no
        organization_id consults the shared map only -- the historical
        behaviour, kept so existing callers are unaffected.
        """
        if dest_port is None:
            return (None, None)
        key = (protocol, dest_port)
        if organization_id is not None:
            if named := self._by_destination(organization_id, protocol, dest_port, dest_ip):
                return named
            org_map = self._org_port_maps.get(organization_id)
            if org_map is not None and key in org_map:
                return org_map[key]
        if named := self._by_destination(None, protocol, dest_port, dest_ip):
            return named
        return self._port_map.get(key, (None, None))

    def _by_destination(
        self, owner: UUID | None, protocol: int, dest_port: int, dest_ip: str | None
    ) -> tuple[str, str] | None:
        rules = self._dest_rules.get(owner)
        if not rules or not dest_ip:
            return None
        address = ip_address(dest_ip)
        for network, proto, ports, name in rules:
            if (
                address in network
                and proto in (None, protocol)
                and (not ports or any(dest_port in r for r in ports))
            ):
                return name
        return None

    @property
    def is_loaded(self) -> bool:
        return self._loaded

    def rule_count(self) -> int:
        return (
            len(self._port_map)
            + sum(len(m) for m in self._org_port_maps.values())
            + sum(len(r) for r in self._dest_rules.values())
        )


async def seed_builtin_rules(session: AsyncSession) -> int:
    """Seed built-in classification rules into the database (idempotent)."""
    existing = await session.execute(
        select(ApplicationClassificationRule.id).where(
            ApplicationClassificationRule.is_system,
        )
    )
    if existing.scalars().first():
        return 0  # Already seeded

    count = 0
    for proto, port, name, category in BUILTIN_RULES:
        rule = ApplicationClassificationRule(
            organization_id=None,
            name=name,
            app_category=category,
            protocol=proto,
            port=port,
            is_system=True,
            priority=50,
            enabled=True,
        )
        session.add(rule)
        count += 1

    await session.flush()
    logger.info("Seeded %d built-in DPI classification rules", count)
    return count
