# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN — pfSense REST API v2 models
=======================================

Pydantic models of the objects the pfSense REST API package v2 (pfrest 2.x)
returns, with the field names of the package's OpenAPI schemas (release
2.11.1). The client unwraps the ``{code, status, response_id, message, data}``
envelope, so these describe ``data`` items.

* ``id`` on a list item is its position in the config array (interfaces and
  DHCP servers: the config key, such as ``lan`` or ``opt1``). It is NOT a
  stable identity: the client resolves it from a stable key right before
  every update or delete.
* Unknown fields are ignored, so a package release that adds fields still
  parses.
* Secrets the API can return (WireGuard private and pre-shared keys, IPsec
  pre-shared keys) are deliberately not modelled.
* pfSense v2 names some fields ``if``; the models expose them as ``if_``
  (populated from ``if``).
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

#: A v2 object id: a config-array position, or a config key (``lan``).
ObjectId = int | str | None


class PfSenseModel(BaseModel):
    """Base: ignore unknown fields, accept ``if_`` or ``if``."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)


# ═══════════════════════════════════════════════════════════════════════════════
# System
# ═══════════════════════════════════════════════════════════════════════════════


class SystemStatus(PfSenseModel):
    """GET /status/system (usage fields are percentages)."""

    platform: str | None = None
    serial: str | None = None
    netgate_id: str | None = None
    uptime: str | None = None
    bios_vendor: str | None = None
    bios_version: str | None = None
    bios_date: str | None = None
    cpu_model: str | None = None
    cpu_count: int | None = None
    cpu_load_avg: list[float] = Field(default_factory=list)
    cpu_usage: float | None = None
    mbuf_usage: float | None = None
    mem_usage: float | None = None
    swap_usage: float | None = None
    disk_usage: float | None = None
    temp_c: float | None = None
    temp_f: float | None = None


class SystemVersion(PfSenseModel):
    """GET /system/version."""

    version: str | None = None
    base: str | None = None
    patch: str | None = None
    buildtime: str | None = None


class SystemHostname(PfSenseModel):
    """GET /system/hostname."""

    hostname: str = ""
    domain: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
# Interfaces
# ═══════════════════════════════════════════════════════════════════════════════


class NetworkInterface(PfSenseModel):
    """GET /interfaces item: an interface assignment (``id`` = wan/lan/optN)."""

    id: ObjectId = None
    if_: str = Field(default="", alias="if")  # the real interface, e.g. igb0.100
    enable: bool = False
    descr: str = ""
    spoofmac: str = ""
    mtu: int | None = None
    mss: int | None = None
    media: str = ""
    blockpriv: bool = False
    blockbogons: bool = False
    typev4: str = ""  # static | dhcp | none
    ipaddr: str = ""
    subnet: int | None = None
    gateway: str | None = None
    typev6: str | None = None  # staticv6 | dhcp6 | slaac | 6rd | track6 | 6to4 | none
    ipaddrv6: str = ""
    subnetv6: int | None = None
    gatewayv6: str | None = None


class InterfaceStats(PfSenseModel):
    """GET /status/interfaces item."""

    name: str | None = None
    descr: str | None = None
    hwif: str | None = None
    macaddr: str | None = None
    mtu: str | None = None
    enable: bool = False
    status: str | None = None
    ipaddr: str | None = None
    subnet: str | None = None
    ipaddrv6: str | None = None
    subnetv6: str | None = None
    media: str | None = None
    gateway: str | None = None
    gatewayv6: str | None = None
    inerrs: int = 0
    outerrs: int = 0
    collisions: int = 0
    inbytes: int = 0
    outbytes: int = 0
    inpkts: int = 0
    outpkts: int = 0


class InterfaceVLAN(PfSenseModel):
    """GET /interface/vlans item; addressed by ``if`` + ``tag``."""

    id: ObjectId = None
    if_: str = Field(default="", alias="if")  # parent interface
    tag: int = 0
    vlanif: str | None = None  # read-only, e.g. igb0.100
    pcp: int | None = None
    descr: str = ""


class ARPEntry(PfSenseModel):
    """GET /diagnostics/arp_table item."""

    hostname: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None
    interface: str | None = None
    type: str | None = None
    permanent: bool | None = None
    expires: str | None = None


# ═══════════════════════════════════════════════════════════════════════════════
# Firewall
# ═══════════════════════════════════════════════════════════════════════════════


class FirewallRule(PfSenseModel):
    """GET /firewall/rules item; addressed by ``tracker``."""

    id: ObjectId = None
    tracker: int | None = None
    type: str = ""  # pass | block | reject
    interface: list[str] = Field(default_factory=list)
    ipprotocol: str = ""  # inet | inet6 | inet46
    protocol: str | None = None  # null = any
    source: str = ""
    source_port: str | None = None
    destination: str = ""
    destination_port: str | None = None
    descr: str = ""
    disabled: bool = False
    log: bool = False
    statetype: str = ""
    gateway: str | None = None
    sched: str | None = None
    floating: bool = False
    quick: bool = False
    direction: str = ""  # any | in | out (floating rules)
    associated_rule_id: str | None = None
    created_time: int | None = None
    updated_time: int | None = None


class FirewallAlias(PfSenseModel):
    """GET /firewall/aliases item; addressed by ``name``."""

    id: ObjectId = None
    name: str = ""
    type: str = ""  # host | network | port
    descr: str = ""
    address: list[str] = Field(default_factory=list)
    detail: list[str] = Field(default_factory=list)


class PortForward(PfSenseModel):
    """GET /firewall/nat/port_forwards item."""

    id: ObjectId = None
    interface: str = ""
    ipprotocol: str = ""
    protocol: str = ""
    source: str = ""
    source_port: str | None = None
    destination: str = ""
    destination_port: str | None = None
    target: str = ""
    local_port: str = ""
    disabled: bool = False
    nordr: bool = False
    nosync: bool = False
    descr: str = ""
    natreflection: str | None = None
    associated_rule_id: str = ""


class OutboundNATMapping(PfSenseModel):
    """GET /firewall/nat/outbound/mappings item."""

    id: ObjectId = None
    interface: str = ""
    protocol: str | None = None
    disabled: bool = False
    nonat: bool = False
    source: str = ""
    source_port: str | None = None
    destination: str = ""
    destination_port: str | None = None
    target: str = ""
    target_subnet: int | None = None
    nat_port: str = ""
    static_nat_port: bool = False
    descr: str = ""


class OneToOneNATMapping(PfSenseModel):
    """GET /firewall/nat/one_to_one/mappings item."""

    id: ObjectId = None
    interface: str = ""
    disabled: bool = False
    nobinat: bool = False
    natreflection: str | None = None
    ipprotocol: str = ""
    external: str = ""
    source: str = ""
    destination: str = ""
    descr: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
# DHCP
# ═══════════════════════════════════════════════════════════════════════════════


class DHCPServer(PfSenseModel):
    """GET /services/dhcp_servers item (``id`` = interface id, e.g. ``lan``)."""

    id: ObjectId = None
    interface: str = ""
    enable: bool = False
    range_from: str = ""
    range_to: str = ""
    domain: str = ""
    gateway: str = ""
    dnsserver: list[str] = Field(default_factory=list)
    ntpserver: list[str] = Field(default_factory=list)
    defaultleasetime: int | None = None
    maxleasetime: int | None = None
    staticarp: bool = False
    denyunknown: str | None = None  # enabled | class


class DHCPServerStaticMapping(PfSenseModel):
    """GET /services/dhcp_server/static_mappings item; addressed by ``mac``
    within its DHCP server (``parent_id``)."""

    id: ObjectId = None
    parent_id: ObjectId = None
    mac: str = ""
    ipaddr: str | None = None
    cid: str | None = None
    hostname: str | None = None
    domain: str = ""
    gateway: str = ""
    dnsserver: list[str] = Field(default_factory=list)
    arp_table_static_entry: bool = False
    descr: str = ""


class DHCPServerLease(PfSenseModel):
    """GET /status/dhcp_server/leases item."""

    ip: str | None = None
    mac: str | None = None
    hostname: str | None = None
    if_: str | None = Field(default=None, alias="if")
    starts: str | None = None
    ends: str | None = None
    active_status: str | None = None
    online_status: str | None = None
    descr: str | None = None


# ═══════════════════════════════════════════════════════════════════════════════
# DNS resolver (Unbound)
# ═══════════════════════════════════════════════════════════════════════════════


class DNSResolverHostOverride(PfSenseModel):
    """GET /services/dns_resolver/host_overrides item; addressed by
    ``host`` + ``domain``."""

    id: ObjectId = None
    host: str = ""
    domain: str = ""
    ip: list[str] = Field(default_factory=list)
    descr: str = ""


# ═══════════════════════════════════════════════════════════════════════════════
# Routing
# ═══════════════════════════════════════════════════════════════════════════════


class StaticRoute(PfSenseModel):
    """GET /routing/static_routes item."""

    id: ObjectId = None
    network: str = ""
    gateway: str = ""
    descr: str = ""
    disabled: bool = False


class RoutingGateway(PfSenseModel):
    """GET /routing/gateways item."""

    id: ObjectId = None
    name: str = ""
    descr: str = ""
    disabled: bool = False
    ipprotocol: str = ""
    interface: str = ""
    gateway: str = ""
    monitor: str | None = None
    monitor_disable: bool = False
    weight: int | None = None


class RoutingGatewayStatus(PfSenseModel):
    """GET /status/gateways item."""

    name: str | None = None
    srcip: str | None = None
    monitorip: str | None = None
    delay: float | None = None
    stddev: float | None = None
    loss: float | None = None
    status: str | None = None
    substatus: str | None = None


# ═══════════════════════════════════════════════════════════════════════════════
# VPN
# ═══════════════════════════════════════════════════════════════════════════════


class WireGuardTunnel(PfSenseModel):
    """GET /vpn/wireguard/tunnels item (private key not modelled)."""

    id: ObjectId = None
    name: str | None = None
    enabled: bool = False
    descr: str = ""
    listenport: str = ""
    publickey: str | None = None
    mtu: int | None = None


class WireGuardPeer(PfSenseModel):
    """GET /vpn/wireguard/peers item (pre-shared key not modelled)."""

    id: ObjectId = None
    enabled: bool = False
    tun: str = ""
    endpoint: str | None = None
    port: str = ""
    descr: str = ""
    persistentkeepalive: int | None = None
    publickey: str = ""


class IPsecPhase1(PfSenseModel):
    """GET /vpn/ipsec/phase1s item (pre-shared key not modelled)."""

    id: ObjectId = None
    ikeid: int | None = None
    descr: str = ""
    disabled: bool = False
    iketype: str = ""
    mode: str = ""
    protocol: str = ""
    interface: str = ""
    remote_gateway: str = ""
    authentication_method: str = ""


class OpenVPNServerStatus(PfSenseModel):
    """GET /status/openvpn/servers item."""

    name: str | None = None
    mode: str | None = None
    port: str | None = None
    vpnid: int | None = None


class OpenVPNClientStatus(PfSenseModel):
    """GET /status/openvpn/clients item."""

    name: str | None = None
    port: str | None = None
    vpnid: int | None = None
    status: str | None = None
    state: str | None = None
    connect_time: str | None = None
    virtual_addr: str | None = None
    remote_host: str | None = None
    remote_port: str | None = None


# ═══════════════════════════════════════════════════════════════════════════════
# Services and logs
# ═══════════════════════════════════════════════════════════════════════════════


class Service(PfSenseModel):
    """GET /status/services item; addressed by ``name``."""

    id: ObjectId = None
    name: str = ""
    description: str | None = None
    enabled: bool | None = None
    status: bool | None = None  # True = running


class LogEntry(PfSenseModel):
    """GET /status/logs/system or /status/logs/firewall item."""

    id: ObjectId = None
    text: str = ""
