# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Gateway write bodies in each vendor's own field names.

The gateway API takes one body per resource (``AliasRequest``,
``PortForwardRequest`` ...). Firewall rules were translated per vendor; every
other write reached the adapter in the API's names, which neither pfSense (REST
API package v2) nor OPNsense uses, so an alias lost its members, a host override
its address and a route its description. ``vendor_body`` returns the body the
vendor's API expects.

pfSense names come from the pfREST v2.11.1 OpenAPI schemas (FirewallAlias,
PortForward, DNSResolverHostOverride, DNSResolverDomainOverride,
DHCPServerStaticMapping, StaticRoute, WireGuardTunnel, WireGuardPeer, OpenVPNServer,
OpenVPNClient). OPNsense
names come from its MVC models (Firewall/Alias, Unbound hosts and domains, Routes,
WireGuard servers and clients, source NAT: the same names the verified readers use; TrafficShaper pipes,
queues and rules and IDS general settings from its models in OPNsense core
stable/26.7; port forwards from ``Firewall/DNat.xml`` on the lab's 26.7). Writes
whose OPNsense endpoint is still unconfirmed on 26.7 (DHCP static mappings) and
the vendors whose adapters read the API's names themselves (MikroTik, OpenWrt)
pass through unchanged.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from ipaddress import ip_address
from typing import Any

Body = dict[str, Any]


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def _flag(value: Any) -> str:
    """OPNsense booleans are "1" / "0"."""
    return "1" if value is None or bool(value) else "0"


def _enabled(body: Body) -> bool:
    return body.get("enabled") is not False


# ── pfSense (REST API package v2) ────────────────────────────────────────


def _pf_alias(body: Body) -> Body:
    return {
        "name": body.get("name"),
        "type": body.get("alias_type") or "host",
        "address": list(body.get("content") or []),
        "descr": _text(body.get("description")),
    }


def _pf_port_forward(body: Body) -> Body:
    interface = body.get("interface") or "wan"
    target = _text(body.get("target_ip"))
    return {
        "interface": interface,
        "ipprotocol": "inet6" if ":" in target else "inet",
        "protocol": body.get("protocol") or "tcp",
        "source": body.get("source_net") or "any",
        "source_port": body.get("source_port") or None,
        # The API has no destination address: a port forward meets traffic for
        # the interface's own address, as in the pfSense GUI default.
        "destination": f"{interface}:ip",
        "destination_port": body.get("destination_port"),
        "target": target,
        "local_port": body.get("target_port"),
        "descr": _text(body.get("description")),
        "disabled": not _enabled(body),
        # pfSense GUI default: add a linked pass rule; without a rule the
        # forwarded traffic is blocked.
        "associated_rule_id": "new",
    }


def _pf_host_override(body: Body, partial: bool) -> Body:
    server = body.get("server")
    return {
        "host": body.get("hostname"),
        "domain": body.get("domain"),
        # pfSense keeps a list of addresses and the page shows the first. On an edit
        # the bare address says "this one instead of the first": the client keeps the
        # others (E209: they were dropped, whatever the edit was for).
        "ip": server if partial else [server],
        "descr": _text(body.get("description")),
    }


def _pf_domain_override(body: Body) -> Body:
    return {
        "domain": body.get("domain"),
        "ip": body.get("server"),  # ``server@port`` is pfSense's own syntax
        "descr": _text(body.get("description")),
    }


def _pf_static_mapping(body: Body) -> Body:
    out: Body = {
        "mac": body.get("mac_address"),
        "ipaddr": body.get("ip_address"),
        "hostname": _text(body.get("hostname")),
        "descr": _text(body.get("description")),
    }
    if body.get("interface"):
        out["parent_id"] = body["interface"]
    return out


# ── OPNsense (MVC API) ───────────────────────────────────────────────────


def _opn_port_forward(body: Body) -> Body:
    """OPNsense 26.7's DNat model, which mounts config.xml's ``<nat><rule>`` with
    its legacy names. The port forward went through in the API's names
    (``target_ip``, ``description`` ...), none of which the model has."""
    interface = body.get("interface") or "wan"
    target = _text(body.get("target_ip"))
    out: Body = {
        "interface": interface,
        "ipprotocol": "inet6" if ":" in target else "inet",
        "protocol": _text(body.get("protocol") or "tcp").lower(),
        "source": {
            "network": body.get("source_net") or "any",
            "port": _text(body.get("source_port")),
        },
        # The API has no destination address: a port forward meets traffic for
        # the interface's own address, as in the OPNsense GUI default.
        "destination": {
            "network": f"{interface}ip",
            "port": _text(body.get("destination_port")),
        },
        "target": target,
        "local-port": _text(body.get("target_port")),
        "descr": _text(body.get("description")),
        "disabled": "0" if _enabled(body) else "1",
        # Without a pass the forwarded traffic meets the interface's rules and
        # is blocked by default, as with pfSense's linked rule.
        "pass": "pass",
    }
    # Only when the caller said: the edit dialog has no logging field, and an
    # edit that sent "0" for it switched logging off on the box. The DNat model's
    # set keeps a field it is not sent.
    if "log" in body:
        out["log"] = "1" if body["log"] else "0"
    return out


def _opn_alias(body: Body, partial: bool) -> Body:
    out: Body = {
        "enabled": _flag(body.get("enabled")),
        "name": body.get("name"),
        "type": body.get("alias_type") or "host",
        "proto": _text(body.get("proto")),
        "content": "\n".join(str(v) for v in body.get("content") or []),
        "description": _text(body.get("description")),
    }
    if partial and body.get("proto") is None:
        # The edit dialog does not show the address family of a GeoIP or ASN alias,
        # and an edit cleared it (E210). OPNsense keeps a field it is not sent.
        del out["proto"]
    return out


def _opn_host_override(body: Body) -> Body:
    server = _text(body.get("server"))
    return {
        "enabled": _flag(body.get("enabled")),
        "hostname": body.get("hostname"),
        "domain": body.get("domain"),
        "rr": "AAAA" if ":" in server else "A",
        "server": server,
        "description": _text(body.get("description")),
    }


def _opn_domain_override(body: Body) -> Body:
    # The API's server may carry a port as Unbound writes it (``192.0.2.53@5353``,
    # pfSense's form); OPNsense's Query Forwarding keeps the port in its own field.
    server, _, port = _text(body.get("server")).partition("@")
    return {
        "enabled": _flag(body.get("enabled")),
        "domain": body.get("domain"),
        "server": server,
        "port": port,
        "description": _text(body.get("description")),
    }


# ── Port forward edits ───────────────────────────────────────────────────
#
# The edit dialog sends its whole form, and every edit was written like a new port
# forward (E111): the destination became the interface's own address, so a forward on
# a second public address moved off it, OPNsense's forward got a pass past the
# interface's rules, and the address family was made up again. An edit now carries
# only the fields the operator changed, and none the dialog does not show.

# A row's names for each field, in the order the dialog reads them, and what it shows
# for an empty one. pfSense's ``local_port`` the dialog leaves empty: typing the port
# the forward has is no change.
_FORWARD_SHOWN: dict[str, tuple[tuple[str, ...], str]] = {
    "interface": (("interface",), "wan"),
    "protocol": (("protocol",), "tcp"),
    "source_net": (("source_net", "src_address", "source"), ""),
    "source_port": (("source_port", "src_port"), ""),
    "destination_port": (("destination_port", "dst_port", "port"), ""),
    "target_ip": (("target_ip", "target"), ""),
    "target_port": (("target_port", "local_port"), ""),
    "description": (("description",), ""),
}

# Vendor field <- API field.
_PF_FORWARD_FIELDS = {
    "interface": "interface",
    "protocol": "protocol",
    "source": "source_net",
    "source_port": "source_port",
    "destination_port": "destination_port",
    "target": "target_ip",
    "local_port": "target_port",
    "descr": "description",
    "disabled": "enabled",
}
_OPN_FORWARD_FIELDS = {
    "interface": "interface",
    "protocol": "protocol",
    "target": "target_ip",
    "local-port": "target_port",
    "descr": "description",
    "disabled": "enabled",
    "log": "log",
}


def _shown(row: Mapping[str, Any], field: str) -> str:
    names, empty = _FORWARD_SHOWN[field]
    return next((_text(row[n]).strip() for n in names if row.get(n)), "") or empty


def _forward_changes(body: Body, opened: Mapping[str, Any] | None) -> Body:
    """The fields of a port forward edit that differ from what the dialog showed of the
    row it ``opened``. ``enabled`` and ``log`` go as sent: the row says them outright.
    Without the row there is nothing to compare, and the edit is what the caller set."""
    if opened is None:
        return dict(body)
    changes = {
        key: value
        for key, value in body.items()
        if key not in _FORWARD_SHOWN or _text(value).strip() != _shown(opened, key)
    }
    # Never an empty body: the port the forward already has changes nothing.
    return changes or {k: v for k, v in body.items() if k == "destination_port"}


def _family(address: Any) -> str | None:
    """pf's address family of a literal address; None for an alias or no address."""
    try:
        return "inet6" if ip_address(_text(address).strip()).version == 6 else "inet"
    except ValueError:
        return None


def rule_family(*addresses: Any) -> str:
    """The address family of a new rule between ``addresses``: pf takes one IPv6 address
    or network only in an IPv6 rule. In an IPv4 one OPNsense refuses it, and pfSense takes it
    and then loads no change. Without a literal address (``any``, an alias) it is IPv4, as in
    their own form."""
    for address in addresses:
        if _family(_text(address).split("/")[0]) == "inet6":
            return "inet6"
    return "inet"


def _forward_family(body: Body, opened: Mapping[str, Any] | None) -> str | None:
    """The address family an edit sends: the new target's, when the row's is another.
    A forward for both families, or one to an alias, keeps what it has."""
    new = _family(body.get("target_ip"))
    if new is None or opened is None:
        return new
    raw = opened.get("raw")
    held = opened.get("ipprotocol") or (raw.get("ipprotocol") if isinstance(raw, dict) else None)
    old = _family(_shown(opened, "target_ip")) or held
    return new if old not in (new, "inet46") else None


def _own_address(vendor: str, interface: str) -> str:
    """How the vendor names an interface's own address as a destination."""
    return f"{interface}:ip" if vendor == "pfsense" else f"{interface}ip"


def port_forward_edit(vendor: str | None, body: Body, opened: Mapping[str, Any] | None) -> Body:
    """The vendor's body for an edit of the port forward ``opened`` (the row as the page
    read it; None: the caller sent none).

    The destination follows only a forward that moves to another interface and met
    traffic for the old interface's own address, which would never match there. Any
    other destination (a second public address, ``any``, an alias) is the operator's
    and stays; the dialog does not show it."""
    name = str(vendor or "").lower()
    changes = _forward_changes(body, opened)
    if name == "openwrt" and "target_port" in body and not changes.get("target_port"):
        # Said in fw4's own names: its adapter refuses the API's without ``target_port``, as
        # a script of before 26.12 meant other ports by them. The dialog sends it and it was
        # left out as unchanged, so no edit of the outside port alone was made (E1487).
        fw4 = {"destination_port": "src_dport", "source_port": "src_port"}
        return {fw4.get(key, key): value for key, value in changes.items()}
    if name not in ("pfsense", "opnsense"):
        return changes
    if name == "pfsense":
        whole = _pf_port_forward(changes)
        out = {k: whole[k] for k, api in _PF_FORWARD_FIELDS.items() if api in changes}
    else:
        whole = _opn_port_forward(changes)
        out = {k: whole[k] for k, api in _OPN_FORWARD_FIELDS.items() if api in changes}
        for side, fields in (
            ("source", {"network": "source_net", "port": "source_port"}),
            ("destination", {"port": "destination_port"}),
        ):
            part = {k: whole[side][k] for k, api in fields.items() if api in changes}
            if part:
                out[side] = part
    if (family := _forward_family(changes, opened)) is not None:
        out["ipprotocol"] = family
    if opened is not None and "interface" in changes:
        there = _text(opened.get("destination_net") or opened.get("destination")).lower()
        if there == _own_address(name, _shown(opened, "interface")).lower():
            own = _own_address(name, whole["interface"])
            if name == "pfsense":
                out["destination"] = own
            else:
                out["destination"] = {**out.get("destination", {}), "network": own}
    return out


# ── Bodies an edit may send in part ──────────────────────────────────────
#
# Source NAT, WireGuard, static route and shaper edits reach the gateway API
# with only the fields the caller set (``model_dump(exclude_unset=True)``). The
# translators below emit a vendor field only when its API field was sent, so an
# edit that leaves ``enabled`` out no longer turns a disabled object back on
# and one that leaves ``description`` out no longer blanks it. A new object
# leaves an empty field out (the vendor keeps its default); an edit sends it
# empty, which clears it.

Spec = tuple[tuple[str, str, Callable[[Any], Any]], ...]
Translator = Callable[[Body, bool], Body]


def _from_spec(spec: Spec, body: Body, partial: bool) -> Body:
    out: Body = {}
    for vendor_key, api_key, convert in spec:
        if api_key not in body:
            continue
        value = body[api_key]
        if value is None or value == "":
            if partial:
                out[vendor_key] = ""
            continue
        out[vendor_key] = convert(value)
    return out


def _on(value: Any) -> str:
    return "1" if value else "0"


def _off(value: Any) -> str:
    return "0" if value else "1"


def _pf_addresses(value: Any) -> list[dict[str, Any]]:
    """``10.9.0.1/24, 10.9.1.0/24`` as pfREST's address rows (a bare address is one
    host); an empty value is no addresses."""
    rows: list[dict[str, Any]] = []
    for part in _text(value).replace(",", " ").split():
        address, _, mask = part.partition("/")
        rows.append({"address": address, "mask": int(mask or (128 if ":" in address else 32))})
    return rows


# pfREST's WireGuard tunnel (``/vpn/wireguard/tunnel``): pfSense names a tunnel's
# device itself (``tun_wgN``), so the page's name is its description, and it has no
# DNS setting. Its key pair is the adapter's.
_PF_WIREGUARD_TUNNEL: Spec = (
    ("enabled", "enabled", bool),
    ("descr", "name", str),
    ("listenport", "listen_port", str),
    ("addresses", "tunnel_address", _pf_addresses),
)

# A peer on a tunnel (``tun``: the device the page's ``server`` names).
_PF_WIREGUARD_PEER: Spec = (
    ("enabled", "enabled", bool),
    ("descr", "name", str),
    ("tun", "server", str),
    ("publickey", "public_key", str),
    ("presharedkey", "preshared_key", str),
    ("allowedips", "tunnel_address", _pf_addresses),
    ("endpoint", "endpoint_address", str),
    ("port", "endpoint_port", str),
    ("persistentkeepalive", "keepalive", int),
)


def _pf_cleared(body: Body) -> Body:
    """An edit that empties a list or the keepalive sends what pfREST takes for none
    (lab 2.8.1). An emptied endpoint or port stays empty: pfREST refuses that and
    ignores a null, so the adapter refuses it before the call."""
    for key in ("addresses", "allowedips"):
        if body.get(key) == "":
            body[key] = []
    if body.get("persistentkeepalive") == "":
        body["persistentkeepalive"] = None
    return body


def _pf_wireguard(spec: Spec) -> Translator:
    return lambda body, partial: _pf_cleared(_from_spec(spec, body, partial))


# pfREST's OpenVPN server or client (``/vpn/openvpn/server``, ``/client``). ``role``
# picks the endpoint and ``port`` becomes the server's ``local_port`` or the client's
# ``server_port``: both stay for the adapter, which also adds the CA of the chosen
# certificate and pfSense's defaults. pfSense names the protocols in capitals
# (``UDP4``, ``TCP``: the page's ``udp4``, ``tcp``).
_PF_OPENVPN_INSTANCE: Spec = (
    ("role", "role", str),
    ("description", "description", str),
    ("disable", "enabled", lambda v: not v),
    ("protocol", "protocol", lambda v: str(v).upper()),
    ("port", "port", str),
    ("dev_mode", "dev_type", str),
    ("tunnel_network", "tunnel_network", str),
    ("certref", "certificate", str),
    ("server_addr", "remote", str),
)


_PF_STATIC_ROUTE: Spec = (
    ("network", "network", str),
    ("gateway", "gateway", str),
    ("descr", "description", str),
    ("disabled", "enabled", lambda v: not v),
)

# OPNsense 26.7 renamed the route's ``disabled`` to ``enabled`` (default on;
# opnsense/core Routes/Route.xml); OPNsense drops a field its model lacks, so
# both are sent and each version reads its own. Without ``enabled`` a route
# created disabled went live on 26.7.
_OPN_STATIC_ROUTE: Spec = (
    ("disabled", "enabled", _off),
    ("enabled", "enabled", _on),
    ("network", "network", str),
    ("gateway", "gateway", str),
    ("descr", "description", str),
)

_OPN_WIREGUARD_SERVER: Spec = (
    ("enabled", "enabled", _on),
    ("name", "name", str),
    ("port", "listen_port", str),
    ("tunneladdress", "tunnel_address", str),
    ("dns", "dns_servers", str),
)

# OPNsense's OpenVPN Instance model (26.7, lab 2026-12-06): ``proto``, flags "1"/"0",
# the tunnel network in ``server`` and the certificate by its trust store refid in
# ``cert``. The API body reached OPNsense unchanged before, which refused every one
# (no tunnel network, no certificate, no ``vpnid``). ``vpnid`` is the adapter's.
_OPN_OPENVPN_INSTANCE: Spec = (
    ("enabled", "enabled", _on),
    ("description", "description", str),
    ("role", "role", str),
    ("proto", "protocol", str),
    ("port", "port", str),
    ("dev_type", "dev_type", str),
    ("server", "tunnel_network", str),
    ("cert", "certificate", str),
    ("remote", "remote", str),
)

# An OPNsense WireGuard "client" (peer); ``servers`` links it to a server.
_OPN_WIREGUARD_PEER: Spec = (
    ("enabled", "enabled", _on),
    ("name", "name", str),
    ("pubkey", "public_key", str),
    ("psk", "preshared_key", str),
    ("tunneladdress", "tunnel_address", str),
    ("serveraddress", "endpoint_address", str),
    ("serverport", "endpoint_port", str),
    ("keepalive", "keepalive", str),
    ("servers", "server", str),
)

# OPNsense's source NAT rule (Firewall/Filter ``snatrules``) uses the API's
# names; ``target`` is optional there (empty: the interface address).
_OPN_SOURCE_NAT: Spec = (
    ("enabled", "enabled", _on),
    ("interface", "interface", str),
    ("protocol", "protocol", str),
    ("source_net", "source_net", str),
    ("source_port", "source_port", str),
    ("destination_net", "destination_net", str),
    ("destination_port", "destination_port", str),
    ("target", "target", str),
    ("description", "description", str),
)

# OPNsense TrafficShaper model (pipes, queues, rules). Its masks are
# ``src-ip`` / ``dst-ip``; the API documented ``source`` / ``destination``.
_SHAPER_MASK = {"source": "src-ip", "destination": "dst-ip"}


def _mask(value: Any) -> str:
    return _SHAPER_MASK.get(str(value), str(value))


_OPN_SHAPER_PIPE: Spec = (
    ("enabled", "enabled", _on),
    ("bandwidth", "bandwidth", str),
    ("bandwidthMetric", "bandwidth_metric", str),
    ("mask", "mask", _mask),
    ("delay", "delay_ms", str),
    ("description", "description", str),
)

_OPN_SHAPER_QUEUE: Spec = (
    ("enabled", "enabled", _on),
    ("pipe", "pipe", str),
    ("weight", "weight", str),
    ("mask", "mask", _mask),
    ("description", "description", str),
)

# A rule's ``target`` is a pipe or a queue (one ModelRelationField); ``proto``
# has no ``any`` (``ip`` is every protocol); ``direction`` is in, out or
# blank for both.
_DIRECTION = {"both": "", "download": "in", "upload": "out"}
_OPN_SHAPER_RULE: Spec = (
    ("enabled", "enabled", _on),
    ("sequence", "sequence", str),
    ("interface", "interface", str),
    ("proto", "protocol", lambda v: "ip" if str(v).lower() == "any" else str(v)),
    ("source", "source", str),
    ("destination", "destination", str),
    ("target", "target", str),
    ("direction", "direction", lambda v: _DIRECTION.get(str(v).lower(), str(v))),
    ("description", "description", str),
)


def _shaper_rule_body(body: Body) -> Body:
    """The API names the rule's target ``target_queue`` or ``target_pipe``."""
    out = {k: v for k, v in body.items() if k not in ("target_queue", "target_pipe")}
    for key in ("target_queue", "target_pipe"):
        if body.get(key):
            out["target"] = body[key]
            break
    else:
        if "target_queue" in body or "target_pipe" in body:
            out["target"] = ""
    return out


# OPNsense IDS model (``general``): the API's ``settings`` may use its own names
# (mapped here) or OPNsense's (sent as given). ``pattern_matcher`` was sent
# as Suricata's name ("aho-corasick"); ``MPMAlgo`` takes ac, ac-ks, hs or blank.
_MPM_ALGO = {"aho-corasick": "ac", "hyperscan": "hs", "default": ""}
_IDS_SETTING_NAMES = {
    "pattern_matcher": ("MPMAlgo", lambda v: _MPM_ALGO.get(str(v).lower(), str(v))),
    "promiscuous_mode": ("promisc", _on),
    "home_networks": ("homenet", lambda v: ",".join(v) if isinstance(v, list) else str(v)),
}


def _opn_ids_settings(body: Body, _partial: bool) -> Body:
    """``{"ids": {"general": ...}}``, the only key OPNsense's IDS ``set`` reads.

    IPS is a capture mode there, not a flag: ``ips_mode`` false is ``pcap``
    and true is ``"ips"``, which the adapter resolves to the firewall's own IPS
    mode (netmap or divert). Only the fields sent are set (an edit is partial)."""
    general: Body = {}
    for key, value in (body.get("settings") or {}).items():
        name, convert = _IDS_SETTING_NAMES.get(key, (key, lambda v: v))
        general[name] = "" if value is None else convert(value)
    if body.get("enabled") is not None:
        general["enabled"] = _on(body["enabled"])
    if body.get("ips_mode") is not None:
        general["mode"] = "ips" if body["ips_mode"] else "pcap"
    if body.get("interfaces") is not None:
        general["interfaces"] = ",".join(body["interfaces"])
    return {"ids": {"general": general}}


def _spec(spec: Spec, prepare: Callable[[Body], Body] | None = None) -> Translator:
    def translate(body: Body, partial: bool) -> Body:
        return _from_spec(spec, prepare(body) if prepare else body, partial)

    return translate


def _whole(translate: Callable[[Body], Body]) -> Translator:
    """A kind the API only ever sends whole (create, full update)."""
    return lambda body, _partial: translate(body)


_TRANSLATORS: dict[str, dict[str, Translator]] = {
    "pfsense": {
        "alias": _whole(_pf_alias),
        "port_forward": _whole(_pf_port_forward),
        "dns_override": _pf_host_override,
        "dns_domain_override": _whole(_pf_domain_override),
        "dhcp_static_mapping": _whole(_pf_static_mapping),
        "static_route": _spec(_PF_STATIC_ROUTE),
        "wireguard_server": _pf_wireguard(_PF_WIREGUARD_TUNNEL),
        "wireguard_peer": _pf_wireguard(_PF_WIREGUARD_PEER),
        "openvpn_instance": _spec(_PF_OPENVPN_INSTANCE),
    },
    "opnsense": {
        "alias": _opn_alias,
        "port_forward": _whole(_opn_port_forward),
        "dns_override": _whole(_opn_host_override),
        "dns_domain_override": _whole(_opn_domain_override),
        "static_route": _spec(_OPN_STATIC_ROUTE),
        "openvpn_instance": _spec(_OPN_OPENVPN_INSTANCE),
        "wireguard_server": _spec(_OPN_WIREGUARD_SERVER),
        "wireguard_peer": _spec(_OPN_WIREGUARD_PEER),
        "source_nat": _spec(_OPN_SOURCE_NAT),
        "shaper_pipe": _spec(_OPN_SHAPER_PIPE),
        "shaper_queue": _spec(_OPN_SHAPER_QUEUE),
        "shaper_rule": _spec(_OPN_SHAPER_RULE, _shaper_rule_body),
        "ids_settings": _opn_ids_settings,
    },
}

KINDS = frozenset(k for table in _TRANSLATORS.values() for k in table)


def vendor_body(vendor: str | None, kind: str, body: Body, *, partial: bool = False) -> Body:
    """``body`` (the gateway API's shape) in ``vendor``'s field names.

    ``partial``: an edit that carries only the fields the caller set.
    Unknown vendors and kinds pass through unchanged (a copy)."""
    if kind not in KINDS:
        raise ValueError(f"unknown gateway write kind {kind!r}")
    translate = _TRANSLATORS.get(str(vendor or "").lower(), {}).get(kind)
    return translate(body, partial) if translate else dict(body)
