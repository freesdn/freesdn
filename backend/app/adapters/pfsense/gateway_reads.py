# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense rows for the gateway page's tables.

pfREST v2 names its fields after pfSense's config (``laggif``, ``descr``,
``mday``...); the gateway page reads the names the OPNsense adapter gives
(``device``, ``description``, ``days``...). Each function here takes what the
pfREST endpoint answered and returns ``{<table>: rows, "count": n}``, which
``gateway_tables.table_rows`` reads.

Rows are built from named fields only, never by copying the device's object:
a virtual IP carries its CARP ``password``, and a field pfREST adds later must
not reach the page unread.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.adapters.pfsense import refs


def _rows(data: Any) -> list[dict[str, Any]]:
    return [row for row in data if isinstance(row, dict)] if isinstance(data, list) else []


def _text(value: Any) -> str:
    return "" if value is None else str(value)


def dhcp_scopes(servers: Any, interfaces: Any, vlans: Any) -> list[dict[str, Any]]:
    """``GET /services/dhcp_servers``, one server per interface, as the scope rows the drift
    checks read: the interface, the ``names`` it goes by (its device and, for a VLAN,
    ``vlan<tag>``, the distribution engine's name), on or off, its range and, where it has
    additional pools (``pool``), theirs."""
    devices = {_text(row.get("id")): _text(row.get("if")) for row in _rows(interfaces)}
    tags = {
        _text(row.get("vlanif")) or f"{row.get('if')}.{row.get('tag')}": row.get("tag")
        for row in _rows(vlans)
    }
    rows = []
    for server in _rows(servers):
        interface = _text(server.get("id"))
        device = devices.get(interface, "")
        names = [interface, device, f"vlan{tags[device]}" if device in tags else ""]
        pools = _rows(server.get("pool"))
        more = [(_text(pool.get("range_from")), _text(pool.get("range_to"))) for pool in pools]
        rows.append(
            {
                "interface": interface,
                "names": [name for name in names if name],
                "enabled": server.get("enable") is True,
                "range_start": _text(server.get("range_from")),
                "range_end": _text(server.get("range_to")),
                **({"more_ranges": more} if more else {}),
            }
        )
    return rows


def dhcp_leases(leases: Any, interfaces: Any) -> dict[str, Any]:
    """``GET /status/dhcp_server/leases`` in the lease shape OPNsense's adapter sends
    (``{"leases": [...], "count": n}``, ``ip_address``, ``mac_address``, ``status``...).

    pfREST names the address ``ip`` and the state ``active_status``, which the page,
    the import scan and the sync did not read: the first real lease (the lab client on
    pfSense 2.8.1's LAN, 2026-12-05) showed no address and an unknown state. pfREST
    also leaves ``if`` empty, so the interface is the one whose subnet holds the
    address (``GET /interfaces``)."""
    networks = []
    for iface in _rows(interfaces):
        try:
            net = ipaddress.ip_network(f"{iface.get('ipaddr')}/{iface.get('subnet')}", strict=False)
        except ValueError:
            continue  # dhcp, none, or no address: no subnet to match
        networks.append((_text(iface.get("id")), _text(iface.get("descr")), net))

    def where(address: str) -> tuple[str, str]:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return "", ""
        return next(((ident, descr) for ident, descr, net in networks if ip in net), ("", ""))

    rows = []
    for row in _rows(leases):
        address = _text(row.get("ip"))
        interface, name = (_text(row.get("if")), "") if row.get("if") else where(address)
        rows.append(
            {
                "ip_address": address,
                "mac_address": _text(row.get("mac")),
                "hostname": _text(row.get("hostname")),
                "description": _text(row.get("descr")),
                "interface": interface,
                "interface_name": name,
                "status": _text(row.get("active_status")),
                "online_status": _text(row.get("online_status")),
                "starts": row.get("starts"),
                "ends": row.get("ends"),
            }
        )
    return {"leases": rows, "count": len(rows)}


def _names(value: Any) -> list[str]:
    """A pfREST list field (``["vtnet1", "vtnet2"]``) or a comma string, as names."""
    if isinstance(value, (list, tuple)):
        items = [_text(v) for v in value]
    else:
        items = _text(value).split(",")
    return [item.strip() for item in items if item.strip()]


def _table(key: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {key: rows, "count": len(rows)}


def packages(data: Any) -> dict[str, Any]:
    """``GET /system/packages``: installed packages and their versions."""
    return _table(
        "packages",
        [
            {
                "name": _text(row.get("shortname") or row.get("name")),
                "package": _text(row.get("name")),
                "version": _text(row.get("installed_version")),
                "latest_version": _text(row.get("latest_version")),
                "update_available": bool(row.get("update_available")),
                "description": _text(row.get("descr")),
            }
            for row in _rows(data)
        ],
    )


def cron_jobs(data: Any) -> dict[str, Any]:
    """``GET /services/cron/jobs``. pfSense cron jobs have no name or switch:
    every listed job runs, as ``who``."""
    return _table(
        "cron_jobs",
        [
            {
                "minutes": _text(row.get("minute")),
                "hours": _text(row.get("hour")),
                "days": _text(row.get("mday")),
                "months": _text(row.get("month")),
                "weekdays": _text(row.get("wday")),
                "command": _text(row.get("command")),
                "user": _text(row.get("who")),
                "description": "",
                "enabled": True,
            }
            for row in _rows(data)
        ],
    )


def laggs(data: Any) -> dict[str, Any]:
    """``GET /interface/laggs``."""
    out = []
    for row in _rows(data):
        members = _names(row.get("members"))
        out.append(
            {
                "device": _text(row.get("laggif")),
                "protocol": _text(row.get("proto")),
                "members": ",".join(members),
                "members_label": ", ".join(members),
                "description": _text(row.get("descr")),
            }
        )
    return _table("laggs", out)


def virtual_ips(data: Any) -> dict[str, Any]:
    """``GET /firewall/virtual_ips``, without the CARP password."""
    return _table(
        "virtual_ips",
        [
            {
                "interface": _text(row.get("interface")),
                "address": _text(row.get("subnet")),
                "subnet_bits": row.get("subnet_bits"),
                "mode": _text(row.get("mode")),
                "type": _text(row.get("type")),
                "vhid": row.get("vhid"),
                "description": _text(row.get("descr")),
                "carp_status": _text(row.get("carp_status")),
            }
            for row in _rows(data)
        ],
    )


def bridges(data: Any) -> dict[str, Any]:
    """``GET /interface/bridges``."""
    return _table(
        "bridges",
        [
            {
                "device": _text(row.get("bridgeif")),
                "bridgeid": _text(row.get("bridgeif")),
                "descr": _text(row.get("descr")),
                "members": ", ".join(_names(row.get("members"))),
            }
            for row in _rows(data)
        ],
    )


def dhcp_relay(data: Any) -> dict[str, Any]:
    """``GET /services/dhcp_relay`` (one settings object)."""
    row = data if isinstance(data, dict) else {}
    interfaces = ", ".join(_names(row.get("interface")))
    return {
        "dhcp_relay": {
            "enabled": bool(row.get("enable")),
            "destinations": [
                {"server": server, "interface": interfaces} for server in _names(row.get("server"))
            ],
            "agent_option": bool(row.get("agentoption")),
        }
    }


_LOG_AREAS = (
    "system",
    "filter",
    "dhcp",
    "auth",
    "portalauth",
    "vpn",
    "dpinger",
    "hostapd",
    "ntpd",
    "ppp",
    "resolver",
    "routing",
)


def syslog_destinations(data: Any) -> dict[str, Any]:
    """``GET /status/logs/settings``: up to three remote syslog servers.

    pfSense sends every remote server the same areas, over UDP, only while
    remote logging is on. A server is ``host`` or ``host:port`` (514 when
    left out; an IPv6 address keeps its brackets).
    """
    row = data if isinstance(data, dict) else {}
    enabled = bool(row.get("enableremotelogging"))
    if row.get("logall"):
        level = "everything"
    else:
        level = ", ".join(area for area in _LOG_AREAS if row.get(area)) or "nothing"
    out = []
    for n, key in enumerate(("remoteserver", "remoteserver2", "remoteserver3"), start=1):
        server = _text(row.get(key)).strip()
        if not server:
            continue
        host, port = server, "514"
        if server.startswith("["):
            closing = server.find("]")
            if closing > 0:
                host = server[: closing + 1]
                rest = server[closing + 1 :]
                if rest.startswith(":") and rest[1:].isdigit():
                    port = rest[1:]
        elif server.count(":") == 1:
            name, _, maybe_port = server.partition(":")
            if maybe_port.isdigit():
                host, port = name, maybe_port
        out.append(
            {
                "description": f"Remote syslog server {n}",
                "transport": "udp",
                "hostname": host,
                "port": port,
                "level": level,
                "enabled": enabled,
            }
        )
    return _table("syslog_destinations", out)


# ── trust store (certificates, CAs, CRLs) ───────────────────────────────────
#
# pfREST hides private keys unless ``expose_sensitive_fields`` is on; the
# certificate itself (``crt``), a signing request (``csr``) and a key (``prv``)
# are never copied into a row in any case.


def _days(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def certificates(data: Any) -> dict[str, Any]:
    """``GET /system/certificates``: name, type, issuer and validity.

    ``valid_until`` is the box's local time without a zone (pfSense's default
    zone is UTC); ``valid_days_left`` is pfSense's own count.
    """
    return _table(
        "certificates",
        [
            {
                "uuid": _text(row.get("refid")),
                "refid": _text(row.get("refid")),
                "descr": _text(row.get("descr")),
                "type": _text(row.get("type")),
                "caref": _text(row.get("caref")),
                "valid_from": _text(row.get("valid_from")),
                "valid_to": _text(row.get("valid_until")),
                "days_remaining": _days(row.get("valid_days_left")),
            }
            for row in _rows(data)
        ],
    )


_UTC = "%Y-%m-%d %H:%M:%S"


def _ca_certificate(crt: Any) -> dict[str, Any]:
    """What a CA's own (public) certificate says: subject, key and validity.

    pfREST sends a CA's ``crt`` but, unlike a certificate's row, no validity,
    subject or key size (lab 2.8.1, pfREST 2.11.1), so the page showed only the
    CA's name. The keys are the ones the OPNsense adapter gives; times are UTC
    in pfSense's own format. A ``crt`` that is not a PEM certificate gives
    nothing.
    """
    if not isinstance(crt, str) or "-----BEGIN CERTIFICATE-----" not in crt:
        return {}
    try:
        cert = x509.load_pem_x509_certificate(crt.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return {}
    key = cert.public_key()
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    key_type = (
        "RSA"
        if isinstance(key, rsa.RSAPublicKey)
        else "ECDSA"
        if isinstance(key, ec.EllipticCurvePublicKey)
        else ""
    )
    return {
        "dn_commonname": ", ".join(_text(n.value) for n in names),
        "valid_from": cert.not_valid_before_utc.strftime(_UTC),
        "valid_to": cert.not_valid_after_utc.strftime(_UTC),
        "key_type": key_type,
        "key_size": key.key_size
        if isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey))
        else None,
    }


def certificate_authorities(data: Any) -> dict[str, Any]:
    """``GET /system/certificate_authorities``: name, trust, subject, key and
    validity; the last three from the CA's certificate (see ``_ca_certificate``)."""
    rows = []
    for row in _rows(data):
        facts = _ca_certificate(row.get("crt"))
        rows.append(
            {
                "uuid": _text(row.get("refid")),
                "refid": _text(row.get("refid")),
                "descr": _text(row.get("descr")),
                "trust": bool(row.get("trust")),
                "serial": _text(row.get("serial")),
                "dn_commonname": facts.get("dn_commonname", ""),
                "valid_from": _text(row.get("valid_from")) or facts.get("valid_from", ""),
                "valid_to": _text(row.get("valid_until")) or facts.get("valid_to", ""),
                "key_type": facts.get("key_type", ""),
                "key_size": facts.get("key_size"),
            }
        )
    return _table("certificate_authorities", rows)


def crls(data: Any) -> dict[str, Any]:
    """``GET /system/crls``: each revocation list, its CA and how many it revokes."""
    return _table(
        "crls",
        [
            {
                "uuid": _text(row.get("refid")),
                "caref": _text(row.get("caref")),
                "descr": _text(row.get("descr")),
                "method": _text(row.get("method")),
                "revoked_count": len(row["cert"]) if isinstance(row.get("cert"), list) else 0,
            }
            for row in _rows(data)
        ],
    )


# ---- system status and the PF state table ------------------------------------

#: Rows of the state table one read returns (pfREST's ``limit``); a busy box
#: holds hundreds of thousands, and the page shows a searchable table.
STATE_ROWS = 1000


def _number(value: Any) -> int | float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def temperature(status: Any) -> dict[str, Any] | None:
    """``GET /status/system`` ``temp_c``; None when the box has no sensor (a VM)."""
    value = _number(status.get("temp_c")) if isinstance(status, dict) else None
    return None if value is None else {"current": value, "unit": "C"}


def disk_usage(status: Any) -> dict[str, Any]:
    """``GET /status/system`` ``disk_usage``: percent of the root file system used."""
    value = _number(status.get("disk_usage")) if isinstance(status, dict) else None
    if value is None:
        raise ValueError("pfSense reported no disk usage")
    return {"used_percent": value}


def pf_info(size: Any) -> dict[str, Any]:
    """``GET /firewall/states/size``: states in use and the table's limit."""
    if not isinstance(size, dict) or type(size.get("currentstates")) is not int:
        raise ValueError("pfSense reported no state table size")
    return {
        "states": size["currentstates"],
        "limit": size.get("maximumstates"),
        "default_limit": size.get("defaultmaximumstates"),
    }


def connections(rows: Any, size: Any, limit: int = STATE_ROWS) -> dict[str, Any]:
    """``GET /firewall/states`` as the diagnostics page's connection rows.

    ``count`` is every state on the box when the read stopped at ``limit``
    (``truncated``), else the rows shown.
    """
    out = [
        {
            "protocol": _text(row.get("protocol")),
            "source": _text(row.get("source")),
            "destination": _text(row.get("destination")),
            "state": _text(row.get("state")),
            "direction": _text(row.get("direction")),
            "interface": _text(row.get("interface")),
            "bytes": row.get("bytes_total"),
            "bytes_in": row.get("bytes_in"),
            "bytes_out": row.get("bytes_out"),
            "packets": row.get("packets_total"),
            "age": _text(row.get("age")),
            "expires_in": _text(row.get("expires_in")),
        }
        for row in _rows(rows)
    ]
    truncated = len(out) >= limit
    total = size.get("currentstates") if isinstance(size, dict) else None
    count = max(total, len(out)) if truncated and type(total) is int else len(out)
    return {"connections": out, "count": count, "truncated": truncated}


# ---- VPN (OpenVPN, IPsec) and 1:1 NAT -------------------------------------------
#
# No row carries the device's id: pfREST ids are list positions, and the gateway
# page offers delete, connect, disconnect and kill buttons for a row with one
# (``uuid || id || ikeid``), which the pfSense adapter does not implement.


def _on(row: dict[str, Any], key: str) -> bool:
    """pfREST's ``disable``/``disabled`` flag is a boolean: anything else is on."""
    return row.get(key) is not True


def openvpn_instances(servers: Any, clients: Any) -> list[dict[str, Any]]:
    """``GET /vpn/openvpn/servers`` and ``/clients``, without keys or passwords. A row's
    ``id`` is pfSense's own name for the instance (``ovpns1``, ``ovpnc2``: ``vpnif``),
    which pfSense never renumbers; pfREST's ``id`` is a list position."""

    def common(row: dict[str, Any], role: str) -> dict[str, Any]:
        vpnid = row.get("vpnid")
        name = _text(row.get("vpnif")) or (
            f"ovpn{role[0]}{vpnid}" if isinstance(vpnid, int) and vpnid > 0 else ""
        )
        return {
            "id": name or None,
            "vpnid": vpnid if isinstance(vpnid, int) else None,
            "role": role,
            "description": _text(row.get("description")),
            "enabled": _on(row, "disable"),
            "mode": _text(row.get("mode")),
            "dev_type": _text(row.get("dev_mode")),
            "proto": _text(row.get("protocol")),
            "interface": _text(row.get("interface")),
            "tunnel_network": _text(row.get("tunnel_network")),
        }

    rows = [
        {**common(row, "server"), "port": _text(row.get("local_port"))} for row in _rows(servers)
    ]
    rows += [
        {
            **common(row, "client"),
            "port": _text(row.get("server_port")),
            "remote": _text(row.get("server_addr")),
        }
        for row in _rows(clients)
    ]
    return rows


def openvpn_session_id(server: dict[str, Any], conn: dict[str, Any]) -> str:
    """``<server vpnid>:<OpenVPN client id>:<client address>``, which the page's kill
    sends back. pfREST addresses a connection by two list positions, which shift as
    clients come and go; this names the connection itself (the address also tells a
    reconnected client apart after a server restart reuses its client id)."""
    vpnid, client_id = server.get("vpnid"), conn.get("client_id")
    remote = _text(conn.get("remote_host"))
    if vpnid in (None, "") or client_id in (None, "") or not remote:
        return ""
    return f"{vpnid}:{client_id}:{remote}"


def openvpn_sessions(server_status: Any) -> dict[str, Any]:
    """``GET /status/openvpn/servers``: the clients connected to each server. pfREST
    2.11.1 ends the cipher with a line break (lab 2.8.1); it is trimmed."""
    rows = [
        {
            "id": openvpn_session_id(server, conn),
            "server": _text(server.get("name")),
            "common_name": _text(conn.get("common_name")),
            "username": _text(conn.get("user_name")),
            "real_address": _text(conn.get("remote_host")),
            "virtual_address": _text(conn.get("virtual_addr")),
            "virtual_address6": _text(conn.get("virtual_addr6")),
            "connected_since": _text(conn.get("connect_time")),
            "bytes_received": conn.get("bytes_recv"),
            "bytes_sent": conn.get("bytes_sent"),
            "data_channel_cipher": _text(conn.get("cipher")).strip(),
        }
        for server in _rows(server_status)
        for conn in _rows(server.get("conns"))
    ]
    return _table("sessions", rows)


def _selector(kind: Any, address: Any, bits: Any) -> str:
    """A phase 2 local or remote id: ``network`` with its bits, an address, or a
    named network such as ``lan``."""
    name, addr = _text(kind), _text(address)
    if name == "network" and addr:
        return f"{addr}/{bits}" if bits not in (None, "") else addr
    return addr or name


#: pfSense's ``ipsec_convert_to_modp()``: a PFS group number as strongSwan's keyword.
_PFS_GROUPS = {
    1: "modp768",
    2: "modp1024",
    5: "modp1536",
    14: "modp2048",
    15: "modp3072",
    16: "modp4096",
    17: "modp6144",
    18: "modp8192",
    19: "ecp256",
    20: "ecp384",
    21: "ecp521",
    22: "modp1024s160",
    23: "modp2048s224",
    24: "modp2048s256",
    25: "ecp192",
    26: "ecp224",
    27: "ecp224bp",
    28: "ecp256bp",
    29: "ecp384bp",
    30: "ecp512bp",
    31: "curve25519",
    32: "curve448",
}

#: pfSense's ``$p2_ealgos`` key sizes (highest, lowest, step) a key length of ``auto``
#: expands to, highest first.
_AUTO_KEY_SIZES = {
    "aes": (256, 128, 64),
    "aes128gcm": (128, 64, 32),
    "aes192gcm": (128, 64, 32),
    "aes256gcm": (128, 64, 32),
}


def _gcm(cipher: str) -> bool:
    """pfSense's own test, ``strpos($name, "gcm")``: true past the first character."""
    return cipher.find("gcm") > 0


def _phase2_proposal(row: dict[str, Any]) -> str:
    """A phase 2's proposals as pfSense writes them for strongSwan (``esp_proposals``,
    or ``ah_proposals`` for AH, in ``/var/etc/ipsec/swanctl.conf``), built the way
    pfSense 2.8's ``ipsec.inc`` builds them: GCM ciphers first (in reverse), a key
    length of ``auto`` as every size from the highest down, each cipher with each hash
    (GCM and ChaCha20-Poly1305 with none), the PFS group last, duplicates dropped. With
    IKEv2 and several phase 2s on one phase 1, strongSwan gets them all on one child;
    this is the row's own part."""
    group = _PFS_GROUPS.get(_int(row.get("pfsgroup")) or 0, "")
    hashes = [
        h.replace("hmac_", "")
        for h in row.get("hash_algorithm_option") or []
        if isinstance(h, str) and h
    ]

    def one(cipher: str, hash_name: str) -> str:
        return "-".join(part for part in (cipher, hash_name, group) if part)

    if _text(row.get("protocol")).lower() == "ah":
        sha = [one("", h) for h in hashes if "sha" in h]
        rest = [one("", h) for h in hashes if "sha" not in h]
        return ",".join(dict.fromkeys([*reversed(sha), *rest]))
    options = [o for o in _rows(row.get("encryption_algorithm_option")) if _text(o.get("name"))]
    gcm = [o for o in options if _gcm(_text(o.get("name")))]
    proposals: list[str] = []
    for option in [*reversed(gcm), *(o for o in options if o not in gcm)]:
        cipher, keylen = _text(option.get("name")), _text(option.get("keylen"))
        if keylen == "auto":
            high, low, step = _AUTO_KEY_SIZES.get(cipher, (0, 0, 0))
            sizes = [str(size) for size in range(high, low - 1, -step)] if step else []
        else:
            sizes = ["" if keylen == "0" else keylen]
        for size in sizes:
            if hashes and not (_gcm(cipher) or cipher == "chacha20poly1305"):
                proposals += [one(f"{cipher}{size}", h) for h in hashes]
            else:
                proposals.append(one(f"{cipher}{size}", ""))
    return ",".join(dict.fromkeys(proposals))


def ipsec_tunnels(phase1s: Any, phase2s: Any, sas: Any) -> dict[str, Any]:
    """``GET /vpn/ipsec/phase1s`` and ``/phase2s`` as the page's tunnel rows, with
    whether each is up from ``GET /status/ipsec/sas`` (pfSense names a phase 1's
    IKE SA ``con<ikeid>``; a phase 2 is up when a child SA of its ``reqid`` is
    installed). A phase 2's ``proposal`` is what pfSense hands strongSwan for it.
    Never the pre-shared key."""
    up = {
        _text(sa.get("con_id"))
        for sa in _rows(sas)
        if _text(sa.get("state")).upper() == "ESTABLISHED"
    }
    installed = {
        child.get("reqid")
        for sa in _rows(sas)
        for child in _rows(sa.get("child_sas"))
        if _text(child.get("state")).upper() == "INSTALLED" and type(child.get("reqid")) is int
    }
    phase1 = [
        {
            "description": _text(row.get("descr")),
            "remote_gateway": _text(row.get("remote_gateway")),
            "ike_version": _text(row.get("iketype")),
            "protocol": _text(row.get("protocol")),
            "interface": _text(row.get("interface")),
            "mode": _text(row.get("mode")),
            "authentication_method": _text(row.get("authentication_method")),
            "enabled": _on(row, "disabled"),
            "connected": row.get("ikeid") is not None and f"con{row.get('ikeid')}" in up,
        }
        for row in _rows(phase1s)
    ]
    phase2 = [
        {
            "description": _text(row.get("descr")),
            "mode": _text(row.get("mode")),
            "protocol": _text(row.get("protocol")),
            "proposal": _phase2_proposal(row),
            "local": _selector(
                row.get("localid_type"), row.get("localid_address"), row.get("localid_netbits")
            ),
            "remote": _selector(
                row.get("remoteid_type"), row.get("remoteid_address"), row.get("remoteid_netbits")
            ),
            "enabled": _on(row, "disabled"),
            "connected": type(row.get("reqid")) is int and row.get("reqid") in installed,
        }
        for row in _rows(phase2s)
    ]
    return {"phase1": phase1, "phase2": phase2}


def ipsec_status(sas: Any) -> dict[str, Any]:
    """``GET /status/ipsec/sas`` as security associations; pfREST has no SPD read."""
    sad = [
        {
            "connection": _text(sa.get("con_id")),
            "state": _text(sa.get("state")),
            "version": sa.get("version"),
            "local_host": _text(sa.get("local_host")),
            "local_id": _text(sa.get("local_id")),
            "remote_host": _text(sa.get("remote_host")),
            "remote_id": _text(sa.get("remote_id")),
            "encryption": _text(sa.get("encr_alg")),
            "integrity": _text(sa.get("integ_alg")),
            "dh_group": _text(sa.get("dh_group")),
            "established": sa.get("established"),
            "child_sas": len(_rows(sa.get("child_sas"))),
        }
        for sa in _rows(sas)
    ]
    return {"sad": sad, "spd": []}


# ---- WireGuard (the pfSense-pkg-WireGuard package) ------------------------------
#
# Rows in the shape OPNsense's adapter gives the gateway page's WireGuard view. The
# config lists (``/vpn/wireguard/tunnels``, ``/peers``) carry no key but the public
# ones; the status lists (``/status/wireguard/...``) are empty while WireGuard's
# global switch (VPN > WireGuard > Settings) is off, so the live fields stay empty.

#: WireGuard drops a session this long after its last handshake (REJECT_AFTER_TIME).
WG_SESSION_SECONDS = 180


def _live(handshake: int, now: float) -> bool:
    """A handshake younger than a WireGuard session (0 is none yet)."""
    return handshake > 0 and now - handshake < WG_SESSION_SECONDS


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _cidrs(value: Any) -> str:
    """pfREST's address lists (``[{"address", "mask"}]``) as ``a/m, b/m``."""
    return ", ".join(
        f"{_text(a['address'])}/{a['mask']}"
        if a.get("mask") not in (None, "")
        else _text(a["address"])
        for a in _rows(value)
        if a.get("address")
    )


def wireguard_servers(tunnels: Any, peers: Any, status: Any) -> dict[str, Any]:
    """``GET /vpn/wireguard/tunnels``, its peers and ``/status/wireguard/tunnels``.

    ``peers`` names each tunnel's peers by public key (pfREST ids are list
    positions); ``status`` is the live ``up``/``down``, empty while WireGuard is off."""
    live = {_text(r.get("name")): r for r in _rows(status)}
    rows = []
    for row in _rows(tunnels):
        device = _text(row.get("name"))
        state = live.get(device, {})
        rows.append(
            {
                # The page edits and deletes a tunnel by this: pfREST's own id is
                # the tunnel's list position, the device name never changes.
                "id": device,
                "name": _text(row.get("descr")) or device,
                "device": device,
                "description": _text(row.get("descr")),
                "enabled": row.get("enabled") is True,
                "public_key": _text(row.get("publickey")),
                "listen_port": _int(row.get("listenport")),
                "tunnel_address": _cidrs(row.get("addresses")),
                "mtu": _int(row.get("mtu")),
                "peers": [
                    _text(p.get("publickey")) for p in _rows(peers) if p.get("tun") == device
                ],
                "status": _text(state.get("status")),
                "transfer_rx": _int(state.get("transfer_rx")) or 0,
                "transfer_tx": _int(state.get("transfer_tx")) or 0,
            }
        )
    return {"servers": rows, "count": len(rows)}


def wireguard_peers(peers: Any, status: Any, now: float) -> dict[str, Any]:
    """``GET /vpn/wireguard/peers`` with the live handshake and transfer from
    ``/status/wireguard/peers``; ``connected`` while the last handshake is younger
    than a WireGuard session. The pre-shared key is never read."""
    live = {(_text(r.get("tunnel_device")), _text(r.get("public_key"))): r for r in _rows(status)}
    rows = []
    for row in _rows(peers):
        tunnel, key = _text(row.get("tun")), _text(row.get("publickey"))
        state = live.get((tunnel, key), {})
        handshake = _int(state.get("latest_handshake")) or 0
        rows.append(
            {
                "id": refs.row_ref("wireguard_peers", {"tun": tunnel, "publickey": key}),
                "name": _text(row.get("descr")),
                "enabled": row.get("enabled") is True,
                "tunnel": tunnel,
                "public_key": key,
                "endpoint_address": _text(row.get("endpoint")),
                "endpoint_port": _int(row.get("port")),
                "tunnel_address": _cidrs(row.get("allowedips")),
                "keepalive": _int(row.get("persistentkeepalive")),
                "last_handshake": (
                    datetime.fromtimestamp(handshake, UTC).isoformat() if handshake > 0 else None
                ),
                "transfer_rx": _int(state.get("transfer_rx")) or 0,
                "transfer_tx": _int(state.get("transfer_tx")) or 0,
                "connected": _live(handshake, now),
            }
        )
    return {"peers": rows, "count": len(rows)}


def wireguard_handshakes(status: Any, now: float) -> dict[str, Any]:
    """``GET /status/wireguard/peers`` as the page's handshake rows (epoch seconds;
    0 is a peer that never completed one), with OPNsense's words for the state:
    ``online`` while the last handshake is younger than a WireGuard session."""
    return _table(
        "handshakes",
        [
            {
                "peer": _text(r.get("descr")) or _text(r.get("public_key")),
                "public_key": _text(r.get("public_key")),
                "interface": _text(r.get("tunnel_device")),
                "endpoint": _text(r.get("endpoint")),
                "latest_handshake": _int(r.get("latest_handshake")),
                "transfer_rx": _int(r.get("transfer_rx")),
                "transfer_tx": _int(r.get("transfer_tx")),
                "status": (
                    "online" if _live(_int(r.get("latest_handshake")) or 0, now) else "offline"
                ),
            }
            for r in _rows(status)
        ],
    )


def onetoone_nat(data: Any) -> dict[str, Any]:
    """``GET /firewall/nat/one_to_one/mappings`` with the page's 1:1 NAT columns
    (``enabled`` is "1" or "0", as the page reads it; ``internal`` is pfSense's
    source; ``nobinat`` is an exclusion)."""
    return _table(
        "onetoone_nat_rules",
        [
            {
                "enabled": "1" if _on(row, "disabled") else "0",
                "interface": _text(row.get("interface")),
                "type": "exclude" if row.get("nobinat") is True else "binat",
                "external": _text(row.get("external")),
                "internal": _text(row.get("source")),
                "destination": _text(row.get("destination")),
                "description": _text(row.get("descr")),
                "ip_protocol": _text(row.get("ipprotocol")),
                "nat_reflection": _text(row.get("natreflection")),
            }
            for row in _rows(data)
        ],
    )
