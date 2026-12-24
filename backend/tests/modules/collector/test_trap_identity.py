# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A received trap says which trap it is, and its values read as values.

Found on the lab CHR (2026-12-10, RouterOS 7.25 link traps through the built-in
receiver): every trap was stored as "SNMP trap from 10.250.0.14" with ``trap_type``
"v2c", sysUpTime read "009730" and the agent address "0afa000e" (SNMP application
types fell through to hex), and the varbinds were a list the Log Explorer showed as
``0 = [object Object]``. The packets below have the shape of those traps.
"""

from __future__ import annotations

from app.modules.collector.api import _varbinds_map
from app.modules.collector.services.snmp_trap import _parse_snmp_trap


def _tlv(tag: int, payload: bytes) -> bytes:
    if len(payload) < 128:
        return bytes([tag, len(payload)]) + payload
    assert len(payload) < 256
    return bytes([tag, 0x81, len(payload)]) + payload  # long-form length, as real traps use


def _oid(dotted: str) -> bytes:
    arcs = [int(a) for a in dotted.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        out.extend(reversed(chunk))
    return _tlv(0x06, bytes(out))


def _int(value: int) -> bytes:
    return _tlv(0x02, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def _vb(oid: str, value: bytes) -> bytes:
    return _tlv(0x30, _oid(oid) + value)


def _message(version: int, pdu: bytes) -> bytes:
    return _tlv(0x30, _int(version) + _tlv(0x04, b"lab-community") + pdu)


def _v2c(trap_oid: str, *extra: bytes, pdu: int = 0xA7) -> bytes:
    varbinds = (
        _vb("1.3.6.1.2.1.1.3.0", _tlv(0x43, b"\x00\x97\x20"))  # sysUpTime, TimeTicks
        + _vb("1.3.6.1.6.3.1.1.4.1.0", _oid(trap_oid))  # snmpTrapOID.0
        + _vb("1.3.6.1.6.3.18.1.3", _tlv(0x40, bytes([10, 250, 0, 14])))  # IpAddress
        + b"".join(extra)
    )
    return _message(1, _tlv(pdu, _int(1) + _int(0) + _int(0) + _tlv(0x30, varbinds)))


def test_a_v2c_link_trap_is_named_and_its_values_decoded():
    packet = _v2c(
        "1.3.6.1.6.3.1.1.5.4",  # linkUp
        _vb("1.3.6.1.2.1.2.2.1.1.4", _int(4)),  # ifIndex
        _vb("1.3.6.1.2.1.2.2.1.10.4", _tlv(0x41, b"\x00\xff\xff\xff\xff")),  # Counter32
    )
    parsed = _parse_snmp_trap(packet, "10.250.0.14")
    assert parsed is not None
    assert parsed["trap_type"] == "1.3.6.1.6.3.1.1.5.4"
    assert parsed["message"] == "SNMP v2c trap linkUp from 10.250.0.14 (community=<redacted>)"
    assert parsed["varbinds"] == {
        "1.3.6.1.2.1.1.3.0": 38688,
        "1.3.6.1.6.3.1.1.4.1.0": "1.3.6.1.6.3.1.1.5.4",
        "1.3.6.1.6.3.18.1.3": "10.250.0.14",
        "1.3.6.1.2.1.2.2.1.1.4": 4,
        "1.3.6.1.2.1.2.2.1.10.4": 4294967295,
    }
    assert "lab-community" not in str(parsed)


def test_an_inform_is_read_like_a_trap():
    """E1161: a device set to "inform" sends the same fields and asks for an answer. They were
    read as another kind of message: no name, no OID and no values."""
    link = _vb("1.3.6.1.2.1.2.2.1.1.4", _int(4))
    trap = _parse_snmp_trap(_v2c("1.3.6.1.6.3.1.1.5.3", link), "10.250.0.14")
    inform = _parse_snmp_trap(_v2c("1.3.6.1.6.3.1.1.5.3", link, pdu=0xA6), "10.250.0.14")

    assert trap is not None and inform is not None
    assert inform["trap_type"] == "1.3.6.1.6.3.1.1.5.3"
    assert "linkDown" in inform["message"]
    assert inform["varbinds"] == trap["varbinds"]


def test_a_vendor_v2c_trap_keeps_its_oid_and_enterprise():
    mikrotik = "1.3.6.1.4.1.14988.1.1.9.0.1"
    packet = _v2c(mikrotik, _vb("1.3.6.1.6.3.1.1.4.3.0", _oid("1.3.6.1.4.1.14988")))
    parsed = _parse_snmp_trap(packet, "10.250.0.14")
    assert parsed["trap_type"] == mikrotik
    assert parsed["enterprise_oid"] == "1.3.6.1.4.1.14988"
    assert parsed["message"] == f"SNMP v2c trap {mikrotik} from 10.250.0.14 (community=<redacted>)"


def _v1(generic: int, specific: int) -> bytes:
    pdu = _tlv(
        0xA4,
        _oid("1.3.6.1.4.1.14988")
        + _tlv(0x40, bytes([10, 250, 0, 14]))  # agent-addr
        + _int(generic)
        + _int(specific)
        + _tlv(0x43, b"\x01\x00")  # time-stamp
        + _tlv(0x30, _vb("1.3.6.1.2.1.2.2.1.1.3", _int(3))),
    )
    return _message(0, pdu)


def test_a_v1_generic_trap_is_named():
    parsed = _parse_snmp_trap(_v1(2, 0), "10.250.0.14")
    assert parsed["trap_type"] == "generic:2/specific:0"
    assert parsed["enterprise_oid"] == "1.3.6.1.4.1.14988"
    assert parsed["message"] == "SNMP v1 trap linkDown from 10.250.0.14 (community=<redacted>)"
    assert parsed["varbinds"] == {"1.3.6.1.2.1.2.2.1.1.3": 3}


def test_a_v1_enterprise_trap_says_which_one():
    parsed = _parse_snmp_trap(_v1(6, 17), "10.250.0.14")
    assert parsed["trap_type"] == "generic:6/specific:17"
    assert "v1 trap enterprise-specific 17 from" in parsed["message"]


def test_rows_stored_as_a_list_reach_the_page_as_a_map():
    stored = [
        {"oid": "1.3.6.1.2.1.1.3.0", "value": "009720"},
        {"oid": "1.3.6.1.6.3.1.1.4.1.0", "value": "1.3.6.1.6.3.1.1.5.4"},
    ]
    assert _varbinds_map(stored) == {
        "1.3.6.1.2.1.1.3.0": "009720",
        "1.3.6.1.6.3.1.1.4.1.0": "1.3.6.1.6.3.1.1.5.4",
    }
    agent_shape = {"1.3.6.1.6.3.1.1.4.1.0": "1.3.6.1.6.3.1.1.5.3"}
    assert _varbinds_map(agent_shape) == agent_shape
    assert _varbinds_map(None) is None
