# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What nft refuses in a section of OpenWrt's firewall configuration.

fw4 leaves out a section it cannot read, but hands some values to nft as they are. One that nft
does not take makes it refuse the whole rule set. Measured on the lab OpenWrt 25.12.
"""

from __future__ import annotations

import re
from typing import Any

from app.adapters.route_gateway import as_address

#: The sections looked at here.
KINDS = ("rule", "redirect", "ipset")
_ADDRESSES = ("src_ip", "dest_ip", "src_dip")
# Words nft keeps for itself: an address set cannot have such a name.
_KEPT = (
    "accept add all arp bridge chain comment counter create ct day define delete describe "
    "device devices dnat drop elements ether exists export fib flags flush goto handle hook "
    "hour icmp import include index inet insert ip ip6 jump limit list log map mark "
    "masquerade meta missing monitor netdev notrack osf policy position priority queue quota "
    "random reject replace reset return rt rule ruleset set size snat socket synproxy table "
    "tcp th timeout tproxy type typeof udp vlan "
)
# The protocols the router knows by name (its /etc/protocols and fw4's own words).
_BY_NAME = (
    "* ah all any ax.25 cphb dccp ddp egp eigrp encap esp etherip fc ggp gre hmp icmp icmpv6 "
    "idpr-cmtp idrp igmp igp ip ip-encap ipcomp ipencap ipip ipsec-ah ipsec-esp ipv6 "
    "ipv6-frag ipv6-icmp ipv6-nonxt ipv6-opts ipv6-route isis iso-tp4 l2tp ospf ospfigp pim "
    "pup rdp rspf rsvp sctp skip st tcp tcpudp udp udplite vmtp vrrp xns-idp xtp "
)
_WORDS = frozenset(_KEPT.split())
_PROTOCOLS = frozenset(_BY_NAME.split())
_NUMBER = re.compile(r"^[0-9]+\Z")
_DAY = re.compile(r"^\d{4}-\d\d-\d\d")


def _said(value: Any) -> list[str]:
    """The words of an option as fw4 reads them, each without its leading "!"."""
    words = value if isinstance(value, list) else str(value or "").split()
    return [word for x in words if (word := str(x).strip().removeprefix("!").strip())]


def _text_nft_takes(kind: str, section: dict[str, Any]) -> tuple[str, int]:
    """The option with the text of a section, and how many bytes of it nft takes. fw4 puts
    "!fw4: " before a name, and " (reflection)" after a forward's for its own rows."""
    if kind == "ipset":
        return "comment", 128
    forward = kind == "redirect" and str(section.get("target") or "DNAT").upper() == "DNAT"
    return "name", 109 if forward else 122


def _bad_address(text: str) -> str | None:
    first, dash, last = text.partition("-")
    if dash:
        low, high = as_address(first.strip()), as_address(last.strip())
        if low and high and low.version == high.version and int(low) > int(high):
            return f"the range {text!r} ends before it begins"
        return None
    host, slash, bits = text.partition("/")
    address = as_address(host)
    if slash and address is not None and _NUMBER.match(bits) and int(bits) > address.max_prefixlen:
        return f"{text!r} is no network: the number after the / is {address.max_prefixlen} at most"
    return None


def why_nft_refuses(kind: str, section: dict[str, Any]) -> str | None:
    """Why nft would refuse the rule set with this section in it, None when it would not."""
    option, most = _text_nft_takes(kind, section)
    if len(str(section.get(option) or "").encode()) > most:
        return (
            f"its name or description is too long, the router takes {most} characters (a letter "
            "with an accent counts as two)"
        )
    if kind == "ipset":
        name = str(section.get("name") or "")
        if name in _WORDS:
            return f"{name!r} is a word of the firewall itself, choose another name"
        return None
    if len(str(section.get("log") or "").encode()) > 127:
        return "its log text is too long, the router takes 127 characters"
    for address in (x for o in _ADDRESSES for x in _said(section.get(o))):
        if why := _bad_address(address):
            return why
    for protocol in _said(section.get("proto")):
        known = int(protocol) < 256 if _NUMBER.match(protocol) else protocol.lower() in _PROTOCOLS
        if not known:
            return f"the router does not know the protocol {protocol!r}, a number up to 255 works"
    for limit in ("limit", "log_limit"):
        if any(re.match(r"0+(/|$)", x) for x in _said(section.get(limit))):
            return f"a {limit} of 0 is none"
    burst = str(section.get("limit_burst") or "0")
    if not _NUMBER.match(burst):
        return f"limit_burst is a whole number, not {burst!r}"
    if any(len(device) > 15 for device in _said(section.get("device"))):
        return "the name of a network device has 15 characters at most"
    start, stop = (str(section.get(o) or "") for o in ("start_date", "stop_date"))
    if _DAY.match(start) and _DAY.match(stop) and start > stop:
        return "it ends before it begins"
    return None
