# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A distribution's DHCP scope on a VLAN that has FreeSDN's scope, or somebody else's.

E213: a VLAN distributed again with another DHCP range was answered "already there" and
kept handing out the old range. FreeSDN's own row is now changed; nobody else's is. The
undo leaves such a row as it is, and the step says so.
E527: DNS servers, a domain and a lease time asked for were dropped where the DHCP server
could not be given them, and a change of only these was answered "already there".
E215: DHCP on a limb was reported off while Kea handed out an operator's subnet there,
and while Dnsmasq did with Kea switched on too.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.adapters.mikrotik.adapter import MikroTikAdapter
from tests.adapters.test_mikrotik_two_dhcp_servers import _adapter as _mikrotik
from tests.adapters.test_mikrotik_two_dhcp_servers import _nothing_written
from tests.adapters.test_opnsense_kea_scope import MARKER, SUBNET_UUID, _create, _KeaApi
from tests.adapters.test_opnsense_routed_vlan import (
    LAN,
    OPT1,
    OTHER_UUID,
    RANGE_UUID,
    VLAN_ROW,
    _adapter,
    _scope,
)

VLAN_MARKER = "[FreeSdn:managed] vlan3998"


class _Api(_KeaApi):
    """Kea and Dnsmasq on one box, each with its own scopes and switch."""

    def __init__(self, *, kea_on: bool, dnsmasq_on: bool, **kwargs: Any) -> None:
        ranges = kwargs.pop("ranges", None)
        super().__init__(**kwargs)
        self.vlans = [VLAN_ROW]
        self.servers = {"kea_on": kea_on, "dnsmasq_on": dnsmasq_on}
        self.ranges = list(ranges or [])

    async def set_dnsmasq_range(self, uuid: str, body: dict[str, Any], *, force: bool = False):
        self.writes.append(("set_range", (uuid, body)))
        return {"result": "saved"}

    async def set_kea_dhcpv4_subnet(self, uuid: str, body: dict[str, Any], *, force: bool = False):
        self.writes.append(("set_subnet", (uuid, body)))
        return {"result": "saved"}


def _range(uuid: str, description: str, start: str, end: str) -> dict[str, Any]:
    return {
        "uuid": uuid,
        "interface": "opt1",
        "description": description,
        "start_addr": start,
        "end_addr": end,
    }


# ── E213: another range asked for ───────────────────────────────────────────


async def test_a_changed_range_is_changed_in_dnsmasq() -> None:
    theirs = _range(OTHER_UUID, "office", "198.18.98.10", "198.18.98.20")
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.50", "198.18.98.60")
    api = _Api(kea_on=False, dnsmasq_on=True, ranges=[theirs, ours])
    result = await _scope(api)
    assert result.success, result.error
    (kind, (uuid, body)), *rest = api.writes
    assert (kind, uuid) == ("set_range", RANGE_UUID)
    assert (body["start_addr"], body["end_addr"]) == ("198.18.98.100", "198.18.98.200")
    assert body["interface"] == "opt1" and body["description"] == VLAN_MARKER
    assert rest == [("reconfigure", None)]
    # Undoing this distribution must not delete a range it did not make.
    assert result.data["already_existed"] is True
    assert "198.18.98.50-198.18.98.60" in (result.message or "")


async def test_the_same_range_in_dnsmasq_is_left_as_it_is() -> None:
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.100", "198.18.98.200")
    api = _Api(kea_on=False, dnsmasq_on=True, ranges=[ours])
    result = await _scope(api)
    assert result.success and result.data["already_existed"] is True and api.writes == []


async def test_two_dnsmasq_ranges_of_freesdn_change_nothing() -> None:
    api = _Api(
        kea_on=False,
        dnsmasq_on=True,
        ranges=[
            _range(RANGE_UUID, VLAN_MARKER, "198.18.98.50", "198.18.98.60"),
            _range(OTHER_UUID, VLAN_MARKER, "198.18.98.70", "198.18.98.80"),
        ],
    )
    result = await _scope(api)
    assert not result.success and "nothing was changed" in (result.error or "")
    assert api.writes == []


@pytest.mark.parametrize(
    "held",
    [
        {"subnet": "198.18.98.0/24", "pools": "198.18.98.50-198.18.98.60"},
        {"subnet": "192.0.2.0/24", "pools": "198.18.98.100-198.18.98.200"},
    ],
    ids=["other-pool", "other-network"],
)
async def test_a_changed_scope_is_changed_in_kea(held: dict[str, str]) -> None:
    operators = {"uuid": OTHER_UUID, "description": "operator's", "subnet": "10.0.0.0/24"}
    api = _Api(
        kea_on=True,
        dnsmasq_on=False,
        subnets=[operators, {"uuid": SUBNET_UUID, "description": MARKER, **held}],
        kea_listening=["lan", "opt1"],
    )
    result = await _create(api)
    assert result.success, result.error
    (kind, (uuid, body)), *rest = api.writes
    assert (kind, uuid) == ("set_subnet", SUBNET_UUID)
    assert (body["subnet"], body["pools"]) == ("198.18.98.0/24", "198.18.98.100-198.18.98.200")
    assert rest == [("kea_reconfigure", None)]
    assert result.data["already_existed"] is True


async def test_the_same_kea_pool_written_with_spaces_is_left_as_it_is() -> None:
    held = {"subnet": "198.18.98.0/24", "pools": "198.18.98.100 - 198.18.98.200"}
    api = _Api(
        kea_on=True,
        dnsmasq_on=False,
        subnets=[{"uuid": SUBNET_UUID, "description": MARKER, **held}],
    )
    result = await _create(api)
    assert result.success and api.writes == []


async def test_the_step_says_that_its_undo_leaves_the_changed_range() -> None:
    """E213: the undo of a distribution that changed the range said the scope "was there
    before", and the new range stayed without a word."""
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.50", "198.18.98.60")
    dnsmasq = await _scope(_Api(kea_on=False, dnsmasq_on=True, ranges=[ours]))
    held = {"subnet": "198.18.98.0/24", "pools": "198.18.98.50-198.18.98.60"}
    subnet = {"uuid": SUBNET_UUID, "description": MARKER, **held}
    kea = await _create(_Api(kea_on=True, dnsmasq_on=False, subnets=[subnet]))
    for result in (dnsmasq, kea):
        said = result.data["left_in_place"]
        assert "range now 198.18.98.100-198.18.98.200 (before: 198.18.98.50-198.18.98.60)" in said
        assert "Undoing this distribution leaves it as it is now" in said


# ── E527: DNS servers, domain and lease time ────────────────────────────────

ASKED: dict[str, Any] = {
    "gateway": "198.18.98.1",
    "dns_servers": ["198.18.98.1", "192.0.2.53"],
    "domain_name": "lab.example",
    "lease_time": 7200,
}


async def _asked(api: _Api, interface: str = "vlan3998", **other: Any) -> Any:
    return await _adapter(api).create_dhcp_scope(
        interface, "198.18.98.100", "198.18.98.200", **{**ASKED, **other}
    )


async def test_dnsmasq_is_given_the_domain_and_the_dns_servers_are_said() -> None:
    api = _Api(kea_on=False, dnsmasq_on=True)
    result = await _asked(api)
    assert result.success, result.error
    assert api.writes[0][0] == "add_range"
    body = api.writes[0][1]
    assert (body["domain"], body["lease_time"]) == ("lab.example", "7200")
    assert "DNS servers 198.18.98.1,192.0.2.53 were not set" in result.data["left_in_place"]
    assert "option 6" in result.data["left_in_place"]


async def test_the_firewall_itself_as_dns_server_needs_no_note() -> None:
    """What Dnsmasq hands out by itself."""
    for servers in (["198.18.98.1"], None):
        result = await _asked(_Api(kea_on=False, dnsmasq_on=True), dns_servers=servers)
        assert result.success and "left_in_place" not in result.data


@pytest.mark.parametrize(
    ("held", "said"),
    [
        ({"lease_time": "86400", "domain": "lab.example"}, "lease time now 7200 s (before: 86400"),
        ({"lease_time": "7200", "domain": "old.example"}, "domain now lab.example (before: old."),
        ({"lease_time": "", "domain": ""}, "domain now lab.example (before: the router's own)"),
    ],
    ids=["lease", "domain", "none"],
)
async def test_another_domain_or_lease_is_changed_in_dnsmasq(held: dict[str, str], said: str):
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.100", "198.18.98.200")
    api = _Api(kea_on=False, dnsmasq_on=True, ranges=[{**ours, **held}])
    result = await _asked(api, dns_servers=[])
    assert result.success, result.error
    (kind, (uuid, body)), *_rest = api.writes
    assert (kind, uuid) == ("set_range", RANGE_UUID)
    assert (body["domain"], body["lease_time"]) == ("lab.example", "7200")
    assert result.data["already_existed"] is True and said in result.data["left_in_place"]


async def test_kea_is_given_the_domain() -> None:
    api = _Api(kea_on=True, dnsmasq_on=False)
    result = await _asked(api, "opt1")
    assert result.success, result.error
    assert api.writes[0][0] == "add_subnet"
    assert api.writes[0][1]["option_data"] == {
        "routers": "198.18.98.1",
        "domain_name_servers": "198.18.98.1,192.0.2.53",
        "domain_name": "lab.example",
    }
    assert "left_in_place" not in result.data


#: A subnet FreeSDN made, as OPNsense's search lists it.
KEA_ROW = {
    "uuid": SUBNET_UUID,
    "description": MARKER,
    "subnet": "198.18.98.0/24",
    "pools": "198.18.98.100-198.18.98.200",
    "valid_lifetime": "7200",
    "option_data.domain_name_servers": "198.18.98.1,192.0.2.53",
    "option_data.domain_name": "lab.example",
}


@pytest.mark.parametrize(
    ("held", "said"),
    [
        ({"valid_lifetime": "4000"}, "lease time now 7200 s (before: 4000 s)"),
        (
            {"option_data.domain_name_servers": "192.0.2.99"},
            "DNS servers now 198.18.98.1,192.0.2.53 (before: 192.0.2.99)",
        ),
        ({"option_data.domain_name": "old.example"}, "domain now lab.example (before: old."),
    ],
    ids=["lease", "dns", "domain"],
)
async def test_other_options_are_changed_in_kea(held: dict[str, str], said: str) -> None:
    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[{**KEA_ROW, **held}])
    result = await _asked(api, "opt1")
    assert result.success, result.error
    (kind, (uuid, body)), *_rest = api.writes
    assert (kind, uuid, body["valid_lifetime"]) == ("set_subnet", SUBNET_UUID, "7200")
    assert body["option_data"]["domain_name"] == "lab.example"
    assert body["option_data"]["domain_name_servers"] == "198.18.98.1,192.0.2.53"
    assert result.data["already_existed"] is True and said in result.data["left_in_place"]


async def test_another_gateway_is_changed_in_kea() -> None:
    """E527: the subnet's gateway was not compared, so a distribution with another one was
    answered "already there" and the clients kept the old one."""
    held = {**KEA_ROW, "option_data.routers": "198.18.98.1", "option_data_autocollect": "0"}
    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[held])

    result = await _asked(api, "opt1", gateway="198.18.98.254")

    assert result.success, result.error
    (kind, (uuid, body)), *_rest = api.writes
    assert (kind, uuid) == ("set_subnet", SUBNET_UUID)
    assert body["option_data"]["routers"] == "198.18.98.254"
    said = "gateway now 198.18.98.254 (before: 198.18.98.1)"
    assert said in result.data["left_in_place"]

    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[held])
    assert (await _asked(api, "opt1")).data["already_existed"] is True
    assert api.writes == []


async def test_a_kea_subnet_as_asked_is_left_as_it_is() -> None:
    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[KEA_ROW])
    result = await _asked(api, "opt1")
    assert result.success and result.data["already_existed"] is True, result
    assert api.writes == [] and "left_in_place" not in result.data


async def test_keas_auto_collect_is_off_where_it_would_replace_what_was_asked_for() -> None:
    """E527: with ``option_data_autocollect`` on, OPNsense replaces a subnet's routers and
    DNS servers by the interface's own address at every save of Kea's settings (telling Kea
    to listen there is one), so the clients never got the servers asked for."""
    api = _Api(kea_on=True, dnsmasq_on=False)
    await _asked(api, "opt1")
    assert api.writes[0][1]["option_data_autocollect"] == "0"

    # The firewall itself is what it collects.
    api = _Api(kea_on=True, dnsmasq_on=False)
    await _asked(api, "opt1", dns_servers=None)
    assert api.writes[0][1]["option_data_autocollect"] == "1"

    # Another router only: the clients still need a DNS server.
    api = _Api(kea_on=True, dnsmasq_on=False)
    await _asked(api, "opt1", gateway="198.18.98.254", dns_servers=None)
    body = api.writes[0][1]
    assert body["option_data_autocollect"] == "0"
    assert body["option_data"]["routers"] == "198.18.98.254"
    assert body["option_data"]["domain_name_servers"] == "198.18.98.1"

    # A subnet FreeSDN made before, still as asked but bound to be replaced.
    row = {**KEA_ROW, "option_data_autocollect": "1"}
    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[row])
    result = await _asked(api, "opt1")
    assert result.success, result.error
    assert api.writes[0][1][1]["option_data_autocollect"] == "0"


@pytest.mark.parametrize("kea", [True, False], ids=["kea", "dnsmasq"])
async def test_what_is_not_asked_for_stays_as_it_was_set_by_hand(kea: bool) -> None:
    """E527: a value a distribution does not set (None, or left out) is not asked for. A new
    range changes the range only; a new scope gets a lease of a day."""
    none: dict[str, Any] = {"gateway": "198.18.98.1", "dns_servers": None, "domain_name": None}
    span = ("opt1", "198.18.98.110", "198.18.98.190")
    ours = _range(RANGE_UUID, MARKER, "198.18.98.100", "198.18.98.200")
    ours |= {"lease_time": "7200", "domain": "by.hand"}
    api = _Api(kea_on=kea, dnsmasq_on=not kea, subnets=[KEA_ROW], ranges=[ours])
    result = await _adapter(api).create_dhcp_scope(*span, **none)
    assert result.success, result.error
    _kind, (_uuid, body) = api.writes[0]
    assert not {"lease_time", "valid_lifetime", "domain", "option_data_autocollect"} & set(body)
    assert body.get("option_data", {}) == ({"routers": "198.18.98.1"} if kea else {})
    assert "domain" not in result.data["left_in_place"]

    api = _Api(kea_on=kea, dnsmasq_on=not kea)
    result = await _adapter(api).create_dhcp_scope(*span, **none, lease_time=None)
    assert result.success, result.error
    assert api.writes[0][1]["valid_lifetime" if kea else "lease_time"] == "86400"


#: What a distribution sends: None is not set, empty is cleared.
DNS = [None, [], ["192.0.2.53"]]
DOMAINS = [None, "", "lab.example"]
SENT_IDS = ["not-set", "cleared", "set"]


@pytest.mark.parametrize("domain", DOMAINS, ids=SENT_IDS)
@pytest.mark.parametrize("dns", DNS, ids=SENT_IDS)
async def test_kea_is_sent_what_was_set_or_cleared(dns: list[str] | None, domain: str | None):
    """E527: each by itself. DNS servers alone reset a domain set by hand, a cleared domain
    was not seen without them, and a lease of a day replaced the one there."""
    sent: dict[str, Any] = {"dns_servers": dns, "domain_name": domain, "lease_time": None}
    api = _Api(kea_on=True, dnsmasq_on=False)
    assert (await _asked(api, "opt1", **sent)).success
    options = {"routers": "198.18.98.1"}
    if dns:
        options["domain_name_servers"] = "192.0.2.53"
    if domain:
        options["domain_name"] = domain
    body = api.writes[0][1]
    # Kea's own answers for the rest: nothing to clear in a new subnet.
    assert body["option_data"] == options and body["valid_lifetime"] == "86400"
    assert body["option_data_autocollect"] == ("0" if dns else "1")

    by_hand = {
        "option_data.domain_name_servers": "192.0.2.99",
        "option_data.domain_name": "by.hand",
        "option_data_autocollect": "0",
    }
    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[{**KEA_ROW, **by_hand}])
    result = await _asked(api, "opt1", **sent)
    assert result.success and result.data["already_existed"] is True, result
    if dns is None and domain is None:
        assert api.writes == [] and "left_in_place" not in result.data
        return
    options = {"routers": "198.18.98.1"}
    if dns is not None:
        # Cleared is the firewall itself: Kea names no DNS server at all without one.
        options["domain_name_servers"] = "192.0.2.53" if dns else "198.18.98.1"
    if domain is not None:
        options["domain_name"] = domain
    _kind, (_uuid, body) = api.writes[0]
    assert body["option_data"] == options and "valid_lifetime" not in body
    said = result.data["left_in_place"]
    assert ("DNS servers now" in said) is (dns is not None)
    assert ("domain now" in said) is (domain is not None)


@pytest.mark.parametrize("domain", DOMAINS, ids=SENT_IDS)
@pytest.mark.parametrize("dns", DNS, ids=SENT_IDS)
async def test_dnsmasq_is_sent_what_was_set_or_cleared(dns: list[str] | None, domain: str | None):
    """E527, as for Kea. FreeSDN does not write Dnsmasq's DNS servers: the step says that
    they were not set, or not cleared."""
    ours = _range(RANGE_UUID, MARKER, "198.18.98.100", "198.18.98.200")
    ours |= {"lease_time": "7200", "domain": "by.hand"}
    for there in ([], [ours]):
        api = _Api(kea_on=False, dnsmasq_on=True, ranges=there)
        result = await _asked(api, "opt1", dns_servers=dns, domain_name=domain, lease_time=None)
        assert result.success, result.error
        written = [body for kind, body in api.writes if kind in ("add_range", "set_range")]
        if there:
            assert bool(written) is (domain is not None)
            written = [body for _uuid, body in written]
        for body in written:
            # Nothing to clear in a new range.
            assert body.get("domain") == (domain if there else domain or None)
            assert body.get("lease_time") == (None if there else "86400")
        said = result.data.get("left_in_place", "")
        assert ("DNS servers 192.0.2.53 were not set" in said) is bool(dns)
        assert ("DNS servers were not cleared" in said) is (dns == [])


@pytest.mark.parametrize("there", ["none", "by-hand", "cleared-before"])
@pytest.mark.parametrize("kea", [True, False], ids=["kea", "dnsmasq"])
async def test_the_step_names_what_the_scope_no_longer_has(kea: bool, there: str) -> None:
    """E527: a distribution sends a cleared value again until the gateway says that it is
    gone, and no answer said so. A lease of a day clears the lease time; Kea names the
    firewall itself where no DNS server is asked for, which is what a client gets with none.
    Dnsmasq's DNS servers are not FreeSDN's to clear."""
    subnet, span = dict(KEA_ROW), _range(RANGE_UUID, MARKER, "198.18.98.100", "198.18.98.200")
    if there == "by-hand":
        subnet |= {"option_data.domain_name_servers": "192.0.2.99", "option_data_autocollect": "0"}
        span |= {"lease_time": "7200", "domain": "by.hand"}
    else:
        subnet |= {
            "option_data.domain_name_servers": "198.18.98.1",
            "option_data.domain_name": "",
            "valid_lifetime": "86400",
        }
        span |= {"lease_time": "86400", "domain": ""}
    clears: dict[str, Any] = {"dns_servers": [], "domain_name": "", "lease_time": 86400}
    dns = ["dns_servers"] if kea else []

    def _box() -> _Api:
        rows: dict[str, Any] = {} if there == "none" else {"subnets": [subnet], "ranges": [span]}
        return _Api(kea_on=kea, dnsmasq_on=not kea, **rows)

    api = _box()
    result = await _asked(api, "opt1", **clears)
    assert result.success and result.data["cleared"] == [*dns, "domain_name", "lease_time"]
    assert bool(api.writes) is (there != "cleared-before")
    # Each by itself, and nothing said where nothing was to be cleared.
    result = await _asked(_box(), "opt1", **{**clears, "domain_name": None, "lease_time": 3600})
    assert result.data["cleared"] == dns
    assert "cleared" not in (await _asked(_box(), "opt1")).data


@pytest.mark.parametrize("kea", [True, False], ids=["kea", "dnsmasq"])
@pytest.mark.parametrize("held", ["7200", ""], ids=["by-hand", "the-servers-own"])
async def test_a_lease_time_alone_changes_the_lease_time_alone(kea: bool, held: str) -> None:
    """E527: also in a scope made without one, which hands out the server's own."""
    ours = _range(RANGE_UUID, MARKER, "198.18.98.100", "198.18.98.200")
    ours |= {"lease_time": held, "domain": "by.hand"}
    row = {**KEA_ROW, "valid_lifetime": held}
    api = _Api(kea_on=kea, dnsmasq_on=not kea, subnets=[row], ranges=[ours])
    result = await _asked(api, "opt1", dns_servers=None, domain_name=None, lease_time=3600)
    assert result.success, result.error
    _kind, (_uuid, body) = api.writes[0]
    assert body["valid_lifetime" if kea else "lease_time"] == "3600"
    assert "domain" not in body and "domain_name" not in body.get("option_data", {})
    assert "domain_name_servers" not in body.get("option_data", {})


async def test_no_dns_servers_asked_for_clears_keas() -> None:
    api = _Api(kea_on=True, dnsmasq_on=False, subnets=[KEA_ROW])
    result = await _asked(api, "opt1", dns_servers=[], domain_name="")
    assert result.success, result.error
    options = api.writes[0][1][1]["option_data"]
    # Kea gives a client no DNS server at all when it names none.
    assert options == {
        "routers": "198.18.98.1",
        "domain_name_servers": "198.18.98.1",
        "domain_name": "",
    }


def _engines_server(**extra: str) -> dict[str, str]:
    return {
        ".id": "*S1",
        "name": "FreeSdn_vlan3992",
        "interface": "fsdn-e2e-chr",
        "address-pool": "FreeSdn_vlan3992_pool",
        **extra,
    }


async def _mikrotik_scope(adapter: MikroTikAdapter, start: str, end: str) -> Any:
    return await adapter.create_dhcp_scope(
        "vlan3992", start, end, gateway="10.239.92.1", subnet="10.239.92.0/24"
    )


async def test_a_changed_range_is_changed_on_a_mikrotik() -> None:
    adapter, api = _mikrotik([_engines_server()])
    result = await _mikrotik_scope(adapter, "10.239.92.20", "10.239.92.40")
    assert result.success, result.error
    api.update_ip_pool.assert_awaited_once()
    assert api.update_ip_pool.await_args.args[1] == {"ranges": "10.239.92.20-10.239.92.40"}
    api.add_dhcp_server.assert_not_awaited()
    assert (result.data["id"], result.data["already_existed"]) == ("*S1", True)
    assert "10.239.92.20-10.239.92.40" in (result.message or "")
    # The undo leaves the new range, and the step says so (E213).
    assert "range now 10.239.92.20-10.239.92.40 (before: " in result.data["left_in_place"]
    assert "Undoing this distribution leaves it as it is now" in result.data["left_in_place"]


async def test_another_server_on_a_mikrotik_keeps_its_range() -> None:
    adapter, api = _mikrotik([_engines_server(name="office")])
    result = await _mikrotik_scope(adapter, "10.239.92.20", "10.239.92.40")
    assert result.success and result.data["already_existed"] is True
    _nothing_written(api)


# ── E215: DHCP off on a limb ────────────────────────────────────────────────

OPERATORS_SUBNET = {
    "uuid": OTHER_UUID,
    "description": "office",
    "subnet": "198.18.98.0/24",
    "pools": "198.18.98.10-198.18.98.20",
}


async def test_a_limb_where_kea_serves_an_operators_subnet_is_a_conflict() -> None:
    ours = {"uuid": SUBNET_UUID, "description": VLAN_MARKER, "subnet": "198.18.98.0/24"}
    api = _Api(
        kea_on=True,
        dnsmasq_on=False,
        subnets=[OPERATORS_SUBNET, ours],
        kea_listening=["lan", "opt1"],
    )
    result = await _adapter(api).suppress_dhcp(3998)
    assert not result.success and result.error_code == "CONFLICT", result
    assert "Kea hands out 198.18.98.10-198.18.98.20 on opt1" in (result.error or "")
    assert api.writes == []


@pytest.mark.parametrize(
    ("listening", "subnet"),
    [(["lan"], "198.18.98.0/24"), (["lan", "opt1"], "10.0.0.0/24")],
    ids=["not-listening-there", "another-network"],
)
async def test_an_operators_subnet_that_does_not_serve_the_limb_is_no_conflict(
    listening: list[str], subnet: str
) -> None:
    api = _Api(
        kea_on=True,
        dnsmasq_on=False,
        subnets=[{**OPERATORS_SUBNET, "subnet": subnet}],
        kea_listening=listening,
    )
    result = await _adapter(api).suppress_dhcp(3998)
    assert result.success and result.data["already_absent"] is True, result
    assert api.writes == []


async def test_dnsmasq_is_looked_at_with_kea_on_too() -> None:
    theirs = _range(OTHER_UUID, "office", "198.18.98.10", "198.18.98.20")
    api = _Api(kea_on=True, dnsmasq_on=True, ranges=[theirs])
    result = await _adapter(api).suppress_dhcp(3998)
    assert not result.success and result.error_code == "CONFLICT", result
    assert "Dnsmasq hands out 198.18.98.10-198.18.98.20 on opt1" in (result.error or "")
    assert api.writes == []


async def test_freesdns_dnsmasq_range_is_deleted_with_kea_on_too() -> None:
    ours = _range(RANGE_UUID, VLAN_MARKER, "198.18.98.100", "198.18.98.200")
    api = _Api(kea_on=True, dnsmasq_on=True, ranges=[ours], export=[LAN, OPT1])
    result = await _adapter(api).suppress_dhcp(3998)
    assert result.success and result.data["backend"] == "dnsmasq", result
    assert api.writes == [("del_range", RANGE_UUID), ("reconfigure", None)]
