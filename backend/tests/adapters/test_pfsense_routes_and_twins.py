# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense objects that REST API v2 lets the box get wrong, seen on a lab 2.8.1 (12-29).

A static route that is switched off stayed in the kernel's table after the apply; two
objects alike in every field that identifies them could be made and then neither changed nor
deleted; and a DHCP range edited in FreeSDN was refused by the scope FreeSDN itself made.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest

from app.adapters.apply_context import apply_window
from app.adapters.pfsense.refs import encode, row_ref
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _iface,
    _port_forward,
    _vlan,
    make_adapter,
)

NET = "203.0.113.0/24"


@pytest.fixture(autouse=True)
def _writable(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr("app.adapters.pfsense.client._is_adapter_read_only", lambda: False)
    with apply_window():
        yield


def _route(**kw: Any) -> dict[str, Any]:
    return {"network": NET, "gateway": "WANGW", "descr": "n9", "disabled": False, **kw}


@dataclass
class _RoutingBox(FakePfSense):
    """Its apply does what pfSense's does: it adds the routes that are on and takes out
    those that were deleted, and leaves one that is only switched off where it is."""

    kernel: set[str] = field(default_factory=set)
    deleted: list[str] = field(default_factory=list)

    def _route(self, method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("DELETE", "/routing/static_route"):
            row = self.indexed["/routing/static_routes"][int(params["id"])]
            self.deleted.append(row["network"])
        if (method, path) == ("GET", "/routing/apply"):
            return 200, {"applied": True}
        if (method, path) == ("POST", "/routing/apply"):
            self.kernel -= set(self.deleted)
            self.deleted = []
            rows = self.indexed.get("/routing/static_routes", [])
            self.kernel |= {row["network"] for row in rows if not row.get("disabled")}
        return super()._route(method, path, params, body)


def _routing_box(*rows: dict[str, Any]) -> _RoutingBox:
    return _RoutingBox(indexed={"/routing/static_routes": list(rows)}, kernel={NET})


async def test_a_route_switched_off_is_out_of_the_kernel() -> None:
    """E1597: "Static route updated", and the box went on routing by it."""
    box = _routing_box(_route())
    adapter = make_adapter(box)
    ref = row_ref("routes", _route())

    off = await adapter.update_static_route(ref, {"disabled": True, "descr": "n9 off"})

    assert off.success, off.error
    assert box.kernel == set()
    [row] = box.indexed["/routing/static_routes"]
    assert (row["network"], row["disabled"], row["descr"]) == (NET, True, "n9 off")
    assert box.writes()[-1] == ("POST", "/routing/apply")

    on = await adapter.update_static_route(ref, {"disabled": False})
    assert on.success and box.kernel == {NET}
    [row] = box.indexed["/routing/static_routes"]
    assert row["disabled"] is False


async def test_a_route_whose_original_stays_has_no_copy_left_beside_it() -> None:
    """E1597: the switched off copy is written first, so that no route is ever lost. When
    pfSense then keeps the original, the copy goes again and the answer says it failed."""
    box = _routing_box(_route())
    ref = row_ref("routes", _route())
    kept = box._route

    def _keeps_the_original(method: str, path: str, params: dict[str, str], body: Any):
        if (method, path) == ("DELETE", "/routing/static_route") and params["id"] == "0":
            raise LookupError(path)
        return kept(method, path, params, body)

    box._route = _keeps_the_original  # type: ignore[method-assign]

    off = await make_adapter(box).update_static_route(ref, {"disabled": True})

    assert not off.success
    assert len(box.indexed["/routing/static_routes"]) == 1


def _moved_by_somebody(box: _RoutingBox, before: tuple[str, str], change: Any) -> None:
    """Somebody else's ``change`` on pfSense itself, just before FreeSDN's first request
    ``before`` that comes after the copy was made."""
    inner = box._route

    def _route_(method: str, path: str, params: dict[str, str], body: Any):
        nonlocal change
        made = ("POST", "/routing/static_route") in box.writes()
        if change is not None and made and (method, path) == before:
            change(box.indexed["/routing/static_routes"])
            change = None
        return inner(method, path, params, body)

    box._route = _route_  # type: ignore[method-assign]


_FIRST = _route(network="198.51.100.0/25", descr="another one")
_LAST = _route(network="198.51.100.128/25", descr="and one behind it")


@pytest.mark.parametrize("behind", [[], [_LAST]], ids=["last", "one behind it"])
async def test_a_route_switched_off_while_another_one_goes(behind: list[dict[str, Any]]) -> None:
    """E1597: a route is deleted by its place in the list. Another one removed on pfSense
    once the copy was made moved each up: the copy went and the route stayed on, or the
    route behind it went, and with the copy that was "Static route updated"."""
    box = _routing_box(_FIRST, _route(), *behind)
    _moved_by_somebody(box, ("GET", "/routing/static_routes"), lambda rows: rows.pop(0))
    if behind:
        box.kernel.add(_LAST["network"])

    off = await make_adapter(box).update_static_route(
        row_ref("routes", _route()), {"disabled": True}
    )

    assert off.success, off.error
    assert box.indexed["/routing/static_routes"] == [*behind, _route(disabled=True)]
    assert box.kernel == {row["network"] for row in behind}


async def test_a_copy_deleted_in_the_place_of_its_route_is_no_success() -> None:
    """E1597: a list that moves between the last look and the delete is found out by the
    answer: the copy has the route's network and gateway, and is told by being off."""
    box = _routing_box(_FIRST, _route())
    _moved_by_somebody(box, ("DELETE", "/routing/static_route"), lambda rows: rows.pop(0))

    off = await make_adapter(box).update_static_route(
        row_ref("routes", _route()), {"disabled": True}
    )

    assert box.indexed["/routing/static_routes"] == [_route()]
    assert not off.success and "a different object" in off.error


async def test_a_route_somebody_changed_meanwhile_stays_as_they_left_it() -> None:
    """E1597: what they saved is not taken away for a copy of what was there before, and
    no copy stays beside it."""
    box = _routing_box(_FIRST, _route())
    _moved_by_somebody(
        box,
        ("GET", "/routing/static_routes"),
        lambda rows: rows.__setitem__(slice(None), [_route(descr="by hand")]),
    )

    off = await make_adapter(box).update_static_route(
        row_ref("routes", _route()), {"disabled": True}
    )

    assert not off.success and "in the meantime" in off.error
    assert box.indexed["/routing/static_routes"] == [_route(descr="by hand")]


@pytest.mark.parametrize("unread", [1, 2], ids=["once", "and again"])
async def test_a_copy_does_not_stay_unsaid_when_the_routes_cannot_be_read(unread: int) -> None:
    """E1597: without the list the route is not deleted. Its copy goes again, or the answer
    says that both are there."""
    box = _routing_box(_route())
    listed = box._route

    def _not_listed(method: str, path: str, params: dict[str, str], body: Any):
        nonlocal unread
        made = ("POST", "/routing/static_route") in box.writes()
        if made and unread and (method, path) == ("GET", "/routing/static_routes"):
            unread -= 1
            return 200, None
        return listed(method, path, params, body)

    box._route = _not_listed  # type: ignore[method-assign]
    both = unread > 1

    off = await make_adapter(box).update_static_route(
        row_ref("routes", _route()), {"disabled": True}
    )

    assert not off.success and "without its rows" in off.error
    assert ("Delete one of the two on pfSense" in off.error) is both
    rows = box.indexed["/routing/static_routes"]
    assert rows == ([_route(), _route(disabled=True)] if both else [_route()])


async def test_an_off_route_keeps_one_row_when_its_text_changes_by_case_only() -> None:
    box = _routing_box(_route(disabled=True))
    ref = row_ref("routes", _route())

    renamed = await make_adapter(box).update_static_route(ref, {"descr": "N9"})

    assert renamed.success, renamed.error
    assert box.indexed["/routing/static_routes"] == [_route(disabled=True, descr="N9")]


_FORWARD = _port_forward("8443", "192.0.2.50")
_DOMAIN = {"domain": "n9.example", "ip": "192.0.2.77", "descr": "n9"}


def _twins(kind: str) -> tuple[str, str, dict[str, Any], str, str]:
    """What a kind of object is made with: the create, the delete, a body, its list and the
    table its refs are made for."""
    return {
        "route": (
            "create_static_route",
            "delete_static_route",
            _route(),
            "/routing/static_routes",
            "routes",
        ),
        "domain": (
            "create_dns_domain_override",
            "delete_dns_domain_override",
            _DOMAIN,
            "/services/dns_resolver/domain_overrides",
            "domain_overrides",
        ),
        "forward": (
            "create_port_forward",
            "delete_port_forward",
            {**_FORWARD, "descr": "n9"},
            "/firewall/nat/port_forwards",
            "port_forwards",
        ),
    }[kind]


_KINDS = ["route", "domain", "forward"]


@pytest.mark.parametrize("kind", _KINDS)
async def test_a_second_object_alike_is_not_made(kind: str) -> None:
    """E1600: it was made, and from then on neither could be edited or deleted."""
    create, _, body, listed, _ = _twins(kind)
    box = _RoutingBox()
    adapter = make_adapter(box)
    assert (await getattr(adapter, create)(dict(body))).success
    writes = box.writes()

    second = await getattr(adapter, create)({**body, "descr": "another text"})

    assert not second.success and second.error_code == "CONFLICT", second
    assert '"n9"' in second.error and "Nothing was written" in second.error
    assert box.writes() == writes and len(box.indexed[listed]) == 1


@pytest.mark.parametrize("kind", _KINDS)
async def test_one_of_two_that_are_the_same_goes(kind: str) -> None:
    """E1600: two of them made on pfSense itself were refused, "refusing to guess". They
    are the same in every field, so it does not matter which one goes; it is said that
    another is left."""
    _, delete, body, listed, table = _twins(kind)
    box = _RoutingBox(indexed={listed: [dict(body), dict(body)]})
    adapter = make_adapter(box)
    ref = row_ref(table, body)

    one = await getattr(adapter, delete)(ref)
    assert one.success, one.error
    assert "1 more with exactly the same fields" in one.message
    assert len(box.indexed[listed]) == 1

    last = await getattr(adapter, delete)(ref)
    assert last.success and "more" not in last.message
    assert box.indexed[listed] == []


@pytest.mark.parametrize("kind", _KINDS)
async def test_two_that_differ_say_how_and_both_stay(kind: str) -> None:
    """E1600: which of the two is meant matters then: nothing goes, and it is said in what
    they differ and what to do."""
    _, delete, body, listed, table = _twins(kind)
    box = _RoutingBox(indexed={listed: [dict(body), {**body, "descr": "the other one"}]})

    refused = await getattr(make_adapter(box), delete)(row_ref(table, body))

    assert not refused.success and refused.error_code == "CONFLICT"
    assert "differ in descr" in refused.error and "on pfSense itself" in refused.error
    assert box.writes() == [] and len(box.indexed[listed]) == 2


async def test_an_edit_does_not_make_two_alike() -> None:
    """E1600: an edit could make a route the twin of another as well."""
    box = _routing_box(_route(), _route(network="198.51.100.0/24", descr="n9 b"))
    ref = row_ref("routes", _route(network="198.51.100.0/24"))

    refused = await make_adapter(box).update_static_route(ref, {"network": NET})

    assert not refused.success and refused.error_code == "CONFLICT"
    assert box.writes() == []


async def test_forwards_for_two_sources_are_two_objects() -> None:
    """E1600: two forwards of one port that differ only in who may use them are both
    right, and each could not be told from the other: neither was changed nor deleted."""
    box = FakePfSense()
    adapter = make_adapter(box)
    first = {**_FORWARD, "source": "192.0.2.9", "descr": "first"}
    second = {**_FORWARD, "source": "192.0.2.10", "descr": "second"}
    for body in (first, second):
        assert (await adapter.create_port_forward(dict(body))).success

    gone = await adapter.delete_port_forward(row_ref("port_forwards", first))

    assert gone.success, gone.error
    assert [r["descr"] for r in box.indexed["/firewall/nat/port_forwards"]] == ["second"]


async def test_a_reference_from_before_the_upgrade_still_fits_its_forward() -> None:
    """A delete staged by an older FreeSDN carries fewer fields; it takes the one forward
    they fit, and none when they fit two."""
    box = FakePfSense()
    adapter = make_adapter(box)
    for source in ("192.0.2.9", "192.0.2.10"):
        assert (await adapter.create_port_forward({**_FORWARD, "source": source})).success
    keys = ("interface", "protocol", "destination_port", "target", "local_port")
    earlier = encode({key: _FORWARD.get(key) for key in keys})

    both = await adapter.delete_port_forward(earlier)
    assert not both.success and "source" in both.error
    assert len(box.indexed["/firewall/nat/port_forwards"]) == 2

    box.indexed["/firewall/nat/port_forwards"].pop()
    gone = await adapter.delete_port_forward(earlier)
    assert gone.success, gone.error
    assert box.indexed["/firewall/nat/port_forwards"] == []


_SPAN = ("vlan100", "198.51.100.10", "198.51.100.200")


async def test_a_range_edited_in_freesdn_reaches_the_scope_it_made() -> None:
    """E1603: a VLAN's range edited in FreeSDN was refused by the scope of its own first
    distribution, "pfSense already serves DHCP". A range changed there by hand since, or a
    scope FreeSDN did not make, is still left alone, and the refusal says which it is."""
    box = FakePfSense()
    box.indexed["/interface/vlans"] = [_vlan("igb1", 100)]
    box.keyed["/interfaces"] = {"opt1": _iface("igb1.100", "Guest")}
    adapter = make_adapter(box)
    assert (await adapter.create_dhcp_scope(*_SPAN)).success

    edited = await adapter.create_dhcp_scope(
        "vlan100", "198.51.100.10", "198.51.100.150", own_range="198.51.100.10-198.51.100.200"
    )

    assert edited.success, edited.error
    held = box.keyed["/services/dhcp_servers"]["opt1"]
    assert (held["range_from"], held["range_to"]) == ("198.51.100.10", "198.51.100.150")
    # It was there before: the undo of this run must not take it away.
    assert edited.data["already_existed"] is True
    assert "198.51.100.10-198.51.100.150 (before: " in edited.data["left_in_place"]

    held["range_to"] = "198.51.100.99"
    writes = box.writes()
    by_hand = await adapter.create_dhcp_scope(
        "vlan100", "198.51.100.10", "198.51.100.120", own_range="198.51.100.10-198.51.100.150"
    )
    assert not by_hand.success and by_hand.error_code == "DHCP_EXISTS"
    assert "FreeSDN set 198.51.100.10-198.51.100.150 there" in by_hand.error
    foreign = await adapter.create_dhcp_scope("vlan100", "198.51.100.10", "198.51.100.120")
    assert not foreign.success and "FreeSDN set" not in foreign.error
    assert box.writes() == writes
