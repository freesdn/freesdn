# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E529: what a page writes to a MikroTik gateway in the request asks first too.

A staged MikroTik change that could cut FreeSDN off from its router is refused or asked
about. The gateway's own page (rules, address lists) and a VLAN distribution write in the
request, with no such look: the rule that lets FreeSDN in was switched off, edited or
deleted there with no word about it. They go through the same judge now: a sure end is
refused, a possible one is the 409 ``confirmation_required``, which the same request with
``confirmed=true`` answers.

The routes, the service, the staging ledger and the MikroTik adapter are the real ones;
the router is rows in memory (``test_mikrotik_reach``): FreeSDN comes in on ether1 from
198.51.100.7, let in by the rule ``*4`` for the address list ``mgmt``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from sqlalchemy import func, select

import app.core.runtime_flags as rf
import app.services.adapter_mikrotik_reach as reach
import app.services.adapter_mikrotik_vpn as vpn
from app.adapters.mikrotik.adapter import MikroTikAdapter
from app.core.crypto import encrypt_dict
from app.core.dependencies import CurrentUser, get_current_active_user, get_current_user
from app.core.middleware import setup_exception_handlers
from app.db import get_session
from app.models.core import Organization, Site, User, UserRole
from app.models.staging import AdapterPendingChange
from app.modules.firewall import gateway_api
from app.modules.firewall.gateway_service import adapter_registry
from app.modules.firewall.models import GatewayConnection
from app.modules.gateway.api import distribution_api, drift_api
from app.modules.gateway.models import (
    CanonicalVLAN,
    DistributionRecord,
    DriftEvent,
    DriftResolution,
    NetworkRole,
)
from app.modules.gateway.services.distribution_service import DistributionService
from app.modules.gateway.services.role_map_service import RoleMapService
from app.modules.gateway.tasks import distribution_tasks
from app.modules.gateway.tasks.distribution_tasks import execute_distribution
from tests.services.test_mikrotik_reach import (
    MGMT,
    Router,
    _another_accept,
    _blocks_a_list,
    _by,
    _by_two_names,
    _drops_nothing_yet,
    _may_not_read,
    _over_ipv6,
)


class _Box(Router):
    """The router as the gateway's adapter talks to it."""

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    async def get_system_resource(self) -> dict[str, Any]:
        return {"version": "7.25.3 (stable)"}

    async def get_firewall_filter_rule(self, rid: str) -> dict[str, Any]:
        return next(row for row in self.filter if row[".id"] == rid)

    async def get_ip_addresses(self) -> list[dict[str, Any]]:
        rows = await super().get_ip_addresses()
        return [{".id": f"*{number}", **row} for number, row in enumerate(rows, 1)]

    def names(self) -> list[str]:
        return [name for name, _args in self.writes]


@pytest.fixture
def router(monkeypatch: pytest.MonkeyPatch) -> _Box:
    box = _Box()

    def adapter(**_kwargs: Any) -> MikroTikAdapter:
        made = MikroTikAdapter(host=MGMT, username="freesdn", password="", port=443)
        made.config = {"parent_interface": "bridge"}
        made._api = box  # type: ignore[assignment]
        return made

    monkeypatch.setattr(reach, "SETTLE_PAUSE", 0.01, raising=False)
    monkeypatch.setattr(adapter_registry, "create_adapter", adapter)
    monkeypatch.setattr(vpn, "_local_source_toward", lambda _router: None)
    monkeypatch.setattr(rf, "is_adapter_read_only", lambda: False)
    return box


@pytest_asyncio.fixture
async def page(
    db_session: Any, router: _Box, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[SimpleNamespace]:
    """The routes as the page calls them, for a site whose one gateway is the router."""
    org = Organization(name="lockout", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    gw = GatewayConnection(
        org_id=org.id,
        site_id=site.id,
        name="edge",
        vendor="mikrotik",
        host=MGMT,
        port=443,
        verify_ssl=False,
        credentials=encrypt_dict({"username": "freesdn", "password": ""}),
        settings={},
        sync_enabled=False,
    )
    vlan = CanonicalVLAN(
        organization_id=org.id,
        site_id=site.id,
        vlan_id=40,
        name="iot",
        subnet="10.40.0.0/24",
        gateway_ip="10.40.0.1",
        dhcp_enabled=False,
    )
    user = User(
        id=uuid4(),
        organization_id=org.id,
        email=f"{uuid4()}@example.invalid",
        username=uuid4().hex,
        hashed_password="not-a-login",
        role=UserRole.ORG_ADMIN,
        is_active=True,
    )
    db_session.add_all([gw, vlan, user])
    await db_session.commit()

    brain = SimpleNamespace(
        role=NetworkRole.BRAIN,
        device_type="gateway",
        controller_id=None,
        gateway_id=gw.id,
        device_id=gw.id,
        suppress_dhcp=False,
    )

    async def role_map(*_args: Any, **_kwargs: Any) -> Any:
        return SimpleNamespace(site_id=site.id, assignments=[brain], last_reconciled_at=None)

    monkeypatch.setattr(RoleMapService, "get_role_map", role_map)
    app = FastAPI()
    setup_exception_handlers(app)
    app.include_router(gateway_api.router)
    app.include_router(distribution_api.router)
    app.include_router(drift_api.router)
    app.dependency_overrides[get_session] = lambda: db_session
    for who in (get_current_user, get_current_active_user):
        app.dependency_overrides[who] = lambda: CurrentUser(user, ["*"])
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield SimpleNamespace(
            client=client, gw=gw, vlan=vlan, site=site, org=org, rules=f"/gateways/{gw.id}"
        )


Call = tuple[str, str, dict[str, Any] | None]

#: The usual confirmation every bulk delete asks for; it answers no question about FreeSDN.
BULK_DELETE = {"action": "delete", "confirm": True}


async def _send(page: SimpleNamespace, call: Call, **params: str) -> httpx.Response:
    method, path, body = call
    url = httpx.URL(page.rules + path)
    return await page.client.request(method, url.copy_merge_params(params), json=body)


def _question(reply: httpx.Response) -> str:
    """The words of the 409 that ``confirmed=true`` answers."""
    assert reply.status_code == 409, reply.text
    error = reply.json()["error"]
    assert error["type"] == "confirmation_required", reply.text
    assert "send it again with confirmed=true" in error["message"], reply.text
    return str(error["message"])


def _nothing(_router: Router) -> None:
    pass


def _open_to_all(router: Router) -> None:
    """No rule drops what no rule lets in."""
    router.filter = [rule for rule in router.filter if rule[".id"] not in ("*4", "*5")]


def _blocks_a_new_list(router: Router) -> None:
    _blocks_a_list(router)
    router.lists = [row for row in router.lists if row["list"] != "blocked"]


def _another_may_let_it_in(router: Router) -> None:
    _another_accept(**{"src-mac-address": "00:00:5E:00:53:01"})(router)


def _another_lets_it_in(router: Router) -> None:
    _another_accept(**{"src-address": "198.51.100.0/24"})(router)


#: What the page may cut FreeSDN off by: the request, the router, and what it is sent then.
ASKED: dict[str, tuple[Call, Callable[[Router], None], list[str]]] = {
    "the rule that lets it in, switched off": (
        ("POST", "/firewall-rules/*4/toggle?enabled=false", None),
        _nothing,
        ["disable_firewall_filter_rule"],
    ),
    "a rule that drops all, switched on": (
        ("POST", "/firewall-rules/*0/toggle?enabled=true", None),
        _nothing,
        ["enable_firewall_filter_rule"],
    ),
    "the rule that lets it in, for another port": (
        ("PUT", "/firewall-rules/*4", {"protocol": "tcp", "dest_port": "8291"}),
        _nothing,
        ["update_firewall_filter_rule"],
    ),
    "the rule that lets it in, turned to a block": (
        ("PUT", "/firewall-rules/*4", {"action": "block"}),
        _nothing,
        ["update_firewall_filter_rule"],
    ),
    "a new block": (
        ("POST", "/firewall-rules", {"action": "block", "chain": "input", "protocol": "tcp"}),
        _open_to_all,
        ["add_firewall_filter_rule"],
    ),
    "a new address list that a rule blocks": (
        ("POST", "/aliases", {"name": "blocked", "content": ["203.0.113.9", "198.51.100.0/24"]}),
        _blocks_a_new_list,
        ["add_firewall_address_list", "add_firewall_address_list"],
    ),
    "the rule that lets it in, deleted with one left that may": (
        ("DELETE", "/firewall-rules/*4", None),
        _another_may_let_it_in,
        ["delete_firewall_filter_rule"],
    ),
    "the entry that lets it in, deleted with a rule left that may": (
        ("DELETE", "/aliases/*1", None),
        _another_may_let_it_in,
        ["delete_firewall_address_list"],
    ),
    "the rule that lets it in, switched off among others": (
        ("POST", "/rules/bulk", {"action": "disable", "rule_uuids": ["*3", "*4", "*6"]}),
        _nothing,
        ["disable_firewall_filter_rule"] * 3,
    ),
    "both rules that let it in, switched off at once": (
        ("POST", "/rules/bulk", {"action": "disable", "rule_uuids": ["*4", "*9"]}),
        _another_lets_it_in,
        ["disable_firewall_filter_rule"] * 2,
    ),
}


@pytest.mark.parametrize("name", ASKED)
async def test_the_page_asks_before_it_may_cut_freesdn_off(
    page: SimpleNamespace, router: _Box, name: str
) -> None:
    """E529: nothing is sent until the same request comes with ``confirmed=true``."""
    call, setup, sent = ASKED[name]
    setup(router)
    words = _question(await _send(page, call))
    assert words.startswith("This could cut FreeSDN off from the router edge: ")
    assert router.writes == []

    reply = await _send(page, call, confirmed="true")
    assert reply.is_success, reply.text
    assert router.names() == sent


async def test_the_page_counts_a_block_it_just_made(page: SimpleNamespace, router: _Box) -> None:
    """E681: the router calls a new rule invalid for about a second, and in that second the
    page switched the rule off, or deleted it, that lets FreeSDN in above it."""
    _drops_nothing_yet(router)
    block = {"action": "block", "chain": "input"}
    for off in (
        ("POST", "/firewall-rules/*4/toggle?enabled=false", None),
        ("POST", "/rules/bulk", {"action": "disable", "rule_uuids": ["*3", "*4"]}),
    ):
        made = await _send(page, ("POST", "/firewall-rules", block))
        assert made.is_success, made.text
        sent = router.names()
        _question(await _send(page, off))
        assert router.names() == sent
        router.filter.pop()
    made = await _send(page, ("POST", "/firewall-rules", block))
    assert made.is_success, made.text
    sent = router.names()
    reply = await _send(page, ("DELETE", "/firewall-rules/*4", None), confirmed="true")
    assert "would cut FreeSDN off from the router" in reply.text, reply.text
    assert router.names() == sent


async def test_a_secret_in_the_reason_is_hidden_and_the_question_still_reads(
    page: SimpleNamespace, router: _Box, db_session: Any
) -> None:
    """E529: the reason has the router's words, a rule's comment say, which may hold anything.
    It is kept out of the reply, and the operator still sees what is asked, of a distribution
    too."""
    _in_the_vlan_already(router)
    router.filter[0]["comment"] = "password=hunter2-of-nobody"
    page.vlan.subnet, page.vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    await db_session.commit()
    block = {"name": "FreeSdn_VLAN40_net", "content": ["198.51.100.0/24"]}
    for reply in (await _send(page, ("POST", "/aliases", block)), await _trigger(page)):
        words = _question(reply)
        assert "hunter2" not in words and "may contain a credential" in words
        assert words.startswith("This could cut FreeSDN off from the router edge: ")
    assert router.writes == []


#: What surely cuts it off, and the page's request for it.
REFUSED: dict[str, tuple[Call, Callable[[Router], None]]] = {
    "the rule that lets it in": (("DELETE", "/firewall-rules/*4", None), _nothing),
    "the entry that lets it in": (("DELETE", "/aliases/*1", None), _nothing),
    "the rule that lets it in, among others": (
        ("POST", "/rules/bulk", {**BULK_DELETE, "rule_uuids": ["*3", "*4"]}),
        _nothing,
    ),
    "both rules that let it in, at once": (
        ("POST", "/rules/bulk", {**BULK_DELETE, "rule_uuids": ["*9", "*4"]}),
        _another_lets_it_in,
    ),
}


@pytest.mark.parametrize("confirmed", ["false", "true"])
@pytest.mark.parametrize("name", REFUSED)
async def test_the_page_does_not_delete_what_lets_freesdn_in(
    page: SimpleNamespace, router: _Box, name: str, confirmed: str
) -> None:
    """E529: no confirmation makes that work, and none of a batch is sent."""
    call, setup = REFUSED[name]
    setup(router)
    reply = await _send(page, call, confirmed=confirmed)
    assert reply.status_code == 409, reply.text
    assert "would cut FreeSDN off from the router" in reply.text
    assert "confirmation_required" not in reply.text and "confirmed=true" not in reply.text
    assert router.writes == []


#: What leaves FreeSDN's way alone.
FREE: dict[str, tuple[Call, Callable[[Router], None]]] = {
    "another rule, off": (("POST", "/firewall-rules/*3/toggle?enabled=false", None), _nothing),
    "another rule": (("DELETE", "/firewall-rules/*3", None), _nothing),
    "one of two rules that let it in": (
        ("DELETE", "/firewall-rules/*4", None),
        _another_lets_it_in,
    ),
    "a rule for routed traffic": (
        ("POST", "/firewall-rules", {"action": "block", "source_address": "198.51.100.7"}),
        _nothing,
    ),
    "the words of the rule that lets it in": (
        ("PUT", "/firewall-rules/*4", {"description": "FreeSDN"}),
        _nothing,
    ),
    "an address list no rule uses": (
        ("POST", "/aliases", {"name": "printers", "content": ["198.51.100.0/24"]}),
        _nothing,
    ),
    "an entry for somebody else": (("DELETE", "/aliases/*2", None), _blocks_a_list),
    "other rules, all at once": (
        ("POST", "/rules/bulk", {**BULK_DELETE, "rule_uuids": ["*3", "*6", "*7"]}),
        _nothing,
    ),
}


@pytest.mark.parametrize("name", FREE)
async def test_the_page_writes_the_rest_as_before(
    page: SimpleNamespace, router: _Box, name: str
) -> None:
    """E529: a request that does not say ``confirmed`` goes through as it did."""
    call, setup = FREE[name]
    setup(router)
    reply = await _send(page, call)
    assert reply.is_success, reply.text
    assert router.writes


@pytest.mark.parametrize("how", ["the router refuses", "no answer"])
async def test_a_batch_stops_at_the_first_rule_that_failed(
    page: SimpleNamespace, router: _Box, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """E529: the rule that drops all and the one that lets FreeSDN in, switched off at once,
    leave it a way in, and nothing is asked. When the first was not switched off, the second
    was all the same: nothing let FreeSDN in any more."""

    async def refuse(rid: str, **_kw: Any) -> Any:
        router.writes.append(("tried", (rid,)))
        raise TimeoutError if how == "no answer" else RuntimeError("no such item")

    monkeypatch.setattr(router, "disable_firewall_filter_rule", refuse, raising=False)
    batch = {"action": "disable", "rule_uuids": ["*5", "*4"]}
    reply = await _send(page, ("POST", "/rules/bulk", batch))
    assert reply.status_code == 200, reply.text
    assert router.writes == [("tried", ("*5",))]
    failed = reply.json()["details"]["failed"]
    assert [row["uuid"] for row in failed] == ["*5", "*4"]
    assert "Not sent: the change of rule *5 before it failed" in failed[1]["error"]


@pytest.mark.parametrize("action", ["disable", "delete"])
async def test_a_batch_a_router_took_is_applied(
    page: SimpleNamespace, router: _Box, action: str
) -> None:
    """E682: RouterOS runs a rule change as it is written, and its adapter has no step that
    loads the changes. Every batch was answered ``applied: false`` with ``apply_failed``,
    though each of its rules had been changed."""
    batch = {"action": action, "confirm": True, "rule_uuids": ["*3", "*6"]}
    reply = await _send(page, ("POST", "/rules/bulk", batch))
    assert reply.status_code == 200, reply.text
    answer = reply.json()
    assert len(router.writes) == answer["succeeded"] == 2 and answer["failed"] == 0
    assert answer["applied"] is True and "apply_error" not in answer, answer


async def test_the_question_of_a_batch_names_each_rule(page: SimpleNamespace, router: _Box) -> None:
    """E529: it named the first of the rules that would block FreeSDN, and the answer was
    taken for all of them."""
    for number in range(1, 7):
        rule = {".id": f"*F{number}", "chain": "input", "action": "drop", "disabled": "true"}
        router.filter.insert(0, {**rule, "comment": f"block {number}"})
    some = {"action": "enable", "rule_uuids": ["*F1", "*F2"]}
    words = _question(await _send(page, ("POST", "/rules/bulk", some)))
    assert "(1) " in words and "*F1" in words and "; (2) " in words and "*F2" in words, words

    every = {"action": "enable", "rule_uuids": [f"*F{number}" for number in range(1, 7)]}
    words = _question(await _send(page, ("POST", "/rules/bulk", every)))
    assert "; (5) " in words and "; and 1 more. Nothing was changed" in words, words
    assert router.writes == []


async def test_the_question_says_that_two_names_share_the_address(
    page: SimpleNamespace, router: _Box
) -> None:
    """E529: the router lists an address once for all of its names, and takes it off the list
    with the first that is deleted. The other name looks as if it still let FreeSDN in."""
    _by_two_names(router)
    _another_may_let_it_in(router)
    words = _question(await _send(page, ("DELETE", "/aliases/*1", None)))
    assert "192.0.2.50 once for fsdn-probe-a.lab and fsdn-probe-b.lab" in words, words
    assert router.writes == []


def test_a_secret_in_one_reason_hides_no_other() -> None:
    """E529: the reasons are the router's words, each judged by itself."""
    from app.services.adapter_mikrotik_reach import in_one_text

    text = in_one_text(["the rule password=hunter2-of-nobody", "the route to 10.0.0.0/8"])
    assert "hunter2" not in text and "may contain a credential" in text
    assert "(2) the route to 10.0.0.0/8" in text


async def test_what_was_asked_about_is_in_the_ledger(
    page: SimpleNamespace, router: _Box, db_session: Any
) -> None:
    """E529: the page's writes have a row each, one that was not sent too."""
    await _send(page, ASKED["the rule that lets it in, switched off"][0])
    [row] = (await db_session.execute(select(AdapterPendingChange))).scalars()
    assert (row.feature, row.status) == ("direct.gateway.firewall_rule", "failed")
    assert "could cut FreeSDN off from the router edge" in str(row.failure_reason)


# ── a VLAN distribution ──────────────────────────────────────────────────────


async def _records(db: Any) -> int:
    return int((await db.execute(select(func.count()).select_from(DistributionRecord))).scalar())


async def _trigger(page: SimpleNamespace, **params: str) -> httpx.Response:
    body = {"vlan_id": str(page.vlan.id), "site_id": str(page.site.id)}
    return await page.client.post("/distribution/trigger", json=body, params=params)


def _in_the_vlan_already(router: Router) -> None:
    """The router has the VLAN, FreeSDN comes in by it, and a rule blocks the address list
    the distribution makes for it."""
    router.vlans.append({".id": "*98", "name": "iot", "vlan-id": "40", "interface": "bridge"})
    _by(router, "iot")
    router.filter.insert(
        0,
        {
            ".id": "*9",
            "chain": "input",
            "action": "drop",
            "src-address-list": "FreeSdn_VLAN40_net",
        },
    )


@pytest.mark.parametrize(
    ("setup", "said", "sent"),
    [
        (_nothing, "the route to 198.51.100.0/24 by iot", "add_vlan_interface"),
        (_in_the_vlan_already, "src-address-list FreeSdn_VLAN40_net", "add_firewall_address_list"),
    ],
)
async def test_a_distribution_asks_before_it_takes_freesdns_way(
    page: SimpleNamespace,
    router: _Box,
    db_session: Any,
    setup: Callable[[Router], None],
    said: str,
    sent: str,
) -> None:
    """E529: the VLAN's subnet is the network FreeSDN is in: once its interface has the
    address, the router's answers go there. Or a rule blocks the address list the
    distribution makes. Asked about before anything is recorded or written."""
    setup(router)
    page.vlan.subnet, page.vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    await db_session.commit()

    words = _question(await _trigger(page))
    assert "This could cut FreeSDN off from the router edge: " in words
    assert said in words, words
    assert router.writes == [] and await _records(db_session) == 0

    reply = await _trigger(page, confirmed="true")
    assert reply.status_code == 201, reply.text
    assert sent in router.names()


async def test_a_distribution_asks_about_all_of_its_steps_at_once(
    page: SimpleNamespace, router: _Box, db_session: Any
) -> None:
    """E529: it asked about the VLAN interface, and ``confirmed=true`` made the address list
    that a rule blocks too, which nobody had been told of."""
    _in_the_vlan_already(router)
    router.vlans.pop()
    router.routes.pop()
    page.vlan.subnet, page.vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    await db_session.commit()
    words = _question(await _trigger(page))
    assert "the route to 198.51.100.0/24 by iot" in words, words
    assert "src-address-list FreeSdn_VLAN40_net" in words, words
    assert router.writes == [] and await _records(db_session) == 0


def _after_the_check(monkeypatch: pytest.MonkeyPatch, then: Callable[[], Any]) -> None:
    """``then`` happens once a distribution was checked, before it runs."""
    check = DistributionService._refuse_cutting_off

    async def checked(self: Any, *args: Any, **kwargs: Any) -> None:
        await check(self, *args, **kwargs)
        await then()

    monkeypatch.setattr(DistributionService, "_refuse_cutting_off", checked)


async def test_a_step_is_checked_again_when_it_is_written(
    page: SimpleNamespace, router: _Box, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: the check read the router before the run had its turn there. What it says then
    counts, and it is not sent what cuts FreeSDN off since."""

    async def moved() -> None:
        router.signed_in = ("10.40.0.7",)

    _after_the_check(monkeypatch, moved)
    reply = await _trigger(page)
    assert reply.status_code == 201, reply.text
    assert router.writes == []
    record = reply.json()
    assert record["status"] == "failed"
    assert "the route to 10.40.0.0/24 by iot" in record["error_message"], record
    assert "nothing was sent to it for this step" in record["error_message"]


async def test_a_gateway_pointed_elsewhere_after_the_check_is_not_written(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: the run took the gateway as it was when it began, and another router than the
    one that was looked at got the VLAN."""

    async def moved() -> None:
        page.gw.host = "192.0.2.99"
        await db_session.commit()

    _after_the_check(monkeypatch, moved)
    reply = await _trigger(page)
    assert reply.status_code == 201, reply.text
    assert router.writes == []
    record = reply.json()
    assert record["status"] == "failed"
    assert "pointed at other hardware after the distribution was checked" in str(record)


async def _in_the_background(
    page: SimpleNamespace, db: Any, monkeypatch: pytest.MonkeyPatch, **answer: bool
) -> dict[str, Any]:
    """The run the worker makes."""

    class _Session:
        async def __aenter__(self) -> Any:
            return db

        async def __aexit__(self, *_exc: Any) -> None: ...

    monkeypatch.setattr(distribution_tasks, "AsyncSessionLocal", _Session)
    return await distribution_tasks._execute_distribution(
        str(page.vlan.id), str(page.site.id), "", uuid4().hex, **answer
    )


async def test_a_run_in_the_background_that_is_refused_leaves_a_record(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: what a reapply sends into the background was refused there, tried once more and
    gone: nothing on record, and the drift event said it was fixed by hand."""
    page.vlan.subnet, page.vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    await db_session.commit()
    out = await _in_the_background(page, db_session, monkeypatch)
    assert out["status"] == "failed", out
    assert router.writes == []
    [record] = (await db_session.execute(select(DistributionRecord))).scalars()
    assert record.status == "failed" and record.completed_at is not None
    assert "This could cut FreeSDN off from the router edge: " in record.error_message

    # Its retry asks, and goes on with the answer.
    url = f"/distribution/{record.id}/retry"
    _question(await page.client.post(url))
    reply = await page.client.post(url, params={"confirmed": "true"})
    assert reply.status_code == 200, reply.text
    assert "add_vlan_interface" in router.names()


async def test_the_answer_goes_with_a_run_in_the_background(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: a reapply could never be made where the router does not say who is signed in."""
    _may_not_read(router)
    page.vlan.subnet, page.vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    await db_session.commit()
    out = await _in_the_background(page, db_session, monkeypatch, confirmed=True)
    assert out["status"] == "completed", out
    assert "add_vlan_interface" in router.names()


async def test_reapplying_a_drifted_vlan_asks_here(
    page: SimpleNamespace, router: _Box, db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E529: the run is a background task with nobody to ask, so the question is asked before
    it starts, and the answer goes with it. The event stays open until then."""
    started: list[Any] = []
    monkeypatch.setattr(execute_distribution, "delay", lambda *_a, **kw: started.append(kw))
    page.vlan.subnet, page.vlan.gateway_ip = "198.51.100.0/24", "198.51.100.1"
    event = DriftEvent(
        organization_id=page.org.id,
        site_id=page.site.id,
        device_id=page.gw.id,
        drift_type="missing",
        resource_type="vlan",
        resource_id=page.vlan.id,
        severity="high",
        message="VLAN 40 is gone",
    )
    db_session.add(event)
    await db_session.commit()

    url, body = f"/drift/events/{event.id}/resolve", {"resolution": "reapply"}
    words = _question(await page.client.post(url, json=body))
    assert "This could cut FreeSDN off from the router edge: " in words
    assert event.resolution == DriftResolution.PENDING
    assert started == [] and router.writes == []

    reply = await page.client.post(url, json=body, params={"confirmed": "true"})
    assert reply.status_code == 200, reply.text
    assert event.resolution == DriftResolution.MANUALLY_FIXED
    assert [run["confirmed"] for run in started] == [True]


async def test_a_distribution_of_another_network_is_not_asked_about(
    page: SimpleNamespace, router: _Box
) -> None:
    """E529: as before."""
    reply = await _trigger(page)
    assert reply.status_code == 201, reply.text
    assert "add_vlan_interface" in router.names()


async def test_a_distribution_is_not_undone_when_freesdn_comes_in_by_it(
    page: SimpleNamespace, router: _Box, db_session: Any
) -> None:
    """E529, E258: the rollback deleted the VLAN interface FreeSDN had come to use, and the
    address list its rule went by."""
    record = (await _trigger(page)).json()
    router.writes.clear()
    router.vlans.append({".id": "*99", "name": "iot", "vlan-id": "40", "interface": "bridge"})
    router.interfaces.append({".id": "*99", "name": "iot", "type": "vlan"})
    _by(router, "iot")

    for confirmed in ("false", "true"):
        reply = await page.client.post(
            f"/distribution/{record['id']}/rollback", params={"confirmed": confirmed}
        )
        assert reply.status_code == 400, reply.text
        assert "edge: FreeSDN at 198.51.100.7 reaches this router through iot" in reply.text
        assert "would cut FreeSDN off from the router" in reply.text
    assert router.writes == [] and await _records(db_session) == 1


@pytest.mark.parametrize("unknown", [_may_not_read, _over_ipv6()])
async def test_an_undo_asks_when_the_way_in_is_not_known(
    page: SimpleNamespace, router: _Box, unknown: Callable[[Router], None]
) -> None:
    """E529: a login that may not read who is signed in, or a router FreeSDN connects to over
    IPv6. The VLAN interface FreeSDN had made was not taken away again, whatever the operator
    answered: only what surely ends its way is refused."""
    record = (await _trigger(page)).json()
    router.writes.clear()
    router.vlans.append({".id": "*99", "name": "iot", "vlan-id": "40", "interface": "bridge"})
    router.interfaces.append({".id": "*99", "name": "iot", "type": "vlan"})
    router.routes.append(
        {
            ".id": "*99",
            "dst-address": "10.40.0.0/24",
            "gateway": "iot",
            "immediate-gw": "iot",
            "distance": "0",
            "active": "true",
        }
    )
    unknown(router)
    url = f"/distribution/{record['id']}/rollback"

    words = _question(await page.client.post(url))
    assert "iot" in words and "could not tell" in words, words
    assert router.writes == []

    reply = await page.client.post(url, params={"confirmed": "true"})
    assert reply.status_code == 200, reply.text
    assert "delete_vlan_interface" in router.names()


async def test_an_undo_asks_about_the_list_a_rule_may_let_freesdn_in_by(
    page: SimpleNamespace, router: _Box
) -> None:
    """E529: the undo takes the distribution's address list away, by its name."""
    record = (await _trigger(page)).json()
    router.writes.clear()
    router.lists = [
        {".id": "*99", "list": "FreeSdn_VLAN40_net", "address": "198.51.100.0/24"},
    ]
    router.filter[4]["src-address-list"] = "FreeSdn_VLAN40_net"
    _another_may_let_it_in(router)
    url = f"/distribution/{record['id']}/rollback"

    words = _question(await page.client.post(url))
    assert "This could cut FreeSDN off from the router edge: " in words
    assert router.writes == []

    reply = await page.client.post(url, params={"confirmed": "true"})
    assert reply.status_code == 200, reply.text
    assert "delete_firewall_address_list" in router.names()
