# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""Classification rules do what they say: a destination limits a rule, a rule without a
protocol is for both, a disabled rule stays in the list, and a change counts without a
restart (E391). Real rows in PostgreSQL.
"""

from __future__ import annotations

import asyncio
import socket
import struct
from ipaddress import ip_network
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException

from app.api.v1.endpoints import dpi
from app.core.dependencies import CurrentUser
from app.models.core import Organization, User
from app.modules.collector.services.classifier import ApplicationClassifier
from app.modules.collector.services.netflow import NetFlowReceiver

TCP, UDP = 6, 17


def _netflow_v5(
    dest_ip: str,
    dest_port: int,
    protocol: int,
    source_ip: str = "198.51.100.7",
    source_port: int = 51234,
) -> bytes:
    """One flow as an exporter sends it."""
    source, dest, hop = (
        int.from_bytes(socket.inet_aton(ip), "big") for ip in (source_ip, dest_ip, "0.0.0.0")
    )
    flow = (source, dest, hop, 1, 2, 10, 2000, 1, 2, source_port, dest_port, 0, 0, protocol)
    return struct.pack("!HHIIIIBBH", 5, 1, 1, 1_700_000_000, 0, 1, 0, 0, 0) + struct.pack(
        "!IIIHHIIIIHHBBBBHHBBH", *flow, 0, 0, 0, 24, 24, 0
    )


@pytest_asyncio.fixture
async def world(db_session: Any) -> Any:
    orgs = [Organization(name=f"dpi {n}", slug=uuid4().hex) for n in (1, 2)]
    db_session.add_all(orgs)
    await db_session.commit()
    user = CurrentUser(
        user=User(id=uuid4(), organization_id=orgs[0].id, role="org_admin"),
        permissions=["*"],
        scoped=False,
    )

    async def rule(**fields: Any) -> UUID:
        made = await dpi.create_rule(
            dpi.DPIRuleCreate(app_category="other", **fields), session=db_session, user=user
        )
        return UUID(made["id"])

    async def loaded() -> ApplicationClassifier:
        classifier = ApplicationClassifier()
        await classifier.load_rules(db_session)
        return classifier

    return SimpleNamespace(org=orgs[0].id, other=orgs[1].id, user=user, rule=rule, loaded=loaded)


async def test_a_rule_for_one_destination_names_only_its_traffic(world: Any) -> None:
    """E391: the destination was ignored, so the rule named every flow of its port."""
    await world.rule(name="ERP", protocol=TCP, port=443, dest_ip_pattern="192.0.2.0/28")
    await world.rule(name="Backup host", dest_ip_pattern="192.0.2.99")
    receiver = NetFlowReceiver(allowlist=[ip_network("192.0.2.254/32")])
    receiver._classifier = await world.loaded()
    owner = world.org

    class _Exporter:
        async def resolve(self, _source_ip: str) -> tuple[UUID, UUID]:
            return owner, uuid4()

    receiver._resolver = _Exporter()  # type: ignore[assignment]

    async def app(ip: str, port: int = 443, protocol: int = TCP) -> Any:
        receiver._pending.clear()
        await receiver._handle(_netflow_v5(ip, port, protocol), "192.0.2.254")
        [flow] = receiver._pending
        return flow.get("app_name")

    assert await app("192.0.2.40") == "HTTPS"
    assert await app("192.0.2.5") == "ERP"
    assert await app("192.0.2.5", port=8443) == "HTTPS Alt"
    assert await app("192.0.2.99", port=9999, protocol=UDP) == "Backup host"
    owner = world.other
    assert await app("192.0.2.5") == "HTTPS"


async def test_the_answer_of_a_server_counts_for_its_application(world: Any) -> None:
    """E1159: the server's port and address are the source there, and only the destination was
    looked at: a download, the larger half of nearly every connection, had no application."""
    await world.rule(name="ERP", protocol=TCP, port=443, dest_ip_pattern="192.0.2.0/28")
    receiver = NetFlowReceiver(allowlist=[ip_network("192.0.2.254/32")])
    receiver._classifier = await world.loaded()
    org = world.org

    class _Exporter:
        async def resolve(self, _source_ip: str) -> tuple[UUID, UUID]:
            return org, uuid4()

    receiver._resolver = _Exporter()  # type: ignore[assignment]

    async def app(source: tuple[str, int], dest: tuple[str, int]) -> Any:
        receiver._pending.clear()
        await receiver._handle(_netflow_v5(*dest, TCP, *source), "192.0.2.254")
        [flow] = receiver._pending
        return flow.get("app_name")

    client = ("198.51.100.7", 51234)
    assert await app(("203.0.113.5", 443), client) == "HTTPS"
    assert await app(("192.0.2.5", 443), client) == "ERP"
    assert await app(client, ("192.0.2.5", 443)) == "ERP"
    assert await app(("203.0.113.5", 443), ("198.51.100.7", 22)) == "SSH/SFTP"  # as before
    assert await app(client, ("198.51.100.8", 51235)) is None


async def test_a_rule_without_a_protocol_is_for_tcp_and_udp(world: Any) -> None:
    """E391: with a port it was ignored, with a range it was for TCP only."""
    await world.rule(name="Till", port=9100)
    await world.rule(name="Media", port_range_start=20000, port_range_end=20002)
    classifier = await world.loaded()

    for protocol in (TCP, UDP):
        assert classifier.classify(protocol, 9100, world.org)[0] == "Till"
        assert classifier.classify(protocol, 20002, world.org)[0] == "Media"


async def test_a_rule_that_is_switched_off_stays_in_the_list(db_session: Any, world: Any) -> None:
    """E391: it left the list, so nobody could find it to switch it on."""
    ident = await world.rule(name="Off for now", port=9200, enabled=False)

    listed = await dpi.list_rules(
        system_only=False, page=1, page_size=200, session=db_session, user=world.user
    )

    assert [(r["name"], r["enabled"]) for r in listed["items"] if r["id"] == str(ident)] == [
        ("Off for now", False)
    ]


async def test_one_end_of_a_range_is_checked_against_the_stored_other(
    db_session: Any, world: Any
) -> None:
    """E391: 5000 to 5010 became 5000 to 4000 without a word, a rule that matches nothing."""
    ident = await world.rule(name="Range", port_range_start=5000, port_range_end=5010)

    async def _end(last: int) -> Any:
        return await dpi.update_rule(
            ident, dpi.DPIRuleUpdate(port_range_end=last), session=db_session, user=world.user
        )

    assert (await _end(5020))["port_range_end"] == 5020
    for last in (4000, 6000):
        with pytest.raises(HTTPException) as refused:
            await _end(last)
        assert refused.value.status_code == 422


async def test_the_receiver_takes_over_changed_rules_while_it_runs(
    db_session: Any, world: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E391: rules were read only when the receiver started."""

    class _SameSession:
        async def __aenter__(self) -> Any:
            return db_session

        async def __aexit__(self, *_exc: Any) -> bool:
            return False

    async def _one_minute() -> None:
        """One pass of the loop that writes the flows: it ends at the second sleep."""
        passes = iter([None])

        async def _sleep(_seconds: float) -> None:
            if next(passes, "over") == "over":
                raise asyncio.CancelledError

        with monkeypatch.context() as patched:
            patched.setattr(asyncio, "sleep", _sleep)
            with pytest.raises(asyncio.CancelledError):
                await receiver._flush_loop()

    receiver = NetFlowReceiver(session_factory=_SameSession)  # type: ignore[arg-type]
    receiver._classifier = await world.loaded()
    ident = await world.rule(name="New", protocol=TCP, port=9300)

    await _one_minute()
    after_create = receiver._classifier.classify(TCP, 9300, world.org)[0]
    await dpi.delete_rule(ident, session=db_session, user=world.user)
    await _one_minute()

    assert after_create == "New"
    assert receiver._classifier.classify(TCP, 9300, world.org) == (None, None)
    assert receiver._classifier.classify(TCP, 443, world.org)[0] == "HTTPS"


async def test_rules_that_cannot_be_read_again_stay_in_use() -> None:
    """E391: a database that is away for a moment does not empty the rules."""

    class _Gone:
        async def execute(self, _query: Any) -> Any:
            raise ConnectionResetError("the database connection was lost")

    classifier = ApplicationClassifier()
    await classifier.load_rules(_Gone())  # type: ignore[arg-type]
    assert classifier.classify(TCP, 443)[0] == "HTTPS"  # the built-in ones, at the start

    classifier._port_map[(TCP, 9400)] = ("Mine", "other")
    await classifier.load_rules(_Gone())  # type: ignore[arg-type]
    assert classifier.classify(TCP, 9400)[0] == "Mine"
