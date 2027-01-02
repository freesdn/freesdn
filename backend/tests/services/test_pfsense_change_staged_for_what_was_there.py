# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A staged pfSense edit or delete is for the object as it was when it was staged (E1598),
and what pfSense says to a refused one is kept with it (E1601).

The changes go the whole way: staged through the service, applied through the staging
service, against the contract tests' in-memory REST API.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.models.staging import AdapterPendingChange
from app.services.adapter_base import GatewayServiceBase
from app.services.adapter_pfsense_dhcp import GatewayPfsenseDhcpService
from app.services.adapter_pfsense_dns import GatewayPfsenseDnsService
from app.services.adapter_pfsense_firewall import GatewayPfsenseFirewallService
from app.services.adapter_pfsense_interfaces import GatewayPfsenseInterfacesService
from app.services.adapter_pfsense_nat import GatewayPfsenseNatService
from app.services.adapter_staging import AdapterStagingService
from tests.adapters.test_pfsense_v2_contract import (
    FakePfSense,
    _alias,
    _override,
    _port_forward,
    _rule,
    _static_mapping,
    _vlan,
    make_client,
)
from tests.services.gateway._audit_session import make_audit_session

MAC = "00:00:5e:00:53:09"


@pytest.fixture
def box() -> FakePfSense:
    return FakePfSense(
        indexed={
            "/firewall/rules": [_rule(1700000001, "n9 rule")],
            "/firewall/aliases": [_alias("n9_alias")],
            "/firewall/nat/port_forwards": [_port_forward("8443", "192.0.2.50")],
            "/services/dns_resolver/host_overrides": [_override("n9", "example.com")],
            "/interface/vlans": [{**_vlan("igb1", 390), "descr": "n9"}],
        },
        keyed={
            "/services/dhcp_servers": {
                "lan": {
                    "interface": "lan",
                    "enable": True,
                    "range_from": "192.0.2.100",
                    "range_to": "192.0.2.150",
                    "staticmap": [],
                }
            }
        },
        static_mappings={"lan": [_static_mapping(MAC, "192.0.2.9")]},
    )


@pytest.fixture
def staged(monkeypatch: pytest.MonkeyPatch, box: FakePfSense) -> Any:
    """``stage`` a change and get what the staging table keeps; ``apply`` it."""
    monkeypatch.setattr("app.adapters.pfsense.client._is_adapter_read_only", lambda: False)
    monkeypatch.setattr(AdapterStagingService, "is_read_only", staticmethod(lambda: False))
    kept: list[AdapterPendingChange] = []

    async def controller(*_a: Any, **_kw: Any) -> Any:
        return SimpleNamespace(id=uuid4(), controller_type="pfsense")

    async def client(*_a: Any, **_kw: Any) -> Any:
        return make_client(box)

    async def keep(_self: Any, **fields: Any) -> Any:
        named = ("controller_id", "organization_id", "feature", "operation", "target_id")
        kept.append(
            AdapterPendingChange(
                id=uuid4(),
                site_id=None,
                status="pending",
                payload=fields["payload"],
                **{name: fields[name] for name in named},
            )
        )
        return kept[-1]

    monkeypatch.setattr(GatewayServiceBase, "_resolve_controller_or_gateway", controller)
    monkeypatch.setattr(AdapterStagingService, "stage_change", keep)

    def service(svc_cls: type, session: Any) -> Any:
        svc = svc_cls(session)
        svc._get_client = client
        return svc

    async def stage(svc_cls: type, feature: str, operation: str, target: Any, payload: Any):
        return await service(svc_cls, MagicMock()).stage_change(
            feature=feature,
            operation=operation,
            payload=payload,
            controller_id=uuid4(),
            organization_id=uuid4(),
            site_id=None,
            target_id=target,
        )

    async def apply(svc_cls: type, change: AdapterPendingChange) -> Any:
        session = make_audit_session("pfsense")
        session.execute.return_value = MagicMock(scalar_one_or_none=MagicMock(return_value=change))
        applier = service(svc_cls, session).build_applier(change)
        return await AdapterStagingService(session).apply_change(
            change.id, force=True, confirmed=True, applier=applier
        )

    return SimpleNamespace(stage=stage, apply=apply, kept=kept)


_FORWARD = {"interface": "wan", "destination_port": "8443"}
_HOST = {"host": "n9", "domain": "example.com"}
#: service, feature, operation, target, payload, the list of the box, what someone else
#: changes there meanwhile
_CASES = [
    pytest.param(*case, id=f"{case[1].removeprefix('pfsense.')}-{case[2]}")
    for case in [
        (
            GatewayPfsenseFirewallService,
            "pfsense.firewall.alias",
            "update",
            "n9_alias",
            {"address": ["192.0.2.20"]},
            "/firewall/aliases",
            {"address": ["192.0.2.30"]},
        ),
        (
            GatewayPfsenseFirewallService,
            "pfsense.firewall.alias",
            "delete",
            "n9_alias",
            {},
            "/firewall/aliases",
            {"address": ["192.0.2.30"]},
        ),
        (
            GatewayPfsenseFirewallService,
            "pfsense.firewall.rule",
            "update",
            "1700000001",
            {"descr": "n9 rule two"},
            "/firewall/rules",
            {"destination_port": "8080"},
        ),
        (
            GatewayPfsenseFirewallService,
            "pfsense.firewall.rule",
            "delete",
            "1700000001",
            {},
            "/firewall/rules",
            {"destination_port": "8080"},
        ),
        (
            GatewayPfsenseNatService,
            "pfsense.nat.port_forward",
            "delete",
            None,
            _FORWARD,
            "/firewall/nat/port_forwards",
            {"target": "192.0.2.60"},
        ),
        (
            GatewayPfsenseDnsService,
            "pfsense.dns.override",
            "delete",
            None,
            _HOST,
            "/services/dns_resolver/host_overrides",
            {"ip": ["192.0.2.60"]},
        ),
        (
            GatewayPfsenseInterfacesService,
            "pfsense.interfaces.vlan",
            "delete",
            "390",
            {},
            "/interface/vlans",
            {"descr": "in use now"},
        ),
        (
            GatewayPfsenseDhcpService,
            "pfsense.dhcp.static_mapping",
            "delete",
            MAC,
            {"interface": "lan"},
            "static",
            {"ipaddr": "192.0.2.19"},
        ),
        (
            GatewayPfsenseDhcpService,
            "pfsense.dhcp.server",
            "update",
            "lan",
            {"range_to": "192.0.2.180"},
            "server",
            {"range_to": "192.0.2.200"},
        ),
    ]
]


def _the_row(box: FakePfSense, listed: str) -> dict[str, Any]:
    if listed == "static":
        return box.static_mappings["lan"][0]
    if listed == "server":
        return box.keyed["/services/dhcp_servers"]["lan"]
    return box.indexed[listed][0]


@pytest.mark.parametrize(
    ("svc_cls", "feature", "operation", "target", "payload", "listed", "meanwhile"), _CASES
)
async def test_a_change_is_not_written_over_someone_elses(
    box: FakePfSense,
    staged: Any,
    svc_cls: type,
    feature: str,
    operation: str,
    target: Any,
    payload: dict[str, Any],
    listed: str,
    meanwhile: dict[str, Any],
) -> None:
    """E1598: an edit staged in the morning was written over what somebody changed on
    pfSense at noon, and a delete took an object nobody had looked at. It is refused, says
    what changed, and staging it again works."""
    change = await staged.stage(svc_cls, feature, operation, target, dict(payload))
    _the_row(box, listed).update(meanwhile)

    with pytest.raises(HTTPException) as refused:
        await staged.apply(svc_cls, change)

    [field] = meanwhile
    assert refused.value.status_code == 409
    assert f"since it was staged ({field})" in refused.value.detail
    assert "stage it again" in refused.value.detail
    assert change.status == "failed" and change.failure_reason == refused.value.detail
    assert box.writes() == []

    again = await staged.stage(svc_cls, feature, operation, target, dict(payload))
    done = await staged.apply(svc_cls, again)
    assert done.status == "applied" and box.writes()


async def test_what_pfsense_makes_up_at_a_read_is_no_change(box: FakePfSense, staged: Any) -> None:
    """E1598: pfREST gives a rule without a stored record the time of each read, a list
    position shifts, and a DHCP server lists its mappings, objects of their own."""
    svc = GatewayPfsenseFirewallService
    change = await staged.stage(
        svc, "pfsense.firewall.rule", "update", "1700000001", {"descr": "n9 two"}
    )
    assert change.payload["_opened"]["descr"] == "n9 rule"  # what the apply compares
    row = box.indexed["/firewall/rules"][0]
    row.update(created_time=1764809999, updated_time=1764809999, updated_by="someone")
    box.indexed["/firewall/rules"].insert(0, _rule(1700000000, "new above it"))

    assert (await staged.apply(svc, change)).status == "applied"
    assert [r["descr"] for r in box.indexed["/firewall/rules"]] == ["new above it", "n9 two"]
    sent = [c.body for c in box.calls if c.method == "PATCH"]
    assert sent and all("_opened" not in body for body in sent)

    svc = GatewayPfsenseDhcpService
    change = await staged.stage(
        svc, "pfsense.dhcp.server", "update", "lan", {"range_to": "192.0.2.180"}
    )
    box.keyed["/services/dhcp_servers"]["lan"]["staticmap"] = [{"mac": MAC}]
    assert (await staged.apply(svc, change)).status == "applied"


async def test_a_change_for_what_is_gone_says_so(box: FakePfSense, staged: Any) -> None:
    """E1598: nothing is staged for an object that is not there, and one removed since
    then is said to be gone, not "applier raised ..."."""
    svc = GatewayPfsenseFirewallService
    change = await staged.stage(svc, "pfsense.firewall.alias", "delete", "n9_alias", {})
    box.indexed["/firewall/aliases"].clear()

    with pytest.raises(HTTPException) as refused:
        await staged.apply(svc, change)
    assert refused.value.status_code == 409
    assert "not there any more" in change.failure_reason and "n9_alias" in change.failure_reason

    kept = len(staged.kept)
    with pytest.raises(Exception, match="'n9_alias' not found on the pfSense box"):
        await staged.stage(svc, "pfsense.firewall.alias", "delete", "n9_alias", {})
    assert len(staged.kept) == kept and box.writes() == []


_NEW_ALIAS = {"name": "n9_new", "type": "host", "address": ["192.0.2.1"], "descr": ""}


async def test_a_refused_change_keeps_what_pfsense_said(box: FakePfSense, staged: Any) -> None:
    """E1601: the row said "applier raised PfSenseAPIError" and the reason was in the log
    alone. Only an answer to what was sent is kept: a fault of the box, or a text that is
    not pfREST's, is not. A refusal after a write that took leaves the outcome open: that is
    said first, and the reason as the one of the last step (E1823)."""
    svc, said = GatewayPfsenseFirewallService, "Field `name` must be unique"

    async def reason(code: int, feature: str = "alias", payload: Any = None) -> str:
        box.errors = {("POST", f"/firewall/{feature}"): (code, said)}
        change = await staged.stage(
            svc, f"pfsense.firewall.{feature}", "create", None, dict(payload or _NEW_ALIAS)
        )
        with pytest.raises(Exception, match=r"."):
            await staged.apply(svc, change)
        return str(change.failure_reason)

    assert said in await reason(400)
    for outcome_not_known in (408, 429, 500, 503):
        assert said not in await reason(outcome_not_known)

    svc = GatewayPfsenseDhcpService
    box.errors = {("POST", "/services/dhcp_server/apply"): (400, said)}
    mapping = {"parent_id": "lan", "mac": "00:00:5e:00:53:10", "ipaddr": "192.0.2.10"}
    change = await staged.stage(svc, "pfsense.dhcp.static_mapping", "create", None, mapping)
    with pytest.raises(Exception, match=r"."):
        await staged.apply(svc, change)
    assert change.status == "reconciliation_required"
    open_outcome, _, last_step = change.failure_reason.partition(" The last step failed: ")
    assert "It may already have taken effect. Reconcile the device" in open_outcome
    assert said in last_step and said not in open_outcome


async def test_a_staged_forward_that_is_there_already_names_it(
    box: FakePfSense, staged: Any
) -> None:
    """E1600, E1601: a second forward the same as one that is there was made, and neither
    could be changed or deleted from then on. It is refused, and the first one is named."""
    box.indexed["/firewall/nat/port_forwards"][0]["descr"] = "n9 first"
    svc = GatewayPfsenseNatService
    second = {**_port_forward("8443", "192.0.2.50"), "descr": "n9 second"}
    change = await staged.stage(svc, "pfsense.nat.port_forward", "create", None, second)

    with pytest.raises(Exception, match="n9 first"):
        await staged.apply(svc, change)

    assert change.status == "failed" and '"n9 first"' in change.failure_reason
    assert box.writes() == []
