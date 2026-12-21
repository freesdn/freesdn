# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A gateway live read whose device call failed says so, not "none".

Found while checking the 27.01 lab pfSense: about fifty gateway reads turned
a failed adapter call into an empty table with a 200, so the page showed "no
rules" or "no leases" while the device could not be read, ``run_read``
remembered that empty answer as the device's last one, and two reads kept it
in their 5-minute cache. Now a single-call read answers the failure
(``raise_for_adapter_result``: 502 with the device's reason, 504 on a
timeout, 501 for "no such read"); a read made of several calls shows the parts
it could read and fails only when every part failed.
"""

from __future__ import annotations

from uuid import uuid4

import pytest

from app.adapters.base import AdapterResult
from app.adapters.exceptions import AdapterError, AdapterTimeoutError, CapabilityNotSupportedError
from app.modules.firewall.gateway_service import GatewayService
from tests.modules.test_gateway_unsupported_reads import _mikrotik, _pfsense, _service

FAILED = AdapterResult.fail("The device answered 500")

# (service read, the adapter call it makes)
SINGLE_CALL_READS = [
    ("get_live_arp_table", "get_arp_table"),
    ("get_live_static_routes", "get_static_routes"),
    ("get_live_cron_jobs", "get_cron_jobs"),
    ("get_live_onetoone_nat_rules", "get_onetoone_nat_rules"),
    ("get_live_connections", "get_connections"),
    ("get_live_pf_info", "get_pf_info"),
    ("get_live_openvpn", "get_openvpn_status"),
    ("get_live_firewall_rules", "get_firewall_rules"),
]


@pytest.mark.parametrize(("read", "call"), SINGLE_CALL_READS, ids=[r for r, _ in SINGLE_CALL_READS])
async def test_a_failed_device_call_is_the_reads_answer(read: str, call: str) -> None:
    svc = _service("pfsense", _pfsense(**{call: FAILED}))
    with pytest.raises(AdapterError) as caught:
        await getattr(svc, read)(uuid4(), uuid4())
    assert "answered 500" in str(caught.value)


async def test_a_timeout_stays_a_timeout() -> None:
    timed_out = AdapterResult.fail("No answer in 30 s", error_code="TIMEOUT")
    svc = _service("pfsense", _pfsense(get_static_routes=timed_out))
    with pytest.raises(AdapterTimeoutError):
        await svc.get_live_static_routes(uuid4(), uuid4())


async def test_a_real_method_that_says_not_supported_is_a_501() -> None:
    no = AdapterResult.fail("No sensor", error_code="NOT_SUPPORTED")
    svc = _service("pfsense", _pfsense(get_temperature=no))
    with pytest.raises(CapabilityNotSupportedError):
        await svc.get_live_temperature(uuid4(), uuid4())


async def test_a_successful_read_is_unchanged() -> None:
    rows = [{"network": "10.20.0.0/24", "gateway": "10.250.0.1"}]
    svc = _service("pfsense", _pfsense(get_static_routes=AdapterResult.ok(rows)))
    body = await svc.get_live_static_routes(uuid4(), uuid4())
    assert body["count"] == 1 and body["routes"][0]["network"] == "10.20.0.0/24"


async def test_a_failed_read_is_not_kept_in_the_reads_own_cache() -> None:
    """Installed packages are cached for 5 minutes: a failure must not be."""
    adapter = _pfsense(get_installed_packages=FAILED)
    svc = _service("pfsense", adapter)
    gw, org = uuid4(), uuid4()
    with pytest.raises(AdapterError):
        await svc.get_live_installed_packages(gw, org)
    adapter.get_installed_packages.return_value = AdapterResult.ok(
        {"packages": [{"name": "pfSense-pkg-RESTAPI"}], "count": 1}
    )
    body = await svc.get_live_installed_packages(gw, org)
    assert body["count"] == 1


async def test_the_firmware_upgrade_status_answers_its_failure() -> None:
    svc = _service("pfsense", _pfsense(firmware_upgrade_status=FAILED))
    with pytest.raises(AdapterError):
        await svc.firmware_upgrade_status(uuid4(), uuid4())


async def test_a_composite_read_shows_the_parts_it_could_read() -> None:
    peers = AdapterResult.ok({"peers": [{"name": "laptop"}], "count": 1})
    svc = _service(
        "mikrotik",
        _mikrotik(get_wireguard_servers=FAILED, get_wireguard_peers=peers),
    )
    body = await svc.get_live_wireguard(uuid4(), uuid4())
    assert body["peers"] == [{"name": "laptop"}] and body["servers"] == []


async def test_a_composite_read_whose_every_part_failed_answers_the_failure() -> None:
    svc = _service(
        "pfsense",
        _pfsense(get_ipsec_tunnels=FAILED, get_ipsec_status=FAILED),
    )
    with pytest.raises(AdapterError):
        await svc.get_live_ipsec(uuid4(), uuid4())


async def test_a_composite_with_one_part_missing_and_the_rest_failed_fails() -> None:
    # MikroTik has no WireGuard servers or handshakes read; its peers failed.
    svc = _service("mikrotik", _mikrotik(get_wireguard_peers=FAILED))
    with pytest.raises(AdapterError):
        await svc.get_live_wireguard(uuid4(), uuid4())


def test_every_single_call_read_goes_through_the_check() -> None:
    """A read that turns a failed call into an empty table again is caught here."""
    import ast
    import inspect
    import re

    from app.modules.firewall import gateway_service

    allowed = {
        # several calls: partial answers, then _refuse_if_all_failed
        "get_live_wireguard",
        "get_live_ipsec",
        # diagnostics actions and the health check report the failure in the body
        "run_live_ping",
        "run_live_traceroute",
        "run_live_dns_lookup",
        "health_check_live",
        # a rule edit reads the rule first and refuses on its own
        "_check_rule_edit",
    }
    source = inspect.getsource(gateway_service)
    swallow = re.compile(r"(\w+)\.data if \1\.success else|_rows\(\w+\.data\) if \w+\.success")
    functions = [
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    found = {
        node.name
        for node in functions
        if swallow.search(ast.get_source_segment(source, node) or "")
        # the innermost function only (the wrapper's nested readers)
        and not any(
            inner is not node and isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef))
            for inner in ast.walk(node)
        )
    }
    assert found, "the pattern no longer matches anything: update this test"
    assert found <= allowed, sorted(found - allowed)


def test_the_service_class_still_wraps_every_live_read() -> None:
    reads = {n: v for n, v in vars(GatewayService).items() if n.startswith("get_live_")}
    assert len(reads) > 50
    assert [n for n, v in reads.items() if not hasattr(v, "__wrapped__")] == []


# These five used to turn every failure into "unreachable" (a 502) before the
# check: a read the gateway does not have is a 501, a timeout a 504.
PRECHECKED = [
    ("get_live_firewall_rules", "get_firewall_rules"),
    ("get_live_nat_rules", "get_nat_rules"),
    ("get_live_interfaces", "get_interfaces"),
    ("get_live_dhcp_leases", "get_dhcp_leases"),
    ("get_live_services", "get_services"),
]


@pytest.mark.parametrize(("read", "call"), PRECHECKED, ids=[r for r, _ in PRECHECKED])
async def test_a_read_the_gateway_does_not_have_is_a_501(read: str, call: str) -> None:
    no = AdapterResult.fail("No such API on this OPNsense", error_code="NOT_SUPPORTED")
    svc = _service("pfsense", _pfsense(**{call: no}))
    with pytest.raises(CapabilityNotSupportedError):
        await getattr(svc, read)(uuid4(), uuid4())


@pytest.mark.parametrize(("read", "call"), PRECHECKED, ids=[r for r, _ in PRECHECKED])
async def test_a_timed_out_read_is_a_timeout(read: str, call: str) -> None:
    timed_out = AdapterResult.fail("No answer in 30 s", error_code="TIMEOUT")
    svc = _service("pfsense", _pfsense(**{call: timed_out}))
    with pytest.raises(AdapterTimeoutError):
        await getattr(svc, read)(uuid4(), uuid4())
