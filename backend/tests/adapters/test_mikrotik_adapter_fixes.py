# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""audit closure tests for the MikroTik adapter + client.

These tests pin the behaviour of the critical + high-severity fixes
landed:

* CRIT-1 ``delete_dhcp_scope`` exact-interface match (no substring
  cascade from ``ether1`` matching ``ether10``)
* CRIT-2 ``restart_service`` retries re-enable with backoff, refuses
  to leave a service locked-out
* CRIT-3 DHCP scope rollback accepts both ``.id`` (RouterOS 7.6+)
  and ``ret`` (7.5 and earlier) shaped responses
* CRIT-perf aggregate-read parallelisation via ``asyncio.gather``
* CRIT-correctness ``build_topology`` walks LLDP feed, parallelises,
  marks the root node degraded on partial failures
* HIGH bridge-VLAN comma-list parsing via ``_vid_in_set`` helper
* HIGH ``_mt_bool`` parser handles both ``True``/``"true"`` shapes
* HIGH ``delete_backup`` returns success when file is already absent
* HIGH ``validate_filter_rule_ids_exist`` helper for service-layer
  pre-flight check on filter-rule reorders

The HTTP layer is mocked at ``client._client.request`` exactly as in
``test_mikrotik_parity`` and ``test_mikrotik_wire_format``.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, ClassVar
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.adapters.mikrotik.adapter import (
    MikroTikAdapter,
    _mt_bool,
    _vid_in_set,
)
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient

# ─────────────────────────────────────────────────────────────────────
# Test helpers
# ─────────────────────────────────────────────────────────────────────


def _make_client_with_http(
    response_body: Any = None,
    status_code: int = 200,
) -> tuple[MikroTikClient, AsyncMock]:
    """A MikroTikClient with the httpx layer stubbed out — single
    canned response for every request."""
    c = MikroTikClient(
        host="10.0.0.1",
        username="admin",
        password="x",
        port=80,
        use_ssl=False,
        verify_ssl=False,
        timeout=5,
    )
    body = response_body if response_body is not None else []
    resp = MagicMock(status_code=status_code, text="ok")
    resp.json.return_value = body
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=resp)
    c._client = http
    return c, http


def _make_adapter_with_mock_api() -> tuple[MikroTikAdapter, MagicMock]:
    """A MikroTikAdapter whose ``self._api`` is a MagicMock so every
    adapter test can assert on the high-level adapter wrapper without
    touching the wire layer."""
    a = MikroTikAdapter(
        host="10.0.0.1",
        username="admin",
        password="x",
        port=80,
        use_ssl=False,
        verify_ssl=False,
    )
    api = MagicMock()
    api.get_dhcp_servers = AsyncMock(return_value=[])
    a._api = api  # type: ignore[assignment]
    return a, api


# ─────────────────────────────────────────────────────────────────────
# HIGH: _mt_bool helper
# ─────────────────────────────────────────────────────────────────────


class TestMtBoolParser:
    """The previous code did ``v.get("running", "false") == "true"`` —
    that returns False on RouterOS 7.0/7.1 which emits real Python
    booleans rather than the 7.2+ string form. ``_mt_bool`` accepts
    both shapes + a few historical variants so the adapter is robust
    across the firmware version range we advertise (7.1 → 7.18)."""

    @pytest.mark.parametrize(
        "value,expected",
        [
            (True, True),
            (False, False),
            (None, False),
            ("true", True),
            ("True", True),
            ("TRUE", True),
            ("false", False),
            ("False", False),
            ("yes", True),
            ("no", False),
            ("1", True),
            ("0", False),
            ("on", True),
            ("off", False),
            ("", False),
            ("garbage", False),
            (1, True),
            (0, False),
            (-1, True),  # any non-zero numeric is truthy
        ],
    )
    def test_mt_bool_parser_accepts_bool_and_string(self, value: Any, expected: bool) -> None:
        assert _mt_bool(value) is expected


# ─────────────────────────────────────────────────────────────────────
# HIGH: _vid_in_set helper for bridge-VLAN comma-list parsing
# ─────────────────────────────────────────────────────────────────────


class TestVidInSet:
    """The previous ``delete_vlan`` did ``str(vlan_id) == str(vids)``
    which only matched single-VID rows. RouterOS lets a single bridge
    VLAN entry hold a comma-list ("10,20,30") or a range ("10-15")
    or both ("10,20-25,40"). The new helper must match any VID inside
    that spec."""

    @pytest.mark.parametrize(
        "vid,spec,expected",
        [
            # Single VID
            (10, "10", True),
            (10, "11", False),
            # Comma-list
            (10, "10,20,30", True),
            (20, "10,20,30", True),
            (30, "10,20,30", True),
            (40, "10,20,30", False),
            # Range
            (12, "10-15", True),
            (10, "10-15", True),  # inclusive low
            (15, "10-15", True),  # inclusive high
            (16, "10-15", False),
            (9, "10-15", False),
            # Mixed
            (10, "10,20-25,40", True),
            (22, "10,20-25,40", True),
            (40, "10,20-25,40", True),
            (50, "10,20-25,40", False),
            # Whitespace tolerance
            (10, "10 , 20 - 25", True),
            (22, "10 , 20 - 25", True),
            # Bad inputs
            (10, "", False),
            (10, "garbage", False),
        ],
    )
    def test_vid_in_set(self, vid: int, spec: str, expected: bool) -> None:
        assert _vid_in_set(vid, spec) is expected


# ─────────────────────────────────────────────────────────────────────
# delete_dhcp_scope exact interface match
# ─────────────────────────────────────────────────────────────────────

#: FreeSDN's DHCP server on ether1: only its own is removed (review of 12-29).
_ETHER1_SCOPE = {
    ".id": "*S1",
    "name": "FreeSdn_ether1",
    "interface": "ether1",
    "address-pool": "FreeSdn_ether1_pool",
}


class TestDeleteDhcpScopeExactMatch:
    """The previous implementation deleted any DHCP network row whose
    comment contained the interface name as a substring. ``ether1``
    matched ``ether10`` so deleting the smaller scope nuked the
    larger one too. The fix uses an exact whitespace-delimited token
    match on the comment field."""

    @pytest.mark.asyncio
    async def test_delete_dhcp_scope_exact_interface_match(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        # ether1 has a managed scope; ether10 also has one with a
        # related-looking comment. Deleting the ether1 scope must NOT
        # touch the ether10 network row.
        ether1_server = {
            ".id": "*S1",
            "name": "FreeSdn_ether1",
            "interface": "ether1",
            "address-pool": "FreeSdn_ether1_pool",
        }
        api.get_dhcp_servers = AsyncMock(
            return_value=[
                ether1_server,
                {
                    ".id": "*S10",
                    "name": "FreeSdn_ether10",
                    "interface": "ether10",
                    "address-pool": "FreeSdn_ether10_pool",
                },
            ]
        )
        api.delete_dhcp_server = AsyncMock(return_value={})
        api.get_ip_pools = AsyncMock(
            return_value=[
                {".id": "*P1", "name": "FreeSdn_ether1_pool"},
                {".id": "*P10", "name": "FreeSdn_ether10_pool"},
            ]
        )
        api.delete_ip_pool = AsyncMock(return_value={})
        api.get_dhcp_networks = AsyncMock(
            return_value=[
                {".id": "*N1", "comment": "FreeSdn managed – ether1"},
                {".id": "*N10", "comment": "FreeSdn managed – ether10"},
            ]
        )
        api.delete_dhcp_network = AsyncMock(return_value={})

        result = await adapter.delete_dhcp_scope("ether1")
        assert result.success

        # The ether1 row was deleted; the ether10 row was NOT.
        deleted_ids = {call.args[0] for call in api.delete_dhcp_network.await_args_list}
        assert "*N1" in deleted_ids
        assert "*N10" not in deleted_ids, (
            "ether1 deletion must not cascade to ether10 — substring match was the original bug"
        )
        # Pool deletion is also exact — we delete only ether1's pool.
        pool_deleted = {call.args[0] for call in api.delete_ip_pool.await_args_list}
        assert "*P1" in pool_deleted
        assert "*P10" not in pool_deleted
        # Server deletion identical
        server_deleted = {call.args[0] for call in api.delete_dhcp_server.await_args_list}
        assert "*S1" in server_deleted
        assert "*S10" not in server_deleted

    @pytest.mark.asyncio
    async def test_delete_dhcp_scope_records_per_row_status(self) -> None:
        """Each per-row delete is wrapped in try/except so a partial
        failure leaves a precise audit trail rather than a single
        ambiguous bubble; a scope half removed is a failure, not a
        success (the distribution's undo reported it done)."""
        adapter, api = _make_adapter_with_mock_api()
        api.get_dhcp_servers = AsyncMock(return_value=[{**_ETHER1_SCOPE}])
        # First network delete fails, but the server + pool succeed.
        api.delete_dhcp_server = AsyncMock(return_value={})
        api.get_ip_pools = AsyncMock(
            return_value=[
                {".id": "*P1", "name": "FreeSdn_ether1_pool"},
            ]
        )
        api.delete_ip_pool = AsyncMock(return_value={})
        api.get_dhcp_networks = AsyncMock(
            return_value=[
                {".id": "*N1", "comment": "FreeSdn managed – ether1"},
            ]
        )
        api.delete_dhcp_network = AsyncMock(side_effect=MikroTikAPIError("network busy"))

        result = await adapter.delete_dhcp_scope("ether1")
        assert not result.success
        assert result.error_code == "PARTIAL_DELETE"
        assert "network *N1" in (result.error or "")
        # The deleted list should include both the successes AND the
        # failure so the operator can audit what happened.
        deleted = result.data["deleted"]
        kinds_ok = {d["kind"] for d in deleted if d["ok"]}
        kinds_fail = {d["kind"] for d in deleted if not d["ok"]}
        assert "server" in kinds_ok
        assert "pool" in kinds_ok
        assert "network" in kinds_fail


# ─────────────────────────────────────────────────────────────────────
# restart_service retry + idempotency
# ─────────────────────────────────────────────────────────────────────


class TestRestartServiceRetry:
    @pytest.mark.asyncio
    async def test_restart_service_retries_re_enable_on_failure(
        self,
    ) -> None:
        """Re-enable fails twice then succeeds — adapter must NOT
        leave the service disabled, must NOT raise."""
        adapter, api = _make_adapter_with_mock_api()
        api.get_services = AsyncMock(
            return_value=[
                {".id": "*1", "name": "api", "disabled": "false"},
            ]
        )
        # disable succeeds; re-enable fails twice then succeeds.
        # The applier issues:
        #   call 1: disable=true (succeeds)
        #   call 2: disable=false (fails)  ← retry 1
        #   call 3: disable=false (fails)  ← retry 2
        #   call 4: disable=false (succeeds) ← final
        update_calls: list[tuple] = []

        async def _update(sid: str, body: dict, *, force: bool = False) -> Any:
            update_calls.append((sid, dict(body)))
            # First disable=false call (call_index == 1) and the
            # second (call_index == 2) raise; third (call_index == 3)
            # succeeds.
            disable_false_calls = [c for c in update_calls if c[1].get("disabled") == "false"]
            if body.get("disabled") == "false" and len(disable_false_calls) <= 2:
                raise MikroTikAPIError("transient")
            return {}

        api.update_service = AsyncMock(side_effect=_update)

        # Patch asyncio.sleep so the test doesn't actually wait for
        # the backoff (still 3 retries are issued).
        with patch("app.adapters.mikrotik.adapter.asyncio.sleep", new=AsyncMock()):
            result = await adapter.restart_service("api")

        assert result.success, f"restart_service must succeed after retries, got: {result.message}"
        # Check call count: 1 disable + 3 re-enable attempts
        disable_calls = [c for c in update_calls if c[1].get("disabled") == "true"]
        re_enable_calls = [c for c in update_calls if c[1].get("disabled") == "false"]
        assert len(disable_calls) == 1
        assert len(re_enable_calls) == 3

    async def test_a_disable_without_an_acknowledgement_is_enabled_again(self) -> None:
        """RouterOS answered the disable without its
        acknowledgement (an empty body), the client raised, and the restart stopped
        before its re-enable: the service may have stayed off. It is enabled again, and
        the restart says it does not know whether the service went off first."""
        from app.adapters.base import OUTCOME_UNKNOWN
        from app.adapters.mikrotik.client import MikroTikUnsettledWriteError

        adapter, api = _make_adapter_with_mock_api()
        api.get_services = AsyncMock(
            return_value=[{".id": "*1", "name": "api", "disabled": "false"}]
        )
        bodies: list[dict[str, Any]] = []

        async def _update(sid: str, body: dict, *, force: bool = False) -> Any:
            bodies.append(dict(body))
            if body.get("disabled") == "true":
                raise MikroTikUnsettledWriteError("no acknowledgement", error_code=200)
            return []

        api.update_service = AsyncMock(side_effect=_update)
        result = await adapter.restart_service("api")

        assert bodies == [{"disabled": "true"}, {"disabled": "false"}]
        assert not result.success and result.error_code == OUTCOME_UNKNOWN

    async def test_a_refused_disable_sends_nothing_more(self) -> None:
        """A disable RouterOS refused changed nothing: no re-enable, a plain failure."""
        adapter, api = _make_adapter_with_mock_api()
        api.get_services = AsyncMock(
            return_value=[{".id": "*1", "name": "api", "disabled": "false"}]
        )
        api.update_service = AsyncMock(side_effect=MikroTikAPIError("failure: no such item"))

        result = await adapter.restart_service("api")

        assert api.update_service.await_count == 1
        assert not result.success and result.error_code is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize("state", [None, "", "maybe", 0])
    async def test_restart_service_needs_a_readable_state(self, state) -> None:
        """a service whose on/off state is missing or
        unreadable was read as on, and switched on by the restart."""
        adapter, api = _make_adapter_with_mock_api()
        row = {".id": "*1", "name": "telnet"}
        if state is not None:
            row["disabled"] = state
        api.get_services = AsyncMock(return_value=[row])
        api.update_service = AsyncMock(return_value={})

        result = await adapter.restart_service("telnet")
        assert not result.success and "unreadable" in (result.error or "")
        api.update_service.assert_not_called()

    async def test_restart_service_leaves_a_service_that_is_off_off(
        self,
    ) -> None:
        """A restart of a service the operator turned off (telnet) switched it on:
        it was re-enabled "idempotently"."""
        adapter, api = _make_adapter_with_mock_api()
        api.get_services = AsyncMock(
            return_value=[
                {".id": "*1", "name": "telnet", "disabled": "true"},
            ]
        )
        api.update_service = AsyncMock(return_value={})

        result = await adapter.restart_service("telnet")
        assert not result.success and result.error_code == "CONFLICT"
        assert "is off" in (result.error or "")
        api.update_service.assert_not_called()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("lost", [False, True])
    async def test_a_service_left_off_is_said(self, lost: bool) -> None:
        """E604: the switch-on failed each time, and the answer said "restart failed after
        retries", not that the service is off. An attempt whose answer was lost may have
        switched it on."""
        from app.adapters.base import OUTCOME_UNKNOWN
        from app.adapters.mikrotik.client import MikroTikUnsettledWriteError
        from app.core.url_secrets import reply_text

        adapter, api = _make_adapter_with_mock_api()
        api.get_services = AsyncMock(
            return_value=[{".id": "*1", "name": "ssh", "port": "22", "disabled": "false"}]
        )
        sent: list[str] = []

        async def _update(sid: str, body: dict, *, force: bool = False) -> Any:
            sent.append(body["disabled"])
            if body["disabled"] == "true":
                return {}
            if lost and len(sent) == 2:
                raise MikroTikUnsettledWriteError("no acknowledgement", error_code=200)
            raise MikroTikAPIError("failure: busy")

        api.update_service = AsyncMock(side_effect=_update)

        with patch("app.adapters.mikrotik.adapter.asyncio.sleep", new=AsyncMock()):
            result = await adapter.restart_service("ssh")

        assert sent == ["true", "false", "false", "false"]
        assert not result.success
        shown = reply_text(result.error)
        assert ("may be off now" if lost else "The ssh service is off now") in shown
        assert "Switch it on on the router" in shown
        assert result.error_code == (OUTCOME_UNKNOWN if lost else None)

    @pytest.mark.parametrize(
        ("use_ssl", "port", "row"),
        [
            (True, 443, {"name": "www-ssl", "port": "443"}),
            (True, 8443, {"name": "www-ssl", "port": "443"}),  # a port forwarded to it
            (False, 80, {"name": "www", "port": "80"}),
            (True, 9443, {"name": "rest", "port": "9443"}),  # a name FreeSDN does not know
        ],
    )
    async def test_the_service_freesdn_comes_in_through_is_not_restarted(
        self, use_ssl: bool, port: int, row: dict[str, str]
    ) -> None:
        """E604: the restart switched it off, and the switch-on could not reach the router
        any more: only its console brought FreeSDN back."""
        adapter, api = _make_adapter_with_mock_api()
        api.use_ssl, api.port = use_ssl, port
        api.get_services = AsyncMock(return_value=[{".id": "*1", "disabled": "false", **row}])
        api.update_service = AsyncMock(return_value={})

        result = await adapter.restart_service(row["name"])

        api.update_service.assert_not_called()
        assert not result.success and result.error_code == "CONFLICT"  # a 409
        assert "Nothing was changed" in (result.error or "")

    async def test_another_service_is_still_restarted(self) -> None:
        """E604: ``www`` beside the ``www-ssl`` FreeSDN uses is not its way in."""
        adapter, api = _make_adapter_with_mock_api()
        api.use_ssl, api.port = True, 443
        api.get_services = AsyncMock(
            return_value=[{".id": "*2", "name": "www", "port": "80", "disabled": "false"}]
        )
        api.update_service = AsyncMock(return_value={})

        assert (await adapter.restart_service("www")).success
        assert [c.args[1]["disabled"] for c in api.update_service.await_args_list] == [
            "true",
            "false",
        ]


# ─────────────────────────────────────────────────────────────────────
# DHCP rollback accepts both .id and ret response shapes
# ─────────────────────────────────────────────────────────────────────


class TestDhcpRollbackResponseShapes:
    """RouterOS 7.5 and earlier return the new row's ID under ``ret``.
    7.6+ returns it under ``.id``. Rollback must walk a populated
    ``created`` list against both shapes; the previous code only read
    ``ret`` so on 7.6+ the rollback walked an empty list and leaked
    the partially-created pool/network rows."""

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "id_key",
        [".id", "ret"],
        ids=["routeros_7_6_plus_shape", "routeros_7_5_shape"],
    )
    async def test_dhcp_rollback_handles_both_id_and_ret_response_shapes(self, id_key: str) -> None:
        adapter, api = _make_adapter_with_mock_api()
        # No existing server, pool or network.
        api.get_dhcp_servers = AsyncMock(return_value=[])
        api.get_ip_pools = AsyncMock(return_value=[])
        api.get_dhcp_networks = AsyncMock(return_value=[])

        # add_ip_pool succeeds, add_dhcp_network succeeds,
        # add_dhcp_server FAILS — rollback should fire and delete both
        # the pool and the network using the IDs that the new shape
        # returned.
        api.add_ip_pool = AsyncMock(return_value={id_key: "*P1"})
        api.add_dhcp_network = AsyncMock(return_value={id_key: "*N1"})
        api.add_dhcp_server = AsyncMock(side_effect=MikroTikAPIError("server insert failed"))
        api.delete_ip_pool = AsyncMock(return_value={})
        api.delete_dhcp_network = AsyncMock(return_value={})
        api.delete_dhcp_server = AsyncMock(return_value={})

        result = await adapter.create_dhcp_scope(
            interface="ether1",
            range_start="10.0.0.10",
            range_end="10.0.0.50",
            subnet="10.0.0.0/24",
            gateway="10.0.0.1",
        )
        assert not result.success
        # Both rollback deletes must have fired — proving the IDs were
        # captured regardless of which key shape RouterOS emitted.
        assert api.delete_ip_pool.await_count == 1
        assert api.delete_ip_pool.await_args.args[0] == "*P1"
        assert api.delete_dhcp_network.await_count == 1
        assert api.delete_dhcp_network.await_args.args[0] == "*N1"


# ─────────────────────────────────────────────────────────────────────
# CRIT-perf: aggregate reads use asyncio.gather
# ─────────────────────────────────────────────────────────────────────


class TestAggregateReadsUseGather:
    """The 4 aggregate reads (get_vpn_status, get_device_status,
    get_device_info, get_system_info, get_firmware_info) MUST run
    their sub-calls in parallel via asyncio.gather. We verify that by
    timing: a concurrent gather of N calls each sleeping for D seconds
    completes in ~D, not N*D."""

    @pytest.mark.asyncio
    async def test_get_vpn_status_uses_gather(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        # Each sub-read sleeps 50ms. If sequential, total ~350ms.
        # Concurrent via gather, total ~50ms (plus overhead).
        delay = 0.05

        async def _slow(*args: Any, **kw: Any) -> Any:
            await asyncio.sleep(delay)
            return []

        api.get_ipsec_policies = AsyncMock(side_effect=_slow)
        api.get_ipsec_peers = AsyncMock(side_effect=_slow)
        api.get_ipsec_active = AsyncMock(side_effect=_slow)
        api.get_wireguard_interfaces = AsyncMock(side_effect=_slow)
        api.get_wireguard_peers = AsyncMock(side_effect=_slow)
        api.get_l2tp_server = AsyncMock(side_effect=_slow)
        api.get_pptp_server = AsyncMock(side_effect=_slow)

        start = time.monotonic()
        result = await adapter.get_vpn_status()
        elapsed = time.monotonic() - start

        assert result.success
        # 7 sequential calls would take ~7*50ms = 350ms. Concurrent
        # ~50ms (+ overhead). Allow generous headroom but assert
        # we're closer to max than sum.
        assert elapsed < 0.20, (
            f"get_vpn_status took {elapsed:.3f}s — expected ~{delay}s "
            "via asyncio.gather; if >200ms the calls are probably "
            "still sequential"
        )

    @pytest.mark.asyncio
    async def test_get_device_status_uses_gather(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        delay = 0.05

        async def _slow_dict(*args: Any, **kw: Any) -> Any:
            await asyncio.sleep(delay)
            return {}

        async def _slow_list(*args: Any, **kw: Any) -> Any:
            await asyncio.sleep(delay)
            return []

        api.get_system_resource = AsyncMock(side_effect=_slow_dict)
        api.get_system_health = AsyncMock(side_effect=_slow_list)
        api.get_interfaces = AsyncMock(side_effect=_slow_list)

        start = time.monotonic()
        await adapter.get_device_status("dev1")
        elapsed = time.monotonic() - start
        # 3 calls sequential = 150ms; concurrent ~50ms.
        assert elapsed < 0.12, f"get_device_status took {elapsed:.3f}s — expected gather"

    @pytest.mark.asyncio
    async def test_get_vpn_status_partial_failure_does_not_blank_whole(
        self,
    ) -> None:
        """If one sub-call fails, gather captures it as an exception
        but the rest of the response is still populated. That section
        becomes its safe-fallback (empty list / None)."""
        adapter, api = _make_adapter_with_mock_api()
        api.get_ipsec_policies = AsyncMock(return_value=[{"id": "p1"}])
        api.get_ipsec_peers = AsyncMock(return_value=[{"id": "pe1"}])
        api.get_ipsec_active = AsyncMock(return_value=[{"id": "a1"}])
        api.get_wireguard_interfaces = AsyncMock(side_effect=MikroTikAPIError("wg package missing"))
        api.get_wireguard_peers = AsyncMock(return_value=[])
        api.get_l2tp_server = AsyncMock(return_value={"enabled": "true"})
        api.get_pptp_server = AsyncMock(return_value={})

        result = await adapter.get_vpn_status()
        assert result.success
        # The failing section gets the fallback empty list.
        assert result.data["wireguard"]["interfaces"] == []
        # Other sections populated.
        assert result.data["ipsec"]["policies"] == [{"id": "p1"}]
        assert result.data["l2tp"] == {"enabled": "true"}


# ─────────────────────────────────────────────────────────────────────
# CRIT-correctness: build_topology includes LLDP + parallelises +
# marks the root degraded on partial failures
# ─────────────────────────────────────────────────────────────────────


class TestBuildTopologyLldp:
    @pytest.mark.asyncio
    async def test_build_topology_includes_lldp_edges(self) -> None:
        """The LLDP neighbour feed must contribute nodes/edges to the
        topology graph — peers reachable only via IEEE LLDP were
        previously invisible."""
        c = MikroTikClient(
            host="10.0.0.1",
            username="admin",
            password="x",
            port=80,
            use_ssl=False,
            verify_ssl=False,
            timeout=5,
        )
        ident_resp = MagicMock(status_code=200, text="ok")
        ident_resp.json.return_value = [{"name": "router01"}]
        iface_resp = MagicMock(status_code=200, text="ok")
        iface_resp.json.return_value = [{"name": "ether1"}]
        # /ip/neighbor is empty
        ip_neigh_resp = MagicMock(status_code=200, text="ok")
        ip_neigh_resp.json.return_value = []
        # /interface/lldp/neighbor has the peer
        lldp_resp = MagicMock(status_code=200, text="ok")
        lldp_resp.json.return_value = [
            {
                "chassis-id": "BB:CC:DD:EE:FF:01",
                "system-name": "cisco-switch01",
                "interface": "ether1",
                "system-description": "Cisco IOS XE",
            },
        ]
        http = AsyncMock()
        http.is_closed = False
        http.request = AsyncMock(side_effect=[ident_resp, iface_resp, ip_neigh_resp, lldp_resp])
        c._client = http

        with patch(
            "app.adapters.mikrotik.client._is_adapter_read_only",
            lambda: False,
        ):
            topo = await c.build_topology()

        labels = {n.get("label") for n in topo["nodes"]}
        assert "cisco-switch01" in labels, (
            "LLDP-only peer must appear in the topology — previously "
            "build_topology skipped /interface/lldp/neighbor entirely"
        )
        # An edge tagged ``lldp`` must connect the local router to it.
        lldp_edges = [e for e in topo["edges"] if e.get("target") == "neighbor:BB:CC:DD:EE:FF:01"]
        assert len(lldp_edges) == 1
        assert lldp_edges[0]["protocol"] == "lldp"

    @pytest.mark.asyncio
    async def test_build_topology_marks_degraded_when_any_read_fails(
        self,
    ) -> None:
        """If one of the 4 reads fails, the root node must carry
        ``degraded=True`` plus ``degraded_reasons=[...]`` so the
        frontend can surface a banner.

        We make ``get_system_identity`` fail because it doesn't have
        a swallow-exception wrapper (unlike ``get_neighbors`` /
        ``get_lldp_neighbours`` which catch MikroTikAPIError and
        degrade gracefully to []). The exception propagates to
        ``asyncio.gather(... return_exceptions=True)`` where the
        topology builder catches it and records the degraded reason.
        """
        c = MikroTikClient(
            host="10.0.0.1",
            username="admin",
            password="x",
            port=80,
            use_ssl=False,
            verify_ssl=False,
            timeout=5,
        )
        # identity fetch fails; the other 3 succeed.
        bad_resp = MagicMock(status_code=500, text="boom")
        bad_resp.json.return_value = {"message": "identity locked"}
        ok_resp = MagicMock(status_code=200, text="ok")
        ok_resp.json.return_value = []
        http = AsyncMock()
        http.is_closed = False
        http.request = AsyncMock(side_effect=[bad_resp, ok_resp, ok_resp, ok_resp])
        c._client = http

        with patch(
            "app.adapters.mikrotik.client._is_adapter_read_only",
            lambda: False,
        ):
            topo = await c.build_topology()

        root = next(n for n in topo["nodes"] if n.get("type") == "router")
        assert root.get("degraded") is True
        assert "identity" in root.get("degraded_reasons", [])
        # Envelope-level flag mirrors the root degraded state.
        assert topo.get("degraded") is True


# ─────────────────────────────────────────────────────────────────────
# HIGH: delete_backup idempotency on absent file
# ─────────────────────────────────────────────────────────────────────


class TestDeleteBackupIdempotent:
    @pytest.mark.asyncio
    async def test_delete_backup_idempotent_when_absent(self) -> None:
        """File doesn't exist → must return success without raising."""
        c, http = _make_client_with_http([])
        with patch(
            "app.adapters.mikrotik.client._is_adapter_read_only",
            lambda: False,
        ):
            result = await c.delete_backup("missing.backup", force=True)
        assert result == {"ok": True, "was_already_absent": True}
        # Only the list lookup hit the wire.
        assert http.request.await_count == 1

    @pytest.mark.asyncio
    async def test_delete_backup_handles_race_against_parallel_delete(
        self,
    ) -> None:
        """File present at list time, gone by /remove time (parallel
        client / scheduler deleted it). Must NOT raise — the goal
        state is reached."""
        c = MikroTikClient(
            host="10.0.0.1",
            username="admin",
            password="x",
            port=80,
            use_ssl=False,
            verify_ssl=False,
            timeout=5,
        )
        # List returns the file once, second list (after failed remove)
        # returns empty.
        list_resp_1 = MagicMock(status_code=200, text="ok")
        list_resp_1.json.return_value = [{"name": "freesdn.backup", ".id": "*A"}]
        # /remove fails with 400 "file not found" (RouterOS shape)
        remove_resp = MagicMock(status_code=400, text="not found")
        remove_resp.json.return_value = {"message": "file not found"}
        list_resp_2 = MagicMock(status_code=200, text="ok")
        list_resp_2.json.return_value = []
        http = AsyncMock()
        http.is_closed = False
        http.request = AsyncMock(side_effect=[list_resp_1, remove_resp, list_resp_2])
        c._client = http

        with patch(
            "app.adapters.mikrotik.client._is_adapter_read_only",
            lambda: False,
        ):
            result = await c.delete_backup("freesdn.backup", force=True)
        assert result == {"ok": True, "was_already_absent": True}


# ─────────────────────────────────────────────────────────────────────
# HIGH: validate_filter_rule_ids_exist helper
# ─────────────────────────────────────────────────────────────────────


class TestValidateFilterRuleIdsExist:
    @pytest.mark.asyncio
    async def test_filter_rule_id_validation_helper(self) -> None:
        """Returns ``(existing, missing)`` partitioning the input set
        based on what's in the live filter chain."""
        c, http = _make_client_with_http(
            [
                {".id": "*1", "chain": "input"},
                {".id": "*2", "chain": "forward"},
                {".id": "*3", "chain": "output"},
            ]
        )
        with patch(
            "app.adapters.mikrotik.client._is_adapter_read_only",
            lambda: False,
        ):
            existing, missing = await c.validate_filter_rule_ids_exist(["*1", "*3", "*99"])
        assert existing == {"*1", "*3"}
        assert missing == {"*99"}

    @pytest.mark.asyncio
    async def test_filter_rule_id_validation_empty_input(self) -> None:
        c, _ = _make_client_with_http([])
        existing, missing = await c.validate_filter_rule_ids_exist([])
        assert existing == set()
        assert missing == set()

    @pytest.mark.asyncio
    async def test_filter_rule_id_validation_handles_get_failure(
        self,
    ) -> None:
        """If we can't read the chain at all (RouterOS down / breaker
        open), helper conservatively reports every requested ID as
        missing — the caller will refuse the reorder."""
        c = MikroTikClient(
            host="10.0.0.1",
            username="admin",
            password="x",
            port=80,
            use_ssl=False,
            verify_ssl=False,
            timeout=5,
        )
        fail_resp = MagicMock(status_code=500, text="boom")
        fail_resp.json.return_value = {"message": "internal"}
        http = AsyncMock()
        http.is_closed = False
        http.request = AsyncMock(return_value=fail_resp)
        c._client = http
        existing, missing = await c.validate_filter_rule_ids_exist(["*1", "*2"])
        assert existing == set()
        assert missing == {"*1", "*2"}


# ─────────────────────────────────────────────────────────────────────
# Breaker tripping on 408 / 429 (was already in client.py code but
# audit listed these as test gaps)
# ─────────────────────────────────────────────────────────────────────


class TestBreakerTripsOnOverloadCodes:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("status_code", [408, 429])
    async def test_breaker_trips_on_overload_codes(self, status_code: int) -> None:
        """RouterOS REST emits 408 (request timeout) and 429 (too many
        requests) when the device is overloaded. Both should trip the
        breaker so a thundering-herd client doesn't pin the device."""
        c = MikroTikClient(
            host="10.0.0.1",
            username="admin",
            password="x",
            port=80,
            use_ssl=False,
            verify_ssl=False,
            timeout=5,
        )
        bad_resp = MagicMock(status_code=status_code, text="overloaded")
        bad_resp.json.return_value = {"message": "overloaded"}
        http = AsyncMock()
        http.is_closed = False
        http.request = AsyncMock(return_value=bad_resp)
        c._client = http

        # Start with breaker closed, fresh. The CircuitBreaker
        # implementation stores the count under ``_failure_count``
        # (private attribute, but stable contract for breaker tests
        # in adapters/http_utils.py).
        starting_failures = c._breaker._failure_count
        with pytest.raises(MikroTikAPIError):
            await c.get("/system/identity")
        # Breaker recorded the failure.
        assert c._breaker._failure_count > starting_failures


# ─────────────────────────────────────────────────────────────────────
# Defensive: get_dhcp_servers does not crash on rows missing .id
# ─────────────────────────────────────────────────────────────────────


class TestDhcpServerRowMissingId:
    @pytest.mark.asyncio
    async def test_get_dhcp_servers_handles_missing_id(self) -> None:
        """Some RouterOS builds drop the ``.id`` key on rows returned
        from /ip/dhcp-server when the server has never been touched.
        The list iteration must not crash."""
        adapter, api = _make_adapter_with_mock_api()
        api.get_dhcp_servers = AsyncMock(
            return_value=[
                {"name": "srv1", "interface": "ether2"},  # no .id
                {"name": "srv2", "interface": "ether3", ".id": "*S2"},
            ]
        )
        # Lookup by interface name — should find srv1 even without .id.
        helper = adapter._find_dhcp_server_for_interface
        result = await helper("ether2")
        assert result is not None
        assert result["name"] == "srv1"
        # And srv2 with .id works too.
        result2 = await helper("ether3")
        assert result2 is not None
        assert result2.get(".id") == "*S2"


# ─────────────────────────────────────────────────────────────────────
# The distribution's VLAN steps on the router's own interface (lab CHR, 2026-12-08)
# ─────────────────────────────────────────────────────────────────────


class TestDistributionVlanSteps:
    """The distribution names the brain's VLAN interface ``vlan<id>``; on MikroTik it
    carries the VLAN's own name, so RouterOS refused the scope's DHCP server ("input does
    not match any value of interface", recorded on the lab CHR). And a VLAN delete took
    only the first address on the interface: RouterOS keeps the others as invalid
    entries on a deleted interface (``*B``, seen on the CHR)."""

    GUEST: ClassVar[dict[str, str]] = {".id": "*7", "name": "Guest", "vlan-id": "30"}

    @staticmethod
    def _scope_api(api: MagicMock, *, interfaces: list[str], vlans: list[dict[str, Any]]) -> None:
        api.get_interfaces = AsyncMock(
            return_value=[{".id": f"*{i}", "name": n} for i, n in enumerate(interfaces)]
        )
        api.get_vlan_interfaces = AsyncMock(return_value=vlans)
        api.get_dhcp_servers = AsyncMock(return_value=[])
        api.get_ip_pools = AsyncMock(return_value=[])
        api.get_dhcp_networks = AsyncMock(return_value=[])
        api.add_ip_pool = AsyncMock(return_value={".id": "*P"})
        api.add_dhcp_network = AsyncMock(return_value={".id": "*N"})
        api.add_dhcp_server = AsyncMock(return_value={".id": "*S"})

    async def _create(self, adapter: MikroTikAdapter, interface: str) -> Any:
        return await adapter.create_dhcp_scope(
            interface,
            "10.30.0.100",
            "10.30.0.150",
            gateway="10.30.0.1",
            subnet="10.30.0.0/24",
        )

    async def test_the_engines_vlan_name_reaches_the_router_interface(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        self._scope_api(api, interfaces=["ether1", "Guest"], vlans=[self.GUEST])
        result = await self._create(adapter, "vlan30")
        assert result.success, result.error
        server = api.add_dhcp_server.await_args.args[0]
        assert (server["interface"], server["name"], server["address-pool"]) == (
            "Guest",
            "FreeSdn_vlan30",
            "FreeSdn_vlan30_pool",
        )

    async def test_an_interface_of_that_name_wins(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        self._scope_api(api, interfaces=["ether1", "vlan30"], vlans=[self.GUEST])
        result = await self._create(adapter, "vlan30")
        assert result.success, result.error
        assert api.add_dhcp_server.await_args.args[0]["interface"] == "vlan30"

    async def test_two_interfaces_with_the_tag_write_nothing(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        vlans = [
            {".id": "*7", "name": "Guest", "vlan-id": "30"},
            {".id": "*8", "name": "Guest2", "vlan-id": "30"},
        ]
        self._scope_api(api, interfaces=["ether1", "Guest", "Guest2"], vlans=vlans)
        result = await self._create(adapter, "vlan30")
        assert not result.success and result.error_code == "AMBIGUOUS_VLAN"
        api.add_ip_pool.assert_not_awaited()
        api.add_dhcp_server.assert_not_awaited()

    async def test_the_scope_is_removed_from_the_router_interface(self) -> None:
        adapter, api = _make_adapter_with_mock_api()
        api.get_interfaces = AsyncMock(
            return_value=[{".id": "*1", "name": "ether1"}, {".id": "*7", "name": "Guest"}]
        )
        api.get_vlan_interfaces = AsyncMock(return_value=[self.GUEST])
        server = {
            ".id": "*S",
            "name": "FreeSdn_vlan30",
            "interface": "Guest",
            "address-pool": "FreeSdn_vlan30_pool",
        }
        api.get_dhcp_servers = AsyncMock(return_value=[server])
        api.delete_dhcp_server = AsyncMock(return_value={})
        api.get_ip_pools = AsyncMock(return_value=[{".id": "*P", "name": "FreeSdn_vlan30_pool"}])
        api.delete_ip_pool = AsyncMock(return_value={})
        api.get_dhcp_networks = AsyncMock(
            return_value=[{".id": "*N", "comment": "FreeSdn managed – vlan30"}]
        )
        api.delete_dhcp_network = AsyncMock(return_value={})
        result = await adapter.delete_dhcp_scope("vlan30")
        assert result.success, result.error
        assert sorted(d["kind"] for d in result.data["deleted"]) == ["network", "pool", "server"]
        api.delete_dhcp_server.assert_awaited_once_with("*S", force=False)

    @pytest.mark.parametrize("by", ["tag", "id"])
    async def test_a_vlan_delete_takes_every_address_on_it(self, by: str) -> None:
        adapter, api = _make_adapter_with_mock_api()
        api.get_vlan_interfaces = AsyncMock(
            return_value=[{".id": "*7", "name": "Guest", "vlan-id": "30"}]
        )
        api.get_ip_addresses = AsyncMock(
            return_value=[
                {".id": "*A1", "address": "10.30.0.1/24", "interface": "Guest"},
                {".id": "*A2", "address": "198.51.100.1/24", "interface": "Guest"},
                {".id": "*A3", "address": "10.0.0.1/24", "interface": "ether1"},
            ]
        )
        api.delete_ip_address = AsyncMock(return_value={})
        api.delete_vlan_interface = AsyncMock(return_value={})
        result = await (
            adapter.delete_vlan_interface(vlan_id=30)
            if by == "tag"
            else adapter.delete_vlan_interface(iface_id="*7")
        )
        assert result.success, result.error
        assert result.data["addresses_deleted"] == 2
        assert [c.args[0] for c in api.delete_ip_address.await_args_list] == ["*A1", "*A2"]
        api.delete_vlan_interface.assert_awaited_once_with("*7", force=False)


async def test_a_dhcp_scope_whose_every_delete_was_refused_is_a_plain_failure() -> None:
    """Nothing went, so nothing is unsettled: not PARTIAL_DELETE, which the staging
    chokepoint keeps for reconciliation."""
    adapter, api = _make_adapter_with_mock_api()
    api.get_dhcp_servers = AsyncMock(
        return_value=[{**_ETHER1_SCOPE}]
    )
    api.delete_dhcp_server = AsyncMock(side_effect=MikroTikAPIError("busy"))
    api.get_ip_pools = AsyncMock(return_value=[{".id": "*P1", "name": "FreeSdn_ether1_pool"}])
    api.delete_ip_pool = AsyncMock(side_effect=MikroTikAPIError("busy"))
    api.get_dhcp_networks = AsyncMock(
        return_value=[{".id": "*N1", "comment": "FreeSdn managed – ether1"}]
    )
    api.delete_dhcp_network = AsyncMock(side_effect=MikroTikAPIError("busy"))

    result = await adapter.delete_dhcp_scope("ether1")

    assert not result.success
    assert result.error_code == "DELETE_FAILED"
    assert result.error.startswith("DHCP scope on ether1 not removed; still there:")


async def test_a_dhcp_scope_delete_whose_answer_was_lost_stays_partial() -> None:
    import httpx

    adapter, api = _make_adapter_with_mock_api()
    api.get_dhcp_servers = AsyncMock(return_value=[])
    api.get_ip_pools = AsyncMock(return_value=[])
    api.get_dhcp_networks = AsyncMock(
        return_value=[{".id": "*N1", "comment": "FreeSdn managed – ether1"}]
    )
    api.delete_dhcp_network = AsyncMock(side_effect=httpx.ReadTimeout("no answer"))

    result = await adapter.delete_dhcp_scope("ether1")

    assert result.error_code == "PARTIAL_DELETE"


async def test_a_dhcp_scope_lookup_failing_after_a_delete_is_partial() -> None:
    """The server went, then the pool lookup failed: not a plain failure."""
    adapter, api = _make_adapter_with_mock_api()
    api.get_dhcp_servers = AsyncMock(
        return_value=[{**_ETHER1_SCOPE}]
    )
    api.delete_dhcp_server = AsyncMock(return_value={})
    api.get_ip_pools = AsyncMock(side_effect=MikroTikAPIError("busy"))

    result = await adapter.delete_dhcp_scope("ether1")

    assert result.error_code == "PARTIAL_DELETE"
    assert result.error.startswith("DHCP scope on ether1 only partly removed")


def _routeros_interface(row: dict[str, Any] | None) -> tuple[Any, Any]:
    adapter, api = _make_adapter_with_mock_api()
    api.get_vlan_interfaces = AsyncMock(return_value=[row] if row else [])
    api.get_ip_addresses = AsyncMock(
        return_value=[{".id": "*A1", "address": "10.40.0.1/24", "interface": "vlan40"}]
    )
    api.delete_ip_address = AsyncMock(return_value={})
    api.delete_vlan_interface = AsyncMock(return_value={})
    return adapter, api


MADE = {".id": "*B", "name": "vlan40", "vlan-id": "40", "interface": "ether1"}


@pytest.mark.parametrize(
    "now",
    [
        pytest.param({**MADE, "vlan-id": "41"}, id="another tag"),
        pytest.param({**MADE, "interface": "ether2"}, id="another parent"),
        # read with int() these were VLAN 40 (and True VLAN 1).
        pytest.param({**MADE, "vlan-id": 40.5}, id="tag not whole"),
        pytest.param({**MADE, "vlan-id": "40.5"}, id="tag text not whole"),
        pytest.param({**MADE, "vlan-id": True}, id="tag not a number"),
        pytest.param({k: v for k, v in MADE.items() if k != "vlan-id"}, id="no tag"),
    ],
)
async def test_an_interface_undo_by_id_leaves_one_that_changed(now) -> None:
    """the undo of the L3 interface a create made went by its
    tag and removed a replacement, addresses and all. By its id it removes that one
    only while it still has the tag and parent it was made with."""
    adapter, api = _routeros_interface(now)

    result = await adapter.delete_vlan_interface(vlan_id=40, iface_id="*B", parent="ether1")

    assert not result.success and result.error_code == "VLAN_INTERFACE_CHANGED"
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


@pytest.mark.parametrize("made_with", ["40.5", 40.5, True, 0, ""], ids=repr)
async def test_an_interface_undo_by_id_needs_a_tag_it_can_read(made_with) -> None:
    """an expected tag that is not a tag skipped the
    comparison, and the interface went whatever its tag now."""
    adapter, api = _routeros_interface({**MADE, "vlan-id": "41"})

    result = await adapter.delete_vlan_interface(vlan_id=made_with, iface_id="*B", parent="ether1")

    assert not result.success and result.error_code == "INVALID_VLAN_ID"
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


async def test_an_interface_undo_by_id_after_it_went_leaves_a_replacement() -> None:
    """The interface it made is gone; another interface carries the tag (a
    replacement, under another id): nothing is removed."""
    adapter, api = _routeros_interface({**MADE, ".id": "*C"})

    result = await adapter.delete_vlan_interface(vlan_id=40, iface_id="*B", parent="ether1")

    assert result.success and result.data["already_absent"] is True
    api.delete_ip_address.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


async def test_an_interface_somebody_serves_dhcp_on_has_to_stay() -> None:
    """Review of 12-29: the undo said that a DHCP server made by hand "was left", and then
    took the VLAN interface it serves. FreeSDN's own server is no reason to stop. The undo
    asks before its first write (test_gateway_distribution_groups)."""
    adapter, api = _routeros_interface(MADE)
    server = {".id": "*S", "name": "office", "interface": "vlan40"}
    api.get_dhcp_servers = AsyncMock(return_value=[server])

    undo = {"vlan_id": 40, "iface_id": "*B", "parent": "ether1"}
    said = await adapter.vlan_removal_problem(**undo)
    assert said and "the DHCP server office on VLAN interface vlan40 is not FreeSDN's" in said
    assert "then retry this removal" in said

    for other in ({**server, "name": "FreeSdn_vlan40"}, {**server, "interface": "ether3"}):
        api.get_dhcp_servers.return_value = [other]
        assert await adapter.vlan_removal_problem(**undo) is None
    api.get_dhcp_servers.return_value = [server]
    assert await adapter.vlan_removal_problem(vlan_id=40, iface_id="*C") is None  # gone
    # A bridge VLAN entry is not what a DHCP server runs on.
    assert await adapter.vlan_removal_problem(vlan_id=40, entry_id="*1", bridge="b") is None


async def test_an_interface_undo_by_id_removes_the_one_it_made() -> None:
    adapter, api = _routeros_interface(MADE)

    result = await adapter.delete_vlan_interface(vlan_id=40, iface_id="*B", parent="ether1")

    assert result.success, result.error
    api.delete_ip_address.assert_awaited_once()
    api.delete_vlan_interface.assert_awaited_once_with("*B", force=False)


async def test_a_vlan_interface_create_names_its_id_and_parent() -> None:
    adapter, api = _make_adapter_with_mock_api()
    api.get_vlan_interfaces = AsyncMock(return_value=[])
    api.add_vlan_interface = AsyncMock(return_value={".id": "*B"})

    made = await adapter.create_vlan_interface(40, parent_if="ether1")

    assert made.success, made.error
    assert (made.data["interface_id"], made.data["parent"]) == ("*B", "ether1")
    # And says what it made, a brain's interface as a limb's: the distribution keeps its
    # id and parent for the undo by them.
    assert made.data["made"] == "vlan_interface"


# ── gate 10, ──────────────────────────────────────


async def test_a_dhcp_server_listed_with_another_s_id_is_not_removed() -> None:
    """two servers listed with ``*1`` (vlan40 and
    ether1): the lookup by interface skipped the id check, and the removal by ``*1``
    could take ether1's. Nothing is removed."""
    from app.adapters.mikrotik.adapter import MikroTikAdapter

    adapter, api = _make_adapter_with_mock_api()
    api.get_dhcp_servers = AsyncMock(
        return_value=[
            {".id": "*1", "interface": "ether1", "address-pool": "p1"},
            {".id": "*1", "interface": "ether2", "address-pool": "p2"},
        ]
    )
    api.delete_dhcp_server = AsyncMock(return_value={})
    api.get_ip_pools = AsyncMock(return_value=[])
    api.get_dhcp_networks = AsyncMock(return_value=[])

    result = await adapter.delete_dhcp_scope("ether1")

    assert not result.success
    api.delete_dhcp_server.assert_not_awaited()
    with pytest.raises(Exception, match="one id twice"):
        await MikroTikAdapter._find_dhcp_server_for_interface(adapter, "ether1")


def _vlan_box(addresses: list[str]) -> tuple[Any, MagicMock]:
    adapter, api = _make_adapter_with_mock_api()
    api.get_vlan_interfaces = AsyncMock(
        return_value=[{".id": "*V", "name": "vlan40", "vlan-id": "40", "interface": "bridge1"}]
    )
    adapter._addresses_on = AsyncMock(return_value=addresses)  # type: ignore[method-assign]
    return adapter, api


@pytest.mark.parametrize(
    ("addresses", "refusing", "unknown"),
    [
        pytest.param([], "interface", False, id="no address, the interface refused"),
        pytest.param(["*A1"], "address", False, id="the first address refused"),
        pytest.param(["*A1", "*A2"], "second address", True, id="one address gone"),
        pytest.param(["*A1"], "interface", True, id="its address gone, interface refused"),
    ],
)
async def test_a_first_routeros_delete_refused_is_a_refusal(addresses, refusing, unknown) -> None:
    """``touched`` was set before the first delete,
    so a plain refusal of it (nothing gone) read as an unknown outcome. Unknown only
    once a delete went through."""
    from app.adapters.base import OUTCOME_UNKNOWN
    from app.adapters.mikrotik.client import MikroTikAPIError

    adapter, api = _vlan_box(addresses)
    refusal = MikroTikAPIError("RouterOS refused: no such item", error_code=400)
    if refusing == "interface":
        api.delete_ip_address = AsyncMock(return_value=[])
        api.delete_vlan_interface = AsyncMock(side_effect=refusal)
    elif refusing == "address":
        api.delete_ip_address = AsyncMock(side_effect=refusal)
        api.delete_vlan_interface = AsyncMock(return_value=[])
    else:
        api.delete_ip_address = AsyncMock(side_effect=[[], refusal])
        api.delete_vlan_interface = AsyncMock(return_value=[])

    result = await adapter.delete_vlan_interface(vlan_id=40)

    assert not result.success
    assert (result.error_code == OUTCOME_UNKNOWN) is unknown, result.error


async def test_a_routeros_id_with_space_around_it_deletes_nothing() -> None:
    """an id recorded as ``*B `` named no row of the
    listing, and the undo answered "already absent" while the interface stayed."""
    adapter, api = _vlan_box([])
    api.delete_vlan_interface = AsyncMock(return_value=[])
    api.delete_bridge_vlan = AsyncMock(return_value=[])

    result = await adapter.delete_vlan_interface(iface_id="*V ", vlan_id=40, parent="bridge1")

    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    api.delete_vlan_interface.assert_not_awaited()


async def test_a_routeros_bridge_entry_id_with_space_around_it_deletes_nothing() -> None:
    """the undo of a bridge VLAN entry named ``*B ``
    (as an add once answered) deletes nothing: the id names no row as written."""
    adapter, api = _vlan_box([])
    api.get_bridge_vlans = AsyncMock(
        return_value=[{".id": "*B", "bridge": "bridge1", "vlan-ids": "40"}]
    )
    api.delete_bridge_vlan = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])

    result = await adapter.delete_vlan(40, bridge_only=True, bridge="bridge1", entry_id="*B ")

    assert not result.success and result.error_code == "INVALID_IDENTIFIER"
    api.delete_bridge_vlan.assert_not_awaited()
    api.delete_vlan_interface.assert_not_awaited()


@pytest.mark.parametrize(
    ("listed", "found"),
    [("10.40.0.0/24", True), ("10.40.0.7/24", True), ("10.40.1.0/24", False)],
)
async def test_a_dhcp_network_is_found_as_the_add_reads_it(listed, found) -> None:
    """a subnet given as 10.40.0.7/24 is the network
    RouterOS lists as 10.40.0.0/24; read as no network, a reapply added a second."""
    adapter, api = _make_adapter_with_mock_api()
    api.get_dhcp_networks = AsyncMock(return_value=[{".id": "*3", "address": listed}])

    row = await adapter._find_dhcp_network_for_subnet("10.40.0.7/24")

    assert (row is not None) is found


async def test_an_interface_undo_finds_its_id_in_either_case() -> None:
    """an add answered ``ret: *1b`` and listed as
    ``*1B``: the undo read it as gone and left the interface. Found either way, it is
    deleted by the id as listed."""
    adapter, api = _routeros_interface({**MADE, ".id": "*1B"})

    result = await adapter.delete_vlan_interface(vlan_id=40, iface_id="*1b", parent="ether1")

    assert result.success, result.error
    assert not result.data.get("already_absent")
    api.delete_vlan_interface.assert_awaited_once()
    assert api.delete_vlan_interface.await_args.args[0] == "*1B"


async def test_a_bridge_entry_undo_finds_its_id_in_either_case() -> None:
    adapter, api = _vlan_box([])
    api.get_bridge_vlans = AsyncMock(
        return_value=[{".id": "*B", "bridge": "bridge1", "vlan-ids": "40"}]
    )
    api.delete_bridge_vlan = AsyncMock(return_value=[])
    api.delete_vlan_interface = AsyncMock(return_value=[])

    result = await adapter.delete_vlan(40, bridge_only=True, bridge="bridge1", entry_id="*b")

    assert result.success, result.error
    assert not (result.data or {}).get("already_absent")
    api.delete_bridge_vlan.assert_awaited_once()
    assert api.delete_bridge_vlan.await_args.args[0] == "*B"


def test_a_listing_naming_one_id_in_two_spellings_is_refused() -> None:
    """``*1a`` and ``*1A`` are one row to RouterOS."""
    from app.adapters.mikrotik.adapter import _rows
    from app.adapters.mikrotik.client import MikroTikAPIError

    rows = [{".id": "*1a", "interface": "vlan40"}, {".id": "*1A", "interface": "ether1"}]
    with pytest.raises(MikroTikAPIError):
        _rows(rows, "DHCP server", "interface", need_id=True)
