# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
The switch port dialog wrote things nobody asked for, and dropped things they did.

1. SAVING ANY PORT FIELD SILENTLY DISABLED 802.1X
   ``SecurityConfig.enabled`` -- the "Port Security" master toggle the dialog
   shows -- was collected, sent on every save, and READ BY NOTHING. The block
   that builds the controller payload ran unconditionally, so:

     * ``dot1x_enabled`` was ``bool = False`` and the dialog has no 802.1X
       control at all, so every save arrived carrying the Pydantic DEFAULT and
       the else-branch pushed ``dot1x=0``. Renaming a port, or changing its
       MTU, turned off 802.1X on that switch port -- including 802.1X someone
       had configured outside FreeSDN, which FreeSDN cannot see and did not
       warn about.
     * ``macLimit`` went out whenever the field was non-null, even with the
       toggle off. The dialog only lets you EDIT it while the toggle is on, but
       it sent the value either way.

2. THE PoE TAB WROTE THE WRONG KEY, AND DROPPED TWO SETTINGS ENTIRELY
   The endpoint sent ``poeEnabled`` (flat). The PoE page's own endpoint, which
   IS validated against the maintainer's Omada fleet, sends
   ``poe: {enable: ...}``. And ``mode`` / ``power_limit`` were collected by the
   dialog, accepted by the schema, and never added to the config dict at all --
   an operator set a 15W cap, saved, saw it echoed back, and nothing reached
   the switch. Sent later, they went under names no controller reads; they are
   refused now (E460). The nested key is not one either, nor are those of the
   MAC limit and the violation action: the endpoint hands the adapter its own
   words now, and refuses the last two (E571).

3. TWO CONTROLS HAD NO CONTROLLER MAPPING AT ALL
   PoE ``priority`` and the port dialog's ``voice_vlan`` / ``guest_vlan`` were
   accepted, echoed back and never sent anywhere. Removed rather than left
   there lying -- no validated write mapping exists for either. Port PROFILES
   keep their own voice_vlan on a different path.

4. THE DISCOVERY PAGE'S AGENT SCAN NEVER REACHED THE AGENT
   ``POST /discovery/agent-scan`` INSERTed an AgentTask row at PENDING,
   returned "Scan task dispatched", published
   ``discovery.agent_scan_started``, and stopped. The only consumer of a
   PENDING AgentTask row is ``GET /agents/{id}/tasks/pending``, documented as
   "called by the agent process to poll for work" -- and the shipped agent
   never calls it. It wires ``ws_client.on_command`` straight to its
   TaskExecutor and takes work exclusively over the socket. There is no poller.

   So the row sat at PENDING forever while the Discovery page showed its "scan
   started" toast and polled a status that never moved.
   ``POST /agents/{id}/scan`` next door has always done this correctly; this
   endpoint was written against a polling model that was never built.
"""

from __future__ import annotations

import inspect
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from app.adapters.base import AdapterResult
from app.adapters.omada.adapter import OmadaAdapter
from app.adapters.unifi.adapter import UniFiAdapter
from app.api.v1.endpoints import switches as sw
from app.models.devices import DevicePort


def _code(obj) -> str:
    """Source with comments stripped -- the fixes quote the old code in comments."""
    src = inspect.getsource(obj)
    return "\n".join(line for line in src.splitlines() if not line.strip().startswith("#"))


_ADAPTER = OmadaAdapter(host="192.0.2.30", username="u", password="p")


def _change(**asked) -> dict:
    """What the endpoint hands the adapter for a request (it runs whole, with its VLANs,
    in test_switch_writes_are_honest.py)."""
    port = DevicePort(
        id=uuid4(), port_number=1, is_enabled=True, is_poe_enabled=False, port_metadata={}
    )
    asked.setdefault("security_config", sw.SecurityConfig(enabled=False))
    data = sw.PortUpdateIn(**asked)
    return sw._port_change(port, data) | sw._port_limits(_ADAPTER, data)


# ── 1. port security ─────────────────────────────────────────────


def test_an_unrelated_save_does_not_touch_dot1x() -> None:
    """
    The regression. The dialog has no 802.1X control, so ``dot1x_enabled``
    always arrived as the schema default and the endpoint pushed dot1x=0 --
    turning off 802.1X because someone renamed a port.
    """
    assert _change(poe_config=sw.PoeConfig(enabled=True)) == {"poe_enabled": True}


def test_mac_limit_is_not_applied_while_security_is_off() -> None:
    """
    The dialog hides the field when the toggle is off but kept sending its
    value, and the endpoint applied it regardless.
    """
    assert _change(security_config=sw.SecurityConfig(enabled=False, mac_limit=3)) == {}


def test_802_1x_is_only_touched_when_the_caller_says_something() -> None:
    """
    None means "the caller said nothing about 802.1X", which is what the dialog
    actually means. False is an explicit disable and still goes through.
    """
    assert _change(security_config=sw.SecurityConfig(enabled=True, dot1x_enabled=None)) == {}
    off = _change(security_config=sw.SecurityConfig(enabled=True, dot1x_enabled=False))
    assert off == {"dot1x": 1}  # Omada's "force authorized": open, without a login


def test_dot1x_enabled_is_optional_in_the_schema() -> None:
    """``bool = False`` is what made every save carry an implicit disable."""
    assert sw.SecurityConfig().dot1x_enabled is None


def test_turning_the_toggle_off_writes_nothing() -> None:
    """
    FreeSDN cannot see 802.1X or a MAC limit someone set on the switch directly,
    so it must not "undo" what it never did -- guessing here is how the original
    bug started. It has never set a MAC limit itself (E571).
    """
    off = sw.SecurityConfig(enabled=False, dot1x_enabled=False, mac_limit=3)
    assert _change(security_config=off) == {}


# ── 2. the PoE settings ──────────────────────────────────────────


@pytest.mark.parametrize("asked", [{"mode": "manual"}, {"power_limit": 15.0}])
def test_a_poe_mode_or_power_limit_is_refused(asked: dict) -> None:
    """E460: no controller takes the names they were sent under, and they were shown as
    saved."""
    with pytest.raises(HTTPException) as refused:
        _change(poe_config=sw.PoeConfig(enabled=True, **asked))
    assert refused.value.status_code == 501


def test_poe_off_is_written_for_a_port_whose_poe_is_not_known() -> None:
    """E1859: the dialog offers "Off" for it, and the answer was 200 with nothing sent. A
    whole form still has its "off" for a port without PoE, and that is no change."""
    off = sw.PoeConfig(enabled=False)
    assert _change(poe_config=off, changed_fields=["poe_config"]) == {"poe_enabled": False}
    assert _change(poe_config=off) == {}


# ── 2b. isolation and limits, in the one write of a save (E1859) ──

_ALL_OFF = {
    "broadcast_enabled": False,
    "multicast_enabled": False,
    "unknown_unicast_enabled": False,
}


@pytest.mark.parametrize(
    ("asked", "sent"),
    [
        ({"port_isolation": False}, {"port_isolation": False}),
        # Null is what a page was shown for a value that is not known: unchanged.
        ({"port_isolation": None, "rate_limit": None, "storm_control": None}, {}),
        ({"rate_limit": {}, "storm_control": {"confirm_switch_off": True}}, {}),
        (
            {
                "rate_limit": {"ingress_rate": 640, "egress_rate": None},
                "storm_control": {"broadcast_enabled": None, "broadcast_rate": None},
            },
            {"rate_limit": {"ingress_kbps": 640}},
        ),
        ({"rate_limit": {"ingress_rate": 640}}, {"rate_limit": {"ingress_kbps": 640}}),
        (
            {"rate_limit": {"bandwidth_ctrl_type": 1, "ingress_rate": 640, "egress_rate": 64}},
            {"rate_limit": {"ingress_kbps": 640, "egress_kbps": 64}},
        ),
        (
            {"rate_limit": {"bandwidth_ctrl_type": 0, "confirm_switch_off": True}},
            {"rate_limit": None},
        ),
        ({"storm_control": {**_ALL_OFF, "confirm_switch_off": True}}, {"storm_control": None}),
    ],
)
def test_isolation_and_limits_go_with_the_other_settings(asked: dict, sent: dict) -> None:
    assert _change(name="desk 7", **asked) == {"name": "desk 7", **sent}


@pytest.mark.parametrize(
    ("asked", "status"),
    [
        ({"rate_limit": {"bandwidth_ctrl_type": 0}}, 409),
        ({"storm_control": _ALL_OFF}, 409),
        ({"rate_limit": {"bandwidth_ctrl_type": 1}}, 400),
        ({"rate_limit": {"bandwidth_ctrl_type": 2, "ingress_rate": 640}}, 400),
        ({"storm_control": {**_ALL_OFF, "broadcast_enabled": True}}, 501),
        ({"storm_control": {"broadcast_enabled": False, "confirm_switch_off": True}}, 501),
    ],
)
def test_a_limit_that_is_not_clear_stops_the_whole_change(asked: dict, status: int) -> None:
    """Nothing of the request goes out: the port keeps its name too."""
    with pytest.raises(HTTPException) as refused:
        _change(name="desk 7", **asked)
    assert refused.value.status_code == status
    assert "Nothing was sent" in refused.value.detail


@pytest.mark.parametrize(
    ("asked", "config"),
    [
        (
            {"rate_limit": {"bandwidth_ctrl_type": 1, "ingress_rate": 640}},
            {"bandWidthCtrlType": 1, "bandCtrl": {"ingressRate": 640}},
        ),
        (
            {"storm_control": {**_ALL_OFF, "confirm_switch_off": True}},
            {"broadcastEnable": False, "multicastEnable": False, "unknownUnicastEnable": False},
        ),
    ],
)
async def test_the_save_and_the_route_of_one_limit_write_the_same(
    asked: dict, config: dict, monkeypatch
) -> None:
    """One conversion for both: a second one would learn a new firmware's fields alone."""
    adapter = OmadaAdapter(host="192.0.2.30", username="u", password="p")
    sent: list[dict] = []

    async def change(_mac: str, _port: int, asked: dict) -> AdapterResult:
        sent.append(asked)
        return AdapterResult.ok({})

    monkeypatch.setattr(adapter, "change_switch_port", change)
    if "rate_limit" in asked:
        await adapter.set_switch_port_bandwidth("02:00:00:00:02:00", 7, config)
    else:
        await adapter.set_switch_port_storm_control("02:00:00:00:02:00", 7, config)

    assert sent == [_change(**asked)]


def test_a_vendor_without_these_limits_says_so() -> None:
    asked = sw.PortUpdateIn(rate_limit={"ingress_rate": 640})
    with pytest.raises(HTTPException) as refused:
        sw._port_limits(UniFiAdapter(host="192.0.2.31", username="u", password="p"), asked)
    assert refused.value.status_code == 501
    assert "FreeSDN cannot write a rate limit to this controller" in refused.value.detail


def test_the_whole_form_of_an_old_page_is_still_known() -> None:
    """The new fields are in no old page, so they are no part of what tells one."""
    assert not {"port_isolation", "rate_limit", "storm_control"} & sw._WHOLE_FORM


# ── 3. the controls with no mapping ──────────────────────────────


def test_poe_priority_is_no_longer_accepted() -> None:
    """
    There is no validated controller key for per-port PoE priority. It was
    collected by the dialog and dropped. Removed rather than kept as a control
    that does nothing.
    """
    assert "priority" not in sw.PoeConfig.model_fields


@pytest.mark.parametrize("field", ["voice_vlan", "guest_vlan"])
def test_the_dead_vlan_fields_are_gone(field: str) -> None:
    assert field not in sw.VlanConfig.model_fields


def test_port_profiles_keep_their_own_voice_vlan() -> None:
    """
    A different path, deliberately untouched. Removing that too would have been
    scope creep dressed up as consistency.
    """
    assert "voice_vlan" in sw.SwitchPortProfileCreate.model_fields


def test_the_surviving_vlan_range_checks_still_hold() -> None:
    with pytest.raises(ValidationError):
        sw.VlanChangeIn(native_vlan=4095)
    assert sw.VlanChangeIn(native_vlan=4094).native_vlan == 4094


# ── 4. the agent scan that never left the database ───────────────


def test_the_agent_scan_pushes_over_the_socket() -> None:
    """
    The regression. An INSERT is not a dispatch when nothing consumes the row.
    """
    from app.api.v1.endpoints import discovery

    code = _code(discovery.start_agent_scan)
    assert "get_agent_registry" in code
    assert "send_command" in code
    assert "AgentCommandType.SCAN_NETWORK" in code


def test_it_refuses_rather_than_queueing_into_a_void() -> None:
    """
    With no live socket the honest answer is an error the operator can act on,
    not a task id that will never move off pending.
    """
    from app.api.v1.endpoints import discovery

    code = _code(discovery.start_agent_scan)
    assert "no active WebSocket connection" in code
    assert code.index("find_connection") < code.index("session.add(task)"), (
        "the row is still created before the connection is checked"
    )


def test_the_task_is_marked_running_once_it_is_on_the_wire() -> None:
    from app.api.v1.endpoints import discovery

    code = _code(discovery.start_agent_scan)
    assert "AgentTaskStatus.RUNNING" in code
    assert 'status="running"' in code, "the response still claims pending"


def test_a_dispatch_failure_marks_the_task_failed() -> None:
    """
    Leaving it at running would recreate the original symptom in a new place:
    a task the UI polls forever.
    """
    from app.api.v1.endpoints import discovery

    code = _code(discovery.start_agent_scan)
    tail = code[code.index("except Exception as exc:") :]
    assert "AgentTaskStatus.FAILED" in tail
    assert "unregister_interactive_task" in tail


def test_the_shipped_agent_really_has_no_task_poller() -> None:
    """
    The premise, and the reason an INSERT alone was never going to work. If a
    poller is ever added, this endpoint's design becomes viable again and this
    test says so.
    """
    import pathlib

    agent_src = None
    for parent in pathlib.Path(__file__).resolve().parents:
        candidate = parent / "agent" / "src" / "freesdn_agent"
        if candidate.is_dir():
            agent_src = candidate
            break
    if agent_src is None:  # pragma: no cover - agent tree is not in the flatten
        pytest.skip("agent source not present (backend-only checkout or CI mount)")

    sources = [p.read_text(encoding="utf-8", errors="ignore") for p in agent_src.rglob("*.py")]
    assert not any("tasks/pending" in s for s in sources), (
        "the agent now polls for tasks; the INSERT-only design may be viable again"
    )
    assert any("on_command" in s for s in sources), "the agent's WS command path is gone"


def test_the_sibling_scan_endpoint_was_always_right() -> None:
    """Guard the class: both scan paths must dispatch, not just the fixed one."""
    from app.api.v1.endpoints import agents

    code = _code(agents.run_interactive_scan)
    assert "send_command" in code
