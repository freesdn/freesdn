"""
A port-forward edit keeps the gateway's logging setting.

From review rounds 3 to 5 on the 26.12.0 candidates, re-checked on main
(2026-12-10): the gateway page's edit dialog has no logging field, the API's
``PortForwardRequest`` defaults ``log`` to false, and the OPNsense body always
sent it, so editing any port forward switched its logging off on the box. An
edit that leaves ``log`` out now leaves it alone; a new port forward still
starts with logging off unless asked.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from app.modules.firewall import gateway_api
from app.modules.firewall.gateway_bodies import vendor_body
from app.modules.firewall.schemas import PortForwardRequest

EDIT = {
    "interface": "wan",
    "protocol": "tcp",
    "destination_port": "8443",
    "target_ip": "192.0.2.50",
    "target_port": "443",
    "description": "web",
}


class _Svc:
    def __init__(self) -> None:
        self.payloads: list[dict[str, Any]] = []

    async def update_live_port_forward(self, _gw, _org, _vendor_id, payload, *, opened=None):
        self.payloads.append(payload)
        return {"success": True}

    async def create_live_port_forward(self, _gw, _org, payload):
        self.payloads.append(payload)
        return {"success": True}


async def _update(body: dict[str, Any]) -> dict[str, Any]:
    svc = _Svc()
    await gateway_api.update_port_forward(
        uuid4(),
        "pf-1",
        PortForwardRequest.model_validate(body),
        SimpleNamespace(organization_id=uuid4()),
        svc,
    )
    return svc.payloads[0]


async def test_an_edit_without_logging_leaves_it_out():
    payload = await _update(EDIT)

    assert "log" not in payload
    assert "log" not in vendor_body("opnsense", "port_forward", payload)


async def test_an_edit_that_names_logging_still_sets_it():
    on = await _update({**EDIT, "log": True})
    off = await _update({**EDIT, "log": False})

    assert vendor_body("opnsense", "port_forward", on)["log"] == "1"
    assert vendor_body("opnsense", "port_forward", off)["log"] == "0"


async def test_a_new_port_forward_starts_with_logging_off():
    svc = _Svc()
    await gateway_api.create_port_forward(
        uuid4(),
        PortForwardRequest.model_validate(EDIT),
        SimpleNamespace(organization_id=uuid4()),
        svc,
    )

    assert vendor_body("opnsense", "port_forward", svc.payloads[0])["log"] == "0"
