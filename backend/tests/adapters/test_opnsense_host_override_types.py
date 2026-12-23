# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An OPNsense host override keeps its record type (E531).

Unbound's host overrides on OPNsense are A, AAAA, MX or TXT records (``rr``). FreeSDN listed
all of them as A, and saving an edit sent A or AAAA with the address its form asks for: an
MX or TXT record became an address record. Synthetic HTTP transport; no device.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.modules.firewall.gateway_bodies import vendor_body

UUID = "0e9d8c7b-6a5f-4e3d-9c2b-1a0f9e8d7c6b"
SETTINGS = "/api/unbound/settings"


def _options(selected: str) -> dict[str, Any]:
    """``rr`` as OPNsense's getter answers it: every choice, the chosen one marked."""
    return {
        name: {"value": f"{name} record", "selected": int(name == selected)}
        for name in ("A", "AAAA", "MX", "TXT")
    }


class _Box:
    def __init__(self, record: str, rows: list[dict[str, Any]] | None = None) -> None:
        self.record, self.rows = record, rows or []
        self.writes: list[tuple[str, Any]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == f"{SETTINGS}/searchHostOverride":
            return httpx.Response(200, json={"rows": self.rows, "total": len(self.rows)})
        if path == f"{SETTINGS}/getHostOverride/{UUID}":
            return httpx.Response(200, json={"host": {"rr": _options(self.record)}})
        self.writes.append((path, json.loads(request.content or b"{}")))
        answer = {"result": "saved"} if "/set" in path else {"status": "ok"}
        return httpx.Response(200, json=answer)


def _adapter(box: _Box, monkeypatch: pytest.MonkeyPatch) -> OPNsenseAdapter:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)
    adapter = OPNsenseAdapter(host="192.0.2.1", username="k", password="s", direct_write_force=True)
    adapter._api._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(box)
    )
    return adapter


async def test_a_host_override_is_listed_with_its_own_type(monkeypatch) -> None:
    named = {"hostname": "mail", "domain": "lab.example", "enabled": "1"}
    rows = [
        {**named, "uuid": "1", "rr": "A", "server": "192.0.2.5"},
        {**named, "uuid": "2", "rr": "AAAA (IPv6 address)", "server": "2001:db8::5"},
        {**named, "uuid": "3", "rr": "MX", "mxprio": "10", "mx": "mx.lab.example"},
        {**named, "uuid": "4", "rr": "TXT", "txtdata": "v=spf1 -all"},
        {**named, "uuid": "5", "server": "192.0.2.6"},  # an OPNsense without the field
    ]
    result = await _adapter(_Box("A", rows), monkeypatch).get_dns_overrides()
    listed = [(o["record_type"], o["mx_priority"]) for o in result.data["overrides"]]
    assert listed == [("A", None), ("AAAA", None), ("MX", 10), ("TXT", None), ("A", None)]


def _form(address: str) -> dict[str, Any]:
    """What the gateway page's edit sends for a host override."""
    page = {"hostname": "mail", "domain": "lab.example", "server": address}
    return vendor_body("opnsense", "dns_override", page)


@pytest.mark.parametrize("record", ["MX", "TXT"])
async def test_an_edit_never_makes_an_address_record_of_another(record: str, monkeypatch) -> None:
    box = _Box(record)
    result = await _adapter(box, monkeypatch).update_dns_override(UUID, _form("192.0.2.9"))
    assert not result.success and result.error_code == "CONFLICT", result
    assert f"This host override is a {record} record" in (result.error or "")
    assert "nothing was changed" in (result.error or "")
    assert box.writes == []


@pytest.mark.parametrize("record", ["A", "AAAA"])
async def test_an_address_record_is_edited_as_before(record: str, monkeypatch) -> None:
    """An IPv6 address on an A record makes it AAAA: both hold an address."""
    box = _Box(record)
    result = await _adapter(box, monkeypatch).update_dns_override(UUID, _form("2001:db8::9"))
    assert result.success, result.error
    path, body = box.writes[0]
    assert path == f"{SETTINGS}/setHostOverride/{UUID}"
    assert (body["host"]["rr"], body["host"]["server"]) == ("AAAA", "2001:db8::9")
