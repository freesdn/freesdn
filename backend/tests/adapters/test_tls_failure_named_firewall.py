# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A firewall whose certificate was not accepted is named as such (SORT E88).

The pfSense adapter's results and the gateway module's replies are given the exception,
so the fixed words come from its type; the TLS library's own words were hidden whole.
Real clients answer here, over a transport that fails as httpx does. The OPNsense
adapter's results name most failures by their type only: its client is tested through
the site alignment, which shows the text of what a device's read raised.
"""

from __future__ import annotations

import ssl
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

import app.adapters.pfsense.client as pfsense_client
from app.adapters.opnsense.client import OPNsenseClient
from app.adapters.pfsense.adapter import PfSenseAdapter
from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text
from app.modules.gateway.models import NetworkRole
from app.modules.gateway.services.reconciliation_service import ReconciliationService

SENTENCE = "The TLS certificate was not accepted (it is self-signed)."
LOGIN = "https://root:hunter2@10.0.0.5"
HOST = "192.0.2.1"


async def _not_accepted(_request: httpx.Request) -> httpx.Response:
    """Fails as httpx does: its own error, raised while the TLS library's is handled."""
    failure = ssl.SSLCertVerificationError(
        1,
        "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
        "self-signed certificate (_ssl.c:1032)",
    )
    failure.verify_code = 18
    try:
        raise failure
    except ssl.SSLError as exc:
        raise httpx.ConnectError(str(exc)) from exc


async def _quotes_a_login(_request: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError(f"could not reach {LOGIN}")


def _pfsense(respond: Any) -> PfSenseAdapter:
    adapter = PfSenseAdapter(
        host=HOST, username="owned", password="synthetic", verify_ssl=True, direct_write_force=True
    )
    adapter._api._client = httpx.AsyncClient(
        base_url=f"https://{HOST}", transport=httpx.MockTransport(respond)
    )
    return adapter


def _opnsense(respond: Any) -> OPNsenseClient:
    client = OPNsenseClient(HOST, "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url=f"https://{HOST}", transport=httpx.MockTransport(respond)
    )
    return client


def _reconciliation(monkeypatch: pytest.MonkeyPatch, adapter: Any) -> ReconciliationService:
    """The service, with the one gateway it loads from the database given."""

    async def _given(_gateway_id: Any) -> Any:
        return adapter

    async def _row(gateway_id: Any) -> Any:
        return SimpleNamespace(id=gateway_id, host=HOST, deleted_at=None, sync_enabled=True)

    service = ReconciliationService(db=None)  # type: ignore[arg-type]
    monkeypatch.setattr(service, "_get_gateway_adapter", _given)
    monkeypatch.setattr(service, "_gateway", _row, raising=False)
    return service


class _Raising:
    """A gateway's adapter whose sign-in works and whose read raises, as OPNsense's client
    does."""

    def __init__(self, respond: Any) -> None:
        self.get_vlan_devices = _opnsense(respond).get_system_status

    async def __aenter__(self) -> _Raising:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        return None


def _assigned(role: NetworkRole) -> Any:
    return SimpleNamespace(role=role, device_type="gateway", gateway_id="gw", device_id="gw")


async def test_a_pfsense_connection_test_and_a_read_name_the_certificate() -> None:
    tested = await _pfsense(_not_accepted).test_connection()
    read = await _pfsense(_not_accepted).get_firewall_rules()

    assert tested.success is False
    assert reply_text(tested.error) == f"Connection failed: {SENTENCE}"
    assert read.success is False
    assert reply_text(read.error) == SENTENCE


async def test_pfsense_writes_that_failed_name_the_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The longer texts: made in the ``except`` itself, and from a name set there."""
    monkeypatch.setattr(pfsense_client, "_is_adapter_read_only", lambda: False)

    vlan = await _pfsense(_not_accepted).create_vlan_interface(20, parent_if="igb0")
    dhcp = await _pfsense(_not_accepted).suppress_dhcp(20)
    tunnel = await _pfsense(_not_accepted).create_wireguard_server({"descr": "Office"})

    assert reply_text(vlan.error) == f"Failed to create VLAN 20: {SENTENCE}"
    assert reply_text(dhcp.error) == f"Failed to suppress DHCP for VLAN 20: {SENTENCE}"
    assert reply_text(tunnel.error) == f"pfSense did not create the WireGuard tunnel: {SENTENCE}"


async def test_an_import_from_the_brain_names_its_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    role_map = SimpleNamespace(assignments=[_assigned(NetworkRole.BRAIN)], site_id="site")

    answered = await _reconciliation(monkeypatch, _pfsense(_not_accepted)).import_from_brain(
        role_map, org_id="org"
    )
    raised = await _reconciliation(monkeypatch, _Raising(_not_accepted)).import_from_brain(
        role_map, org_id="org"
    )

    # pfSense fails at the sign-in, which comes before the read.
    assert answered.errors == [f"Error reading brain VLANs: {SENTENCE}"]
    assert raised.errors == [f"Error reading brain VLANs: {SENTENCE}"]


async def test_the_site_alignment_names_a_limbs_certificate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raising = _Raising(_not_accepted)

    (item,) = await _reconciliation(monkeypatch, raising)._check_device_alignment(
        _assigned(NetworkRole.LIMB), {}, []
    )

    assert item.status == "error"
    assert item.details == {"error": f"AdapterConnectionError: {SENTENCE}", "message": SENTENCE}


async def test_a_text_with_a_login_is_still_hidden(monkeypatch: pytest.MonkeyPatch) -> None:
    raising = _Raising(_quotes_a_login)
    (item,) = await _reconciliation(monkeypatch, raising)._check_device_alignment(
        _assigned(NetworkRole.LIMB), {}, []
    )
    tested = await _pfsense(_quotes_a_login).test_connection()

    assert item.details["message"] == REPLY_TEXT_HIDDEN
    assert "hunter2" not in repr(item.details)
    # The result keeps its text for the record; what shows it hides it.
    assert reply_text(tested.error) == REPLY_TEXT_HIDDEN
