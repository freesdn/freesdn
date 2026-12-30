# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A router that does not give its package list is not a router without packages (E259).

The adapter asks rpcd for the installed packages once. A refusal (a login whose rpcd role
lacks ``rpc-sys``, an rpcd without the module, a router error) was answered as an empty
list: every WireGuard, OpenVPN and SQM read then said "none" and every write "WireGuard
not installed", on a router that has them. FreeSDN reads the settings themselves now, and
a write says what it could not find out.
"""

from __future__ import annotations

import inspect
import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest

from app.adapters.exceptions import AdapterAuthenticationError, AdapterError
from app.adapters.openwrt.adapter import OpenWRTAdapter
from app.adapters.openwrt.client import OpenWRTAPIError, OpenWRTClient, _permission_denied
from app.modules.firewall.gateway_live_reads import aggregate_payload
from app.modules.firewall.gateway_service import GatewayService
from tests.adapters.test_openwrt_section_identity import FakeUci

WG0 = {".type": "interface", ".name": "wg0", "proto": "wireguard", "listen_port": "51820"}


def _refusal(config: str) -> AdapterAuthenticationError:
    """As the client raises rpcd's "permission denied" for a settings file (E1062)."""
    return AdapterAuthenticationError(_permission_denied("uci", "get", {"config": config}))


class Refuses(FakeUci):
    """rpcd answers ``packagelist`` with ``code`` (6: permission denied) and has no file
    for a package that is not in ``packages`` (4: not found). A file in ``denied`` is not
    in the login's ACL: rpcd refuses it (6) whether or not it is there."""

    def __init__(
        self,
        packages: dict[str, list[dict[str, Any]]],
        code: int = 6,
        denied: tuple[str, ...] = (),
    ) -> None:
        super().__init__(packages)
        self.code = code
        self.denied = denied

    async def get_package_list(self) -> dict[str, Any]:
        raise OpenWRTAPIError("refused", self.code)

    async def uci_get_all(self, config: str) -> dict[str, Any]:
        if config in self.denied:
            raise _refusal(config)
        if config not in self.packages:
            raise OpenWRTAPIError("not found", 4)
        return await super().uci_get_all(config)


def _fresh(router: Any) -> OpenWRTAdapter:
    adapter = OpenWRTAdapter(host="192.0.2.55", username="owned", password="synthetic")
    adapter._api = router
    return adapter


async def test_the_client_passes_the_refusal_on(monkeypatch: pytest.MonkeyPatch) -> None:
    """E259: it answered ``{"packages": {}}``."""
    client = OpenWRTClient("192.0.2.55", "u", "p")

    async def refused(*_a: Any, **_k: Any) -> Any:
        raise OpenWRTAPIError("permission denied", 6)

    monkeypatch.setattr(client, "call", refused)
    with pytest.raises(OpenWRTAPIError):
        await client.get_package_list()


async def test_the_reads_show_what_the_router_has() -> None:
    """E259: the WireGuard interface and the SQM queue were not listed."""
    router = Refuses(
        {
            "network": [dict(WG0)],
            "sqm": [{".type": "queue", "interface": "wan", "download": "1000", "enabled": "1"}],
        }
    )
    servers = await _fresh(router).get_wireguard_servers()
    assert servers.success and [s["name"] for s in servers.data["servers"]] == ["wg0"]
    pipes = await _fresh(router).get_shaper_pipes()
    assert pipes.success and pipes.data["count"] == 1
    status = await _fresh(router).get_vpn_status()
    assert [t["name"] for t in status.data["tunnels"]["wireguard"]] == ["wg0"]
    assert "unread" not in status.data, "no openvpn file is an answer: it has none"


async def test_a_package_without_a_settings_file_is_none() -> None:
    """ubus answers "not found" for the file of a package that is not there."""
    router = Refuses({"network": []})
    for result in (
        await _fresh(router).get_openvpn_status(),
        await _fresh(router).get_shaper_pipes(),
    ):
        assert result.success, result.error
        assert result.data["count"] == 0


async def _page(router: Any, read: str) -> dict[str, Any]:
    """What the gateway page's read answers for this router."""

    @asynccontextmanager
    async def adapter() -> AsyncIterator[Any]:
        yield SimpleNamespace(id=uuid4(), vendor="openwrt"), _fresh(router)

    async def adapter_for(*_args: Any) -> Any:
        return adapter()

    svc = GatewayService.__new__(GatewayService)
    svc._adapter_for = adapter_for  # type: ignore[method-assign]
    unwrapped = inspect.unwrap(getattr(GatewayService, read))
    return dict(await unwrapped(svc, uuid4(), uuid4()))


@pytest.mark.parametrize(
    ("read", "part"), [("get_live_openvpn", "openvpn"), ("get_live_shaper_pipes", "sqm")]
)
async def test_a_part_the_router_says_nothing_about_is_not_an_empty_table(
    read: str, part: str
) -> None:
    """E259: with neither the package list nor the file readable, an empty table says the
    router has none. The read fails, and says that the package may not be there either."""
    with pytest.raises(AdapterError) as failure:  # the API answers 502 with these words
        await _page(Refuses({"network": []}, denied=(part,)), read)
    assert f"cannot tell whether {part} is installed" in str(failure.value)
    assert "ACL" in str(failure.value)


def _client_answering(replies: dict[tuple[str, str], list[Any]]) -> OpenWRTClient:
    """The real client on a router that answers each ubus call with ``replies``."""

    def router(request: httpx.Request) -> httpx.Response:
        asked = json.loads(request.content)
        reply = replies[tuple(asked["params"][1:3])]
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": asked["id"], "result": reply})

    client = OpenWRTClient("192.0.2.55", "u", "p")
    client._client = httpx.AsyncClient(
        base_url="http://192.0.2.55", transport=httpx.MockTransport(router)
    )
    return client


SESSION = [0, {"ubus_rpc_session": "a" * 32}]


async def test_the_real_client_s_refusal_of_both_says_what_is_not_known() -> None:
    """E1062: the client raises rpcd's refusal as AdapterAuthenticationError, which was not
    caught, so the page never said that the package may not be there."""
    client = _client_answering(
        {("session", "login"): SESSION, ("rpc-sys", "packagelist"): [6], ("uci", "get"): [6]}
    )
    for config, result in (
        ("openvpn", await _fresh(client).get_openvpn_status()),
        ("sqm", await _fresh(client).get_shaper_pipes()),
    ):
        assert not result.success
        assert f"cannot tell whether {config} is installed" in (result.error or "")
        assert "ACL" in (result.error or "")


@pytest.mark.parametrize("running_for", [3.0, 900.0])
async def test_a_wrong_login_is_not_told_as_an_unknown_package(
    monkeypatch: pytest.MonkeyPatch, running_for: float
) -> None:
    """E1062: a failed login has the class of a refused file. Its own words stay, also on a
    machine that has just started, where no login yet counted as one of just now (E1295)."""
    clock = SimpleNamespace(monotonic=lambda: running_for)
    monkeypatch.setattr("app.adapters.openwrt.client.time", clock)
    client = _client_answering({("session", "login"): [0, {}]})
    result = await _fresh(client).get_openvpn_status()
    assert not result.success and "login failed" in (result.error or "")
    assert "whether openvpn is installed" not in (result.error or "")


async def test_a_part_that_is_not_there_is_an_empty_table() -> None:
    """The router says "not found" for the file: it has none."""
    assert (await _page(Refuses({"network": []}), "get_live_openvpn"))["instances"] == []
    assert (await _page(Refuses({"network": []}), "get_live_shaper_pipes"))["pipes"] == []


async def test_a_file_the_login_may_not_read_is_a_failure_when_the_package_is_there() -> None:
    """The router says it has OpenVPN: then the refusal, and what to do, is the answer."""

    class Lists(Refuses):
        async def get_package_list(self) -> dict[str, Any]:
            return {"packages": {"openvpn-openssl": "2.6"}}

    result = await _fresh(Lists({"network": []}, denied=("openvpn",))).get_openvpn_status()
    assert not result.success and "ACL" in (result.error or "")


async def test_the_sync_keeps_the_tunnels_of_a_part_it_was_refused() -> None:
    router = Refuses({"network": [dict(WG0)]}, denied=("openvpn",))
    status = await _fresh(router).get_vpn_status()
    assert status.success and status.data["unread"] == ["openvpn"]


@pytest.mark.parametrize(
    ("write", "args", "name"),
    [
        ("update_wireguard_server", ("wg0", {"listen_port": 51821}), "WireGuard"),
        ("delete_openvpn_instance", ("x",), "OpenVPN"),
        ("create_shaper_pipe", ({"interface": "wan", "bandwidth": 10},), "SQM"),
    ],
)
async def test_a_write_says_what_it_could_not_find_out(
    write: str, args: tuple[Any, ...], name: str
) -> None:
    """E259: it said "not installed", with the code the page reads as unsupported."""
    router = Refuses({"network": [dict(WG0)], "sqm": [], "openvpn": []})
    result = await getattr(_fresh(router), write)(*args)
    assert not result.success and result.error_code != "NOT_SUPPORTED"
    assert "could not read this router's package list" in (result.error or "")
    assert f"whether {name} is installed" in (result.error or "")
    assert router.commits == []


async def test_a_tunnel_kind_that_was_not_read_is_named() -> None:
    """E268: a failed read was an empty list, and the sync deleted the stored tunnels."""
    router = Refuses({"network": [dict(WG0)]})

    async def busy(config: str) -> dict[str, Any]:
        if config == "openvpn":
            raise OpenWRTAPIError("timeout", 7)
        return await FakeUci.uci_get_all(router, config)

    router.uci_get_all = busy  # type: ignore[method-assign]
    status = await _fresh(router).get_vpn_status()
    assert status.success and status.data["unread"] == ["openvpn"]
    assert len(status.data["tunnels"]["wireguard"]) == 1
    # In the live answer the kinds stand one level under "tunnels", as for the other vendors
    # (E1568: they stood under "tunnels" twice), with the part that was not read beside them.
    live = aggregate_payload(status, "vpn", vendor="openwrt")
    assert [t["name"] for t in live["tunnels"]["wireguard"]] == ["wg0"]
    assert live["tunnels"]["openvpn"] == [] and live["unread"] == ["openvpn"]


async def test_the_package_page_says_it_could_not_read(monkeypatch: pytest.MonkeyPatch) -> None:
    """E259: the list of installed packages was shown as empty."""
    client = OpenWRTClient("192.0.2.55", "u", "p")

    async def refused(*_a: Any, **_k: Any) -> Any:
        raise OpenWRTAPIError("permission denied", 6)

    monkeypatch.setattr(client, "call", refused)
    assert not (await _fresh(client).get_installed_packages()).success
