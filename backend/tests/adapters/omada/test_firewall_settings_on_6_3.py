"""Omada 6.3's firewall settings behind the Gateway Firewall page (lab 6.3.0.111, 2026-12-16).

6.3 moved three of them: UPnP to ``setting/upnp`` (PUT of {enable, wanPortIds, networkIds};
on needs an adopted gateway, -33001), attack defense to ``setting/firewall/attackdefense``
(lower-case d; whole PUT only, one key alone -1001, PATCH -1600) and IDS/IPS to
``setting/ips`` (whole PATCH; with no gateway 6.3 answers success for a category change and
keeps nothing, and refuses turning it on with -1001). The ALG stayed at
``setting/transmission/alg`` but takes its five switches only whole by PUT ("Alg parameter
[x] should not be null"). The older paths answer -1600; DMZ has no 6.3 home the lab
answers."""

from __future__ import annotations

import copy
from typing import Any

import httpx
import pytest

from app.adapters.omada.exceptions import OmadaApiError, OmadaUnsettledWriteError
from tests.adapters.omada.test_lan_writes_on_6_3 import FakeLanController, _adapter
from tests.adapters.omada.test_mail_server_on_6_3 import (
    _forget_unsupported_endpoints,  # noqa: F401
)
from tests.adapters.omada.test_real_controller_semantics import SITE, _err, _ok
from tests.adapters.omada.test_snmp_syslog_on_6_3 import UNSUPPORTED, _install

SETTING = f"/sites/{SITE}/setting"
ALG = f"{SETTING}/transmission/alg"
ATTACK = f"{SETTING}/firewall/attackdefense"
UPNP = f"{SETTING}/upnp"
IPS = f"{SETTING}/ips"
OLDER = {
    "upnp": f"{SETTING}/transmission/upnp",
    "attack": f"{SETTING}/firewall/attackDefense",
    "ips": f"{SETTING}/firewall/idsIps",
}
ALG_ROW = {
    "ftp": True,
    "h323": True,
    "pptp": True,
    "sip": False,
    "ipSec": True,
    "supportSipAlgConfig": True,
    "existSipAlgConfig": False,
    "existFtpAlgConfig": False,
    "resource": 0,
}
SWITCHES = ("ftp", "h323", "pptp", "sip", "ipSec")
ATTACK_ROW = {
    "tcpConnEnable": False,
    "tcpConnLimit": 10000,
    "udpConnEnable": False,
    "udpConnLimit": 12000,
    "tcpNoflagEnable": True,
    "existTcpScanReject": True,
    "supportIcmpTimestampRequest": True,
    "featureDescription": "",
    "resource": 0,
}
UPNP_ROW = {"enable": False, "resource": 0, "supportByDsLiteAndMapE": True}
IPS_ROW = {
    "enable": False,
    "lowCategories": [2, 3, 4],
    "mediumCategories": [1, 2, 3],
    "highCategories": [1, 2, 3, 4],
    "allCategories": [{"id": 1}, {"id": 2}],
    "resource": 0,
}
IPS_KEYS = ("enable", "lowCategories", "mediumCategories", "highCategories")


class FakeFirewallController(FakeLanController):
    """A 6.3 site with no gateway, as the lab answered."""

    def __init__(self) -> None:
        super().__init__()
        self.rows: dict[str, dict[str, Any]] = {
            ALG: dict(ALG_ROW),
            ATTACK: dict(ATTACK_ROW),
            UPNP: dict(UPNP_ROW),
            IPS: copy.deepcopy(IPS_ROW),
        }
        self.keeps = True
        self.sent: list[tuple[str, str, Any]] = []
        self.reads: list[str] = []

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        self.reads.append(path)
        if path in self.rows:
            return _ok(copy.deepcopy(self.rows[path]))
        if path in OLDER.values():
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path not in self.rows and path not in OLDER.values():
            return super().write(method, path, body)
        self.sent.append((method, path, copy.deepcopy(body)))
        if path in OLDER.values():
            return _err(*UNSUPPORTED)
        if path == IPS:
            return self._ips(method, body)
        if method != "PUT":
            return _err(*UNSUPPORTED)
        row = self.rows[path]
        if path == ALG:
            for key in SWITCHES:
                if key not in body:
                    return _err(-1001, f"Alg parameter [{key}] should not be null")
            if any(not isinstance(body[key], bool) for key in SWITCHES):
                return _err(-1001, "Invalid request parameters.")
        elif path == ATTACK and set(ATTACK_ROW) - set(body):
            return _err(-1001, "must not be null\n")
        elif path == UPNP and body.get("enable"):
            if not body.get("wanPortIds") or not body.get("networkIds"):
                return _err(-1001, "Invalid request parameters.")
            return _err(-33001, "No gateways have been adopted in this site.")
        if self.keeps:
            row.update({key: value for key, value in body.items() if key in row})
        return _ok(None)

    def _ips(self, method: str, body: Any) -> httpx.Response:
        if method != "PATCH":
            return _err(*UNSUPPORTED)
        if any(key not in body for key in IPS_KEYS):
            return _err(-1001, "must not be null\n")
        if body["enable"]:
            return _err(-1001, "Invalid request parameters.")
        # Answered "Success." with no gateway; the categories stay as they were.
        return _ok(None)


class FakeOlderFirewall(FakeFirewallController):
    """A firmware without the 6.3 homes: the older paths answer."""

    def __init__(self) -> None:
        super().__init__()
        self.older_rows = {path: {"enabled": False} for path in OLDER.values()}
        del self.rows[UPNP], self.rows[ATTACK], self.rows[IPS]
        self.rows[ALG] = {"sip": True, "ipsec": True, "l2tp": True}

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        if path in self.older_rows:
            self.reads.append(path)
            return _ok(dict(self.older_rows[path]))
        if path in (UPNP, ATTACK, IPS):
            self.reads.append(path)
            return _err(*UNSUPPORTED)
        return super().route(path, params)

    def write(self, method: str, path: str, body: Any) -> httpx.Response:
        if path in self.older_rows or path == ALG:
            self.sent.append((method, path, copy.deepcopy(body)))
            return _ok(None)
        if path in (UPNP, ATTACK, IPS):
            self.sent.append((method, path, copy.deepcopy(body)))
            return _err(*UNSUPPORTED)
        return super().write(method, path, body)


@pytest.fixture()
def fake(monkeypatch: pytest.MonkeyPatch) -> FakeFirewallController:
    ctrl = FakeFirewallController()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


@pytest.fixture()
def older(monkeypatch: pytest.MonkeyPatch) -> FakeOlderFirewall:
    ctrl = FakeOlderFirewall()
    _install(monkeypatch, ctrl)  # type: ignore[arg-type]
    return ctrl


async def test_the_page_reads_where_6_3_keeps_each_setting(fake: FakeFirewallController) -> None:
    client = (await _adapter())._client

    assert await client.get_upnp_config(SITE) == UPNP_ROW
    assert await client.get_attack_defense_config(SITE) == ATTACK_ROW
    assert await client.get_ids_ips_config(SITE) == IPS_ROW
    assert await client.get_alg_config(SITE) == ALG_ROW
    assert not set(OLDER.values()) & set(fake.reads)


async def test_older_firmware_reads_its_own_paths(older: FakeOlderFirewall) -> None:
    client = (await _adapter())._client

    assert await client.get_upnp_config(SITE) == {"enabled": False}
    assert await client.get_attack_defense_config(SITE) == {"enabled": False}
    assert await client.get_ids_ips_config(SITE) == {"enabled": False}


async def test_one_alg_switch_is_sent_with_all_five(fake: FakeFirewallController) -> None:
    client = (await _adapter())._client

    await client.update_alg_config(SITE, {"sip": True, "ipsec": False})

    [(method, path, body)] = fake.sent
    assert (method, path) == ("PUT", ALG)
    assert body == {"ftp": True, "h323": True, "pptp": True, "sip": True, "ipSec": False}
    assert (fake.rows[ALG]["sip"], fake.rows[ALG]["ipSec"]) == (True, False)


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"l2tp": True}, "takes only ftp, h323, pptp, sip, ipSec; it named l2tp"),
        ({"sip": "yes"}, "true or false; sip is not"),
        ({}, "names what to change"),
        ({"ipsec": True, "ipSec": False}, "named ipSec twice"),
    ],
)
async def test_an_alg_change_6_3_would_refuse_is_not_sent(
    fake: FakeFirewallController, config: dict[str, Any], why: str
) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why) as caught:
        await client.update_alg_config(SITE, config)

    assert "Nothing was sent" in str(caught.value)
    assert fake.sent == []


async def test_an_alg_change_not_kept_is_a_failure(fake: FakeFirewallController) -> None:
    client = (await _adapter())._client
    fake.keeps = False

    with pytest.raises(OmadaApiError, match="did not keep: sip$"):
        await client.update_alg_config(SITE, {"sip": True})


async def test_an_attack_defense_change_is_sent_whole(fake: FakeFirewallController) -> None:
    client = (await _adapter())._client

    await client.update_attack_defense_config(SITE, {"tcpConnLimit": 10001})

    [(method, path, body)] = fake.sent
    assert (method, path) == ("PUT", ATTACK)
    assert body == ATTACK_ROW | {"tcpConnLimit": 10001}
    assert fake.rows[ATTACK]["tcpConnLimit"] == 10001


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"synFlood": True}, "has no synFlood"),
        ({"existTcpScanReject": False}, "has no existTcpScanReject"),
        ({"resource": 1}, "has no resource"),
        ({"tcpConnLimit": "10001"}, "tcpConnLimit takes int"),
        ({"tcpConnEnable": 1}, "tcpConnEnable takes bool"),
    ],
)
async def test_an_attack_defense_change_6_3_cannot_take_is_not_sent(
    fake: FakeFirewallController, config: dict[str, Any], why: str
) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.update_attack_defense_config(SITE, config)

    assert fake.sent == []


async def test_upnp_off_is_put_at_its_6_3_home(fake: FakeFirewallController) -> None:
    client = (await _adapter())._client

    await client.update_upnp_config(SITE, {"enabled": False})

    assert fake.sent == [("PUT", UPNP, {"enable": False})]


async def test_upnp_on_names_its_ports_and_networks(fake: FakeFirewallController) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="names its wanPortIds and networkIds"):
        await client.update_upnp_config(SITE, {"enable": True})
    assert fake.sent == []

    with pytest.raises(OmadaApiError, match="No gateways") as caught:
        await client.update_upnp_config(
            SITE, {"enable": True, "wanPortIds": ["wan-1"], "networkIds": ["lan-1"]}
        )
    # A refusal: nothing was made, so nothing to reconcile.
    assert not isinstance(caught.value, OmadaUnsettledWriteError)


async def test_an_ids_ips_change_6_3_did_not_keep_is_a_failure(
    fake: FakeFirewallController,
) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="did not keep: lowCategories$"):
        await client.update_ids_ips_config(SITE, {"lowCategories": [2, 3]})

    [(method, path, body)] = fake.sent
    assert (method, path) == ("PATCH", IPS)
    assert body == {k: IPS_ROW[k] for k in IPS_KEYS} | {"lowCategories": [2, 3]}


@pytest.mark.parametrize(
    ("config", "why"),
    [
        ({"mode": "detect"}, "takes only enable, lowCategories"),
        ({"enable": "on"}, "true or false"),
        ({"lowCategories": ["2"]}, "list of category numbers"),
    ],
)
async def test_an_ids_ips_change_6_3_cannot_take_is_not_sent(
    fake: FakeFirewallController, config: dict[str, Any], why: str
) -> None:
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match=why):
        await client.update_ids_ips_config(SITE, config)

    assert fake.sent == []


async def test_a_change_is_merged_onto_what_the_controller_holds_now(
    fake: FakeFirewallController,
) -> None:
    """A read the page made a moment ago is no base for a whole write: a category list
    changed since then is sent as the controller holds it, and the next read is fresh."""
    client = (await _adapter())._client
    await client.get_ids_ips_config(SITE)
    await client.get_upnp_config(SITE)
    fake.rows[IPS]["mediumCategories"] = [9]
    fake.rows[UPNP]["enable"] = True

    await client.update_ids_ips_config(SITE, {"enable": False})
    await client.update_upnp_config(SITE, {"enable": False})

    assert fake.sent[0][2]["mediumCategories"] == [9]
    assert fake.sent[1] == ("PUT", UPNP, {"enable": False})
    fake.rows[UPNP]["enable"] = True
    assert (await client.get_upnp_config(SITE))["enable"] is True


@pytest.mark.parametrize("answer", ["refused", "HTTP 404"])
@pytest.mark.parametrize("home", [UPNP, ATTACK, IPS])
async def test_only_minus_1600_sends_a_write_to_the_older_path(
    fake: FakeFirewallController, monkeypatch: pytest.MonkeyPatch, home: str, answer: str
) -> None:
    """Only -1600 says a setting lives at the older path. A refusal or an HTTP 404 at
    the 6.3 home stops the write and is not remembered: the next write goes there."""
    client = (await _adapter())._client
    route = fake.route
    answered: list[str] = []

    def refuses(path: str, params: httpx.QueryParams) -> httpx.Response:
        if path == home and not answered:
            answered.append(path)
            if answer == "HTTP 404":
                return httpx.Response(404, json={"errorCode": 0})
            return _err(-1001, "Invalid request parameters.")
        return route(path, params)

    monkeypatch.setattr(fake, "route", refuses)
    update = {
        UPNP: lambda: client.update_upnp_config(SITE, {"enable": False}),
        ATTACK: lambda: client.update_attack_defense_config(SITE, {"tcpConnLimit": 2}),
        IPS: lambda: client.update_ids_ips_config(SITE, {"enable": False}),
    }[home]

    with pytest.raises(OmadaApiError):
        await update()
    assert fake.sent == []

    await update()

    assert [path for _, path, _ in fake.sent] == [home]


async def test_an_alg_switch_the_controller_reset_is_a_failure(
    fake: FakeFirewallController, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The SIP change kept, FTP reset by the same write: all five are read back."""
    client = (await _adapter())._client
    write = fake.write

    def resets(method: str, path: str, body: Any) -> httpx.Response:
        answer = write(method, path, body)
        fake.rows[ALG]["ftp"] = not fake.rows[ALG]["ftp"]
        return answer

    monkeypatch.setattr(fake, "write", resets)

    with pytest.raises(OmadaApiError, match="did not keep: ftp$"):
        await client.update_alg_config(SITE, {"sip": True})


async def test_categories_kept_in_another_order_are_kept(fake: FakeFirewallController) -> None:
    """A controller that holds a category list sorted kept it."""
    client = (await _adapter())._client
    assert fake.rows[IPS]["lowCategories"] == [2, 3, 4]

    await client.update_ids_ips_config(SITE, {"lowCategories": [4, 3, 2]})

    assert fake.sent[0][2]["lowCategories"] == [4, 3, 2]


@pytest.mark.parametrize("row", [{}, {"resource": 0}, {"sip": "on"}])
async def test_an_alg_setting_of_no_known_form_is_not_written(
    fake: FakeFirewallController, row: dict[str, Any]
) -> None:
    client = (await _adapter())._client
    fake.rows[ALG] = row

    with pytest.raises(OmadaApiError, match="neither the five switches"):
        await client.update_alg_config(SITE, {"sip": True})

    assert fake.sent == []


@pytest.mark.parametrize(
    "config", [{"networkIds": ["lan-1"]}, {"enable": False, "wanPortIds": ["wan-1"]}]
)
async def test_ports_or_networks_for_upnp_left_off_are_not_sent(
    fake: FakeFirewallController, config: dict[str, Any]
) -> None:
    """6.3 answers success and keeps no ports or networks while UPnP is off."""
    client = (await _adapter())._client

    with pytest.raises(OmadaApiError, match="UPnP left off keeps no"):
        await client.update_upnp_config(SITE, config)

    assert fake.sent == []


async def test_an_alg_row_of_switches_both_forms_share_is_not_taken_for_the_older(
    fake: FakeFirewallController,
) -> None:
    """sip and ftp alone could be part of 6.x's row; only ipsec or l2tp is the older one."""
    client = (await _adapter())._client
    fake.rows[ALG] = {"sip": False, "ftp": True}

    with pytest.raises(OmadaApiError, match="neither the five switches"):
        await client.update_alg_config(SITE, {"sip": True})

    assert fake.sent == []


async def test_an_ids_ips_read_without_a_key_stops_even_when_the_change_names_it(
    fake: FakeFirewallController,
) -> None:
    client = (await _adapter())._client
    del fake.rows[IPS]["highCategories"]

    with pytest.raises(OmadaApiError, match="holds no highCategories"):
        await client.update_ids_ips_config(SITE, {"highCategories": [1]})

    assert fake.sent == []


async def test_older_firmware_writes_keep_their_paths(older: FakeOlderFirewall) -> None:
    client = (await _adapter())._client

    await client.update_upnp_config(SITE, {"enabled": True, "wanInterface": "wan1"})
    await client.update_attack_defense_config(SITE, {"synFlood": True})
    await client.update_ids_ips_config(SITE, {"mode": "detect"})
    await client.update_alg_config(SITE, {"l2tp": False})

    assert older.sent == [
        ("PUT", OLDER["upnp"], {"enabled": True, "wanInterface": "wan1"}),
        ("PUT", OLDER["attack"], {"synFlood": True}),
        ("PUT", OLDER["ips"], {"mode": "detect"}),
        ("PUT", ALG, {"l2tp": False}),
    ]
