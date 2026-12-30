# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A 6.3 delete is read back; an older write is stopped only by its own -1600.

Row 120: the 6.3 deletes of rate limits, time ranges, OUI profiles, port forwards,
static and policy routes, gateway ACLs and IP, MAC and domain groups took the
controller's "Success" for the delete. 6.3 answers it for an id it does not hold
(RADIUS profiles, WireGuard rows), so each list is read again and a row still there is
a failure.

Rows 117 and 119: an older-path write was refused unsent once the older LIST read had
been remembered as not served, which an HTTP 404 to that list sets too; every later
older write on the controller was stopped until the process restarted. Only the
write's own -1600 stops it now.

Row 118: -40001..-40005 are 6.3's QoS queue profile and switch QoS rule refusals; they
were answered as "Invalid parameters" and "Resource not found".
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.omada import client as omada_client
from app.adapters.omada import constants
from app.adapters.omada.client import OmadaApiClient
from app.adapters.omada.constants import OMADA_ERROR_UNSUPPORTED_PATH
from app.adapters.omada.exceptions import (
    OmadaApiError,
    OmadaNotFoundError,
    OmadaUnsupportedEndpointError,
    OmadaValidationError,
)
from app.services.adapter_staging import outcome_is_unknown

S = "s1"

#: (method, kind, 6.3 path, older path, the row's id key)
DELETES = [
    ("delete_rate_limit_profile", "rate_limit", "profiles/rateLimits", "profiles/rateLimit", "id"),
    ("delete_time_range", "time_range", "profiles/timeranges", "profiles/timeRange", "id"),
    ("delete_oui_profile", "oui_profile", "profiles/oui-profiles", "profiles/groups/oui", "id"),
    (
        "delete_port_forward",
        "port_forward",
        "transmission/portForwardings",
        "transmission/portForwarding",
        "id",
    ),
    (
        "delete_static_route",
        "static_route",
        "transmission/staticRoutings",
        "routing/static",
        "id",
    ),
    ("delete_firewall_rule", "gateway_acl", "firewall/acls", "firewall/rules", "id"),
    (
        "delete_policy_route",
        "policy_route",
        "transmission/policyRoutings",
        "transmission/policyRouting",
        "id",
    ),
    ("delete_ip_group", "ip_group", "profiles/groups/0", "firewall/ipGroups", "groupId"),
    ("delete_mac_group", "mac_group", "profiles/groups/2", "profiles/groups/mac", "groupId"),
    (
        "delete_domain_group",
        "domain_group",
        "profiles/groups/7",
        "profiles/groups/domain",
        "groupId",
    ),
]


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setattr(omada_client, "_UNSUPPORTED_ENDPOINTS", {})
    c = OmadaApiClient.__new__(OmadaApiClient)
    c.config = SimpleNamespace(cache_ttl_config=0, is_cloud=False)  # type: ignore[assignment]
    c.base_url = "https://192.0.2.1"
    c._controller_id = "cid"
    c._controller_version = "6.3.0.111"
    c._invalidate_on_write = lambda: None  # type: ignore[method-assign]
    c.asked = []  # type: ignore[attr-defined]
    c.lists = []  # type: ignore[attr-defined]
    c.answers = {}  # type: ignore[attr-defined]

    async def _request(method: str, path: str, **_kw: Any) -> Any:
        c.asked.append((method, path))  # type: ignore[attr-defined]
        code = c.answers.get((method, path))  # type: ignore[attr-defined]
        if code is not None:
            raise OmadaUnsupportedEndpointError("refused", error_code=code)
        return {}

    async def _group_rows_now(site_id: str, kind: str) -> list[dict[str, Any]] | None:
        c.asked.append(("LIST", kind))  # type: ignore[attr-defined]
        rows = c.lists.pop(0)  # type: ignore[attr-defined]
        if isinstance(rows, Exception):
            raise rows
        return rows  # type: ignore[no-any-return]

    c._request = _request  # type: ignore[method-assign]
    c._group_rows_now = _group_rows_now  # type: ignore[method-assign]
    return c


@pytest.mark.parametrize(("method", "kind", "home", "older", "key"), DELETES)
async def test_a_6_3_delete_whose_row_is_still_listed_fails(
    client: Any, method: str, kind: str, home: str, older: str, key: str
) -> None:
    client.lists = [[{key: "r1"}, {key: "r2"}], [{key: "r1"}, {key: "r2"}]]

    with pytest.raises(OmadaApiError, match="still holds it") as raised:
        await getattr(client, method)(S, "r1")
    assert not outcome_is_unknown(raised.value)  # still listed: not made

    assert client.asked[-2:] == [("DELETE", _delete_path(home, "r1")), ("LIST", kind)]


@pytest.mark.parametrize(("method", "kind", "home", "older", "key"), DELETES)
async def test_a_6_3_delete_is_done_once_its_list_no_longer_holds_the_row(
    client: Any, method: str, kind: str, home: str, older: str, key: str
) -> None:
    client.lists = [[{key: "r1"}, {key: "r2"}], [{key: "r2"}]]

    await getattr(client, method)(S, "r1")

    assert client.asked == [
        ("LIST", kind),
        ("DELETE", _delete_path(home, "r1")),
        ("LIST", kind),
    ]


@pytest.mark.parametrize(("method", "kind", "home", "older", "key"), DELETES)
async def test_a_6_3_delete_of_a_row_that_is_not_listed_is_not_sent(
    client: Any, method: str, kind: str, home: str, older: str, key: str
) -> None:
    """E1729, lab 6.3.0.111: the delete of an unknown port forward was reported as applied."""
    client.lists = [[{key: "r2"}], [{key: "r2"}]]

    with pytest.raises(OmadaNotFoundError):
        await getattr(client, method)(S, "r1")

    assert client.asked == [("LIST", kind)]


@pytest.mark.parametrize(("method", "kind", "home", "older", "key"), DELETES[:3])
async def test_a_6_3_delete_whose_list_cannot_be_read_again_is_unknown(
    client: Any, method: str, kind: str, home: str, older: str, key: str
) -> None:
    client.lists = [[{key: "r1"}], None]

    with pytest.raises(OmadaApiError, match="could not be read again") as raised:
        await getattr(client, method)(S, "r1")
    # The delete may have been made: unknown, never failed (12-19 review).
    assert outcome_is_unknown(raised.value)


@pytest.mark.parametrize(("method", "kind", "home", "older", "key"), DELETES[:3])
async def test_a_6_3_delete_whose_list_read_fails_is_unknown(
    client: Any, method: str, kind: str, home: str, older: str, key: str
) -> None:
    """A read-back that raises (a list answered without its rows) says nothing of the
    delete either; it was a failed change (12-19 review)."""
    client.lists = [[{key: "r1"}], OmadaApiError("answered the list without its rows")]

    with pytest.raises(OmadaApiError, match="without its rows") as raised:
        await getattr(client, method)(S, "r1")
    assert outcome_is_unknown(raised.value)


@pytest.mark.parametrize(("method", "kind", "home", "older", "key"), DELETES)
async def test_an_older_firmware_delete_goes_to_the_older_path_unread(
    client: Any, method: str, kind: str, home: str, older: str, key: str
) -> None:
    """No 6.3 list there to read back: the older delete stands as it did."""
    client.lists = [None]

    await getattr(client, method)(S, "r1")

    assert client.asked == [("LIST", kind), ("DELETE", f"/sites/{S}/setting/{older}/r1")]


def _delete_path(home: str, row_id: str) -> str:
    return f"/sites/{S}/setting/{home}/{row_id}"


# ---- rows 117 and 119 -----------------------------------------------------------------


async def test_an_older_list_answered_404_does_not_stop_the_older_write(client: Any) -> None:
    client._mark_endpoint_unsupported(
        "profile_rate_limit_older", OmadaUnsupportedEndpointError("HTTP 404", error_code=404)
    )
    path = f"/sites/{S}/setting/profiles/rateLimit"

    await client._write_older_form("profile_rate_limit_older", "POST", path, {}, "rate limits")

    assert client.asked == [("POST", path)]


async def test_an_older_list_answered_1600_does_not_stop_the_older_write_either(
    client: Any,
) -> None:
    """The write asks once itself; its own -1600 is what is remembered."""
    client._mark_endpoint_unsupported(
        "profile_rate_limit_older",
        OmadaUnsupportedEndpointError("unsupported", error_code=OMADA_ERROR_UNSUPPORTED_PATH),
    )
    path = f"/sites/{S}/setting/profiles/rateLimit"
    client.answers[("POST", path)] = OMADA_ERROR_UNSUPPORTED_PATH

    with pytest.raises(OmadaUnsupportedEndpointError):
        await client._write_older_form("profile_rate_limit_older", "POST", path, {}, "rate limits")
    with pytest.raises(OmadaUnsupportedEndpointError, match="serves no known endpoint"):
        await client._write_older_form("profile_rate_limit_older", "POST", path, {}, "rate limits")

    assert client.asked == [("POST", path)]


async def test_an_older_write_answered_404_is_asked_again_next_time(client: Any) -> None:
    """An HTTP 404 to a write can name a stale object: it is not remembered."""
    path = f"/sites/{S}/setting/profiles/rateLimit/r1"
    client.answers[("PATCH", path)] = 404

    for _ in range(2):
        with pytest.raises(OmadaUnsupportedEndpointError):
            await client._write_older_form(
                "profile_rate_limit_older", "PATCH", path, {}, "rate limits"
            )

    assert client.asked == [("PATCH", path), ("PATCH", path)]


async def test_an_older_group_list_answered_404_does_not_stop_the_older_group_delete(
    client: Any,
) -> None:
    client._mark_endpoint_unsupported(
        "profile_ip_group_older", OmadaUnsupportedEndpointError("HTTP 404", error_code=404)
    )
    client.lists = [None]

    await client.delete_ip_group(S, "g1")

    assert client.asked[-1] == ("DELETE", f"/sites/{S}/setting/firewall/ipGroups/g1")


# ---- row 118 ---------------------------------------------------------------------------


def test_the_qos_refusals_carry_their_6_3_names() -> None:
    assert constants.OMADA_ERROR_QUEUE_PROFILE_NAME_EXISTS == -40001
    assert constants.OMADA_ERROR_QUEUE_PROFILE_NOT_FOUND == -40002
    assert constants.OMADA_ERROR_QUEUE_PROFILE_NAME_NOT_FOUND == -40003
    assert constants.OMADA_ERROR_COS_SETTING_NOT_FOUND == -40004
    assert constants.OMADA_ERROR_SWITCH_QOS_RULE_NOT_FOUND == -40005
    for old in ("INVALID_PARAMS", "NOT_FOUND", "DUPLICATE", "DEVICE_BUSY", "DEVICE_OFFLINE"):
        assert not hasattr(constants, f"OMADA_ERROR_{old}")
    # Each is a refusal FreeSDN knows (a write so answered was not made).
    for code in range(-40005, -40000):
        assert code in constants.OMADA_ERROR_TO_DOMAIN


@pytest.mark.parametrize(
    ("code", "error", "msg"),
    [
        (-40001, OmadaValidationError, "Queue profile name already exists."),
        (-40002, OmadaNotFoundError, "Queue profile ID does not exist."),
        (-40005, OmadaApiError, "The switch QoS rule does not exist."),
    ],
)
async def test_a_qos_refusal_shows_the_controllers_own_words(
    code: int, error: type[Exception], msg: str
) -> None:
    from tests.adapters.omada.test_client import MockHttpResponse, _make_client

    client, http = _make_client()
    http.request.side_effect = [MockHttpResponse(200, {"errorCode": code, "msg": msg})]

    with pytest.raises(error) as raised:
        await client._request("GET", "/sites/site-1/setting/qos")

    assert str(raised.value) == msg or msg in str(raised.value)
    assert "Invalid parameters" not in str(raised.value)
    assert "Resource not found" not in str(raised.value)
