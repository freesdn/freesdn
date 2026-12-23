"""SNMPv3 users on RouterOS are ``/snmp/community`` entries.

RouterOS has no SNMPv3 user menu: a v3 user is a community whose ``security`` is
``authorized`` or ``private``. Before 27.01 the client used ``/snmp/users``, which
RouterOS 7.25 answers with 500 (seen on the lab CHR), and the service swallowed the
error, so the v3 table always read as empty and every staged write failed.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.adapters.exceptions import AdapterError, AdapterReadOnlyError
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient
from app.schemas.gateway_mikrotik import MikroTikSnmpV3User

_COMMUNITIES = [
    {".id": "*0", "name": "public", "security": "none", "addresses": "::/0"},
    {
        ".id": "*1",
        "name": "monitor",
        "security": "authorized",
        "authentication-protocol": "SHA1",
        "authentication-password": "secret-auth",
        "encryption-protocol": "DES",
        "encryption-password": "",
    },
    {
        ".id": "*2",
        "name": "noc",
        "security": "private",
        "authentication-protocol": "SHA256",
        "authentication-password": "secret-auth-2",
        "encryption-protocol": "AES",
        "encryption-password": "secret-priv",
        "addresses": "10.0.0.0/8",
        "comment": "night shift",
    },
]


@pytest.fixture(autouse=True)
def _writable() -> Any:
    with patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False):
        yield


def _client(*bodies: Any, status: int = 200) -> tuple[MikroTikClient, AsyncMock]:
    c = MikroTikClient(
        host="10.0.0.1",
        username="admin",
        password="x",
        port=80,
        use_ssl=False,
        verify_ssl=False,
        timeout=5,
    )
    responses = []
    for body in bodies or ({},):
        resp = MagicMock(status_code=status, text="ok")
        resp.json.return_value = body
        responses.append(resp)
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(side_effect=responses)
    c._client = http
    return c, http


async def test_the_users_are_the_v3_communities_without_passwords() -> None:
    """With their allowed addresses and comment: the edit dialog showed both boxes empty
    for a user that has them (E542)."""
    c, http = _client(_COMMUNITIES)
    users = await c.get_snmp_users()
    call = http.request.await_args
    assert call.args[0] == "GET"
    assert call.args[1].endswith("/rest/snmp/community")
    assert users == [
        {
            ".id": "*1",
            "name": "monitor",
            "auth-protocol": "SHA1",
            "encryption-protocol": "-",
            "addresses": None,
            "comment": None,
        },
        {
            ".id": "*2",
            "name": "noc",
            "auth-protocol": "SHA256",
            "encryption-protocol": "AES",
            "addresses": "10.0.0.0/8",
            "comment": "night shift",
        },
    ]
    sent = MikroTikSnmpV3User.model_validate(users[1]).model_dump()
    assert (sent["addresses"], sent["comment"]) == ("10.0.0.0/8", "night shift")
    assert "secret" not in repr(users)
    assert "public" not in repr(users)


async def test_a_router_error_is_raised_not_an_empty_table() -> None:
    c, _ = _client({"error": 500, "message": "Internal Server Error"}, status=500)
    with pytest.raises(MikroTikAPIError):
        await c.get_snmp_users()


async def test_add_is_an_authorized_community_without_a_privacy_password() -> None:
    c, http = _client({".id": "*3", "authentication-password": "pw-auth-1"})
    result = await c.add_snmp_user(
        {
            "name": "monitor",
            "auth-protocol": "SHA1",
            "auth-password": "pw-auth-1",
            "encryption-protocol": "AES",
            "security": "none",
        },
        force=True,
    )
    call = http.request.await_args
    assert call.args[0] == "PUT"
    assert call.args[1].endswith("/rest/snmp/community")
    assert call.kwargs["json"] == {
        "name": "monitor",
        "authentication-protocol": "SHA1",
        "authentication-password": "pw-auth-1",
        "encryption-protocol": "AES",
        "security": "authorized",
    }
    assert "pw-auth-1" not in repr(result)


async def test_add_with_a_privacy_password_is_private() -> None:
    c, http = _client({".id": "*2", "name": "noc"})  # an add answers with its row
    await c.add_snmp_user(
        {
            "name": "noc",
            "authentication-protocol": "SHA256",
            "authentication-password": "pw-auth-2",
            "encryption-protocol": "AES",
            "encryption-password": "pw-priv-2",
            "addresses": "10.0.0.0/8",
        },
        force=True,
    )
    body = http.request.await_args.kwargs["json"]
    assert body["security"] == "private"
    assert body["addresses"] == "10.0.0.0/8"


async def test_no_privacy_protocol_is_not_sent() -> None:
    c, http = _client({".id": "*3", "name": "monitor"})  # an add answers with its row
    await c.add_snmp_user(
        {"name": "monitor", "authentication-password": "pw", "encryption-protocol": "-"},
        force=True,
    )
    body = http.request.await_args.kwargs["json"]
    assert "encryption-protocol" not in body
    assert body["security"] == "authorized"


async def test_update_reads_the_row_then_sets_the_community() -> None:
    c, http = _client(_COMMUNITIES[1], [])
    await c.update_snmp_user(
        "*1", {"auth-protocol": "SHA256", "encryption-password": "pw-priv"}, force=True
    )
    read, write = http.request.await_args_list
    assert read.args[0] == "GET"
    assert read.args[1].endswith("/rest/snmp/community/*1")
    assert write.args[0] == "POST"
    assert write.args[1].endswith("/rest/snmp/community/set")
    assert write.kwargs["json"] == {
        ".id": "*1",
        "authentication-protocol": "SHA256",
        "encryption-password": "pw-priv",
        "security": "private",
    }


async def test_update_without_a_privacy_password_keeps_the_security() -> None:
    c, http = _client(_COMMUNITIES[2], [])
    await c.update_snmp_user("*2", {"comment": "noc"}, force=True)
    write = http.request.await_args_list[1]
    assert write.kwargs["json"] == {".id": "*2", "comment": "noc"}


@pytest.mark.parametrize(
    "method,args", [("update_snmp_user", ("*0", {})), ("delete_snmp_user", ("*0",))]
)
async def test_a_v1_v2c_community_is_never_edited_as_a_user(method: str, args: tuple) -> None:
    c, http = _client(_COMMUNITIES[0])
    with pytest.raises(AdapterError, match="not an SNMPv3 user") as exc:
        await getattr(c, method)(*args, force=True)
    assert http.request.await_count == 1  # the read only, no write
    assert "public" not in str(exc.value)


async def test_delete_reads_the_row_then_removes_the_community() -> None:
    c, http = _client(_COMMUNITIES[2], [])  # RouterOS acknowledges a removal with an empty list
    await c.delete_snmp_user("*2", force=True)
    write = http.request.await_args_list[1]
    assert write.args[1].endswith("/rest/snmp/community/remove")
    assert write.kwargs["json"] == {".id": "*2"}


async def test_an_unknown_user_is_the_routers_404() -> None:
    c, _ = _client({"error": 404, "message": "Not Found"}, status=404)
    with pytest.raises(MikroTikAPIError) as exc:
        await c.delete_snmp_user("*9", force=True)
    assert exc.value.status_code == 404


@patch("app.adapters.mikrotik.client._is_adapter_read_only", lambda: True)
@pytest.mark.parametrize(
    "method,args", [("update_snmp_user", ("*1", {"comment": "x"})), ("delete_snmp_user", ("*1",))]
)
async def test_read_only_refuses_before_reading_the_device(method: str, args: tuple) -> None:
    c, http = _client(_COMMUNITIES[1], {})
    with pytest.raises(AdapterReadOnlyError, match="ADAPTER_READ_ONLY"):
        await getattr(c, method)(*args, force=True)
    assert http.request.await_count == 0


def _service(client: Any) -> Any:
    from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService

    svc = GatewayMikrotikSecurityService.__new__(GatewayMikrotikSecurityService)
    svc.db = None
    svc.staging = None

    async def _resolve(*args: Any, **kwargs: Any) -> Any:
        return SimpleNamespace(id=uuid4(), controller_type="mikrotik")

    async def _get_client(*args: Any, **kwargs: Any) -> Any:
        return client

    svc._resolve_controller_or_gateway = _resolve
    svc._get_client = _get_client
    return svc


async def test_the_service_raises_a_router_error() -> None:
    client = SimpleNamespace(
        get_snmp_users=AsyncMock(side_effect=MikroTikAPIError("Internal Server Error", 500)),
        get_snmp_trap_targets=AsyncMock(side_effect=MikroTikAPIError("Not Found", 404)),
    )
    svc = _service(client)
    with pytest.raises(MikroTikAPIError):
        await svc.list_snmp_v3_users(uuid4(), uuid4())
    with pytest.raises(MikroTikAPIError):
        await svc.list_snmp_trap_targets(uuid4(), uuid4())


async def test_the_service_lists_the_users() -> None:
    client = SimpleNamespace(
        get_snmp_users=AsyncMock(return_value=[{".id": "*1", "name": "monitor"}])
    )
    rows = await _service(client).list_snmp_v3_users(uuid4(), uuid4())
    assert rows == [{".id": "*1", "name": "monitor"}]


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "monitor"},
        {"authentication-password": "pw"},
        {"name": " ", "authentication-password": "pw"},
    ],
)
async def test_a_create_without_a_name_and_password_is_refused(payload: dict) -> None:
    client = SimpleNamespace(add_snmp_user=AsyncMock())
    svc = _service(client)
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.security.snmp.v3_user",
        operation="create",
        payload=payload,
        target_id=None,
    )
    with pytest.raises(HTTPException) as exc:
        await svc.build_applier(change)(change)
    assert exc.value.status_code == 400
    client.add_snmp_user.assert_not_awaited()


async def test_a_create_with_a_name_and_password_is_applied() -> None:
    client = SimpleNamespace(add_snmp_user=AsyncMock(return_value={}))
    svc = _service(client)
    payload = {"name": "monitor", "authentication-password": "pw"}
    change = SimpleNamespace(
        controller_id=uuid4(),
        organization_id=uuid4(),
        feature="mikrotik.security.snmp.v3_user",
        operation="create",
        payload=payload,
        target_id=None,
    )
    await svc.build_applier(change)(change)
    client.add_snmp_user.assert_awaited_once_with(payload, force=True)


V3_NAME = "fsdn-cassette-v3"


async def test_snmp_v3_user_staged_lifecycle_replays() -> None:
    """The v3 user writes through the staged applier on the lab CHR (RouterOS 7.25.2):
    create with authentication only, add privacy, delete, each read back from the
    router; a v1/v2c community is refused before it is touched. The passwords are
    made per run and stored REDACTED (replay redacts the sent body the same way)."""
    import secrets

    from app.adapters.apply_context import apply_window
    from app.services.adapter_mikrotik_security import GatewayMikrotikSecurityService
    from tests.adapters._cassette_adapter import cassette_adapter, require_lab_write_target
    from tests.fixtures_harness import use_cassette

    require_lab_write_target()
    with use_cassette("mikrotik/write_snmp_v3_user_staged", verify_ssl=False):
        async with await cassette_adapter(
            "mikrotik",
            host="mikrotik.invalid",
            username="replay",
            password="replay",
            port=443,
            use_ssl=True,
            verify_ssl=False,
        ) as adapter:
            client = adapter._api
            svc = GatewayMikrotikSecurityService.__new__(GatewayMikrotikSecurityService)
            svc._resolve_controller_or_gateway = AsyncMock(  # type: ignore[method-assign]
                return_value=SimpleNamespace()
            )
            svc._get_client = AsyncMock(return_value=client)  # type: ignore[method-assign]

            async def apply(operation: str, payload: Any = None, target: str | None = None) -> Any:
                change = SimpleNamespace(
                    controller_id=uuid4(),
                    organization_id=uuid4(),
                    feature="mikrotik.security.snmp.v3_user",
                    operation=operation,
                    payload=payload,
                    target_id=target,
                )
                return await svc.build_applier(change)(change)

            async def ours() -> list[dict[str, Any]]:
                return [u for u in await client.get_snmp_users() if u.get("name") == V3_NAME]

            async def community() -> dict[str, Any]:
                [row] = [r for r in await client.get_snmp_communities() if r.get("name") == V3_NAME]
                return row

            with apply_window():
                for row in await ours():  # an interrupted run's
                    await apply("delete", target=row[".id"])
                await apply(
                    "create",
                    {
                        "name": V3_NAME,
                        "authentication-protocol": "SHA1",
                        "authentication-password": secrets.token_hex(12),
                        "addresses": "192.0.2.0/24",
                        "comment": "FreeSDN cassette",
                    },
                )
                try:
                    [user] = await ours()
                    assert user["auth-protocol"] == "SHA1", user
                    assert user["encryption-protocol"] == "-", user
                    assert not any("password" in key for key in user), sorted(user)
                    assert (await community())["security"] == "authorized"

                    await apply(
                        "update",
                        {
                            "encryption-protocol": "AES",
                            "encryption-password": secrets.token_hex(12),
                        },
                        user[".id"],
                    )
                    [user] = await ours()
                    assert user["encryption-protocol"] == "AES", user
                    made = await community()
                    assert made["security"] == "private", made["security"]
                    assert made["addresses"] == "192.0.2.0/24", made["addresses"]

                    # A v1/v2c community's name is its secret: never edited as a user.
                    [plain] = [
                        r
                        for r in await client.get_snmp_communities()
                        if r.get("security") == "none"
                    ]
                    with pytest.raises(AdapterError, match="not an SNMPv3 user"):
                        await apply("update", {"comment": "FreeSDN cassette"}, plain[".id"])
                finally:
                    for row in await ours():
                        await apply("delete", target=row[".id"])
                assert await ours() == []
