# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""pfSense gateway credentials, rule ids and rule fields for REST API v2.

* Credentials: pfSense takes an API key alone (``X-API-Key``; v2 keys have no
  secret) or a local user's username and password (HTTP Basic), never both
  and never a secret. OPNsense, MikroTik and OpenWrt keep their sets.
* A pushed pfSense rule is recorded by its ``tracker``, never its v2 ``id``
  (a list position that shifts).
* A pushed pfSense rule uses the v2 FirewallRule field names.

Authentication is synthetic; the router, request validation, service,
encryption and PostgreSQL writes are real. No device is contacted.
"""

from __future__ import annotations

from uuid import UUID, uuid4

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from app.adapters.base import AdapterResult
from app.core.crypto import decrypt_dict
from app.core.dependencies import CurrentUser, get_current_active_user
from app.db import get_session
from app.models.core import Organization, User
from app.modules.firewall.gateway_api import router
from app.modules.firewall.gateway_credentials import (
    PFSENSE_CREDENTIALS_HINT,
    adapter_login,
    merged_credentials,
    pfsense_credential_problem,
    stored_credentials,
)
from app.modules.firewall.gateway_service import GatewayService
from app.modules.firewall.models import GatewayConnection
from app.modules.firewall.schemas import GatewayConnectionCreate, GatewayTestRequest

KEY = {"api_key": "fixture-key"}
USER = {"username": "fixture-user", "password": "fixture-password"}

# ── adapter_login: stored set -> adapter (username, password) ──────────


class TestAdapterLogin:
    def test_pfsense_key_alone_goes_in_the_username_slot(self):
        assert adapter_login("pfsense", KEY) == ("fixture-key", "")

    def test_pfsense_local_user(self):
        assert adapter_login("pfsense", USER) == ("fixture-user", "fixture-password")

    def test_pfsense_legacy_key_and_secret_keep_their_mapping(self):
        assert adapter_login("pfsense", {"api_key": "k", "api_secret": "s"}) == ("k", "s")

    def test_pfsense_user_wins_over_a_stale_key(self):
        assert adapter_login("pfsense", {**KEY, **USER}) == ("fixture-user", "fixture-password")

    def test_other_vendors_unchanged(self):
        assert adapter_login("opnsense", {"api_key": "k", "api_secret": "s", **USER}) == ("k", "s")
        assert adapter_login("mikrotik", {**KEY, **USER}) == ("fixture-user", "fixture-password")
        assert adapter_login("openwrt", USER) == ("fixture-user", "fixture-password")
        assert adapter_login("opnsense", None) == ("", "")


class TestCredentialProblem:
    @pytest.mark.parametrize(
        "creds",
        [{"api_key": "k"}, {"username": "u", "password": "p"}],
    )
    def test_one_complete_set_is_fine(self, creds):
        assert pfsense_credential_problem(**_four(creds)) is None

    @pytest.mark.parametrize(
        ("creds", "expect"),
        [
            ({"api_key": "k", "api_secret": "s"}, "secret is not used"),
            ({"api_secret": "s"}, "secret is not used"),
            ({"api_key": "k", "username": "u", "password": "p"}, "not both"),
            ({"api_key": "k", "password": "p"}, "not both"),
            ({"username": "u"}, "both a username and a password"),
            ({"password": "p"}, "both a username and a password"),
            ({}, PFSENSE_CREDENTIALS_HINT),
            ({"api_key": "  "}, PFSENSE_CREDENTIALS_HINT),
        ],
    )
    def test_anything_else_is_refused(self, creds, expect):
        assert expect in (pfsense_credential_problem(**_four(creds)) or "")


def _four(creds: dict) -> dict:
    return {name: creds.get(name) for name in ("api_key", "api_secret", "username", "password")}


class TestStoredAndMerged:
    def test_stored_shapes(self):
        assert stored_credentials("pfsense", api_key="k") == {"api_key": "k"}
        assert stored_credentials("pfsense", username="u", password="p") == {
            "username": "u",
            "password": "p",
        }
        assert stored_credentials("opnsense", api_key="k") == {"api_key": "k", "api_secret": ""}
        assert stored_credentials("mikrotik", username="u") == {"username": "u", "password": ""}

    def test_pfsense_new_key_replaces_a_user(self):
        assert merged_credentials("pfsense", USER, {"api_key": "new"}) == {"api_key": "new"}

    def test_pfsense_new_user_replaces_a_key(self):
        merged = merged_credentials("pfsense", {"api_key": "k", "api_secret": "s"}, USER)
        assert merged == USER

    def test_pfsense_password_rotation_keeps_the_user(self):
        merged = merged_credentials("pfsense", USER, {"password": "rotated"})
        assert merged == {"username": "fixture-user", "password": "rotated"}

    def test_pfsense_password_alone_without_a_stored_user_is_refused(self):
        with pytest.raises(ValueError, match="both a username and a password"):
            merged_credentials("pfsense", KEY, {"password": "p"})

    @pytest.mark.parametrize(
        "fields",
        [{"api_secret": "s"}, {"api_key": "k", "username": "u"}],
    )
    def test_pfsense_unusable_sets_are_refused(self, fields):
        with pytest.raises(ValueError):
            merged_credentials("pfsense", KEY, fields)

    def test_pfsense_no_credential_fields_keeps_the_stored_set(self):
        stored = {"api_key": "k", "api_secret": "legacy"}
        assert merged_credentials("pfsense", stored, {"name": "x", "api_key": None}) == stored

    def test_other_vendors_merge_field_by_field(self):
        opn = merged_credentials(
            "opnsense", {"api_key": "k", "api_secret": "s"}, {"api_secret": "n"}
        )
        assert opn == {"api_key": "k", "api_secret": "n"}
        mtk = merged_credentials("mikrotik", USER, {"username": "admin", "api_key": "ignored"})
        assert mtk == {"username": "admin", "password": "fixture-password"}


# ── request schemas: 422 for a pfSense set the REST API cannot use ──────


BASE = {"vendor": "pfsense", "host": "192.168.77.77"}


class TestSchemas:
    @pytest.mark.parametrize("model", [GatewayConnectionCreate, GatewayTestRequest])
    @pytest.mark.parametrize("creds", [KEY, USER])
    def test_pfsense_accepts_one_set(self, model, creds):
        extra = {"name": "Owned pfSense"} if model is GatewayConnectionCreate else {}
        model(**BASE, **extra, **creds)

    @pytest.mark.parametrize("model", [GatewayConnectionCreate, GatewayTestRequest])
    @pytest.mark.parametrize(
        "creds",
        [
            {"api_key": "k", "api_secret": "s"},
            {**KEY, **USER},
            {"username": "u"},
            {},
        ],
    )
    def test_pfsense_refuses_other_sets(self, model, creds):
        extra = {"name": "Owned pfSense"} if model is GatewayConnectionCreate else {}
        with pytest.raises(ValidationError):
            model(**BASE, **extra, **creds)

    @pytest.mark.parametrize("model", [GatewayConnectionCreate, GatewayTestRequest])
    def test_other_vendors_keep_their_requirements(self, model):
        extra = {"name": "Owned"} if model is GatewayConnectionCreate else {}
        model(vendor="opnsense", host="192.168.77.77", api_key="k", api_secret="s", **extra)
        model(vendor="mikrotik", host="192.168.77.77", **USER, **extra)
        # Unchanged: these schemas never required credentials for other vendors.
        model(vendor="openwrt", host="192.168.77.77", **extra)


@pytest_asyncio.fixture
async def owner(db_session) -> Organization:
    org = Organization(name="Owned pfSense creds", slug="owned-pfcreds-" + uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    return org


@pytest_asyncio.fixture
async def gateway_http(db_session, owner, monkeypatch):
    app = FastAPI()
    app.include_router(router)
    user = User(
        id=uuid4(),
        email="pfsense-creds@example.test",
        hashed_password="synthetic",
        role="org_admin",
        is_active=True,
        organization_id=owner.id,
    )
    current = CurrentUser(user, ["firewall.view", "firewall.manage_rules"])
    app.dependency_overrides[get_current_active_user] = lambda: current

    async def session():
        yield db_session

    app.dependency_overrides[get_session] = session
    monkeypatch.setattr("app.services.device_sync.trigger_device_registry_sync", lambda *_: None)
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://owned-fixture"
    ) as client:
        yield client


class TestHttp:
    async def test_create_with_a_key_alone_stores_only_the_key(self, gateway_http, db_session):
        response = await gateway_http.post(
            "/gateways", json={**BASE, **KEY, "name": "Owned pfSense", "sync_enabled": False}
        )
        assert response.status_code == 201, response.text
        row = await db_session.get(GatewayConnection, UUID(response.json()["id"]))
        assert decrypt_dict(row.credentials) == KEY
        assert "fixture-key" not in response.text

    async def test_create_with_a_secret_is_422_and_saves_nothing(self, gateway_http, db_session):
        response = await gateway_http.post(
            "/gateways",
            json={**BASE, **KEY, "api_secret": "s", "name": "Owned pfSense"},
        )
        assert response.status_code == 422
        assert "secret is not used" in response.text

    async def test_unsaved_test_with_key_and_user_is_422(self, gateway_http, monkeypatch):
        called = []

        async def fake_test(*_a, **_kw):
            called.append(True)
            return {"success": True, "message": "never"}

        monkeypatch.setattr(GatewayService, "test_connection", fake_test)
        response = await gateway_http.post("/gateways/test", json={**BASE, **KEY, **USER})
        assert response.status_code == 422
        assert called == []

    async def test_update_swaps_the_set_and_a_bad_set_leaves_the_row(
        self, gateway_http, db_session, owner
    ):
        svc = GatewayService(db_session)
        gw = await svc.create_gateway(
            owner.id,
            name="Owned pfSense",
            vendor="pfsense",
            host="192.168.77.77",
            sync_enabled=False,
            **KEY,
        )
        response = await gateway_http.patch(f"/gateways/{gw.id}", json=USER)
        assert response.status_code == 200, response.text
        await db_session.refresh(gw)
        assert decrypt_dict(gw.credentials) == USER

        response = await gateway_http.patch(
            f"/gateways/{gw.id}", json={"name": "Renamed", "api_secret": "s"}
        )
        assert response.status_code == 422
        await db_session.refresh(gw)
        assert gw.name == "Owned pfSense"
        assert decrypt_dict(gw.credentials) == USER


# ── rule id and rule fields for pfSense ────────────────────────────────


class TestPfSenseRuleId:
    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            ({"id": 3, "tracker": 1700000101}, "1700000101"),
            ({"id": 3, "tracker": " 1700000101 "}, "1700000101"),
            ({"id": 0, "tracker": 0}, "0"),
            ({"id": 3}, None),
            ({"id": 3, "tracker": None}, None),
            ({"id": 3, "tracker": True}, None),
            ({"id": 3, "tracker": -5}, None),
            ({"id": 3, "tracker": "abc"}, None),
        ],
    )
    def test_tracker_never_the_position(self, data, expected):
        result = AdapterResult.ok(data=data)
        assert GatewayService._extract_vendor_rule_id("pfsense", result) == expected

    def test_failed_result_has_no_id(self):
        result = AdapterResult.fail("refused")
        assert GatewayService._extract_vendor_rule_id("pfsense", result) is None

    def test_opnsense_keeps_its_uuid(self):
        result = AdapterResult.ok(data={"uuid": "rule-uuid", "result": "saved"})
        assert GatewayService._extract_vendor_rule_id("opnsense", result) == "rule-uuid"


class TestPfSenseRuleTranslation:
    def test_v2_field_names(self):
        rule = GatewayService._translate_rule_to_vendor(
            "pfsense",
            {
                "action": "deny",
                "protocol": "tcp",
                "source_address": "10.0.0.0/24",
                "source_port": "1024",
                "dest_address": "192.168.1.10",
                "dest_port": "443",
                "description": "Owned rule",
                "interface": "opt1",
                "enabled": False,
                "log": True,
            },
        )
        assert rule == {
            "type": "block",
            "interface": ["opt1"],
            "ipprotocol": "inet",
            "protocol": "tcp",
            "source": "10.0.0.0/24",
            "source_port": "1024",
            "destination": "192.168.1.10",
            "destination_port": "443",
            "descr": "Owned rule",
            "disabled": True,
            "log": True,
        }
        assert not {"src", "dst", "srcport", "dstport"} & rule.keys()

    def test_any_protocol_is_null_and_ports_are_left_out(self):
        rule = GatewayService._translate_rule_to_vendor("pfsense", {"protocol": "any"})
        assert rule["protocol"] is None
        assert rule["interface"] == ["lan"]
        assert rule["source"] == "any" and rule["destination"] == "any"
        assert "source_port" not in rule and "destination_port" not in rule
