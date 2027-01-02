# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A phone's file sets no emergency calling setting (E588).

A template's raw P-values, a phone's own and another vendor's SIP settings go into the file
under the names somebody typed. FreeSDN never touches those settings (project rule): they are
refused when they are saved, and a row saved before that gets no file. Real PostgreSQL; no
phone is contacted.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from fastapi import HTTPException
from pydantic import ValidationError

from app.models.core import Organization, Site
from app.modules.voip import api as voip_api
from app.modules.voip.models import ConfigTemplate, Phone
from app.modules.voip.provisioning import ProvisioningService
from app.modules.voip.schemas import (
    ConfigTemplateCreate,
    ConfigTemplateUpdate,
    PhoneCreate,
    PhoneProvisionRequest,
)

MAC = "00:0b:82:aa:bb:07"
SAID = "never changes emergency calling settings"


@pytest.mark.parametrize(
    "fields",
    [
        {"raw_overrides": {"E911_Number": "1"}},
        {"sip_settings": {"server": "pbx.lab", "emergency_proxy": "x"}},
        {"feature_settings": {"dial": {"emergency-number": "1"}}},
        {"line_key_settings": [{"index": 1, "emergencyCid": "1"}]},
    ],
)
def test_a_template_with_one_is_not_saved(fields: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match=SAID):
        ConfigTemplateCreate(name="desk", vendor="grandstream", **fields)
    with pytest.raises(ValidationError, match=SAID):
        ConfigTemplateUpdate(**fields)


def test_a_phone_with_one_is_not_saved() -> None:
    with pytest.raises(ValidationError, match=SAID):
        PhoneCreate(name="desk", settings={"p_values": {"Emergency Number": "1"}})


@pytest.fixture(autouse=True)
def _read_only_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read-only mode refuses Provision (E1243), and the code default is on: these tests
    are about what happens once it is off."""
    monkeypatch.setattr("app.core.runtime_flags.is_adapter_read_only", lambda: False)


def test_other_settings_are_saved() -> None:
    """Only a setting's name counts: a key may well be labelled "Emergency exit"."""
    key = {"index": 1, "mode": "blf", "value": "7921", "label": "Emergency exit"}
    ConfigTemplateCreate(
        name="desk", vendor="grandstream", line_key_settings=[key], raw_overrides={"P35": "7920"}
    )
    ConfigTemplateUpdate(sip_settings=None, raw_overrides={"P271": "1"})
    PhoneCreate(name="desk", settings={"p_values": {"P271": "1"}})


@pytest_asyncio.fixture
async def desk(db_session, tmp_path, monkeypatch) -> SimpleNamespace:
    """A phone whose template, or own settings, were saved before this was refused."""
    monkeypatch.setattr("app.modules.voip.provisioning._PROVISION_DIR", tmp_path)
    org = Organization(name="phone files", slug=uuid4().hex)
    db_session.add(org)
    await db_session.flush()
    site = Site(name="s", slug=uuid4().hex, organization_id=org.id)
    db_session.add(site)
    await db_session.flush()
    template = ConfigTemplate(site_id=site.id, name="desk", vendor="grandstream")
    db_session.add(template)
    await db_session.flush()
    phone = Phone(
        site_id=site.id,
        name="desk",
        ip_address="192.0.2.77",
        mac_address=MAC,
        vendor="grandstream",
        status="offline",
        lifecycle_state="managed",
        config_template_id=template.id,
        settings={},
        tags=[],
    )
    db_session.add(phone)
    await db_session.commit()

    async def _saved(where: str) -> None:
        if where == "the phone":
            phone.settings = {"p_values": {"E911Number": "1"}}
        elif where == "the template":
            template.raw_overrides = {"emergency_number": "1"}
        else:
            phone.vendor = template.vendor = "other"
            template.sip_settings = {"server": "pbx.lab", "EmergencyProxy": "x"}
        await db_session.commit()

    return SimpleNamespace(
        phone=phone,
        saved=_saved,
        user=SimpleNamespace(organization_id=org.id),
        prov=ProvisioningService(db_session, tmp_path, organization_id=org.id),
        files=lambda: [path for path in Path(tmp_path).rglob("*") if path.is_file()],
    )


STORED = pytest.mark.parametrize("where", ["the phone", "the template", "another vendor"])


@STORED
async def test_a_stored_one_gets_no_file_and_the_reason(db_session, desk, where) -> None:
    await desk.saved(where)
    provision = PhoneProvisionRequest(reboot_after=False)

    for call in (
        voip_api.provision_phone(desk.phone.id, provision, desk.user, db_session),
        voip_api.preview_phone_config(desk.phone.id, desk.user, db_session),
    ):
        with pytest.raises(HTTPException) as refused:
            await call
        assert refused.value.status_code == 409 and SAID in refused.value.detail

    bulk = await desk.prov.bulk_generate_configs(phone_ids=[desk.phone.id], open_window=True)
    assert (bulk["generated"], bulk["errors"]) == (0, 1)
    assert SAID in bulk["error_details"][0]["error"]
    assert await desk.prov.get_config_for_mac(MAC) is None
    assert desk.files() == []
    await db_session.refresh(desk.phone)
    assert desk.phone.last_provisioned_at is None


async def test_a_file_written_before_is_not_served(db_session, desk) -> None:
    """The phone fetched the finished file without a new look at its settings."""
    path = desk.prov._config_file_path(MAC, "grandstream")
    path.parent.mkdir(parents=True, exist_ok=True)
    old = "<gs_provision><config><E911Number>1</E911Number></config></gs_provision>"
    path.write_text(old, encoding="utf-8")
    desk.phone.config_checksum = hashlib.sha256(old.encode()).hexdigest()
    await db_session.commit()

    served = await desk.prov.get_config_for_mac(MAC)

    assert served is not None and "E911" not in served[0]


async def test_other_phones_are_served_as_before(db_session, desk) -> None:
    desk.phone.settings = {"p_values": {"P270": "Emergency exit"}}
    await db_session.commit()
    result = await desk.prov.generate_phone_config(desk.phone.id, open_window=True)
    assert "<P270>Emergency exit</P270>" in result["xml"] and len(desk.files()) == 1
    served = await desk.prov.get_config_for_mac(MAC)
    assert served is not None and served[0] == result["xml"]
