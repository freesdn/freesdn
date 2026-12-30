# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A login inside an address is hidden in every read of a device's configuration.

E1684: a viewer read ``https://user:password@host`` in a configuration version, in the
comparison of two and in the resolved configuration. Only the names of the keys counted
there; templates and overrides hid the whole address already.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import select

from app.models.core import Site
from app.models.devices import Device
from app.models.enterprise import ConfigVersion, DeviceConfig
from tests.account_helpers import account, organization, signed_in, use_session

LOGIN = "https://probe:Url-Probe-1@192.0.2.6/log"
CONFIG = {
    "vlan": 20,
    "syslog": LOGIN,
    "radius": {"server": "192.0.2.5", "shared_secret": "Radius-Probe-1"},
    "ntp": ["192.0.2.7", LOGIN],
}
SHOWN = {
    "vlan": 20,
    "syslog": "***",
    "radius": {"server": "192.0.2.5", "shared_secret": "***"},
    "ntp": ["192.0.2.7", "***"],
}


@pytest.fixture
async def w(db_session: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    use_session(db_session, monkeypatch)
    org = await organization(db_session)
    site = Site(id=uuid4(), organization_id=org.id, name="HQ", slug=uuid4().hex)
    db_session.add(site)
    await db_session.flush()
    device = Device(id=uuid4(), name="ap", device_type="access_point", site_id=site.id)
    db_session.add(device)
    await db_session.flush()
    return SimpleNamespace(
        db=db_session,
        org=org,
        viewer=await account(db_session, org, "viewer"),
        operator=await account(db_session, org, "operator"),
        site_admin=await account(db_session, org, "site_admin"),
        admin=await account(db_session, org, "org_admin"),
        device=device.id,
    )


async def _version(w: Any, number: int, config: dict[str, Any]) -> Any:
    row = ConfigVersion(
        id=uuid4(),
        device_id=w.device,
        organization_id=w.org.id,
        version_number=number,
        config_snapshot=config,
        source="manual",
    )
    w.db.add(row)
    await w.db.commit()
    return row.id


async def _get(w: Any, path: str) -> Any:
    """What a viewer reads. Every other role that may read it gets the same answer: the
    login is hidden from an administrator as well."""
    answers = []
    for reader in (w.viewer, w.operator, w.site_admin, w.admin):
        async with signed_in(reader) as client:
            answer = await client.get(f"/api/v1/enterprise{path}")
        assert answer.status_code == 200, answer.text
        assert "Probe-" not in answer.text
        assert "probe" not in answer.text
        assert "@192.0.2.6" not in answer.text
        answers.append(answer.json())
    assert all(answer == answers[0] for answer in answers)
    return answers[0]


async def test_a_version_hides_the_login_and_keeps_it_stored(w: Any) -> None:
    """E1684: and a rollback, which takes the stored version, still has it."""
    version = await _version(w, 1, CONFIG)
    assert (await _get(w, f"/config-versions/{version}"))["config_snapshot"] == SHOWN
    stored = await w.db.scalar(
        select(ConfigVersion.config_snapshot).where(ConfigVersion.id == version)
    )
    assert stored == CONFIG


async def test_a_comparison_hides_the_login_on_both_sides(w: Any) -> None:
    """E1684: in what was added, removed and changed, and in its text."""
    first = await _version(w, 1, {"vlan": 20, "old": LOGIN, "log": LOGIN})
    second = await _version(w, 2, {"vlan": 30, "new": {"server": LOGIN}, "log": "192.0.2.8"})
    answer = await _get(w, f"/config-versions/{first}/diff/{second}")
    assert answer["added"] == {"new": {"server": "***"}}
    assert answer["removed"] == {"old": "***"}
    assert answer["changed"] == {
        "vlan": {"old": 20, "new": 30},
        "log": {"old": "***", "new": "192.0.2.8"},
    }
    back = await _get(w, f"/config-versions/{second}/diff/{first}")
    assert back["changed"]["log"] == {"old": "192.0.2.8", "new": "***"}


async def test_a_comparison_tells_that_only_the_login_changed(w: Any) -> None:
    """E1684: it said "no changes". It tells where, on the side of the later version, and
    shows neither login; the values that stayed say nothing."""
    later = LOGIN.replace("Probe-1", "Probe-2")
    first = await _version(
        w, 1, {"vlan": 20, "log": LOGIN, "kept": LOGIN, "servers": [{"url": LOGIN}, "192.0.2.7"]}
    )
    second = await _version(
        w, 2, {"vlan": 20, "log": later, "kept": LOGIN, "servers": [{"url": later}, "192.0.2.7"]}
    )
    answer = await _get(w, f"/config-versions/{first}/diff/{second}")
    assert answer["has_changes"] is True
    assert answer["changed"] == {
        "log": {"old": "***", "new": "*** (changed)"},
        "servers": {
            "old": [{"url": "***"}, "192.0.2.7"],
            "new": [{"url": "*** (changed)"}, "192.0.2.7"],
        },
    }
    assert (answer["added"], answer["removed"]) == ({}, {})
    text = answer["unified_diff"].splitlines()
    assert '-  "log": "***",' in text
    assert '+  "log": "*** (changed)",' in text
    assert not [line for line in text if line[:1] in "+-" and "kept" in line]

    same = await _get(w, f"/config-versions/{first}/diff/{first}")
    assert (same["has_changes"], same["unified_diff"]) == (False, "")


async def test_a_list_tells_which_hidden_entry_changed(w: Any) -> None:
    """E1684: an entry that moved or was added is not told as a changed one."""
    one, two = ({"name": n, "psk": f"Probe-{n}"} for n in ("one", "two"))
    hidden = [{"name": n, "psk": "***"} for n in ("one", "two")]
    old = {"moved": [one, two], "longer": [one], "shorter": [one, two], "swapped": [LOGIN, "x"]}
    old["logins"] = [LOGIN]
    new = {
        "moved": [two, one],
        "longer": [one, two],
        "shorter": [{**two, "psk": "Probe-3"}],
        "swapped": [LOGIN + "/2", "x"],
        "logins": [LOGIN, LOGIN + "/2"],
    }
    first, second = await _version(w, 1, old), await _version(w, 2, new)
    answer = await _get(w, f"/config-versions/{first}/diff/{second}")
    assert {name: change["new"] for name, change in answer["changed"].items()} == {
        "moved": hidden[::-1],
        "longer": hidden,
        "shorter": [{"name": "two", "psk": "*** (changed)"}],
        "swapped": ["*** (changed)", "x"],
        "logins": ["***", "***"],
    }


async def test_an_entry_named_by_a_login_is_hidden_as_well(w: Any) -> None:
    """E1684: in the version, the comparison, and the summary of both reads, which names
    the entries that changed."""
    from app.services.config_versions import ConfigVersionService

    first = await _version(w, 1, {"vlan": 20, LOGIN: 1})
    row = await ConfigVersionService(w.db).record_version(
        w.device, {"vlan": 20, LOGIN + "/2": 1}, "manual", organization_id=w.org.id
    )
    second = row.id
    await w.db.commit()
    version = await _get(w, f"/config-versions/{second}")
    assert version["config_snapshot"] == {"vlan": 20, "*** (1)": 1}
    assert version["change_summary"] == "***"
    listed = await _get(w, f"/devices/{w.device}/config-versions")
    assert [v["change_summary"] for v in listed] == ["***", None]
    answer = await _get(w, f"/config-versions/{first}/diff/{second}")
    assert answer["changed"] == {"*** (1)": {"old": 1, "new": "*** (changed)"}}

    # A summary without one stays, also with the name of a secret: that is no secret.
    for config in ({"vlan": 20, "psk": "a"}, {"vlan": 30, "shared_secret": "b"}):
        await ConfigVersionService(w.db).record_version(
            w.device, config, "manual", organization_id=w.org.id
        )
    await w.db.commit()
    listed = await _get(w, f"/devices/{w.device}/config-versions")
    assert listed[0]["change_summary"] == "Added: shared_secret; Removed: psk; Changed: vlan"


async def test_the_live_configuration_of_a_switch_hides_the_login(
    w: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E1684: the same configuration, read from the device: every role with the read of
    networks had the login."""
    from app.api.v1.endpoints import switches

    class Adapter:
        async def __aenter__(self) -> Any:
            return self

        async def __aexit__(self, *_: Any) -> None:
            return None

        async def get_running_config(self, _device: str) -> Any:
            return CONFIG

    async def switch(*_: Any) -> Any:
        return SimpleNamespace(mac_address="02:00:00:00:00:01")

    async def adapter(*_: Any) -> Any:
        return Adapter()

    monkeypatch.setattr(switches, "_get_switch", switch)
    monkeypatch.setattr(switches, "_get_adapter_for_device", adapter)
    async with signed_in(w.viewer) as client:
        answer = await client.get(f"/api/v1/switches/{w.device}/running-config")
    assert answer.status_code == 200, answer.text
    assert answer.json() == SHOWN


async def test_the_resolved_and_the_three_stored_configurations_hide_it(w: Any) -> None:
    """E1684: the read of the desired, pushed and running configuration showed it as well."""
    w.db.add(
        DeviceConfig(
            device_id=w.device,
            organization_id=w.org.id,
            device_overrides=CONFIG,
            desired_config=CONFIG,
            pushed_config=CONFIG,
            running_config=CONFIG,
            drift_details={"changed": {"syslog": {"desired": LOGIN, "running": "192.0.2.8"}}},
        )
    )
    await w.db.commit()

    resolved = await _get(w, f"/devices/{w.device}/config/resolved")
    three = await _get(w, f"/devices/{w.device}/config")

    assert resolved["resolved_config"] == SHOWN
    for name in ("desired_config", "pushed_config", "running_config"):
        assert three[name] == SHOWN, name
    assert three["drift_details"]["changed"]["syslog"]["running"] == "192.0.2.8"


async def test_the_change_that_applied_a_profile_hides_the_login(w: Any) -> None:
    """E1684: applying a profile keeps a copy of its configuration in the list of changes.
    The list of a controller takes any kind of change, so every viewer read it there."""
    from app.models.core import Controller
    from app.models.staging import AdapterPendingChange

    site = await w.db.scalar(select(Device.site_id).where(Device.id == w.device))
    controller = Controller(
        name="c", site_id=site, controller_type="omada", host="192.0.2.9", port=443, config={}
    )
    w.db.add(controller)
    await w.db.flush()
    for feature in ("direct.ztp.provision", "direct.ztp.profile_apply"):
        w.db.add(
            AdapterPendingChange(
                organization_id=w.org.id,
                controller_id=controller.id,
                site_id=site,
                feature=feature,
                operation="update",
                payload={"profile_id": "p", "config": CONFIG},
                status="failed",
            )
        )
    await w.db.commit()
    key = controller.id
    async with signed_in(w.viewer) as client:
        answer = await client.get(
            f"/api/v1/gateway-system/{key}/changes",
            params={"feature_prefix": "direct.ztp.", "status": "failed"},
        )
    assert answer.status_code == 200, answer.text
    assert "Probe-" not in answer.text
    assert [change["payload"]["config"] for change in answer.json()] == [SHOWN, SHOWN]


async def test_the_mark_of_a_hidden_address_is_not_saved(w: Any) -> None:
    """E1684: the resolved configuration, copied into the overrides, would make "***" the
    address. Only a mark under the name of a secret was refused."""
    w.db.add(DeviceConfig(device_id=w.device, organization_id=w.org.id, device_overrides=CONFIG))
    await w.db.commit()
    async with signed_in(w.admin) as client:
        answer = await client.put(
            f"/api/v1/enterprise/devices/{w.device}/config/overrides",
            json={"device_overrides": {"syslog": "***"}},
        )
    assert answer.status_code == 422, answer.text
    assert "enter the value" in answer.text
    stored = await w.db.scalar(
        select(DeviceConfig.device_overrides).where(DeviceConfig.device_id == w.device)
    )
    assert stored == CONFIG
