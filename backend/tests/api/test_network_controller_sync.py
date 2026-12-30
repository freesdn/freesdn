# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Regression: direct controller writes must report failure honestly.

Several network routes write to the live controller OUTSIDE the staged-apply
pipeline (interactive management). That direct path is by design, but two of them
used to SWALLOW a controller-write exception and still report success / commit
optimistic local state:

* ``block_client`` / ``unblock_client`` logged the error and returned
  ``{"success": True}`` with ``blocked`` flipped — a security-relevant FALSE
  POSITIVE for an enforcement action (the client stayed reachable while the UI
  said "blocked"). Now they raise 502 and do not commit the false state.
* ``_push_wifi_to_controller`` only logged on failure and returned nothing, so
  create/update/delete WiFi routes reported an unqualified success. Now it
  returns a ``{controller_synced, controller_warning}`` envelope (mirroring the
  VLAN helper) that the routes surface.

These are unit-level: no DB / no live controller — the session and adapter are
mocked, and the module-level ``_get_adapter_for_controller`` is monkeypatched.
"""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.api.v1.endpoints import network as net


def _unrestricted_user(org_id):
    """A user with no site limit ⇒ _verify_site_grant is a no-op."""
    from app.core.dependencies import CurrentUser
    from app.models.core import User

    user = User(
        id=uuid4(),
        email=f"{uuid4().hex[:8]}@example.com",
        organization_id=org_id,
        role="org_admin",
        hashed_password="x",
        is_active=True,
    )
    return CurrentUser(user=user, permissions=["device:update"], accessible_site_ids=set())


# ── block / unblock: must raise 502 on controller failure, not false-succeed ──


@pytest.mark.asyncio
async def test_block_client_raises_502_and_does_not_commit_on_controller_failure(monkeypatch):
    org = uuid4()
    device = SimpleNamespace(site_id=uuid4(), controller_id=uuid4(), device_metadata=None)
    client = SimpleNamespace(
        id="c1", device=device, mac_address="aa:bb:cc:dd:ee:ff", client_metadata={}
    )
    ctrl = SimpleNamespace(id=device.controller_id, controller_type="unifi")
    res_client = MagicMock(scalar_one_or_none=MagicMock(return_value=client))
    res_ctrl = MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    session = MagicMock()
    session.execute = AsyncMock(side_effect=[res_client, res_ctrl])
    session.commit = AsyncMock()
    monkeypatch.setattr(
        net, "_get_adapter_for_controller", AsyncMock(side_effect=RuntimeError("controller down"))
    )

    with pytest.raises(HTTPException) as exc:
        await net.block_client("c1", session=session, _user=_unrestricted_user(org))

    assert exc.value.status_code == 502
    session.commit.assert_not_awaited()  # no false "blocked" state recorded
    assert client.client_metadata.get("blocked") is not True


@pytest.mark.asyncio
async def test_unblock_client_raises_502_and_does_not_commit_on_controller_failure(monkeypatch):
    org = uuid4()
    device = SimpleNamespace(site_id=uuid4(), controller_id=uuid4(), device_metadata=None)
    client = SimpleNamespace(
        id="c1", device=device, mac_address="aa:bb:cc:dd:ee:ff", client_metadata={"blocked": True}
    )
    ctrl = SimpleNamespace(id=device.controller_id, controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        side_effect=[
            MagicMock(scalar_one_or_none=MagicMock(return_value=client)),
            MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl)),
        ]
    )
    session.commit = AsyncMock()
    monkeypatch.setattr(
        net, "_get_adapter_for_controller", AsyncMock(side_effect=RuntimeError("controller down"))
    )

    with pytest.raises(HTTPException) as exc:
        await net.unblock_client("c1", session=session, _user=_unrestricted_user(org))

    assert exc.value.status_code == 502
    session.commit.assert_not_awaited()  # still blocked locally — no false unblock


# ── wifi push helper: honest controller_synced envelope ──────────────────────


class _FakeAdapter:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def delete_ssid(self, *a, **k):
        return None


def _wifi():
    return SimpleNamespace(
        controller_id=uuid4(),
        site_id=uuid4(),
        wifi_metadata={},
        external_id="ssid-1",
        ssid="net",
        security="wpa2_personal",
        band="both",
        hidden=False,
        vlan_id=None,
    )


@pytest.mark.asyncio
async def test_push_wifi_reports_unsynced_on_controller_failure(monkeypatch):
    wifi = _wifi()
    ctrl = SimpleNamespace(id=wifi.controller_id, controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    )
    session.flush = AsyncMock()
    monkeypatch.setattr(
        net, "_get_adapter_for_controller", AsyncMock(side_effect=RuntimeError("controller down"))
    )

    out = await net._push_wifi_to_controller(session, wifi, action="delete")
    assert out["controller_synced"] is False
    assert "controller write failed" in out["controller_warning"]


@pytest.mark.asyncio
async def test_push_wifi_reports_synced_on_success(monkeypatch):
    wifi = _wifi()
    ctrl = SimpleNamespace(id=wifi.controller_id, controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=ctrl))
    )
    session.flush = AsyncMock()
    monkeypatch.setattr(net, "_get_adapter_for_controller", AsyncMock(return_value=_FakeAdapter()))
    _no_chokepoint(monkeypatch, net)

    out = await net._push_wifi_to_controller(session, wifi, action="delete")
    assert out == {"controller_synced": True, "controller_warning": None}


@pytest.mark.asyncio
async def test_push_wifi_noop_when_no_controller():
    wifi = SimpleNamespace(controller_id=None, site_id=None, wifi_metadata={})
    session = MagicMock()
    out = await net._push_wifi_to_controller(session, wifi, action="delete")
    assert out == {"controller_synced": True, "controller_warning": None}


async def _straight_through(_db, **kwargs):
    """Stand-in for the staging chokepoint, which needs a real session.

    These tests are about how the endpoint reads the adapter's answer; the
    chokepoint (read-only refusal, the ledger row) is covered by
    tests/api/test_direct_writes_are_staged.py.
    """
    return await kwargs["perform"]()


def _no_chokepoint(monkeypatch, module):
    from unittest.mock import AsyncMock as _AsyncMock
    from uuid import uuid4 as _uuid4

    monkeypatch.setattr(module, "write_through_staging", _straight_through)
    monkeypatch.setattr(module, "controller_scope", _AsyncMock(return_value=(_uuid4(), _uuid4())))


# ── wifi PATCH: what it saves, it sends (D2 review, 2026-12-12) ───────────────


class _RecordingAdapter(_FakeAdapter):
    def __init__(self):
        self.updates: list[dict] = []

    async def update_ssid(self, ssid_id, config):
        from app.adapters.base import AdapterResult

        self.updates.append(dict(config))
        return AdapterResult.ok({"id": ssid_id})


def _left(wifi):
    """The notes of a WiFi record, but for when the controller took an edit that followed
    one it had not taken (E1557)."""
    return {k: v for k, v in wifi.wifi_metadata.items() if k != net._WIFI_TAKEN}


def _stored_wifi(**overrides):
    from app.modules.network.models import WifiNetwork

    values = {
        "id": uuid4(),
        "site_id": uuid4(),
        "controller_id": uuid4(),
        "external_id": "ssid-1",
        "ssid": "net",
        "security": "open",
        "band": "both",
        "hidden": False,
        "enabled": True,
        "vlan_id": None,
        "client_isolation": False,
        "band_steering": False,
        "fast_roaming": False,
        "rate_limit_enabled": False,
        "rate_limit_up": None,
        "rate_limit_down": None,
        "wifi_metadata": {},
    }
    values.update(overrides)
    return WifiNetwork(**values)


def _form(wifi, **changed):
    """What the edit form of an earlier version sends: every field, as FreeSDN's record has
    it, or changed."""
    fields = {*net._WIFI_FIELDS_SENT, *net._WIFI_FIELDS_NOT_SENT, "enabled"}
    return {field: getattr(wifi, field) for field in fields} | changed


def _patch_session(wifi):
    ctrl = SimpleNamespace(id=wifi.controller_id, controller_type="unifi")
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(
            scalar_one_or_none=MagicMock(side_effect=[wifi, ctrl]),
            first=MagicMock(return_value=(wifi.controller_id,)),
        )
    )
    session.commit = AsyncMock()
    session.refresh = AsyncMock()
    session.flush = AsyncMock()
    return session


async def _patch_wifi(monkeypatch, wifi, adapter, **fields):
    monkeypatch.setattr(net, "_get_adapter_for_controller", AsyncMock(return_value=adapter))
    monkeypatch.setattr(net, "_verify_site_grant", MagicMock())
    # The fake session answers every read with a record; the rename check (R9) is not
    # what these tests are about.
    monkeypatch.setattr(net, "_refuse_a_second_ssid", AsyncMock())
    _no_chokepoint(monkeypatch, net)
    session = _patch_session(wifi)
    out = await net.update_wifi(
        str(wifi.id), net.WifiNetworkUpdate(**fields), session, _unrestricted_user(uuid4())
    )
    return out, session


@pytest.mark.parametrize("enabled", [False, True])
async def test_a_patch_of_enabled_is_refused_before_saving(monkeypatch, enabled):
    """The PATCH saved ``enabled`` and pushed an update without it: the SSID kept
    broadcasting while FreeSDN answered controller_synced: true (D2 review). The
    controller turns an SSID on or off per access point (6.3), so a change of it is
    refused before anything is saved, not saved and refused after."""
    wifi = _stored_wifi(enabled=not enabled)
    adapter = _RecordingAdapter()

    with pytest.raises(HTTPException) as exc:
        await _patch_wifi(monkeypatch, wifi, adapter, enabled=enabled)

    assert exc.value.status_code == 422 and "per access point" in exc.value.detail
    assert wifi.enabled is not enabled and adapter.updates == []


async def test_a_stale_enabled_does_not_block_a_rename(monkeypatch):
    """``enabled`` is not sent, so an SSID FreeSDN holds as off (saved before) is still
    renamed; a sent one was refused by the controller after the save."""
    wifi = _stored_wifi(enabled=False)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, ssid="renamed")

    assert adapter.updates and "enable" not in adapter.updates[0]
    assert out.controller_synced is True and wifi.ssid == "renamed"


@pytest.mark.parametrize(
    "change",
    [{"client_isolation": True}, {"ssid": "renamed"}, {"enabled": False}],
    ids=lambda c: next(iter(c)),
)
async def test_a_site_with_several_controllers_answers_its_refusal_before_saving(
    monkeypatch, change
):
    """Any PATCH, a rename too, answers the 409 before it saves."""
    wifi = _stored_wifi(controller_id=None)
    adapter = _RecordingAdapter()
    monkeypatch.setattr(
        net,
        "_site_controller",
        AsyncMock(side_effect=net.ControllerRefusedError(409, "This site has 2 controllers")),
    )

    with pytest.raises(HTTPException) as exc:
        await _patch_wifi(monkeypatch, wifi, adapter, **change)

    assert exc.value.status_code == 409 and "2 controllers" in exc.value.detail
    assert (wifi.ssid, wifi.enabled, wifi.client_isolation) == ("net", True, False)
    assert adapter.updates == []


@pytest.mark.parametrize(
    "change",
    [
        {"client_isolation": True},
        {"band_steering": True},
        {"fast_roaming": True},
        {"rate_limit_enabled": True},
        {"rate_limit_up": 5000},
        {"rate_limit_down": 5000},
    ],
    ids=lambda c: next(iter(c)),
)
async def test_a_change_the_controller_cannot_take_is_refused_and_not_saved(monkeypatch, change):
    wifi = _stored_wifi()
    adapter = _RecordingAdapter()

    with pytest.raises(HTTPException) as exc:
        await _patch_wifi(monkeypatch, wifi, adapter, ssid="renamed", **change)

    assert exc.value.status_code == 422 and next(iter(change)) in exc.value.detail
    assert wifi.ssid == "net" and adapter.updates == []


async def test_the_edit_form_resending_unchanged_settings_is_not_refused(monkeypatch):
    wifi = _stored_wifi(client_isolation=True, rate_limit_enabled=True, rate_limit_up=5000)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(
        monkeypatch,
        wifi,
        adapter,
        ssid="renamed",
        client_isolation=True,
        band_steering=False,
        fast_roaming=False,
        rate_limit_enabled=True,
        rate_limit_up=5000,
        rate_limit_down=None,
    )

    assert out.controller_synced is True and wifi.ssid == "renamed"


def _vlan_sent(adapter):
    return {k: v for k, v in adapter.updates[-1].items() if "vlan" in k.lower()}


@pytest.mark.parametrize(
    ("unsent", "stored", "fields", "sent"),
    [
        # No VLAN in the record: none on the controller, or several FreeSDN cannot read.
        ([], None, {"ssid": "x"}, {}),
        ([], None, {"ssid": "x", "form": True}, {}),
        # The record can be older than the controller's VLAN.
        ([], 30, {"ssid": "x"}, {}),
        ([], 30, {"ssid": "x", "form": True}, {}),
        ([], 30, {"vlan_id": None}, {"vlanEnable": False}),
        ([], 30, {"vlan_id": 40}, {"vlanEnable": True, "vlanId": 40}),
        # Saved before and never taken by the controller: the same form sends it again.
        (["vlan_id"], 40, {"vlan_id": 40}, {"vlanEnable": True, "vlanId": 40}),
        (["vlan_id"], None, {"ssid": "x"}, {"vlanEnable": False}),
    ],
    ids=[
        "rename-without-vlan",
        "form-resends-no-vlan",
        "rename-with-vlan",
        "form-resends-the-vlan",
        "vlan-taken-off",
        "new-vlan",
        "new-vlan-again",
        "vlan-taken-off-again",
    ],
)
async def test_the_vlan_goes_out_only_with_an_edit_of_it(monkeypatch, unsent, stored, fields, sent):
    """Sent with every edit, a rename turned the VLANs of an SSID off that FreeSDN had read
    as none, and undid a VLAN changed on the controller since the last sync."""
    noted = {net._WIFI_UNSENT: unsent} if unsent else {}
    wifi = _stored_wifi(vlan_id=stored, wifi_metadata={"wlan_group_id": "g", **noted})
    adapter = _RecordingAdapter()
    asked = {*fields, *unsent} - {"form"}
    if "form" in fields:
        fields = _form(wifi, ssid=fields["ssid"])
    started = time.time()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **fields)

    assert _vlan_sent(adapter) == sent and out.controller_synced is True
    # Nothing left to send. Beside each field that was sent stands when it was taken (E1583).
    taken = wifi.wifi_metadata.get(net._WIFI_TAKEN, {})
    assert _left(wifi) == {"wlan_group_id": "g"}
    assert set(taken) == asked and all(started <= at <= time.time() for at in taken.values())


async def test_no_vlan_beside_every_other_edit_takes_several_vlans_off(monkeypatch):
    """E1072: a request that changes the name, the security, the band, hidden and the VLAN
    at once was read as the old form, whose null for several VLANs is no change: the page
    said saved, and the network kept its VLANs."""
    wifi = _stored_wifi(security="wpa2_personal", wifi_metadata={"vlan_in_force": "10,20"})
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(
        monkeypatch,
        wifi,
        adapter,
        **{"ssid": "x", "security": "open", "band": "5ghz", "hidden": True, "vlan_id": None},
    )

    assert _vlan_sent(adapter) == {"vlanEnable": False}
    assert out.controller_synced is True and out.vlan_in_force is None


async def test_a_rename_in_an_earlier_versions_form_keeps_several_vlans(monkeypatch):
    """E1064: a page opened before the upgrade sends null for them with every save."""
    wifi = _stored_wifi(security="wpa2_personal", wifi_metadata={"vlan_in_force": "10,20"})
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **_form(wifi, ssid="renamed"))

    assert adapter.updates == [{"name": "renamed"}]
    assert out.vlan_in_force == "10,20"


#: What an edit of one field sends to an Omada controller.
_SENT_FOR = {
    "ssid": ("renamed", {"name": "renamed"}),
    "security": ("open", {"security": 0}),
    "band": ("5ghz", {"band": 2}),
    "hidden": (True, {"broadcast": False}),
    "vlan_id": (40, {"vlanEnable": True, "vlanId": 40}),
}


@pytest.mark.parametrize("field", _SENT_FOR)
async def test_an_edit_sends_what_it_is_about_and_nothing_else(monkeypatch, field):
    """E1064: an SSID got a key on the controller, and a rename in FreeSDN before the next
    sync sent FreeSDN's older "open" along: the network was open again, and the page said
    synced. Its band, VLAN and hidden were undone the same way."""
    value, sent = _SENT_FOR[field]
    wifi = _stored_wifi(security="wpa2_personal", vlan_id=30, wifi_metadata={"wlan_group_id": "g"})
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **{field: value})

    assert adapter.updates == [{**sent, "wlan_group_id": "g"}]
    assert out.controller_synced is True and getattr(wifi, field) == value


@pytest.mark.parametrize("field", _SENT_FOR)
async def test_an_edit_the_controller_did_not_take_goes_out_with_the_next(monkeypatch, field):
    """E1064: FreeSDN's record holds the refused value, so the next save changes nothing in
    FreeSDN; it still has to reach the controller, once."""
    from app.adapters.base import AdapterResult

    value, sent = _SENT_FOR[field]
    wifi = _stored_wifi(security="wpa2_personal")
    adapter = _RecordingAdapter()

    async def refuse(ssid_id, config):
        return AdapterResult.fail("refused")

    with monkeypatch.context() as patched:
        patched.setattr(adapter, "update_ssid", refuse)
        out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **{field: value})
        assert out.controller_synced is False

    await _patch_wifi(monkeypatch, wifi, adapter, **_form(wifi))
    await _patch_wifi(monkeypatch, wifi, adapter, **_form(wifi))

    assert adapter.updates == [sent] and _left(wifi) == {}


async def test_the_form_saved_as_it_was_sends_nothing(monkeypatch):
    """E1064: it wrote every field of the older record over the controller's own."""
    wifi = _stored_wifi(security="wpa2_personal", vlan_id=30)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **_form(wifi))

    assert adapter.updates == [] and out.controller_synced is True


#: What the controller is sent for a field as FreeSDN's record already has it.
_SENT_FOR_THE_SAME = {
    "ssid": {"name": "net"},
    "security": {"security": 3},
    "band": {"band": 3},
    "hidden": {"broadcast": True},
    "vlan_id": {"vlanEnable": True, "vlanId": 30},
}


@pytest.mark.parametrize("field", _SENT_FOR_THE_SAME)
async def test_a_request_for_one_field_is_sent_though_the_record_has_it(monkeypatch, field):
    """E1064, review: a script asks for WPA2 alone. The network was opened on the controller
    since the last sync, FreeSDN's record still says WPA2, and the answer was "synced" with
    nothing sent."""
    wifi = _stored_wifi(security="wpa2_personal", vlan_id=30)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **{field: getattr(wifi, field)})

    (config,) = adapter.updates
    assert config.items() >= _SENT_FOR_THE_SAME[field].items()
    assert out.controller_synced is True and _left(wifi) == {}


@pytest.mark.parametrize("number", [4, 5, 6])
async def test_a_band_freesdn_cannot_read_is_not_written_back(monkeypatch, number):
    """E1101: FreeSDN knows no name for these numbers. It showed them as 2.4 and 5 GHz, and
    a rename, whose form sends the band back, put the SSID there."""
    from app.adapters.omada.adapter import OmadaAdapter

    read = OmadaAdapter._normalize_ssid({"id": "s", "name": "net", "band": number}).band
    wifi = _stored_wifi(security="wpa2_personal", band=read)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **_form(wifi, ssid="renamed"))

    assert adapter.updates == [{"name": "renamed"}]
    assert out.band == "unknown"


async def test_an_old_page_does_not_write_the_band_it_could_not_read(monkeypatch):
    """E1273: a page of beta.3 still open after the upgrade shows such a band as "both" and
    sends every field, so a rename put the SSID on 2.4 and 5 GHz."""
    wifi = _stored_wifi(security="wpa2_personal", band="unknown")
    adapter = _RecordingAdapter()

    form = {**_form(wifi, ssid="renamed"), "band": "both"}
    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, **form)

    assert adapter.updates == [{"name": "renamed"}]
    assert out.band == "unknown" and out.controller_synced is True


async def test_both_bands_can_be_chosen_for_a_band_freesdn_cannot_read(monkeypatch):
    """The other side of E1273: a request that names the band alone asks for it."""
    wifi = _stored_wifi(security="wpa2_personal", band="unknown")
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, band="both")

    assert len(adapter.updates) == 1 and out.band == "both"


async def test_unknown_is_not_stored_as_a_band(monkeypatch):
    """E1273: "unknown" is an answer. A network without a controller was saved with it;
    sent back unchanged it is no edit."""
    monkeypatch.setattr(net, "_wifi_goes_to_a_controller", AsyncMock(return_value=False))
    answer = {"controller_synced": True, "controller_warning": None}
    monkeypatch.setattr(net, "_push_wifi_to_controller", AsyncMock(return_value=answer))
    wifi = _stored_wifi(controller_id=None, external_id=None, band="5ghz")

    with pytest.raises(HTTPException) as refused:
        await _patch_wifi(monkeypatch, wifi, _RecordingAdapter(), band="unknown", ssid="new")

    assert refused.value.status_code == 422 and "2.4ghz" in refused.value.detail
    assert (wifi.band, wifi.ssid) == ("5ghz", "net")

    wifi.band = "unknown"
    out, _session = await _patch_wifi(
        monkeypatch, wifi, _RecordingAdapter(), band="unknown", ssid="new"
    )
    assert (out.band, out.ssid) == ("unknown", "new")


async def test_a_band_without_a_known_number_is_refused_before_saving(monkeypatch):
    """E1101: 6 GHz alone was sent as 7, all three bands, and answered as synced."""
    wifi = _stored_wifi(security="wpa2_personal")
    adapter = _RecordingAdapter()

    with pytest.raises(HTTPException) as refused:
        await _patch_wifi(monkeypatch, wifi, adapter, band="6ghz")

    assert refused.value.status_code == 422 and "6ghz" in refused.value.detail
    assert wifi.band == "both" and adapter.updates == []
    with pytest.raises(net.ControllerRefusedError):
        net._map_band_to_omada("unknown")


async def test_a_new_password_keeps_the_wpa_version_the_controller_has(monkeypatch):
    """E1064: a password sent FreeSDN's older WPA version, band and VLAN along. The key is
    sent with a personal security, as an SSID that is open by now would stay open."""
    wifi = _stored_wifi(security="wpa2_personal", vlan_id=30)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, password="test-key-1")

    assert adapter.updates == [{"security": 3, "pskSetting": {"securityKey": "test-key-1"}}]
    assert out.controller_synced is True


async def test_the_ledger_records_what_an_edit_sends(monkeypatch):
    """E1064: the record of a rename named a security and a VLAN it had not sent."""
    wifi = _stored_wifi(security="wpa2_personal", vlan_id=30)
    recorded = []

    async def keep(_db, **kwargs):
        recorded.append(kwargs["payload"])
        return await kwargs["perform"]()

    # ``_no_chokepoint`` puts this name in place of the real chokepoint.
    monkeypatch.setitem(globals(), "_straight_through", keep)
    await _patch_wifi(monkeypatch, wifi, _RecordingAdapter(), ssid="renamed")

    assert recorded == [{"ssid": "renamed", "password": None}]


async def test_a_unifi_edit_is_not_shown_as_synced(monkeypatch):
    """FreeSDN's UniFi adapter has no SSID update for this page: the edit is saved, answered
    unsynced, and stays noted as unsent; saving the form as it was has nothing to send."""
    from app.adapters.unifi.adapter import UniFiAdapter

    unifi = UniFiAdapter(host="192.0.2.1", username="admin", password="x", verify_ssl=False)
    adapter = _FakeAdapter()
    adapter.update_ssid = unifi.update_ssid
    wifi = _stored_wifi(security="wpa2_personal")

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=30)
    assert out.controller_synced is False and out.controller_warning
    assert wifi.wifi_metadata == {net._WIFI_UNSENT: ["vlan_id"]}

    again, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=30)
    assert again.controller_synced is False

    untouched = _stored_wifi(security="wpa2_personal", vlan_id=30)
    out, _session = await _patch_wifi(monkeypatch, untouched, adapter, **_form(untouched))
    assert out.controller_synced is True


async def test_the_reply_names_vlans_that_are_not_one_number(monkeypatch):
    """E1072: a network with several VLANs was answered like one without any. The text is
    the last sync's, so it goes once FreeSDN has set the VLAN itself."""
    wifi = _stored_wifi(security="wpa2_personal", wifi_metadata={"vlan_in_force": "10,20"})
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, ssid="renamed")
    assert (out.vlan_id, out.vlan_in_force) == (None, "10,20")

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=40)
    assert (out.vlan_id, out.vlan_in_force) == (40, None)

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=None)
    assert (out.vlan_id, out.vlan_in_force) == (None, None)


async def test_the_vlans_in_force_stay_named_until_the_controller_takes_another(monkeypatch):
    """E1072, review: the controller refused VLAN 40, and until the next sync nothing said
    that 10 and 20 were still in force."""
    from app.adapters.base import AdapterResult

    wifi = _stored_wifi(security="wpa2_personal", wifi_metadata={"vlan_in_force": "10,20"})
    adapter = _RecordingAdapter()
    with monkeypatch.context() as patched:
        refuse = AsyncMock(return_value=AdapterResult.fail("refused"))
        patched.setattr(adapter, "update_ssid", refuse)
        out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=40)
    assert out.controller_synced is False
    assert (out.vlan_id, out.vlan_in_force) == (40, "10,20")

    # The page's next save, with nothing changed on it, sends the VLAN again.
    out, _session = await _patch_wifi(monkeypatch, wifi, adapter)
    assert _vlan_sent(adapter) == {"vlanEnable": True, "vlanId": 40}
    assert (out.vlan_id, out.vlan_in_force) == (40, None)


@pytest.mark.parametrize(
    ("before", "asked", "reads"),
    [(30, 40, (40, "30")), (30, None, (None, "30")), (None, 40, (40, ""))],
    ids=["another-vlan", "no-vlan", "a-first-vlan"],
)
async def test_a_refused_change_of_a_single_vlan_does_not_read_as_done(
    monkeypatch, before, asked, reads
):
    """E1272: the controller refused VLAN 40 for a network on VLAN 30. FreeSDN then answered
    40 with nothing beside it, as for a change that was made, until the next sync."""
    from app.adapters.base import AdapterResult

    wifi = _stored_wifi(security="wpa2_personal", vlan_id=before)
    adapter = _RecordingAdapter()
    with monkeypatch.context() as patched:
        refuse = AsyncMock(return_value=AdapterResult.fail("refused"))
        patched.setattr(adapter, "update_ssid", refuse)
        out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=asked)
        assert out.controller_synced is False
        assert (out.vlan_id, out.vlan_in_force) == reads

        # Refused again with another number: the first one is still in force.
        out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=50)
        assert (out.vlan_id, out.vlan_in_force) == (50, str(before or ""))

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=asked)
    assert out.controller_synced is True
    assert (out.vlan_id, out.vlan_in_force) == (asked, None) and _left(wifi) == {}


async def test_an_edit_after_a_create_that_worked_sends_only_itself(monkeypatch):
    """E1075: the VLAN of a new SSID counted as not sent, so a rename before the next sync
    wrote it again, over a VLAN changed on the controller by then."""
    from app.adapters.base import AdapterResult

    class _CreatingAdapter(_RecordingAdapter):
        async def create_ssid(self, config):
            return AdapterResult.ok({"id": "ssid-new"})

    adapter, made = _CreatingAdapter(), []
    controller = SimpleNamespace(id=uuid4(), controller_type="omada")
    monkeypatch.setattr(net, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(net, "_refuse_a_second_ssid", AsyncMock())
    monkeypatch.setattr(net, "_site_controller", AsyncMock(return_value=controller))
    monkeypatch.setattr(net, "_get_adapter_for_controller", AsyncMock(return_value=adapter))
    _no_chokepoint(monkeypatch, net)
    session = _patch_session(_stored_wifi())
    session.execute.return_value.scalar_one_or_none = MagicMock(return_value=controller)
    session.scalars = AsyncMock(return_value=[])  # no VLAN record names a site
    session.add = made.append
    data = net.WifiNetworkCreate(
        site_id=str(uuid4()), ssid="net", vlan_id=30, password="test-key-1"
    )

    out = await net.create_wifi(data, session, _unrestricted_user(uuid4()))
    assert out.controller_synced is True and out.external_id == "ssid-new"
    (wifi,) = made
    wifi.id = uuid4()

    await _patch_wifi(monkeypatch, wifi, adapter, ssid="renamed")

    assert adapter.updates == [{"name": "renamed"}]


async def test_a_vlan_saved_while_a_sync_ran_stays(monkeypatch):
    """The sync had read VLAN 100, held the controller's turn, and wrote its records while
    the new VLAN waited: the next rename sent 100 again."""
    wifi = _stored_wifi(vlan_id=100, wifi_metadata={"vlan_id": 100})
    adapter, session_of = _RecordingAdapter(), _patch_session
    before_the_sync = [True]

    async def refresh(row, **_lock):
        if adapter.updates and before_the_sync:
            before_the_sync.clear()
            row.vlan_id, row.wifi_metadata = 100, {"vlan_id": 100, "wlan_group_id": "g"}

    def session_with_a_sync(row):
        session = session_of(row)
        session.refresh = refresh
        return session

    monkeypatch.setitem(globals(), "_patch_session", session_with_a_sync)

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=200)
    assert (out.vlan_id, wifi.vlan_id, before_the_sync) == (200, 200, [])

    await _patch_wifi(monkeypatch, wifi, adapter, ssid="renamed")
    assert _vlan_sent(adapter) == {}


async def test_a_vlan_the_controller_refused_goes_out_with_the_next_save(monkeypatch):
    """100 to 200 is done, back to 100 is refused, and the form is saved again: the record
    says 100 by then, so nothing is changed in FreeSDN, and the controller still has 200."""
    from app.adapters.base import AdapterResult

    wifi = _stored_wifi(vlan_id=100, wifi_metadata={"vlan_id": 100})
    adapter = _RecordingAdapter()
    await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=200)

    async def refuse(ssid_id, config):
        return AdapterResult.fail("refused")

    with monkeypatch.context() as patched:
        patched.setattr(adapter, "update_ssid", refuse)
        out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=100)
        assert out.controller_synced is False and wifi.vlan_id == 100

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, vlan_id=100)

    assert out.controller_synced is True
    assert _vlan_sent(adapter) == {"vlanEnable": True, "vlanId": 100}


async def test_a_wifi_kept_only_in_freesdn_saves_every_setting(monkeypatch):
    wifi = _stored_wifi(controller_id=None, site_id=None, external_id=None)
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, client_isolation=True)

    assert wifi.client_isolation is True and adapter.updates == []
    assert out.controller_synced is True


@pytest.mark.parametrize(
    ("security", "version"),
    [
        ("wpa_personal", 1),
        ("wpa2_personal", 2),
        ("wpa_wpa2_personal", 3),
        ("wpa2_wpa3_personal", 4),
    ],
)
async def test_an_omada_ssid_is_sent_the_key_version_of_its_security(
    monkeypatch, security, version
):
    """Every personal security went out as Omada security 3 with no version, which the
    controller makes WPA2. The versions are the 6.3 web UI's for a 2.4/5 GHz SSID (lab
    6.3.0.111), the ones the reader names the same."""
    wifi = _stored_wifi(security="open")
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(
        monkeypatch, wifi, adapter, security=security, password="test-key-1"
    )

    sent = adapter.updates[0]
    assert sent["pskSetting"] == {"versionPsk": version, "securityKey": "test-key-1"}
    assert "pmfMode" not in sent  # the client keeps the SSID's own PMF
    assert out.controller_synced is True


@pytest.mark.parametrize(
    "security", ["wpa3_personal", "wpa2_enterprise", "wpa3_enterprise", "ppsk"]
)
async def test_a_security_the_controller_cannot_be_sent_is_refused_and_not_saved(
    monkeypatch, security
):
    """WPA3-only has no recorded form on a 2.4/5 GHz SSID, and an enterprise SSID needs a
    RADIUS profile FreeSDN does not send (its old value 4 is PPSK on Omada): refused,
    never made as something weaker."""
    wifi = _stored_wifi(security="wpa2_personal")
    adapter = _RecordingAdapter()

    with pytest.raises(HTTPException) as exc:
        await _patch_wifi(monkeypatch, wifi, adapter, security=security)

    assert exc.value.status_code == 422 and security in exc.value.detail
    assert wifi.security == "wpa2_personal" and adapter.updates == []


@pytest.mark.parametrize("security", ["wpa2_enterprise", "ppsk"])
async def test_a_rename_of_an_enterprise_ssid_is_refused_before_saving(monkeypatch, security):
    """The controller takes an SSID only whole, and no recording holds an enterprise one: its
    rename is refused before it is saved, not after. A PPSK SSID too (SORT row 60): the edit
    form sends its ppsk back unchanged, and it is never sent as another mode."""
    wifi = _stored_wifi(security=security)
    adapter = _RecordingAdapter()

    with pytest.raises(HTTPException) as exc:
        await _patch_wifi(monkeypatch, wifi, adapter, ssid="renamed")

    assert exc.value.status_code == 422
    assert wifi.ssid == "net" and adapter.updates == []


async def test_a_change_to_a_personal_security_without_a_key_is_refused(monkeypatch):
    """An open SSID has no key on the controller, which refuses a key version alone:
    the change was saved and refused after."""
    wifi = _stored_wifi(security="open")
    adapter = _RecordingAdapter()

    with pytest.raises(HTTPException) as exc:
        await _patch_wifi(monkeypatch, wifi, adapter, security="wpa2_wpa3_personal")

    assert exc.value.status_code == 422 and "needs a password" in exc.value.detail
    assert wifi.security == "open" and adapter.updates == []


async def test_a_personal_ssid_changes_its_wpa_version_with_the_key_it_has(monkeypatch):
    wifi = _stored_wifi(security="wpa2_personal")
    adapter = _RecordingAdapter()

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, security="wpa2_wpa3_personal")

    assert adapter.updates[0]["pskSetting"] == {"versionPsk": 4}
    assert out.controller_synced is True


async def test_a_wifi_kept_only_in_freesdn_takes_any_security(monkeypatch):
    wifi = _stored_wifi(security="wpa2_personal", controller_id=None)
    adapter = _RecordingAdapter()
    monkeypatch.setattr(net, "_site_controller", AsyncMock(return_value=None))

    out, _session = await _patch_wifi(monkeypatch, wifi, adapter, security="wpa3_personal")

    assert wifi.security == "wpa3_personal" and adapter.updates == []
    assert out.controller_synced is True


async def _create_wifi(monkeypatch, *, goes_to_a_controller=True, **fields):
    monkeypatch.setattr(net, "_verify_site_grant", MagicMock())
    monkeypatch.setattr(
        net, "_wifi_goes_to_a_controller", AsyncMock(return_value=goes_to_a_controller)
    )
    async def pushed(_session, wifi, **_):
        if goes_to_a_controller:
            wifi.controller_id = uuid4()  # as the push stores the site's controller
        return {"controller_synced": True, "controller_warning": None}

    push = AsyncMock(side_effect=pushed)
    monkeypatch.setattr(net, "_push_wifi_to_controller", push)
    monkeypatch.setattr(net, "_refuse_a_second_ssid", AsyncMock(), raising=False)
    session = MagicMock()
    session.execute = AsyncMock(
        return_value=MagicMock(scalar_one_or_none=MagicMock(return_value=uuid4()))
    )
    session.add = MagicMock()
    session.commit = AsyncMock()
    session.refresh = AsyncMock()
    data = net.WifiNetworkCreate(site_id=str(uuid4()), ssid="net", **fields)
    out = await net.create_wifi(data, session, _unrestricted_user(uuid4()))
    return out, session, push


@pytest.mark.parametrize(
    ("fields", "why"),
    [
        ({"security": "wpa3_personal"}, "6 GHz"),
        ({"security": "wpa2_enterprise"}, "RADIUS"),
        ({"security": "ppsk"}, "a key for each client"),
        ({"security": "wpa2_wpa3_personal"}, "needs a password"),
        ({"enabled": False, "password": "test-key-1"}, "turned off"),
    ],
    ids=["wpa3", "enterprise", "ppsk", "no-key", "off"],
)
async def test_a_new_ssid_the_controller_cannot_be_sent_is_refused_before_saving(
    monkeypatch, fields, why
):
    """A create saved the row first and answered a sync warning; an
    SSID made off was made on, as the create never sent it."""
    with pytest.raises(HTTPException) as exc:
        await _create_wifi(monkeypatch, **fields)

    assert exc.value.status_code == 422 and why in exc.value.detail


async def test_a_new_ssid_is_saved_and_pushed_when_the_controller_can_take_it(monkeypatch):
    out, session, push = await _create_wifi(
        monkeypatch, security="wpa2_wpa3_personal", password="test-key-1"
    )

    session.commit.assert_awaited()
    push.assert_awaited()
    assert out.controller_synced is True


@pytest.mark.parametrize(
    ("asked", "named"),
    [
        ({"client_isolation": True}, "client isolation"),
        (
            {"client_isolation": True, "band_steering": True, "rate_limit_enabled": True},
            "client isolation, band steering and rate limit",
        ),
        ({}, None),
    ],
    ids=["isolation", "three", "none"],
)
async def test_a_new_ssid_names_the_settings_that_were_not_sent(monkeypatch, asked, named):
    """E1541: it was answered as synced, and the clients could reach each other."""
    fields = {"security": "wpa2_personal", "password": "test-key-1", **asked}
    out, _session, _push = await _create_wifi(monkeypatch, **fields)

    assert out.controller_synced is (named is None)
    if named:
        assert f"has the SSID, but not its {named}: FreeSDN does not" in out.controller_warning
    else:
        assert out.controller_warning is None


async def test_a_new_ssid_kept_only_in_freesdn_is_saved_as_asked(monkeypatch):
    out, session, push = await _create_wifi(
        monkeypatch, goes_to_a_controller=False, security="wpa3_personal", enabled=False
    )

    session.commit.assert_awaited()
    assert out.security == "wpa3_personal" and out.enabled is False


async def test_a_push_of_a_security_the_controller_cannot_take_is_refused():
    with pytest.raises(net.ControllerRefusedError) as exc:
        net._omada_key_settings("wpa3_personal", "test-key-1")

    assert exc.value.status_code == 422


def test_every_key_version_sent_reads_back_as_the_same_security():
    from app.adapters.omada.adapter import OmadaAdapter

    for security, version in net._OMADA_KEY_VERSIONS.items():
        row = {"id": "s", "name": "n", "security": 3, "pskSetting": {"versionPsk": version}}
        assert OmadaAdapter._normalize_ssid(row).security == security


class _RefusingToggleAdapter(_FakeAdapter):
    async def toggle_ssid(self, ssid_id, enabled):
        from app.adapters.base import AdapterResult

        return AdapterResult.fail("This controller does not turn an SSID on or off")


async def test_a_refused_toggle_keeps_the_ssids_state(monkeypatch):
    """A refused toggle was saved anyway: FreeSDN showed the SSID off while it kept
    broadcasting."""
    wifi = _stored_wifi(enabled=True)
    monkeypatch.setattr(
        net, "_get_adapter_for_controller", AsyncMock(return_value=_RefusingToggleAdapter())
    )
    monkeypatch.setattr(net, "_verify_site_grant", MagicMock())
    _no_chokepoint(monkeypatch, net)
    session = _patch_session(wifi)

    out = await net.toggle_wifi(
        str(wifi.id), net.WifiToggleIn(enabled=False), session, _unrestricted_user(uuid4())
    )

    assert out.controller_synced is False and "does not turn" in out.controller_warning
    assert wifi.enabled is True and out.enabled is True
    session.commit.assert_not_awaited()
