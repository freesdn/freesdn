# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
Tests for CamerasBackupContributor (enterprise backup chapter).

Same FakeAsyncSession approach as the VoIP contributor tests (no live
Postgres in the unit env). Covers redaction, collect shape + secret
exclusion, and restore tenant/FK guards (now via the shared
``restore_records`` helper).
"""

from __future__ import annotations

from collections import deque
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest

from app.modules.cameras.backup import CamerasBackupContributor, _redact
from app.services.backup_contributors import (
    BackupContributor,
    ContributorPayload,
)


class _Result:
    def __init__(self, rows): self._rows = rows
    def scalars(self): return self
    def all(self): return self._rows


class FakeAsyncSession:
    def __init__(self, *, execute_results=None, store=None):
        self._q = deque(execute_results or [])
        self._store = store or {}
        self.added: list[Any] = []
        self.flush_count = 0
        self.is_active = True

    def begin_nested(self):
        # Shape-only unit double: transaction/refresh behavior is qualified by
        # the real PostgreSQL contributor cases, never by this context manager.
        return nullcontext()

    async def execute(self, _q): return _Result(self._q.popleft() if self._q else [])
    async def get(self, model_cls, pk, *, populate_existing=False, with_for_update=None): return self._store.get((model_cls.__name__, str(pk)))
    def add(self, obj): self.added.append(obj)
    async def flush(self): self.flush_count += 1


# ── redaction ────────────────────────────────────────────────────────────


class TestRedact:
    def test_drops_secrets_recursively(self) -> None:
        out = _redact({
            "rtsp_url": "rtsp://x",
            "password": "p",
            "nested": {"onvif_password": "q", "fps": 30},
            "list": [{"admin_password": "z", "ok": 1}],
        })
        assert out == {
            "rtsp_url": "rtsp://x",
            "nested": {"fps": 30},
            "list": [{"ok": 1}],
        }


def test_protocol() -> None:
    c = CamerasBackupContributor()
    assert isinstance(c, BackupContributor)
    assert c.contributor_id == "cameras"
    assert c.depends_on == ("core",)


# ── collect ──────────────────────────────────────────────────────────────


def _nvr(org, site, **kw):
    base = {
        "id": uuid4(), "site_id": site, "controller_id": None, "organization_id": org,
        "name": "NVR-1", "description": None, "ip_address": "10.0.0.9", "port": 80,
        "mac_address": None, "vendor": "hikvision", "model": "DS-7608",
        "firmware_version": "4.0", "serial_number": "SN1", "device_type": "hikvision",
        "username": "admin", "external_device_id": "EXT1", "channel_count": 8,
        "settings": {"tz": "UTC", "password": "LEAK"},
    }
    base.update(kw)
    return SimpleNamespace(**base)


def _cam(org, site, **kw):
    base = {
        "id": uuid4(), "site_id": site, "nvr_id": None, "controller_id": None,
        "organization_id": org, "channel_id": 1, "name": "Lobby", "description": None,
        "camera_type": "ip_camera", "ip_address": "10.0.0.20", "port": 554,
        "web_port": None,
        "mac_address": None, "vendor": "hikvision", "model": "DS-2CD",
        "firmware_version": "5.0", "serial_number": "C1",
        "rtsp_main_stream": "rtsp://main", "rtsp_sub_stream": None, "snapshot_url": None,
        "device_type": "hikvision", "username": "admin",
        "has_ptz": False, "has_audio": True, "has_two_way_audio": False, "has_ir": True,
        "resolution_width": 1920, "resolution_height": 1080,
        "motion_detection_enabled": True, "location": "Lobby", "floor": "1",
        "settings": {"codec": "h265", "rtsp_password": "LEAK"},
    }
    base.update(kw)
    return SimpleNamespace(**base)


class TestCollect:
    @pytest.mark.asyncio
    async def test_shape_counts_and_secret_exclusion(self) -> None:
        org, site = uuid4(), uuid4()
        nvr = _nvr(org, site)
        cam = _cam(org, site)
        grp = SimpleNamespace(
            id=uuid4(), organization_id=org, name="G", description=None,
            color="#fff", icon="folder", sort_order=0, is_default=False,
        )
        member = SimpleNamespace(
            id=uuid4(), group_id=grp.id, camera_id=cam.id, sort_order=0,
        )
        view = SimpleNamespace(
            id=uuid4(), organization_id=org, user_id=None, name="V",
            description=None, layout="2x2", camera_ids=[cam.id],
            filters={"secret": "drop", "q": "keep"}, is_default=False,
            is_shared=True, sort_order=0,
        )
        tmpl = SimpleNamespace(
            id=uuid4(), organization_id=org, name="24x7", description=None,
            is_builtin=False, schedule={"days": 7},
        )
        # collect order: nvrs, cameras, groups, (members if groups),
        # views, templates
        session = FakeAsyncSession(execute_results=[
            [nvr], [cam], [grp], [member], [view], [tmpl],
        ])

        payload = await CamerasBackupContributor().collect(session, org, {})
        assert isinstance(payload, ContributorPayload)
        assert payload.counts == {
            "nvrs": 1, "cameras": 1, "camera_groups": 1,
            "camera_group_members": 1, "camera_views": 1,
            "recording_schedule_templates": 1,
        }

        # No credential columns serialized.
        nvr_out = payload.data["nvrs"][0]
        cam_out = payload.data["cameras"][0]
        assert "password_encrypted" not in nvr_out
        assert "password_encrypted" not in cam_out
        # username (non-secret) IS carried.
        assert nvr_out["username"] == "admin"
        # settings secrets stripped.
        assert "password" not in nvr_out["settings"]
        assert nvr_out["settings"]["tz"] == "UTC"
        assert "rtsp_password" not in cam_out["settings"]
        assert cam_out["settings"]["codec"] == "h265"
        # view filters redacted.
        assert "secret" not in payload.data["camera_views"][0]["filters"]
        assert payload.data["camera_views"][0]["filters"]["q"] == "keep"

    @pytest.mark.asyncio
    async def test_no_groups_skips_member_query(self) -> None:
        org = uuid4()
        # nvrs, cameras, groups(empty), views, templates → 5 results
        # (member query skipped when no groups).
        session = FakeAsyncSession(execute_results=[[], [], [], [], []])
        payload = await CamerasBackupContributor().collect(session, org, {})
        assert payload.counts["camera_group_members"] == 0

    @staticmethod
    async def _collected(cam: Any, options: dict[str, Any]) -> dict[str, Any]:
        session = FakeAsyncSession(execute_results=[[], [cam], [], [], []])
        payload = await CamerasBackupContributor().collect(session, uuid4(), options)
        return payload.data["cameras"][0]

    async def test_the_web_port_is_backed_up(self) -> None:
        """E173: it was left out, so a restored camera on another web port than 80 was
        called on 80. The restore takes every column it is given."""
        out = await self._collected(_cam(uuid4(), uuid4(), web_port=8080), {})
        assert (out["web_port"], out["port"]) == (8080, 554)

    async def test_a_config_snapshot_carries_no_login_of_a_stream(self) -> None:
        """E174: the snapshot says it holds no secrets, and carried the login typed into a
        stream address, a password in its query, and the stream encryption key."""
        cam = _cam(
            uuid4(),
            uuid4(),
            rtsp_main_stream="rtsp://viewer:hunter2@10.0.0.20:554/Streaming/Channels/101",
            rtsp_sub_stream="rtsp://10.0.0.20:554/live?channel=1&password=hunter2",
            snapshot_url="http://10.0.0.20/picture",
            settings={"codec": "h265", "stream_encryption_key": "hunter2"},
            password_encrypted=None,
        )
        out = await self._collected(cam, {})
        assert "hunter2" not in str(out)
        assert out["rtsp_main_stream"] == "rtsp://10.0.0.20:554/Streaming/Channels/101"
        assert out["snapshot_url"] == "http://10.0.0.20/picture"
        # Left out, not null: a restore over the camera keeps the address it has.
        assert "rtsp_sub_stream" not in out
        assert out["settings"] == {"codec": "h265"}

        vault = await self._collected(cam, {"include_secrets": True})
        assert vault["rtsp_main_stream"] == cam.rtsp_main_stream
        assert vault["rtsp_sub_stream"] == cam.rtsp_sub_stream
        assert vault["settings"]["stream_encryption_key"] == "hunter2"


# ── restore ──────────────────────────────────────────────────────────────


class TestRestore:
    def _payload(self, data): return ContributorPayload(
        schema_version="1.0.0", counts={}, data=data, metadata={},
    )

    @pytest.mark.asyncio
    async def test_cross_tenant_nvr_rejected(self) -> None:
        org, org_site, foreign_site = uuid4(), uuid4(), uuid4()
        # restore execute order: org sites, org controllers, users
        session = FakeAsyncSession(execute_results=[[org_site], [], []])
        data = {
            "nvrs": [{"id": str(uuid4()), "site_id": str(foreign_site),
                      "organization_id": str(org), "name": "Evil",
                      "ip_address": "1.2.3.4"}],
            "cameras": [], "camera_groups": [], "camera_group_members": [],
            "camera_views": [], "recording_schedule_templates": [],
        }
        result = await CamerasBackupContributor().restore(
            session, org, self._payload(data), dry_run=False, options={},
        )
        assert result.skipped["nvrs"] == 1
        assert result.created["nvrs"] == 0
        assert any("cross-tenant" in w for w in result.warnings)
        assert session.added == []

    @pytest.mark.asyncio
    async def test_camera_nvr_id_nulled_when_nvr_missing(self) -> None:
        org, site = uuid4(), uuid4()
        ghost_nvr = uuid4()
        session = FakeAsyncSession(execute_results=[[site], [], []])
        data = {
            "nvrs": [],  # no NVRs restored
            "cameras": [{"id": str(uuid4()), "site_id": str(site),
                         "nvr_id": str(ghost_nvr),
                         "organization_id": str(org),
                         "name": "Cam", "ip_address": "10.0.0.20"}],
            "camera_groups": [], "camera_group_members": [],
            "camera_views": [], "recording_schedule_templates": [],
        }
        await CamerasBackupContributor().restore(
            session, org, self._payload(data), dry_run=False, options={},
        )
        cam_instances = [o for o in session.added if type(o).__name__ == "Camera"]
        assert len(cam_instances) == 1
        # nvr_id was nulled because the NVR wasn't restored.
        assert cam_instances[0].nvr_id is None

    @pytest.mark.asyncio
    async def test_orphan_group_member_skipped(self) -> None:
        org, site = uuid4(), uuid4()
        good_group = uuid4()
        good_cam = uuid4()
        missing_cam = uuid4()
        session = FakeAsyncSession(execute_results=[[site], [], []])
        data = {
            "nvrs": [],
            "cameras": [{"id": str(good_cam), "site_id": str(site),
                         "organization_id": str(org), "name": "Cam",
                         "ip_address": "10.0.0.20"}],
            "camera_groups": [{"id": str(good_group),
                               "organization_id": str(org), "name": "G"}],
            "camera_group_members": [
                # references a camera that wasn't restored → orphan
                {"id": str(uuid4()), "group_id": str(good_group),
                 "camera_id": str(missing_cam)},
            ],
            "camera_views": [], "recording_schedule_templates": [],
        }
        result = await CamerasBackupContributor().restore(
            session, org, self._payload(data), dry_run=False, options={},
        )
        assert result.created["camera_group_members"] == 0
        assert result.skipped["camera_group_members"] == 1
        assert any("orphan" in w.lower() for w in result.warnings)

    @pytest.mark.asyncio
    async def test_force_org_on_insert(self) -> None:
        """An omitted organization is filled from the authorized target.

        Explicit foreign claims are rejected by the real PostgreSQL negative
        cases; they must not be silently rewritten into this organization.
        """
        org, site = uuid4(), uuid4()
        session = FakeAsyncSession(execute_results=[[site], [], []])
        data = {
            "nvrs": [], "cameras": [],
            "camera_groups": [{"id": str(uuid4()),
                               "name": "G"}],
            "camera_group_members": [],
            "camera_views": [], "recording_schedule_templates": [],
        }
        await CamerasBackupContributor().restore(
            session, org, self._payload(data), dry_run=False, options={},
        )
        grp = [o for o in session.added if type(o).__name__ == "CameraGroup"][0]
        # Missing organization_id is filled from the authorized target.
        assert grp.organization_id == org

    @pytest.mark.asyncio
    async def test_dry_run_writes_nothing(self) -> None:
        org, site = uuid4(), uuid4()
        session = FakeAsyncSession(execute_results=[[site], [], []])
        data = {
            "nvrs": [{"id": str(uuid4()), "site_id": str(site),
                      "organization_id": str(org), "name": "NVR",
                      "ip_address": "10.0.0.9"}],
            "cameras": [], "camera_groups": [], "camera_group_members": [],
            "camera_views": [], "recording_schedule_templates": [],
        }
        result = await CamerasBackupContributor().restore(
            session, org, self._payload(data), dry_run=True, options={},
        )
        assert result.created["nvrs"] == 1
        assert result.status == "dry_run_ok"
        assert session.added == []
