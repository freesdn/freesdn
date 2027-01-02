# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""TrueNAS adapter constants — endpoint paths and limits.

TrueNAS exposes a stable REST API at ``/api/v2.0/`` on both SCALE
and CORE. Endpoints used by the read-only foundation are listed
here so the client + tests can share a single source of truth.

NOTE on auth: TrueNAS supports two auth modes:

  1. API key in ``Authorization: Bearer <key>`` header — preferred
     for service-to-service (key is generated in Settings → API Keys).
  2. Username + password basic auth — works but ties the integration
     to a UI account and bypasses key revocation policy.

This adapter accepts both via the BaseAdapter ``password`` slot. If
``api_key`` is provided in the kwargs dict, the client uses Bearer
auth; otherwise it sends a password that has the form of a key as one first,
and with HTTP Basic and the username when the box answers 401 or it has not.
"""

from __future__ import annotations

# Base path — versioned. v2.0 has been the stable surface since
# FreeNAS 11.3; v3.0 is in development on SCALE but not GA.
API_BASE = "/api/v2.0"

# Read-only endpoint paths (no trailing slash — httpx handles that).
EP_SYSTEM_INFO = f"{API_BASE}/system/info"
EP_SYSTEM_STATE = f"{API_BASE}/system/state"
EP_POOL = f"{API_BASE}/pool"
EP_DATASET = f"{API_BASE}/pool/dataset"
EP_SNAPSHOT = f"{API_BASE}/zfs/snapshot"
EP_DISK = f"{API_BASE}/disk"
EP_SHARING_NFS = f"{API_BASE}/sharing/nfs"
EP_SHARING_SMB = f"{API_BASE}/sharing/smb"

# Auth probe — cheapest authenticated GET available.
EP_AUTH_CHECK = f"{API_BASE}/system/state"

# ---------------------------------------------------------------------------
# WebSocket JSON-RPC API (TrueNAS 25.04+ / 26.0)
# ---------------------------------------------------------------------------
# 25.04 (Fangtooth) deprecated REST v2.0; 25.10 / 26.0 removed it
# (``/api/v2.0/*`` → 404). The supported surface is a JSON-RPC 2.0 API
# over a WebSocket at ``/api/current``. NOTE: API keys MUST be used over
# ``wss://`` — TrueNAS auto-revokes a key the moment it's seen on a
# plaintext (``ws://``) connection, so the WS client is TLS-only.
WS_PATH = "/api/current"

# JSON-RPC method names (read-only surface). Query methods take
# ``[query-filters, query-options]``; we pass ``[]`` for "all".
WS_METHOD_SYSTEM_INFO = "system.info"
WS_METHOD_POOLS = "pool.query"
WS_METHOD_DATASETS = "pool.dataset.query"
WS_METHOD_DISKS = "disk.query"
WS_METHOD_SNAPSHOTS = "pool.snapshot.query"
WS_METHOD_SNAPSHOTS_LEGACY = "zfs.snapshot.query"  # pre-25.x method name
# Richer health surface (25.x):
WS_METHOD_ALERTS = "alert.list"
WS_METHOD_DISK_TEMPS = "disk.temperatures"
WS_METHOD_SERVICES = "service.query"
WS_METHOD_SNAPSHOT_TASKS = "pool.snapshottask.query"
WS_METHOD_REPLICATION = "replication.query"
WS_METHOD_CLOUDSYNC = "cloudsync.query"

# ---------------------------------------------------------------------------
# Write surface (v2 — Fabric storage.store_blob).
# ---------------------------------------------------------------------------
# Uploading a file to a dataset is a JOB on SCALE 25.04+/26.0: the bytes are
# streamed over a separate multipart HTTPS POST to ``/_upload`` whose ``data``
# field carries ``{"method": "filesystem.put", "params": [path, opts]}``; the
# POST creates+runs the job and returns its id, which we then poll over WS via
# ``core.get_jobs`` until it leaves the RUNNING/WAITING state. (Verified live
# against S4 / TrueNAS 26.0: ``filesystem.put`` is present with ``job=True``.)
WS_METHOD_FILESYSTEM_PUT = "filesystem.put"
WS_METHOD_CORE_GET_JOBS = "core.get_jobs"

# ---------------------------------------------------------------------------
# Data-plane surface (v3 — TrueNAS as a backup destination).
# ---------------------------------------------------------------------------
# A backup destination needs more than "put": it has to read a backup back,
# check whether one is there, size it, and delete it when retention expires.
# ``filesystem.put`` alone made the appliance write-only, which is the one
# thing a backup target must never be -- a destination you cannot restore from
# is not a backup, it is a copy you will discover is unusable on the worst day.
#
# ``filesystem.get`` is a job like put: it streams over HTTPS from
# ``/_download`` after the job is created. ``filesystem.stat`` and
# ``filesystem.unlink`` are ordinary WS calls.
WS_METHOD_FILESYSTEM_GET = "filesystem.get"
WS_METHOD_FILESYSTEM_STAT = "filesystem.stat"
WS_METHOD_FILESYSTEM_UNLINK = "filesystem.unlink"
WS_METHOD_FILESYSTEM_MKDIR = "filesystem.mkdir"
DOWNLOAD_PATH = "/_download"

# ---------------------------------------------------------------------------
# Management surface (v4 — the writes an operator actually performs).
# ---------------------------------------------------------------------------
# Every one of these is a CONFIGURATION change to the appliance, so unlike the
# data-plane methods above they go through stage_change and the dual gate.
#
# Deliberately absent: snapshot ROLLBACK and dataset DELETE. Both destroy data
# irreversibly -- a rollback discards everything written since the snapshot --
# and "we staged it first" is not sufficient design for an operation whose
# blast radius is the whole dataset. They are worth adding with a per-action
# confirmation and a dry-run that names what would be lost; shipping them as
# ordinary staged writes would be the wrong shape.
WS_METHOD_DATASET_CREATE = "pool.dataset.create"
WS_METHOD_DATASET_DELETE = "pool.dataset.delete"
WS_METHOD_SNAPSHOT_CREATE = "pool.snapshot.create"
WS_METHOD_SNAPSHOT_CREATE_LEGACY = "zfs.snapshot.create"  # pre-25.x name
WS_METHOD_SNAPSHOT_DELETE = "pool.snapshot.delete"
WS_METHOD_SNAPSHOT_DELETE_LEGACY = "zfs.snapshot.delete"
# An operator's scrub: ``pool.scrub.scrub(name, "START")``, a job that lasts as
# long as the scrub. Not ``pool.scrub.run``: that is the scheduler's call, not a
# job, and it scrubs only when the last scrub is older than its threshold (35
# days), so on a new or recently scrubbed pool it did nothing and answered null
# (lab TrueNAS 25.10.8, 2026-12-07) while FreeSDN reported a started scrub.
WS_METHOD_SCRUB = "pool.scrub.scrub"
# A new pool (a job) from disks that are in no pool. ``disk.details`` lists them
# (24.10 and later; ``disk.get_unused`` before), with any exported pool a disk holds.
WS_METHOD_POOL_CREATE = "pool.create"
WS_METHOD_DISK_DETAILS = "disk.details"
WS_METHOD_DISK_UNUSED_LEGACY = "disk.get_unused"
# The fewest data disks per layout, as the TrueNAS pool wizard asks for them.
POOL_LAYOUT_MIN_DISKS: dict[str, int] = {
    "STRIPE": 1,
    "MIRROR": 2,
    "RAIDZ1": 3,
    "RAIDZ2": 4,
    "RAIDZ3": 5,
}
# Creating a pool partitions and formats every disk; empty disks take seconds,
# a large set of real disks can take minutes.
POOL_CREATE_TIMEOUT_SEC = 600.0
UPLOAD_PATH = "/_upload"
# Job-completion polling (seconds). A snapshot JPEG is small, but the appliance
# may be busy; cap the wait so a stuck job surfaces as a timeout, not a hang.
JOB_POLL_INTERVAL_SEC = 1.0
JOB_POLL_TIMEOUT_SEC = 120.0
# How long a started scrub's job is watched for a refusal; it runs on for hours.
SCRUB_REFUSAL_WAIT_SEC = 3.0
# The /_upload multipart POST streams the whole blob, so it needs a MUCH longer
# ceiling than the 30s WS read timeout — a multi-MB blob over a slow link can
# legitimately take minutes. Independent so a slow upload doesn't trip the WS
# read budget (and orphan a half-created job).
UPLOAD_POST_TIMEOUT_SEC = 300.0

# Response size cap — pool/dataset listings on a large appliance with
# hundreds of datasets + many snapshots can be sizable. 50 MB matches
# the headroom Proxmox + OpenWrt clients give for the same reason.
MAX_RESPONSE_BYTES = 50 * 1024 * 1024

# HTTP timeouts (seconds). Connect timeout is shorter than read
# because TrueNAS can be slow to respond on a populated pool listing
# but should accept the TCP handshake immediately.
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_READ_TIMEOUT = 30.0

# TrueNAS counts the logins of an address in windows of a minute (E1877). A task asks again
# for a little longer than one window lasts: each refusal takes TrueNAS up to 10 seconds.
LOGIN_WINDOW_WAIT_SEC = 75.0
LOGIN_RETRY_PAUSE_SEC = 3.0

# Circuit breaker — same defaults as the OpenWrt/Proxmox clients so
# operators see consistent breaker behavior across adapters.
BREAKER_FAILURE_THRESHOLD = 5
BREAKER_RESET_TIMEOUT_SEC = 60.0
