# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Celery Application
================================

Celery configuration for background tasks with:
- Multiple task queues
- Beat scheduler for periodic tasks
- Result backend with expiration
- Task routing by priority
"""

import multiprocessing as _mp
import sys as _sys
from datetime import UTC

from celery import Celery
from celery.schedules import crontab
from kombu.entity import Exchange, Queue

from app.core.config import settings

# Python 3.14 changed the default multiprocessing start method on Linux from
# 'fork' to 'forkserver'. The Celery prefork pool + our scan tasks rely on fork
# semantics — children inherit the already-loaded module registry (see
# tasks/sync.py _ensure_modules_loaded), which a clean forkserver process would
# not have. Pin 'fork' on POSIX to preserve 3.13 behavior; this is a no-op on
# pre-3.14 (fork was already the default) and skipped on Windows/macOS (where
# 'fork' isn't the default and dev uses Celery's solo/threads pool anyway).
if _sys.platform.startswith("linux"):
    try:
        _mp.set_start_method("fork", force=True)
    except (RuntimeError, ValueError):  # pragma: no cover - platform-dependent
        pass

# ===========================================
# Exchange and Queue Configuration
# ===========================================

default_exchange = Exchange("default", type="direct")
discovery_exchange = Exchange("discovery", type="direct")
sync_exchange = Exchange("sync", type="direct")
priority_exchange = Exchange("priority", type="direct")

# Define queues with different priorities
task_queues = (
    # Default queue for general tasks
    Queue("default", default_exchange, routing_key="default"),
    # Discovery queue for device discovery tasks
    Queue("discovery", discovery_exchange, routing_key="discovery"),
    # Sync queue for device state synchronization
    Queue("sync", sync_exchange, routing_key="sync"),
    # Priority queue for time-sensitive tasks.
    #
    # NOTHING IS ROUTED HERE TODAY. It is declared, and every tier's
    # WORKER_QUEUES subscribes to it, but no task declares queue="priority",
    # no beat entry names it, and no apply_async passes it -- so the
    # subscription can never deliver. The one rule that claimed to fill it
    # ("app.tasks.*.high_priority_*") matched zero of the 112 registered task
    # names and was removed rather than left looking wired; see task_routes.
    # Kept as the escape hatch it now honestly is: a caller that needs the
    # quick lane ahead of a saturated "default" passes queue="priority" on
    # apply_async explicitly. Do not delete without also stripping it from
    # WORKER_QUEUES in .env.{lite,pro,max}.example and the compose default at
    # docker-compose.yml:426, or workers will subscribe to a queue that no
    # longer exists in task_queues.
    Queue("priority", priority_exchange, routing_key="priority"),
    # Metrics queue for metrics collection
    Queue("metrics", default_exchange, routing_key="metrics"),
)


# ===========================================
# Create Celery Application
# ===========================================

# Use CELERY_BROKER_URL and CELERY_RESULT_BACKEND if set, otherwise fall back to REDIS_URL
broker_url = settings.CELERY_BROKER_URL or str(settings.REDIS_URL)
result_backend = settings.CELERY_RESULT_BACKEND or str(settings.REDIS_URL)

celery_app = Celery(
    "freesdn",
    broker=broker_url,
    backend=result_backend,
    include=[
        "app.tasks.discovery",
        "app.tasks.sync",
        "app.tasks.metrics",
        "app.tasks.maintenance",
        "app.tasks.analytics",
        "app.tasks.vpn",
        "app.tasks.security_audit",
        "app.tasks.import_export",
        "app.tasks.firmware",
        "app.tasks.agents",
        "app.tasks.correlation",
        "app.tasks.alert_rules",
        "app.tasks.sla",
        "app.tasks.backup",
        # Network device configuration backup (read-only exports, daily).
        "app.tasks.config_backup",
        "app.tasks.reconciliation",
        "app.tasks.bulk_operations",
        "app.modules.gateway.tasks.sync_tasks",
        "app.modules.gateway.tasks.drift_tasks",
        "app.modules.gateway.tasks.distribution_tasks",
        "app.tasks.cameras",
        "app.modules.voip.tasks",
        # ai.reset_monthly_budgets is registered as a side effect of
        # importing this module (governance.py calls
        # _register_monthly_reset_task() at import time). Without the
        # module here NO worker ever imported it, so the task did not
        # exist and the "monthly" AI token counter was never reset --
        # it only ever went up.
        "app.modules.ai.governance",
        "app.tasks.adoption",
        "app.tasks.poe",
        "app.tasks.radius",
        # Notification retry queue — re-drives transient SMTP/Slack/5xx
        # failures with exponential backoff before flipping rows to DLQ.
        "app.tasks.notification_retry",
        "app.tasks.notification_outbox",
        # Webhook delivery retry — exponential backoff before WebhookDeadLetter.
        # Every dispatch site imports this lazily inside a function (so only the
        # API process ever imports the module); without this entry no worker
        # registers the task and failed deliveries strand in RETRYING forever.
        "app.tasks.webhooks",
        # access_control.relock_door_after — restores the DB row to "locked" once
        # an unlock window elapses. Dispatched via apply_async() from
        # AccessControlService.unlock_door. The module's get_tasks() hook was
        # meant to wire this into workers but nothing ever calls get_tasks(), so
        # the import must be explicit here.
        "app.modules.access_control.service",
        # TrueNAS storage health monitor — polls appliances + emits
        # storage.* Fabric events on state transitions.
        "app.tasks.storage",
        # Firewall/gateway health monitor — polls OPNsense/pfSense + emits
        # firewall.event.* Fabric events on state transitions.
        "app.tasks.firewall_monitor",
        # Proxmox hypervisor health monitor — polls clusters + emits
        # hypervisor.* Fabric events on node/quorum/reachability transitions.
        "app.tasks.hypervisor",
        # Omada controller monitor — polls Omada controllers + emits omada.event.*
        # Fabric events on alert/reachability transitions (Fabric source).
        "app.tasks.omada_monitor",
        # Overlay-mesh peer monitor — polls Tailscale/NetBird + emits overlay.*
        # Fabric events on peer online/offline/metadata + reachability transitions.
        "app.tasks.overlay_monitor",
    ],
)


# ===========================================
# Worker Heartbeat Task
# ===========================================
# Lightweight task dispatched by beat every 30s. The worker writes a Redis
# key with a 90s TTL so the health endpoint can verify liveness via a
# simple O(1) GET instead of broadcast inspect commands.


@celery_app.task(name="worker.heartbeat", ignore_result=True)  # type: ignore[untyped-decorator]
def worker_heartbeat() -> None:
    """Write a TTL heartbeat key proving this worker is alive and processing."""
    from datetime import datetime

    from app.core.redis_client import get_sync_redis

    # Sentinel-aware (HA): write to the broker DB (1); follows the promoted master.
    r = get_sync_redis(db=1, decode_responses=True)
    try:
        r.setex("freesdn:worker:heartbeat", 90, datetime.now(UTC).isoformat())
    finally:
        r.close()


@celery_app.task(name="worker.queue_heartbeat", ignore_result=True)  # type: ignore[untyped-decorator]
def queue_heartbeat(queue: str) -> None:
    """Prove that a task routed to ``queue`` actually runs (app/core/queue_heartbeat.py)."""
    from app.core.queue_heartbeat import record_heartbeat

    record_heartbeat(queue)


@celery_app.task(name="worker.dispatch_queue_heartbeats", ignore_result=True)  # type: ignore[untyped-decorator]
def dispatch_queue_heartbeats() -> int:
    """Send one heartbeat to every queue a worker of this install consumes.

    Only to those: a queue no tier runs gets nothing to pile up in it. The
    message expires before the next one is due, so a worker that comes back
    after an outage drops the backlog of heartbeats instead of running it.
    """
    from app.core.queue_heartbeat import consumed_queues

    consumed = consumed_queues()
    sent = 0
    for queue in (q.name for q in task_queues):
        if queue in consumed:
            queue_heartbeat.apply_async(args=[queue], queue=queue, expires=_QUEUE_HEARTBEAT_EXPIRES)
            sent += 1
    return sent


_QUEUE_HEARTBEAT_EXPIRES = 60


# ===========================================
# Celery Configuration
# ===========================================

#: How long the broker waits for a task's acknowledgement before it hands the task to
#: another worker. A task is acknowledged when it ends (``task_acks_late``), so this must
#: be longer than the longest a worker may hold one: every task's hard time limit, and
#: the wait of a countdown or eta before it (the worker holds that message too). At the
#: broker's default of one hour a four-hour evidence export was started again while it
#: ran, over the same file (E159). The price: a task whose whole worker was killed waits
#: this long to be handed out again, so work that must not wait has its own sweep.
#: tests/tasks/test_broker_visibility_timeout.py fails when a task outgrows it.
BROKER_VISIBILITY_TIMEOUT_SECONDS = 5 * 3600


def _every(seconds: float) -> float:
    """A device poller's beat interval, from its setting (see config.py,
    "Polling budgets"). Interval schedules, not crontab, so any number of
    seconds the setting allows is honoured."""
    return float(seconds)


def _expires(seconds: float) -> int:
    """A poll message that has not started before the next one is due is stale."""
    return max(30, int(seconds) - 10)


celery_app.conf.update(
    # Logging: Celery hijacks the ROOT logger by default, which replaces the
    # handler `configure_worker_logging` (worker_process_init) just installed
    # via setup_logging(). The result is a worker that emits NO application
    # logs at all -- verified on a live stack: the whole worker container held
    # 18 lines, zero JSON records and zero ERROR records, while tasks were
    # failing. Every background failure was undiagnosable from logs; the only
    # way to see one was to read the Celery result backend out of Redis by
    # hand. Keep our own structured JSON handler.
    worker_hijack_root_logger=False,
    # Serialization
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    # Task execution settings
    task_acks_late=True,  # Acknowledge after task completes
    task_reject_on_worker_lost=True,  # Reject tasks if worker dies
    worker_prefetch_multiplier=1,  # Fetch one task at a time
    task_track_started=True,  # Track task start time
    # Result backend configuration
    result_expires=86400,  # Results expire after 24 hours
    result_extended=True,  # Store additional task metadata
    # The Sentinel branch below adds to both of these, so HA gets the same timeout.
    broker_transport_options={
        "visibility_timeout": BROKER_VISIBILITY_TIMEOUT_SECONDS,
    },
    result_backend_transport_options={
        "visibility_timeout": BROKER_VISIBILITY_TIMEOUT_SECONDS,
    },
    # Time limits (defaults, can be overridden per task)
    task_soft_time_limit=300,  # 5 minutes soft limit
    task_time_limit=600,  # 10 minutes hard limit
    # Retry settings (defaults)
    task_default_retry_delay=60,  # 1 minute initial retry delay
    task_max_retries=3,
    # Queue configuration
    task_queues=task_queues,
    task_default_queue="default",
    task_default_exchange="default",
    task_default_routing_key="default",
    # Task routing
    # Every glob here is matched against the task's REGISTERED NAME, not its
    # module path. A task that passes an explicit name= to its decorator is
    # therefore invisible to a module-path glob -- which is how
    # "app.tasks.analytics.*" matched nothing for as long as it shipped: all
    # four analytics tasks register as "analytics.<func>". They fell through to
    # task_default_queue ("default"), the quick lane, instead of the metrics
    # I/O lane the rule intended. Only their beat entries' explicit
    # options={"queue": "metrics"} kept that from being visible.
    # test_every_task_route_glob_matches_a_registered_task pins this.
    task_routes={
        "app.tasks.discovery.*": {"queue": "discovery"},
        "app.tasks.sync.*": {"queue": "sync"},
        "app.tasks.metrics.*": {"queue": "metrics"},
        "analytics.*": {"queue": "metrics"},
        "vpn.*": {"queue": "sync"},
        "cameras.*": {"queue": "metrics"},
        "gateway.*": {"queue": "sync"},
    },
    # Worker configuration
    worker_send_task_events=True,  # Send task events for monitoring
    task_send_sent_event=True,  # Send event when task is sent
    worker_max_tasks_per_child=1000,  # Recycle workers to prevent memory leaks
    worker_cancel_long_running_tasks_on_connection_loss=True,  # Cancel stuck tasks on broker disconnect
    broker_connection_retry_on_startup=True,  # Retry broker connection on startup
    # Rate limits for heavy periodic tasks (max executions per minute per worker)
    # Prevents resource exhaustion when tasks pile up faster than they complete.
    task_annotations={
        "app.tasks.discovery.discover_all_devices": {"rate_limit": "2/m"},
        "app.tasks.sync.sync_all_device_statuses": {"rate_limit": "4/m"},
        "app.tasks.sync.mark_stale_devices_offline": {"rate_limit": "4/m"},
        "app.tasks.metrics.collect_all_device_metrics": {"rate_limit": "2/m"},
        "app.tasks.reconciliation.reconcile_all_devices": {"rate_limit": "2/m"},
        "app.tasks.reconciliation.recompute_all_health": {"rate_limit": "2/m"},
        "cameras.poll_camera_health": {"rate_limit": "4/m"},
        "cameras.ingest_nvr_alerts": {"rate_limit": "4/m"},
        "app.tasks.sla.evaluate_all_sla": {"rate_limit": "2/m"},
        "app.tasks.alert_rules.evaluate_all_alert_rules": {"rate_limit": "3/m"},
        "app.tasks.correlation.correlate_all_events": {"rate_limit": "2/m"},
        "gateway.sync_all_gateways": {"rate_limit": "2/m"},
        # Newly beat-scheduled (voip-phone-health-check); one adapter session
        # per managed phone, so it belongs with the other fleet-wide pollers.
        "voip.health_check": {"rate_limit": "1/m"},
    },
    # Beat scheduler configuration
    beat_scheduler="celery.beat:PersistentScheduler",
    beat_schedule_filename="celerybeat-schedule",
    # Periodic task schedule
    beat_schedule={
        "publish-in-app-events": {
            "task": "notifications.publish_in_app_events",
            "schedule": 5.0,
            "options": {"queue": "default"},
        },
        # A notification retry recorded with its delivery whose attempt never came
        # (a task the broker lost, a worker stopped holding it) is sent again.
        "sweep-due-notification-retries": {
            "task": "app.tasks.notification_retry.sweep_due_retries",
            "schedule": 300.0,
            "options": {"queue": "default"},
        },
        # Worker heartbeat - every 30 seconds
        # Proves worker is alive for the health endpoint (O(1) Redis GET)
        # Routed to "default" queue so the main worker (which always listens
        # to default) picks it up regardless of queue topology changes.
        "worker-heartbeat": {
            "task": "worker.heartbeat",
            "schedule": 30.0,
            "options": {"queue": "default"},
        },
        # Per-queue heartbeats: one tiny task to each consumed queue every 30 s,
        # so a stalled or unconsumed queue (e.g. a wedged I/O worker holding
        # discovery/sync/metrics) shows in /health/detail and in
        # freesdn_celery_queue_stalled. See app/core/queue_heartbeat.py.
        "dispatch-queue-heartbeats": {
            "task": "worker.dispatch_queue_heartbeats",
            "schedule": 30.0,
            "options": {"queue": "default", "expires": 25},
        },
        # Device discovery - every 5 minutes
        "discover-all-devices": {
            "task": "app.tasks.discovery.discover_all_devices",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "discovery"},
        },
        # Device status through each controller - every
        # DEVICE_STATUS_INTERVAL_SECONDS (5 min; it was every minute, one login
        # and one status read per device per minute against every controller).
        "sync-device-statuses": {
            "task": "app.tasks.sync.sync_all_device_statuses",
            "schedule": _every(settings.DEVICE_STATUS_INTERVAL_SECONDS),
            "options": {
                "queue": "sync",
                "expires": _expires(settings.DEVICE_STATUS_INTERVAL_SECONDS),
            },
        },
        # Mark stale devices offline - every minute
        "mark-stale-devices": {
            "task": "app.tasks.sync.mark_stale_devices_offline",
            "schedule": crontab(minute="*"),
            "options": {"queue": "sync"},
        },
        # NOT scheduled: app.tasks.metrics.collect_all_device_metrics. Every five
        # minutes it queued one task per online device, each of which logged into
        # that device's controller, fetched its metrics and returned them to a
        # result nobody read: controller load for nothing stored. Only the Omada
        # adapter even implements get_device_metrics, from the same cpuUtil /
        # memUtil / uptimeLong / clientNum payload discovery already writes onto
        # the device row. analytics.collect_device_metrics (below) now records
        # those synced values into analytics.metric_data without contacting a
        # device.
        #
        # Controller health check - every 2 minutes.
        #
        # On "default", the quick lane, not "sync": it is now one bounded login
        # probe per controller (seconds), and on the I/O lane it queued behind
        # gateway syncs, per-device reconciles and discovery that can each run
        # for minutes against a slow device -- so a recovered controller waited
        # for the backlog to drain before anything noticed (2026-11 soak:
        # Omada "unreachable" for ~10 minutes after it answered again).
        # expires < interval: a check that has not started before the next one
        # is due is stale, and running it late helps nobody.
        "check-controller-health": {
            "task": "sync.check_controller_health",
            "schedule": _every(settings.CONTROLLER_HEALTH_INTERVAL_SECONDS),
            "options": {
                "queue": "default",
                "expires": _expires(settings.CONTROLLER_HEALTH_INTERVAL_SECONDS),
            },
        },
        # Cleanup old events - daily at 3 AM
        "cleanup-token-revocations": {
            "task": "app.tasks.maintenance.cleanup_token_revocations",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        "cleanup-old-events": {
            "task": "app.tasks.maintenance.cleanup_old_events",
            "schedule": crontab(hour=3, minute=0),
            "options": {"queue": "default"},
        },
        # Webhook deliveries whose task was lost (pending/retrying, unchanged
        # for 15 min) get another attempt - every 5 minutes.
        "requeue-stalled-webhook-deliveries": {
            "task": "app.tasks.webhooks.requeue_stalled_deliveries",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default", "expires": 280},
        },
        # Webhook delivery log and dead letters, same retention as events
        # (EVENT_RETENTION_DAYS) - daily at 3:20 AM.
        "cleanup-webhook-deliveries": {
            "task": "app.tasks.maintenance.cleanup_webhook_deliveries",
            "schedule": crontab(hour=3, minute=20),
            "options": {"queue": "default"},
        },
        # Reports, notifications, runs, resolved alerts (HISTORY_RETENTION_DAYS) - daily
        # at 3:40 AM.
        "cleanup-old-history": {
            "task": "app.tasks.maintenance.cleanup_old_history",
            "schedule": crontab(hour=3, minute=40),
            "options": {"queue": "default"},
        },
        # Cleanup stale task progress - hourly
        "cleanup-task-progress": {
            "task": "app.tasks.maintenance.cleanup_stale_progress",
            "schedule": crontab(minute=0),
            "options": {"queue": "default"},
        },
        # Reap dead user/SSO session rows - daily at 2:45 AM.
        #
        # ``cleanup_orphan_sessions`` was registered and never sent: no beat
        # entry, no MANUALLY_TRIGGERABLE_TASKS entry, no .delay/.apply_async
        # anywhere, so nothing in the tree ever deleted from
        # core.user_sessions or core.sso_sessions. Rows accumulated from first
        # login onward (135 on the dev DB going back to 2026-06-16, 0 pruned),
        # which both grows the table forever and makes GET /auth/sessions list
        # a user's whole login history as if every row were a live device.
        #
        # "default" because it is the only queue every tier's WORKER_QUEUES
        # consumes (.env.max/.pro subscribe to default,priority only) - a
        # maintenance sweep on "sync" would never run on pro or max.
        #
        # Safe to schedule only because the predicate now refuses to delete a
        # revoked row while its refresh token is still inside its window;
        # deleting one un-revokes it, since a missing row reads as "not
        # revoked". tests/security/test_session_reaper_predicate.py is the
        # ratchet for that, tests/tasks/test_beat_session_reaper.py for this
        # entry.
        "cleanup-orphan-sessions": {
            "task": "app.tasks.maintenance.cleanup_orphan_sessions",
            "schedule": crontab(hour=2, minute=45),
            "options": {"queue": "default"},
        },
        # Sweep stale ``applying`` rows in adapter_pending_changes - every
        # minute. The applier marks a row ``applying`` mid-write and
        # flips back to ``applied``/``failed`` on completion; a crashed
        # worker leaves the row stuck and blocks retries on the same
        # gateway (apply endpoint refuses non-pending rows). Opportunistic
        # recovery on stage_change/list_pending only fires when something
        # else hits the service — this task closes that gap.
        "cleanup-stale-applying-changes": {
            "task": "app.tasks.maintenance.cleanup_stale_applying_changes",
            "schedule": crontab(minute="*"),
            "options": {"queue": "default"},
        },
        # Agent: mark stale agents offline - every 2 minutes
        "cleanup-stale-agents": {
            "task": "agents.cleanup_stale",
            "schedule": crontab(minute="*/2"),
            "options": {"queue": "default"},
        },
        # Agent: purge old heartbeats - daily at 4 AM
        "purge-old-heartbeats": {
            "task": "agents.purge_heartbeats",
            "schedule": crontab(hour=4, minute=0),
            "options": {"queue": "default"},
        },
        # Agent: purge orphan heartbeats (cross-DB consistency) - daily at 5 AM
        "purge-orphan-heartbeats": {
            "task": "agents.purge_orphan_heartbeats",
            "schedule": crontab(hour=5, minute=0),
            "options": {"queue": "default"},
        },
        # Agent: health check - every 5 minutes
        "check-agent-health": {
            "task": "agents.health_check",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # Agent: cleanup stuck tasks - every 10 minutes
        "cleanup-stuck-agent-tasks": {
            "task": "agents.cleanup_stuck_tasks",
            "schedule": crontab(minute="*/10"),
            "options": {"queue": "default"},
        },
        # Analytics: collect metrics from devices - every 5 minutes
        "analytics-collect-device-metrics": {
            "task": "analytics.collect_device_metrics",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "metrics"},
        },
        # Analytics: purge old metric data - daily at 2 AM
        "analytics-purge-old-metrics": {
            "task": "analytics.purge_old_metrics",
            "schedule": crontab(hour=2, minute=0),
            "options": {"queue": "default"},
        },
        # Analytics: check metric thresholds - every 5 minutes
        "analytics-check-thresholds": {
            "task": "analytics.check_metric_thresholds",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "metrics"},
        },
        # Analytics: resolve stale alerts - hourly
        "analytics-resolve-stale-alerts": {
            "task": "analytics.resolve_stale_alerts",
            "schedule": crontab(minute=30),
            "options": {"queue": "default"},
        },
        # VPN: sync connections from live state - every 2 minutes
        "vpn-sync-connections": {
            "task": "vpn.sync_vpn_connections",
            "schedule": crontab(minute="*/2"),
            "options": {"queue": "sync"},
        },
        # VPN: record health checks - every 5 minutes
        "vpn-check-health": {
            "task": "vpn.check_vpn_health",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "sync"},
        },
        # VPN: auto-reconnect failed connections - every 1 minute
        "vpn-auto-reconnect": {
            "task": "vpn.auto_reconnect",
            "schedule": crontab(minute="*/1"),
            "options": {"queue": "sync"},
        },
        # VPN: check S2S tunnel health - every 5 minutes
        "vpn-check-tunnel-health": {
            "task": "vpn.check_tunnel_health",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "sync"},
        },
        # VPN: purge old health checks - daily at 3:30 AM
        "vpn-purge-old-health-checks": {
            "task": "vpn.purge_old_vpn_health_checks",
            "schedule": crontab(hour=3, minute=30),
            "options": {"queue": "default"},
        },
        # VPN: purge old event log entries - weekly Sunday 4:00 AM
        "vpn-purge-old-events": {
            "task": "vpn.purge_old_vpn_events",
            "schedule": crontab(hour=4, minute=0, day_of_week="sunday"),
            "options": {"queue": "default"},
        },
        "vpn-scan-certificates": {
            "task": "vpn.scan_vpn_certificates",
            "schedule": crontab(hour=6, minute=0),  # daily 6:00 AM
            "options": {"queue": "default"},
        },
        # Security: brute force scan - every 5 minutes
        "security-scan-brute-force": {
            "task": "security.scan_brute_force",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # Security: expire IP blocks - every 15 minutes
        "security-expire-ip-blocks": {
            "task": "security.expire_ip_blocks",
            "schedule": crontab(minute="*/15"),
            "options": {"queue": "default"},
        },
        # Security: bounded audit cleanup; continued work comes from database
        # state at the next tick, not an unbounded transaction or chained task.
        "security-cleanup-audit-data": {
            "task": "security.cleanup_audit_data",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # Security: anomaly detection - every 30 minutes
        "security-detect-anomalies": {
            "task": "security.detect_anomalies",
            "schedule": crontab(minute="*/30"),
            "options": {"queue": "default"},
        },
        # Data: cleanup old export/import files - daily at 5:00 AM
        "data-cleanup-old-files": {
            "task": "data.cleanup_old_data_files",
            "schedule": crontab(hour=5, minute=0),
            "options": {"queue": "default"},
        },
        # Firmware: check scheduled upgrades - every 5 minutes
        "firmware-check-scheduled": {
            "task": "firmware.check_scheduled",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # Firmware: refresh device firmware status - every hour
        "firmware-refresh-status": {
            "task": "firmware.refresh_status",
            "schedule": crontab(minute=15),
            "options": {"queue": "default"},
        },
        # Enterprise: config reconciliation - every RECONCILE_INTERVAL_SECONDS
        # (15 min). Database only: it compares desired with pushed config and
        # contacts no device (tests/tasks/test_reconcile_is_gentle.py).
        "enterprise-reconcile-all": {
            "task": "app.tasks.reconciliation.reconcile_all_devices",
            "schedule": _every(settings.RECONCILE_INTERVAL_SECONDS),
            "options": {"queue": "sync"},
        },
        # Enterprise: health score recomputation - every 5 minutes
        "enterprise-recompute-health": {
            "task": "app.tasks.reconciliation.recompute_all_health",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "metrics"},
        },
        # Alert Rules: every minute; each rule is evaluated once its own check
        # interval has passed (AlertRuleService.evaluate_all_rules, due_only).
        "alert-rules-evaluate-all": {
            "task": "app.tasks.alert_rules.evaluate_all_alert_rules",
            "schedule": crontab(minute="*"),
            "options": {"queue": "default"},
        },
        # Alert Rules: auto-resolve stale alerts - every 10 minutes
        "alert-rules-auto-resolve": {
            "task": "app.tasks.alert_rules.auto_resolve_all_alerts",
            "schedule": crontab(minute="*/10"),
            "options": {"queue": "default"},
        },
        # Alert Rules: unsuppress expired suppressions - every 5 minutes
        "alert-rules-unsuppress-expired": {
            "task": "app.tasks.alert_rules.unsuppress_expired_alerts",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # Event Correlation: scan events and create incidents - every 5 minutes
        "correlation-scan-events": {
            "task": "app.tasks.correlation.correlate_all_events",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # Event Correlation: auto-resolve stale incidents - every 15 minutes
        "correlation-auto-resolve": {
            "task": "app.tasks.correlation.auto_resolve_all",
            "schedule": crontab(minute="*/15"),
            "options": {"queue": "default"},
        },
        # SLA Monitoring: evaluate policies - every 5 minutes
        "sla-evaluate-all": {
            "task": "app.tasks.sla.evaluate_all_sla",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "metrics"},
        },
        # SLA: generate scheduled reports - hourly.
        #
        # ``SLAReportService.generate_scheduled`` existed complete and had NO
        # caller: its docstring said "Called by a periodic task" and none was
        # ever added, so SLA report schedules generated nothing. Hourly is
        # enough granularity for weekly/monthly/quarterly cadences.
        "sla-generate-scheduled-reports": {
            "task": "app.tasks.sla.generate_scheduled_reports",
            "schedule": crontab(minute="7"),
            "options": {"queue": "metrics"},
        },
        "sla-deliver-scheduled-reports": {
            "task": "app.tasks.sla.deliver_scheduled_reports",
            "schedule": crontab(minute="*"),
            "options": {"queue": "metrics"},
        },
        # Five-field user calendars have minute precision. A 15-minute picker
        # delays non-quarter-hour deadlines even when their next_run_at is correct.
        "backup-run-scheduled": {
            "task": "backup.run_scheduled",
            "schedule": crontab(minute="*"),
            "options": {"queue": "default"},
        },
        # Backup: database (pg-backup) dumps off/failing/stale -> notify super
        # admins; once per state per day, plus one "working again" notice.
        "backup-check-database-backups": {
            "task": "backup.check_database_backups",
            "schedule": crontab(minute=23),
            "options": {"queue": "default"},
        },
        # Network device config backup: discover + lease due targets, enqueue
        # one read-only export per device on "sync". Each device is exported
        # daily (jittered) at most; this tick only decides who is due.
        "config-backup-dispatch-due": {
            "task": "config_backup.dispatch_due",
            "schedule": crontab(minute="*/10"),
            "options": {"queue": "default"},
        },
        # Backup: cleanup expired backups - daily at 2:30 AM
        "backup-cleanup-expired": {
            "task": "backup.cleanup_expired",
            "schedule": crontab(hour=2, minute=30),
            "options": {"queue": "default"},
        },
        # Backup: monthly restore validation — 1st of month at 3:30 AM.
        # Picks each org's most recent completed backup and runs a
        # dry-run restore against it (checksum verify + decrypt +
        # JSON parse + plan walk). Catches "the backup looks fine in
        # the dashboard but can't actually be loaded back" silently.
        "backup-validate-restore": {
            "task": "backup.validate_restore",
            "schedule": crontab(hour=3, minute=30, day_of_month=1),
            "options": {"queue": "default"},
        },
        # Gateway: sync all brain gateways - every 5 minutes
        "gateway-sync-all": {
            "task": "gateway.sync_all_gateways",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "sync"},
        },
        # Gateway: drift detection on all sites - every 15 minutes
        "gateway-drift-check-all": {
            "task": "gateway.check_all_sites_drift",
            "schedule": crontab(minute="*/15"),
            "options": {"queue": "sync"},
        },
        # Gateway: cleanup expired distribution locks - every 10 minutes
        "gateway-cleanup-locks": {
            "task": "gateway.cleanup_distribution_locks",
            "schedule": crontab(minute="*/10"),
            "options": {"queue": "default"},
        },
        # Module device sync (safety-net): full registry reconciliation.
        # Primary sync is event-driven (triggered on CRUD with 5s debounce).
        # This periodic run catches anything the event triggers might miss.
        "sync-module-devices": {
            "task": "sync.sync_module_devices",
            "schedule": crontab(minute="*/15"),
            "options": {"queue": "sync"},
        },
        # Camera: NVR health polling - every CAMERA_HEALTH_INTERVAL_SECONDS (5
        # min; it was every minute: one request per camera channel per minute).
        "camera-poll-health": {
            "task": "cameras.poll_camera_health",
            "schedule": _every(settings.CAMERA_HEALTH_INTERVAL_SECONDS),
            "options": {
                "queue": "metrics",
                "expires": _expires(settings.CAMERA_HEALTH_INTERVAL_SECONDS),
            },
        },
        # Camera: alert ingestion (NVRs and cameras without one) - every
        # CAMERA_ALERT_POLL_INTERVAL_SECONDS (30 s); each read listens to the device's
        # alert stream for 5 s (HikvisionAdapter.EVENT_STATE_WINDOW_S).
        "camera-ingest-alerts": {
            "task": "cameras.ingest_nvr_alerts",
            "schedule": _every(settings.CAMERA_ALERT_POLL_INTERVAL_SECONDS),
            "options": {"queue": "metrics"},
        },
        # Camera: cleanup old health snapshots - daily at 3:15 AM
        "camera-cleanup-health-snapshots": {
            "task": "cameras.cleanup_health_snapshots",
            "schedule": crontab(hour=3, minute=15),
            "options": {"queue": "default"},
        },
        # Camera: prune camera_events past the retention window - daily at 3:30 AM
        "camera-cleanup-events": {
            "task": "cameras.cleanup_camera_events",
            "schedule": crontab(hour=3, minute=30),
            "options": {"queue": "default"},
        },
        # Camera: start an evidence export again that never began, or whose worker died -
        # every 10 minutes.
        # On "default", not the metrics lane the exports themselves fill for hours.
        "camera-sweep-interrupted-evidence": {
            "task": "cameras.sweep_interrupted_evidence",
            "schedule": crontab(minute="*/10"),
            "options": {"queue": "default", "expires": 540},
        },
        # Camera: cleanup stale HLS sessions - every 60 seconds
        "camera-cleanup-hls-sessions": {
            "task": "cameras.cleanup_hls_sessions",
            "schedule": crontab(minute="*"),
            "options": {"queue": "default"},
        },
        # Camera: generate daily report - daily at 1:00 AM
        # AI: reset the monthly token budget. The counter this clears is what
        # check_token_budget compares against, so without it an organization's
        # usage accumulated forever and eventually refused every AI call.
        "ai-reset-monthly-budgets": {
            "task": "ai.reset_monthly_budgets",
            "schedule": crontab(hour=0, minute=5, day_of_month=1),
            "options": {"queue": "default"},
        },
        "camera-generate-daily-report": {
            "task": "cameras.generate_daily_report",
            "schedule": crontab(hour=1, minute=0),
            "options": {"queue": "default"},
        },
        # Camera: AI scene labeling - daily at 5:30 AM
        "camera-label-scenes": {
            "task": "cameras.label_camera_scenes",
            "schedule": crontab(hour=5, minute=30),
            "options": {"queue": "default"},
        },
        # ZTP: retry failed adoption jobs - every 10 minutes
        "ztp-retry-failed-adoptions": {
            "task": "adoption.retry_failed",
            "schedule": crontab(minute="*/10"),
            "options": {"queue": "default"},
        },
        # PoE: evaluate schedules - every 1 minute
        "poe-evaluate-schedules": {
            "task": "poe.evaluate_schedules",
            "schedule": crontab(minute="*"),
            "options": {"queue": "default"},
        },
        # RADIUS: sync 802.1X auth events - every 5 minutes
        "radius-sync-dot1x-events": {
            "task": "radius.sync_dot1x_events",
            "schedule": crontab(minute="*/5"),
            "options": {"queue": "default"},
        },
        # RADIUS: health check RADIUS servers - every 2 minutes
        "radius-check-health": {
            "task": "radius.check_health",
            "schedule": crontab(minute="*/2"),
            "options": {"queue": "default"},
        },
        # Enterprise: nightly health daily snapshot - 01:00 UTC
        "enterprise-snapshot-daily-health": {
            "task": "app.tasks.reconciliation.snapshot_daily_health",
            "schedule": crontab(hour=1, minute=0),
            "options": {"queue": "default"},
        },
        # (No "reap-stuck-omada-pending-changes" entry: it swept the same stale
        # ``applying`` rows as "cleanup-stale-applying-changes" every minute, with five
        # minutes for every feature, so it took over a Proxmox ISO upload the shared
        # sweep gives two hours. Its task stays for messages an older beat queued and
        # runs the shared sweep: SORT B45.)
        # Collector retention prune (C5): drop old syslog/SNMP-trap
        # rows and old NetFlow records per the per-org CollectorConfig
        # retention policy. Without this both collector tables grow
        # forever because the receivers append continuously and have
        # no built-in TTL. Daily at 03:00 UTC.
        "prune-collector-logs": {
            "task": "app.tasks.maintenance.prune_collector_logs",
            "schedule": crontab(hour=3, minute=0),
            "options": {"queue": "default"},
        },
        # Storage (TrueNAS): poll appliance health + emit storage.* Fabric
        # events on state transitions (pool degraded/recovered, capacity
        # warning, critical alert, appliance unreachable/online) - every 2 min.
        "storage-poll-health": {
            "task": "storage.poll_health",
            "schedule": _every(settings.STORAGE_HEALTH_INTERVAL_SECONDS),
            "options": {"queue": "metrics"},
        },
        # Firewall (OPNsense/pfSense): poll gateway health + emit firewall.event.*
        # on transitions (IDS-critical, WAN up/down, reachability) - every
        # FIREWALL_HEALTH_INTERVAL_SECONDS (5 min; light: connect, gateway
        # status, IDS). The full sync has its own 30-minute floor.
        "firewall-poll-health": {
            "task": "firewall.poll_health",
            "schedule": _every(settings.FIREWALL_HEALTH_INTERVAL_SECONDS),
            "options": {
                "queue": "metrics",
                "expires": _expires(settings.FIREWALL_HEALTH_INTERVAL_SECONDS),
            },
        },
        # Proxmox: poll cluster quorum + node up/down + emit hypervisor.*
        # on transitions (node offline/online, inquorate, unreachable) - every 2 min.
        # Resume observation from durable UPIDs; never resubmit the mutation.
        "hypervisor-poll-tasks": {
            "task": "hypervisor.poll_tasks",
            "schedule": 30.0,
            "options": {"queue": "sync"},
        },
        "hypervisor-poll-health": {
            "task": "hypervisor.poll_health",
            "schedule": _every(settings.HYPERVISOR_HEALTH_INTERVAL_SECONDS),
            "options": {"queue": "metrics"},
        },
        # Omada: poll controllers + emit omada.event.* on transitions (new alerts
        # normalized to device_offline/rogue_ap/poe_overload/firmware_available,
        # reachability) - every OMADA_MONITOR_INTERVAL_SECONDS (5 min).
        "omada-poll-health": {
            "task": "omada.poll_health",
            "schedule": _every(settings.OMADA_MONITOR_INTERVAL_SECONDS),
            "options": {"queue": "metrics"},
        },
        # Overlay mesh: poll Tailscale/NetBird peers + emit overlay.* on transitions
        # (peer online/offline, metadata changed, enumeration reachability) - every
        # 2 min. Self-skips instantly when there is no overlay (the default).
        "overlay-poll-health": {
            "task": "overlay.poll_health",
            "schedule": crontab(minute="*/2"),
            "options": {"queue": "metrics"},
        },
        # VoIP: poll every managed phone and write back status, SIP registration,
        # uptime and CPU/memory - every 5 minutes, the cadence its own docstring
        # states ("Should be run by Celery beat every 5 minutes").
        #
        # It was registered and never scheduled, and no voip API route runs the
        # equivalent work, so phone rows only ever refreshed on a manual
        # sync/discovery. This is the one of the eight unscheduled voip tasks
        # that PERSISTS what it collects (update_phone + commit); the others
        # either need per-entity arguments or discard their result, so a beat
        # entry for them would add load without adding a refresh.
        #
        # "default" matches the other fleet health pollers here
        # (check-agent-health, radius-check-health) and is the one queue every
        # tier's WORKER_QUEUES consumes -- "sync" is a separate worker-io
        # service behind the optional io-worker compose profile.
        #
        # expires=240 (< the 300s interval): the poll opens one adapter session
        # per phone, so on a large fleet a run can outlast its own interval. A
        # message that has not started by the time the next one is due is stale
        # inventory, and dropping it is better than compounding the backlog.
        "voip-phone-health-check": {
            "task": "voip.health_check",
            "schedule": _every(settings.VOIP_HEALTH_INTERVAL_SECONDS),
            "options": {
                "queue": "default",
                "expires": _expires(settings.VOIP_HEALTH_INTERVAL_SECONDS),
            },
        },
        # VoIP: import new call detail records from every active PBX into
        # voip.call_logs (Call History page + call stats). Fans out one
        # voip.sync_cdr per PBX; each run is incremental from the last day read,
        # bounded to a few days, each read in pages of 1000, deduplicated on
        # the CDR uniqueid, and records its outcome on the PBX row. A PBX
        # without a FreePBX Admin API (OAuth2) application is marked
        # "unsupported" without being contacted.
        "voip-sync-cdr": {
            "task": "voip.sync_all_cdr",
            "schedule": crontab(minute="*/15"),
            "options": {"queue": "default", "expires": 600},
        },
    },
)


# ===========================================
# Redis/Valkey Sentinel (HA) broker support
# ===========================================
# When the broker/result URLs use the ``sentinel://`` scheme (set by the HA
# overlay), Celery's redis transport needs the master name (and Sentinel AUTH)
# via transport options so it can resolve + follow the promoted master on a
# failover. Merge — don't clobber the existing visibility_timeout.
if str(broker_url).startswith("sentinel://") or str(result_backend).startswith("sentinel://"):
    _sentinel_opts: dict[str, object] = {
        "master_name": settings.REDIS_MASTER_NAME,
        "sentinel_kwargs": {
            "password": settings.REDIS_PASSWORD or None,
            "socket_connect_timeout": 1,
            "socket_timeout": 1,
        },
    }
    celery_app.conf.broker_transport_options = {
        **(celery_app.conf.broker_transport_options or {}),
        **_sentinel_opts,
        # A removed Docker endpoint may black-hole TCP until the kernel's
        # timeout. Bound each attempt so Kombu can rediscover the new master.
        "socket_connect_timeout": 5,
        "socket_timeout": 5,
        "retry_on_timeout": False,
    }
    celery_app.conf.result_backend_transport_options = {
        **(celery_app.conf.result_backend_transport_options or {}),
        **_sentinel_opts,
    }
    # The Redis result backend reads these top-level settings, not the broker
    # transport options. Both producers and worker result writers need bounds.
    celery_app.conf.redis_socket_connect_timeout = 5
    celery_app.conf.redis_socket_timeout = 5


# ===========================================
# Task Signals
# ===========================================

import logging
from typing import Any

from celery.signals import (
    before_task_publish,
    heartbeat_sent,
    task_failure,
    task_postrun,
    task_prerun,
    worker_init,
    worker_process_init,
    worker_process_shutdown,
    worker_ready,
    worker_shutdown,
)
from celery.signals import (
    setup_logging as celery_setup_logging,
)

from app.core.logging import request_id_var, setup_logging

logger = logging.getLogger(__name__)


@celery_setup_logging.connect  # type: ignore[untyped-decorator]
def configure_celery_logging(**_: Any) -> None:
    """Own logging configuration outright, instead of racing Celery for it.

    Connecting ANY receiver to ``setup_logging`` makes Celery skip its own
    logging setup, so our structured handler is the one that survives. Without
    this a worker ran with the root logger at WARNING and ``handlers: []`` --
    every application record was discarded, and a failing background task left
    no trace anywhere except the Celery result backend in Redis.
    """
    setup_logging(
        level=settings.LOG_LEVEL,
        json_format=(settings.LOG_FORMAT.lower() == "json"),
    )


@worker_init.connect  # type: ignore[untyped-decorator]
def configure_models_before_the_first_task(**_: Any) -> None:
    """Relate the database models to each other once, before the worker processes are made.

    SQLAlchemy does it at the first query, which here was inside a task. On a machine short of
    memory that took until the task's time limit; the error stayed with the models, and every
    later task of that process failed on it while the worker counted as healthy (E1783).
    """
    from sqlalchemy.orm import configure_mappers

    import app.models  # noqa: F401

    configure_mappers()


@worker_process_init.connect  # type: ignore[untyped-decorator]
def configure_worker_logging(**_: Any) -> None:
    """Install the same structured logging config in each worker process.

    Celery forks worker processes; the parent's handlers are inherited but
    calling setup_logging() explicitly ensures JSONLogFormatter is active
    and respects LOG_LEVEL/LOG_FORMAT from settings.
    """
    setup_logging(
        level=settings.LOG_LEVEL,
        json_format=(settings.LOG_FORMAT.lower() == "json"),
    )


@before_task_publish.connect  # type: ignore[untyped-decorator]
def propagate_request_id_to_task(
    sender: Any = None,
    headers: Any = None,
    body: Any = None,
    **_: Any,
) -> None:
    """Inject the current request_id into outgoing task headers.

    When a task is dispatched from inside an HTTP request, the request_id
    ContextVar is set. We copy it into the Celery task headers so the worker
    can restore it in its own ContextVar for correlated logs across the
    API → worker boundary.
    """
    current_id = request_id_var.get()
    if current_id and headers is not None:
        headers["x-request-id"] = current_id


@task_prerun.connect  # type: ignore[untyped-decorator]
def set_task_request_id(
    sender: Any = None,
    task_id: str | None = None,
    task: Any = None,
    **_: Any,
) -> None:
    """Restore the request_id ContextVar from task headers on the worker.

    Reads ``x-request-id`` from the task request headers (set by the
    before_task_publish signal) or falls back to a task-scoped ID so task
    logs are always correlated even for beat-scheduled tasks.
    """
    req = getattr(task, "request", None) if task is not None else None
    headers = getattr(req, "headers", None) or {}
    req_id = headers.get("x-request-id") or (f"task-{task_id}" if task_id else None)
    if req_id:
        request_id_var.set(req_id)
    # The task is one operation: the controllers it loads, as it loaded them, are
    # what its staged writes are checked against (US-2, ``app/core/controller_reach.py``).
    from app.core.controller_reach import begin_operation

    begin_operation()


@task_postrun.connect  # type: ignore[untyped-decorator]
def clear_task_request_id(sender: Any = None, **_: Any) -> None:
    """Clear the request_id ContextVar after the task completes.

    Workers reuse greenlets/threads between tasks — we must not leak the
    previous task's request_id into the next task's log records.
    """
    request_id_var.set(None)
    from app.core.controller_reach import operation_var

    operation_var.set(None)


@worker_process_init.connect  # type: ignore[untyped-decorator]
def mark_module_loading_child(**_: Any) -> None:
    """A prefork child misses the modules ``on_worker_ready`` loads; tasks load them."""
    from app.modules.loader import mark_worker_child

    mark_worker_child()


@worker_ready.connect  # type: ignore[untyped-decorator]
def on_worker_ready(sender: Any, **kwargs: Any) -> None:
    """Load module registry so device sync tasks can find device sources."""
    import asyncio

    from app.modules.loader import ModuleLoader
    from app.modules.registry import module_registry

    if not module_registry.modules:
        try:
            loader = ModuleLoader()
            discovered = loader.discover_modules()
            if discovered:
                asyncio.run(loader.load_all_modules())
            logger.info(
                "Celery worker modules loaded: %d (%s)",
                len(module_registry.modules),
                list(module_registry.modules.keys()),
            )
        except Exception:
            logger.warning(
                "Failed to load modules in worker — device sync will be limited", exc_info=True
            )

    logger.info("Celery worker ready: %s", sender)


@worker_ready.connect  # type: ignore[untyped-decorator]
def register_queue_consumer(sender: Any = None, **_: Any) -> None:
    """Record which queues this worker consumes (per-queue heartbeats)."""
    try:
        from app.core.queue_heartbeat import consumer_queues, register_consumer

        hostname = str(getattr(sender, "hostname", "") or "")
        if hostname:
            register_consumer(hostname, consumer_queues(sender))
    except Exception:  # noqa: BLE001 - monitoring must never stop a worker starting
        logger.warning("Could not register this worker's queues for heartbeats", exc_info=True)


@heartbeat_sent.connect  # type: ignore[untyped-decorator]
def refresh_queue_consumer(**_: Any) -> None:
    """Keep the registration fresh from the worker's own event heartbeat."""
    from app.core.queue_heartbeat import refresh_registration

    refresh_registration()


@worker_shutdown.connect  # type: ignore[untyped-decorator]
def on_worker_shutdown(sender: Any, **kwargs: Any) -> None:
    """Log when worker is shutting down."""
    logger.info("Celery worker shutting down: %s", sender)
    try:
        from app.core.queue_heartbeat import unregister_consumer

        unregister_consumer(str(getattr(sender, "hostname", "") or "") or None)
    except Exception:  # noqa: BLE001
        pass


@task_prerun.connect  # type: ignore[untyped-decorator]
def on_task_prerun(sender: Any, task_id: str, task: Any, args: Any, kwargs: Any, **_: Any) -> None:
    """Log task start."""
    logger.info("Task starting: %s[%s]", task.name, task_id)


@task_postrun.connect  # type: ignore[untyped-decorator]
def on_task_postrun(
    sender: Any, task_id: str, task: Any, args: Any, kwargs: Any, retval: Any, state: str, **_: Any
) -> None:
    """Log task completion."""
    logger.info("Task finished: %s[%s] state=%s", task.name, task_id, state)


@task_postrun.connect  # type: ignore[untyped-decorator]
def release_leftover_device_slots(sender: Any = None, task_id: str | None = None, **_: Any) -> None:
    """Free any device slot the finished task still holds.

    A poller releases its slot in a ``finally``; this covers the paths where
    that never ran (a soft time limit raised inside the event loop, a task that
    swallowed the cancellation). Without it the device would stay "busy" for
    every other poller until the lease's TTL ran out.
    """
    try:
        from app.core.device_slot import release_task_leases

        release_task_leases(task_id)
    except Exception:  # noqa: BLE001 - cleanup must never fail a finished task
        logger.debug("device slot cleanup skipped", exc_info=True)


@worker_process_shutdown.connect  # type: ignore[untyped-decorator]
def release_device_slots_on_exit(**_: Any) -> None:
    """A pool process that exits (recycled, warm shutdown) frees its device slots."""
    try:
        from app.core.device_slot import release_all_held

        release_all_held()
    except Exception:  # noqa: BLE001
        pass


@worker_process_shutdown.connect  # type: ignore[untyped-decorator]
def end_kept_console_sessions_on_exit(**_: Any) -> None:
    """A pool process that exits logs out the UniFi sessions it kept for its tasks."""
    import asyncio
    import threading

    client = _sys.modules.get("app.adapters.unifi.client")
    if client is None or not client._KEPT_SESSIONS:
        return
    # In a thread that ends with the process: a name server without an answer would hold
    # ``asyncio.run`` up for longer than the exit may take.
    ending = threading.Thread(
        target=lambda: asyncio.run(client.end_kept_sessions()), name="unifi-logout", daemon=True
    )
    ending.start()
    ending.join(timeout=5.0)


@task_failure.connect  # type: ignore[untyped-decorator]
def on_task_failure(
    sender: Any,
    task_id: str,
    exception: Exception,
    args: Any,
    kwargs: Any,
    traceback: Any,
    einfo: Any,
    **_: Any,
) -> None:
    """Log task failure."""
    logger.error("Task failed: %s[%s]", sender.name, task_id)


# ===========================================
# Solo-Task Lock (overlap prevention)
# ===========================================
# Use `acquire_solo_lock(task_name, ttl)` inside any periodic task
# to ensure only one instance runs at a time across all workers.
# If the lock is already held, the task should return early.

import redis as _redis

_solo_redis: _redis.Redis | None = None


def _get_solo_redis() -> _redis.Redis:
    """Lazy-init a sync Redis client for solo-task locks (Sentinel-aware in HA)."""
    global _solo_redis
    if _solo_redis is None:
        from app.core.redis_client import get_sync_redis

        _solo_redis = get_sync_redis(db=0, decode_responses=True, socket_timeout=5)
    return _solo_redis


# The token belongs to the caller's acquisition, not a shared task-name slot.
# A stale run must not release a newer run after expiration and reacquisition.
# Compare-and-delete: only DEL if the value still matches our token.
_SOLO_RELEASE_LUA = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end"


def acquire_solo_lock(task_name: str, ttl_seconds: int = 300) -> str | None:
    """Return this acquisition's token, or None while another lease is held.

    The caller must retain the returned token and pass it to release_solo_lock.
    Expiry bounds abandoned leases; it does not fence a run that outlives one.
    """
    import uuid

    r = _get_solo_redis()
    key = f"freesdn:solo:{task_name}"
    token = uuid.uuid4().hex
    return token if r.set(key, token, nx=True, ex=ttl_seconds) else None


def release_solo_lock(task_name: str, token: str) -> None:
    """Release only this acquisition; never look up another run's token."""
    if not isinstance(token, str) or not token:
        raise ValueError("A solo-lock acquisition token is required")
    key = f"freesdn:solo:{task_name}"
    try:
        r = _get_solo_redis()
        r.eval(_SOLO_RELEASE_LUA, 1, key, token)
    except Exception:
        # Cleanup failure must not retry already-completed task effects or mask
        # the original task error. The lease will expire at its existing TTL.
        logger.warning("Solo-lock release unavailable for %s", task_name)


# ===========================================
# Debug Task
# ===========================================


@celery_app.task(bind=True)  # type: ignore[untyped-decorator]
def debug_task(self: Any) -> dict[str, str]:
    """Debug task to test Celery connectivity."""
    print(f"Request: {self.request!r}")
    return {"status": "ok", "celery": "working", "task_id": self.request.id}
