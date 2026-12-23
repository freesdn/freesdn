// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Firmware fixtures for demo mode, derived from the device fleet so the
 * firmware page, the device list and the dashboard agree on which devices
 * have an update. A device's `update_available` flag decides; the latest
 * version is the next patch release of what it runs. Gateway and camera
 * updates are marked critical (security releases).
 *
 * Typed against the generated backend schemas (app/schemas/firmware.py).
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import { devices } from './fixtures';
import { demoIds, demoUser } from './identity';

const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();

/** 26.7.10 -> 26.7.11, 1.0.11.88 -> 1.0.11.89 */
function nextPatch(version: string): string {
  const parts = version.split('.');
  const last = Number(parts[parts.length - 1]);
  if (Number.isNaN(last)) return version;
  parts[parts.length - 1] = String(last + 1);
  return parts.join('.');
}

const CRITICAL_TYPES = new Set(['firewall', 'gateway', 'router', 'camera', 'nvr']);

type Fleet = (typeof devices)[number];
const withFirmware = devices.filter((d: Fleet) => !!d.firmware_version);

function latestFor(d: Fleet): string {
  return d.update_available ? nextPatch(String(d.firmware_version)) : String(d.firmware_version);
}

export const deviceFirmwareStatus: S['DeviceFirmwareStatusResponse'][] = withFirmware.map((d: Fleet) => {
  const latest = latestFor(d);
  const update = latest !== d.firmware_version;
  const critical = update && CRITICAL_TYPES.has(String(d.device_type));
  return {
    id: `dfs-${d.id}`,
    device_id: d.id,
    device_name: d.name,
    device_type: d.device_type,
    vendor: d.vendor,
    model: d.model,
    site_id: d.site_id,
    current_version: d.firmware_version,
    latest_version: latest,
    recommended_version: latest,
    is_up_to_date: !update,
    update_available: update,
    critical_update_available: critical,
    can_upgrade: update && d.status !== 'offline',
    upgrade_path: update ? [String(d.firmware_version), latest] : null,
    last_checked_at: iso(35),
  };
});

const groups = new Map<string, Fleet[]>();
for (const d of withFirmware) {
  const key = `${d.vendor}|${d.model}`;
  groups.set(key, [...(groups.get(key) ?? []), d]);
}

let imgSeq = 0;
const image = (
  vendor: string,
  model: string,
  deviceType: string,
  version: string,
  fleet: Fleet[],
  isLatest: boolean,
  daysOld: number,
): S['FirmwareResponse'] => {
  imgSeq += 1;
  const critical = isLatest && CRITICAL_TYPES.has(deviceType) && fleet.some((d) => d.update_available);
  return {
    id: `fw-${String(imgSeq).padStart(3, '0')}`,
    vendor,
    model,
    device_type: deviceType,
    version,
    display_name: `${model} ${version}`,
    release_type: 'stable',
    release_date: iso(60 * 24 * daysOld),
    release_notes: critical ? 'Security release: fixes a remotely reachable flaw in the management service.' : 'Stability and performance fixes.',
    release_notes_url: null,
    description: null,
    download_url: null,
    file_path: isLatest ? `/var/lib/freesdn/firmware/${vendor}/${model.replace(/\W+/g, '-')}-${version}.bin` : null,
    file_size_bytes: isLatest ? 48_000_000 + imgSeq * 1_311_000 : null,
    checksum_md5: null,
    checksum_sha256: isLatest ? `${'0'.repeat(56)}${String(imgSeq).padStart(8, '0')}` : null,
    compatible_models: [model],
    min_version: null,
    max_version: null,
    upgrade_path: null,
    is_cached: isLatest,
    cached_at: isLatest ? iso(60 * 20) : null,
    is_latest: isLatest,
    is_recommended: isLatest,
    is_critical: critical,
    is_deprecated: false,
    device_count: isLatest ? fleet.length : 0,
    devices_up_to_date: isLatest ? fleet.filter((d) => !d.update_available).length : 0,
    organization_id: demoIds.org,
    created_at: iso(60 * 24 * daysOld),
    updated_at: iso(60 * 24 * Math.min(daysOld, 2)),
  };
};

export const firmwareImages: S['FirmwareResponse'][] = [...groups.values()].flatMap((fleet) => {
  const d = fleet[0];
  const latest = latestFor(fleet.find((x) => x.update_available) ?? d);
  const rows = [image(String(d.vendor), String(d.model), String(d.device_type), latest, fleet, true, 9)];
  if (latest !== d.firmware_version) {
    rows.push(image(String(d.vendor), String(d.model), String(d.device_type), String(d.firmware_version), fleet, false, 64));
  }
  return rows;
});

const pick = (pred: (s: S['DeviceFirmwareStatusResponse']) => boolean, n: number) =>
  deviceFirmwareStatus.filter(pred).slice(0, n);

const jobDevices = (rows: S['DeviceFirmwareStatusResponse'][], states: string[]) =>
  rows.map((r, i) => ({ device_id: r.device_id, device_name: r.device_name, from_version: r.current_version, to_version: r.latest_version, status: states[i % states.length] }));

const switchesDone = pick((s) => s.vendor === 'mikrotik', 6);
const accessPoints = pick((s) => s.device_type === 'access_point', 5);
const gateways = pick((s) => s.device_type === 'firewall' || s.device_type === 'gateway', 3);

const job = (
  id: string,
  status: string,
  rows: S['DeviceFirmwareStatusResponse'][],
  states: string[],
  extra: Partial<S['UpgradeJobResponse']>,
): S['UpgradeJobResponse'] => {
  const per = jobDevices(rows, states);
  return {
    id,
    status,
    site_id: null,
    firmware_id: null,
    firmware_version: rows[0]?.latest_version ?? null,
    device_ids: rows.map((r) => r.device_id),
    devices: per,
    total_devices: rows.length,
    successful: per.filter((p) => p.status === 'completed').length,
    failed: per.filter((p) => p.status === 'failed').length,
    skipped: per.filter((p) => p.status === 'skipped').length,
    progress: rows.length ? Math.round((per.filter((p) => p.status !== 'pending').length / rows.length) * 100) : 0,
    batch_size: 2,
    delay_between_batches: 300,
    backup_before: true,
    rollback_on_failure: true,
    notify_on_complete: true,
    notify_on_failure: true,
    celery_task_id: null,
    error_message: null,
    created_by: demoUser.email,
    scheduled_at: null,
    started_at: null,
    completed_at: null,
    created_at: iso(60 * 30),
    updated_at: iso(5),
    ...extra,
  };
};

/** What the server writes on every catalog job (services/firmware.py): it fails at once and no device is tried. */
const NOT_RUN = 'Catalog firmware execution is unavailable: no verified binary deployment driver is connected. Use the controller-specific staged firmware workflow. Catalog jobs do not provide automatic backup or rollback.';
const failedAtOnce = (minutesAgo: number) => ({ started_at: iso(minutesAgo), completed_at: iso(minutesAgo), created_at: iso(minutesAgo), error_message: NOT_RUN, progress: 0 });

export const firmwareJobs: S['UpgradeJobResponse'][] = [
  job('fwjob-0003', 'failed', accessPoints, ['failed'], { site_id: demoIds.hq, ...failedAtOnce(60 * 24 * 5) }),
  job('fwjob-0002', 'failed', gateways, ['failed'], failedAtOnce(60 * 24 * 9)),
  // From a release that still marked a job as done.
  job('fwjob-0001', 'completed', switchesDone, ['completed'], { site_id: demoIds.dc, started_at: iso(60 * 24 * 90), completed_at: iso(60 * 24 * 90 - 42), created_at: iso(60 * 24 * 90 + 10) }),
];

const scheduleBase = {
  organization_id: demoIds.org,
  auto_latest: true,
  target_version: null,
  release_type: 'stable',
  timezone: 'America/Chicago',
  backup_before: true,
  rollback_on_failure: true,
  max_concurrent: 2,
  batch_size: 2,
  delay_between_batches: 300,
  notify_before: true,
  notify_before_hours: 24,
  notify_on_complete: true,
  notify_on_failure: true,
  tags: null,
  device_ids: null,
  model: null,
  created_by: demoUser.email,
  created_at: iso(60 * 24 * 40),
  updated_at: iso(60 * 24 * 3),
};

export const firmwareSchedules: S['ScheduleResponse'][] = [
  { ...scheduleBase, id: 'fwsch-001', name: 'Access points, Sunday night', description: 'All access points, latest stable, one site at a time.', is_enabled: false, site_id: null, device_type: 'access_point', vendor: null, frequency: 'weekly', time_of_day: '02:00', day_of_week: 6, day_of_month: null, maintenance_window_start: '01:00', maintenance_window_end: '05:00', last_run_at: null, next_run_at: null, total_runs: 0, last_job_id: null },
  { ...scheduleBase, id: 'fwsch-002', name: 'Core switches, monthly', description: 'MikroTik core and aggregation, after the change board.', is_enabled: false, site_id: demoIds.dc, device_type: 'switch', vendor: 'mikrotik', frequency: 'monthly', time_of_day: '03:00', day_of_week: null, day_of_month: 2, maintenance_window_start: '02:00', maintenance_window_end: '06:00', last_run_at: null, next_run_at: null, total_runs: 0, last_job_id: null },
  { ...scheduleBase, id: 'fwsch-003', name: 'Branch cameras', description: 'Paused until the NVR replacement.', is_enabled: false, site_id: demoIds.branch, device_type: 'camera', vendor: 'hikvision', auto_latest: false, target_version: '5.7.14', frequency: 'monthly', time_of_day: '22:00', day_of_week: null, day_of_month: 1, maintenance_window_start: null, maintenance_window_end: null, last_run_at: null, next_run_at: null, total_runs: 0, last_job_id: null },
];

export function firmwareSummary(siteId?: string): S['FirmwareSummaryResponse'] {
  const rows = siteId ? deviceFirmwareStatus.filter((s) => s.site_id === siteId) : deviceFirmwareStatus;
  const tally = (key: 'vendor' | 'device_type') => {
    const out: Record<string, { total: number; up_to_date: number; updates: number }> = {};
    for (const r of rows) {
      const k = String(r[key] ?? 'unknown');
      out[k] ??= { total: 0, up_to_date: 0, updates: 0 };
      out[k].total += 1;
      if (r.update_available) out[k].updates += 1;
      else out[k].up_to_date += 1;
    }
    return out;
  };
  return {
    total_devices: rows.length,
    up_to_date: rows.filter((r) => r.is_up_to_date).length,
    update_available: rows.filter((r) => r.update_available).length,
    critical_updates: rows.filter((r) => r.critical_update_available).length,
    total_firmware_images: firmwareImages.length,
    active_jobs: firmwareJobs.filter((j) => j.status === 'running').length,
    scheduled_jobs: firmwareJobs.filter((j) => j.status === 'scheduled').length,
    by_vendor: tally('vendor'),
    by_device_type: tally('device_type'),
    recent_upgrades: switchesDone.map((s, i) => ({
      device_name: s.device_name,
      from_version: '7.15.3',
      to_version: s.current_version,
      upgraded_at: iso(60 * 24 * 90 - 40 + i * 4),
      status: 'completed',
    })),
    repo_stats: { cached_images: firmwareImages.filter((f) => f.is_cached).length, cache_bytes: firmwareImages.reduce((n, f) => n + (f.file_size_bytes ?? 0), 0) },
  };
}

type Q = Record<string, unknown>;

function page<T>(items: T[], q: Q) {
  const p = Math.max(1, Number(q.page) || 1);
  const size = Math.max(1, Number(q.page_size) || 50);
  return { items: items.slice((p - 1) * size, p * size), total: items.length, page: p, page_size: size };
}

const match = (v: unknown, want: unknown) => want === undefined || want === null || want === '' || String(v) === String(want);

export function firmwareList(q: Q) {
  return page(firmwareImages.filter((f) => match(f.vendor, q.vendor) && match(f.device_type, q.device_type) && match(f.model, q.model)), q);
}

export function deviceFirmwareList(q: Q) {
  return page(
    deviceFirmwareStatus.filter((s) =>
      match(s.site_id, q.site_id) && match(s.vendor, q.vendor) && match(s.device_type, q.device_type)
      && (q.update_available === undefined || String(s.update_available) === String(q.update_available))),
    q,
  );
}

export function firmwareJobList(q: Q) {
  return page(firmwareJobs.filter((j) => match(j.status, q.status) && match(j.site_id, q.site_id)), q);
}

export function firmwareScheduleList(q: Q) {
  return page(firmwareSchedules.filter((s) => match(s.site_id, q.site_id)), q);
}
