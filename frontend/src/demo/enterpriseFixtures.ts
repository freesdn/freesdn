// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo fixtures for the enterprise pages: site groups, device groups, config
 * templates, bulk operations and SLA policies / breaches.
 *
 * Typed against the generated schemas; enum-like strings use only the values
 * the backend accepts (TemplateScope, BulkOperationStatus, the bulk
 * `operation` pattern, SLAPolicyScope / status, SLAThresholds keys,
 * SLABreachSeverity / status). `enterpriseParity.test.ts` pins them.
 */
import type { ApiSchemas as S } from '@/lib/api/generated';
import { demoCameraId, demoIds } from './identity';

const iso = (minutesAgo = 0) => new Date(Date.now() - minutesAgo * 60_000).toISOString();
const org = demoIds.org;
/** Stable, distinct UUIDs (a shared prefix would make every truncated id column look the same). */
const id = (prefix: string, n: number) => demoCameraId(`${prefix}-${n}`);

// ── Site groups ─────────────────────────────────────────────────────────────
const sg = (n: number) => id('c1000000', n);
export const siteGroups: S['SiteGroupResponse'][] = [
  { id: sg(1), organization_id: org, name: 'All offices', description: 'Every staffed location.', parent_id: null, created_at: iso(90_000), updated_at: iso(4_000) },
  { id: sg(2), organization_id: org, name: 'Headquarters', description: 'HQ campus and annex.', parent_id: sg(1), created_at: iso(88_000), updated_at: iso(4_000) },
  { id: sg(3), organization_id: org, name: 'Branches', description: 'Small offices on LTE or cable uplinks.', parent_id: sg(1), created_at: iso(88_000), updated_at: iso(12_000) },
  { id: sg(4), organization_id: org, name: 'Infrastructure', description: 'Datacenter and backup sites, no end users.', parent_id: null, created_at: iso(80_000), updated_at: iso(30_000) },
];

/** The sites of each group: a site is in one group at most, so "All offices" holds its two subgroups and no site. */
const groupSites: Record<string, { id: string; name: string }[]> = {
  [sg(2)]: [{ id: demoIds.hq, name: 'HQ Campus' }],
  [sg(3)]: [{ id: demoIds.branch, name: 'Branch Office' }],
  [sg(4)]: [{ id: demoIds.dc, name: 'Datacenter' }],
};
export const siteGroupSites = (groupId: string) => groupSites[groupId] ?? [];

// ── Device groups (match_rules are stored only, nothing evaluates them) ─────────────────────────
const dg = (n: number) => id('c2100000', n);
export const deviceGroups: S['DeviceGroupResponse'][] = [
  { id: dg(1), organization_id: org, site_id: demoIds.hq, name: 'HQ access points', description: 'Every AP on the HQ campus.', match_rules: { device_type: 'access_point' }, is_active: true, created_at: iso(70_000), updated_at: iso(3_000) },
  { id: dg(2), organization_id: org, site_id: demoIds.hq, name: 'HQ core switches', description: 'Core and aggregation layer.', match_rules: { device_type: 'switch', tags: ['core'] }, is_active: true, created_at: iso(70_000), updated_at: iso(9_000) },
  { id: dg(3), organization_id: org, site_id: demoIds.hq, name: 'Lobby cameras', description: null, match_rules: { device_type: 'camera', tags: ['lobby'] }, is_active: true, created_at: iso(40_000), updated_at: iso(40_000) },
  { id: dg(4), organization_id: org, site_id: demoIds.hq, name: 'Desk phones, floor 3', description: 'Hot-desk phones re-provisioned weekly.', match_rules: { device_type: 'voip_phone', tags: ['floor-3'] }, is_active: true, created_at: iso(36_000), updated_at: iso(2_000) },
  { id: dg(5), organization_id: org, site_id: demoIds.branch, name: 'Branch access points', description: null, match_rules: { device_type: 'access_point' }, is_active: true, created_at: iso(30_000), updated_at: iso(30_000) },
  { id: dg(6), organization_id: org, site_id: demoIds.dc, name: 'Hypervisor hosts', description: 'Retired when the cluster moved to its own group.', match_rules: { device_type: 'hypervisor' }, is_active: false, created_at: iso(60_000), updated_at: iso(20_000) },
];

// ── Config templates (merged org -> site_group -> site -> device_group) ─────
const ct = (n: number) => id('c3000000', n);
export const configTemplates: S['ConfigTemplateResponse'][] = [
  { id: ct(1), organization_id: org, name: 'Org baseline', description: 'NTP, syslog and SNMP for every device.', scope: 'organization', scope_id: null, device_type: null, config: { ntp_servers: ['10.0.0.10', '10.0.0.11'], syslog_server: '10.50.20.30', snmp: { version: 'v3', user: 'monitor' } }, priority: 100, is_active: true, created_at: iso(90_000), updated_at: iso(6_000) },
  { id: ct(2), organization_id: org, name: 'Branch uplink policy', description: 'Lower syslog volume on metered uplinks.', scope: 'site_group', scope_id: sg(3), device_type: null, config: { syslog_level: 'warning', metrics_interval_seconds: 300 }, priority: 100, is_active: true, created_at: iso(50_000), updated_at: iso(10_000) },
  { id: ct(3), organization_id: org, name: 'HQ wireless', description: 'Band steering and minimum RSSI for the campus.', scope: 'site', scope_id: demoIds.hq, device_type: 'access_point', config: { band_steering: 'prefer_5ghz', min_rssi_dbm: -75, channel_width_5ghz: 40 }, priority: 50, is_active: true, created_at: iso(45_000), updated_at: iso(1_500) },
  { id: ct(4), organization_id: org, name: 'Core switch hardening', description: 'Storm control and BPDU guard on edge ports.', scope: 'device_group', scope_id: dg(2), device_type: 'switch', config: { storm_control_pps: 1000, bpdu_guard: true, loop_detection: true }, priority: 10, is_active: true, created_at: iso(40_000), updated_at: iso(8_000) },
  { id: ct(5), organization_id: org, name: 'Floor 3 phones', description: 'Codec order and VLAN for hot desks.', scope: 'device_group', scope_id: dg(4), device_type: 'voip_phone', config: { voice_vlan: 30, codecs: ['G.722', 'PCMU'] }, priority: 20, is_active: true, created_at: iso(20_000), updated_at: iso(2_000) },
  { id: ct(6), organization_id: org, name: 'Datacenter syslog (draft)', description: 'Waiting for the new collector.', scope: 'site', scope_id: demoIds.dc, device_type: null, config: { syslog_server: '10.60.0.40' }, priority: 100, is_active: false, created_at: iso(3_000), updated_at: iso(3_000) },
];

// ── Bulk operations (push_config | reboot | firmware_update) ────────────────
const bo = (n: number) => id('c4000000', n);
export const bulkOperations: S['BulkOperationResponse'][] = [
  { job_id: bo(1), operation: 'firmware_update', status: 'running', devices_total: 24, devices_completed: 14, devices_failed: 0, devices_skipped: 0, current_stage: 1, created_at: iso(12), started_at: iso(11), completed_at: null, error_message: null },
  { job_id: bo(2), operation: 'firmware_update', status: 'failed', devices_total: 18, devices_completed: 6, devices_failed: 1, devices_skipped: 0, current_stage: 0, created_at: iso(300), started_at: iso(298), completed_at: iso(240), error_message: 'Failure threshold exceeded' },
  { job_id: bo(3), operation: 'reboot', status: 'completed', devices_total: 9, devices_completed: 9, devices_failed: 0, devices_skipped: 0, current_stage: 0, created_at: iso(1_500), started_at: iso(1_500), completed_at: iso(1_488), error_message: null },
  { job_id: bo(4), operation: 'push_config', status: 'failed', devices_total: 12, devices_completed: 0, devices_failed: 1, devices_skipped: 0, current_stage: 0, created_at: iso(2_900), started_at: iso(2_899), completed_at: iso(2_899), error_message: 'Failure threshold exceeded' },
  { job_id: bo(5), operation: 'firmware_update', status: 'completed', devices_total: 31, devices_completed: 31, devices_failed: 0, devices_skipped: 0, current_stage: 2, created_at: iso(5_800), started_at: iso(5_790), completed_at: iso(5_400), error_message: null },
  { job_id: bo(6), operation: 'reboot', status: 'failed', devices_total: 2, devices_completed: 0, devices_failed: 2, devices_skipped: 0, current_stage: 0, created_at: iso(8_700), started_at: iso(8_700), completed_at: iso(8_698), error_message: null },
  { job_id: bo(7), operation: 'push_config', status: 'pending', devices_total: 6, devices_completed: 0, devices_failed: 0, devices_skipped: 0, current_stage: 0, created_at: iso(2), started_at: null, completed_at: null, error_message: null },
  { job_id: bo(8), operation: 'push_config', status: 'cancelled', devices_total: 40, devices_completed: 0, devices_failed: 0, devices_skipped: 0, current_stage: 0, created_at: iso(10_100), started_at: null, completed_at: iso(10_090), error_message: null },
];

/** Why each kind of job failed on a device. A config push is refused for every device (device_writes.py). */
const BULK_ERRORS: Record<string, string> = {
  push_config:
    "Bulk config push is not available for this device: FreeSDN's Omada adapter cannot apply a full configuration. Nothing was sent. "
    + 'Config templates, drift and bulk config push are records in FreeSDN only and never touch a device. A change across firewalls '
    + 'goes through Firewall > Orchestration (VLANs and VLAN templates, distribution with rollback, drift check).',
  firmware_update: 'The device did not come back within 10 minutes.',
  reboot: 'The controller did not answer within 10 seconds.',
};

/** GET /enterprise/bulk-operations/{id}: the job with one result per device it tried (the list leaves them out). */
export function bulkOperation(jobId: string, devices: { id: string; name: string; device_type?: string | null }[]) {
  const job = bulkOperations.find((b) => b.job_id === jobId);
  if (!job) return null;
  const targets = devices.filter((d) => d.device_type === 'access_point' || d.device_type === 'switch');
  const tried = targets.slice(0, job.devices_completed + job.devices_failed);
  return {
    ...job,
    device_results: tried.map((d, i) => (i < job.devices_completed
      ? { device_id: d.id, device_name: d.name, status: 'success', error: null, duration_ms: 42_000 + i * 700 }
      : { device_id: d.id, device_name: d.name, status: 'failed', error: BULK_ERRORS[job.operation], duration_ms: 90 })),
  };
}

// ── SLA policies and breaches ───────────────────────────────────────────────
const sp = (n: number) => id('c5000000', n);
export const slaPolicies: S['SLAPolicyResponse'][] = [
  { id: sp(1), organization_id: org, name: 'HQ campus health', description: 'Campus health for the service desk report.', status: 'active', scope: 'site', scope_id: demoIds.hq, scope_name: 'HQ Campus', thresholds: { health_score_min: 85 }, evaluation_window_minutes: 15, breach_after_consecutive: 3, warning_threshold_percent: 95, notification_channels: { email: ['noc@example.com'] }, escalation_policy: null, current_compliance_percent: 99.2, last_evaluated_at: iso(4), created_at: iso(80_000), updated_at: iso(4), author_lost_access: false },
  { id: sp(2), organization_id: org, name: 'All sites health', description: 'Every device of the organization.', status: 'active', scope: 'organization', scope_id: null, scope_name: null, thresholds: { health_score_min: 95 }, evaluation_window_minutes: 15, breach_after_consecutive: 3, warning_threshold_percent: 90, notification_channels: { email: ['noc@example.com'] }, escalation_policy: { after_minutes: 60, notify: ['it-lead@example.com'] }, current_compliance_percent: 91.8, last_evaluated_at: iso(4), created_at: iso(60_000), updated_at: iso(4), author_lost_access: false },
  { id: sp(3), organization_id: org, name: 'Front door camera uptime', description: 'The camera on the public entrance.', status: 'active', scope: 'camera', scope_id: demoCameraId('cam-front-door'), scope_name: 'Front Door Camera', thresholds: { uptime_percent_min: 99.5 }, evaluation_window_minutes: 60, breach_after_consecutive: 2, warning_threshold_percent: 95, notification_channels: null, escalation_policy: null, current_compliance_percent: 98.1, last_evaluated_at: iso(18), created_at: iso(40_000), updated_at: iso(18), author_lost_access: false },
  { id: sp(4), organization_id: org, name: 'Datacenter health', description: 'Being tuned before it goes live.', status: 'draft', scope: 'site', scope_id: demoIds.dc, scope_name: 'Datacenter', thresholds: { health_score_min: 90 }, evaluation_window_minutes: 30, breach_after_consecutive: 3, warning_threshold_percent: 90, notification_channels: null, escalation_policy: null, current_compliance_percent: null, last_evaluated_at: null, created_at: iso(2_000), updated_at: iso(2_000), author_lost_access: false },
];

const sb = (n: number) => id('c5100000', n);
export const slaBreaches: S['SLABreachResponse'][] = [
  { id: sb(1), policy_id: sp(2), organization_id: org, severity: 'critical', status: 'active', violated_metric: 'health_score_min', threshold_value: 95, actual_value: 87.2, deviation_percent: 8.2, started_at: iso(48), resolved_at: null, acknowledged_at: null, acknowledged_by: null, duration_minutes: null, context: { window_minutes: 15 }, notes: null },
  { id: sb(2), policy_id: sp(3), organization_id: org, severity: 'warning', status: 'acknowledged', violated_metric: 'uptime_percent_min', threshold_value: 99.5, actual_value: 98.1, deviation_percent: 1.4, started_at: iso(400), resolved_at: null, acknowledged_at: iso(380), acknowledged_by: 'Dana Ortiz', duration_minutes: null, context: { camera: 'Front Door Camera' }, notes: 'PoE budget on the lobby switch; replacement injector ordered.' },
  { id: sb(3), policy_id: sp(1), organization_id: org, severity: 'warning', status: 'resolved', violated_metric: 'health_score_min', threshold_value: 85, actual_value: 79, deviation_percent: 7.1, started_at: iso(1_300), resolved_at: iso(1_240), acknowledged_at: iso(1_290), acknowledged_by: 'Sam Lee', duration_minutes: 60, context: {}, notes: 'Firmware rollout on HQ APs.' },
  { id: sb(4), policy_id: sp(2), organization_id: org, severity: 'critical', status: 'resolved', violated_metric: 'health_score_min', threshold_value: 95, actual_value: 71.5, deviation_percent: 24.7, started_at: iso(4_400), resolved_at: iso(4_310), acknowledged_at: null, acknowledged_by: null, duration_minutes: 90, context: { site: 'BR-LTE' }, notes: null },
];

const filterBy = <T>(rows: T[], q: Record<string, unknown>, keys: (keyof T & string)[]) =>
  rows.filter((r) => keys.every((k) => q[k] == null || q[k] === '' || String(r[k]) === String(q[k])));

export const slaPolicyList = (q: Record<string, unknown>): S['SLAPolicyListResponse'] => {
  const policies = filterBy(slaPolicies, q, ['status', 'scope']);
  return { policies, total: policies.length };
};

export const slaBreachList = (q: Record<string, unknown>): S['SLABreachListResponse'] => {
  const breaches = filterBy(slaBreaches, q, ['status', 'severity', 'policy_id']);
  return { breaches, total: breaches.length };
};

/** Derived from the lists above so the summary cards and the tables agree. */
export const slaSummary = (): S['SLAComplianceSummary'] => {
  const active = slaPolicies.filter((p) => p.status === 'active');
  const scored = active.filter((p) => p.current_compliance_percent != null);
  const avg = scored.reduce((s, p) => s + (p.current_compliance_percent ?? 0), 0) / (scored.length || 1);
  const worst = [...scored].sort((a, b) => (a.current_compliance_percent ?? 0) - (b.current_compliance_percent ?? 0))[0] ?? null;
  return {
    total_policies: slaPolicies.length,
    active_policies: active.length,
    active_breaches: slaBreaches.filter((b) => b.status !== 'resolved').length,
    breaches_last_24h: slaBreaches.filter((b) => Date.parse(b.started_at) > Date.now() - 86_400_000).length,
    avg_compliance_percent: Math.round(avg * 10) / 10,
    worst_policy: worst,
    compliance_trend: [],
  };
};

export const filterDeviceGroups = (q: Record<string, unknown>) => filterBy(deviceGroups, q, ['site_id']);
export const filterTemplates = (q: Record<string, unknown>) => filterBy(configTemplates, q, ['scope', 'device_type']);
export const filterBulkOperations = (q: Record<string, unknown>) => filterBy(bulkOperations, q, ['status']);

/**
 * GET /enterprise/devices/{id}/config/resolved for a demo device: the active templates that reach it, merged in the
 * backend's order (organization, then its site), each named in the chain the way the backend names it ("[org] ...",
 * "[site] ..."). Site and device groups are left out: the demo keeps no group membership per device. Unmatched, the
 * generic list fallback had no `template_chain` and the Reconciliation inspector crashed.
 */
export function resolvedConfig(device: { id: string; site_id?: string | null; device_type?: string | null }) {
  const reaches = (t: (typeof configTemplates)[number]) => t.is_active && (t.device_type == null || t.device_type === device.device_type);
  const levels: Array<[string, (t: (typeof configTemplates)[number]) => boolean]> = [
    ['org', (t) => t.scope === 'organization'],
    ['site', (t) => t.scope === 'site' && t.scope_id === device.site_id],
  ];
  const template_chain: string[] = [];
  let resolved_config: Record<string, unknown> = {};
  for (const [label, inLevel] of levels) {
    for (const t of configTemplates.filter((x) => inLevel(x) && reaches(x))) {
      template_chain.push(`[${label}] ${t.name}`);
      resolved_config = { ...resolved_config, ...(t.config as Record<string, unknown>) };
    }
  }
  return { device_id: device.id, resolved_config, template_chain };
}

/**
 * GET /enterprise/devices/{id}/config: what the last reconcile run recorded. Desired is the merged templates. Nothing was
 * ever pushed (no adapter applies a full config) and nothing records a running configuration, so there is no drift to show.
 */
export function deviceConfig(device: Parameters<typeof resolvedConfig>[0]): S['DeviceConfigResponse'] {
  return {
    device_id: device.id,
    organization_id: org,
    desired_config: resolvedConfig(device).resolved_config,
    pushed_config: {},
    running_config: {},
    desired_updated_at: iso(35),
    pushed_at: null,
    push_result: null,
    push_error: null,
    running_synced_at: null,
    has_drift: false,
    drift_check: 'not_checked',
    drift_details: null,
    drift_detected_at: null,
    drift_acknowledged: false,
    auto_remediate: false,
    config_version: 1,
    device_overrides: {},
  };
}
