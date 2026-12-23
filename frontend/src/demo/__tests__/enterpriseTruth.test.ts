// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The enterprise demo shows only what a real install can show: providers the server offers with the fields it asks
 * for, SLA policies it measures, bulk jobs that end the way its jobs end, and lists that follow the query.
 */
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '../mockApi';

const read = (p: string) => readFileSync(resolve(process.cwd(), p), 'utf8').replace(/\r\n/g, '\n');
const notification = read('../backend/app/services/notification.py');
const sla = read('../backend/app/services/sla.py');
const deviceWrites = read('../backend/app/services/device_writes.py');

async function get(url: string, params?: Record<string, unknown>) {
  const res = await demoAxiosAdapter({ method: 'get', url, params, headers: {} } as unknown as InternalAxiosRequestConfig);
  return res.data;
}

const entryOf = (id: string) => get(`/enterprise/devices/${id}/config`);
const resolvedOf = (id: string) => get(`/enterprise/devices/${id}/config/resolved`);

/** type -> name, channel and field names, from NotificationService.PROVIDER_TYPES. */
const serverTypes = new Map(
  notification
    .slice(notification.indexOf('PROVIDER_TYPES: list'), notification.indexOf('return cls.PROVIDER_TYPES'))
    .split(/^ {8}\{$/m)
    .slice(1)
    .map((block) => [
      /"type": "([a-z_]+)"/.exec(block)![1],
      {
        name: /"name": "([^"]+)"/.exec(block)![1],
        channel: /"channel": "([^"]+)"/.exec(block)![1],
        fields: [...block.matchAll(/^ {16}"([a-z_]+)": \{/gm)].map((m) => m[1]).sort(),
      },
    ]),
);

describe('notification providers', () => {
  it('offers types of the server, with their names and fields', async () => {
    expect(serverTypes.size).toBeGreaterThan(10);
    for (const type of await get('/notifications/providers/types')) {
      const server = serverTypes.get(type.type);
      expect(server, type.type).toBeDefined();
      expect({ name: type.name, channel: type.channel, fields: Object.keys(type.config_schema).sort() }, type.type).toEqual(server);
    }
  });

  it('has providers of those types only', async () => {
    for (const p of await get('/notifications/providers')) {
      expect(serverTypes.get(p.provider_type)?.channel, p.name).toBe(p.channel);
      expect(p.is_verified && p.last_error, p.name).toBeFalsy();
    }
  });
});

describe('SLA policies', () => {
  const measured = new Map(
    [...sla.slice(sla.indexOf('MEASURED_THRESHOLDS'), sla.indexOf('CAMERA_UPTIME_MIN')).matchAll(/^ {4}"([a-z_]+)": frozenset\(\{"([a-z_]+)"\}\)/gm)]
      .map((m) => [m[1], m[2]]),
  );

  it('have a scope the server measures, with its threshold only', async () => {
    expect(measured.size).toBe(4);
    for (const p of (await get('/sla/policies')).policies) {
      expect(Object.keys(p.thresholds), p.name).toEqual([measured.get(p.scope)]);
    }
  });

  it('have breaches of that threshold, on its wrong side', async () => {
    const { policies } = await get('/sla/policies');
    for (const b of (await get('/sla/breaches')).breaches) {
      const policy = policies.find((p: { id: string }) => p.id === b.policy_id);
      expect(policy.thresholds[b.violated_metric], b.id).toBe(b.threshold_value);
      expect(b.actual_value, b.id).toBeLessThan(b.threshold_value);
    }
  });
});

describe('bulk operations', () => {
  it('end as the server ends them: a config push reaches no device, and nothing is paused or rolled back', async () => {
    const jobs = await get('/enterprise/bulk-operations');
    for (const job of jobs) {
      expect(['pending', 'running', 'completed', 'failed', 'cancelled'], job.job_id).toContain(job.status);
      if (job.operation === 'push_config') expect(job.devices_completed, job.job_id).toBe(0);
      expect(job.error_message ?? '', job.job_id).not.toMatch(/roll/i);
    }
    expect(jobs.some((j: { operation: string; status: string }) => j.operation === 'push_config' && j.status === 'failed')).toBe(true);
  });

  it('name each device of a finished job, and why a config push was refused', async () => {
    const refusal = /RECORDS_ONLY = \(\n([\s\S]*?)\n\)/.exec(deviceWrites)![1].match(/"([^"]*)"/g)!.map((s) => s.slice(1, -1)).join('');
    for (const row of await get('/enterprise/bulk-operations')) {
      const job = await get(`/enterprise/bulk-operations/${row.job_id}`);
      const count = (status: string) => job.device_results.filter((r: { status: string }) => r.status === status).length;
      expect([count('success'), count('failed'), count('skipped')], job.job_id).toEqual([job.devices_completed, job.devices_failed, job.devices_skipped]);
      expect(new Set(job.device_results.map((r: { device_id: string }) => r.device_id)).size, job.job_id).toBe(job.device_results.length);
      if (job.operation === 'push_config') {
        for (const r of job.device_results) expect(r.error, job.job_id).toContain(refusal);
      }
    }
  });
});

it('sorts the device health as asked, the ones without a value last', async () => {
  const scores = async (params: Record<string, unknown>) =>
    (await get('/enterprise/health/devices', { limit: 500, ...params })).devices.map((d: { health_score: number }) => d.health_score);
  const up = await scores({ sort_by: 'health_score', sort_dir: 'asc' });
  expect(up).toEqual([...up].sort((a, b) => a - b));
  expect(await scores({ sort_by: 'health_score', sort_dir: 'desc' })).toEqual([...up].reverse());
  const names = (await get('/enterprise/health/devices', { limit: 500, sort_by: 'device_name', sort_dir: 'asc' })).devices.map((d: { device_name: string }) => d.device_name);
  expect(names).toEqual([...names].sort());
});

it('has the sites of a site group, each site in one group at most', async () => {
  const groups = await get('/enterprise/site-groups');
  const sites = (await Promise.all(groups.map((g: { id: string }) => get(`/enterprise/site-groups/${g.id}/sites`)))).flat();
  expect(sites.length).toBeGreaterThan(0);
  for (const s of sites) expect(s).toEqual({ id: expect.any(String), name: expect.any(String) });
  expect(new Set(sites.map((s) => s.id)).size).toBe(sites.length);
});

it('has a config entry per device that agrees with its templates, and nothing the server never records', async () => {
  const { devices } = await get('/enterprise/health/devices', { limit: 500 });
  for (const d of devices.slice(0, 5)) {
    const entry = await entryOf(d.device_id);
    expect(entry.desired_config, d.device_name).toEqual((await resolvedOf(d.device_id)).resolved_config);
    expect([entry.running_config, entry.pushed_config, entry.has_drift, entry.pushed_at, entry.auto_remediate]).toEqual([{}, {}, false, null, false]);
  }
});

it('scores health on reachability alone: a device is at 100 or at 0', async () => {
  const { devices } = await get('/enterprise/health/devices', { limit: 500 });
  expect([...new Set(devices.map((d: { health_score: number }) => d.health_score))].sort()).toEqual([0, 100]);
  expect(devices.every((d: { drift_score: number | null }) => d.drift_score === null)).toBe(true);
  for (const s of await get('/enterprise/health/site-ranking')) expect(s.uptime_percent, s.site_name).toBeNull();
});

it('correlates only events the server stores, enough of them for the rule, inside its window', async () => {
  const cameraTypes = read('../backend/app/modules/cameras/event_types.py');
  const pushed = /PUSH_ALERT_TYPES[^{]*\{([^}]+)\}/.exec(cameraTypes)![1].split(',').map((name) => name.trim()).filter(Boolean)
    .map((name) => `camera.alert.${new RegExp(`^${name} = "([a-z_]+)"`, 'm').exec(cameraTypes)![1]}`);
  expect(pushed).toHaveLength(4);
  const stored = ['device.status.changed', ...pushed];
  const { rules } = await get('/correlation/rules');
  type Pattern = { event_type: string; min_count: number };
  for (const rule of rules) for (const p of rule.event_patterns as Pattern[]) expect(stored, rule.name).toContain(p.event_type);
  const { incidents } = await get('/correlation/incidents');
  expect(incidents.length).toBeGreaterThan(3);
  for (const incident of incidents) {
    const rule = rules.find((r: { id: string }) => r.id === incident.rule_id);
    const events = await get(`/correlation/incidents/${incident.id}/events`);
    expect(events, incident.title).toHaveLength(incident.event_count);
    expect(incident.site_id === null, incident.title).toBe(rule.scope !== 'site');
    const opened = Date.parse(incident.opened_at);
    const first = events.filter((e: { event_timestamp: string }) => Date.parse(e.event_timestamp) <= opened);
    for (const e of first) expect(opened - Date.parse(e.event_timestamp), incident.title).toBeLessThanOrEqual(rule.time_window_seconds * 1000);
    for (const p of rule.event_patterns as Pattern[]) {
      expect(first.filter((e: { event_type: string }) => e.event_type === p.event_type).length, incident.title).toBeGreaterThanOrEqual(p.min_count);
    }
  }
});

it('assigns incidents to demo users, by id', async () => {
  const ids = (await get('/users', { per_page: 100 })).items.map((u: { id: string }) => u.id);
  const assigned = (await get('/correlation/incidents')).incidents.map((i: { assigned_to: string | null }) => i.assigned_to).filter(Boolean);
  expect(assigned.length).toBeGreaterThan(0);
  for (const id of assigned) {
    expect(ids).toContain(id);
    expect((await get(`/users/${id}`)).id).toBe(id);
  }
});

it('has incidents and correlation rules of the severities the server takes', async () => {
  const pattern = /severity: str = Field\("medium", pattern=r"(\^[^"]+\$)"\)/.exec(read('../backend/app/schemas/correlation.py'))![1];
  const { incidents } = await get('/correlation/incidents');
  const { rules } = await get('/correlation/rules');
  expect(incidents.length).toBeGreaterThan(0);
  for (const row of [...incidents, ...rules]) expect(row.severity, row.title ?? row.name).toMatch(new RegExp(pattern));
});
