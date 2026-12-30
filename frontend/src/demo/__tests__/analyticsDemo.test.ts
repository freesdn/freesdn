// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's numbers come from its own device list. Choosing a site changed nothing on the dashboard, Branch Office was
 * 19/19 online on Analytics and 17/19 on the comparison, every site was 94% online, and "Last 24h" stood under 30 days.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import type { DashboardSummary, EnterpriseAnalytics } from '@/lib/api/types';
import { firmwareSchedules } from '../firmwareFixtures';
import { countedControllers, devices, sites } from '../fixtures';
import { demoIds } from '../identity';
import { demoAxiosAdapter } from '../mockApi';

const get = async <T>(url: string, params?: object) =>
  (await demoAxiosAdapter({ method: 'get', url, params, headers: {} } as unknown as InternalAxiosRequestConfig)).data as T;

const online = (siteId: string) => devices.filter((d) => d.site_id === siteId && d.status === 'online').length;
const all = (siteId: string) => devices.filter((d) => d.site_id === siteId).length;

describe('a selected site', () => {
  it('has its own dashboard summary', async () => {
    const s = await get<DashboardSummary>('/analytics/dashboard/summary', { site_id: demoIds.branch });
    expect([s.total_devices, s.devices_online, s.total_sites]).toEqual([all(demoIds.branch), online(demoIds.branch), 1]);
  });

  it('has its own analytics and audit events, and the security numbers of the whole organization, as on the server', async () => {
    const [site, org] = await Promise.all([
      get<EnterpriseAnalytics>('/analytics/dashboard/enterprise', { site_id: demoIds.dc }),
      get<EnterpriseAnalytics>('/analytics/dashboard/enterprise'),
    ]);
    expect(site.fleet.total).toBe(all(demoIds.dc));
    expect(site.sites.map((s) => s.id)).toEqual([demoIds.dc]);
    expect(Object.values(site.fleet.by_type).reduce((n, t) => n + t.total, 0)).toBe(site.fleet.total);
    expect(site.controllers.every((c) => countedControllers.find((x) => x.id === c.id)?.site_id === demoIds.dc)).toBe(true);
    expect(site.audit.total_events).toBeLessThan(org.audit.total_events);
    expect(site.security).toEqual(org.security);
  });
});

it('counts events over the period that was asked for', async () => {
  const [day, week] = await Promise.all([24, 168].map((hours) => get<EnterpriseAnalytics>('/analytics/dashboard/enterprise', { hours })));
  expect(week.hours).toBe(168);
  expect(week.audit.total_events).toBeGreaterThan(day.audit.total_events);
  expect(Object.values(week.audit.by_level).reduce((a, b) => a + b, 0)).toBe(week.audit.total_events);
});

it('splits audit events by the results the server stores', async () => {
  const { audit } = await get<EnterpriseAnalytics>('/analytics/dashboard/enterprise');
  expect(Object.keys(audit.by_level).sort()).toEqual(['failure', 'success']);
});

it('gives the same online count per site on the comparison and in Analytics', async () => {
  const [{ sites: rows }, { sites: health }] = await Promise.all([
    get<{ sites: { site_id: string; devices: { total: number; online: number; online_pct: number }; controllers: { total: number } }[] }>('/analytics/sites/comparison'),
    get<EnterpriseAnalytics>('/analytics/dashboard/enterprise'),
  ]);
  for (const row of rows) {
    const same = health.find((s) => s.id === row.site_id);
    expect([row.devices.total, row.devices.online]).toEqual([same?.devices, same?.online]);
    expect(row.devices.online_pct).toBeCloseTo((100 * row.devices.online) / row.devices.total, 0);
    expect(same?.health).toBeCloseTo(row.devices.online_pct, 0);
    expect(row.controllers.total).toBe(countedControllers.filter((c) => c.site_id === row.site_id).length);
    expect(sites.find((s) => s.id === row.site_id)?.controller_count).toBe(row.controllers.total);
  }
});

it('uses only frequencies the server has (ScheduleFrequency)', () => {
  for (const s of firmwareSchedules) {
    expect(['weekly', 'monthly', 'on_release']).toContain(s.frequency);
    if (s.frequency === 'monthly') expect(s.day_of_month).not.toBeNull();
  }
});
