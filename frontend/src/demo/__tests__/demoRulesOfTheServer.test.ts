// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Page review of 2026-12-21: the demo showed things the server cannot send, and log numbers that disagreed. */
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import { isCatastrophic } from '@/components/gateways/PendingChangesDrawer';
import { demoStagedChanges, pendingChanges } from '../fixtures';
import { demoIds } from '../identity';
import { demoAxiosAdapter } from '../mockApi';
import { fabricConnections } from '../opsFixtures';
import { vpnTunnels } from '../vpnFixtures';

const get = async (url: string, params: Record<string, unknown> = {}) =>
  (await demoAxiosAdapter({ url, method: 'get', params, headers: {} } as unknown as InternalAxiosRequestConfig)).data;

describe('the demo keeps the rules of the server', () => {
  it('has one tunnel between two sites (uq_s2s_tunnel_sites, either direction)', () => {
    const pairs = vpnTunnels.map((t) => [t.site_a_id, t.site_b_id].sort().join());
    expect(new Set(pairs).size).toBe(pairs.length);
  });

  it('uses only the template roots Fabric resolves', () => {
    const used = [...JSON.stringify(fabricConnections).matchAll(/\{\{([^}]+)\}\}/g)].map((m) => m[1]);
    expect(used.length).toBeGreaterThan(0);
    for (const u of used) expect(u).toMatch(/^(trigger|steps)\./);
  });

  it('lists the runs a Fabric connection counts', async () => {
    const c = fabricConnections.find((x) => x.run_count > 0 && x.run_count < 50)!;
    const { runs, total } = await get(`/fabric/connections/${c.id}/runs`, { limit: 50 });
    expect(runs).toHaveLength(c.run_count);
    expect(total).toBe(c.run_count);
    expect(runs[0].created_at).toBe(c.last_run_at);
  });

  it('counts the same log events on the overview and under All logs', async () => {
    const health = await get('/logs/health');
    const stats = await get('/logs/stats', { hours: 24 });
    expect(stats.total).toBe(health.total_events_24h);
    expect(stats.by_level.error).toBe(health.error_count_24h);
    expect(stats.by_level.critical).toBe(health.critical_count_24h);
    expect(stats.by_level.warning).toBe(health.warning_count_24h);
    expect(Object.values<number>(stats.by_level).reduce((a, b) => a + b, 0)).toBe(stats.total);
    expect(health.daily_histogram).toHaveLength(7);
    expect(health.daily_histogram.reduce((sum: number, d: { total: number }) => sum + d.total, 0)).toBe(health.total_events_7d);
    for (const item of health.needs_attention) expect(['security', 'error', 'anomaly', 'incident']).toContain(item.type);
    for (const b of stats.by_hour) expect(b.start.slice(11, 16)).toBe(b.hour);
    expect(new Set(stats.by_hour.map((b: { start: string }) => b.start)).size).toBe(24);
  });

  it('says of every staged change whether the server asks for a confirmation, as its own rules do', async () => {
    const ids = [...new Set([...pendingChanges, ...demoStagedChanges].map((c) => c.controller_id))];
    const rows = (await Promise.all(ids.map((id) => get(`/gateway-vpn/changes/by-gateway/${id}`, { status: 'all' })))).flat();
    expect(rows.length).toBeGreaterThan(10);
    for (const { requires_confirmation, ...row } of rows) {
      // Without the field the page asks its own list, which catastrophicParity.test.ts holds against the server's.
      expect(requires_confirmation, row.feature).toBe(isCatastrophic(row));
    }
  });

  it('counts audit events and incidents for the chosen site, and names the numbers that stay the organization\'s', async () => {
    const all = await get('/analytics/dashboard/enterprise', { hours: 24 });
    const site = await get('/analytics/dashboard/enterprise', { hours: 24, site_id: demoIds.branch });
    expect(all.organization_wide).toEqual([]);
    expect(site.organization_wide.every((name: string) => name.startsWith('security.'))).toBe(true);
    expect(site.security).toEqual(all.security);
    expect(site.audit.total_events).toBeLessThan(all.audit.total_events);
    expect(site.incidents.total).toBeLessThan(all.incidents.total);
  });

  it('gives the agent list and the agent the fields their pages show', async () => {
    const { items } = await get('/agents/');
    for (const a of [...items, await get('/agents/agent-branch')]) {
      expect(a).toMatchObject({ agent_type: 'scanner', is_approved: true, is_enabled: true, site_name: 'Branch Office' });
      expect(a.last_ip).toBeTruthy();
      expect(a.last_heartbeat).toBeTruthy();
    }
  });
});
