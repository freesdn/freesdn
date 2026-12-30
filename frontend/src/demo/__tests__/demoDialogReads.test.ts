// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Two demo reads had no fixture and fell back to an empty list, so the dialogs reading them crashed (UI walk
 * 2026-12-18): the Fabric connection dialog reads `counts.total` from GET /fabric/connections/suggest, and the
 * Reconciliation inspector reads `template_chain` from GET /enterprise/devices/{id}/config/resolved. Both now answer
 * in the backend's shape.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import { demoAxiosAdapter } from '../mockApi';

async function get(url: string, params?: Record<string, unknown>) {
  const res = await demoAxiosAdapter({ method: 'get', url, params, headers: {} } as unknown as InternalAxiosRequestConfig);
  return res.data;
}

it.each(['/firewall/gateways/gw/test', '/controllers/test-connection', '/backups/storage-locations/loc/test', '/notifications/providers/p/verify'])(
  'a test that nothing was asked for has not passed (%s)', async (url) => {
    const { data } = await demoAxiosAdapter({ method: 'post', url, headers: {} } as unknown as InternalAxiosRequestConfig);
    expect(data).toMatchObject({ success: false, checked: false });
    expect(data.message).not.toMatch(/changes are disabled/);
  });

describe('demo reads behind dialogs', () => {
  it('suggests targets for a fabric event with their counts', async () => {
    const s = await get('/fabric/connections/suggest', { source_event: 'device.status.changed' });
    expect(s.source_event).toBe('device.status.changed');
    expect(s.event?.event_type).toBe('device.status.changed');
    expect(s.counts).toEqual({ total: s.targets.length, allowed: s.targets.length });
    expect(s.targets.length).toBeGreaterThan(0);
    for (const t of s.targets) expect(['artifact', 'data']).toContain(t.match);
  });

  it("resolves a device's config with the chain of templates that reach it", async () => {
    const r = await get('/enterprise/devices/dev-fw-hq/config/resolved');
    expect(r.device_id).toBe('dev-fw-hq');
    expect(r.template_chain).toContain('[org] Org baseline');
    expect(r.resolved_config).toMatchObject({ syslog_server: '10.50.20.30' });
  });

  it('answers the discovery topology as a graph that matches the fleet overview', async () => {
    const overview = await get('/agents/fleet/overview');
    const g = await get('/discovery/topology', { include_adopted: true });
    const hosts = g.nodes.filter((n: { type: string }) => n.type === 'host');
    expect(hosts).toHaveLength(overview.discovered_hosts_total);
    expect(hosts.filter((h: { is_adopted: boolean }) => !h.is_adopted)).toHaveLength(overview.discovered_hosts_unadopted);
    expect(g.subnets).toHaveLength(1);
    expect(Array.isArray(g.edges)).toBe(true);
  });
});
