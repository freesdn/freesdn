// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Page review of 2026-12-21: the demo showed things the server cannot send, and log numbers that disagreed. */
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import { isCatastrophic } from '@/components/gateways/PendingChangesDrawer';
import { checkedOnTheRouter, describeApplyError, type PendingChangeResponse } from '@/lib/api/pendingChanges';
import { parseGatewayBackupInventory } from '@/lib/gateway-backup-inventory';
import { demoHypervisorGuests, demoStagedChanges, firewallDemoIds, pendingChanges } from '../fixtures';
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

  it('offers only operations and events the product has, with their fields', async () => {
    const { operations, events } = await get('/fabric/catalog');
    const root = resolve(process.cwd(), '../backend/app');
    const code = ['core/fabric/builtin_ops.py', 'modules/cameras/module.py', 'modules/storage/module.py', 'modules/network/module.py', 'modules/cameras/event_types.py']
      .map((f) => readFileSync(join(root, f), 'utf8')).join('\n');
    for (const o of operations) {
      expect(code, o.id).toContain(`id="${o.id}"`);
      expect(code, o.title).toContain(`"${o.title}"`);
    }
    for (const e of events) expect(code, e.title).toContain(`"${e.title}"`);
    for (const c of fabricConnections) {
      const event = events.find((e: { event_type: string }) => e.event_type === c.source_event);
      expect(event, c.source_event).toBeDefined();
      const { logic, conditions } = c.conditions as { logic: string; conditions: { field: string; operator: string }[] };
      expect(logic).toBe('and');
      for (const k of conditions) {
        expect(Object.keys(k).sort()).toEqual(['field', 'operator', 'value']);
        expect(Object.keys(event.payload_schema.properties)).toContain(k.field.split('.')[0]);
      }
      for (const s of c.steps) {
        const op = operations.find((o: { id: string }) => o.id === s.operation_id);
        expect(op, s.operation_id).toBeDefined();
        const given = Object.keys(s.params ?? {});
        expect(Object.keys(op.input_schema.properties)).toEqual(expect.arrayContaining(given));
        expect(given).toEqual(expect.arrayContaining(op.input_schema.required));
      }
    }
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

  it('asks before the delete of a route as the server does: after it looked at the router, and only unconfirmed', async () => {
    const waiting = await get(`/gateway-vpn/changes/by-gateway/${firewallDemoIds.gwMikrotik}`, { status: 'pending' });
    const change = waiting.find((c: PendingChangeResponse) => checkedOnTheRouter(c));
    const apply = (confirmed: boolean) => demoAxiosAdapter({
      url: `/gateway-vpn/changes/${change.id}/apply`, method: 'post', data: JSON.stringify({ force: true, confirmed }), headers: {},
    } as unknown as InternalAxiosRequestConfig);
    expect(describeApplyError(await apply(false).catch((e: unknown) => e)).asks).toMatch(/could cut FreeSDN off.*Nothing was changed$/);
    expect((await apply(true)).data).toMatchObject({ demo: true, read_only: true });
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

  it('answers the DNS and backup tabs of the firewall in the shapes the pages read', async () => {
    const gw = firewallDemoIds.gwOpnsense;
    expect((await get(`/firewall/gateways/${gw}/dns/unbound-status`)).status.status).toBe('running');
    const backups = parseGatewayBackupInventory(await get(`/firewall/gateways/${gw}/backups`), gw);
    expect(backups?.length).toBeGreaterThan(0);
    const diff = await get(`/firewall/gateways/${gw}/config/diff`);
    expect(diff).toMatchObject({ comparison_available: true, has_changes: diff.diff_lines.length > 0 });
    expect(diff.compared_with.filename).toBe(backups![0]!.filename);
  });

  it('gives a container a root disk, not the keys of a virtual machine', async () => {
    const container = demoHypervisorGuests.find((g) => g.vm_type === 'lxc')!;
    const vm = demoHypervisorGuests.find((g) => g.vm_type === 'qemu')!;
    const config = (g: typeof vm) => get(`/hypervisor/controllers/pve/nodes/${g.node}/${g.vm_type}/${g.vmid}/config`);
    expect(await config(container)).toMatchObject({ hostname: container.name, rootfs: expect.stringContaining(`${container.disk_gb}G`) });
    expect(await config(container)).not.toHaveProperty('scsi0');
    expect(await config(vm)).toHaveProperty('scsi0');
  });

  it.each([['hour', 3600], ['day', 86_400], ['week', 604_800]])('a chart of the last %s covers no more than that', async (timeframe, seconds) => {
    for (const path of ['', '/qemu/101']) {
      const points = await get(`/hypervisor/controllers/pve/nodes/pve-node-01${path}/rrd`, { timeframe });
      expect(points.length).toBeGreaterThan(20);
      const span = points[points.length - 1].time - points[0].time;
      expect(span).toBeLessThan(seconds);
      expect(span).toBeGreaterThan(seconds * 0.9);
    }
  });

  it('knows no load, uptime or temperature of a device that does not answer', async () => {
    const { items } = await get('/devices/', { page_size: 200 });
    const gone = items.filter((d: { status: string }) => d.status === 'offline');
    expect(gone.length).toBeGreaterThan(0);
    for (const d of gone) expect(d.cpu_usage ?? d.memory_usage ?? d.uptime ?? null).toBeNull();
  });
});
