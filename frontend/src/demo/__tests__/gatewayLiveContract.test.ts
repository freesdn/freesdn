// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's gateway live reads pass the checks the gateway page applies to
 * real answers. They had no gateway_id envelope (and the summary and WAN
 * health lacked required fields), so every overview panel of the demo
 * gateway read "Gateway status is unavailable".
 */
import axios from 'axios';
import { describe, expect, it } from 'vitest';
import { validatedAggregate } from '@/pages/firewall/gateway-tabs/gatewayAggregateRead';
import { validatedSystemRead } from '@/pages/firewall/gateway-tabs/gatewaySystemRead';
import { demoIds } from '../identity';
import { demoAxiosAdapter } from '../mockApi';
import { demoGatewayDiagnostic } from '../diagnosticsFixtures';
import { parseGatewayLogInventory } from '@/lib/gateway-log-inventory';

const client = axios.create({ adapter: demoAxiosAdapter });
const GW = demoIds.opnsense;
const read = (tail: string) => client.get(`/firewall/gateways/${GW}/${tail}`);

describe('demo gateway live reads satisfy the gateway page contract', () => {
  it('device summary', async () => {
    const res = validatedAggregate(await read('device-summary'), GW, 'device-summary');
    expect(res.data.summary.hostname).toBe('hq-fw-01.example.test');
  });

  it('firmware', async () => {
    const res = validatedSystemRead(await read('firmware'), GW, 'firmware');
    expect(res.data.firmware.current_version).toBe('24.7.8_1');
  });

  it('WAN health', async () => {
    const res = validatedSystemRead(await read('health'), GW, 'health');
    expect(res.data.gateways).toHaveLength(2);
  });

  it('names the gateway it answers for', async () => {
    expect((await read('firewall-rules')).data.gateway_id).toBe(GW);
  });

  it('answers the sync log as a list, with the statuses the two sync writers record', async () => {
    // Spread into the envelope it became {0: ..., 1: ...} and the Sync log tab read "No items found".
    const rows = (await read('sync-logs')).data;
    expect(Array.isArray(rows)).toBe(true);
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) expect(['success', 'partial', 'failed']).toContain(r.status);
    // Neither writer sets items_failed.
    for (const r of rows) expect(r.items_failed).toBe(0);
  });

  it('lists installed packages', async () => {
    expect((await read('packages')).data.packages.length).toBeGreaterThan(0);
  });

  it('answers a pfSense ping as the adapter does since cabe5812f: figures, the output, a failure in its own words', () => {
    const PF = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    const ok = demoGatewayDiagnostic(`/firewall/gateways/${PF}/diagnostics/ping`, { host: '192.0.2.1' })!.result as Record<string, unknown>;
    expect(ok).toMatchObject({ target: '192.0.2.1', packets_sent: 2, packets_received: 2, loss_pct: 0, error: null });
    expect(String(ok.output)).toContain('2 packets transmitted');
    const bad = demoGatewayDiagnostic(`/firewall/gateways/${PF}/diagnostics/ping`, { host: 'nas.invalid' })!.result;
    expect(bad).toEqual({ error: 'Ping to nas.invalid failed: cannot resolve nas.invalid: Name does not resolve' });
  });

  it('lists pfSense log lines as pfREST does ({id, text}), newest first, and the page reads them', async () => {
    const PF = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    for (const tail of ['logs/system', 'logs/firewall']) {
      const rows = parseGatewayLogInventory((await client.get(`/firewall/gateways/${PF}/${tail}`)).data, PF, 'pfsense');
      expect(rows && rows.length).toBeGreaterThan(0);
      for (const r of rows!) expect(r.timestamp).not.toBe('-');
      const stamps = rows!.map((r) => r.timestamp);
      // Same day in the demo's clock: a later stamp sorts after an earlier one as text once the day is padded.
      expect(stamps).toEqual([...stamps].sort((a, b) => Date.parse(`${b} 2026`) - Date.parse(`${a} 2026`)));
    }
  });

  it('lists the OPNsense system and firewall logs, newest first, and the page reads them', async () => {
    for (const tail of ['logs/system', 'logs/firewall']) {
      const rows = parseGatewayLogInventory((await read(tail)).data, GW, 'opnsense');
      expect(rows && rows.length).toBeGreaterThan(0);
      for (const r of rows!) expect(r.process).not.toBe('-');
      const stamps = rows!.map((r) => r.timestamp);
      expect(stamps).toEqual([...stamps].sort().reverse());
    }
  });

  it('lists the MikroTik log as RouterOS does (dfcf30fae), newest first, the firewall log being its firewall topic', async () => {
    const MT = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
    for (const tail of ['logs/system', 'logs/firewall']) {
      const rows = parseGatewayLogInventory((await client.get(`/firewall/gateways/${MT}/${tail}`)).data, MT, 'mikrotik');
      expect(rows && rows.length).toBeGreaterThan(0);
      const stamps = rows!.map((r) => r.timestamp);
      expect(stamps).toEqual([...stamps].sort().reverse());
      if (tail === 'logs/firewall') for (const r of rows!) expect(r.process.split(',')).toContain('firewall');
    }
  });

  it('answers the MikroTik ARP table for that gateway, normalized, with no hostnames', async () => {
    const MT = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';
    const { data } = await client.get(`/firewall/gateways/${MT}/arp`);
    expect(data).toMatchObject({ gateway_id: MT, vendor: 'mikrotik' });
    expect(data.arp_entries.length).toBe(data.count);
    for (const row of data.arp_entries) {
      expect(row.ip_address).toBe(row.address);
      expect(row.mac_address).toMatch(/^02:/);
      expect(row.hostname).toBeNull();
      expect(row.permanent).toBe(row.dynamic === 'false');
    }
  });
});
