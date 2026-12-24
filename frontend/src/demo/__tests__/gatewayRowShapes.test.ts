// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The demo's gateway rows have the shape the API sends. The demo pfSense answered with OPNsense-like rows (a service
 * `status` in words and no `id`, interfaces with a state, forwards with `target_port` and `enabled`, aliases with
 * `alias_type`), so its pages looked right while the same pages on a real pfSense showed every service as stopped and
 * an empty target port. Its MikroTik had SNMP users with a protocol RouterOS names otherwise, and its OPNsense two
 * answers for one disk and one uptime.
 */
import axios from 'axios';
import { describe, expect, it } from 'vitest';
import { demoIds } from '../identity';
import { firewallDemoIds } from '../fixtures';
import { demoAxiosAdapter } from '../mockApi';

const client = axios.create({ adapter: demoAxiosAdapter });
type Row = Record<string, unknown>;
const read = async (gateway: string, tail: string) => (await client.get(`/firewall/gateways/${gateway}/${tail}`)).data as Row;
const rows = async (gateway: string, tail: string, key: string) => (await read(gateway, tail))[key] as Row[];
const PF = firewallDemoIds.gwPfsense;
const OPN = demoIds.opnsense;

describe('the demo pfSense answers as pfSense REST API v2 does', () => {
  it('services: a boolean state and the place in the list', async () => {
    const services = await rows(PF, 'services', 'services');
    services.forEach((s, i) => expect(s).toMatchObject({ id: i, name: expect.any(String), enabled: expect.any(Boolean), status: expect.any(Boolean) }));
    expect(services.some((s) => s.status === false)).toBe(true);
  });

  it('interfaces: the configuration, with no state', async () => {
    for (const row of await rows(PF, 'interfaces', 'interfaces')) {
      expect(row).toMatchObject({ id: expect.any(String), if: expect.any(String), descr: expect.any(String), enable: expect.any(Boolean) });
      for (const other of ['status', 'device', 'ipv4_address', 'identifier']) expect(row).not.toHaveProperty(other);
    }
  });

  it('port forwards: the target port in `local_port`, off in `disabled`', async () => {
    const forwards = await rows(PF, 'port-forwards', 'port_forwards');
    for (const row of forwards) {
      expect(row).toMatchObject({ uuid: expect.stringMatching(/^pfref\./), target: expect.any(String), local_port: expect.any(String), destination_port: expect.any(String), disabled: expect.any(Boolean) });
      for (const other of ['target_ip', 'target_port', 'dst_port', 'enabled']) expect(row).not.toHaveProperty(other);
    }
    expect(forwards.some((f) => f.disabled === true)).toBe(true);
  });

  it('aliases: `type` and `address`', async () => {
    for (const row of await rows(PF, 'aliases', 'aliases')) {
      expect(row).toMatchObject({ uuid: expect.stringMatching(/^pfref\./), type: expect.stringMatching(/^(host|network|port)$/), address: expect.any(Array), descr: expect.any(String) });
      expect(row.content).toEqual(row.address);
      expect(row).not.toHaveProperty('alias_type');
    }
  });

  it('rules: addressed by their tracker, one interface list each', async () => {
    for (const row of await rows(PF, 'firewall-rules', 'rules')) {
      expect(row).toMatchObject({ type: expect.stringMatching(/^(pass|block|reject)$/), interface: expect.any(Array), tracker: expect.any(Number), disabled: expect.any(Boolean) });
      for (const other of ['uuid', 'action', 'source_net', 'enabled']) expect(row).not.toHaveProperty(other);
    }
  });
});

it('the demo MikroTik names only the SNMP user fields the API sends', async () => {
  const users = (await client.get(`/gateway-mikrotik-security/${firewallDemoIds.gwMikrotik}/snmp/v3-users`)).data as Row[];
  expect(users.length).toBeGreaterThan(0);
  for (const user of users) expect(Object.keys(user).sort()).toEqual(['.id', 'addresses', 'auth-protocol', 'comment', 'encryption-protocol', 'name']);
});

describe('every demo gateway gives one answer', () => {
  it.each([[OPN], [PF]])('an uplink that answers the monitor is online (%s)', async (gateway) => {
    for (const row of await rows(gateway, 'health', 'gateways')) {
      if (row.delay_ms != null) expect(row.status).toBe('online');
    }
  });

  it('OPNsense: one disk and one uptime on Overview and on Monitoring', async () => {
    const summary = (await read(OPN, 'device-summary')).summary as Row;
    const disk = (await read(OPN, 'monitoring/disk-usage')).disk_usage as Row;
    expect(summary.disk_usage_pct).toBe(disk.used_percent);
    const health = JSON.stringify(await read(OPN, 'health-check'));
    expect(health).toContain(String(summary.uptime_text));
  });

  it('OPNsense: the synced sections as the adapter joins them', async () => {
    const ha = (await read(OPN, 'ha-status')).ha_settings as Row;
    expect(String(ha.sync_items)).toMatch(/^\w+(, \w+)+$/);
  });
});
