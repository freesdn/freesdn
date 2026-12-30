// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo answers of the network module. Every demo switch said "port management is not supported" (the capabilities
 * answer had another shape), and three access point tabs were blank or listed the controller record.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
import { demoIds } from '../identity';
import { demoAxiosAdapter } from '../mockApi';

const get = async (url: string, params: Record<string, unknown> = {}) =>
  (await demoAxiosAdapter({ url, method: 'get', params, headers: {} } as unknown as InternalAxiosRequestConfig)).data;

describe('device capabilities', () => {
  it('a switch has ports to configure, an access point has not', async () => {
    const { items: switches } = await get('/switches');
    expect(await get(`/devices/${switches[0].id}/capabilities`)).toMatchObject({
      can_port_config: true, can_poe_control: true, can_vlan_config: true, can_ssid_control: false,
      effective_caps: { port_config: { supported: true, can_write: true }, ssid_control: { supported: false, can_write: false } },
    });
    expect(await get('/devices/dev-ap-lobby/capabilities')).toMatchObject({ can_port_config: false, can_ssid_control: true });
  });
});

describe('the gateway pages of an Omada controller', () => {
  const at = (area: string, rest: string) => get(`/gateway-${area}/${demoIds.omada}/${rest}`);
  const site = `sites/${demoIds.hq}`;

  it.each([
    ['insights', `${site}/anomalies`], ['insights', `${site}/mesh-topology`], ['routing', `${site}/vrrp`],
    ['system', 'configs/notifications'], ['hotspot', `${site}/free-auth-policies`], ['firmware', `${site}/history`],
    ['vpn', `${site}/ipsec/policies`], ['vpn', `${site}/wireguard/status`],
  ])('%s/%s is refused as on a real one, not empty', async (area, rest) => {
    await expect(at(area, rest)).rejects.toMatchObject({ response: { status: 501 } });
  });

  it('still answers what a real one answers', async () => {
    for (const [area, rest] of [['routing', `${site}/routing_table`], ['system', 'configs/smtp'], ['hotspot', `${site}/operators`], ['vpn', `${site}/changes`]]) {
      await expect(at(area, rest)).resolves.toBeDefined();
    }
  });
});

describe('switch settings of an Omada controller', () => {
  it('answers what the controller answers, never the list of switches', async () => {
    const { items: switches } = await get('/switches');
    const at = (setting: string) => get(`/switches/${switches[0].id}/${setting}`);
    for (const setting of ['stp', 'igmp']) await expect(at(setting)).rejects.toMatchObject({ response: { status: 501 } });
    expect(await at('acl')).toEqual([]);
    for (const setting of ['qos', 'dhcp/snooping']) expect(await at(setting)).toEqual({});
  });
});

describe('radio answers of an Omada controller', () => {
  it('has the channel use of its own access points', async () => {
    const lobby = await get('/access-points/dev-ap-lobby');
    const rows = await get(`/controllers/${lobby.controller_id}/wifi/channel-utilization`);
    const own = rows.filter((r: { ap_mac: string }) => r.ap_mac === lobby.mac_address);
    expect(own.map((r: { band: string; channel: number; client_count: number }) => [r.band, r.channel, r.client_count]))
      .toEqual(lobby.radios.map((r: { band: string; channel: number; clients: number }) => [r.band, r.channel, r.clients]));
    for (const r of rows) {
      expect([20, 40, 80, 160, 320]).toContain(r.channel_width);
      expect(r.utilization_percent).toBeGreaterThan(0);
      expect(r.utilization_percent + r.interference_percent).toBeLessThanOrEqual(100);
    }
  });

  it('lists the access points nearby, and the site radio settings instead of the controller', async () => {
    const { controller_id: id } = await get('/access-points/dev-ap-lobby');
    const rogues = await get(`/controllers/${id}/wifi/rogue-aps`);
    expect(new Set(rogues.map((r: { classification: string }) => r.classification))).toEqual(new Set(['rogue', 'neighbor', 'known']));
    const settings = await get(`/controllers/${id}/wifi/radio-settings`);
    expect(Object.keys(settings)).toEqual(['2g', '5g', '6g']);
  });
});

describe('the health of one device', () => {
  it('is the row of the health table, not the list', async () => {
    const { devices } = await get('/enterprise/health/devices');
    expect(await get(`/enterprise/devices/${devices[0].device_id}/health`)).toMatchObject({ device_id: devices[0].device_id, health_score: devices[0].health_score, health_status: devices[0].health_status });
  });
});

describe('the hotspot page', () => {
  it('has its tabs for an Omada controller only', async () => {
    const { items } = await get('/controllers');
    const of = async (vendor: string) => (await get(`/controllers/${items.find((c: { vendor: string }) => c.vendor === vendor).id}/capabilities`)).capabilities;
    expect(await of('omada')).toEqual(expect.arrayContaining(['hotspot.operators', 'hotspot.free_auth']));
    expect((await of('opnsense')).filter((c: string) => c.startsWith('hotspot'))).toEqual([]);
  });
});

describe('devices of a controller', () => {
  // The list said 28 devices where the page of the same controller counted 35.
  it('are the same number in the list and on its page', async () => {
    const { items } = await get('/controllers');
    expect(items.length).toBeGreaterThan(3);
    for (const c of items) {
      const { device_counts: counts } = await get(`/controllers/${c.id}/metadata`);
      expect([c.name, counts.total, counts.online]).toEqual([c.name, c.device_count, c.online_device_count]);
    }
  });

  it('are the same number on the Analytics page', async () => {
    const { items } = await get('/controllers');
    const { controllers } = await get('/analytics/dashboard/enterprise');
    expect(controllers.length).toBeGreaterThan(3);
    for (const c of controllers) {
      expect([c.name, c.device_count]).toEqual([c.name, items.find((i: { id: string }) => i.id === c.id).device_count]);
    }
  });
});
