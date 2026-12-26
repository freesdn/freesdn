// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Demo answers of the network module. Every demo switch said "port management is not supported" (the capabilities
 * answer had another shape), and three access point tabs were blank or listed the controller record.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { describe, expect, it } from 'vitest';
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
  it('has its three tabs for an Omada controller only', async () => {
    const { items } = await get('/controllers');
    const of = async (vendor: string) => (await get(`/controllers/${items.find((c: { vendor: string }) => c.vendor === vendor).id}/capabilities`)).capabilities;
    expect(await of('omada')).toEqual(expect.arrayContaining(['hotspot.operators', 'hotspot.sms_gateway', 'hotspot.free_auth']));
    expect((await of('opnsense')).filter((c: string) => c.startsWith('hotspot'))).toEqual([]);
  });
});
