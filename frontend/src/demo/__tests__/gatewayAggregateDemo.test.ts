// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every plugin and VPN reply the demo gives a gateway passes the page's reply check (gatewayAggregateRead.ts). A
 * reply the check refuses shows "unavailable" in place of its card, so a demo answer the check would not take is a
 * demo that shows broken cards, and a backend field the check does not know (the tailnet, d63a9693e) shows up here
 * first when the demo carries it. A read the vendor's adapter cannot answer gets the 501 the API sends, so the page
 * says "not supported" as it does on a real install: the demo pfSense and MikroTik had a device summary the check
 * refused, and the demo pfSense answered NetBird with nothing.
 */
import axios from 'axios';
import { describe, expect, it } from 'vitest';
import { firewallDemoIds, firewallGateways, gatewayLiveData } from '@/demo/fixtures';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { validatedAggregate, type GatewayAggregateKind } from '@/pages/firewall/gateway-tabs/gatewayAggregateRead';

const KINDS: GatewayAggregateKind[] = ['vpn', 'device-summary', 'tailscale', 'netbird', 'haproxy', 'proxy', 'crowdsec', 'monit', 'telegraf', 'netflow'];

describe('demo gateway replies pass the reply check', () => {
  const cases = Object.entries(gatewayLiveData).flatMap(([id, bundle]) =>
    KINDS.filter((kind) => kind in bundle).map((kind) => [id, kind] as const),
  );

  it('covers the plugin reads', () => {
    const kinds = new Set(cases.map(([, kind]) => kind));
    for (const kind of ['vpn', 'tailscale', 'netbird', 'crowdsec', 'haproxy', 'monit'] as const) expect(kinds).toContain(kind);
  });

  it.each(cases)('%s %s', (id, kind) => {
    const gw = firewallGateways.find((g) => g.id === id);
    const value = gatewayLiveData[id][kind] as Record<string, unknown>;
    const response = { data: { gateway_id: id, vendor: gw?.vendor, ...value } };
    expect(() => validatedAggregate(response, id, kind)).not.toThrow();
  });
});

describe('demo gateways answer 501 where their adapter has no read', () => {
  const client = axios.create({ adapter: demoAxiosAdapter });
  it.each([
    [firewallDemoIds.gwPfsense, 'device-summary'],
    [firewallDemoIds.gwPfsense, 'netbird'],
    [firewallDemoIds.gwPfsense, 'tailscale'],
    [firewallDemoIds.gwMikrotik, 'device-summary'],
    [firewallDemoIds.gwMikrotik, 'netbird'],
    [firewallDemoIds.gwMikrotik, 'tailscale'],
  ])('%s %s', async (id, tail) => {
    await expect(client.get(`/firewall/gateways/${id}/${tail}`)).rejects.toMatchObject({ response: { status: 501 } });
  });

  it('the OPNsense one still answers them', async () => {
    for (const tail of ['device-summary', 'netbird', 'tailscale']) {
      const res = await client.get(`/firewall/gateways/${firewallDemoIds.gwOpnsense}/${tail}`);
      expect(res.status).toBe(200);
    }
  });
});
