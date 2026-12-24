// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The OpenWrt firewall list left out a rule's ports, addresses and address family, and showed an empty destination
 * as "*": a rule that opens SSH on the router itself read "lan → * ACCEPT tcp", as if it let everything through.
 * In fw4 an empty destination (or source) zone is the router, "*" is any zone, and no protocol is TCP and UDP.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { OpenWrtTab } from '../OpenWrtTab';

const api = vi.hoisted(() => ({ rules: vi.fn(), reservations: vi.fn(async () => ({ data: { items: [] as unknown[] } })), forwards: vi.fn() }));

vi.mock('@/lib/api/openwrt', () => {
  const methods: Record<string, unknown> = {
    getDeviceInfo: vi.fn(async () => ({ data: { info: { hostname: 'edge.example.test' } } })),
    listFirewallRules: api.rules,
    listDhcpStaticMappings: api.reservations,
    listPortForwards: api.forwards,
  };
  return {
    openwrtApi: new Proxy(methods, {
      get: (target, name) => (name in target ? target[name as string] : vi.fn(async () => ({ data: { items: [] } }))),
    }),
  };
});

const ID = '5d0c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';

/** A row as `get_firewall_rules` of the OpenWrt adapter sends it. */
const rule = (name: string, over: Record<string, unknown>) => ({
  id: name, uci_name: name, name, enabled: true, target: 'ACCEPT', src: '', dest: '',
  src_ip: '', dest_ip: '', src_port: '', dest_port: '', proto: '', family: '', description: name, uci_options: {},
  ...over,
});

async function rowOf(name: string) {
  return within((await screen.findByText(name)).closest('tr') as HTMLElement);
}

beforeEach(() => {
  api.rules.mockReset();
  api.forwards.mockReset().mockResolvedValue({ data: { items: [] } });
});

function showRules(...items: unknown[]) {
  api.rules.mockResolvedValue({ data: { items } });
  renderWithProviders(<OpenWrtTab controllerId={ID} />, { initialPath: `/firewall/gateways/${ID}/openwrt?sub=firewall` });
}

it('shows what a rule matches: address, port and family, and the router as its destination', async () => {
  showRules(rule('admin-ssh', { src: 'lan', src_ip: '192.0.2.0/24', dest_port: '22', proto: 'tcp', family: 'ipv4' }));
  const row = await rowOf('admin-ssh');
  expect(row.getByText('lan 192.0.2.0/24 → this router port 22')).toBeInTheDocument();
  expect(row.getByText('tcp, IPv4')).toBeInTheDocument();
});

it('keeps "*" for a rule on any zone and names the router as the source of an output rule', async () => {
  showRules(
    rule('any-zone', { src: 'lan', dest: '*', proto: 'all' }),
    rule('output', { dest: 'wan', dest_ip: ['198.51.100.7', '198.51.100.8'], proto: 'udp' }),
  );
  expect((await rowOf('any-zone')).getByText('lan → *')).toBeInTheDocument();
  expect((await rowOf('output')).getByText('this router → wan 198.51.100.7 198.51.100.8')).toBeInTheDocument();
});

it('shows fw4\'s own default for a rule without a protocol, not "any"', async () => {
  showRules(rule('no-proto', { src: 'lan', dest: 'wan', dest_port: '53' }));
  const row = await rowOf('no-proto');
  expect(row.getByText('tcp udp')).toBeInTheDocument();
  expect(row.queryByText('any')).not.toBeInTheDocument();
});

it('names the conditions that have no place of their own', async () => {
  showRules(rule('ping-only', {
    src: 'wan', proto: 'icmp',
    uci_options: { name: 'ping-only', src: 'wan', proto: 'icmp', target: 'ACCEPT', icmp_type: ['echo-request'], src_mac: '02:00:5e:00:00:01' },
  }));
  expect((await rowOf('ping-only')).getByText('icmp_type=echo-request, src_mac=02:00:5e:00:00:01')).toBeInTheDocument();
});

it('shows a forward that only takes one client address, and its own default protocol', async () => {
  api.forwards.mockResolvedValue({ data: { items: [{
    id: 'web', uci_name: 'web', name: 'web', enabled: true, interface: 'wan', protocol: '',
    source_net: '203.0.113.9', src_ip: '203.0.113.9', source_port: '', destination_port: '8443', src_dport: '8443',
    target_ip: '192.0.2.41', dest_ip: '192.0.2.41', target_port: '443', dest_port: '443',
  }] } });
  renderWithProviders(<OpenWrtTab controllerId={ID} />, { initialPath: `/firewall/gateways/${ID}/openwrt?sub=port-forwards` });
  const row = await rowOf('web');
  expect(row.getByText('only from 203.0.113.9')).toBeInTheDocument();
  expect(row.getByText('tcp udp')).toBeInTheDocument();
});

it('lists every MAC address of a reservation that has several', async () => {
  api.reservations.mockResolvedValue({ data: { items: [{ hostname: 'laptop', mac_address: ['02:00:5e:00:00:01', '02:00:5e:00:00:02'], ip_address: '192.0.2.10' }] } });
  renderWithProviders(<OpenWrtTab controllerId={ID} />, { initialPath: `/firewall/gateways/${ID}/openwrt?sub=dhcp-static` });
  expect(await screen.findByText('02:00:5e:00:00:01 02:00:5e:00:00:02')).toBeInTheDocument();
});
