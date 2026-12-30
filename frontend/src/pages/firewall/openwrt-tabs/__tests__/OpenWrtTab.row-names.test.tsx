// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every row of the OpenWrt lists had a button called "Delete" (or "Edit"): a screen reader read the same word for each
 * rule, forward, reservation, source NAT and route. A tick or cross for the state had no word at all, and a source NAT
 * without a name was called by its UCI section ("Are you sure you want to delete cfg0a3837?").
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen, within } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import { OpenWrtTab } from '../OpenWrtTab';

const lists = vi.hoisted(() => ({ value: {} as Record<string, unknown[]> }));

vi.mock('@/lib/api/gateway', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/gateway')>('@/lib/api/gateway');
  const empty = vi.fn().mockResolvedValue({ data: {} });
  const methods: Record<string, unknown> = {
    getNATRules: async () => ({ data: { rules: lists.value.nat ?? [] } }),
    getStaticRoutes: async () => ({ data: { routes: lists.value.routes ?? [] } }),
  };
  return { ...actual, gatewayApi: new Proxy(methods, { get: (target, name) => (name in target ? target[name as string] : empty) }) };
});
vi.mock('@/lib/api/openwrt', () => {
  const list = (key: string) => async () => ({ data: { items: lists.value[key] ?? [] } });
  const methods: Record<string, unknown> = {
    getDeviceInfo: async () => ({ data: { info: { hostname: 'edge.example.test' } } }),
    listInterfaces: list('interfaces'),
    listFirewallRules: list('rules'),
    listPortForwards: list('forwards'),
    listDhcpStaticMappings: list('hosts'),
  };
  return { openwrtApi: new Proxy(methods, { get: (target, name) => (name in target ? target[name as string] : vi.fn(async () => ({ data: { items: [] } }))) }) };
});

const ID = '5d0c1a52-6d1e-4a4b-9b55-1d2f3c4b5a69';
const show = (sub: string, value: Record<string, unknown[]>) => {
  lists.value = value;
  renderWithProviders(<OpenWrtTab controllerId={ID} />, { initialPath: `/firewall/gateways/${ID}/openwrt?sub=${sub}` });
};

beforeEach(() => { lists.value = {}; });

it.each([
  ['firewall', { rules: [{ id: 'r1', name: 'Allow-SSH', target: 'ACCEPT', enabled: true }] }, 'Delete: Allow-SSH'],
  ['port-forwards', { forwards: [{ id: 'f1', name: 'Web', enabled: true }] }, 'Delete: Web'],
  ['dhcp-static', { hosts: [{ id: 'h1', mac_address: ['02:00:5e:00:00:01', '02:00:5e:00:00:02'], ip_address: '192.0.2.10' }] }, 'Delete: 02:00:5e:00:00:01 02:00:5e:00:00:02'],
  ['routes', { routes: [{ id: 'cfg3', interface: 'wan', target: '198.51.100.128', netmask: '255.255.255.192', enabled: true }] }, 'Delete: 198.51.100.128/26'],
])('%s: the delete button names its row', async (sub, value, name) => {
  show(sub, value);
  expect(await screen.findByRole('button', { name })).toBeInTheDocument();
});

it('calls a source NAT without a name by what it does, not by its UCI section', async () => {
  show('source-nat', { nat: [{ id: 'cfg0a3837', target: 'SNAT', dest: 'wan', src_ip: '192.0.2.40', src_dip: '198.51.100.36', enabled: true }] });
  expect(await screen.findByRole('button', { name: 'Edit: 192.0.2.40 → 198.51.100.36' })).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Delete: 192.0.2.40 → 198.51.100.36' }));
  expect(await screen.findByRole('dialog')).toHaveTextContent('delete 192.0.2.40 → 198.51.100.36?');
});

it('says the state of a rule and of an interface in words', async () => {
  show('firewall', { rules: [{ id: 'r1', name: 'Allow-SSH', target: 'ACCEPT', enabled: true }] });
  const row = within((await screen.findByText('Allow-SSH')).closest('tr') as HTMLElement);
  expect(row.getByRole('img', { name: 'Enabled' })).toBeInTheDocument();
});

it('says whether an interface is up or down', async () => {
  show('interfaces', { interfaces: [{ name: 'lan', status: 'up' }, { name: 'guest', status: 'down' }] });
  const row = async (name: string) => within((await screen.findByText(name)).closest('tr') as HTMLElement);
  expect((await row('lan')).getByRole('img', { name: 'Up' })).toBeInTheDocument();
  expect((await row('guest')).getByRole('img', { name: 'Down' })).toBeInTheDocument();
});
