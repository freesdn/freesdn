// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Walk of 2026-12-29: every card had a button "Edit connection", "Ping" or "Tear down tunnel" and none said of what; a
 * NetBird peer that is not connected read as relayed, and its last handshake as a bare time of day, also when it was
 * days ago; the events could not be put in order of time.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { formatDateTime } from '@/lib/formatLocale';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
let answers: Array<[RegExp, unknown]>;

beforeEach(() => {
  answers = [];
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const hit = answers.find(([re]) => re.test(String(config.url)));
    return hit ? ({ config, data: hit[1], status: 200, statusText: '', headers: {} }) as AxiosResponse : demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const render = (tab: string) => renderWithProviders(<VPNPage />, { initialPath: `/vpn/${tab}`, routePath: '/vpn/:tab' });
const button = (name: string) => screen.findByRole('button', { name }, { timeout: 10_000 });
const row = (id: string, name: string, status: string) => ({ id, name, status, vpn_type: 'wireguard', rx_bytes: 0, tx_bytes: 0 });

it('the buttons of a connection name it', async () => {
  answers = [[/\/vpn\/connections\/?$/, [row('c-1', 'Office tunnel', 'connected'), row('c-2', 'Warehouse', 'disconnected')]]];
  render('connections');
  for (const name of ['Edit connection: Office tunnel', 'Delete connection: Office tunnel', 'Disconnect: Office tunnel', 'Show health history: Office tunnel',
    'Edit connection: Warehouse', 'Delete connection: Warehouse', 'Connect: Warehouse', 'Show health history: Warehouse']) {
    expect(await button(name)).toBeInTheDocument();
  }
});

it('the buttons of a tunnel, a site and a node name theirs', async () => {
  const tunnel = (id: string, a: string, b: string, status: string) => ({ id, site_a_id: a, site_b_id: b, status, vpn_type: 'wireguard', created_at: '2026-12-01T00:00:00Z' });
  answers = [
    [/\/sites\/?$/, { items: [{ id: 'a', name: 'HQ' }, { id: 'b', name: 'Branch' }, { id: 'c', name: 'Depot' }], total: 3 }],
    [/tunnels/, { tunnels: [tunnel('t1', 'a', 'b', 'active'), tunnel('t2', 'a', 'c', 'disabled')], total: 2 }],
  ];
  const tunnels = render('tunnels');
  for (const name of ['Disable: HQ ↔ Branch', 'Tear down tunnel: HQ ↔ Branch', 'Enable: HQ ↔ Depot', 'Tear down tunnel: HQ ↔ Depot'])
    expect(await button(name)).toBeInTheDocument();
  tunnels.unmount();
  render('sites');
  for (const name of ['Configure VPN: HQ', 'Configure VPN: Branch', 'Configure VPN: Depot']) expect(await button(name)).toBeInTheDocument();
});

it('a NetBird peer that is not connected is not called relayed, and a handshake keeps its date', async () => {
  const peer = (name: string, extra: object) => ({ id: name, name, hostname: name, ip: '100.92.0.7', status: 'connected', os: 'linux', routes: [], relay: '', direct: false, last_handshake: '2026-12-24T09:30:00Z', ...extra });
  answers = [[/\/vpn\/netbird\/status/, { connected: true, connected_peers: 1, peer_count: 2, peers: [peer('gateway-a', {}), peer('laptop-b', { status: 'disconnected' })] }]];
  render('netbird');
  const card = async (name: string) => (await screen.findByRole('button', { name: `Ping: ${name}` })).closest('.p-4') as HTMLElement;
  expect(within(await card('gateway-a')).getByText('Relay')).toBeInTheDocument();
  const off = within(await card('laptop-b'));
  expect(off.queryByText(/Relay/)).toBeNull();
  expect(off.getByText(formatDateTime(new Date('2026-12-24T09:30:00Z')))).toBeInTheDocument();
});

it('an IPv6 endpoint stands in brackets before its port', async () => {
  answers = [[/\/vpn\/connections\/?$/, [{ ...row('c-1', 'Office tunnel', 'connected'), endpoint: '2001:db8::7', port: 51820 }, { ...row('c-2', 'Warehouse', 'connected'), endpoint: 'vpn.example.com', port: 1194 }]]];
  render('connections');
  expect(await screen.findByText('[2001:db8::7]:51820', {}, { timeout: 10_000 })).toBeInTheDocument();
  expect(screen.getByText('vpn.example.com:1194')).toBeInTheDocument();
});

it('the events sort by time and by site', async () => {
  render('events');
  const table = await screen.findByRole('table', {}, { timeout: 10_000 });
  for (const name of ['Time', 'Site']) expect(within(table).getByRole('button', { name })).toBeInTheDocument();
});
