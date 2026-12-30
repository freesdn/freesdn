// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Page review of 2026-12-21: tabs that said something the server never did. A failed NetBird read offered to install
 * NetBird; sites still loading read "No sites configured"; a type the server cannot connect had a Connect button; a
 * refused connect was a neutral "Notice"; 24 hours of health checks were cut at the newest 200 (16.7 h); Refresh left
 * the open tab alone; an IPv6 tailnet address was called "Public IP".
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
let answers: Array<[RegExp, unknown]>;
let asked: Array<{ url: string; params: Record<string, unknown> }>;
const PENDING = Symbol('pending');

beforeEach(() => {
  answers = [];
  asked = [];
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    asked.push({ url, params: (config.params ?? {}) as Record<string, unknown> });
    const hit = answers.find(([re]) => re.test(url));
    const make = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} }) as AxiosResponse;
    if (hit?.[1] === PENDING) return new Promise(() => undefined);
    if (typeof hit?.[1] === 'number') throw Object.assign(new Error('failed'), { isAxiosError: true, config, response: make({ detail: 'x' }, hit[1]) });
    if (hit) return make(hit[1]);
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useSiteStore.setState({ selectedSiteId: null }); });

const render = (tab: string) => renderWithProviders(<VPNPage />, { initialPath: `/vpn/${tab}`, routePath: '/vpn/:tab' });

const conn = (extra: Record<string, unknown>) => ({ id: 'c-1', name: 'Office tunnel', status: 'not_configured', rx_bytes: 0, tx_bytes: 0, ...extra });

/** The tab's own error, with its way to try again; the banner at the top of the page says that something failed. */
const tabSaysItFailed = () => waitFor(() => expect(
  screen.getAllByRole('alert').filter((alert) => within(alert).queryByRole('button', { name: 'Try again' })),
).toHaveLength(1));

it('a failed NetBird read is an error, not "not connected"', async () => {
  answers = [[/\/vpn\/netbird\/status/, 503]];
  render('netbird');
  await tabSaysItFailed();
  expect(screen.queryByText('NetBird not connected')).toBeNull();
  expect(screen.queryByText('Get NetBird')).toBeNull();
});

it('sites still loading, or not readable, are not "No sites configured"', async () => {
  answers = [[/\/sites\/?$/, PENDING]];
  const { unmount } = render('sites');
  await screen.findByText('Site VPN configuration');
  expect(screen.queryByText('No sites configured')).toBeNull();
  unmount();
  answers = [[/\/sites\/?$/, 503]];
  render('sites');
  await tabSaysItFailed();
  expect(screen.queryByText('No sites configured')).toBeNull();
});

it('the header cards show no number before the server answered', async () => {
  answers = [[/\/vpn\/connections\/?$/, PENDING], [/\/vpn\/dashboard/, PENDING]];
  render('overview');
  for (const title of ['Active connections', 'Sites with VPN']) {
    const card = (await screen.findByText(title)).closest('[data-stat-card], .rounded-xl, .rounded-lg') as HTMLElement;
    expect(within(card).queryByText('0')).toBeNull();
  }
  expect(screen.queryByText('of 0 configured')).toBeNull();
});

it('a type the server cannot connect has no Connect button, and says it is a record', async () => {
  answers = [[/\/vpn\/connections\/?$/, [conn({ vpn_type: 'ipsec' })]]];
  render('connections');
  expect(await screen.findByText('Office tunnel')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^Connect: / })).toBeNull();
  expect(screen.getByText(/cannot connect this type/)).toBeInTheDocument();
  expect(screen.getByText('Not checked')).toBeInTheDocument();
});

it('a connect the server refused is a failure', async () => {
  answers = [
    [/\/vpn\/connections\/?$/, [conn({ vpn_type: 'wireguard' })]],
    [/\/vpn\/connections\/c-1\/action/, { success: false, message: 'No configuration stored', connection_id: 'c-1' }],
  ];
  const user = userEvent.setup();
  render('connections');
  await user.click(await screen.findByRole('button', { name: /^Connect: / }));
  expect(await screen.findByText('Action failed')).toBeInTheDocument();
  expect(screen.getByText('No configuration stored')).toBeInTheDocument();
});

it('health history asks for all checks of a day, and says that a long range is a sample', async () => {
  const base = Date.now();
  const many = Array.from({ length: 1000 }, (_, i) => ({
    time: new Date(base - i * 300_000).toISOString(), is_healthy: true, latency_ms: 10, status: 'connected', error_message: null, rx_bytes: 0, tx_bytes: 0, peer_count: 1,
  }));
  answers = [[/\/vpn\/connections\/?$/, [conn({ vpn_type: 'wireguard', status: 'connected' })]], [/health-history/, many]];
  const user = userEvent.setup();
  render('connections');
  await user.click(await screen.findByRole('button', { name: /^Show health history: / }));
  await waitFor(() => expect(asked.find((a) => /health-history/.test(a.url))?.params.limit).toBe(1000));
  expect(await screen.findByText(/1,000 checks, spread evenly/)).toBeInTheDocument();
});

it('Events says it covers 24 hours, and what a selected site leaves out', async () => {
  const { unmount } = render('events');
  expect(await screen.findByText(/last 24 hours, newest first, up to 200/)).toBeInTheDocument();
  expect(screen.queryByText(/not shown while a site is selected/)).toBeNull();
  unmount();
  useSiteStore.setState({ selectedSiteId: 'site-1' });
  render('events');
  expect(await screen.findByText(/not shown while a site is selected/)).toBeInTheDocument();
});

it('Refresh reloads the open tab too', async () => {
  const user = userEvent.setup();
  render('tunnels');
  await screen.findByText('Hub & spoke');
  const before = asked.filter((a) => /\/vpn\/templates/.test(a.url)).length;
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  await waitFor(() => expect(asked.filter((a) => /\/vpn\/templates/.test(a.url)).length).toBeGreaterThan(before));
});

it('a second tailnet address is not a public IP', async () => {
  const node = {
    id: 'p1', name: 'peer-1', hostname: 'peer-1', dns_name: 'peer-1.ts.net', os: 'linux', online: true, status: 'online',
    tailscale_ip: '100.64.0.9', tailscale_ips: ['100.64.0.9', 'fd7a:115c:a1e0::9'],
  };
  answers = [[/\/vpn\/tailscale\/status/, { connected: true, backend_state: 'Running', self_node: { ...node, id: 's', name: 'me', tailscale_ip: '100.64.0.1', tailscale_ips: ['100.64.0.1'] }, peers: [node], peer_count: 1 }]];
  render('tailscale');
  expect(await screen.findByText('fd7a:115c:a1e0::9')).toBeInTheDocument();
  expect(screen.queryByText('Public IP')).toBeNull();
  expect(screen.getByText('Tailscale IPv6')).toBeInTheDocument();
});

it('no certificate in the window is not "no certificates"', async () => {
  answers = [[/\/vpn\/certs\/expiring/, { certs: [], total: 0 }]];
  render('certificates');
  expect(await screen.findByText(/No known certificate expires in the next 90 days/)).toBeInTheDocument();
});

it('gives no byte count for a type whose bytes nobody reads', async () => {
  const none = { count: 1, rx_bytes: 0, tx_bytes: 0, avg_latency_ms: 12 };
  answers = [[/\/vpn\/metrics\/aggregate/, {
    total_rx_bytes: 0, total_tx_bytes: 0, avg_latency_ms: 12, connection_count: 2, by_provider: { wireguard: none, tailscale: none },
  }]];
  render('metrics');
  expect(await screen.findAllByText('RX: 0 B')).toHaveLength(1);
  expect(screen.getByText('RX: -')).toBeInTheDocument();
  expect(screen.getByText('TX: -')).toBeInTheDocument();
});
