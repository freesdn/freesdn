// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Analytics rates only what was measured. "Total traffic" added the clients' bytes to those of the ports they pass
 * through; every number claimed the chosen window, though only the security and audit events have one; an empty
 * installation was "Degraded, 60"; the Wi-Fi profile drew 50 points out of nothing; and one signal was "Excellent"
 * in a card and "Good" in the chart beside it. A site without devices was a gap that read as 0%, and an org admin read
 * a green 0 for the failed logins and IP blocks the server withholds.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { enterpriseAnalytics } from '@/demo/fixtures';
import { demoIds } from '@/demo/identity';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import AnalyticsPage from '../AnalyticsPage';

vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
const TB = 1024 ** 4;
let reply: Record<string, unknown>;

beforeEach(() => {
  reply = { ...enterpriseAnalytics };
  useSiteStore.setState({ selectedSiteId: null });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    return String(config.url).includes('/dashboard/enterprise') ? { ...res, data: reply } : res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
  useSiteStore.setState({ selectedSiteId: null });
});

const show = (tab: string) =>
  renderWithProviders(<AnalyticsPage />, { initialPath: `/analytics/${tab}`, routePath: '/analytics/:tab' });

async function card(title: string): Promise<HTMLElement> {
  await screen.findAllByText(title);
  return screen.getAllByTestId('stat-card-body').find((body) => within(body).queryByText(title)) as HTMLElement;
}

const emptyFleet = {
  fleet: {
    ...enterpriseAnalytics.fleet, total: 0, online: 0, offline: 0, degraded: 0, avg_cpu: 0, avg_memory: 0,
    max_cpu: null, max_memory: null, avg_temp: null, max_temp: null, by_type: {}, by_manufacturer: [],
  },
  sites: [{ id: 's1', name: 'New site', devices: 0, online: 0, offline: 0, health: 100 }],
  top_devices_cpu: [], top_devices_memory: [],
};

it('totals the traffic of the ports, as its caption says', async () => {
  reply = {
    ...reply,
    ports: { ...enterpriseAnalytics.ports, total_tx_bytes: TB, total_rx_bytes: 2 * TB },
    clients: { ...enterpriseAnalytics.clients, total_tx_bytes: 5 * TB, total_rx_bytes: 5 * TB },
  };
  show('insights');
  expect((await card('Total traffic')).textContent).toMatch(/^3(\.0)? T/);
}, 15_000);

it('claims no window for current values', async () => {
  show('overview');
  expect(await screen.findByText('Top CPU consumers')).toBeInTheDocument();
  expect(screen.queryByText(/window/i)).not.toBeInTheDocument();
}, 15_000);

it.each([60, null])('gives an installation without devices no score (server sends %s)', async (health_score) => {
  reply = { ...reply, ...emptyFleet, health_score };
  show('overview');
  const score = await card('Health score');
  expect(score).toHaveTextContent('-');
  expect(score).not.toHaveTextContent(/60|Degraded|Critical/);
  expect(await card('Avg CPU')).toHaveTextContent('No telemetry');
  expect(await card('Avg memory')).not.toHaveTextContent('0%');
}, 15_000);

it.each([100, null])('gives a site without devices no health (server sends %s)', async (health) => {
  reply = { ...reply, ...emptyFleet, sites: [{ ...emptyFleet.sites[0], health }] };
  show('traffic');
  const row = (await screen.findByText('New site')).closest('tr') as HTMLElement;
  expect(row).not.toHaveTextContent('%');
}, 15_000);

it('names the sites that have no health, and draws no empty chart', async () => {
  const [first] = enterpriseAnalytics.sites;
  reply = { ...reply, sites: [first, { ...emptyFleet.sites[0], health: null }] };
  const { unmount } = show('overview');
  expect(await screen.findByText('No data (no device with a known state): New site')).toBeInTheDocument();
  unmount();
  reply = { ...reply, ...emptyFleet };
  show('overview');
  await screen.findByText('Site health');
  expect(screen.queryByText(/no devices/)).not.toBeInTheDocument();
  expect(screen.getAllByText('No data available').length).toBeGreaterThan(0);
}, 15_000);

const signIn = (is_superuser: boolean) => useAuthStore.setState({ user: { id: 'u', email: 'a@example.com', is_superuser, permissions: [] } as unknown as User });

it.each([
  ['an org admin, 0', false, 0, '-'],
  ['an org admin, null', false, null, '-'],
  ['a platform admin, a number', true, 12, '12'],
  ['a platform admin, null', true, null, '-'],
])('failed logins and IP blocks for %s', async (_who, is_superuser, sent, shown) => {
  signIn(is_superuser);
  reply = { ...reply, security: { ...enterpriseAnalytics.security, failed_logins_window: sent, active_ip_blocks: sent } };
  show('insights');
  for (const title of ['Failed logins', 'Active IP blocks']) {
    const tile = await card(title);
    expect(within(tile).getByText(shown)).toBeInTheDocument();
    if (is_superuser) expect(tile).not.toHaveTextContent('Platform admins only');
    else expect(tile).toHaveTextContent('Platform admins only');
  }
}, 15_000);

it('shows no 0 for anomalies and security events the server could not count', async () => {
  reply = { ...reply, security: { ...enterpriseAnalytics.security, unresolved_anomalies: null, total_security_events: null } };
  show('insights');
  for (const title of ['Unresolved anomalies', 'Security events']) {
    expect(within(await card(title)).getByText('-')).toBeInTheDocument();
  }
}, 15_000);

it('draws no Wi-Fi profile without wireless clients', async () => {
  reply = {
    ...reply,
    clients: {
      ...enterpriseAnalytics.clients, total: 0, online: 0, band_2g: 0, band_5g: 0, band_6g: 0,
      avg_signal_dbm: null, signal_distribution: {}, top_ssids: [],
    },
  };
  show('wifi');
  expect(await screen.findByText('No wireless clients with a signal reading')).toBeInTheDocument();
}, 15_000);

it.each([[-50, 'Good'], [-68, 'Weak'], [-80, 'Poor']])('rates %s dBm as the chart does: %s', async (dbm, word) => {
  reply = { ...reply, clients: { ...enterpriseAnalytics.clients, avg_signal_dbm: dbm } };
  show('clients');
  expect(await screen.findByText(String(dbm))).toBeInTheDocument();
  expect(screen.getByText(word)).toBeInTheDocument();
}, 15_000);

it('names only the security numbers when the server says that only those ignore the selected site', async () => {
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  reply = { ...reply, organization_wide: ['security.unresolved_anomalies', 'security.total_security_events'] };
  show('insights');
  expect(await screen.findByText('The security numbers are counted for all sites, not only the selected one.')).toBeInTheDocument();
  expect(screen.queryByText(/audit and incidents are counted for all sites/)).toBeNull();
}, 15_000);

it('counts the incidents of the selected site as such, unless the server says otherwise', async () => {
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  reply = { ...reply, organization_wide: ['security.total_security_events'], incidents: { open: 1, investigating: 1, resolved: 3, total: 5 } };
  show('overview');
  const incidents = (await screen.findByText('Active incidents')).parentElement!;
  expect(incidents).toHaveTextContent('5');
  expect(incidents).not.toHaveTextContent('All sites');
}, 15_000);

it('names the audit split by what it is, and says what ignores the selected site', async () => {
  useSiteStore.setState({ selectedSiteId: demoIds.hq });
  show('insights');
  expect(await screen.findByText('Audit events by result')).toBeInTheDocument();
  expect(screen.getByText('Security, audit and incidents are counted for all sites, not only the selected one.')).toBeInTheDocument();
}, 15_000);

it('counts an incident that is being mitigated as active', async () => {
  reply = { ...reply, incidents: { open: 0, investigating: 0, mitigating: 2, resolved: 0, total: 2 } };
  const { unmount } = show('overview');
  expect((await card('Active incidents')).textContent).toMatch(/2/);
  unmount();
  show('insights');
  expect(await screen.findByText('Mitigating')).toBeInTheDocument();
  expect(screen.queryByText('Other')).not.toBeInTheDocument();
}, 15_000);

it('does not call ports free of errors when none says how many it had', async () => {
  reply = { ...reply, ports: { ...enterpriseAnalytics.ports, total_errors: null } };
  const { unmount } = show('overview');
  expect((await card('Port health')).textContent).toMatch(/errors not counted/);
  unmount();
  show('traffic');
  expect(await screen.findByText('No port says how many errors it had')).toBeInTheDocument();
  expect(screen.queryByText(/no errors|No port errors/i)).not.toBeInTheDocument();
}, 15_000);

it('counts a client that left as seen, not as wired or online (E1152)', async () => {
  // 40 seen in the period, 12 there now: 9 wireless (1 on a band nobody told), 3 on a cable.
  reply = { ...enterpriseAnalytics, clients: { ...enterpriseAnalytics.clients, total: 40, online: 12, band_2g: 2, band_5g: 6, band_6g: 0, band_unknown: 1, wired: 3 } };
  show('clients');
  expect((await card('Clients seen')).textContent).toBe('40Clients seenIn the chosen period');
  expect((await card('Online now')).textContent).toBe('12Online now30% of the clients seen');
  expect((await card('Wired')).textContent).toBe('3Wired');
  expect((await card('Wireless')).textContent).toBe('9Wireless');
});

it('works out the wired ones of a server that does not send them, without the ones that left', async () => {
  const { wired: _wired, band_unknown: _unknown, ...older } = enterpriseAnalytics.clients;
  reply = { ...enterpriseAnalytics, clients: { ...older, total: 40, online: 12, band_2g: 2, band_5g: 6, band_6g: 0 } };
  show('clients');
  expect((await card('Wired')).textContent).toBe('4Wired');
});

it('says the state of each controller, and warns of none that nobody asked', async () => {
  const states = ['connected', 'unreachable', 'disconnected', 'error', 'unknown'];
  reply = { ...reply, controllers: states.map((status) => ({ id: status, name: `is-${status}`, type: 'omada', host: 'c.example.test', status, device_count: 1 })) };
  show('overview');
  await screen.findByText('is-connected');
  const dot = (status: string) => (screen.getByText(`is-${status}`).closest('.border') as HTMLElement).querySelector('.rounded-full') as HTMLElement;
  for (const status of ['unreachable', 'disconnected', 'error']) expect(dot(status)).toHaveClass('bg-destructive');
  expect(dot('unknown')).toHaveClass('bg-muted-foreground');
  expect(dot('unreachable').parentElement).toHaveTextContent('Unreachable');
  expect(dot('unknown').parentElement).toHaveTextContent('Unknown');
}, 15_000);

it('writes its measured values as the reader writes numbers', async () => {
  reply = {
    ...reply,
    fleet: { ...enterpriseAnalytics.fleet, max_cpu: 87.6543, avg_temp: 46.98, max_temp: 61.25 },
    ports: { ...enterpriseAnalytics.ports, total_poe_watts: 1284.56 },
  };
  show('overview');
  expect((await card('Avg temperature')).textContent).toMatch(/47 °C.*Peak 61\.3 °C/);
  expect((await card('Avg CPU')).textContent).toMatch(/Peak 87\.7%/);
}, 15_000);

it('groups the digits of the PoE power', async () => {
  reply = { ...reply, ports: { ...enterpriseAnalytics.ports, total_poe_watts: 1284.56 } };
  show('traffic');
  expect(await screen.findByText('1,284.6 W')).toBeInTheDocument();
}, 15_000);

it('keeps the numbers on the page when a later read fails, and says how old they are', async () => {
  const { queryClient } = show('insights');
  await card('Total traffic');
  const working = api.defaults.adapter;
  api.defaults.adapter = () => Promise.reject(new Error('Network Error'));
  await act(() => queryClient.refetchQueries({ queryKey: ['enterprise-analytics'] }));
  expect(await screen.findByText(/^Could not refresh/)).toBeInTheDocument();
  expect(await card('Total traffic')).toBeInTheDocument();
  api.defaults.adapter = working;
}, 15_000);

it('writes the numbers of the cards as the tiles above them', async () => {
  reply = { ...reply, ports: { ...enterpriseAnalytics.ports, total_poe_watts: 1284.5, total_errors: 1234567 } };
  show('traffic');
  expect(await screen.findByText('1,284.5')).toBeInTheDocument();
  expect(screen.getByText('1,234,567')).toBeInTheDocument();
}, 15_000);

it('counts a maker once, says what its health score is made of, and which incidents it counts', async () => {
  // As the lab answered: two ways into the inventory write the same maker differently.
  reply = {
    ...reply,
    fleet: { ...enterpriseAnalytics.fleet, by_manufacturer: [{ name: 'mikrotik', count: 1 }, { name: 'OPNsense', count: 1 }, { name: 'opnsense', count: 1 }] },
    incidents: { open: 0, investigating: 0, resolved: 0, total: 0 },
    controllers: [{ id: 'c1', name: 'edge', type: 'proxmox', host: '192.0.2.4', status: 'connected', device_count: 1 }],
  };
  show('overview');
  expect((await card('Active incidents')).textContent).toMatch(/0 open or ended in this period/);
  expect(screen.getByText(/The score on the Network Health page counts only whether devices can be reached/)).toBeInTheDocument();
  expect(screen.getAllByText('OPNsense')).toHaveLength(1);
  expect(screen.getByText('MikroTik')).toBeInTheDocument();
  expect(screen.queryByText('opnsense')).not.toBeInTheDocument();
  expect(screen.getByText('edge').closest('.rounded-lg')!.textContent).toMatch(/1\s*device$/);
}, 15_000);
