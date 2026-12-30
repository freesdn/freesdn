// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Of a recorded tunnel with only a public address nobody knows whether it is up: the address answers with the tunnel
 * down too. The server calls that "not_configured" (E866). The card read "Not connected", and its health history
 * painted those checks red with an uptime of 0%.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import OverlayDiscoveryTab from '@/components/vpn/OverlayDiscoveryTab';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

vi.setConfig({ testTimeout: 30_000 });

const oldAdapter = api.defaults.adapter;
let connection: Record<string, unknown>;
let history: { status: string; is_healthy: boolean; latency_ms: number | null }[];
let discovery: Record<string, unknown>;

beforeEach(() => {
  connection = { vpn_type: 'ipsec', status: 'not_configured', remote_ip: null, latency_ms: 12, endpoint: '198.51.100.20' };
  history = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    const url = String(config.url);
    if (/\/vpn\/connections\/?$/.test(url)) {
      const [first] = Array.isArray(res.data) ? res.data : res.data.connections;
      const rows = [{ ...first, id: 'v1', name: 'Branch link', extra_data: {}, ...connection }];
      res.data = Array.isArray(res.data) ? rows : { ...res.data, connections: rows, total: 1 };
    }
    if (/\/vpn\/connections\/v1\/health-history$/.test(url)) {
      res.data = history.map((h, i) => ({ id: `h${i}`, time: new Date(Date.now() - i * 60_000).toISOString(), error_message: null, ...h }));
    }
    if (url === '/vpn/discovery') res.data = discovery;
    return res;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

let queryClient: ReturnType<typeof renderWithProviders>['queryClient'];

async function card() {
  ({ queryClient } = renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' }));
  const name = await screen.findByText('Branch link');
  return within(name.closest('.h-full') as HTMLElement);
}

it('says that the tunnel is not checked, and what to enter to have it checked', async () => {
  const c = await card();
  expect(c.getByText('Not checked')).toBeInTheDocument();
  expect(c.getByText(/Enter its remote IP, an address inside the tunnel/)).toBeInTheDocument();
  expect(c.queryByText('Not connected')).not.toBeInTheDocument();
  // The round trip is the public address's, not the tunnel's.
  expect(c.queryByText('12 ms')).not.toBeInTheDocument();
});

it('leaves "Not connected" to a tunnel FreeSDN itself brings up', async () => {
  connection = { ...connection, vpn_type: 'wireguard' };
  const c = await card();
  expect(c.getByText('Not connected')).toBeInTheDocument();
  expect(c.queryByText(/Enter its remote IP/)).not.toBeInTheDocument();
});

it('works the uptime out from the checks that looked at the tunnel', async () => {
  const user = userEvent.setup();
  history = [
    { status: 'connected', is_healthy: true, latency_ms: 10 },
    { status: 'not_configured', is_healthy: false, latency_ms: 90 },
    { status: 'not_configured', is_healthy: false, latency_ms: 90 },
  ];
  const c = await card();
  await user.click(c.getByRole('button', { name: /Show health history|health/i }));
  expect(await c.findByText('100%')).toBeInTheDocument();
  expect(c.getByText('Max: 10 ms')).toBeInTheDocument();
});

it('gives no uptime when no check looked at the tunnel', async () => {
  const user = userEvent.setup();
  history = [{ status: 'not_configured', is_healthy: false, latency_ms: 90 }];
  const c = await card();
  await user.click(c.getByRole('button', { name: /Show health history|health/i }));
  await waitFor(() => expect(queryClient.getQueryData(['vpnHealthHistory', 'v1', 24])).toHaveLength(1));
  await act(async () => { await new Promise((r) => setTimeout(r, 50)); });
  expect(c.getByText('Health history')).toBeInTheDocument();
  expect(c.queryByText('Uptime:', { exact: false, selector: 'span' })).not.toBeInTheDocument();
});

it('names the overlay network that did not answer instead of finding no devices', async () => {
  discovery = { devices: [], count: 0, mode: 'sidecar', unread: ['netbird'] };
  renderWithProviders(<OverlayDiscoveryTab active />);
  expect(await screen.findByText(/No answer from NetBird\. Devices found only there are missing/)).toBeInTheDocument();
  expect(screen.queryByText('No devices discovered')).not.toBeInTheDocument();
});

it('finds no devices when every network answered', async () => {
  discovery = { devices: [], count: 0, mode: 'sidecar', unread: [] };
  renderWithProviders(<OverlayDiscoveryTab active />);
  expect(await screen.findByText('No devices discovered')).toBeInTheDocument();
  expect(screen.queryByText(/No answer from/)).not.toBeInTheDocument();
});
