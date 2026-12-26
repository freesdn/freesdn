// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A failed sync says why on every gateway page. "Last sync: Failed" stood alone on OpenWrt (which has no Sync log) and
 * MikroTik, and the Overview of the others showed the server's raw line for a sync that read the gateway and could not
 * store all of it: "read, but not stored: dhcp_leases (DataError)", internal names, in English in every language.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const state = vi.hoisted(() => ({ gateway: {} as Record<string, unknown> }));
const ID = '12345678-1234-4123-8123-123456789abc';
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const getById = vi.fn(async (id: string) => ({ data: {
    id, name: 'Owned gateway', vendor: 'opnsense', host: 'gateway.example.test', port: 443, is_online: true, settings: {},
    sync_status: 'failed', last_sync_at: '2026-12-20T10:00:00Z', ...state.gateway,
  } }));
  const empty = vi.fn().mockResolvedValue({ data: {} });
  return { ...actual, gatewayApi: new Proxy({ getById }, { get: (target, name) => name in target ? target[name as keyof typeof target] : empty }), sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) } };
});
vi.mock('@/lib/api/openwrt', () => ({ openwrtApi: new Proxy({}, { get: () => vi.fn().mockResolvedValue({ data: { items: [] } }) }) }));

const show = async (tab: string) => {
  renderWithProviders(<GatewayDetailPage />, { initialPath: `/firewall/gateways/${ID}/${tab}`, routePath: '/firewall/gateways/:id/:tab' });
  await screen.findAllByText('Owned gateway');
};
beforeEach(() => { state.gateway = {}; });

const NOT_STORED = 'read, but not stored: dhcp_leases (DataError), vpn_tunnels (IntegrityError)';

it.each([['opnsense', 'rules'], ['mikrotik', 'system'], ['openwrt', 'openwrt']])('%s: names what the last sync could not store', async (vendor, tab) => {
  state.gateway = { vendor, last_sync_error: NOT_STORED };
  await show(tab);
  expect(screen.getByText('The last sync failed. Not stored: DHCP leases, VPN tunnels')).toBeInTheDocument();
  expect(screen.queryByText(/dhcp_leases/)).not.toBeInTheDocument();
});

it('shows any other reason as the server gave it', async () => {
  state.gateway = { vendor: 'openwrt', last_sync_error: 'device unreachable' };
  await show('openwrt');
  expect(screen.getByText('The last sync failed. device unreachable')).toBeInTheDocument();
});

it.each([
  ['a sync skipped for a busy gateway', { sync_status: 'failed', last_sync_error: 'Device busy: another read is running' }],
  ['a good sync', { sync_status: 'success', last_sync_error: null }],
  ['a failure without a reason', { sync_status: 'failed', last_sync_error: null }],
])('says nothing more for %s', async (_name, gateway) => {
  state.gateway = { vendor: 'openwrt', ...gateway };
  await show('openwrt');
  expect(screen.queryByText(/The last sync failed/)).not.toBeInTheDocument();
});

it('the Overview names the sections, too', async () => {
  state.gateway = { last_sync_error: NOT_STORED };
  await show('overview');
  const row = (await screen.findByText('Last error')).parentElement as HTMLElement;
  expect(within(row).getByText('Not stored: DHCP leases, VPN tunnels')).toBeInTheDocument();
});
