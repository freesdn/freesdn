// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The OpenWrt page stages its changes but had no way to them: no "Pending changes" button and no panel, while its
 * dialogs say to apply from there. And the MikroTik and OpenWrt pages, which render on their own path, showed an
 * old gateway record (Online, last sync) as current when FreeSDN's server stopped answering.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import GatewayDetailPage from '../GatewayDetailPage';
import { renderWithProviders } from '@/test-utils';

const ID = '12345678-1234-4123-8123-123456789abc';
const api = vi.hoisted(() => ({ getById: vi.fn(), listPending: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  const empty = () => vi.fn().mockResolvedValue({ data: {} });
  return {
    ...actual,
    listChangesForGateway: api.listPending,
    gatewayApi: new Proxy({ getById: api.getById } as Record<string, unknown>, {
      get: (target, key) => (key in target ? target[key as string] : empty()),
    }),
    mikrotikApi: new Proxy({}, { get: () => vi.fn().mockResolvedValue({ data: { items: [] } }) }),
    sitesApiV2: { list: vi.fn().mockResolvedValue({ data: { items: [] } }) },
  };
});
vi.mock('@/lib/api/openwrt', () => ({
  openwrtApi: new Proxy({}, { get: () => vi.fn().mockResolvedValue({ data: { items: [] } }) }),
}));

const record = (vendor: string) => ({
  data: { id: ID, name: 'Edge router', vendor, host: 'gateway.example.test', port: 443, is_online: true, settings: {} },
});

async function show(vendor: string) {
  api.getById.mockResolvedValue(record(vendor));
  const view = renderWithProviders(<GatewayDetailPage />, {
    initialPath: `/firewall/gateways/${ID}/system`,
    routePath: '/firewall/gateways/:id/:tab',
  });
  await screen.findByText('Edge router');
  return view;
}

beforeEach(() => {
  api.getById.mockReset();
  api.listPending.mockReset().mockResolvedValue([]);
});

it('gives the OpenWrt page the way to the changes it stages', async () => {
  await show('openwrt');
  fireEvent.click(await screen.findByRole('button', { name: /Pending changes/i }));
  const panel = await screen.findByRole('dialog');
  expect(within(panel).getAllByText(/Edge router/).length).toBeGreaterThan(0);
  await waitFor(() => expect(api.listPending).toHaveBeenCalledWith('openwrt', ID, { status: 'all' }));
});

it.each(['mikrotik', 'openwrt'])('says that the %s record is old when its refresh fails', async (vendor) => {
  const { queryClient } = await show(vendor);
  expect(screen.queryByText(/Could not refresh/)).not.toBeInTheDocument();
  api.getById.mockRejectedValue(new Error('Network Error'));
  await act(async () => {
    await queryClient.refetchQueries({ predicate: (q) => q.queryKey.includes(ID) && q.queryKey.length === 2 });
  });
  expect(await screen.findByText(/Could not refresh/)).toBeInTheDocument();
  expect(screen.getByText('Edge router')).toBeInTheDocument();
});
