// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The page offered every controller but asked only the Omada lists, so it said "Inbox zero" for a UniFi, Proxmox or
 * TrueNAS controller whose changes were waiting, and offered no firewall at all.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import PendingChangesPage from '../PendingChangesPage';
import { controllersApi } from '@/lib/api/controllers';
import { gatewayApi } from '@/lib/api/gateway';
import { gatewayVpnApi } from '@/lib/api/gatewayVpn';
import { listDeviceChanges } from '@/lib/api/pendingChanges';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api/controllers', () => ({ controllersApi: { getAll: vi.fn() } }));
vi.mock('@/lib/api/gateway', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api/gateway')>('@/lib/api/gateway');
  return { ...actual, gatewayApi: { ...actual.gatewayApi, getAll: vi.fn() } };
});
vi.mock('@/lib/api/gatewayVpn', () => ({
  gatewayVpnApi: { listPendingChanges: vi.fn(), discardChange: vi.fn(), applyChange: vi.fn() },
}));
vi.mock('@/lib/api/pendingChanges', async () => ({
  ...(await vi.importActual<typeof import('@/lib/api/pendingChanges')>('@/lib/api/pendingChanges')),
  listDeviceChanges: vi.fn(),
}));

const queue = vi.mocked(listDeviceChanges);
const change = (id: string, feature: string, siteId: string | null = 's1') => ({
  id, controller_id: 'u1', site_id: siteId, omada_site_id: null, feature, operation: 'create', status: 'pending',
  target_id: null, payload: {}, notes: null, created_at: '2026-12-22T08:00:00Z', failure_reason: null,
});
const open = (query = '') => renderWithProviders(<PendingChangesPage />, { initialPath: `/gateway/pending${query}` });

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(controllersApi.getAll).mockResolvedValue({ data: { items: [
    { id: 'o1', name: 'HQ Omada', controller_type: 'omada' },
    { id: 'u1', name: 'Branch UniFi', controller_type: 'unifi' },
    { id: 't1', name: 'Backup NAS', controller_type: 'truenas' },
    { id: 'h1', name: 'Lobby recorder', controller_type: 'hikvision' },
    { id: 'p1', name: 'Phone system', controller_type: 'freepbx' },
  ] } } as never);
  vi.mocked(gatewayApi.getAll).mockResolvedValue({ data: { items: [{ id: 'm1', name: 'Edge router', vendor: 'mikrotik' }], total: 1 } } as never);
  queue.mockResolvedValue({ data: [change('c1', 'unifi.network'), change('c2', 'unifi.wlan', null)] } as never);
});

it('shows the whole queue of a UniFi controller, and asks for no site', async () => {
  open('?controller=u1');
  expect(await screen.findByText('unifi.network')).toBeInTheDocument();
  expect(screen.getByText('unifi.wlan')).toBeInTheDocument();
  expect(queue).toHaveBeenCalledWith('unifi', 'u1', expect.objectContaining({ status: 'pending' }));
  expect(gatewayVpnApi.listPendingChanges).not.toHaveBeenCalled();
  expect(screen.queryByRole('combobox', { name: 'Site' })).not.toBeInTheDocument();
});

it.each([['t1', 'storage'], ['m1', 'mikrotik']])('asks for the list of %s as %s', async (id, vendor) => {
  open(`?controller=${id}`);
  await waitFor(() => expect(queue).toHaveBeenCalledWith(vendor, id, expect.anything()));
});

it('does not say that nothing waits when the list could not be read', async () => {
  queue.mockRejectedValue(new Error('500'));
  open('?controller=u1');
  expect(await screen.findByText('Failed to load pending changes')).toBeInTheDocument();
  expect(screen.queryByText('Inbox zero')).not.toBeInTheDocument();
});

it('offers firewalls, and no device whose changes it cannot list', async () => {
  const user = userEvent.setup();
  open();
  await waitFor(() => expect(screen.getByRole('combobox', { name: 'Controller' })).toBeEnabled());
  await user.click(screen.getByRole('combobox', { name: 'Controller' }));
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['HQ Omada', 'Branch UniFi', 'Backup NAS', 'Edge router']);
});

it('says so when the firewalls are missing from the list', async () => {
  vi.mocked(gatewayApi.getAll).mockRejectedValue(new Error('500'));
  open();
  expect(await screen.findByText('The firewalls could not be loaded, so they are not in the list of controllers.')).toBeInTheDocument();
});

it('is silent about firewalls this user may not see', async () => {
  vi.mocked(gatewayApi.getAll).mockRejectedValue(Object.assign(new Error('403'), { response: { status: 403 } }));
  open('?controller=u1');
  expect(await screen.findByText('unifi.network')).toBeInTheDocument();
  expect(screen.queryByText(/The firewalls could not be loaded/)).not.toBeInTheDocument();
});
