// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A refused block said only "Action failed", and the tiles counted the loaded rows as if they were all clients. */
import { beforeEach, expect, it, vi } from 'vitest';
import { configure, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import NetworkClientsPage from '../NetworkClientsPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: { ...actual.networkApi, clients: { list: vi.fn(), get: vi.fn(), update: vi.fn(), block: vi.fn(), unblock: vi.fn() } },
  };
});

configure({ asyncUtilTimeout: 5000 });
const clients = vi.mocked(networkApi.clients);
const CLIENT = {
  id: 'c-1', mac_address: 'aa:bb:cc:dd:ee:01', hostname: 'laptop', connection_type: 'wired', status: 'online', blocked: false,
  rx_bytes: 0, tx_bytes: 0,
};

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  clients.list.mockResolvedValue({ data: { items: [CLIENT], total: 1 } } as never);
});

it('names the reason when a client cannot be blocked', { timeout: 20_000 }, async () => {
  clients.block.mockRejectedValue(new Error('Read-only mode is on'));
  const user = userEvent.setup();
  renderWithProviders(<NetworkClientsPage />, { initialPath: '/network/clients' });
  await user.click((await screen.findAllByRole('checkbox'))[1]);
  await user.click(screen.getByRole('button', { name: 'Block' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /Block/ }));
  expect(await screen.findByText('laptop: Read-only mode is on')).toBeInTheDocument();
});

it('shows the full number of clients and says when only part of them is loaded', { timeout: 20_000 }, async () => {
  clients.list.mockResolvedValue({ data: { items: [CLIENT], total: 2345 } } as never);
  renderWithProviders(<NetworkClientsPage />, { initialPath: '/network/clients' });
  expect(await screen.findByText('laptop')).toBeInTheDocument();
  expect(screen.getByText(/2,?345/, { selector: ':not([role=note])' })).toBeInTheDocument();
  expect(screen.getByRole('note')).toHaveTextContent('The list has the first 1 clients of 2,345');
  expect(clients.list).toHaveBeenCalledWith({ site_id: undefined, limit: 1000 });
});
