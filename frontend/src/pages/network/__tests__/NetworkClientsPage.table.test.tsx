// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Clients page: bulk Block asked nothing and blocked every selected client on
 * its controller at once; it now asks through the in-app dialog with the
 * count and the client names. A failed load used to replace the whole page
 * with the bare transport text ("Request failed with status code 502"); the
 * table now shows the server's own reason with a retry, and the counters are
 * not shown claiming zero clients.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';

import NetworkClientsPage from '../NetworkClientsPage';
import { networkApi } from '@/lib/api';
import { downloadCsv } from '@/lib/csv';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      clients: { list: vi.fn(), block: vi.fn(), unblock: vi.fn() },
    },
  };
});

vi.mock('@/lib/csv', async () => ({ ...(await vi.importActual<typeof import('@/lib/csv')>('@/lib/csv')), downloadCsv: vi.fn() }));

const list = vi.mocked(networkApi.clients.list);
const block = vi.mocked(networkApi.clients.block);

const clients = [
  { id: 'c1', mac_address: 'aa:bb:cc:00:00:01', display_name: 'Lobby kiosk', hostname: null, ip_address: '10.0.0.11', status: 'online', connection_type: 'wired', rx_bytes: 10, tx_bytes: 20, last_seen: '2026-11-13T00:00:00Z' },
  { id: 'c2', mac_address: 'aa:bb:cc:00:00:02', display_name: 'Front desk', hostname: null, ip_address: '10.0.0.12', status: 'online', connection_type: 'wireless', rx_bytes: 10, tx_bytes: 20, last_seen: '2026-11-13T00:00:00Z' },
  { id: 'c3', mac_address: 'aa:bb:cc:00:00:03', display_name: 'Printer', hostname: null, ip_address: '10.0.0.13', status: 'offline', connection_type: 'wired', rx_bytes: 0, tx_bytes: 0, last_seen: '2026-11-13T00:00:00Z' },
];

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  list.mockResolvedValue({ data: { items: clients, total: clients.length } } as never);
  block.mockResolvedValue({ data: { success: true } } as never);
});

async function selectFirstTwo(user: ReturnType<typeof userEvent.setup>) {
  expect(await screen.findByText('Lobby kiosk')).toBeInTheDocument();
  const rowBoxes = () => screen.getAllByRole('checkbox').slice(1);
  await user.click(rowBoxes()[0]);
  await user.click(rowBoxes()[1]);
  await waitFor(() => expect(rowBoxes().filter((c) => (c as HTMLInputElement).checked)).toHaveLength(2));
}

describe('Clients page', () => {
  it('asks before a bulk block, names the clients, and blocks nothing on Cancel', async () => {
    const user = userEvent.setup();
    renderWithProviders(<NetworkClientsPage />);
    await selectFirstTwo(user);
    await user.click(screen.getByRole('button', { name: /^Block$/ }));

    let dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('Block 2 clients?')).toBeInTheDocument();
    expect(within(dialog).getByText(/disconnected by its controller right away/)).toBeInTheDocument();
    expect(within(dialog).getByText('Lobby kiosk')).toBeInTheDocument();
    expect(within(dialog).getByText('Front desk')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(block).not.toHaveBeenCalled();

    await user.click(screen.getByRole('button', { name: /^Block$/ }));
    dialog = await screen.findByRole('alertdialog');
    await user.click(within(dialog).getByRole('button', { name: 'Block clients' }));
    await waitFor(() => expect(block).toHaveBeenCalledTimes(2));
    expect(block.mock.calls.map((c) => c[0]).sort()).toEqual(['c1', 'c2']);
  });

  it("shows the server's reason for a failed load, with a retry, and no zero counters", async () => {
    const response = {
      status: 502,
      statusText: 'Bad Gateway',
      headers: {},
      config: { headers: new AxiosHeaders() },
      data: { error: { code: 502, message: 'The controller did not answer', request_id: 'r1' } },
    } as AxiosResponse;
    list.mockRejectedValue(new AxiosError('Request failed with status code 502', 'ERR_BAD_RESPONSE', response.config, null, response));
    renderWithProviders(<NetworkClientsPage />);
    expect(await screen.findByText('The controller did not answer')).toBeInTheDocument();
    expect(screen.queryByText(/Request failed with status code/)).toBeNull();
    expect(screen.queryByText('Total Clients')).toBeNull();
    list.mockResolvedValue({ data: { items: clients, total: clients.length } } as never);
    await userEvent.setup().click(screen.getByRole('button', { name: /try again|retry/i }));
    expect(await screen.findByText('Lobby kiosk')).toBeInTheDocument();
  });
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({ user: makeUser({ role: 'viewer', is_org_admin: false, permissions: ['network:read', 'device:read'] }) });
  try {
    renderWithProviders(<NetworkClientsPage />);
    expect(await screen.findByText('Lobby kiosk')).toBeInTheDocument();
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Actions for Lobby kiosk' }));
    expect(await screen.findByRole('menuitem', { name: 'Block' })).toHaveAttribute('data-disabled');
    expect(screen.getByRole('menuitem', { name: 'View details' })).not.toHaveAttribute('data-disabled');
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});

it('does not say that a client in the list was never seen when its first contact is not known', { timeout: 20_000 }, async () => {
  list.mockResolvedValue({ data: { items: [{ ...clients[0], first_seen: null }], total: 1 } } as never);
  renderWithProviders(<NetworkClientsPage />, { initialPath: '/network/clients' });
  await userEvent.setup().click(await screen.findByRole('button', { name: 'Lobby kiosk' }));
  const sheet = await screen.findByRole('dialog');
  expect(within(sheet).getByText('First seen').parentElement).toHaveTextContent(/^First seen-$/);
  expect(within(sheet).queryByText('Never')).toBeNull();
});

// Side by side the two figures pushed "Last seen" under the row's menu on a 1440 pixel screen.
it('puts the received and the sent traffic below each other until the screen is wide', { timeout: 20_000 }, async () => {
  renderWithProviders(<NetworkClientsPage />);
  const row = (await screen.findByText('Lobby kiosk')).closest('tr')!;
  expect(within(row).getByText('10 B').parentElement).toHaveClass('flex-col', '2xl:flex-row', 'whitespace-nowrap');
});

describe('traffic the controller did not report', { timeout: 20_000 }, () => {
  const unread = { ...clients[0], rx_bytes: null, tx_bytes: null };

  it('is a dash in the list and in the details, and a reported 0 stays 0', async () => {
    list.mockResolvedValue({ data: { items: [unread, { ...clients[2], display_name: 'Quiet printer' }], total: 2 } } as never);
    renderWithProviders(<NetworkClientsPage />, { initialPath: '/network/clients' });
    const row = (await screen.findByText('Lobby kiosk')).closest('tr') as HTMLElement;
    expect(row).not.toHaveTextContent(/\d B\b/);
    expect(screen.getByText('Quiet printer').closest('tr')).toHaveTextContent('0 B0 B');
    await userEvent.setup().click(screen.getByRole('button', { name: 'Lobby kiosk' }));
    const sheet = await screen.findByRole('dialog');
    expect(within(sheet).getByText('Downloaded').parentElement).toHaveTextContent(/^Downloaded-$/);
    expect(within(sheet).getByText('Uploaded').parentElement).toHaveTextContent(/^Uploaded-$/);
  });

  it('leaves its cells in the export empty', async () => {
    list.mockResolvedValue({ data: { items: [unread], total: 1 } } as never);
    renderWithProviders(<NetworkClientsPage />, { initialPath: '/network/clients' });
    await screen.findByText('Lobby kiosk');
    await userEvent.setup().click(screen.getByRole('button', { name: 'Export' }));
    const [head, row] = vi.mocked(downloadCsv).mock.calls[0][1].split('\n').map((l) => l.split(','));
    for (const col of ['rx_bytes', 'tx_bytes']) expect(row[head.indexOf(col)], col).toBe('');
  });
});
