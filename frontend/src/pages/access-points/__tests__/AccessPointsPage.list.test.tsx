// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The access-point list is the shared DataTable: one compact, sortable row
 * per access point with figures aligned right, a named actions menu, the
 * server's own reason (not a fixed sentence) when the list fails to load,
 * and the row opens the access point.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, AxiosHeaders, type AxiosResponse } from 'axios';
import AccessPointsPage from '../AccessPointsPage';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

const api = vi.hoisted(() => ({ list: vi.fn(), detail: vi.fn() }));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    accessPointsApi: {
      ...actual.accessPointsApi,
      listAccessPoints: api.list,
      getAccessPoint: api.detail,
    },
  };
});

const ap = (id: string, name: string, clients: number | null, over: Record<string, unknown> = {}) => ({
  id, name, model: 'EAP670', vendor: 'omada', mac_address: `aa:bb:cc:00:00:0${id}`, ip_address: `10.0.0.${id}`,
  site_id: 's1', site_name: 'HQ', controller_id: null, status: 'online', firmware_version: '1.0', clients,
  uptime: 7200, cpu_usage: 1, memory_usage: 2, mesh_enabled: false, led_enabled: true, update_available: false,
  radios: [{ band: '5GHz', channel: 36, channel_width: 80, tx_power: 20, clients }],
  ...over,
});

beforeEach(() => {
  api.list.mockReset().mockResolvedValue({ data: { items: [ap('1', 'Lobby', 12), ap('2', 'Warehouse', 3, { status: 'offline' }), ap('3', 'Dock', 0, { status: 'degraded' })] } });
  api.detail.mockReset().mockImplementation(async () => ({ data: ap('1', 'Lobby', 12) }));
});

const render = () => renderWithProviders(<AccessPointsPage />, { initialPath: '/access-points', routePath: '/access-points/:deviceId?/:tab?' });

const COLUMN = (table: HTMLElement, name: RegExp) =>
  within(table).getAllByRole('columnheader').findIndex((h) => name.test(h.textContent ?? ''));
/** The figure card with this title: from its title up to the card. */
const card = (title: string) => screen.getAllByText(title).map((el) => el.closest('[data-slot="card"]')).find(Boolean) as HTMLElement;

describe('AccessPointsPage list', () => {
  it('lists access points as compact rows with clients aligned right', async () => {
    render();
    const table = await screen.findByRole('table');
    expect(within(table).getByText('Lobby')).toBeInTheDocument();
    expect(within(table).getByRole('columnheader', { name: /Clients/ }).className).toMatch(/text-right/);
    const cell = within(table).getByText('12').closest('td') as HTMLElement;
    expect(cell.className).toMatch(/text-right/);
    expect(cell.className).toMatch(/py-2/);
    expect(within(table).getByText('Offline')).toBeInTheDocument();
    // Status reads as a status: green when online, translated otherwise.
    expect(within(table).getByText('Online').className).toMatch(/text-success/);
    expect(within(table).getByRole('button', { name: 'Actions for Warehouse' })).toBeInTheDocument();
    expect(within(table).getByText('Degraded')).toBeInTheDocument();
  });

  it('sorts by clients', async () => {
    render();
    const table = await screen.findByRole('table');
    const user = userEvent.setup();
    await user.click(within(table).getByRole('button', { name: /Clients/ }));
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('Dock');
    expect(rows[1]).toHaveTextContent('Warehouse');
    expect(rows[2]).toHaveTextContent('Lobby');
  });

  it("shows the server's reason and a retry when the list fails", async () => {
    const response = {
      status: 503,
      statusText: '',
      headers: {},
      config: { headers: new AxiosHeaders() },
      data: { error: { code: 503, message: 'Omada controller did not answer', request_id: 'r1' } },
    } as AxiosResponse;
    api.list.mockRejectedValueOnce(new AxiosError('Request failed with status code 503', 'ERR_BAD_RESPONSE', response.config, null, response));
    render();
    expect(await screen.findByText('Omada controller did not answer')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('button', { name: /try again|retry/i }));
    expect(await screen.findByText('Lobby')).toBeInTheDocument();
  });

  it('shows a dash, not 0, for clients the controller did not report', async () => {
    api.list.mockResolvedValue({ data: { items: [ap('1', 'Lobby', null), ap('2', 'Warehouse', 0)] } });
    const { unmount } = render();
    const table = await screen.findByRole('table');
    const clients = (name: string) => within(table).getByText(name).closest('tr')!.querySelectorAll('td')[COLUMN(table, /Clients/)];
    expect(clients('Lobby')).toHaveTextContent(/^-$/);
    expect(clients('Warehouse')).toHaveTextContent(/^0$/);
    unmount();
    // None of them known: the total is not known either.
    api.list.mockResolvedValue({ data: { items: [ap('1', 'Lobby', null)] } });
    render();
    await screen.findByText('Lobby');
    expect(card('Total clients')).toHaveTextContent(/^-Total clients/);
  });

  it('claims no figures when the list could not be read', async () => {
    api.list.mockRejectedValue(new Error('Request failed'));
    render();
    await screen.findByRole('button', { name: /try again|retry/i });
    expect(screen.queryByText('No APs')).toBeNull();
    for (const title of ['Total APs', 'Online', 'Offline', 'Total clients']) expect(card(title)).toHaveTextContent('Could not be read');
  });

  it('opens an access point from its row', async () => {
    render();
    const table = await screen.findByRole('table');
    await userEvent.setup().click(within(table).getByText('Lobby'));
    expect(await screen.findByRole('button', { name: /Back/i })).toBeInTheDocument();
  });
});

// The server asks for the site of the access point (`_get_ap`), for its firmware too. "Upgrade" went by any site.
it('offers a row only what the account may do at its site, and says why the rest is off', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  useAuthStore.setState({
    user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['network:*', 'firmware:upgrade'], site_access: { s1: 'admin', s2: 'read' } }),
  });
  try {
    api.list.mockResolvedValue({ data: { items: [ap('1', 'Lobby', 12), ap('2', 'Warehouse', 3, { site_id: 's2' })] } });
    render();
    const menuOf = async (name: string) => {
      await user.click(await screen.findByRole('button', { name: `Actions for ${name}` }));
      const menu = await screen.findByRole('menu');
      const usable = within(menu).getAllByRole('menuitem').map((i) => !i.hasAttribute('data-disabled'));
      const said = within(menu).queryByText('Your access does not include the actions that are off.') !== null;
      await user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('menu')).not.toBeInTheDocument());
      return { usable, said };
    };
    expect(await menuOf('Lobby')).toEqual({ usable: [true, true, true, true, true], said: false });
    expect(await menuOf('Warehouse')).toEqual({ usable: [true, false, false, false, false], said: true });
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
