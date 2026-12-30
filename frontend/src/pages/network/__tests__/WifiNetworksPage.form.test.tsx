// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The WiFi dialog. A cleared VLAN was left out of the save, so the network stayed on it. Without a selected site the
 * create failed with "site_id is required". A second network opened with the name and password of the first. A WPA2
 * network could be sent without a password from the Basic tab. And on a controller's network the dialog offered what
 * the controller always refuses: on/off, and any edit of a WPA3-only or enterprise network.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import WifiNetworksPage from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: {
      ...actual.networkApi,
      vlans: { list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn() },
      wifi: { list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn(), toggle: vi.fn() },
    },
  };
});

const wifi = vi.mocked(networkApi.wifi);
const GUEST = {
  id: 'w-1', ssid: 'Guest', security: 'wpa2_personal', enabled: true, band: 'both', hidden: false, vlan_id: 30,
  rate_limit_enabled: true, rate_limit_down: 10000,
};
const CONTROLLER = { controller_id: 'c-1', external_id: 'x-1' };

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: 's1', sites: [{ id: 's1', name: 'HQ' }, { id: 's2', name: 'Branch' }] });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  wifi.list.mockResolvedValue({ data: { items: [], total: 0 } } as never);
  wifi.create.mockResolvedValue({ data: { ...GUEST, controller_synced: true } } as never);
  wifi.update.mockResolvedValue({ data: { ...GUEST, controller_synced: true } } as never);
});

type User = ReturnType<typeof userEvent.setup>;
async function openCreate(user: User) {
  await user.click((await screen.findAllByRole('button', { name: /(Add|Create|New).*(WiFi|network)/i }))[0]);
  return screen.findByRole('dialog');
}
async function openEdit(user: User, network: Record<string, unknown>) {
  wifi.list.mockResolvedValue({ data: { items: [network], total: 1 } } as never);
  renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
  await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
  return screen.findByRole('menuitem', { name: /Edit/ });
}
const tab = (user: User, dialog: HTMLElement, name: string) => user.click(within(dialog).getByRole('tab', { name }));

describe('WiFi dialog', { timeout: 20_000 }, () => {
  it('sends null for a cleared VLAN and a cleared rate limit', async () => {
    const user = userEvent.setup();
    await user.click(await openEdit(user, GUEST));
    const dialog = await screen.findByRole('dialog');
    await user.clear(within(dialog).getByRole('spinbutton', { name: 'VLAN ID' }));
    await tab(user, dialog, 'QoS');
    await user.clear(within(dialog).getByRole('spinbutton', { name: /Download/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(wifi.update).toHaveBeenCalledTimes(1));
    expect(wifi.update.mock.calls[0][1]).toMatchObject({ vlan_id: null, rate_limit_down: null });
  });

  it('asks for the site when all sites are shown', async () => {
    useSiteStore.setState({ selectedSiteId: null });
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    const dialog = await openCreate(user);
    await user.type(within(dialog).getByRole('textbox', { name: /SSID/ }), 'Lobby');
    await tab(user, dialog, 'Security');
    await user.type(within(dialog).getByLabelText(/pre-shared key/i), 'correct-horse');
    await tab(user, dialog, 'Basic');
    const submit = within(dialog).getByRole('button', { name: /^Create/ });
    expect(submit).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name: 'Branch' }));
    await user.click(submit);
    await waitFor(() => expect(wifi.create).toHaveBeenCalledTimes(1));
    expect(wifi.create.mock.calls[0][0]).toMatchObject({ ssid: 'Lobby', site_id: 's2' });
  });

  it('opens the Security tab instead of sending a WPA2 network without a password', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    const dialog = await openCreate(user);
    await user.type(within(dialog).getByRole('textbox', { name: /SSID/ }), 'Lobby');
    await user.click(within(dialog).getByRole('button', { name: /^Create/ }));
    expect(await within(dialog).findByText('Enter a password of 8 to 63 characters.')).toBeInTheDocument();
    expect(within(dialog).getByRole('tab', { name: 'Security' })).toHaveAttribute('data-state', 'active');
    expect(wifi.create).not.toHaveBeenCalled();
  });

  // The field is not shown for an open network (E1571): an empty one was sent, and one typed before the change of mode.
  it.each([['none typed', ''], ['one typed before', 'correct-horse']])('sends no password with a new open network (%s)', async (_, typed) => {
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    const dialog = await openCreate(user);
    await user.type(within(dialog).getByRole('textbox', { name: /SSID/ }), 'Lobby');
    await tab(user, dialog, 'Security');
    if (typed) await user.type(within(dialog).getByLabelText(/pre-shared key/i), typed);
    await user.click(within(dialog).getByRole('combobox', { name: 'Security mode' }));
    await user.click(await screen.findByRole('option', { name: /^Open/ }));
    await user.click(within(dialog).getByRole('button', { name: /^Create/ }));
    await waitFor(() => expect(wifi.create).toHaveBeenCalledTimes(1));
    expect(wifi.create.mock.calls[0][0]).toMatchObject({ ssid: 'Lobby', security: 'open' });
    expect(wifi.create.mock.calls[0][0]).not.toHaveProperty('password');
  });

  it('sends no password when a network is made open, also not one typed before', async () => {
    const user = userEvent.setup();
    await user.click(await openEdit(user, GUEST));
    const dialog = await screen.findByRole('dialog');
    await tab(user, dialog, 'Security');
    await user.type(within(dialog).getByLabelText(/pre-shared key/i), 'correct-horse');
    await user.click(within(dialog).getByRole('combobox', { name: 'Security mode' }));
    await user.click(await screen.findByRole('option', { name: /^Open/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(wifi.update).toHaveBeenCalledTimes(1));
    expect(wifi.update.mock.calls[0][1]).toEqual({ security: 'open' });
  });

  it('opens empty after a cancelled create', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    let dialog = await openCreate(user);
    await user.type(within(dialog).getByRole('textbox', { name: /SSID/ }), 'Lobby');
    await tab(user, dialog, 'Security');
    await user.type(within(dialog).getByLabelText(/pre-shared key/i), 'correct-horse');
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    dialog = await openCreate(user);
    expect(within(dialog).getByRole('textbox', { name: /SSID/ })).toHaveValue('');
    await tab(user, dialog, 'Security');
    expect(within(dialog).getByLabelText(/pre-shared key/i)).toHaveValue('');
  });

  it('offers no on/off and no security the controller refuses on a controller network', async () => {
    const user = userEvent.setup();
    await user.click(await openEdit(user, { ...GUEST, ...CONTROLLER }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('switch', { name: 'Enabled' })).toBeDisabled();
    expect(within(dialog).getByRole('note')).toHaveTextContent(/per access point/);
    await tab(user, dialog, 'Security');
    await user.click(within(dialog).getByRole('combobox', { name: 'Security mode' }));
    for (const name of [/WPA3 Personal$/i, /WPA2 Enterprise/i, /WPA3 Enterprise/i]) {
      expect(await screen.findByRole('option', { name })).toHaveAttribute('data-disabled');
    }
    expect(screen.getByRole('option', { name: /WPA2 Personal/i })).not.toHaveAttribute('data-disabled');
  });

  it.each(['wpa3_personal', 'wpa2_enterprise', 'wpa3_enterprise'])('turns Edit off for a %s network on a controller only', async (security) => {
    const user = userEvent.setup();
    const edit = await openEdit(user, { ...GUEST, ...CONTROLLER, security });
    expect(edit).toHaveAttribute('data-disabled');
    expect(edit).toHaveTextContent('Changed on the controller');
  });

  it('keeps Edit on for an enterprise network that is only in FreeSDN', async () => {
    const user = userEvent.setup();
    expect(await openEdit(user, { ...GUEST, security: 'wpa2_enterprise' })).not.toHaveAttribute('data-disabled');
  });
});

describe('WiFi list', { timeout: 20_000 }, () => {
  it('keeps the networks that were read when a refresh fails, and says that they are old', async () => {
    wifi.list.mockResolvedValue({ data: { items: [GUEST], total: 1 } } as never);
    const { queryClient } = renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    await screen.findByRole('button', { name: 'Actions for Guest' });
    wifi.list.mockRejectedValue(new Error('Request failed'));
    await queryClient.invalidateQueries({ queryKey: ['wifi-networks'] });
    expect(await screen.findByText(/^Could not refresh/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Actions for Guest' })).toBeInTheDocument();
  });

  it('shows the error in place of the list when nothing was read', async () => {
    wifi.list.mockRejectedValue(new Error('Request failed'));
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText('Total networks')).toBeNull();
  });

  it('names the box of a row after its network', async () => {
    wifi.list.mockResolvedValue({ data: { items: [GUEST], total: 1 } } as never);
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    expect(await screen.findByRole('checkbox', { name: 'Select Guest' })).toBeInTheDocument();
  });

  it('has the network as the heading of its own view', async () => {
    wifi.list.mockResolvedValue({ data: { items: [GUEST], total: 1 } } as never);
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    await userEvent.setup().click(await screen.findByRole('button', { name: /^Guest/ }));
    expect(await screen.findByRole('heading', { level: 1, name: /^Guest/ })).toBeInTheDocument();
  });

  // The server's own list of security modes has two the form does not offer (network.py, _WIFI_SECURITY).
  it.each([['wep', 'WEP'], ['wpa_personal', 'WPA PERSONAL']])('shows the security a network has that the form does not offer (%s)', async (security, label) => {
    const user = userEvent.setup();
    await user.click(await openEdit(user, { ...GUEST, security }));
    expect(within(screen.getByRole('table', { hidden: true })).getByText(label)).toBeInTheDocument();
    const dialog = await screen.findByRole('dialog');
    await tab(user, dialog, 'Security');
    expect(within(dialog).getByRole('combobox', { name: 'Security mode' })).toHaveTextContent(label);
  });
});
