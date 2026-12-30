// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A VLAN or WiFi create, edit or toggle the controller did not confirm is reported. FreeSDN keeps the change and
 * answers ``controller_synced: false`` with the controller's reason (``VlanOut`` / ``WifiNetworkOut``); the pages
 * closed the dialog as if the controller had it (PLAN-27.01, VLAN page item).
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import VlansPage from '../VlansPage';
import WifiNetworksPage from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { readControllerWrite } from '@/lib/api/controllerSync';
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
      getVlanAlignment: vi.fn(),
      distributeVlan: vi.fn(),
    },
  };
});

const WARNING = 'Omada answered -33004: the VLAN is in use by a port profile';
const VLAN = { id: 'v-20', vlan_id: 20, name: 'voice', dhcp_enabled: false };
const WIFI = { id: 'w-1', ssid: 'Guest', security: 'wpa2', enabled: true, band: 'both', hidden: false };

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [VLAN], total: 1 } } as never);
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: [WIFI], total: 1 } } as never);
});

describe('readControllerWrite', () => {
  it('is null when the controller confirmed or there is none, otherwise the reason', () => {
    expect(readControllerWrite({ data: { ...VLAN, controller_synced: true, controller_warning: null } })).toBeNull();
    expect(readControllerWrite({ data: VLAN })).toBeNull();
    expect(readControllerWrite(undefined)).toBeNull();
    expect(readControllerWrite({ data: { ...VLAN, controller_synced: false, controller_warning: ` ${WARNING} ` } })).toBe(WARNING);
    expect(readControllerWrite({ ...VLAN, controller_synced: false })).toBe('');
  });
});

async function editVlan(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: 'Actions for VLAN 20 voice' }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog', { name: 'Edit VLAN' });
  await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
}

describe('VLAN edit the controller did not confirm', () => {
  it('says it was saved in FreeSDN only, with the reason', async () => {
    vi.mocked(networkApi.vlans.update).mockResolvedValue({ data: { ...VLAN, controller_synced: false, controller_warning: WARNING } } as never);
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await editVlan(user);
    expect(await screen.findByText('Saved in FreeSDN only')).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`VLAN 20 voice was saved in FreeSDN.*controller may not match.*${WARNING}`))).toBeInTheDocument();
  });

  it('says nothing extra when the controller confirmed', async () => {
    vi.mocked(networkApi.vlans.update).mockResolvedValue({ data: { ...VLAN, controller_synced: true, controller_warning: null } } as never);
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await editVlan(user);
    await waitFor(() => expect(networkApi.vlans.update).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit VLAN' })).not.toBeInTheDocument());
    expect(screen.queryByText('Saved in FreeSDN only')).not.toBeInTheDocument();
  });
});

describe('VLAN gateway that is not an address', () => {
  it('says so and keeps Save changes off until it is fixed', async () => {
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await user.click(await screen.findByRole('button', { name: 'Actions for VLAN 20 voice' }));
    await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
    const dialog = await screen.findByRole('dialog', { name: 'Edit VLAN' });
    const gateway = within(dialog).getByLabelText('Gateway');
    await user.type(gateway, '192.168.1');
    expect(within(dialog).getByText('Use one IP address, without a prefix such as /24.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Save changes' })).toBeDisabled();
    await user.type(gateway, '.1');
    expect(within(dialog).queryByText('Use one IP address, without a prefix such as /24.')).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Save changes' })).toBeEnabled();
  });
});

describe('WiFi toggle the controller did not confirm', () => {
  it('says it was saved in FreeSDN only, and "no reason given" when there is none', async () => {
    vi.mocked(networkApi.wifi.toggle).mockResolvedValue({ data: { ...WIFI, enabled: false, controller_synced: false } } as never);
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
    await user.click(await screen.findByRole('menuitem', { name: /Disable/ }));
    expect(await screen.findByText('Saved in FreeSDN only')).toBeInTheDocument();
    expect(screen.getByText(/Guest was saved in FreeSDN.*Reason: no reason given/)).toBeInTheDocument();
    expect(networkApi.wifi.toggle).toHaveBeenCalledWith('w-1', false);
  });
});
