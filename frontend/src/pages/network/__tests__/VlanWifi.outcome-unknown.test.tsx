// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A VLAN or SSID create/update whose controller answer was lost answers 502, type `outcome_unknown`, while FreeSDN's
 * own record IS saved (Friday review). The pages treated it as a plain failure: the list was not read again and the
 * dialog stayed open, inviting a second submit. Now the list is read again, the dialog closes and the reply's detail
 * shows as "Saved in FreeSDN only". Any other failure keeps the dialog open as before.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axios, { AxiosError, AxiosHeaders, type AxiosAdapter, type InternalAxiosRequestConfig } from 'axios';

import VlansPage from '../VlansPage';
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
      getVlanAlignment: vi.fn(),
      distributeVlan: vi.fn(),
    },
  };
});

async function failWith(status: number, data: unknown): Promise<unknown> {
  const adapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
    const response = { data, status, statusText: '', headers: new AxiosHeaders({ 'content-type': 'application/json' }), config, request: {} };
    throw new AxiosError(`Request failed with status code ${status}`, AxiosError.ERR_BAD_RESPONSE, config, {}, response);
  };
  return axios.create({ adapter }).post('/api/v1/anything').catch((err: unknown) => err);
}

const LOST = "Local DB updated but the controller's answer to the VLAN update was lost";
const VLAN = { id: 'v-20', vlan_id: 20, name: 'voice', dhcp_enabled: false };
const WIFI = { id: 'w-1', ssid: 'Guest', security: 'wpa2_personal', enabled: true, band: 'both', hidden: false };

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [VLAN], total: 1 } } as never);
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: [WIFI], total: 1 } } as never);
});

async function editVlan(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole('button', { name: 'Actions for VLAN 20 voice' }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog', { name: 'Edit VLAN' });
  await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
}

describe('VLAN edit whose controller answer was lost', () => {
  it('reads the list again, closes the dialog and says it was saved in FreeSDN', async () => {
    vi.mocked(networkApi.vlans.update).mockRejectedValue(await failWith(502, { error: { code: 502, type: 'outcome_unknown', message: LOST } }));
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await editVlan(user);
    expect(await screen.findByText('Saved in FreeSDN only')).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`20 voice was saved in FreeSDN.*answer was lost.*before trying again.*${LOST}`))).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Edit VLAN' })).not.toBeInTheDocument());
    await waitFor(() => expect(vi.mocked(networkApi.vlans.list).mock.calls.length).toBeGreaterThan(1));
  });

  it('keeps the dialog open on any other failure', async () => {
    vi.mocked(networkApi.vlans.update).mockRejectedValue(await failWith(502, { error: { code: 502, type: 'adapter_error', message: 'refused' } }));
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await editVlan(user);
    await waitFor(() => expect(networkApi.vlans.update).toHaveBeenCalled());
    expect(screen.getByRole('dialog', { name: 'Edit VLAN' })).toBeInTheDocument();
    expect(screen.queryByText('Saved in FreeSDN only')).not.toBeInTheDocument();
  });
});

describe('WiFi edit whose controller answer was lost', () => {
  it('reads the list again, closes the dialog and says it was saved in FreeSDN', async () => {
    const lost = "Local DB updated but the controller's answer to the wireless network update was lost";
    vi.mocked(networkApi.wifi.update).mockRejectedValue(await failWith(502, { error: { code: 502, type: 'outcome_unknown', message: lost } }));
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />);
    await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
    await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /Save|Update/ }));
    expect(await screen.findByText('Saved in FreeSDN only')).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`Guest was saved in FreeSDN.*before trying again.*${lost}`))).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    await waitFor(() => expect(vi.mocked(networkApi.wifi.list).mock.calls.length).toBeGreaterThan(1));
  });
});

describe('WiFi on/off whose controller answer was lost (row F13)', () => {
  it('reads the list again and says the switch may or may not have happened', async () => {
    const lost = "the controller's answer to the SSID toggle was lost";
    vi.mocked(networkApi.wifi.toggle).mockRejectedValue(await failWith(502, { error: { code: 502, type: 'outcome_unknown', message: lost } }));
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />);
    await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
    await user.click(await screen.findByRole('menuitem', { name: /Disable|Turn off/ }));
    expect(await screen.findByText("Controller's answer lost")).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`may or may not have turned Guest off.*before switching it again.*${lost}`))).toBeInTheDocument();
    await waitFor(() => expect(vi.mocked(networkApi.wifi.list).mock.calls.length).toBeGreaterThan(1));
  });

  it('keeps a plain failure a plain error', async () => {
    vi.mocked(networkApi.wifi.toggle).mockRejectedValue(await failWith(500, { detail: 'boom' }));
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />);
    await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
    await user.click(await screen.findByRole('menuitem', { name: /Disable|Turn off/ }));
    expect(await screen.findByText('boom')).toBeInTheDocument();
    expect(screen.queryByText("Controller's answer lost")).not.toBeInTheDocument();
  });
});
