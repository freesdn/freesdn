// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The edit form sent every field with every save. The server asks the controller for each field that is named, so a
 * rename could bring back an old band. A network with several VLANs read "Default VLAN" and could not be taken off
 * them (E1072), and a band FreeSDN has no name for read "2.4 / 5 GHz" (E1101).
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import WifiNetworksPage from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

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
  id: 'w-1', ssid: 'Guest', security: 'wpa2_personal', enabled: true, band: 'both', hidden: false, vlan_id: 30 as number | null,
  vlan_in_force: null as string | null, controller_id: 'c-1', external_id: 'x-1',
};
const SEVERAL = { ...GUEST, vlan_id: null, vlan_in_force: '10,20' };

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  wifi.update.mockResolvedValue({ data: { ...GUEST, controller_synced: true } } as never);
});

async function openEdit(network: Record<string, unknown>) {
  wifi.list.mockResolvedValue({ data: { items: [network], total: 1 } } as never);
  const user = userEvent.setup();
  const { queryClient } = renderWithProviders(<WifiNetworksPage />);
  await user.click(await screen.findByRole('button', { name: 'Actions for Guest' }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog');
  const save = async () => {
    await user.click(within(dialog).getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(wifi.update).toHaveBeenCalledTimes(1));
    return wifi.update.mock.calls[0][1];
  };
  return { user, dialog, save, queryClient };
}

it('sends a rename as a rename', async () => {
  const { user, dialog, save } = await openEdit(GUEST);
  const name = within(dialog).getByRole('textbox', { name: /SSID/ });
  await user.clear(name);
  await user.type(name, 'Visitors');
  expect(await save()).toEqual({ ssid: 'Visitors' });
});

it('does not send the band of a form that was opened before a sync corrected it (E1273)', async () => {
  const { user, dialog, save, queryClient } = await openEdit(GUEST);
  const reads = wifi.list.mock.calls.length;
  wifi.list.mockResolvedValue({ data: { items: [{ ...GUEST, band: 'unknown' }], total: 1 } } as never);
  await act(() => queryClient.invalidateQueries());
  expect(wifi.list.mock.calls.length).toBeGreaterThan(reads);
  expect(await screen.findByText('Unknown band')).toBeInTheDocument();
  const name = within(dialog).getByRole('textbox', { name: /SSID/ });
  await user.clear(name);
  await user.type(name, 'Visitors');
  expect(await save()).toEqual({ ssid: 'Visitors' });
});

it('sends a save without a change too, for the server to repeat what the controller has not taken', async () => {
  const { save } = await openEdit(GUEST);
  expect(await save()).toEqual({});
});

it('sends a cleared VLAN alone', async () => {
  const { user, dialog, save } = await openEdit(GUEST);
  await user.clear(within(dialog).getByRole('spinbutton', { name: 'VLAN ID' }));
  expect(await save()).toEqual({ vlan_id: null });
});

it('names the several VLANs of a network and finds it by them', async () => {
  wifi.list.mockResolvedValue({ data: { items: [SEVERAL, { ...GUEST, id: 'w-2', ssid: 'Other' }], total: 2 } } as never);
  const user = userEvent.setup();
  renderWithProviders(<WifiNetworksPage />);
  expect(await screen.findByText('VLAN 10,20')).toBeInTheDocument();
  expect(screen.queryByText('Default VLAN')).toBeNull();
  await user.type(screen.getByRole('textbox', { name: /Search/i }), '10,20');
  await waitFor(() => expect(screen.queryByText('Other')).toBeNull());
  expect(screen.getByRole('button', { name: 'Actions for Guest' })).toBeInTheDocument();
});

it('keeps several VLANs unless the operator takes them off', async () => {
  const { dialog, save } = await openEdit(SEVERAL);
  expect(within(dialog).getByText(/this network uses VLAN 10,20/)).toBeInTheDocument();
  expect(within(dialog).getByRole('spinbutton', { name: 'VLAN ID' })).toHaveAttribute('placeholder', '10,20');
  expect(await save()).toEqual({});
});

it('takes a network off its several VLANs', async () => {
  const { user, dialog, save } = await openEdit(SEVERAL);
  await user.click(within(dialog).getByRole('checkbox', { name: 'No VLAN' }));
  expect(within(dialog).getByRole('spinbutton', { name: 'VLAN ID' })).toBeDisabled();
  expect(await save()).toEqual({ vlan_id: null });
});

it('puts one VLAN in the place of several', async () => {
  const { user, dialog, save } = await openEdit(SEVERAL);
  await user.type(within(dialog).getByRole('spinbutton', { name: 'VLAN ID' }), '40');
  expect(await save()).toEqual({ vlan_id: 40 });
});

it('does not call an unknown band 2.4 and 5 GHz, and leaves it as it is', async () => {
  const { dialog, save } = await openEdit({ ...GUEST, band: 'unknown' });
  expect(within(dialog).getByRole('combobox', { name: 'Band' })).toHaveTextContent('Unknown band');
  expect(screen.queryByText('2.4 / 5 GHz')).toBeNull();
  expect(await save()).toEqual({});
});
