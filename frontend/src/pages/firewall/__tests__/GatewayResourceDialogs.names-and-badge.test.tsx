// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Seen on the lab firewall: the route form gave 192.168.1.1 as the example where OPNsense takes only the name of one
 * of its gateways (E1052), and the badge of the IDS tab kept the old state after the service was switched on.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import { IDSSettingsFormDialog, StaticRouteFormDialog } from '../GatewayResourceDialogs';

const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => ({ config, data: { success: true }, status: 200, statusText: '', headers: {} }) as AxiosResponse;
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('offers the names of the gateways to a firewall that takes no address', () => {
  renderWithProviders(<StaticRouteFormDialog open onOpenChange={() => {}} gatewayId="gw-1" gatewayNames={['WAN_DHCP', 'LTE_GW']} />);
  const field = screen.getByRole('combobox', { name: 'Gateway' });
  expect(field).toHaveAttribute('placeholder', 'WAN_DHCP');
  expect([...(field as HTMLInputElement).list!.options].map((o) => o.value)).toEqual(['WAN_DHCP', 'LTE_GW']);
  expect(screen.getByText("The name of one of this firewall's gateways")).toBeInTheDocument();
});

it('asks the others for an address, as before', () => {
  renderWithProviders(<StaticRouteFormDialog open onOpenChange={() => {}} gatewayId="gw-1" />);
  expect(screen.getByRole('textbox', { name: 'Gateway' })).toHaveAttribute('placeholder', '192.168.1.1');
  expect(screen.queryByText(/one of this firewall's gateways/)).toBeNull();
});

it('reads the state of the IDS service again after its settings are saved', async () => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  const refreshed = vi.spyOn(queryClient, 'invalidateQueries');
  renderWithProviders(
    <IDSSettingsFormDialog open onOpenChange={() => {}} gatewayId="gw-1" currentSettings={{ enabled: false, ips_mode: false, pattern_matcher: '', interfaces: ['wan'] }} />,
    { queryClient },
  );
  await user.click(screen.getByRole('button', { name: 'IDS enabled' }));
  await user.click(screen.getByRole('button', { name: 'Update' }));
  await waitFor(() => expect(refreshed.mock.calls.map(([filter]) => filter?.queryKey?.[2])).toEqual(expect.arrayContaining(['ids-settings', 'ids-status'])));
});
