// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The questions before a UniFi change is staged. They were glued from fragments ("Stage unifi.devices.restart against
 * …?"), the message after it read "Device set_poe staged", and a port restart promised a typed APPLY nobody asks for.
 */
import type { AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { Toaster } from '@/components/ui/toast';
import { UniFiDevicesTab } from '../UniFiDevicesTab';
import { UniFiNetworksTab } from '../UniFiNetworksTab';
import { UniFiSwitchTab } from '../UniFiSwitchTab';

const MAC = '02:00:00:00:00:0a';
const oldAdapter = api.defaults.adapter;
let staged: string[] = [];
let items: Record<string, unknown>[] = [];
beforeEach(() => {
  staged = []; items = [];
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  api.defaults.adapter = async (config) => {
    if (config.method === 'post') staged.push(config.url ?? '');
    return { config, data: { controller_id: 'c', site: 'default', items, fetched_at: '2026-12-23T00:00:00Z' }, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('a restart names the device, and says what applying it asks for', async () => {
  const user = userEvent.setup();
  renderWithProviders(<Toaster><UniFiDevicesTab controllerId="c" site="default" isActive /></Toaster>);
  await user.type(screen.getByPlaceholderText('aa:bb:cc:dd:ee:ff'), MAC);
  await user.click(screen.getByRole('button', { name: /^Restart/ }));
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog).toHaveAccessibleDescription(
    `This adds the change for ${MAC} to Pending changes. Nothing happens on the device until it is applied there. Applying it asks you to type APPLY and needs a site admin.`,
  );
  await user.click(within(dialog).getByRole('button', { name: 'Stage' }));
  expect(await screen.findByText('Device change staged')).toBeInTheDocument();
  expect(staged).toEqual(['/gateway-unifi-devices/c/changes/unifi.devices.restart']);
});

it('a port restart names the port and promises no typed word', async () => {
  const user = userEvent.setup();
  renderWithProviders(<UniFiSwitchTab controllerId="c" site="default" isActive />);
  await user.type(screen.getByPlaceholderText('aa:bb:cc:dd:ee:ff'), MAC);
  await user.click(screen.getByRole('button', { name: /power-cycle/i }));
  expect(await screen.findByRole('alertdialog')).toHaveAccessibleDescription(
    `This adds the change for port 1 of ${MAC} to Pending changes. Nothing happens on the switch until it is applied there. Once applied, it interrupts the link on that port.`,
  );
});

it('the deletion of a network names it, with no feature name of the server', async () => {
  items = [{ _id: 'n1', name: 'Guests', purpose: 'corporate', vlan: 40, vlan_enabled: true, enabled: true }];
  const user = userEvent.setup();
  renderWithProviders(<UniFiNetworksTab controllerId="c" site="default" isActive />);
  const row = (await screen.findByText('Guests')).closest('li')!;
  await user.click(within(row).getAllByRole('button').slice(-1)[0]);
  expect(await screen.findByRole('alertdialog')).toHaveAccessibleDescription(
    'This adds the deletion of Guests to Pending changes. Nothing happens on the controller until it is applied there.',
  );
});

it('takes the uplink ports of a 48-port switch, and no port the switch does not have', async () => {
  items = [{ mac: MAC, name: 'Core', port_table: Array.from({ length: 52 }, (_, i) => ({ port_idx: i + 1 })) }];
  const user = userEvent.setup();
  renderWithProviders(<UniFiSwitchTab controllerId="c" site="default" isActive />);
  await screen.findByText('Core');
  await user.type(screen.getByPlaceholderText('aa:bb:cc:dd:ee:ff'), MAC);
  const port = screen.getByRole('spinbutton');
  await user.clear(port);
  await user.type(port, '53');
  expect(screen.getByText(/1 to 52/)).toBeInTheDocument();
  await user.clear(port);
  await user.type(port, '52');
  await user.click(screen.getByRole('button', { name: /power-cycle/i }));
  expect(await screen.findByRole('alertdialog')).toHaveAccessibleDescription(/for port 52 of/);
});
