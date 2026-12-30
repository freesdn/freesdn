// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * UniFi lists its own entries beside the operator's: predefined firewall policies and NAT rules, the default zones, the
 * default network, port profile and WLAN group. The controller deletes none of them, yet each had a Delete that was
 * staged and could only fail. Every row's button was also called just "Delete", so a screen reader could not tell the
 * rows apart.
 */
import type { AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { UniFiDnsTab } from '../UniFiDnsTab';
import { UniFiFirewallTab } from '../UniFiFirewallTab';
import { UniFiHotspotTab } from '../UniFiHotspotTab';
import { UniFiNetworksTab } from '../UniFiNetworksTab';
import { UniFiPortProfilesTab } from '../UniFiPortProfilesTab';
import { UniFiRadiusTab } from '../UniFiRadiusTab';
import { UniFiRoutingTab } from '../UniFiRoutingTab';
import { UniFiTrafficTab } from '../UniFiTrafficTab';
import { UniFiVpnTab } from '../UniFiVpnTab';
import { UniFiWlanGroupsTab } from '../UniFiWlanGroupsTab';

const oldAdapter = api.defaults.adapter;
let items: Record<string, unknown>[] = [];
beforeEach(() => {
  sessionStorage.clear(); localStorage.clear();
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  api.defaults.adapter = async (config) => ({ config, data: { controller_id: 'c', site: 'default', items, fetched_at: '2026-12-23T00:00:00Z' }, status: 200, statusText: '200', headers: {} }) as AxiosResponse;
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const TABS = {
  Dns: UniFiDnsTab, Firewall: UniFiFirewallTab, Hotspot: UniFiHotspotTab, Networks: UniFiNetworksTab, PortProfiles: UniFiPortProfilesTab,
  Radius: UniFiRadiusTab, Routing: UniFiRoutingTab, Traffic: UniFiTrafficTab, Vpn: UniFiVpnTab, WlanGroups: UniFiWlanGroupsTab,
};
const show = (tab: keyof typeof TABS) => {
  const Tab = TABS[tab];
  renderWithProviders(<Tab controllerId="c" site="default" isActive />);
};

it.each(Object.keys(TABS) as (keyof typeof TABS)[])('%s: the delete button names its row', async (tab) => {
  items = [{ _id: 'x1', name: 'Kitchen', key: 'Kitchen', code: 'Kitchen', purpose: tab === 'Vpn' ? 'site-vpn' : 'corporate', vlan: 40 }];
  show(tab);
  expect(await screen.findByRole('button', { name: 'Delete: Kitchen' })).toBeInTheDocument();
});

it.each([
  ['Firewall', { predefined: true }],
  ['Firewall', { is_predefined: true }],
  ['Firewall', { default_zone: true }],
  ['Networks', { attr_no_delete: true }],
  ['PortProfiles', { attr_no_delete: true }],
  ['WlanGroups', { attr_no_delete: true }],
] as const)('%s: an entry of UniFi itself (%o) has no delete, and says so', async (tab, flag) => {
  items = [{ _id: 'x1', name: 'Default', ...flag }, { _id: 'x2', name: 'Own', predefined: false, is_predefined: false, default_zone: false }];
  show(tab);
  const row = async (name: string) => within((await screen.findByText(name)).closest('li') as HTMLElement);
  const own = await row('Own');
  expect(own.getByRole('button', { name: 'Delete: Own' })).toBeEnabled();
  expect(own.queryByText('Built-in')).not.toBeInTheDocument();
  const builtIn = await row('Default');
  expect(builtIn.queryByRole('button', { name: /^Delete/ })).not.toBeInTheDocument();
  expect(builtIn.getByText('Built-in')).toHaveAttribute('title', expect.stringMatching(/cannot be deleted/));
});

it('Networks: Edit goes to the form, which names the network and refuses a malformed subnet', async () => {
  // The form opens above the list and was out of sight for a row further down: the pencil seemed to do nothing. It and
  // the question after it named the network by its 24-digit id.
  items = [{ _id: '64ab00000000000000000001', name: 'Kitchen', purpose: 'corporate' }, { _id: '64ab00000000000000000002', name: 'Office', purpose: 'corporate' }];
  const user = userEvent.setup();
  show('Networks');
  for (const [name, id] of [['Office', '64ab00000000000000000002'], ['Kitchen', '64ab00000000000000000001']]) {
    await user.click(await screen.findByRole('button', { name: `Edit: ${name}` }));
    await waitFor(() => expect(document.activeElement).toHaveAttribute('id', 'edit-name'));
    expect(screen.getByText(id, { selector: 'code' }).parentElement).toHaveTextContent(name);
  }
  const subnet = document.getElementById('edit-subnet') as HTMLInputElement;
  const stage = screen.getByRole('button', { name: 'Stage update' });
  await user.type(subnet, '10.10.0/24');
  expect(stage).toBeDisabled();
  await user.clear(subnet);
  await user.type(subnet, '10.10.0.1/24');
  await user.click(stage);
  expect(await screen.findByRole('alertdialog')).toHaveTextContent('This adds the change of Kitchen to Pending changes');
});
