// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * With all sites on screen, an account limited to sites got every change on every row as soon as it could write at one
 * of them. The server asks for the site of the VLAN or WiFi network (network.py `_verify_site_grant`), so a row of a
 * site with "read" only ended in "Your access to this site is read-only".
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import VlansPage from '../VlansPage';
import WifiNetworksPage from '../WifiNetworksPage';
import { networkApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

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

const vlans = [
  { id: 'v-10', vlan_id: 10, name: 'mgmt', site_id: 'hq', dhcp_enabled: false },
  { id: 'v-20', vlan_id: 20, name: 'voice', site_id: 'branch', dhcp_enabled: false },
];
const wifi = [
  { id: 'w-1', ssid: 'Office', site_id: 'hq', security: 'wpa2_personal', enabled: true, band: 'both', hidden: false },
  { id: 'w-2', ssid: 'Shop', site_id: 'branch', security: 'wpa2_personal', enabled: true, band: 'both', hidden: false },
];

const before = useAuthStore.getState().user;
beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  useAuthStore.setState({
    user: makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['network:*', 'config:read', 'config:write'], site_access: { hq: 'write', branch: 'read' } }),
  });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: vlans, total: 2 } } as never);
  vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: wifi, total: 2 } } as never);
});
afterEach(() => act(() => useAuthStore.setState({ user: before })));

/** The menu entries of a row, by name, with whether they can be used. */
async function menuOf(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await screen.findByRole('button', { name }));
  const items = await screen.findAllByRole('menuitem');
  const entries = Object.fromEntries(items.map((i) => [i.textContent?.trim(), !i.hasAttribute('data-disabled')]));
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('menuitem')).not.toBeInTheDocument());
  return entries;
}

/** What a row's menu says about the entries that are off. */
async function reasonIn(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await screen.findByRole('button', { name }));
  const said = within(await screen.findByRole('menu')).queryByText('Your access does not include the actions that are off.');
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('menu')).not.toBeInTheDocument());
  return said !== null;
}

// Every entry was grey on a row of a read-only site, on a page that says nothing about it: the account may write elsewhere.
it.each([
  ['VLANs', VlansPage, '/vlans', 'Actions for VLAN 10 mgmt', 'Actions for VLAN 20 voice'],
  ['WiFi networks', WifiNetworksPage, '/wifi', 'Actions for Office', 'Actions for Shop'],
] as const)('%s: the menu of a read-only row says why its entries are off', async (_what, Page, initialPath, writable, readOnly) => {
  const user = userEvent.setup();
  renderWithProviders(<Page />, { initialPath });
  expect(await reasonIn(user, writable)).toBe(false);
  expect(await reasonIn(user, readOnly)).toBe(true);
});

const boxOf = (name: string) => screen.getByRole('row', { name: new RegExp(name) }).querySelector('input,[role=checkbox]') as HTMLElement;

describe('VLANs of several sites, for an account limited to sites', () => {
  it('offers the changes of a row only where the account may write at its site', async () => {
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    expect(Object.values(await menuOf(user, 'Actions for VLAN 10 mgmt'))).toEqual([true, true, true]);
    expect(Object.values(await menuOf(user, 'Actions for VLAN 20 voice'))).toEqual([false, false, false]);
  });

  it('does not delete a selection with a row of a site that is read-only', async () => {
    const user = userEvent.setup();
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await screen.findByText('mgmt');
    await user.click(boxOf('mgmt'));
    expect(await screen.findByRole('button', { name: 'Delete' })).toBeEnabled();
    await user.click(boxOf('voice'));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled());
  });
});

describe('WiFi networks of several sites, for an account limited to sites', () => {
  it('offers the changes of a row only where the account may write at its site', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    expect(await menuOf(user, 'Actions for Office')).toEqual({ 'View details': true, Disable: true, Edit: true, Delete: true });
    expect(await menuOf(user, 'Actions for Shop')).toEqual({ 'View details': true, Disable: false, Edit: false, Delete: false });
  });

  it('does not change a selection with a row of a site that is read-only', async () => {
    const user = userEvent.setup();
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi' });
    await screen.findByText('Office');
    await user.click(boxOf('Office'));
    expect(await screen.findByRole('button', { name: 'Delete' })).toBeEnabled();
    await user.click(boxOf('Shop'));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled());
    expect(screen.getByRole('button', { name: 'Disable' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Enable' })).toBeDisabled();
  });

  it('says on the page of one network that this site is read-only', async () => {
    renderWithProviders(<WifiNetworksPage />, { initialPath: '/wifi?network=w-2' });
    expect(await screen.findByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Disable/ })).toBeDisabled();
  });
});

/** Two sites often have the same VLAN and the same WiFi name; nothing told the rows apart, not even the question before a delete. */
describe('rows of several sites', () => {
  beforeEach(() => {
    act(() => {
      useAuthStore.setState({ user: before });
      useSiteStore.setState({ sites: [{ id: 'hq', name: 'HQ Campus' }, { id: 'branch', name: 'Branch Office' }] as never });
    });
    vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: vlans.map((v) => ({ ...v, vlan_id: 10, name: 'staff' })), total: 2 } } as never);
    vi.mocked(networkApi.wifi.list).mockResolvedValue({ data: { items: wifi.map((w) => ({ ...w, ssid: 'Staff' })), total: 2 } } as never);
  });
  afterEach(() => act(() => useSiteStore.setState({ sites: [], selectedSiteId: null })));

  it.each([
    ['VLANs', VlansPage, '/vlans', 'Actions for VLAN 10 staff', /staff/],
    ['WiFi networks', WifiNetworksPage, '/wifi', 'Actions for Staff', /Staff/],
  ] as const)('names the site of %s, in the list and before a delete', async (_what, Page, initialPath, menu, row) => {
    const user = userEvent.setup();
    renderWithProviders(<Page />, { initialPath });
    await waitFor(() => expect(screen.getAllByRole('row', { name: row })).toHaveLength(2));
    const [hq, branch] = screen.getAllByRole('row', { name: row });
    expect(within(hq).getByText('HQ Campus')).toBeInTheDocument();
    expect(within(branch).getByText('Branch Office')).toBeInTheDocument();
    await user.click(within(branch).getByRole('button', { name: menu }));
    await user.click(await screen.findByRole('menuitem', { name: 'Delete' }));
    expect(await screen.findByRole('alertdialog')).toHaveTextContent('Site: Branch Office');
  });

  it('leaves the site out while one is chosen in the top bar', async () => {
    act(() => useSiteStore.setState({ selectedSiteId: 'hq' }));
    renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
    await screen.findAllByText('staff');
    expect(screen.queryByText('Branch Office')).not.toBeInTheDocument();
  });
});
