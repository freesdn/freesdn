// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The edit form sent the name and every other field with each save. FreeSDN's record can be older than the controller,
 * so a new gateway brought an old name back there (E1217).
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import VlansPage from '../VlansPage';
import { networkApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.setConfig({ testTimeout: 20_000 });

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    networkApi: { ...actual.networkApi, vlans: { list: vi.fn(), get: vi.fn(), create: vi.fn(), update: vi.fn(), delete: vi.fn() } },
  };
});

const vlans = vi.mocked(networkApi.vlans);
const VLAN = {
  id: 'v-1', vlan_id: 30, name: 'Cameras', description: 'NVR side', site_id: 's1', dhcp_enabled: false, dhcp_start: null,
  dhcp_end: null, gateway: '10.30.0.1', subnet_mask: '255.255.255.0',
};

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null, sites: [{ id: 's1', name: 'HQ' }] });
  vlans.list.mockResolvedValue({ data: { items: [VLAN], total: 1 } } as never);
  vlans.update.mockResolvedValue({ data: { ...VLAN, controller_synced: true } } as never);
});

async function edit(change: (user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement) => Promise<void>) {
  const user = userEvent.setup();
  renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
  await user.click(await screen.findByRole('button', { name: /Actions for .*Cameras/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog');
  await change(user, dialog);
  await user.click(within(dialog).getByRole('button', { name: /Save/ }));
  await waitFor(() => expect(vlans.update).toHaveBeenCalledTimes(1));
  return vlans.update.mock.calls[0][1];
}

it('sends a new gateway without the name', async () => {
  expect(await edit(async (user, dialog) => {
    const gateway = within(dialog).getByRole('textbox', { name: /Gateway/ });
    await user.clear(gateway);
    await user.type(gateway, '10.30.0.254');
  })).toEqual({ gateway: '10.30.0.254' });
});

it('refuses what the server refuses: a gateway with a prefix, a mask that is none', async () => {
  const user = userEvent.setup();
  renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
  await user.click(await screen.findByRole('button', { name: /Actions for .*Cameras/ }));
  await user.click(await screen.findByRole('menuitem', { name: /Edit/ }));
  const dialog = await screen.findByRole('dialog');
  const save = within(dialog).getByRole('button', { name: /Save/ });
  const gateway = within(dialog).getByRole('textbox', { name: /Gateway/ });
  await user.type(gateway, '/24');
  expect(within(dialog).getByText('Use one IP address, without a prefix such as /24.')).toBeInTheDocument();
  expect(save).toBeDisabled();
  await user.type(gateway, '{Backspace}{Backspace}{Backspace}');
  expect(save).toBeEnabled();
  const mask = within(dialog).getByRole('textbox', { name: /Subnet mask/i });
  await user.clear(mask);
  await user.type(mask, '0.0.0.255');
  expect(within(dialog).getByText('Use a netmask such as 255.255.255.0.')).toBeInTheDocument();
  expect(save).toBeDisabled();
});

it('still renames a record whose old gateway would be refused today', async () => {
  vlans.list.mockResolvedValue({ data: { items: [{ ...VLAN, gateway: '10.30.0.1/24' }], total: 1 } } as never);
  expect(await edit(async (user, dialog) => {
    await user.type(within(dialog).getByRole('textbox', { name: /Name/ }), ' 2');
  })).toEqual({ name: 'Cameras 2' });
});

it('sends an emptied field as empty, and only that', async () => {
  expect(await edit(async (user, dialog) => {
    await user.clear(within(dialog).getByRole('textbox', { name: /Description/ }));
  })).toEqual({ description: '' });
});
