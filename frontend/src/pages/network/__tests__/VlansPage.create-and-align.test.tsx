// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "Add VLAN" under "All sites" made a VLAN without a site: sent to no controller and listed for nobody but a super
 * admin. The dialog now asks for the site. The alignment tab was a blank page without a site or after a failed read,
 * and "Sync all" asked to copy 0 VLANs when they only differ.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import VlansPage from '../VlansPage';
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
      getVlanAlignment: vi.fn(),
      distributeVlan: vi.fn(),
    },
  };
});

const create = vi.mocked(networkApi.vlans.create);
const align = vi.mocked(networkApi.getVlanAlignment);

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null, sites: [{ id: 's1', name: 'HQ' }, { id: 's2', name: 'Branch' }] });
  vi.mocked(networkApi.vlans.list).mockResolvedValue({ data: { items: [], total: 0 } } as never);
  create.mockResolvedValue({ data: { id: 'v1', vlan_id: 30, name: 'Cameras', controller_synced: true } } as never);
});

async function openCreate() {
  const user = userEvent.setup();
  renderWithProviders(<VlansPage />, { initialPath: '/vlans' });
  await user.click((await screen.findAllByRole('button', { name: /Add VLAN|Create VLAN/ }))[0]);
  return { user, dialog: await screen.findByRole('dialog') };
}

describe('new VLAN', { timeout: 20_000 }, () => {
  it('asks for the site when all sites are shown', async () => {
    const { user, dialog } = await openCreate();
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Cameras');
    const submit = within(dialog).getByRole('button', { name: 'Create VLAN' });
    expect(submit).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name: 'Branch' }));
    await user.click(submit);
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0]).toMatchObject({ name: 'Cameras', site_id: 's2' });
  });

  it('uses the selected site without asking', async () => {
    useSiteStore.setState({ selectedSiteId: 's1' });
    const { user, dialog } = await openCreate();
    expect(within(dialog).queryByRole('combobox', { name: 'Site' })).toBeNull();
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Cameras');
    await user.click(within(dialog).getByRole('button', { name: 'Create VLAN' }));
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0]).toMatchObject({ site_id: 's1' });
  });

  it('says that the controller does not get the gateway and DHCP settings', async () => {
    const { dialog } = await openCreate();
    expect(within(dialog).getByRole('note')).toHaveTextContent(/kept in FreeSDN only/);
  });
});

describe('VLAN alignment tab', { timeout: 20_000 }, () => {
  const open = () => renderWithProviders(<VlansPage />, { initialPath: '/vlans/alignment', routePath: '/vlans/:tab' });
  const item = (a: object, b: object) => ({
    vlan_id: 20, name: 'Voice', all_aligned: false,
    controllers: [
      { controller_id: 'c1', controller_name: 'North', present: true, differs: false, network_id: 'n1', ...a },
      { controller_id: 'c2', controller_name: 'South', present: true, differs: false, network_id: 'n2', ...b },
    ],
  });
  const answer = (it: object) => ({ data: { alignment_score: 0.5, total_vlans: 1, total_controllers: 2, items: [it] } }) as never;

  it('asks for a site when all sites are shown', async () => {
    open();
    expect(await screen.findByText('Choose a site')).toBeInTheDocument();
  });

  it('shows the reason and a retry when the read failed', async () => {
    useSiteStore.setState({ selectedSiteId: 's1' });
    align.mockRejectedValue(new Error('Controller error'));
    open();
    expect(await screen.findByText('Controller error')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /try again|retry/i })).toBeInTheDocument();
  });

  it('turns "Sync all" off when the VLANs only differ', async () => {
    useSiteStore.setState({ selectedSiteId: 's1' });
    align.mockResolvedValue(answer(item({}, { differs: true })));
    open();
    expect(await screen.findByRole('button', { name: 'Sync all' })).toBeDisabled();
    expect(screen.getByText(/Nothing to copy/)).toBeInTheDocument();
  });

  it('keeps "Sync all" on when a VLAN is missing somewhere', async () => {
    useSiteStore.setState({ selectedSiteId: 's1' });
    align.mockResolvedValue(answer(item({}, { present: false, network_id: null })));
    open();
    expect(await screen.findByRole('button', { name: 'Sync all' })).toBeEnabled();
    expect(screen.queryByText(/Nothing to copy/)).toBeNull();
  });
});
