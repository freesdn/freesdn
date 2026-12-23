// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Groups: the sites of a site group can be seen and changed, a device group picks its site by name and says that its
 * match rules are only stored, and a failed read is neither "0" nor an empty list.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import SiteGroupsPage from '../SiteGroupsPage';
import { enterpriseApi, sitesApi } from '@/lib/api';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  enterpriseApi: {
    listSiteGroups: vi.fn(), listDeviceGroups: vi.fn(), createDeviceGroup: vi.fn(),
    listSiteGroupSites: vi.fn(), addSiteToGroup: vi.fn(), removeSiteFromGroup: vi.fn(),
  },
}));

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
  vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({
    data: [{ id: 'sg-1', organization_id: 'org-1', name: 'Campus', description: null, parent_id: null, created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z' }],
  } as never);
  vi.mocked(enterpriseApi.listDeviceGroups).mockResolvedValue({ data: [] } as never);
  vi.mocked(sitesApi.getAll).mockResolvedValue({
    data: { items: [{ id: 's-1', name: 'Headquarters' }, { id: 's-2', name: 'Annex' }], total: 2, page: 1, pages: 1 },
  } as never);
});

function renderPage(path = '/groups') {
  const user = userEvent.setup();
  renderWithProviders(<SiteGroupsPage />, { initialPath: path, routePath: '/groups/:tab?' });
  return user;
}

describe('the sites of a site group', () => {
  async function openSites() {
    const user = renderPage();
    await user.click(await screen.findByRole('button', { name: 'Sites in Campus' }));
    return { user, dialog: await screen.findByRole('dialog', { name: 'Sites in Campus' }) };
  }

  it('are listed, and one can be added and taken out', async () => {
    vi.mocked(enterpriseApi.listSiteGroupSites).mockResolvedValue({ data: [{ id: 's-1', name: 'Headquarters' }] } as never);
    vi.mocked(enterpriseApi.addSiteToGroup).mockResolvedValue({ data: { id: 's-2', name: 'Annex' } } as never);
    vi.mocked(enterpriseApi.removeSiteFromGroup).mockResolvedValue({ data: undefined } as never);
    const { user, dialog } = await openSites();
    expect(await within(dialog).findByText('Headquarters')).toBeInTheDocument();
    expect(within(dialog).getByText(/one group at most/)).toBeInTheDocument();

    const add = within(dialog).getByRole('button', { name: 'Add site' });
    expect(add).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'Site' }));
    // The one that is already in the group is not offered again.
    expect((await screen.findAllByRole('option')).map((option) => option.textContent)).toEqual(['Annex']);
    await user.click(screen.getByRole('option', { name: 'Annex' }));
    await user.click(add);
    await waitFor(() => expect(enterpriseApi.addSiteToGroup).toHaveBeenCalledWith('sg-1', 's-2'));

    await user.click(within(dialog).getByRole('button', { name: 'Remove Headquarters from the group' }));
    await waitFor(() => expect(enterpriseApi.removeSiteFromGroup).toHaveBeenCalledWith('sg-1', 's-1'));
  });

  it('that could not be read are not "no sites"', async () => {
    vi.mocked(enterpriseApi.listSiteGroupSites).mockRejectedValue(new Error('503'));
    const { dialog } = await openSites();
    expect(await within(dialog).findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(within(dialog).queryByText('No sites in this group yet.')).not.toBeInTheDocument();
  });

  it('says why a change was refused', async () => {
    vi.mocked(enterpriseApi.listSiteGroupSites).mockResolvedValue({ data: [{ id: 's-1', name: 'Headquarters' }] } as never);
    vi.mocked(enterpriseApi.removeSiteFromGroup).mockRejectedValue({
      isAxiosError: true, response: { status: 403, data: { error: { code: 403, message: 'Missing permission config:write' } } },
    });
    const { user, dialog } = await openSites();
    await user.click(await within(dialog).findByRole('button', { name: 'Remove Headquarters from the group' }));
    expect(await screen.findByText('Missing permission config:write')).toBeInTheDocument();
  });
});

describe('the device group form', () => {
  it('takes the site by name and says that the match rules are only stored', async () => {
    vi.mocked(enterpriseApi.createDeviceGroup).mockResolvedValue({ data: {} } as never);
    const user = renderPage('/groups/device-groups');
    await user.click(await screen.findByRole('button', { name: 'New device group' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/does not add devices by them/)).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox', { name: 'Name' }), 'Floor 3');
    await user.click(within(dialog).getByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name: 'Annex' }));
    await user.click(within(dialog).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(enterpriseApi.createDeviceGroup).toHaveBeenCalledTimes(1));
    expect(vi.mocked(enterpriseApi.createDeviceGroup).mock.calls[0][0]).toMatchObject({ name: 'Floor 3', site_id: 's-2' });
  });
});

it('a failed device group read leaves its cards without a number and says so in the tab', async () => {
  vi.mocked(enterpriseApi.listDeviceGroups).mockRejectedValue(new Error('503'));
  renderPage('/groups/device-groups');
  expect(await screen.findByText('Failed to load group data')).toBeInTheDocument();
  const body = (title: string) => screen.getAllByText(title).map((el) => el.closest('[data-testid="stat-card-body"]')).find(Boolean);
  expect(body('Device groups')).not.toHaveTextContent('0');
  expect(body('Site groups')).toHaveTextContent('1');
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['site:read', 'config:read'] } as unknown as User });
  try {
    vi.mocked(enterpriseApi.listSiteGroupSites).mockResolvedValue({ data: [{ id: 's-1', name: 'Headquarters' }] } as never);
    const user = renderPage();
    const sites = await screen.findByRole('button', { name: 'Sites in Campus' });
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of ['New site group', 'Edit Campus', 'Delete Campus']) expect(screen.getByRole('button', { name })).toBeDisabled();

    await user.click(sites);
    const dialog = await screen.findByRole('dialog', { name: 'Sites in Campus' });
    expect(await within(dialog).findByRole('button', { name: 'Remove Headquarters from the group' })).toBeDisabled();
    await user.click(within(dialog).getByRole('combobox', { name: 'Site' }));
    await user.click(await screen.findByRole('option', { name: 'Annex' }));
    expect(within(dialog).getByRole('button', { name: 'Add site' })).toBeDisabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});

it('offers no device group change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: { id: 'u-1', email: 'viewer@example.com', is_superuser: false, permissions: ['site:read', 'config:read'] } as unknown as User });
  try {
    vi.mocked(enterpriseApi.listDeviceGroups).mockResolvedValue({
      data: [{ id: 'dg-1', name: 'Floor 3', description: null, site_id: 's-1', match_rules: {}, is_active: true }],
    } as never);
    renderPage('/groups/device-groups');
    await screen.findByText('Floor 3');
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    for (const name of ['New device group', 'Edit Floor 3', 'Delete Floor 3']) expect(screen.getByRole('button', { name })).toBeDisabled();
  } finally {
    useAuthStore.setState({ user: before });
  }
});
