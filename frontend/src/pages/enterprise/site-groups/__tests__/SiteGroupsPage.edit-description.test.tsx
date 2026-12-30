// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Editing a site group sends an emptied description as "", so the server (which keeps a field left out) clears it, and
 * leaves an unchanged one out. Until 2026-12-08 the dialog sent `description || undefined` and an emptied description
 * stayed while the dialog said saved. The same fix covers the device group, config template, alert rule, automation
 * rule, credential and firmware schedule edits.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import SiteGroupsPage from '../SiteGroupsPage';
import { enterpriseApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  enterpriseApi: {
    listSiteGroups: vi.fn(),
    listDeviceGroups: vi.fn(),
    createSiteGroup: vi.fn(),
    updateSiteGroup: vi.fn(),
    deleteSiteGroup: vi.fn(),
    createDeviceGroup: vi.fn(),
    updateDeviceGroup: vi.fn(),
    deleteDeviceGroup: vi.fn(),
  },
}));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({
    data: [{
      id: 'sg-1', organization_id: 'org-1', name: 'Campus', description: 'Main buildings', parent_id: null,
      created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
    }],
  } as never);
  vi.mocked(enterpriseApi.listDeviceGroups).mockResolvedValue({ data: [] } as never);
  vi.mocked(enterpriseApi.updateSiteGroup).mockResolvedValue({ data: {} } as never);
});

async function openEdit() {
  const user = userEvent.setup();
  renderWithProviders(<SiteGroupsPage />, { initialPath: '/groups', routePath: '/groups' });
  await user.click(await screen.findByRole('button', { name: 'Edit Campus' }));
  const dialog = await screen.findByRole('dialog');
  return { user, dialog, input: within(dialog).getByDisplayValue('Main buildings') };
}

it('sends an emptied description as empty, so it clears', async () => {
  const { user, dialog, input } = await openEdit();
  await user.clear(input);
  await user.click(within(dialog).getByRole('button', { name: /^Save/ }));
  await waitFor(() => expect(enterpriseApi.updateSiteGroup).toHaveBeenCalledTimes(1));
  expect(vi.mocked(enterpriseApi.updateSiteGroup).mock.calls[0][1]).toMatchObject({ description: '' });
});

it('sends "No parent" as null, so the group becomes a root group', async () => {
  vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({
    data: [
      { id: 'sg-0', organization_id: 'org-1', name: 'Region', description: null, parent_id: null,
        created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z' },
      { id: 'sg-1', organization_id: 'org-1', name: 'Campus', description: 'Main buildings', parent_id: 'sg-0',
        created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z' },
    ],
  } as never);
  const { user, dialog } = await openEdit();
  await user.click(within(dialog).getByRole('combobox'));
  await user.click(await screen.findByRole('option', { name: 'None (root)' }));
  await user.click(within(dialog).getByRole('button', { name: /^Save/ }));
  await waitFor(() => expect(enterpriseApi.updateSiteGroup).toHaveBeenCalledTimes(1));
  expect(vi.mocked(enterpriseApi.updateSiteGroup).mock.calls[0][1]).toMatchObject({ parent_id: null });
});

it('leaves an unchanged description out', async () => {
  const { user, dialog } = await openEdit();
  await user.click(within(dialog).getByRole('button', { name: /^Save/ }));
  await waitFor(() => expect(enterpriseApi.updateSiteGroup).toHaveBeenCalledTimes(1));
  expect(vi.mocked(enterpriseApi.updateSiteGroup).mock.calls[0][1].description).toBeUndefined();
});

it('does not offer a group below this one as its parent, which the server refuses', async () => {
  const group = (id: string, name: string, parent_id: string | null) => ({
    id, organization_id: 'org-1', name, description: id === 'sg-1' ? 'Main buildings' : null, parent_id,
    created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
  });
  vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({
    data: [group('sg-1', 'Campus', null), group('sg-2', 'North wing', 'sg-1'), group('sg-3', 'Floor 1', 'sg-2'), group('sg-4', 'Branches', null)],
  } as never);
  const { user, dialog } = await openEdit();
  await user.click(within(dialog).getByRole('combobox'));
  expect((await screen.findAllByRole('option')).map((o) => o.textContent)).toEqual(['None (root)', 'Branches']);
});
