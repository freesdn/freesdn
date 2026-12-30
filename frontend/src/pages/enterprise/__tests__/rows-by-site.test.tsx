// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Device groups, lifecycle and reconciliation list more than one site. A row's buttons went by the role alone: at a
 * site where the account only reads they looked usable and ended in "403". The buttons also said "Edit", "History" or
 * "Reconcile" without the row, a change of many rows said how many failed but not which and why, and the columns
 * "Site" and "Parent" were sorted by an id nobody sees.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import SiteGroupsPage from '@/pages/enterprise/site-groups/SiteGroupsPage';
import LifecyclePage from '@/pages/enterprise/lifecycle/LifecyclePage';
import ReconciliationPage from '@/pages/enterprise/reconciliation/ReconciliationPage';
import { devicesApi, enterpriseApi, sitesApi } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.setConfig({ testTimeout: 20_000 });
vi.mock('@/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@/lib/api')>()),
  sitesApi: { getAll: vi.fn() },
  devicesApi: { getAll: vi.fn() },
  enterpriseApi: {
    listSiteGroups: vi.fn(), listDeviceGroups: vi.fn(), listSiteGroupSites: vi.fn(), transitionLifecycle: vi.fn(),
    triggerReconcile: vi.fn(), updateDeviceConfigSettings: vi.fn(), getDeviceConfig: vi.fn(), getResolvedConfig: vi.fn(),
  },
}));

const signIn = (site_access: Record<string, 'read' | 'write' | 'admin'> | null) =>
  useAuthStore.setState({ user: { ...makeUser({ role: 'site_admin', is_org_admin: false, permissions: ['config:read', 'config:write', 'device:read', 'device:write'] }), site_access }, isAuthenticated: true });
const stamps = { created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z' };
const deviceGroup = (id: string, name: string, site_id: string) => ({ id, organization_id: 'o', name, description: null, site_id, is_active: true, filter_rules: {}, ...stamps });
const siteGroup = (id: string, name: string, parent_id: string | null) => ({ id, organization_id: 'o', name, description: null, parent_id, ...stamps });
const device = (id: string, name: string, site_id: string) => ({
  id, name, site_id, lifecycle_state: 'managed', ip_address: null, device_type: 'switch', lifecycle_changed_at: null, lifecycle_error: null,
});

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  sessionStorage.clear();
  useSiteStore.setState({ selectedSiteId: null, sites: [{ id: 'own', name: 'Zoo' }, { id: 'seen', name: 'Annex' }] as never });
  signIn({ own: 'write', seen: 'read' });
  // The ids sort the other way round than the names.
  vi.mocked(sitesApi.getAll).mockResolvedValue({ data: { items: [{ id: 'own', name: 'Zoo' }, { id: 'seen', name: 'Annex' }], total: 2, page: 1, pages: 1 } } as never);
  vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({ data: [] } as never);
  vi.mocked(enterpriseApi.listDeviceGroups).mockResolvedValue({ data: [deviceGroup('g-1', 'Floor switches', 'own'), deviceGroup('g-2', 'Lobby phones', 'seen')] } as never);
  vi.mocked(devicesApi.getAll).mockResolvedValue({ data: { items: [device('d-1', 'Core switch', 'own'), device('d-2', 'Lobby AP', 'seen')], total: 2, page: 1, per_page: 500 } } as never);
});

const rowNames = (...names: string[]) =>
  screen.getAllByRole('row').slice(1).map((row) => names.find((name) => within(row).queryByText(name)));
const select = async (user: ReturnType<typeof userEvent.setup>, name: string) =>
  user.click(within((await screen.findByText(name)).closest('tr')!).getByRole('checkbox'));
const refusal = (message: string) => ({ isAxiosError: true, response: { status: 422, data: { error: { code: 422, message } } } });

describe('groups', () => {
  const open = (path: string) => renderWithProviders(<SiteGroupsPage />, { initialPath: path, routePath: '/groups/:tab?' });

  it('a device group is changed only at a site where the account may write', async () => {
    open('/groups/device-groups');
    expect(await screen.findByRole('button', { name: 'Edit Floor switches' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Edit Lobby phones' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Delete Lobby phones' })).toBeDisabled();
  });

  it('sorts device groups by the name of their site', async () => {
    const user = userEvent.setup();
    open('/groups/device-groups');
    await screen.findByText('Annex');
    await user.click(screen.getByRole('button', { name: /^Site/ }));
    expect(rowNames('Floor switches', 'Lobby phones')).toEqual(['Lobby phones', 'Floor switches']);
  });

  it('sorts site groups by the name of their parent', async () => {
    signIn(null);
    vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({
      data: [siteGroup('a', 'Zone', null), siteGroup('z', 'Alps', null), siteGroup('c-1', 'Under Zone', 'a'), siteGroup('c-2', 'Under Alps', 'z')],
    } as never);
    const user = userEvent.setup();
    open('/groups');
    await screen.findByText('Under Zone');
    await user.click(screen.getByRole('button', { name: /^Parent/ }));
    const order = rowNames('Under Zone', 'Under Alps').filter(Boolean);
    expect(order).toEqual(['Under Alps', 'Under Zone']);
  });

  it('does not call a group without sites when it shows only those of the account', async () => {
    vi.mocked(enterpriseApi.listSiteGroups).mockResolvedValue({ data: [siteGroup('g', 'Campus', null)] } as never);
    vi.mocked(enterpriseApi.listSiteGroupSites).mockResolvedValue({ data: [] } as never);
    const user = userEvent.setup();
    open('/groups');
    await user.click(await screen.findByRole('button', { name: 'Sites in Campus' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('None of your sites is in this group.')).toBeInTheDocument();
    expect(within(dialog).queryByText('No sites in this group yet.')).toBeNull();
  });
});

describe('lifecycle', () => {
  const open = () => renderWithProviders(<LifecyclePage />, { initialPath: '/lifecycle' });

  it('names the device on its buttons, and changes it only where the account may write', async () => {
    open();
    expect(await screen.findByRole('button', { name: 'Transition Core switch' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Transition Lobby AP' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'History of Lobby AP' })).toBeEnabled();
  });

  it('offers no change for a selection with a device of a site it only reads', async () => {
    const user = userEvent.setup();
    open();
    await select(user, 'Core switch');
    expect(await screen.findByRole('button', { name: 'Decommission' })).toBeEnabled();
    await select(user, 'Lobby AP');
    for (const name of ['Mark as adopting', 'Ignore', 'Decommission']) expect(screen.getByRole('button', { name })).toBeDisabled();
  });

  it('says which device was refused, and why', async () => {
    signIn(null);
    vi.mocked(enterpriseApi.transitionLifecycle).mockImplementation(async (id: string) => {
      if (id === 'd-2') throw refusal('The device is being adopted');
      return { data: {} } as never;
    });
    const user = userEvent.setup();
    open();
    await select(user, 'Core switch');
    await select(user, 'Lobby AP');
    await user.click(await screen.findByRole('button', { name: 'Decommission' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Decommission' }));
    expect(await screen.findByText(/1 device changed · 1 failed\s+Lobby AP: The device is being adopted/)).toBeInTheDocument();
  });
});

describe('reconciliation', () => {
  const open = () => renderWithProviders(<ReconciliationPage />, { initialPath: '/reconciliation' });

  it('names the device on its buttons, and runs only where the account may write', async () => {
    open();
    expect(await screen.findByRole('button', { name: 'Reconcile Core switch' })).toBeEnabled();
    expect(screen.getByRole('button', { name: 'Reconcile Lobby AP' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Inspect Lobby AP' })).toBeEnabled();
  });

  it('says which device was refused, and why', async () => {
    signIn(null);
    vi.mocked(enterpriseApi.updateDeviceConfigSettings).mockImplementation(async (id: string) => {
      if (id === 'd-2') throw refusal('Device config not found');
      return { data: {} } as never;
    });
    vi.mocked(enterpriseApi.triggerReconcile).mockRejectedValue(refusal('The queue is full'));
    const user = userEvent.setup();
    open();
    await select(user, 'Core switch');
    await select(user, 'Lobby AP');
    await user.click(await screen.findByRole('button', { name: 'Dismiss diff' }));
    expect(await screen.findByText(/1 dismissed · 1 failed\s+Lobby AP: Device config not found/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Dismiss diff' })).toBeNull());
    await select(user, 'Core switch');
    await user.click(await screen.findByRole('button', { name: 'Re-run' }));
    expect(await screen.findByText(/Core switch: The queue is full/)).toBeInTheDocument();
  });
});
