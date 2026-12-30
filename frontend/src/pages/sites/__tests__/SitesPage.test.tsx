// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SitesPage, smoke tests.
 */
import { describe, it, expect, beforeEach, vi, type Mock } from 'vitest';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { AxiosError, type AxiosResponse } from 'axios';
import SitesPage from '@/pages/sites/SitesPage';
import { sitesApi, api } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeSite, makeUser } from '@/test-utils/factories';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    sitesApi: {
      getAll: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      delete: vi.fn(),
    },
    api: {
      get: vi.fn(),
      post: vi.fn(),
      put: vi.fn(),
      patch: vi.fn(),
      delete: vi.fn(),
    },
  };
});

const mockedGetAll = sitesApi.getAll as unknown as Mock;
const mockedApiGet = api.get as unknown as Mock;

beforeEach(() => {
  mockedGetAll.mockReset();
  mockedApiGet.mockReset();
  // Default org_admin (non-super) so the org filter query is disabled.
  useAuthStore.setState({
    user: makeUser({ is_superuser: false }),
    isAuthenticated: true,
  });
});

describe('SitesPage smoke', () => {
  it('renders the page header with an empty list', async () => {
    mockedGetAll.mockResolvedValueOnce({ data: { items: [] } });
    renderWithProviders(<SitesPage />);
    expect(await screen.findByRole('heading', { name: /^sites$/i })).toBeInTheDocument();
  });

  it('renders site rows when the API returns data', async () => {
    mockedGetAll.mockResolvedValueOnce({
      data: {
        items: [
          makeSite({ name: 'HQ', slug: 'hq' }),
          makeSite({ name: 'Branch', slug: 'branch' }),
        ],
      },
    });
    renderWithProviders(<SitesPage />);

    await waitFor(() => expect(mockedGetAll).toHaveBeenCalled());
    expect(await screen.findByText(/^HQ$/)).toBeInTheDocument();
    expect(screen.getByText(/^Branch$/)).toBeInTheDocument();
  });

  it('keeps the letter of an accented name in the suggested slug', async () => {
    const user = userEvent.setup();
    mockedGetAll.mockResolvedValue({ data: { items: [makeSite({ name: 'HQ', slug: 'hq' })] } });
    renderWithProviders(<SitesPage />);
    await user.click((await screen.findAllByRole('button', { name: 'Add site' }))[0]);
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByRole('textbox', { name: /^Name/ }), 'Montréal Nuñez');
    expect(within(dialog).getByRole('textbox', { name: /^Slug/ })).toHaveValue('montreal-nunez');
  });

  it('says "not online" for the devices that are not counted as online', async () => {
    mockedGetAll.mockResolvedValue({ data: { items: [makeSite({ name: 'HQ', slug: 'hq', device_count: 5, online_device_count: 3 })] } });
    renderWithProviders(<SitesPage />);
    expect(await screen.findByText('3 online, 2 not online')).toBeInTheDocument();
  });

  it('counts the devices nobody has asked yet apart', async () => {
    const counts = { device_count: 5, online_device_count: 3, unknown_device_count: 1 };
    mockedGetAll.mockResolvedValue({ data: { items: [makeSite({ name: 'HQ', slug: 'hq', ...counts })] } });
    renderWithProviders(<SitesPage />);
    expect(await screen.findByText('3 online, 1 not online, 1 unknown')).toBeInTheDocument();
  });

  it('asks before a bulk delete with the number of sites', async () => {
    const user = userEvent.setup();
    mockedGetAll.mockResolvedValue({ data: { items: [makeSite({ name: 'HQ', slug: 'hq' }), makeSite({ name: 'Branch', slug: 'branch' })] } });
    renderWithProviders(<SitesPage />);
    await user.click(await screen.findByRole('checkbox', { name: /select all/i }));
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('alertdialog', { name: 'Delete 2 sites?' });
    // By name, and with the server's rule: a site in use is refused (sites.py, delete_site).
    expect(within(dialog).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['HQ', 'Branch']);
    expect(dialog).toHaveTextContent('A site that still has controllers, devices or other equipment is not deleted');
  });

  it('names the site that stayed and the reason of the server', async () => {
    const user = userEvent.setup();
    mockedGetAll.mockResolvedValue({ data: { items: [makeSite({ name: 'HQ', slug: 'hq' }), makeSite({ name: 'Branch', slug: 'branch' })] } });
    const reason = 'This site still has 1 controller and 4 devices. Delete them first.';
    vi.mocked(sitesApi.delete)
      .mockRejectedValueOnce(new AxiosError('409', undefined, undefined, null, { status: 409, data: { detail: reason } } as AxiosResponse))
      .mockResolvedValueOnce({} as never);
    renderWithProviders(<SitesPage />);
    await user.click(await screen.findByRole('checkbox', { name: /select all/i }));
    await user.click(await screen.findByRole('button', { name: 'Delete' }));
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: /^Delete/ }));
    expect(await screen.findByText('Some sites were not deleted')).toBeInTheDocument();
    expect(screen.getByText(new RegExp(`Deleted: 1\\. Not deleted: 1\\.\\s+(HQ|Branch): ${reason}`))).toBeInTheDocument();
  });

  it('offers no export of an empty list, which did nothing', async () => {
    mockedGetAll.mockResolvedValue({ data: { items: [] } });
    renderWithProviders(<SitesPage />);
    await waitFor(() => expect(mockedGetAll).toHaveBeenCalled());
    expect(await screen.findByRole('button', { name: 'Export' })).toBeDisabled();
  });

  it('does not crash when the sites API rejects', async () => {
    mockedGetAll.mockRejectedValueOnce(new Error('boom'));
    renderWithProviders(<SitesPage />);
    expect(await screen.findByRole('heading', { name: /^sites$/i })).toBeInTheDocument();
  });
});

it('offers an account only what the server takes from it', async () => {
  const before = useAuthStore.getState().user;
  const user = userEvent.setup();
  const hq = makeSite({ name: 'HQ', slug: 'hq' });
  mockedGetAll.mockResolvedValue({ data: { items: [hq] } });
  const note = 'Your access lets you view this page, but not change anything on it.';
  try {
    useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['site:read'] }) });
    renderWithProviders(<SitesPage />);
    expect(await screen.findByText(note)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Add site' })).toBeDisabled();
    await user.click(await screen.findByRole('button', { name: 'Actions for HQ' }));
    expect(await screen.findByRole('menuitem', { name: 'Edit site' })).toHaveAttribute('data-disabled');
    expect(screen.getByRole('menuitem', { name: 'Delete site' })).toHaveAttribute('data-disabled');
    await user.keyboard('{Escape}');
    await user.click(await screen.findByRole('checkbox', { name: /select all/i }));
    expect(await screen.findByRole('button', { name: 'Delete' })).toBeDisabled();
    // A site admin changes a site, deletes none and adds none (E661).
    const as = (permissions: string[], level?: 'write' | 'admin') => act(() => useAuthStore.setState({ user: {
      ...makeUser({ role: 'site_admin', is_org_admin: false, permissions }), ...(level ? { site_access: { [hq.id]: level } } : {}),
    } }));
    const editOffered = async () => {
      await user.click(screen.getByRole('button', { name: 'Actions for HQ' }));
      const offered = !(await screen.findByRole('menuitem', { name: 'Edit site' })).hasAttribute('data-disabled');
      expect(screen.getByRole('menuitem', { name: 'Delete site' })).toHaveAttribute('data-disabled');
      await user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
      return offered;
    };
    as(['site:read', 'site:update']);
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Add site' })).toBeDisabled();
    expect(screen.queryByText(note)).not.toBeInTheDocument();
    expect(await editOffered()).toBe(true);
    // One limited to sites needs the "admin" level at this one.
    as(['site:read', 'site:update'], 'write');
    expect(await editOffered()).toBe(false);
    as(['site:read', 'site:update'], 'admin');
    expect(await editOffered()).toBe(true);
    // Who holds site:delete deletes, with the "admin" level too.
    as(['site:*'], 'write');
    expect(screen.getByRole('button', { name: 'Delete' })).toBeDisabled();
    as(['site:*'], 'admin');
    expect(screen.getByRole('button', { name: 'Delete' })).toBeEnabled();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
