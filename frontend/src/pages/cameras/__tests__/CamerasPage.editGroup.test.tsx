// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A camera group can be edited: its dialog existed and nothing opened it. A save sends only the cameras that were put
 * in or taken out, so it undoes nothing somebody else changed, and drops no camera the page does not show.
 */
import type { AxiosResponse } from 'axios';
import { act, cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';
import CamerasPage from '../CamerasPage';

vi.setConfig({ testTimeout: 40_000 });

const camera = (n: number, site = 's1') => ({ id: `c${n}`, name: `Camera ${n}`, site_id: site, status: 'online', vendor: 'hikvision' });
const FLEET = [...Array.from({ length: 130 }, (_, i) => camera(i + 1)), camera(900, 's2')];
const GROUP = { id: 'g1', name: 'Parking', description: 'North', color: '#f97316', icon: 'folder', camera_count: 3 };
const member = (id: string) => ({ camera_id: id, name: FLEET.find((c) => c.id === id)!.name, status: 'online', sort_order: 0 });

let members: string[] = [];
let failMembers = false;
let writes: { method: string; path: string; body: unknown }[] = [];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  members = ['c1', 'c120', 'c900'];
  failMembers = false;
  writes = [];
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  useSiteStore.setState({ selectedSiteId: 's1' });
  api.defaults.adapter = async (config) => {
    const path = String(config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown, status = 200) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if (config.method !== 'get') {
      writes.push({ method: config.method!, path, body: JSON.parse(String(config.data ?? '{}')) });
      return reply({ status: 'ok', id: 'g1' });
    }
    if (path === '/cameras') {
      const { site_id, limit = 20, offset = 0 } = (config.params ?? {}) as { site_id?: string; limit?: number; offset?: number };
      const all = FLEET.filter((c) => !site_id || c.site_id === site_id);
      return reply({ items: all.slice(offset, offset + limit), total: all.length });
    }
    if (path === '/cameras/stats') return reply({ total: 130, online: 130, offline: 0, error: 0 });
    if (path === '/cameras/groups') return reply({ items: [GROUP], total: 1 });
    if (path === '/cameras/groups/g1') {
      if (failMembers) throw Object.assign(new Error('Request failed'), { isAxiosError: true, config, response: reply({ detail: 'The groups store did not answer.' }, 502) });
      return reply({ ...GROUP, cameras: members.map(member) });
    }
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
  act(() => useSiteStore.setState({ selectedSiteId: null }));
});

async function openEdit() {
  const user = userEvent.setup();
  const page = renderWithProviders(<CamerasPage />, { initialPath: '/cameras' });
  await user.click((await screen.findAllByRole('button', { name: 'Edit group Parking' }))[0]);
  return { user, page, dialog: within(await screen.findByRole('dialog', { name: 'Edit group' })) };
}

const box = (name: string) => ({ name: `Select ${name}` });

it('shows the group as it is, and sends only the cameras that were put in or taken out', async () => {
  const { user, dialog } = await openEdit();
  expect(await dialog.findByText('3 selected')).toBeInTheDocument();
  expect(dialog.getByLabelText('Group name')).toHaveValue('Parking');
  // Its color is none of the offered ones.
  expect(dialog.getByRole('button', { name: 'Select color #f97316' })).toHaveAttribute('aria-pressed', 'true');
  // One past the page's 100 cameras, and one at another site than the chosen one.
  expect(dialog.getByRole('checkbox', box('Camera 120'))).toBeChecked();
  expect(dialog.getByRole('checkbox', box('Camera 900'))).toBeChecked();
  await user.click(dialog.getByRole('checkbox', box('Camera 2')));
  await user.click(dialog.getByRole('checkbox', box('Camera 1')));
  await user.click(dialog.getByRole('button', { name: 'Update' }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0]).toEqual({
    method: 'patch', path: '/cameras/groups/g1',
    body: { name: 'Parking', description: 'North', color: '#f97316', add_camera_ids: ['c2'], remove_camera_ids: ['c1'] },
  });
});

it('keeps what was ticked when the group is read again', async () => {
  const { user, page, dialog } = await openEdit();
  await user.click(await dialog.findByRole('checkbox', box('Camera 2')));
  members = ['c1', 'c120', 'c900', 'c5'];
  await act(() => page.queryClient.invalidateQueries({ queryKey: ['camera-group-detail', 'g1'] }));
  expect(await dialog.findByText('5 selected')).toBeInTheDocument();
  await user.click(dialog.getByRole('button', { name: 'Update' }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect(writes[0].body).not.toHaveProperty('remove_camera_ids');
  expect(writes[0].body).toMatchObject({ add_camera_ids: ['c2'] });
});

it('cannot be saved while the cameras of the group are not known', async () => {
  failMembers = true;
  const { dialog } = await openEdit();
  expect(await dialog.findByText('The groups store did not answer.')).toBeInTheDocument();
  expect(dialog.getByRole('button', { name: 'Update' })).toBeDisabled();
});

it('opens empty for a new group after an edit was cancelled', async () => {
  const { user, dialog } = await openEdit();
  await dialog.findByText('3 selected');
  await user.click(dialog.getByRole('button', { name: 'Cancel' }));
  await user.click(screen.getAllByRole('button', { name: 'New group' })[0]);
  const fresh = within(await screen.findByRole('dialog', { name: 'Create camera group' }));
  expect(await fresh.findByText('0 selected')).toBeInTheDocument();
  expect(fresh.getByLabelText('Group name')).toHaveValue('');
});

it('counts all cameras of the site beside "All cameras", not the page of the list', async () => {
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras' });
  const all = (await screen.findAllByRole('button', { name: /^All cameras/ }))[0];
  await waitFor(() => expect(all).toHaveTextContent('130'));
});

it('has the group, its Edit and its Delete as three buttons beside each other', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CamerasPage />, { initialPath: '/cameras' });
  const group = (await screen.findAllByRole('button', { name: 'Parking' }))[0];
  expect(group.querySelector('button')).toBeNull();
  expect(group.closest('[role="button"]')).toBeNull();
  expect(group).toHaveAttribute('aria-pressed', 'false');
  group.focus();
  await user.keyboard('{Enter}');
  expect((await screen.findAllByRole('button', { name: 'Parking' }))[0]).toHaveAttribute('aria-pressed', 'true');
});

it('offers no camera of a site the account may only look at, and leaves one that is in the group', async () => {
  useAuthStore.setState({ user: { ...useAuthStore.getState().user!, role: 'site_admin', site_access: { s1: 'write', s2: 'read' } } as unknown as User });
  FLEET.push(camera(901, 's2'));
  try {
    act(() => useSiteStore.setState({ selectedSiteId: null }));
    const { user, dialog } = await openEdit();
    await user.type(dialog.getByPlaceholderText(/Search/), 'Camera 90');
    await waitFor(() => expect(dialog.getAllByRole('checkbox', { name: /Camera 90/ })).toHaveLength(2));
    // Camera 90 of the own site, and 900 of the other one, which is a member; 901 is none.
    expect(dialog.getByRole('checkbox', { name: /Camera 90$/ })).toBeEnabled();
    expect(dialog.getByRole('checkbox', { name: /Camera 900$/ })).toBeDisabled();
    expect(dialog.getByRole('checkbox', { name: /Camera 900$/ })).toBeChecked();
  } finally {
    FLEET.pop();
  }
});

// E1590 (review of 2026-12-29): "Clear selection" also took out the cameras of a site one may only look at. Their boxes
// are off, so they could not be put back, and the server refused the whole save.
it('"Clear selection" keeps the cameras of a site the account may only look at, and says so', async () => {
  useAuthStore.setState({ user: { ...useAuthStore.getState().user!, role: 'site_admin', site_access: { s1: 'write', s2: 'read' } } as unknown as User });
  act(() => useSiteStore.setState({ selectedSiteId: null }));
  const { user, dialog } = await openEdit();
  await dialog.findByRole('checkbox', { name: /Camera 900$/ });
  await user.click(dialog.getByRole('button', { name: 'Clear selection' }));
  expect(dialog.getByText('1 selected')).toBeInTheDocument();
  expect(dialog.getByRole('checkbox', { name: /Camera 900$/ })).toBeChecked();
  // Nothing is left that it could clear, and the dialog says why one stays.
  expect(dialog.getByText('Cameras of a site that you can only view stay in the group.')).toBeInTheDocument();
  expect(dialog.queryByRole('button', { name: 'Clear selection' })).not.toBeInTheDocument();
  await user.click(dialog.getByRole('button', { name: 'Update' }));
  await waitFor(() => expect(writes).toHaveLength(1));
  expect((writes[0].body as { remove_camera_ids: string[] }).remove_camera_ids.sort()).toEqual(['c1', 'c120']);
});

it('"Clear selection" takes out every camera for an account that may change them all', async () => {
  const { user, dialog } = await openEdit();
  await dialog.findByRole('checkbox', box('Camera 2'));
  expect(dialog.queryByText(/that you can only view/)).not.toBeInTheDocument();
  await user.click(dialog.getByRole('button', { name: 'Clear selection' }));
  expect(dialog.getByText('0 selected')).toBeInTheDocument();
});
