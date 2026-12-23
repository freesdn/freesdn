// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Which roles a caller may give (owner, 2026-12-21: site admin is offered too, and nobody assigns a role above their
 * own). Every caller is offered the roles strictly below theirs, as the server enforces. The one exception is that
 * Edit shows the account's current role, so that saving another field never changes it: that role is offered for that
 * account only, and a role nobody changed is not sent.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { UsersPage } from '../UsersPage';

const ORG = '11111111-1111-4111-8111-111111111111';
const account = (id: string, role: string) => ({
  id, email: `${id}@example.invalid`, username: id, full_name: `Person ${id}`, role, organization_id: ORG,
  is_active: true, is_verified: true, mfa_enabled: false, last_login: null, language: 'en',
  created_at: '2026-11-01T00:00:00Z', updated_at: null,
});
const USERS = [
  account('root', 'super_admin'), account('olga', 'org_admin'), account('sam', 'site_admin'),
  account('oli', 'operator'), account('vera', 'viewer'),
];
const LABEL: Record<string, string> = {
  super_admin: 'Super admin', org_admin: 'Org admin', site_admin: 'Site admin', operator: 'Operator', viewer: 'Viewer',
};

let patches: { path: string; body: unknown }[];
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;

const signIn = (role: string) =>
  useAuthStore.setState({
    user: {
      id: 'me', role, organization_id: ORG, is_superuser: role === 'super_admin',
      is_org_admin: role === 'super_admin' || role === 'org_admin', permissions: [],
    } as unknown as User,
  });

beforeEach(() => {
  patches = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: '', headers: {} });
    if (config.method === 'patch') {
      patches.push({ path, body: JSON.parse(String(config.data)) });
      return reply({});
    }
    if (path === '/users') return reply({ items: USERS, total: USERS.length, page: 1, per_page: 200, pages: 1 });
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

type U = ReturnType<typeof userEvent.setup>;
const openEdit = async (user: U, username: string) => {
  await user.click(await screen.findByRole('button', { name: `Actions for ${username}` }));
  await user.click(await screen.findByRole('menuitem', { name: 'Edit user' }));
  return screen.findByRole('dialog');
};
const closeDialog = async (user: U, dialog: HTMLElement) => {
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
};
/** The names the open form's role field offers, without the explanation after the dash; the list is closed again. */
const offered = async (user: U, dialog: HTMLElement) => {
  await user.click(within(dialog).getByRole('combobox', { name: 'Role' }));
  const names = (await screen.findAllByRole('option')).map((o) => (o.textContent ?? '').split(' - ')[0]);
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('option')).toBeNull());
  return names;
};
const choose = async (user: U, dialog: HTMLElement, name: string) => {
  await user.click(within(dialog).getByRole('combobox', { name: 'Role' }));
  await user.click(await screen.findByRole('option', { name }));
};

const MAY_GIVE: Record<string, string[]> = {
  super_admin: ['org_admin', 'site_admin', 'operator', 'viewer'],
  org_admin: ['site_admin', 'operator', 'viewer'],
  site_admin: ['operator', 'viewer'],
  operator: ['viewer'],
  viewer: [],
};
const LEVEL = ['viewer', 'operator', 'site_admin', 'org_admin', 'super_admin'];

describe('nobody can assign a role above their own', () => {
  it.each(Object.keys(MAY_GIVE))('%s is offered only lower roles in Add', async (caller) => {
    signIn(caller);
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    await screen.findByText('Person oli');
    const add = screen.queryByRole('button', { name: 'Add user' });
    if (MAY_GIVE[caller].length === 0) {
      expect(add).toBeNull();
      return;
    }
    await user.click(add as HTMLElement);
    const dialog = await screen.findByRole('dialog');
    // The lowest role is the one a new account starts with.
    expect(within(dialog).getByRole('combobox', { name: 'Role' })).toHaveTextContent('Viewer');
    expect(await offered(user, dialog)).toEqual(MAY_GIVE[caller].map((r) => LABEL[r]));
  });

  it.each(Object.keys(MAY_GIVE))('%s is offered only lower roles in Edit, plus the role the account has', async (caller) => {
    signIn(caller);
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    // An account at the caller's own level, then a viewer: the first one's role must not follow to the second.
    const peer = USERS.find((u) => u.role === caller)!;
    let dialog = await openEdit(user, peer.username);
    expect(await offered(user, dialog)).toEqual([caller, ...MAY_GIVE[caller]].map((r) => LABEL[r]));
    await closeDialog(user, dialog);
    dialog = await openEdit(user, 'vera');
    const forViewer = await offered(user, dialog);
    expect(forViewer).toEqual((MAY_GIVE[caller].length ? MAY_GIVE[caller] : ['viewer']).map((r) => LABEL[r]));
    const above = LEVEL.slice(LEVEL.indexOf(caller)).filter((r) => r !== 'viewer').map((r) => LABEL[r]);
    expect(forViewer.filter((name) => above.includes(name))).toEqual([]);
  }, 15_000);

  it('a role that was not changed is not sent, also when it was changed and put back', async () => {
    signIn('org_admin');
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const dialog = await openEdit(user, 'olga');
    await choose(user, dialog, 'Operator');
    await choose(user, dialog, 'Org admin');
    const name = within(dialog).getByLabelText('Full name');
    await user.clear(name);
    await fillIn(user, name, 'Olga R');
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(patches).toEqual([{ path: '/users/olga', body: { full_name: 'Olga R' } }]));
  });
});

describe('site admin', () => {
  it('can be given back to an account that was moved to another role', async () => {
    signIn('org_admin');
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const dialog = await openEdit(user, 'oli');
    const reach = 'Manages devices and controllers of the sites granted to them, or of every site if none is granted.';
    expect(within(dialog).queryByText(reach)).toBeNull();
    await choose(user, dialog, 'Site admin');
    expect(within(dialog).getByText(reach)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(patches).toEqual([{ path: '/users/oli', body: { role: 'site_admin' } }]));
  });

  it('can be filtered for', async () => {
    signIn('org_admin');
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    await screen.findByText('Person oli');
    await user.click(screen.getByRole('combobox', { name: 'Role' }));
    await user.click(await screen.findByRole('option', { name: 'Site admin' }));
    await waitFor(() => expect(screen.queryByText('Person oli')).toBeNull());
    expect(screen.getByText('Person sam')).toBeInTheDocument();
  });
});
