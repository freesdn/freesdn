// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The users page: an edit sends only what changed (role and is_active in the body end the user's sessions, even with
 * their old values), your own account cannot be disabled or deleted (the server refuses both), every account is read
 * and not only the first 100, and adding a user says what the server requires.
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
const account = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, email: `${id}@example.invalid`, username: id, full_name: name, role: 'operator', organization_id: ORG,
  is_active: true, is_verified: true, mfa_enabled: false, last_login: null, language: 'en',
  created_at: '2026-11-01T00:00:00Z', updated_at: null, ...over,
});

let USERS: ReturnType<typeof account>[];
let writes: { method: string; path: string; body?: unknown }[];
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;

const signIn = (id: string, role: string) =>
  useAuthStore.setState({
    user: { id, role, organization_id: ORG, is_superuser: role === 'super_admin', is_org_admin: true, permissions: ['*'] } as unknown as User,
  });

beforeEach(() => {
  USERS = [account('me', 'My Self', { role: 'org_admin' }), account('ana', 'Ana Ruiz'), account('ben', 'Ben Ode')];
  writes = [];
  signIn('me', 'org_admin');
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const method = config.method ?? 'get';
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: '', headers: {} });
    if (method !== 'get') {
      writes.push({ method, path, ...(config.data ? { body: JSON.parse(String(config.data)) } : {}) });
      return reply({});
    }
    if (path === '/users') {
      const { page = 1, per_page = 20 } = config.params ?? {};
      if (per_page > 200) throw new Error('422: per_page is at most 200');
      const items = USERS.slice((page - 1) * per_page, page * per_page);
      return reply({ items, total: USERS.length, page, per_page, pages: Math.ceil(USERS.length / per_page) });
    }
    if (path === '/organizations') return reply({ items: [{ id: ORG, name: 'Acme' }, { id: 'closed', name: 'Closed', is_active: false }], total: 2 });
    return reply({ items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

async function menuOf(user: ReturnType<typeof userEvent.setup>, username: string) {
  await user.click(await screen.findByRole('button', { name: `Actions for ${username}` }));
  return screen.findByRole('menu');
}
async function editFormOf(user: ReturnType<typeof userEvent.setup>, username: string) {
  await user.click(within(await menuOf(user, username)).getByRole('menuitem', { name: 'Edit user' }));
  return screen.findByRole('dialog');
}
const replaceText = async (user: ReturnType<typeof userEvent.setup>, field: HTMLElement, text: string) => {
  await user.clear(field);
  await fillIn(user, field, text);
};

describe('edit user', () => {
  it('sends only the name when only the name changed', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const dialog = await editFormOf(user, 'ana');
    await replaceText(user, within(dialog).getByLabelText('Full name'), 'Ana Ruiz Soto');
    await user.click(within(dialog).getByRole('button', { name: /^Save/ }));
    await waitFor(() => expect(writes).toEqual([{ method: 'patch', path: '/users/ana', body: { full_name: 'Ana Ruiz Soto' } }]));
  });

  it('takes an address and a name that the account has already, and holds only new ones to the rules', async () => {
    USERS.push(account('jo', 'Jo Lane', { email: 'jo@corp' }));
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const dialog = await editFormOf(user, 'jo');
    const save = () => user.click(within(dialog).getByRole('button', { name: /^Save/ }));
    await replaceText(user, within(dialog).getByLabelText('Full name'), 'Jo Lane-Diaz');
    await replaceText(user, within(dialog).getByLabelText('Email'), 'jo@other');
    await replaceText(user, within(dialog).getByLabelText('Username'), 'al');
    await save();
    await waitFor(() => expect(within(dialog).getByLabelText('Email')).toHaveAttribute('aria-invalid', 'true'));
    expect(within(dialog).getByLabelText('Username')).toHaveAttribute('aria-invalid', 'true');
    expect(writes).toEqual([]);

    await replaceText(user, within(dialog).getByLabelText('Email'), 'jo@corp');
    await replaceText(user, within(dialog).getByLabelText('Username'), 'jo');
    await save();
    await waitFor(() => expect(writes).toEqual([{ method: 'patch', path: '/users/jo', body: { full_name: 'Jo Lane-Diaz' } }]));
  });

  it('sends nothing when nothing changed', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const dialog = await editFormOf(user, 'ana');
    await user.click(within(dialog).getByRole('button', { name: /^Save/ }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(await screen.findByText('Nothing was changed')).toBeInTheDocument();
    expect(writes).toEqual([]);
  });
});

describe('an account without an organization', () => {
  beforeEach(() => USERS.push(account('eve', 'Eve New', { organization_id: null, role: 'viewer' }), account('root', 'Root', { organization_id: null, role: 'super_admin' })));

  it('is marked, and a super admin gives it one that is not switched off', async () => {
    signIn('me', 'super_admin');
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    // A super admin works for all organizations: not marked.
    expect(await screen.findAllByText('No organization, sees nothing')).toHaveLength(1);
    const dialog = await editFormOf(user, 'eve');
    expect(within(dialog).getByText(/belongs to no organization yet/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('combobox', { name: 'Organization' }));
    const acme = await screen.findByRole('option', { name: 'Acme' });
    expect(screen.queryByRole('option', { name: 'Closed' })).toBeNull();
    await user.click(acme);
    await user.click(within(dialog).getByRole('button', { name: /^Save/ }));
    await waitFor(() => expect(writes).toEqual([{ method: 'patch', path: '/users/eve', body: { organization_id: ORG } }]));
  });

  it('has the choice only while it has none, and only for a super admin', async () => {
    signIn('me', 'super_admin');
    const user = userEvent.setup();
    const { unmount } = renderWithProviders(<UsersPage />);
    expect(within(await editFormOf(user, 'ana')).queryByRole('combobox', { name: 'Organization' })).toBeNull();
    unmount();
    signIn('me', 'org_admin');
    renderWithProviders(<UsersPage />);
    expect(within(await editFormOf(user, 'eve')).queryByRole('combobox', { name: 'Organization' })).toBeNull();
  });
});

describe('your own account', () => {
  it('cannot be disabled or deleted from its row, and says why', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const own = await menuOf(user, 'me');
    expect(within(own).getByRole('menuitem', { name: /Disable account/ })).toHaveAttribute('aria-disabled', 'true');
    expect(within(own).getByRole('menuitem', { name: /Delete user/ })).toHaveAttribute('aria-disabled', 'true');
    expect(within(own).getByText('You cannot disable or delete your own account.')).toBeInTheDocument();
    await user.keyboard('{Escape}');
    const other = await menuOf(user, 'ana');
    expect(within(other).getByRole('menuitem', { name: /Disable account/ })).not.toHaveAttribute('aria-disabled');
  });

  it('is left out of a bulk disable and a bulk delete', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    await screen.findByText('Ana Ruiz');
    const tickAll = async () => user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
    const bar = () => screen.getByText(/^3 selected$/).closest('.fixed') as HTMLElement;
    await tickAll();
    await user.click(within(bar()).getByRole('button', { name: 'Disable' }));
    await waitFor(() => expect(writes.map((w) => w.path)).toEqual(['/users/ana', '/users/ben']));

    writes = [];
    await tickAll();
    await user.click(within(bar()).getByRole('button', { name: 'Delete' }));
    const ask = await screen.findByRole('alertdialog');
    expect(within(ask).getByRole('heading', { name: 'Delete 2 users?' })).toBeInTheDocument();
    await user.click(within(ask).getByRole('button', { name: 'Delete 2 users' }));
    await waitFor(() => expect(writes.map((w) => `${w.method} ${w.path}`)).toEqual(['delete /users/ana', 'delete /users/ben']));
  });
});

it('reads every account, past the first page', async () => {
  USERS = Array.from({ length: 234 }, (_, i) => account(`u${i}`, `User ${i}`));
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  expect(await screen.findByText(/of 234 users/)).toBeInTheDocument();
  await fillIn(user, screen.getByPlaceholderText(/Search users/), 'u233');
  expect(await screen.findByText('User 233')).toBeInTheDocument();
});

describe('add user', () => {
  const open = async (user: ReturnType<typeof userEvent.setup>) => {
    renderWithProviders(<UsersPage />);
    await screen.findByText('Ana Ruiz');
    await user.click(screen.getByRole('button', { name: 'Add user' }));
    return screen.findByRole('dialog');
  };
  const fill = async (user: ReturnType<typeof userEvent.setup>, dialog: HTMLElement, username: string) => {
    await fillIn(user, within(dialog).getByLabelText('Email'), 'new@example.invalid');
    await fillIn(user, within(dialog).getByLabelText('Username'), username);
    await fillIn(user, within(dialog).getByLabelText('Password'), 'Example-pass-1');
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }));
  };

  it('promises no email, and asks a super admin for the organization the server requires', async () => {
    signIn('root', 'super_admin');
    const user = userEvent.setup();
    const dialog = await open(user);
    expect(dialog).not.toHaveTextContent(/receive an email/);
    await fill(user, dialog, 'new-user');
    expect(await within(dialog).findByText('Choose an organization', { selector: 'p' })).toBeInTheDocument();
    expect(writes).toEqual([]);
  });

  it('says a username of two letters is too short, not missing', async () => {
    const user = userEvent.setup();
    const dialog = await open(user);
    await fill(user, dialog, 'ab');
    expect(await within(dialog).findByText('Username must be at least 3 characters')).toBeInTheDocument();
    expect(writes).toEqual([]);
  });
});

/** The server refuses every change to an account whose role is not below the caller's, but a super admin's (S2). */
describe('an account whose role is not below your own', () => {
  const REASON = 'You can change only accounts whose role is below yours.';
  beforeEach(() => USERS.push(account('pia', 'Pia Peer', { role: 'org_admin' }), account('root', 'Root', { role: 'super_admin' })));

  it('cannot be edited, disabled or deleted from its row, and says why', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const menu = await menuOf(user, 'pia');
    for (const name of ['Edit user', 'Disable account', 'Delete user']) {
      expect(within(menu).getByRole('menuitem', { name })).toHaveAttribute('aria-disabled', 'true');
    }
    expect(within(menu).getByRole('menuitem', { name: 'Manage site access' })).not.toHaveAttribute('aria-disabled');
    expect(within(menu).getByText(REASON)).toBeInTheDocument();
    await user.keyboard('{Escape}');
    const below = await menuOf(user, 'ana');
    expect(within(below).getByRole('menuitem', { name: 'Edit user' })).not.toHaveAttribute('aria-disabled');
    expect(within(below).queryByText(REASON)).toBeNull();
  });

  it('is left out of a bulk disable, and the page says so', async () => {
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    await screen.findByText('Ana Ruiz');
    await user.click(screen.getAllByRole('checkbox')[0]);
    await user.click(screen.getByRole('button', { name: 'Disable' }));
    await waitFor(() => expect(writes.map((w) => w.path).sort()).toEqual(['/users/ana', '/users/ben']));
    expect(await screen.findByText(REASON)).toBeInTheDocument();
  });

  it('can be changed by a super admin, but for its role', async () => {
    signIn('me', 'super_admin');
    USERS[0].role = 'super_admin';
    const user = userEvent.setup();
    renderWithProviders(<UsersPage />);
    const dialog = await editFormOf(user, 'root');
    expect(within(dialog).getByLabelText('Full name')).toBeEnabled();
    expect(within(dialog).getByRole('combobox', { name: 'Role' })).toBeDisabled();
    expect(within(dialog).getByText('You can change only a role that is below your own.')).toBeInTheDocument();
  });
});

it('the role of your own account cannot be chosen: the server never changes it', async () => {
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  const own = await editFormOf(user, 'me');
  expect(within(own).getByRole('combobox', { name: 'Role' })).toBeDisabled();
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(within(await editFormOf(user, 'ana')).getByRole('combobox', { name: 'Role' })).toBeEnabled();
});

/** An account made on this page is never "verified" and signs in all the same; one that waits is switched off. */
it('finds the accounts that wait for an administrator, and calls no active one pending', async () => {
  USERS.push(
    account('new', 'Newly Made', { is_verified: false }),
    account('back', 'Back Again', { is_active: false }),
    account('gone', 'Gone Away', { is_active: false, last_login: '2026-12-01T00:00:00Z' }),
  );
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  const rowOf = async (name: string) => (await screen.findByText(name)).closest('tr') as HTMLElement;
  expect(within(await rowOf('Newly Made')).getByText('Active')).toBeInTheDocument();
  expect(within(await rowOf('Back Again')).getByText('Inactive, never signed in')).toBeInTheDocument();
  expect(within(await rowOf('Gone Away')).getByText('Inactive')).toBeInTheDocument();

  await user.click(screen.getByRole('combobox', { name: 'Status' }));
  await user.click(await screen.findByRole('option', { name: 'Inactive, never signed in' }));
  await waitFor(() => expect(screen.queryByText('Newly Made')).toBeNull());
  expect(screen.getByText('Back Again')).toBeInTheDocument();
  expect(screen.queryByText('Gone Away')).toBeNull();
});
