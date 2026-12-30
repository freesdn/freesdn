// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The users list as a list: every row's checkbox was "Select row", a bulk delete that failed said "Failed: 1" without
 * the name or the server's reason, a search said "No results" while the accounts were still being read, and Export saved
 * a file without rows.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { UsersPage } from '../UsersPage';

const download = vi.hoisted(() => vi.fn());
vi.mock('@/lib/csv', async () => ({ ...(await vi.importActual<object>('@/lib/csv')), downloadCsv: download }));

const ORG = '11111111-1111-4111-8111-111111111111';
const account = (id: string, name: string, over: Record<string, unknown> = {}) => ({
  id, email: `${id}@example.invalid`, username: id, full_name: name, role: 'operator', organization_id: ORG,
  is_active: true, is_verified: true, mfa_enabled: false, last_login: null, language: 'en',
  created_at: '2026-11-01T00:00:00Z', updated_at: null, ...over,
});

let users: ReturnType<typeof account>[];
let read: Promise<void> | null;
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;

beforeEach(() => {
  users = [account('ana', 'Ana Ruiz'), account('ben', '')];
  read = null;
  download.mockClear();
  useAuthStore.setState({
    user: { id: 'me', role: 'org_admin', organization_id: ORG, is_superuser: false, is_org_admin: true, permissions: ['*'] } as unknown as User,
  });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (status: number, data: unknown): AxiosResponse => ({ config, data, status, statusText: '', headers: {} });
    if (config.method && config.method !== 'get') {
      if (path === '/users/ben') {
        throw new AxiosError('409', 'ERR_BAD_REQUEST', config, null, reply(409, { detail: 'Ben still owns a schedule' }));
      }
      return reply(200, {});
    }
    if (path === '/users') {
      await read;
      return reply(200, { items: users, total: users.length, page: 1, per_page: 200, pages: 1 });
    }
    return reply(200, { items: [], total: 0 });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

it('names whom a checkbox chooses, by the username where there is no name', async () => {
  renderWithProviders(<UsersPage />);
  expect(await screen.findByRole('checkbox', { name: 'Select Ana Ruiz' })).toBeInTheDocument();
  expect(screen.getByRole('checkbox', { name: 'Select ben' })).toBeInTheDocument();
});

it.each([['Delete'], ['Disable']])('%s for several says who was refused, and why', async (action) => {
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  await screen.findByText('Ana Ruiz');
  await user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
  const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
  await user.click(within(bar).getByRole('button', { name: action }));
  if (action === 'Delete') {
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete 2 users' }));
  }
  expect(await screen.findByText('1 of 2 failed')).toBeInTheDocument();
  expect(screen.getByText('ben: Ben still owns a schedule')).toBeInTheDocument();
});

it('claims no result and exports nothing while the accounts are read', async () => {
  let answer = () => {};
  read = new Promise((resolve) => { answer = resolve; });
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  await fillIn(user, screen.getByRole('textbox', { name: /Search/ }), 'ana');
  expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled();
  await new Promise((resolve) => setTimeout(resolve, 700));
  expect(screen.queryByText('No results')).toBeNull();
  answer();
  await waitFor(() => expect(screen.getByRole('button', { name: 'Export' })).toBeEnabled());
});

it('names the roles "admin" and "guest", offers them in the filter, and counts an admin as an administrator', async () => {
  users = [account('ana', 'Ana Ruiz', { role: 'admin' }), account('ben', 'Ben Ode', { role: 'guest' }), account('cai', 'Cai Lin')];
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  expect(within((await screen.findByText('Ana Ruiz')).closest('tr')!).getByText('Admin')).toBeInTheDocument();
  expect(within(screen.getByText('Ben Ode').closest('tr')!).getByText('Guest')).toBeInTheDocument();
  expect(screen.getByText('Administrators').closest('[data-slot="card"], .rounded-lg, .rounded-xl')).toHaveTextContent(/^1/);
  await user.click(screen.getByRole('combobox', { name: 'Role' }));
  await user.click(await screen.findByRole('option', { name: 'Guest' }));
  await waitFor(() => expect(screen.queryByText('Ana Ruiz')).toBeNull());
  expect(screen.getByText('Ben Ode')).toBeInTheDocument();
});

it('an account with the role "guest" can still have its name changed', async () => {
  users = [account('gus', 'Gus', { role: 'guest' })];
  const user = userEvent.setup();
  renderWithProviders(<UsersPage />);
  await user.click(await screen.findByRole('button', { name: 'Actions for gus' }));
  await user.click(await screen.findByRole('menuitem', { name: 'Edit user' }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByRole('combobox', { name: 'Role' })).toHaveTextContent('Guest');
  const name = within(dialog).getByRole('textbox', { name: 'Full name' });
  await user.clear(name);
  await fillIn(user, name, 'Gus Berg');
  await user.click(within(dialog).getByRole('button', { name: 'Save' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
});
