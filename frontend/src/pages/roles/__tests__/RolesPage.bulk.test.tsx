// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Deleting several roles said "1 failed" without the role or the reason, every row's checkbox was "Select row", and the
 * window with a role's permissions told a screen reader the names of all permissions but not which ones the role has.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import RolesPage from '../RolesPage';

const role = (id: string, name: string) => ({
  id, organization_id: 'o-1', name, slug: id, description: `${name} text`, permissions: ['user:read'], level: 30,
  is_system: false, is_default: false, user_count: 0,
});
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;

beforeEach(() => {
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const reply = (status: number, data: unknown): AxiosResponse => ({ config, data, status, statusText: '', headers: {} });
    if (config.method === 'delete') {
      if (config.url?.endsWith('/night')) {
        throw new AxiosError('404', 'ERR_BAD_REQUEST', config, null, reply(404, { detail: "Role 'night' not found" }));
      }
      return reply(204, '');
    }
    const items = [role('night', 'Night shift'), role('crew', 'Field crew')];
    return reply(200, { items, total: items.length });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

const open = () => renderWithProviders(<RolesPage />, { initialPath: '/roles', routePath: '/roles' });

it('says which role was not deleted, and why', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('checkbox', { name: 'Select Night shift' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select Field crew' }));
  const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
  await user.click(within(bar).getByRole('button', { name: 'Delete' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete' }));
  expect(await screen.findByText('1 of 2 failed')).toBeInTheDocument();
  expect(screen.getByText("Night shift: Role 'night' not found")).toBeInTheDocument();
});

it('does not call a changed role created when its window was closed before the answer came', async () => {
  const user = userEvent.setup();
  const answers = api.defaults.adapter as (config: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  let answer = () => {};
  const held = new Promise<void>((resolve) => { answer = resolve; });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (config.method !== 'get') await held;
    return answers(config);
  };
  open();
  await user.click(await screen.findByRole('button', { name: 'Actions for Field crew' }));
  await user.click(await screen.findByRole('menuitem', { name: /edit/i }));
  const form = await screen.findByRole('dialog');
  await user.click(within(form).getByRole('button', { name: 'Update role' }));
  await user.click(within(form).getByRole('button', { name: 'Cancel' }));
  answer();
  expect(await screen.findByText(/^Changes saved$| created$/)).toHaveTextContent('Changes saved');
});

it('says in words which permissions a role has', async () => {
  const user = userEvent.setup();
  open();
  await user.click(await screen.findByRole('button', { name: 'Actions for Night shift' }));
  await user.click(await screen.findByRole('menuitem', { name: 'View permissions' }));
  const view = await screen.findByRole('dialog', { name: 'Night shift' });
  expect(within(view).getAllByText('Granted')).toHaveLength(1);
  expect(within(view).getAllByText('Not granted').length).toBeGreaterThan(5);
});
