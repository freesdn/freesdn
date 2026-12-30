// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Deleting several organizations answered "1 / 2" under "Error": the server's reason (one holds the last super admin)
 * was dropped. Every row's checkbox was "Select row", and Export did nothing when the filters showed nothing.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import OrganizationsPage from '../OrganizationsPage';

const org = (id: string, name: string) => ({
  id, name, slug: id, description: null, contact_email: null, is_active: true, user_count: 2, site_count: 1,
  created_at: '2026-11-01T00:00:00Z',
});
const REASON = 'Cannot delete the organization that holds the last active super admin account.';
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;

beforeEach(() => {
  useAuthStore.setState({ user: { id: 'u1', role: 'super_admin', is_superuser: true, is_org_admin: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const reply = (status: number, data: unknown): AxiosResponse => ({ config, data, status, statusText: '', headers: {} });
    if (config.method === 'delete') {
      if (config.url?.endsWith('/home')) throw new AxiosError('409', 'ERR_BAD_REQUEST', config, null, reply(409, { detail: REASON }));
      return reply(204, '');
    }
    const items = [org('home', 'Home office'), org('branch', 'Branch office')];
    return reply(200, { items, total: items.length });
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

it('says which organization was not deleted, and why', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OrganizationsPage />);
  await user.click(await screen.findByRole('checkbox', { name: 'Select Home office' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select Branch office' }));
  const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
  await user.click(within(bar).getByRole('button', { name: 'Delete' }));
  await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Delete organizations' }));
  expect(await screen.findByText('1 of 2 failed')).toBeInTheDocument();
  expect(screen.getByText(`Home office: ${REASON}`)).toBeInTheDocument();
});

it('has no export of a list without rows', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OrganizationsPage />);
  await screen.findByText('Home office');
  expect(screen.getByRole('button', { name: 'Export' })).toBeEnabled();
  await fillIn(user, screen.getByRole('textbox', { name: /Search/ }), 'nowhere');
  await waitFor(() => expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled());
});
