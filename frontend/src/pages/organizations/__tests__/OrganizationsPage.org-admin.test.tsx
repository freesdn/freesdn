// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Creating and deleting an organization is a super admin's: the server refuses an organization admin, who now reaches
 * this page for their own organization. Deleting signs its members out, which the question did not say, and a switched
 * off organization was "Suspended" here and "Inactive" on its own page.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import OrganizationsPage from '../OrganizationsPage';

const org = (id: string, name: string, is_active = true) => ({
  id, name, slug: id, description: null, contact_email: null, is_active, user_count: 2, site_count: 1,
  created_at: '2026-11-01T00:00:00Z',
});
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const items = [org('branch', 'Branch office'), org('old', 'Old office', false)];
    return { config, data: { items, total: items.length }, status: 200, statusText: 'OK', headers: {} };
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

function open(isSuperuser: boolean) {
  useAuthStore.setState({
    user: { id: 'u1', role: isSuperuser ? 'super_admin' : 'org_admin', is_superuser: isSuperuser, is_org_admin: true } as never,
  });
  return renderWithProviders(<OrganizationsPage />);
}

describe('organizations page', () => {
  it('offers an organization admin no way to add or delete one', async () => {
    const user = userEvent.setup();
    open(false);
    await screen.findByText('Branch office');
    expect(screen.queryByRole('button', { name: /Add organization/i })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Actions for Branch office' }));
    const menu = await screen.findByRole('menu');
    expect(within(menu).getByRole('menuitem', { name: /Edit organization/i })).toBeInTheDocument();
    expect(within(menu).queryByRole('menuitem', { name: /Delete/ })).toBeNull();
    await user.keyboard('{Escape}');
    await user.click(screen.getByRole('checkbox', { name: 'Select all rows' }));
    const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
    expect(within(bar).queryByRole('button', { name: 'Delete' })).toBeNull();
  });

  it('a super admin can do both, and the question says what happens to the members', async () => {
    const user = userEvent.setup();
    open(true);
    await screen.findByText('Branch office');
    expect(screen.getByRole('button', { name: /Add organization/i })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Actions for Branch office' }));
    await user.click(await screen.findByRole('menuitem', { name: /Delete/ }));
    expect(await screen.findByRole('alertdialog')).toHaveTextContent(/members are signed out and cannot sign in/);
  });

  it('calls a switched off organization what its own page calls it', async () => {
    open(true);
    const row = (await screen.findByText('Old office')).closest('tr') as HTMLElement;
    expect(within(row).getByText('Inactive')).toBeInTheDocument();
  });
});
