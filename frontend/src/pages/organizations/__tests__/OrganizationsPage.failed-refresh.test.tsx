// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The page reads its list again after every change. When that read failed, the list was emptied and an error took the
 * whole page. The list stays now, with a note; only a first read that failed shows the error.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import OrganizationsPage from '../OrganizationsPage';

const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let down = false;
beforeEach(() => {
  down = false;
  useAuthStore.setState({ user: { id: 'u1', role: 'super_admin', is_superuser: true, is_org_admin: true } as never });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    if (down) throw new Error('x');
    const items = [{ id: 'branch', name: 'Branch office', slug: 'branch', description: null, contact_email: null, is_active: true, user_count: 2, site_count: 1, created_at: '2026-11-01T00:00:00Z' }];
    return { config, data: { items, total: 1 }, status: 200, statusText: 'OK', headers: {} };
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; useAuthStore.setState({ user: oldUser }); });

it('keeps the list when a refresh fails, and says so', async () => {
  const user = userEvent.setup();
  renderWithProviders(<OrganizationsPage />);
  await screen.findByText('Branch office');
  down = true;
  await user.click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByText(/^Could not refresh\./)).toBeInTheDocument();
  expect(screen.getByText('Branch office')).toBeInTheDocument();
});

it('shows the error when there never was a list', async () => {
  down = true;
  renderWithProviders(<OrganizationsPage />);
  expect(await screen.findByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
  expect(screen.queryByText(/^Could not refresh\./)).toBeNull();
});
