// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The list of credentials: Export saved every credential whatever the filters showed, a delete of several asked for
 * `"2 credentials"` without a name and answered "Delete: 1 / 2" without the server's reason, and every row's checkbox
 * was "Select row".
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import CredentialsPage from '../CredentialsPage';

const download = vi.hoisted(() => vi.fn());
vi.mock('@/lib/csv', async () => ({ ...(await vi.importActual<object>('@/lib/csv')), downloadCsv: download }));

const credential = (id: string, name: string) => ({
  id, name, credential_type: 'username_password', description: null, username: 'admin',
  created_at: '2026-08-01T00:00:00Z', updated_at: '2026-08-01T00:00:00Z',
});
const oldAdapter = api.defaults.adapter;
const oldUser = useAuthStore.getState().user;
let deleted: string[];

beforeEach(() => {
  deleted = [];
  download.mockClear();
  useAuthStore.setState({ user: { id: 'u1', role: 'super_admin', is_superuser: true, is_org_admin: true, permissions: ['*'] } as unknown as User });
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (status: number, data: unknown): AxiosResponse => ({ config, data, status, statusText: '', headers: {} });
    if (config.method === 'delete') {
      deleted.push(path);
      if (path.endsWith('/edge')) {
        throw new AxiosError('403', 'ERR_BAD_REQUEST', config, null, reply(403, { detail: 'Write permission required for this site' }));
      }
      return reply(200, {});
    }
    return reply(200, [credential('core', 'Core switch'), credential('edge', 'Edge router')]);
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  useAuthStore.setState({ user: oldUser });
});

it('exports what the filters show, and nothing when they show nothing', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CredentialsPage />);
  await screen.findByText('Core switch');
  const search = screen.getByRole('textbox', { name: /Search/ });
  await fillIn(user, search, 'edge');
  await waitFor(() => expect(screen.queryByText('Core switch')).toBeNull());
  await user.click(screen.getByRole('button', { name: 'Export' }));
  const csv = download.mock.calls[0][1] as string;
  expect(csv).toContain('Edge router');
  expect(csv).not.toContain('Core switch');
  await fillIn(user, search, ' nowhere');
  await waitFor(() => expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled());
});

it('names what a delete of several takes away, and what was refused and why', async () => {
  const user = userEvent.setup();
  renderWithProviders(<CredentialsPage />);
  await user.click(await screen.findByRole('checkbox', { name: 'Select Core switch' }));
  await user.click(screen.getByRole('checkbox', { name: 'Select Edge router' }));
  const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
  await user.click(within(bar).getByRole('button', { name: 'Delete' }));
  const ask = await screen.findByRole('alertdialog', { name: 'Delete the selected credentials?' });
  expect(within(ask).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['Core switch', 'Edge router']);
  await user.click(within(ask).getByRole('button', { name: 'Delete' }));
  expect(await screen.findByText('1 of 2 failed')).toBeInTheDocument();
  expect(screen.getByText('Edge router: Write permission required for this site')).toBeInTheDocument();
  expect(deleted).toHaveLength(2);
});
