// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Storage page reads its appliance again every 30 seconds. One failed read replaced the whole view with an error,
 * which closed the dialog that was open over it and lost what was typed there.
 */
import type { AxiosResponse } from 'axios';
import { AxiosError } from 'axios';
import { act, cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { demoStorageInventory } from '@/demo/fixtures';
import { useAuthStore, type User } from '@/stores/authStore';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';
import StoragePage from '../StoragePage';

vi.setConfig({ testTimeout: 40_000 });

const oldAdapter = api.defaults.adapter;
const oldAuth = useAuthStore.getState();
let down: string[];

beforeEach(() => {
  down = [];
  useAuthStore.setState({ user: { id: 'u', username: 'u', organization_id: 'o', permissions: ['storage.view', 'storage.write'] } as unknown as User, isAuthenticated: true });
  api.defaults.adapter = async (config) => {
    const reply = (data: unknown, status = 200) => ({ config, data, status, statusText: '', headers: {} } as AxiosResponse);
    const path = (config.url ?? '').split('?')[0]!;
    if (down.includes(path)) {
      throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply({ error: { code: 502, message: 'The appliance did not answer' } }, 502));
    }
    if (path === '/controllers/') return reply({ items: [{ id: 'nas', name: 'NAS', host: 'nas.example.test' }], total: 1 });
    if (path === '/controllers/nas/storage') return reply(structuredClone(demoStorageInventory));
    return reply([]);
  };
});
afterEach(() => { cleanup(); api.defaults.adapter = oldAdapter; useAuthStore.setState(oldAuth); });

it.each([
  ['the appliance', '/controllers/nas/storage'],
  ['the list of appliances', '/controllers/'],
])('a failed refresh of %s keeps the view and the open dialog, and says so', async (_what, path) => {
  const user = userEvent.setup();
  const queryClient = makeTestQueryClient();
  renderWithProviders(<StoragePage />, { queryClient });
  await user.click(await screen.findByRole('button', { name: 'New dataset' }));
  await user.type(within(await screen.findByRole('dialog')).getByLabelText('Dataset path'), 'media/photos');

  down = [path];
  await act(async () => { await queryClient.refetchQueries(); });
  expect(within(screen.getByRole('dialog')).getByLabelText('Dataset path')).toHaveValue('media/photos');
  expect(await screen.findByText(/Could not refresh/)).toBeInTheDocument();
});

it('a first read that fails still says why', async () => {
  down = ['/controllers/nas/storage'];
  renderWithProviders(<StoragePage />, { queryClient: makeTestQueryClient() });
  expect(await screen.findByText(/The appliance did not answer/)).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: 'New dataset' })).not.toBeInTheDocument();
});
