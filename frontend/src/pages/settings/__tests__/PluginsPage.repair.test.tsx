// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the row of a plugin offers beside a newer version in the catalogue. A disabled one can be updated and stays off
 * (E1247); one a failed update left in "error" had none, and updating it again is the way out (E904). The list
 * is read again after a failure too: the update may be in place and only the start have failed (E901).
 */
import { AxiosError, type AxiosResponse } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import PluginsPage from '../PluginsPage';

const oldAdapter = api.defaults.adapter;
let row = { status: 'installed', version: '1.0.0', is_active: true };
let lists = 0;
let upgrades: string[] = [];

beforeEach(() => {
  lists = 0; upgrades = [];
  useAuthStore.setState({ user: { ...makeUser({ role: 'super_admin' }), is_superuser: true } as never });
  api.defaults.adapter = async (config) => {
    const url = config.url ?? '';
    const reply = (data: unknown, status = 200) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if (url.endsWith('/upgrade')) {
      upgrades.push(url);
      throw new AxiosError('x', '500', config, {}, reply({ detail: "Plugin 'p' is updated to 1.0.1, but it did not start. The server log gives the reason." }, 500));
    }
    if (url === '/plugins') { lists += 1; return reply([{ id: '1', plugin_id: 'p', name: 'Port Hygiene', manifest_cache: {}, ...row }]); }
    if (url.startsWith('/marketplace/plugins')) return reply({ plugins: [{ plugin_id: 'p', slug: 'port-hygiene', latest_version: '1.0.1' }] });
    return reply([]);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

async function open(state: typeof row) {
  row = state;
  renderWithProviders(<PluginsPage />);
  const user = userEvent.setup();
  await user.click(await screen.findByText('Port Hygiene'));
  return user;
}

it('a disabled plugin can be updated, and the row says that it stays off', async () => {
  const user = await open({ status: 'disabled', version: '1.0.0', is_active: false });
  expect(await screen.findByText('The plugin stays off after the update.')).toBeInTheDocument();
  await user.click(screen.getByRole('button', { name: /^Update/ }));
  await waitFor(() => expect(upgrades).toEqual(['/marketplace/plugins/port-hygiene/upgrade']));
});

it('one in error is installed again, also from the version it has, and the list is read again after a failure', async () => {
  const user = await open({ status: 'error', version: '1.0.1', is_active: false });
  await user.click(await screen.findByRole('button', { name: 'Install v1.0.1 again' }));
  expect(await screen.findByText(/is updated to 1\.0\.1, but it did not start/)).toBeInTheDocument();
  expect(upgrades).toEqual(['/marketplace/plugins/port-hygiene/upgrade']);
  await waitFor(() => expect(lists).toBeGreaterThan(1));
});

it('one that runs the newest version offers nothing', async () => {
  await open({ status: 'installed', version: '1.0.1', is_active: true });
  expect(await screen.findByRole('button', { name: 'Disable' })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /^(Update|Install v)/ })).not.toBeInTheDocument();
});
