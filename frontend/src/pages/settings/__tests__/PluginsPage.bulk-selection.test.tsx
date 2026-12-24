// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A bulk action takes the ticked plugins that the search leaves showing. It took the hidden ones too: tick two,
 * search for one, press Disable, and both were off.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PluginsPage from '../PluginsPage';

const plugin = (id: string, name: string) => ({ plugin_id: id, name, version: '1.0.0', description: '', author: 'Example', is_active: true, status: 'active', manifest_cache: {} });
const oldAdapter = api.defaults.adapter;
let posted: string[];

beforeEach(() => {
  posted = [];
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'super_admin', is_active: true, is_superuser: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const url = String(config.url);
    if (config.method === 'post') posted.push(url);
    const data = config.method === 'get' && url === '/plugins' ? [plugin('one', 'First plugin'), plugin('two', 'Second plugin')] : [];
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('disables only the ticked plugin the search leaves showing', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PluginsPage />);
  await user.click(await screen.findByRole('checkbox', { name: /First plugin/ }));
  await user.click(screen.getByRole('checkbox', { name: /Second plugin/ }));
  await user.type(screen.getByPlaceholderText('Search plugins by name or description…'), 'Second');
  await waitFor(() => expect(screen.queryByRole('checkbox', { name: /First plugin/ })).toBeNull());
  await user.click(screen.getByRole('button', { name: /Disable/ }));
  await waitFor(() => expect(posted.filter((u) => u.endsWith('/disable'))).toHaveLength(1));
  expect(posted.some((u) => u.includes('/one/'))).toBe(false);
});
