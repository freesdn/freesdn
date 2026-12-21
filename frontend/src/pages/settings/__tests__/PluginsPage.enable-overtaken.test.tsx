// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An enable that a disable, upgrade or uninstall overtook answers 200 with is_active false: the state that won
 * (main agent, 2026-12-18). The row only re-read the list, so it stayed off as if Enable had done nothing. It now
 * says the plugin was turned off again by another request, as a neutral note, not an error.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PluginsPage from '../PluginsPage';

const NOTE = 'Turned off again by another request while it started. Enable it again if you still want it on.';
const PLUGIN = { plugin_id: 'example-plugin', name: 'Example plugin', version: '1.0.0', description: 'An example', author: 'Example', is_active: false, status: 'disabled', manifest_cache: {} };
const oldAdapter = api.defaults.adapter;
let enableAnswer = { ...PLUGIN };

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'super_admin', is_active: true, is_superuser: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = [];
    const url = String(config.url);
    if (config.method === 'get' && url === '/plugins') data = [PLUGIN];
    if (config.method === 'post' && url.endsWith('/plugins/example-plugin/enable')) data = enableAnswer;
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

async function enable() {
  const user = userEvent.setup();
  renderWithProviders(<PluginsPage />);
  await user.click(await screen.findByRole('button', { name: /Example plugin · disabled/ }));
  await user.click(await screen.findByRole('button', { name: 'Enable' }));
}

it('says so when another request turned the plugin off again while it started', async () => {
  enableAnswer = { ...PLUGIN, is_active: false, status: 'disabled', manifest_cache: {} };
  await enable();
  expect(await screen.findByText(NOTE)).toBeInTheDocument();
});

it('says nothing when the enable took', async () => {
  enableAnswer = { ...PLUGIN, is_active: true, status: 'active' };
  await enable();
  await new Promise((r) => setTimeout(r, 300));
  expect(screen.queryByText(NOTE)).toBeNull();
});
