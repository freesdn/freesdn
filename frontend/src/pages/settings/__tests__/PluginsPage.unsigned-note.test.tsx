// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An uploaded or downloaded plugin carries no publisher signature, and its install answers with that warning in
 * `note` (decided 2026-12-17, row 82). The install dialog showed a note only when a restart was needed and otherwise
 * closed at once, so the warning was never seen. It now stays open with the note.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PluginsPage from '../PluginsPage';

// Whole pages: a test takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const WARNING = 'Unsigned plugin: it was uploaded or downloaded directly, so no publisher signature vouches for its code.';
const oldAdapter = api.defaults.adapter;
let note: string | null = WARNING;

beforeEach(() => {
  note = WARNING;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'super_admin', is_active: true, is_superuser: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = [];
    if (config.method === 'post' && String(config.url).endsWith('/plugins/install-url')) {
      data = { plugin_id: 'example-plugin', version: '1.0.0', status: 'installed', restart_required: false, note };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

async function installFromUrl() {
  const user = userEvent.setup();
  renderWithProviders(<PluginsPage />);
  await user.click((await screen.findAllByRole('button', { name: 'Install plugin' }))[0]);
  const dialog = await screen.findByRole('dialog');
  await user.click(screen.getByRole('tab', { name: 'From URL' }));
  await user.type(screen.getByLabelText('https://example.com/plugin.zip'), 'https://example.com/plugin.zip');
  await user.click(screen.getByRole('checkbox'));
  await user.click(screen.getByRole('button', { name: 'Install' }));
  return { user, dialog };
}

it('keeps the dialog open with the unsigned warning after an install', async () => {
  await installFromUrl();
  expect(await screen.findByText(WARNING)).toBeInTheDocument();
  expect(screen.getByText('Installed. Read the note below.')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Install' })).toBeDisabled();
  expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument();
});

it('closes at once when the install has no note', async () => {
  note = null;
  await installFromUrl();
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
});
