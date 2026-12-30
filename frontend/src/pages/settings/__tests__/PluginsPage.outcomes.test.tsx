// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a plugin action did or could not do is on the screen, and it says for which plugin. */
import type { AxiosResponse } from 'axios';
import { AxiosError } from 'axios';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { pluginRead } from '@/demo/pluginFixtures';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PluginsPage from '../PluginsPage';

vi.setConfig({ testTimeout: 20_000 });

const oldAdapter = api.defaults.adapter;
let install: Promise<void> = Promise.resolve();
const quarantined = {
  plugin_id: 'new-device-watch', state: 'quarantined', quarantined_for_seconds: 40, quarantine_reason: 'Too many errors',
  quarantine_count: 1, operations: {}, totals: { calls: 4, errors: 4 },
};

beforeEach(() => {
  install = Promise.resolve();
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'super_admin', is_active: true, is_superuser: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const path = String(config.url).split('?')[0];
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if (path.endsWith('/supervision/reset')) throw new AxiosError('no', 'ERR_BAD_REQUEST', config, null, reply(409, { detail: 'The plugin host is restarting.' }));
    if (path === '/plugins/supervision') {
      const id = (pluginRead('/plugins', {}) as { plugin_id: string }[])[0].plugin_id;
      return reply(200, { quarantined: [id], plugins: { [id]: { ...quarantined, plugin_id: id } } });
    }
    if (path.endsWith('/plugins/install-url')) { await install; return reply(200, { restart_required: false, note: 'Unsigned plugin.' }); }
    if (config.method === 'put') return reply(200, {});
    return reply(200, pluginRead(path, {}) ?? []);
  };
});
afterEach(() => { cleanup(); api.defaults.adapter = oldAdapter; });

async function openPlugin() {
  const user = userEvent.setup();
  renderWithProviders(<PluginsPage />);
  await user.click(await screen.findByRole('button', { name: /New Device Watch/i, expanded: false }));
  return user;
}

it('the settings and buttons of an open plugin are a group with its name', async () => {
  const user = await openPlugin();
  const group = screen.getByRole('group', { name: 'New Device Watch' });
  await user.click(within(group).getByRole('button', { name: 'Uninstall' }));
  expect(await screen.findByRole('alertdialog')).toHaveTextContent('Uninstall New Device Watch?');
});

it('says why the quarantine could not be lifted', async () => {
  const user = await openPlugin();
  await user.click(await screen.findByRole('button', { name: 'Lift quarantine' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('The plugin host is restarting.');
});

it('announces that the settings were saved', async () => {
  const user = await openPlugin();
  await user.click(await screen.findByRole('button', { name: 'Save settings' }));
  expect((await screen.findByText('Saved.')).closest('[role="status"]')).not.toBeNull();
});

it('stays open while an install runs, so its outcome is seen', async () => {
  let finish = () => {};
  install = new Promise((resolve) => { finish = resolve; });
  const user = userEvent.setup();
  renderWithProviders(<PluginsPage />);
  await user.click((await screen.findAllByRole('button', { name: 'Install plugin' }))[0]);
  await user.click(screen.getByRole('tab', { name: 'From URL' }));
  await user.type(screen.getByLabelText('https://example.com/plugin.zip'), 'https://example.com/plugin.zip');
  await user.click(screen.getByRole('checkbox'));
  await user.click(screen.getByRole('button', { name: 'Install' }));
  await user.keyboard('{Escape}');
  expect(screen.getByRole('dialog')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
  finish();
  expect(await screen.findByText('Unsigned plugin.')).toBeInTheDocument();
});
