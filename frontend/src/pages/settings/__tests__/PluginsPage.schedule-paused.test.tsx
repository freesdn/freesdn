// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A schedule the server holds back showed its next run as if it would come; one that could not be read showed nothing. */
import type { AxiosResponse } from 'axios';
import { AxiosError } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { pluginRead } from '@/demo/pluginFixtures';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PluginsPage from '../PluginsPage';

const oldAdapter = api.defaults.adapter;
let blocked: { reason: string } | null = null;
let failing = false;
let lastRun: Record<string, unknown> | null = null;
let supervised: Record<string, unknown> = {};

beforeEach(() => {
  blocked = null;
  failing = false;
  lastRun = null;
  supervised = {};
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'super_admin', is_active: true, is_superuser: true, permissions: ['*'], roles: ['super_admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    const path = String(config.url).split('?')[0];
    const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
    if (path.endsWith('/schedules')) {
      if (failing) throw new AxiosError('refused', 'ERR_BAD_REQUEST', config, null, reply(409, { detail: 'The plugin host is restarting.' }));
      return reply(200, (pluginRead(path, {}) as object[]).map((s) => ({ ...s, blocked_this_worker: blocked, ...(lastRun && { last_run: lastRun }) })));
    }
    if (path === '/plugins/supervision') return reply(200, { quarantined: [], plugins: supervised });
    return reply(200, pluginRead(path, {}) ?? []);
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

async function openPlugin() {
  const user = userEvent.setup();
  renderWithProviders(<PluginsPage />);
  await user.click(await screen.findByRole('button', { name: /New Device Watch/i, expanded: false }));
}

it('says that a schedule is held back and why, instead of its next run', async () => {
  blocked = { reason: 'coordination_unavailable' };
  await openPlugin();
  expect(await screen.findByText(/^Paused: Valkey does not answer/)).toBeInTheDocument();
  expect(screen.queryByText(/^next/)).toBeNull();
});

it('shows the next run of one that is not held back', async () => {
  await openPlugin();
  expect(await screen.findByText(/^next/)).toBeInTheDocument();
  expect(screen.queryByText(/^Paused/)).toBeNull();
});

it('says that the schedules could not be read', async () => {
  failing = true;
  await openPlugin();
  expect(await screen.findByText('The plugin host is restarting.')).toBeInTheDocument();
});

it('says why the last call of an operation failed', async () => {
  const op = { calls: 4, errors: 2, timeouts: 0, error_rate: 0.5, p95_seconds: null, last_error: 'device.updated: no such column' };
  supervised = { 'new-device-watch': { plugin_id: 'new-device-watch', state: 'degraded', quarantined_for_seconds: 0, quarantine_reason: null, quarantine_count: 0, operations: { 'event:device.updated': op }, totals: { calls: 4, errors: 2 } } };
  await openPlugin();
  expect(await screen.findByText(/no such column/)).toBeInTheDocument();
});

it('a run stopped with its plugin is cancelled, not failed', async () => {
  const run = { started_at: '2026-12-23T00:00:00Z', finished_at: '2026-12-23T00:00:01Z', duration_ms: 1000 };
  lastRun = { ...run, status: 'cancelled', error: 'the plugin was turned off, updated or removed during the run' };
  await openPlugin();
  expect(await screen.findByText(/turned off, updated or removed/)).not.toHaveClass('text-destructive');
  cleanup();
  lastRun = { ...run, status: 'error', error: 'no route to host' };
  await openPlugin();
  expect(await screen.findByText('no route to host')).toHaveClass('text-destructive');
});
