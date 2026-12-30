// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Delivery history: an empty dead-letter queue said "all deliveries are healthy" while one failed and waits for its next
 * try (api/v1/endpoints/webhooks.py lists only what has used up its retries), and replays were offered that the server refuses.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import IntegrationsPage from '../IntegrationsPage';

vi.setConfig({ testTimeout: 30_000 });
const LONG = 'Not sent: the last 20 deliveries to this address failed, so FreeSDN paused it. Enable the integration again after the receiver answers.';
const row = (id: string, name: string, over = {}) => ({
  id, name, webhook_id: `w-${id}`, integration_type: 'n8n', is_enabled: true, event_subscriptions: [], delivery_count_7d: 0, success_count_7d: 0,
  created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z', ...over,
});
const letter = (id: string, event_type: string, attempt_count = 5) => ({
  id, webhook_id: 'w-a', delivery_id: id, event_type, failure_reason: LONG, attempt_count, final_attempt_at: '2026-12-20T10:00:00Z', replayed_at: null, created_at: '2026-12-20T10:00:00Z',
});
const oldAdapter = api.defaults.adapter;
let rows: unknown[];
let letters: unknown[];
let release: (() => void) | null;

beforeEach(() => {
  rows = [row('a', 'On-call flow')];
  letters = [];
  release = null;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown) => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (path.endsWith('/replay')) await new Promise<void>((done) => { release = done; });
    if (path.endsWith('/replay-all')) return reply({ status: 'queued', count: letters.length });
    if (path === '/integrations') return reply({ items: rows, total: rows.length });
    if (path.endsWith('/dead-letters')) return reply({ items: letters, total: letters.length, unreplayed: letters.length });
    if (path.endsWith('/deliveries')) return reply({ items: [{ id: 'd', event_type: 'alert.fired', status: 'retrying', attempt_number: 1, error_message: LONG, created_at: '2026-12-20T10:00:00Z' }], total: 1 });
    return reply({});
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

async function openHistory(queue = true) {
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
  await user.click(await screen.findByRole('button', { name: /^Actions for On-call flow/ }));
  await user.click(await screen.findByRole('menuitem', { name: 'Delivery history' }));
  const dialog = within(await screen.findByRole('dialog'));
  if (queue) await user.click(dialog.getByRole('tab', { name: /dead/i }));
  return { user, dialog };
}

describe('delivery history', () => {
  it('an empty dead-letter queue says what it lists, not that all is well', async () => {
    const { dialog } = await openHistory();
    expect(await dialog.findByText(/^No dead-letter entries/)).toHaveTextContent('A delivery is listed here once all its retries have failed.');
    expect(dialog.queryByText(/healthy/)).not.toBeInTheDocument();
  });

  it('shows the whole reason of a failed delivery', async () => {
    const { dialog } = await openHistory(false);
    expect((await dialog.findByText(LONG)).className).not.toContain('line-clamp');
  });

  it('names the event in each replay button, and holds the others while one runs', async () => {
    letters = [letter('1', 'alert.fired'), letter('2', 'device.offline')];
    const { user, dialog } = await openHistory();
    const other = await dialog.findByRole('button', { name: 'Replay: device.offline' });
    await user.click(dialog.getByRole('button', { name: 'Replay: alert.fired' }));
    await waitFor(() => expect(other).toBeDisabled());
    expect(dialog.getByRole('button', { name: 'Replay all' })).toBeDisabled();
    await waitFor(() => expect(release).not.toBeNull());
    release!();
    expect(await screen.findByText('Queued to be sent again')).toBeInTheDocument();
  });

  it('a disabled integration: no replay, and why', async () => {
    rows = [row('a', 'On-call flow', { is_enabled: false })];
    letters = [letter('1', 'alert.fired')];
    const { dialog } = await openHistory();
    expect(await dialog.findByRole('button', { name: 'Replay: alert.fired' })).toBeDisabled();
    expect(dialog.getByRole('button', { name: 'Replay all' })).toBeDisabled();
    expect(dialog.getByText('This integration is disabled. Enable it to replay its dead letters.')).toBeInTheDocument();
  });

  it('one that was never sent has no attempts and no final attempt', async () => {
    letters = [letter('1', 'alert.fired', 0)];
    const { dialog } = await openHistory();
    expect(await dialog.findByText(/^Recorded: /)).toBeInTheDocument();
    expect(dialog.queryByText(/0 attempts|Final attempt/)).not.toBeInTheDocument();
  });
});

describe('list', () => {
  it('an integration without deliveries is not sorted as 0 percent', async () => {
    rows = [row('a', 'None yet'), row('b', 'All failed', { delivery_count_7d: 4 }), row('c', 'All sent', { delivery_count_7d: 4, success_count_7d: 4 })];
    renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
    await screen.findAllByText('None yet');
    fireEvent.click(within(screen.getByRole('columnheader', { name: /success rate/i })).getByRole('button'));
    const names = screen.getAllByRole('row').slice(1).map((r) => ['None yet', 'All failed', 'All sent'].find((n) => r.textContent?.includes(n)));
    expect(names).toEqual(['All failed', 'All sent', 'None yet']);
  });

  it('a row is selected by its name, and there is nothing to export from an empty list', async () => {
    const { unmount } = renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
    expect((await screen.findAllByRole('checkbox', { name: 'Select On-call flow' })).length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: 'Export' })).toBeEnabled();
    unmount();
    rows = [];
    renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled());
  });
});
