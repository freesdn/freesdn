// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The badge on "Dead-letter queue" counts deliveries that still wait. It guessed from one page of the list and took every
 * older one for waiting, also those sent again long ago. The server says how many wait since E865.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import IntegrationsPage from '../IntegrationsPage';

vi.setConfig({ testTimeout: 30_000 });
const oldAdapter = api.defaults.adapter;
let unreplayed = 0;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!/\/dead-letters$/.test(String(config.url))) return demoAxiosAdapter(config);
    const items = Array.from({ length: 30 }, (_, i) => ({
      id: `d${i}`, webhook_id: 'w', delivery_id: `x${i}`, event_type: 'alert.fired', failure_reason: 'refused', attempt_count: 5,
      final_attempt_at: '2026-12-20T10:00:00Z', replayed_at: '2026-12-21T10:00:00Z', created_at: '2026-12-20T10:00:00Z',
    }));
    return { config, data: { items, total: 45, unreplayed, page: 1, per_page: 30, pages: 2 }, status: 200, statusText: '', headers: {} } as AxiosResponse;
  };
});
afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

async function openLetters() {
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
  await user.click((await screen.findAllByRole('button', { name: /^Actions for/ }))[0]);
  await user.click(await screen.findByRole('menuitem', { name: 'Delivery history' }));
  const dialog = within(await screen.findByRole('dialog'));
  const tab = dialog.getByRole('tab', { name: /dead/i });
  await user.click(tab);
  await dialog.findByText('Showing the first 30 of 45.');
  return { dialog, tab };
}

it('counts none when all were sent again, on this page and on the next', async () => {
  unreplayed = 0;
  const { dialog, tab } = await openLetters();
  expect(tab).not.toHaveTextContent(/\d/);
  expect(dialog.queryByRole('button', { name: /Replay all/i })).not.toBeInTheDocument();
});

it('counts and offers to send again those that wait on a later page', async () => {
  unreplayed = 2;
  const { dialog, tab } = await openLetters();
  expect(tab).toHaveTextContent('2');
  expect(dialog.getByRole('button', { name: /Replay all/i })).toBeEnabled();
});

it.each([[812, 1], [4, 0]])('of %i deliveries it says whether there are more than it shows', async (total, notes) => {
  const letters = api.defaults.adapter as (c: InternalAxiosRequestConfig) => Promise<AxiosResponse>;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    if (!/\/deliveries$/.test(String(config.url))) return letters(config);
    const items = Array.from({ length: Math.min(total, 30) }, (_, i) => ({
      id: `r${i}`, webhook_id: 'w', event_type: 'alert.fired', status: 'delivered', attempt_number: 1, response_code: 200, created_at: '2026-12-20T10:00:00Z',
    }));
    return { config, data: { items, total, page: 1, per_page: 30 }, status: 200, statusText: '', headers: {} } as AxiosResponse;
  };
  const user = userEvent.setup();
  renderWithProviders(<IntegrationsPage />, { initialPath: '/integrations' });
  await user.click((await screen.findAllByRole('button', { name: /^Actions for/ }))[0]);
  await user.click(await screen.findByRole('menuitem', { name: 'Delivery history' }));
  const dialog = within(await screen.findByRole('dialog'));
  expect(await dialog.findAllByText('alert.fired')).toHaveLength(Math.min(total, 30));
  expect(dialog.queryAllByText('Showing the first 30 of 812.')).toHaveLength(notes);
});
