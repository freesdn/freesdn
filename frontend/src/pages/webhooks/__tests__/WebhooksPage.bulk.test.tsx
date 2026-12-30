// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Testing, disabling or deleting several webhooks answered with a message per failed row that did not say which row,
 * and then "1 of 2 failed" on top of it. One message now says which failed and why. A row's checkbox names its webhook.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import WebhooksPage from '../WebhooksPage';

const hook = (id: string, name: string) => ({
  id, name, url: `https://${id}.example.invalid/hook`, event_types: [], enabled: true, retry_count: 3, failure_count: 0, success_count: 2,
  created_at: '2026-11-01T00:00:00Z', updated_at: '2026-11-01T00:00:00Z',
});
let hooks = [hook('a', 'Ops pager'), hook('b', 'Audit sink')];
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  hooks = [hook('a', 'Ops pager'), hook('b', 'Audit sink')];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
    const path = (config.url ?? '').replace(/\/$/, '');
    const reply = (data: unknown): AxiosResponse => ({ config, data, status: 200, statusText: 'OK', headers: {} });
    if (path === '/webhooks') return reply({ items: hooks, total: hooks.length, page: 1, per_page: 100, pages: 1 });
    if (path === '/webhooks/a/test') return reply({ status: 'delivered', response_status: 200, response_time_ms: 12, error: null });
    if (path === '/webhooks/b/test') return reply({ status: 'failed', response_status: null, response_time_ms: null, error: 'Connection refused' });
    if (config.method === 'get') return reply({ items: [], total: 0 });
    throw Object.assign(new Error('refused'), { isAxiosError: true, config, response: { status: 409, data: { error: { code: 409, message: 'The webhook is busy' } }, headers: {}, config, statusText: '' } });
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

async function chooseBoth() {
  const user = userEvent.setup();
  renderWithProviders(<WebhooksPage />);
  await screen.findByText('Ops pager');
  for (const row of [1, 2]) await user.click(screen.getAllByRole('checkbox')[row]);
  const bar = screen.getByText(/^2 selected$/).closest('.fixed') as HTMLElement;
  return { user, press: (name: string) => user.click(within(bar).getByRole('button', { name })) };
}

it('says which webhook failed its test, and why', async () => {
  const { press } = await chooseBoth();
  await press('Test');
  expect(await screen.findByText('1 of 2 failed')).toBeInTheDocument();
  expect(screen.getByText('Audit sink: Connection refused')).toBeInTheDocument();
});

it('says which webhooks stayed enabled, and why, in one message', async () => {
  const { press } = await chooseBoth();
  await press('Disable');
  expect(await screen.findByText('2 of 2 failed')).toBeInTheDocument();
  expect(screen.getByText('Ops pager, Audit sink: The webhook is busy')).toBeInTheDocument();
  expect(screen.queryByText(/Failed to update webhook/)).toBeNull();
});

it('names each webhook on its checkbox', async () => {
  renderWithProviders(<WebhooksPage />);
  expect(await screen.findByRole('checkbox', { name: 'Select Ops pager' })).toBeInTheDocument();
});

it('offers no export of an empty list', async () => {
  hooks = [];
  renderWithProviders(<WebhooksPage />);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Export' })).toBeDisabled());
});
