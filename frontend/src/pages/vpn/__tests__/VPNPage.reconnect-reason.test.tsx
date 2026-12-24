// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** A tunnel that FreeSDN tries to bring back, or gave up on, showed the number of tries but not why they failed. */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

vi.setConfig({ testTimeout: 30_000 });

const oldAdapter = api.defaults.adapter;
let retry: Record<string, unknown>;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    const url = String(config.url);
    if (/\/vpn\/connections\/?$/.test(url)) {
      const [first] = Array.isArray(res.data) ? res.data : res.data.connections;
      const rows = [{ ...first, id: 'v1', name: 'Branch link', extra_data: {}, status: 'error' }];
      res.data = Array.isArray(res.data) ? rows : { ...res.data, connections: rows, total: 1 };
    }
    if (url.endsWith('/reconnect-status')) {
      res.data = { connection_id: 'v1', attempt_count: 3, max_attempts: 10, next_retry_at: null, backoff_seconds: 60, last_error: 'The gateway refused the login.', ...retry };
    }
    return res;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it.each(['retrying', 'exhausted'])('says why the last try failed (%s)', async (state) => {
  retry = { state };
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' });
  expect(await screen.findByText(/The gateway refused the login\./)).toBeInTheDocument();
});

it('has no empty reason when the server gives none', async () => {
  retry = { state: 'exhausted', last_error: null };
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' });
  expect(await screen.findByRole('button', { name: /reset/i })).toBeInTheDocument();
  expect(screen.queryByText('Last error:')).toBeNull();
});
