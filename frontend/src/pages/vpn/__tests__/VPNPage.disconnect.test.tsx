// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Bug hunt for 27.01: a connection that is being brought up offered only "Connect", so nobody could stop it, and one
 * in error, which the server goes on trying to bring up, neither.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { useAuthStore } from '@/stores/authStore';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
let status: string;
let actions: unknown[];

beforeEach(() => {
  actions = [];
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const url = String(config.url);
    if (/\/vpn\/connections\/[^/]+\/action$/.test(url)) {
      actions.push(JSON.parse(String(config.data)));
      return { config, data: { success: true, message: 'ok' }, status: 200, statusText: '', headers: {} } as AxiosResponse;
    }
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (url.endsWith('/vpn/connections') && Array.isArray(res.data)) res.data = [{ ...res.data[0], status }];
    return res;
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

const open = async () => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn/connections', routePath: '/vpn/:tab' });
  await screen.findByRole('button', { name: /^Edit connection: / });
};

it.each([
  ['connected', true, false],
  ['connecting', true, false],
  ['error', true, true],
  ['disconnected', false, true],
])('%s: Disconnect %s, Connect %s', async (state, disconnect, connect) => {
  status = state;
  await open();
  expect(screen.queryAllByRole('button', { name: /^Disconnect: / })).toHaveLength(disconnect ? 1 : 0);
  expect(screen.queryAllByRole('button', { name: /^Connect: / })).toHaveLength(connect ? 1 : 0);
});

it('disconnects a connection that is still connecting, after asking', async () => {
  status = 'connecting';
  const user = userEvent.setup();
  await open();
  await user.click(screen.getByRole('button', { name: /^Disconnect: / }));
  const dialog = await screen.findByRole('alertdialog');
  expect(actions).toHaveLength(0);
  await user.click(within(dialog).getByRole('button', { name: 'Disconnect' }));
  await waitFor(() => expect(actions).toEqual([{ action: 'disconnect' }]));
});

it('offers no change to an account that may only look', async () => {
  const before = useAuthStore.getState().user;
  useAuthStore.setState({ user: makeUser({ role: 'operator', is_org_admin: false, permissions: ['vpn:read', 'network:read'] }) });
  status = 'error';
  try {
    await open();
    for (const name of [/^Disconnect: /, /^Connect: /, /^Edit connection: /, /^Delete connection: /, 'New connection']) {
      expect(screen.getByRole('button', { name })).toBeDisabled();
    }
    expect(screen.getByText('Your access lets you view this page, but not change anything on it.')).toBeInTheDocument();
  } finally {
    act(() => useAuthStore.setState({ user: before }));
  }
});
