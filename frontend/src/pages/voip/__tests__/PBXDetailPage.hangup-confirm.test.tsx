// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Hanging up a live call ends it on the PBX at once, for everyone on it, and cannot be undone. Until 2026-12-08 the
 * active calls tab did it on one click of a small icon. It now asks first, naming the call, and Cancel sends nothing.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { useUIStore } from '@/stores';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const CHANNEL = 'PJSIP/101-00000001';
const oldAdapter = api.defaults.adapter;
const hangups: unknown[] = [];
let states = ['Up'];

beforeEach(() => {
  hangups.length = 0;
  states = ['Up'];
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    const url = String(config.url);
    if (config.method === 'post' && url.endsWith('/call/hangup')) {
      hangups.push(JSON.parse(String(config.data)));
    } else if (url.endsWith('/active-calls')) {
      data = { items: states.map((state, i) => ({ channel: i ? `PJSIP/101-0000000${i + 1}` : CHANNEL, caller_id_name: 'Reception', caller_id_num: '101', connected_line_num: '102', state, duration: 42 })) };
    } else if (url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('asks before hanging up a live call, and Cancel sends nothing', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/active-calls`, routePath: '/voip/pbx/:id/:tab' });
  await screen.findByText(CHANNEL);
  await user.click(screen.getByRole('button', { name: 'Hang up: Reception / 102' }));
  let dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).getByText('Hang up this call?')).toBeInTheDocument();
  expect(within(dialog).getByText('Reception / 102')).toBeInTheDocument();
  await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(hangups).toEqual([]);

  await user.click(screen.getByRole('button', { name: 'Hang up: Reception / 102' }));
  dialog = await screen.findByRole('alertdialog');
  await user.click(within(dialog).getByRole('button', { name: 'Hang up' }));
  await waitFor(() => expect(hangups).toEqual([{ channel: CHANNEL }]));
});

it('in read-only mode offers neither hang-up nor a new call, and says why (decided 2026-12-12, S6)', async () => {
  useUIStore.setState({ readOnlyMode: true });
  try {
    renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/active-calls`, routePath: '/voip/pbx/:id/:tab' });
    await screen.findByText(CHANNEL);
    const hangUp = screen.getByRole('button', { name: 'Hang up: Reception / 102' });
    expect(hangUp).toBeDisabled();
    expect(hangUp).toHaveAttribute('title', 'Read-only mode is on: placing and hanging up calls is refused.');
    expect(screen.getByRole('button', { name: /Originate|Place call|New call/i })).toBeDisabled();
  } finally {
    useUIStore.setState({ readOnlyMode: false });
  }
});

// freepbx/constants.py CHANNEL_STATE_MAP: a call that is still being set up showed the code ("ring", "offhook").
it('names every state of a call', async () => {
  states = ['up', 'ringing', 'ring', 'dialing', 'offhook', 'reserved', 'busy', 'unknown'];
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/active-calls`, routePath: '/voip/pbx/:id/:tab' });
  const table = (await screen.findByText(CHANNEL)).closest('table')!;
  for (const word of ['In call', 'Ringing', 'Calling', 'Dialing', 'Off hook', 'Setting up', 'Busy', 'Unknown']) {
    expect(within(table).getByText(word)).toBeInTheDocument();
  }
});
