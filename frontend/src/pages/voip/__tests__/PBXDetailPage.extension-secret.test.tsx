// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The create-extension dialog asked for a SIP password it never sent: the staged payload dropped it, so a typed
 * secret was silently thrown away, and FreePBX 17's API cannot set one anyway (the main agent proved it on the lab
 * PBX, 2026-12-08). The dialog now says FreePBX makes the secret, and that the extension is staged for review rather
 * than "created via the FreePBX adapter and saved locally".
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
const staged: Array<{ url: string; body: unknown }> = [];

beforeEach(() => {
  staged.length = 0;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.method === 'post' && String(config.url).includes('/changes/')) {
      staged.push({ url: String(config.url), body: JSON.parse(String(config.data)) });
      data = { id: 'c1', status: 'pending' };
    } else if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('does not ask for a SIP secret it cannot set, and says the extension is staged', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/extensions`, routePath: '/voip/pbx/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: /Create extension/ }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).queryByLabelText(/SIP password/i)).not.toBeInTheDocument();
  expect(dialog.querySelector('input[type="password"]')).toBeNull();
  expect(within(dialog).getByText('FreePBX creates the SIP secret for a new extension.')).toBeInTheDocument();
  expect(within(dialog).getByText(/Nothing is written to the PBX until you apply it/)).toBeInTheDocument();

  await user.type(within(dialog).getByLabelText('Extension number'), '205');
  await user.type(within(dialog).getByLabelText('Display name'), 'Front desk');
  await user.click(within(dialog).getByRole('button', { name: /^Create/ }));
  await waitFor(() => expect(staged).toHaveLength(1));
  expect(staged[0].url).toContain('/changes/pbx.extension.create');
  expect(JSON.stringify(staged[0].body)).not.toMatch(/password|secret/i);
});
