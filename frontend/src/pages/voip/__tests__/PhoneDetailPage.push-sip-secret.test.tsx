// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Since 3ca79bad8 a phone's SIP push may leave the secret out: FreeSDN then reads FreePBX's own secret for the bound
 * extension, for that push only, and the answer says which secret was used (`secret_source`). The dialog's password
 * is optional, the preview no longer sends a made-up 'placeholder-for-preview' secret, and it says where the secret
 * comes from (2026-12-08).
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PhoneDetailPage from '../PhoneDetailPage';

const PHONE_ID = '7a1b2c3d-1111-4222-8333-444455556668';
const oldAdapter = api.defaults.adapter;
const pushes: Array<Record<string, unknown>> = [];

beforeEach(() => {
  pushes.length = 0;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.url === `/voip/phones/${PHONE_ID}/push-sip-config`) {
      const body = JSON.parse(String(config.data)) as Record<string, unknown>;
      pushes.push(body);
      data = {
        status: 'dry_run', secret_source: 'sip_password' in body ? 'given' : 'pbx', extension: '101',
        plan: { P35: '101', P34: '********' }, message: 'Dry-run: would push extension 101. No write performed.',
      };
    } else if (config.url === `/voip/phones/${PHONE_ID}`) {
      data = {
        id: PHONE_ID, name: 'Front desk', ip_address: '198.51.100.21', mac_address: '02:0b:82:00:00:03',
        vendor: 'grandstream', status: 'online', lifecycle_state: 'managed', site_id: 's1',
        extension_id: 'e1', extension: '101', pbx_id: 'p1', pbx_system_name: 'Main PBX',
      };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it("previews with FreePBX's own secret when the password is left empty, and says so", async () => {
  const user = userEvent.setup();
  renderWithProviders(<PhoneDetailPage />, { initialPath: `/voip/phones/${PHONE_ID}/actions`, routePath: '/voip/phones/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: /Push SIP config from PBX/ }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getByRole('button', { name: /Push to phone/ })).toBeEnabled();

  await user.click(within(dialog).getByRole('button', { name: /Preview/ }));
  expect(await within(dialog).findByText("Secret: FreePBX's own for this extension, read for this push only.")).toBeInTheDocument();
  expect(pushes[0]).toEqual({ dry_run: true });

  await user.type(within(dialog).getByLabelText('SIP password (optional)'), 'typed-secret');
  await user.click(within(dialog).getByRole('button', { name: /Preview/ }));
  await waitFor(() => expect(pushes).toHaveLength(2));
  expect(pushes[1]).toEqual({ sip_password: 'typed-secret', dry_run: true });
  expect(await within(dialog).findByText('Secret: the one you entered.')).toBeInTheDocument();
});
