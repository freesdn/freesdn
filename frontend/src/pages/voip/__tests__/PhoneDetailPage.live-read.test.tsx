// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A phone whose live-state probe failed says so, with the reason and a retry. Until 2026-12-08 the live strip simply
 * left the page, the same as a phone with no admin login saved.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PhoneDetailPage from '../PhoneDetailPage';

const PHONE_ID = '7a1b2c3d-1111-4222-8333-444455556667';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    if (config.url === `/voip/phones/${PHONE_ID}/live-status`) {
      const response = { config, status: 504, statusText: '504', headers: {}, data: { detail: 'The phone did not answer within 5 s.' } } as AxiosResponse;
      throw Object.assign(new Error('Request failed'), { isAxiosError: true, response, config });
    }
    const data = config.url === `/voip/phones/${PHONE_ID}`
      ? {
          id: PHONE_ID, name: 'Front desk', ip_address: '198.51.100.21', mac_address: '02:0b:82:00:00:02',
          vendor: 'grandstream', status: 'online', lifecycle_state: 'managed', site_id: 's1',
          settings: { web_password: 'set' },
        }
      : {};
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('says the live state was not read, with the reason, instead of leaving the strip out', async () => {
  renderWithProviders(<PhoneDetailPage />, { initialPath: `/voip/phones/${PHONE_ID}/overview`, routePath: '/voip/phones/:id/:tab' });
  expect(await screen.findByText(/The phone's live state was not read: The phone did not answer within 5 s\./)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
});
