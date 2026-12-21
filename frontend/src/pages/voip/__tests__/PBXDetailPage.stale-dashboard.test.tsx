// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The PBX page's status badge comes from a dashboard read refreshed every 30 s. Until 2026-12-08 a refresh that
 * failed after the first load kept the old badge with only "Some data failed to load"; now the page says the refresh
 * failed and how old the shown read is.
 */
import type { AxiosResponse } from 'axios';
import { AxiosError } from 'axios';
import { act, cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
let dashboardDown = false;

beforeEach(() => {
  dashboardDown = false;
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    if (config.url === `/voip/pbx/${PBX_ID}/dashboard` && dashboardDown) {
      throw new AxiosError('Network Error', 'ERR_NETWORK', config);
    }
    let data: unknown = {};
    if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    } else if (config.url === `/voip/pbx/${PBX_ID}/dashboard`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', status: 'online' };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('says the dashboard refresh failed instead of showing the old status as current', async () => {
  const { queryClient } = renderWithProviders(<PBXDetailPage />, {
    initialPath: `/voip/pbx/${PBX_ID}/overview`,
    routePath: '/voip/pbx/:id/:tab',
  });
  expect(await screen.findByRole('heading', { name: 'Main PBX' })).toBeInTheDocument();
  expect(screen.queryByText(/Could not refresh/)).not.toBeInTheDocument();

  dashboardDown = true;
  await act(() => queryClient.refetchQueries({ queryKey: ['pbx-dashboard', PBX_ID] }));

  expect(await screen.findByText(/^Could not refresh\. This is what was read/)).toBeInTheDocument();
  expect(screen.queryByText('Some data failed to load. Results may be incomplete.')).not.toBeInTheDocument();
});
