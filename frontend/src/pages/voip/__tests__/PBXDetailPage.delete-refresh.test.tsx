// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Reads are cached for 5 minutes. Until 2026-12-08 deleting a PBX went back to the PBX list without refreshing it, so
 * the list still showed the deleted PBX for up to 5 minutes.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = {};
    if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true, settings: {} };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('deleting the PBX refreshes the PBX list it returns to', async () => {
  const user = userEvent.setup();
  const { queryClient } = renderWithProviders(<PBXDetailPage />, {
    initialPath: `/voip/pbx/${PBX_ID}/settings`,
    routePath: '/voip/pbx/:id/:tab',
  });
  const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
  await user.click(await screen.findByRole('button', { name: /Delete PBX/ }));
  const dialog = await screen.findByRole('alertdialog');
  await user.click(within(dialog).getByRole('button', { name: 'Delete PBX' }));
  await waitFor(() => {
    const keys = invalidate.mock.calls.map(([f]) => JSON.stringify(f?.queryKey));
    expect(keys).toContain(JSON.stringify(['voip-pbx']));
  });
});
