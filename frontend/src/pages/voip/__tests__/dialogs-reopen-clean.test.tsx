// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Dialogs that stay mounted keep their state between opens. Until 2026-12-08 the VoIP page's Add PBX reopened with the
 * last attempt (address and password included, even after a successful add), and the PBX page's New ring group and
 * New inbound route reopened with whatever a Cancel left behind. Each open now starts clean.
 */
import type { AxiosResponse } from 'axios';
import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';
import VoIPPage from '../VoIPPage';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    let data: unknown = [];
    if (config.url === `/voip/pbx/${PBX_ID}`) {
      data = { id: PBX_ID, name: 'Main PBX', pbx_type: 'freepbx', ip_address: '198.51.100.30', api_port: 443, sip_port: 5060, is_active: true };
    }
    return { config, data, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('Add PBX opens empty after a closed attempt', async () => {
  const user = userEvent.setup();
  renderWithProviders(<VoIPPage />, { initialPath: '/voip/pbx' });
  await user.click(await screen.findByRole('button', { name: 'Add PBX' }));
  await user.type(screen.getByPlaceholderText('e.g. Office PBX, Main FreePBX'), 'Old attempt');
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByPlaceholderText('e.g. Office PBX, Main FreePBX')).not.toBeInTheDocument());
  await user.click(screen.getByRole('button', { name: 'Add PBX' }));
  expect(await screen.findByPlaceholderText('e.g. Office PBX, Main FreePBX')).toHaveValue('');
});

it('New ring group opens empty after a Cancel', async () => {
  const user = userEvent.setup();
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}/ring-groups`, routePath: '/voip/pbx/:id/:tab' });
  await user.click(await screen.findByRole('button', { name: 'New ring group' }));
  await user.type(screen.getByPlaceholderText('600'), '650');
  await user.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByPlaceholderText('600')).not.toBeInTheDocument());
  await user.click(screen.getByRole('button', { name: 'New ring group' }));
  expect(await screen.findByPlaceholderText('600')).toHaveValue('');
});
