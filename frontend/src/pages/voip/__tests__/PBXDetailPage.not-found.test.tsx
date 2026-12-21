// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The gateway, camera, NVR and phone pages say "not found" only for a 404 (and show a retry for any other failure).
 * Until 2026-12-08 the PBX page showed a retry for a 404 too, so a deleted PBX (or a stale link) offered a retry that
 * could never work and no way back. It says "PBX not found" with a link to the PBX list now; other failures keep the
 * retry.
 */
import type { AxiosResponse } from 'axios';
import { AxiosError } from 'axios';
import { cleanup, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import PBXDetailPage from '../PBXDetailPage';

const PBX_ID = '5b6c7d8e-1111-4222-8333-444455556666';
const oldAdapter = api.defaults.adapter;
let status = 404;

beforeEach(() => {
  useAuthStore.setState({
    user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
    isAuthenticated: true,
  });
  api.defaults.adapter = async (config) => {
    if (config.url === `/voip/pbx/${PBX_ID}` || config.url === `/voip/pbx/${PBX_ID}/dashboard`) {
      const response = { config, data: { detail: status === 404 ? 'PBX not found' : 'Database unavailable' }, status, statusText: String(status), headers: {} } as AxiosResponse;
      throw new AxiosError(`Request failed with status code ${status}`, 'ERR_BAD_REQUEST', config, {}, response);
    }
    return { config, data: {}, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = oldAdapter;
});

it('says a missing PBX is not found, with the way back to the list', async () => {
  status = 404;
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}`, routePath: '/voip/pbx/:id' });
  expect(await screen.findByText('PBX not found')).toBeInTheDocument();
  expect(screen.getByRole('button', { name: /Back to PBX systems/ })).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: /retry|try again/i })).toBeNull();
});

it('keeps the retry for a failure that is not a 404', async () => {
  status = 500;
  renderWithProviders(<PBXDetailPage />, { initialPath: `/voip/pbx/${PBX_ID}`, routePath: '/voip/pbx/:id' });
  expect(await screen.findByRole('button', { name: /retry|try again/i })).toBeInTheDocument();
  expect(screen.queryByText('PBX not found')).toBeNull();
});
