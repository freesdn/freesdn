// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The page of another object starts fresh, with animations and without. The page was keyed only as part of its
 * animation: with animations off, a form opened on one site stayed open on the next one, and saved there.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClientProvider } from '@tanstack/react-query';
import { useState } from 'react';
import { createMemoryRouter, RouterProvider, useParams } from 'react-router-dom';

import { api } from '@/lib/api';
import { useUIStore } from '@/stores';
import { useAuthStore } from '@/stores/authStore';
import { makeTestQueryClient } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';
import { MainLayout } from '../MainLayout';

vi.mock('../../cameras/CameraEventAlerts', () => ({ EventToastContainer: () => null }));

const adapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = async (config) => ({ data: { items: [], notifications: [], total: 0 }, status: 200, statusText: 'OK', headers: {}, config });
  useAuthStore.setState({ user: makeUser({ role: 'admin' }), isAuthenticated: true });
});
afterEach(() => {
  api.defaults.adapter = adapter;
  useUIStore.setState({ animationsEnabled: true });
});

function SitePage() {
  const { siteId, tab } = useParams();
  const [endpoint, setEndpoint] = useState('');
  return (
    <div>
      <p>{`site ${siteId} ${tab ?? 'overview'}`}</p>
      <input aria-label="Endpoint" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
    </div>
  );
}

it.each([true, false])('keeps what was typed across a tab, not on another site (animations: %s)', async (animationsEnabled) => {
  useUIStore.setState({ animationsEnabled });
  const user = userEvent.setup();
  const page = <MainLayout><SitePage /></MainLayout>;
  const router = createMemoryRouter(
    [{ path: '/sites/:siteId', element: page }, { path: '/sites/:siteId/:tab', element: page }],
    { initialEntries: ['/sites/a/vpn'] },
  );
  render(<QueryClientProvider client={makeTestQueryClient()}><RouterProvider router={router} /></QueryClientProvider>);
  await user.type(await screen.findByLabelText('Endpoint'), 'vpn-a');

  await act(() => router.navigate('/sites/a/network'));
  expect(await screen.findByText('site a network')).toBeInTheDocument();
  expect(screen.getByLabelText('Endpoint')).toHaveValue('vpn-a');

  await act(() => router.navigate('/sites/b/network'));
  expect(await screen.findByText('site b network')).toBeInTheDocument();
  expect(screen.getByLabelText('Endpoint')).toHaveValue('');
});
