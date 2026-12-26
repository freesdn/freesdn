// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** After an OIDC sign-in the page opens that the person was sent away from; it always opened the dashboard. */
import { waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ssoApi } from '@/lib/ssoApi';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import SSOCallbackPage from '../SSOCallbackPage';

const navigate = vi.fn();
vi.mock('react-router-dom', async (original) => ({
  ...(await original<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));
const callback = vi.spyOn(ssoApi, 'oidcCallback');

beforeEach(() => {
  navigate.mockReset();
  useAuthStore.setState({ loginWithSSO: vi.fn().mockResolvedValue(undefined) });
  sessionStorage.setItem('sso_protocol', 'oidc');
  sessionStorage.setItem('sso_state', 's-1');
});
afterEach(() => sessionStorage.clear());

const open = () => renderWithProviders(<SSOCallbackPage />, { initialPath: '/auth/sso/callback?state=s-1&code=c-1', routePath: '/auth/sso/callback' });

it.each([
  ['/devices?tab=ports', '/devices?tab=ports'],
  ['//evil.example.com', '/dashboard'],
])('with %s remembered it opens %s', async (remembered, target) => {
  sessionStorage.setItem('sso_next', remembered);
  callback.mockResolvedValue({ data: { authenticated: true } } as never);
  open();
  await waitFor(() => expect(navigate).toHaveBeenCalledWith(target, { replace: true }), { timeout: 3000 });
  expect(sessionStorage.getItem('sso_next')).toBeNull();
});

it('hands it on when a code is asked for first', async () => {
  sessionStorage.setItem('sso_next', '/devices?tab=ports');
  callback.mockResolvedValue({ data: { require_mfa: true, mfa_token: 'mfa-1' } } as never);
  open();
  await waitFor(() => expect(navigate).toHaveBeenCalledWith('/login?next=%2Fdevices%3Ftab%3Dports', { replace: true }));
});
