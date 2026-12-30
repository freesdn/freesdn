// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** SSOLoginButtons: the sign-in with LDAP, and when there is nothing to offer. */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import SSOLoginButtons from '@/components/auth/SSOLoginButtons';
import { ssoApi, type SSOProviderPublic } from '@/lib/ssoApi';
import { useAuthStore } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';

const provider = (protocol: string) => ({ id: protocol, name: `Test ${protocol}`, slug: protocol, protocol }) as SSOProviderPublic;
const providers = vi.spyOn(ssoApi, 'getPublicProviders');
const authenticate = vi.spyOn(ssoApi, 'ldapAuthenticate');
const loginWithSSO = vi.fn().mockResolvedValue(undefined);
const navigate = vi.fn();
const onError = vi.fn();
vi.mock('react-router-dom', async (original) => ({
  ...(await original<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));

beforeEach(() => {
  navigate.mockReset();
  onError.mockReset();
  sessionStorage.clear();
  loginWithSSO.mockClear();
  useAuthStore.setState({ user: null, isAuthenticated: false, mfaPending: false, mfaToken: null, loginWithSSO });
});

async function signIn(initialPath = '/login') {
  const user = userEvent.setup();
  renderWithProviders(<SSOLoginButtons onError={onError} />, { initialPath });
  await user.click(await screen.findByRole('button', { name: /sign in with test ldap/i }));
  await user.type(screen.getByLabelText(/username/i), 'reader');
  await user.type(screen.getByLabelText(/password/i), 'made-up');
  await user.click(screen.getByRole('button', { name: /^sign in$/i }));
}

describe('SSOLoginButtons', () => {
  it('asks for the MFA code when the LDAP user has MFA', async () => {
    providers.mockResolvedValue({ data: [provider('ldap')] } as never);
    authenticate.mockResolvedValue({ data: { require_mfa: true, mfa_token: 'mfa-1' } } as never);
    await signIn();
    // The login page shows its code form as soon as this is set.
    await waitFor(() => expect(useAuthStore.getState().mfaToken).toBe('mfa-1'));
    expect(useAuthStore.getState().mfaPending).toBe(true);
    expect(loginWithSSO).not.toHaveBeenCalled();
    expect(navigate).not.toHaveBeenCalled();
  });

  it('signs in with the Enter key', async () => {
    providers.mockResolvedValue({ data: [provider('ldap')] } as never);
    authenticate.mockClear();
    authenticate.mockResolvedValue({ data: { authenticated: true } } as never);
    const user = userEvent.setup();
    renderWithProviders(<SSOLoginButtons onError={onError} />, { initialPath: '/login' });
    await user.click(await screen.findByRole('button', { name: /sign in with test ldap/i }));
    await user.type(screen.getByLabelText(/username/i), 'reader');
    await user.type(screen.getByLabelText(/password/i), 'made-up{Enter}');
    await waitFor(() => expect(authenticate).toHaveBeenCalledWith('ldap', 'reader', 'made-up'));
  });

  it('signs in without MFA', async () => {
    providers.mockResolvedValue({ data: [provider('ldap')] } as never);
    authenticate.mockResolvedValue({ data: { authenticated: true } } as never);
    await signIn();
    await waitFor(() => expect(loginWithSSO).toHaveBeenCalled());
    // The same start page as after a password.
    expect(navigate).toHaveBeenCalledWith('/', { replace: true });
  });

  it('LDAP opens the page the person was sent away from', async () => {
    providers.mockResolvedValue({ data: [provider('ldap')] } as never);
    authenticate.mockResolvedValue({ data: { authenticated: true } } as never);
    await signIn('/login?next=%2Fdevices%3Ftab%3Dports');
    await waitFor(() => expect(navigate).toHaveBeenCalledWith('/devices?tab=ports', { replace: true }));
  });

  it('OIDC keeps that page for the way back from the identity provider', async () => {
    providers.mockResolvedValue({ data: [provider('oidc')] } as never);
    vi.spyOn(ssoApi, 'oidcAuthorize').mockResolvedValue({ data: { state: 's-1', authorize_url: `${window.location.origin}/#idp` } } as never);
    renderWithProviders(<SSOLoginButtons onError={onError} />, { initialPath: '/login?next=%2Fdevices%3Ftab%3Dports' });
    await userEvent.click(await screen.findByRole('button', { name: /sign in with test oidc/i }));
    await waitFor(() => expect(sessionStorage.getItem('sso_state')).toBe('s-1'));
    expect(sessionStorage.getItem('sso_next')).toBe('/devices?tab=ports');
  });

  it('takes the last refusal away when the next attempt starts', async () => {
    providers.mockResolvedValue({ data: [provider('ldap')] } as never);
    authenticate.mockRejectedValueOnce(new Error('refused')).mockResolvedValueOnce({ data: { authenticated: true } } as never);
    await signIn();
    await waitFor(() => expect(onError.mock.lastCall?.[0]).toBeTruthy());
    await userEvent.click(screen.getByRole('button', { name: /^sign in$/i }));
    await waitFor(() => expect(loginWithSSO).toHaveBeenCalled());
    expect(onError.mock.lastCall?.[0]).toBe('');
  });

  it('shows nothing when only a SAML provider exists', async () => {
    providers.mockResolvedValue({ data: [provider('saml')] } as never);
    renderWithProviders(<SSOLoginButtons onError={vi.fn()} />);
    await waitFor(() => expect(providers).toHaveBeenCalled());
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.queryByText(/or continue with/i)).not.toBeInTheDocument();
  });
});
