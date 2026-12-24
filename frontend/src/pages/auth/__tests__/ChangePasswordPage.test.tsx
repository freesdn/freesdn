// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** ChangePasswordPage: the change ends the session, so it leads to sign-in. */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ChangePasswordPage from '@/pages/auth/ChangePasswordPage';
import { api } from '@/lib/api';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const navigate = vi.fn();
vi.mock('react-router-dom', async (original) => ({
  ...(await original<typeof import('react-router-dom')>()),
  useNavigate: () => navigate,
}));
const logout = vi.fn().mockResolvedValue(undefined);

beforeEach(() => {
  navigate.mockReset();
  logout.mockClear();
  useAuthStore.setState({ isAuthenticated: true, _isHydrated: true, _isAuthInitialized: true, isLoading: false, logout });
});

describe('ChangePasswordPage', () => {
  it('does not claim that the change is required', () => {
    renderWithProviders(<ChangePasswordPage />);
    expect(screen.queryByText(/you are required/i)).not.toBeInTheDocument();
    expect(screen.getByText(/signs you out on every device/i)).toBeInTheDocument();
  });

  it('has no form for an account without a password here', () => {
    useAuthStore.setState({ user: { ...makeUser(), has_local_password: false } });
    renderWithProviders(<ChangePasswordPage />);
    expect(screen.getByText(/this account has no password here/i)).toBeInTheDocument();
    expect(screen.queryByLabelText(/current password/i)).toBeNull();
    useAuthStore.setState({ user: null });
  });

  it('goes to sign-in after the change', async () => {
    vi.spyOn(api, 'post').mockResolvedValue({ data: { message: 'ok' } });
    const user = userEvent.setup();
    renderWithProviders(<ChangePasswordPage />);
    await fillIn(user, screen.getByLabelText(/current password/i), 'old-made-up');
    await fillIn(user, screen.getByLabelText(/^new password/i), 'Made-up-text-123');
    await fillIn(user, screen.getByLabelText(/confirm new password/i), 'Made-up-text-123');
    await user.click(screen.getByRole('button', { name: /change password/i }));
    await waitFor(() =>
      expect(navigate).toHaveBeenCalledWith('/login', { replace: true, state: { notice: 'passwordChanged' } }));
    expect(logout).toHaveBeenCalledTimes(1);
  });
});
