// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** ResetPasswordPage: a link that is no longer valid says so. */
import { afterEach, describe, it, expect, vi } from 'vitest';
import axios, { AxiosError, type AxiosAdapter } from 'axios';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ResetPasswordPage from '@/pages/auth/ResetPasswordPage';
import { api } from '@/lib/api';
import { fillIn, renderWithProviders } from '@/test-utils';

// Whole pages: the first render takes longer than 5 s on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

const adapter = api.defaults.adapter;
afterEach(() => {
  api.defaults.adapter = adapter;
  vi.restoreAllMocks();
});

describe('ResetPasswordPage', () => {
  it('shows why the server refused the link, and does not try to renew a session', async () => {
    // Two links were asked for and the other one was used: the server answers 401.
    const refuse: AxiosAdapter = async (config) => {
      const response = { status: 401, statusText: '', headers: {}, config, data: { detail: 'Reset token is no longer valid. Request a new reset link.' } };
      throw new AxiosError('refused', 'ERR_BAD_REQUEST', config, null, response);
    };
    api.defaults.adapter = refuse;
    const refresh = vi.spyOn(axios, 'post').mockRejectedValue(new Error('No refresh token provided'));

    const user = userEvent.setup();
    renderWithProviders(<ResetPasswordPage />, { initialPath: '/reset-password?token=made-up' });
    await fillIn(user, screen.getByLabelText(/new password/i), 'Made-up-text-123');
    await fillIn(user, screen.getByLabelText(/confirm password/i), 'Made-up-text-123');
    await user.click(screen.getByRole('button', { name: /reset password/i }));

    expect(await screen.findByText(/reset token is no longer valid/i)).toBeInTheDocument();
    expect(refresh).not.toHaveBeenCalled();
  });
});
