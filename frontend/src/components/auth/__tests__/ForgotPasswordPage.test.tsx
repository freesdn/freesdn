// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** ForgotPasswordPage: neutral about accounts, honest about failures. */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ForgotPasswordPage } from '@/components/auth/ForgotPasswordPage';
import { api } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';

const post = vi.spyOn(api, 'post');
beforeEach(() => { post.mockReset(); });

async function send() {
  const user = userEvent.setup();
  renderWithProviders(<ForgotPasswordPage />);
  await user.type(screen.getByLabelText(/email/i), 'ops@example.com');
  await user.click(screen.getByRole('button', { name: /send reset link/i }));
}

describe('ForgotPasswordPage', () => {
  it('shows the neutral answer when the server took the request', async () => {
    post.mockResolvedValue({ data: { message: 'ok' } });
    await send();
    expect(await screen.findByRole('heading', { name: /check your email/i })).toBeInTheDocument();
  });

  it.each([
    ['too many requests', { response: { status: 429, data: { detail: 'Too many password reset requests. Try again later.' } } }, /too many password reset requests/i],
    ['a server error', { response: { status: 503, data: {} } }, /the request was not sent|unavailable|failed/i],
    ['no connection', Object.assign(new Error('Network Error'), { code: 'ERR_NETWORK', isAxiosError: true }), /.+/],
  ])('does not say that a mail was sent on %s', async (_name, error, text) => {
    post.mockRejectedValue(error);
    await send();
    expect(await screen.findByRole('alert')).toHaveTextContent(text);
    expect(screen.queryByRole('heading', { name: /check your email/i })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /send reset link/i })).toBeEnabled();
  });
});
