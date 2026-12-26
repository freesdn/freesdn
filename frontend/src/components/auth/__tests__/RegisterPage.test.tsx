// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** RegisterPage: asks only for what the server uses, with the server's password rule. */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { RegisterPage } from '@/components/auth/RegisterPage';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';

const register = vi.fn().mockResolvedValue(true);
beforeEach(() => {
  register.mockClear();
  useAuthStore.setState({ isLoading: false, error: null, register });
});

async function fill(password: string) {
  const user = userEvent.setup();
  renderWithProviders(<RegisterPage />);
  await fillIn(user, screen.getByLabelText(/first name/i), 'Op');
  await fillIn(user, screen.getByLabelText(/last name/i), 'Erator');
  await fillIn(user, screen.getByLabelText(/email/i), 'ops@example.com');
  await fillIn(user, screen.getByLabelText(/^password/i), password);
  await fillIn(user, screen.getByLabelText(/confirm password/i), password);
  return screen.getByRole('button', { name: /create account|register|request/i });
}

describe('RegisterPage', () => {
  it('has no organization field: the server ignores it', async () => {
    const button = await fill('Made-up-text-123');
    expect(screen.queryByLabelText(/organization/i)).not.toBeInTheDocument();
    await userEvent.click(button);
    await waitFor(() => expect(register).toHaveBeenCalledTimes(1));
    expect(register.mock.calls[0][0]).not.toHaveProperty('organization_name');
  });

  it('accepts a special character the server accepts', async () => {
    expect(await fill('Madeuptext123_')).toBeEnabled();
  });

  it('does not promise that the new account can sign in at once', async () => {
    await userEvent.click(await fill('Made-up-text-123'));
    const text = await screen.findByText(/your account has been created/);
    expect(text).toHaveTextContent('An administrator may have to activate it, or add it to an organization, before you can use it.');
    expect(screen.queryByText(/now exists and you can sign in/)).not.toBeInTheDocument();
  });

  it('refuses one the server refuses', async () => {
    expect(await fill('Madeuptext123"')).toBeDisabled();
  });
});

it('announces a refused registration, and leaves its message behind when the page is left', () => {
  useAuthStore.setState({ error: 'Email already registered' });
  const view = renderWithProviders(<RegisterPage />);
  expect(screen.getByRole('alert')).toHaveTextContent('Email already registered');
  // The sign-in page reads the same message.
  view.unmount();
  expect(useAuthStore.getState().error).toBeNull();
});
