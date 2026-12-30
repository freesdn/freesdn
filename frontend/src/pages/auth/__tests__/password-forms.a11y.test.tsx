// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a new password still lacks is read with its field; a met rule is told by more than its colour. */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { ForgotPasswordPage } from '@/components/auth/ForgotPasswordPage';
import { LoginPage } from '@/components/auth/LoginPage';
import { RegisterPage } from '@/components/auth/RegisterPage';
import ChangePasswordPage from '@/pages/auth/ChangePasswordPage';
import ResetPasswordPage from '@/pages/auth/ResetPasswordPage';
import SSOCallbackPage from '@/pages/auth/SSOCallbackPage';
import { AdminStep } from '@/pages/setup/steps/AdminStep';
import { useAuthStore } from '@/stores/authStore';
import { fillIn, renderWithProviders } from '@/test-utils';
import { makeUser } from '@/test-utils/factories';

vi.setConfig({ testTimeout: 20_000 });

beforeEach(() => useAuthStore.setState({ isAuthenticated: true, _isHydrated: true, _isAuthInitialized: true, isLoading: false, error: null }));
afterEach(() => useAuthStore.setState({ user: null }));

it.each([
  ['change', () => <ChangePasswordPage />, /^new password/i, /confirm new password/i],
  ['reset', () => <ResetPasswordPage />, /^new password/i, /confirm password/i],
  ['register', () => <RegisterPage />, /^password/i, /confirm password/i],
  ['setup', () => <AdminStep onNext={vi.fn()} onPrevious={vi.fn()} />, /^password/i, /confirm password/i],
])('%s: the rules and the mismatch belong to their fields', async (_name, page, first, second) => {
  const user = userEvent.setup();
  renderWithProviders(page(), { initialPath: '/x?token=made-up' });
  await fillIn(user, screen.getByLabelText(first), 'made up');
  await fillIn(user, screen.getByLabelText(second), 'other');
  expect(screen.getByLabelText(first)).toHaveAccessibleDescription(/12 characters.*uppercase/i);
  expect(screen.getByLabelText(second)).toHaveAccessibleDescription(/passwords do not match/i);
  expect(screen.getByLabelText(second)).toBeInvalid();
});

it.each([
  ['register', () => <RegisterPage />],
  ['setup', () => <AdminStep onNext={vi.fn()} onPrevious={vi.fn()} />],
])('%s: each rule says whether it is met', async (_name, page) => {
  const user = userEvent.setup();
  renderWithProviders(page());
  await fillIn(user, screen.getByLabelText(/^password/i), 'made up');
  expect(screen.getByLabelText(/^password/i)).toHaveAccessibleDescription(/At least one lowercase letter Met.*At least one uppercase letter Not met/);
});

it('setup: the button that shows the password can be reached with the keyboard', () => {
  renderWithProviders(<AdminStep onNext={vi.fn()} onPrevious={vi.fn()} />);
  for (const button of screen.getAllByRole('button', { name: 'Show password' })) expect(button).not.toHaveAttribute('tabindex', '-1');
});

it('the page of an account without a password here has a main heading', () => {
  useAuthStore.setState({ user: { ...makeUser(), has_local_password: false } });
  renderWithProviders(<ChangePasswordPage />);
  expect(screen.getByRole('heading', { level: 1, name: 'Change your password' })).toBeInTheDocument();
});

// These pages stand outside the app's own frame, which holds the main landmark of every other page.
it.each([
  ['sign-in', () => <LoginPage />],
  ['register', () => <RegisterPage />],
  ['forgot', () => <ForgotPasswordPage />],
  ['reset', () => <ResetPasswordPage />],
  ['change', () => <ChangePasswordPage />],
])('%s: the form is in the main part of the page, below its one heading', async (name, page) => {
  if (name === 'sign-in') useAuthStore.setState({ isAuthenticated: false });
  renderWithProviders(page(), { initialPath: '/x?token=made-up' });
  const main = within(await screen.findByRole('main'));
  expect(main.getByRole('heading', { level: 1 })).toBeInTheDocument();
  expect(main.queryAllByRole('textbox').length + main.queryAllByLabelText(/password/i).length).toBeGreaterThan(0);
});

it('a failed single sign-on is announced', async () => {
  renderWithProviders(<SSOCallbackPage />, { initialPath: '/auth/sso/callback?error=access_denied', routePath: '/auth/sso/callback' });
  expect(await screen.findByRole('alert')).toHaveTextContent('Authentication failed');
});
