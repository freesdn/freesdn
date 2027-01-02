// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * When the server ends a sign-in, the sign-in page opens in place of the page somebody worked on. It did not say why,
 * and a half filled form went without a word.
 */
import axios, { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { act, fireEvent, renderHook, screen } from '@testing-library/react';
import { Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { hasUnsavedEdits, useUnsavedEditsWarning } from '@/hooks/useUnsavedEditsWarning';
import { api } from '@/lib/api/client';
import { queryClient } from '@/lib/queryClient';
import { checkSession, useAuthStore, useInitAuth, type User } from '@/stores/authStore';
import { renderWithProviders } from '@/test-utils';
import { LoginPage } from '../LoginPage';
import { ProtectedRoute } from '../ProtectedRoute';

vi.mock('@/components/auth/SSOLoginButtons', () => ({ default: () => null }));

const TYPED = 'Rack 4, second shelf';
const SECRET = 'typed-password-1';
const ENDED = 'Your sign-in has ended, and text that was not saved is gone. Sign in again.';
const before = { api: api.defaults.adapter, axios: axios.defaults.adapter };
let asked: string[];
/** What the server answers to a sign-out. */
let signOut: number | 'none';
const NOT_TOLD = 'The server did not answer, so you are signed out in this browser only. On a shared computer, sign in and sign out again when the server is back.';

function SiteForm() {
  useUnsavedEditsWarning();
  return <form><textarea aria-label="Description" /><input type="password" aria-label="Password" /></form>;
}

beforeEach(() => {
  asked = []; signOut = 401;
  vi.stubGlobal('fetch', vi.fn(async () => new Response(JSON.stringify({ is_complete: true }))));
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    asked.push(`${config.method} ${config.url}`);
    const answer = (status: number) => ({ config, status, statusText: '', headers: {}, data: { detail: 'Not authenticated' } }) as AxiosResponse;
    if (config.url?.includes('/auth/logout')) {
      if (signOut === 'none') throw new AxiosError('Network Error', 'ERR_NETWORK', config);
      if (signOut < 400) return answer(signOut);
      throw new AxiosError('no', 'ERR', config, undefined, answer(signOut));
    }
    if (config.url?.includes('/auth/me') && signOut !== 401) return { ...answer(200), data: { id: 'ann' } };
    throw new AxiosError('no', 'ERR', config, undefined, answer(401));
  };
  axios.defaults.adapter = api.defaults.adapter;
  document.cookie = 'freesdn_csrf=x; path=/';
  useAuthStore.setState({ user: { id: 'ann', email: 'ann@example.test', role: 'admin' } as unknown as User, isAuthenticated: true, isLoading: false, _isHydrated: true, _isAuthInitialized: true, endedNotice: null });
});
afterEach(() => {
  api.defaults.adapter = before.api; axios.defaults.adapter = before.axios;
  document.cookie = 'freesdn_csrf=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT';
  vi.unstubAllGlobals(); queryClient.clear(); useAuthStore.setState({ user: null, isAuthenticated: false, endedNotice: null });
});

const show = () => {
  renderWithProviders(
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="*" element={<ProtectedRoute><SiteForm /></ProtectedRoute>} />
    </Routes>,
  );
  for (const [label, value] of [['Description', TYPED], ['Password', SECRET]]) {
    fireEvent.focusIn(screen.getByLabelText(label));
    fireEvent.change(screen.getByLabelText(label), { target: { value } });
  }
  queryClient.setQueryData(['devices'], ['of this person']);
  expect(hasUnsavedEdits()).toBe(true);
};

it('the page goes with what was typed, and the sign-in page says so', async () => {
  show();
  await act(async () => { await api.get('/devices/').catch(() => {}); });
  await screen.findByRole('heading', { name: 'Welcome back' });
  expect(screen.getByRole('status')).toHaveTextContent(ENDED);
  expect(hasUnsavedEdits()).toBe(false);
  expect(queryClient.getQueryData(['devices'])).toBeUndefined();
  const kept = document.documentElement.outerHTML + JSON.stringify([{ ...localStorage }, { ...sessionStorage }, document.cookie, window.location.href, window.history.state]);
  expect(kept).not.toContain(TYPED);
  expect(kept).not.toContain(SECRET);
  // Signing out on the server could end the good session of another tab, which has the same cookies.
  expect(asked.filter((a) => a.includes('/auth/'))).toEqual(['get /auth/me', 'post /auth/refresh']);
});

it('says nothing of the kind to somebody who signed out', async () => {
  signOut = 200;
  show();
  await act(async () => { await useAuthStore.getState().logout(); });
  await screen.findByRole('heading', { name: 'Welcome back' });
  expect(screen.queryByRole('status')).toBeNull();
});

it('says nothing of the kind when the browser is opened again: no page was open, so no text is gone', async () => {
  // All that is kept of the last time.
  useAuthStore.setState({ user: null, isAuthenticated: true, _isAuthInitialized: false });
  renderWithProviders(
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="*" element={<ProtectedRoute><SiteForm /></ProtectedRoute>} />
    </Routes>,
  );
  await act(async () => { await checkSession(); });
  await screen.findByRole('heading', { name: 'Welcome back' });
  expect(screen.queryByRole('status')).toBeNull();
});

const signedOut = async () => {
  show();
  await act(async () => { await useAuthStore.getState().logout(); });
  await screen.findByRole('heading', { name: 'Welcome back' });
};

it.each([['no answer', 'none' as const], ['a server that restarts', 502]])('with %s the browser is signed out all the same, and the sign-in page says what is still open', async (_name, status) => {
  signOut = status;
  await signedOut();
  expect(screen.getByRole('status')).toHaveTextContent(NOT_TOLD);
  // The page asks for this cookie when it is loaded again: with it, the next person here was signed in.
  expect(document.cookie).not.toContain('freesdn_csrf');
  useAuthStore.setState({ isAuthenticated: true, _isAuthInitialized: false });
  asked = [];
  const { result } = renderHook(() => useInitAuth());
  await act(async () => { await result.current.initAuth(); });
  expect(asked).toEqual([]);
  expect(useAuthStore.getState()).toMatchObject({ user: null, isAuthenticated: false });
});

it('says it also when the server takes every question and answers none', async () => {
  vi.stubGlobal('fetch', vi.fn(() => new Promise(() => {})));
  signOut = 'none';
  await signedOut();
  expect(screen.getByRole('status')).toHaveTextContent(NOT_TOLD);
});

it('says nothing when the sign-in had ended already', async () => {
  signOut = 401;
  await signedOut();
  expect(screen.queryByRole('status')).toBeNull();
});
