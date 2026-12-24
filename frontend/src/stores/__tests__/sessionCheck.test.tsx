// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * E1220: any error of the account read at the page start showed the sign-in page, also a 429 at the request limit or a
 * 502 while the server restarts. Only a "no" of the server ends the session now. The real API client runs here; only
 * its transport is replaced.
 */
import axios, { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { useEffect } from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ProtectedRoute } from '@/components/auth/ProtectedRoute';
import { api } from '@/lib/api/client';
import '@/lib/queryClient'; // the API client loads it when a session ends; loaded before, no real time is needed
import { useAuthStore, useInitAuth } from '@/stores/authStore';
import { makeUser } from '@/test-utils/factories';

type Answer = number | 'none';
const answers: Record<string, Answer[]> = {};
const asked: string[] = [];
let headers: Record<string, string> = {};
const transport = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
  const path = (config.url ?? '').replace(/^.*\/api\/v1/, '');
  asked.push(path);
  const queue = answers[path] ?? [200];
  const status = queue.length > 1 ? queue.shift()! : queue[0];
  if (status === 'none') throw new AxiosError('Network Error', 'ERR_NETWORK', config);
  const response = { config, status, statusText: '', headers, data: path === '/auth/me' && status === 200 ? makeUser() : {} } as AxiosResponse;
  if (status >= 400) throw new AxiosError('failed', 'ERR', config, undefined, response);
  return response;
};
const before = { api: api.defaults.adapter, axios: axios.defaults.adapter };

function Start() {
  const { initAuth } = useInitAuth();
  useEffect(() => { void initAuth(); }, [initAuth]);
  return null;
}
const start = () => render(
  <MemoryRouter initialEntries={['/devices']}>
    <Start />
    <Routes>
      <Route path="/devices" element={<ProtectedRoute><h1>Devices</h1></ProtectedRoute>} />
      <Route path="/login" element={<h1>Sign-in page</h1>} />
    </Routes>
  </MemoryRouter>,
);
const heading = () => screen.queryByRole('heading')?.textContent ?? null;
const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });

beforeEach(() => {
  vi.useFakeTimers();
  api.defaults.adapter = transport; axios.defaults.adapter = transport;
  document.cookie = 'freesdn_csrf=x; path=/';
  for (const key of Object.keys(answers)) delete answers[key];
  asked.length = 0; headers = {};
  useAuthStore.setState({ user: null, isAuthenticated: true, isLoading: false, _isHydrated: true, _isAuthInitialized: false, sessionWait: null });
});
afterEach(async () => {
  useAuthStore.setState({ _isAuthInitialized: true });
  await vi.advanceTimersByTimeAsync(61_000);
  vi.useRealTimers();
  api.defaults.adapter = before.api; axios.defaults.adapter = before.axios;
  document.cookie = 'freesdn_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
});

it('waits as long as the server says at the request limit, then opens the page', async () => {
  answers['/auth/me'] = [429, 200]; headers = { 'retry-after': '7' };
  start(); await pass(0);
  expect(heading()).toBe('Waiting for the FreeSDN server');
  expect(screen.getByText('Next try in 7 s')).toBeInTheDocument();
  await pass(6_000);
  expect(asked).toEqual(['/auth/me']);
  await pass(1_000);
  expect(heading()).toBe('Devices');
  expect(asked).toEqual(['/auth/me', '/auth/me']);
});

it.each<Answer>([500, 502, 503, 504, 'none'])('does not sign out on %s, and asks again after longer and longer waits', async (answer) => {
  answers['/auth/me'] = [answer, answer, 200];
  start(); await pass(0);
  expect(heading()).toBe('Waiting for the FreeSDN server');
  await pass(2_000);
  expect(screen.getByText('Next try in 5 s')).toBeInTheDocument();
  await pass(5_000);
  expect(heading()).toBe('Devices');
});

it('shows the sign-in page when the server says no', async () => {
  answers['/auth/me'] = [401]; answers['/auth/refresh'] = [401];
  start(); await pass(0);
  expect(heading()).toBe('Sign-in page');
  expect(asked).toEqual(['/auth/me', '/auth/refresh']);
});

it('waits when the sign-in could not be renewed because the server restarts', async () => {
  answers['/auth/me'] = [401, 401, 200]; answers['/auth/refresh'] = [502, 200];
  start(); await pass(0);
  expect(heading()).toBe('Waiting for the FreeSDN server');
  await pass(2_000);
  expect(heading()).toBe('Devices');
});

it('asks at once on request, and lets the person sign in again', async () => {
  answers['/auth/me'] = [502];
  start(); await pass(0);
  fireEvent.click(screen.getByRole('button', { name: 'Try now' })); await pass(0);
  expect(asked).toHaveLength(2);
  fireEvent.click(screen.getByRole('button', { name: 'Sign in again' })); await pass(0);
  expect(heading()).toBe('Sign-in page');
  await pass(60_000);
  expect(asked).toHaveLength(2);
});

it.each<[Answer, boolean]>([[503, true], [429, true], ['none', true], [401, false]])('a read whose renewal gets %s keeps the session: %s', async (answer, kept) => {
  useAuthStore.setState({ user: makeUser(), _isAuthInitialized: true });
  answers['/devices/'] = [401]; answers['/auth/refresh'] = [answer];
  await expect(api.get('/devices/')).rejects.toBeTruthy();
  expect(useAuthStore.getState().isAuthenticated).toBe(kept);
  expect(!!useAuthStore.getState().user).toBe(kept);
  useAuthStore.setState({ user: makeUser(), isAuthenticated: true });
  expect(await useAuthStore.getState().refreshSession()).toBe(kept);
});

it('waits for the account after a sign-in too, instead of pages that say Access denied', async () => {
  useAuthStore.setState({ isAuthenticated: false, _isAuthInitialized: true });
  answers['/auth/me'] = [429, 429, 200]; headers = { 'retry-after': '1' };
  await act(async () => { await useAuthStore.getState().login({ login: 'a', password: 'b' }); });
  start(); await pass(0);
  expect(heading()).toBe('Waiting for the FreeSDN server');
  await pass(1_000);
  expect(heading()).toBe('Devices');
  expect(useAuthStore.getState().user).not.toBeNull();
});
