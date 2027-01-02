// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The server takes each renewal token once, and all tabs of a browser hold the same one. When two renewed at the same
 * time, the second was refused and its person was signed out, although the session was good. The requests of a tab and
 * its event connection renewed on their own as well. The real API client runs here; only its transport is replaced.
 */
import axios, { AxiosError, CanceledError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '../client';
import '@/lib/queryClient'; // the API client loads it when a session ends; loaded before, no real time is needed
import { useAuthStore } from '@/stores/authStore';
import { makeUser } from '@/test-utils/factories';

const USED = 'Refresh token has already been used';
const GONE = 'Invalid refresh token';
const me = makeUser();
const asked: string[] = [];
/** The tokens the saves went out with. */
const sent: string[] = [];
let access = false; // does the browser hold an access cookie that is still good
let refusal: string | null = null;
/** How long the server takes to refuse a question about the account without a good access cookie; null: it answers. */
let meRefusedAfter: number | null = null;
/** Paths that get no answer at all. */
let hangs: string[] = [];
const count = (path: string) => asked.filter((a) => a === path).length;
const csrf = (value: string) => { document.cookie = `freesdn_csrf=${value}; path=/`; };
/** The answer to the other tab arrives: the cookies are the browser's, so this tab has them too. */
const otherTabRenewed = () => { access = true; csrf('of-the-other-tab'); };

const transport = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
  const path = (config.url ?? '').replace(/^.*\/api\/v1/, '');
  asked.push(path);
  const answer = (status: number, data: unknown) => {
    const response = { config, status, statusText: '', headers: {}, data } as AxiosResponse;
    if (status >= 400) throw new AxiosError('failed', 'ERR', config, undefined, response);
    return response;
  };
  if (hangs.includes(path)) return new Promise((_, reject) => { config.signal?.addEventListener?.('abort', () => reject(new CanceledError())); });
  if (path === '/auth/me' && meRefusedAfter !== null && !access) {
    await new Promise((resolve) => setTimeout(resolve, meRefusedAfter!));
    return answer(401, { error: { code: 401, message: 'Token has expired' } });
  }
  if (path === '/auth/refresh') {
    await new Promise((resolve) => setTimeout(resolve, 100));
    if (refusal) return answer(401, { error: { code: 401, message: refusal } });
    otherTabRenewed();
    return answer(200, {});
  }
  if (path === '/sites/') sent.push(config.headers['X-CSRF-Token'] as string);
  if (!access && path !== '/auth/me') return answer(401, { error: { code: 401, message: 'Token has expired' } });
  return answer(200, path === '/auth/me' ? me : { items: [] });
};
const before = { api: api.defaults.adapter, axios: axios.defaults.adapter };
const pass = (ms: number) => vi.advanceTimersByTimeAsync(ms);
const outcome = (request: Promise<unknown>) => {
  const seen = { state: 'waiting' };
  request.then(() => { seen.state = 'answered'; }, () => { seen.state = 'refused'; });
  return seen;
};

beforeEach(() => {
  vi.useFakeTimers();
  api.defaults.adapter = transport; axios.defaults.adapter = transport;
  csrf('old'); asked.length = 0; sent.length = 0; access = false; refusal = null; meRefusedAfter = null; hangs = [];
  useAuthStore.setState({ user: me, isAuthenticated: true, endedNotice: null, _isHydrated: true, _isAuthInitialized: true });
});
afterEach(() => {
  vi.useRealTimers();
  api.defaults.adapter = before.api; axios.defaults.adapter = before.axios;
  document.cookie = 'freesdn_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
});

it('renews once for all requests of a tab and its event connection', async () => {
  const seen = [outcome(api.get('/devices/')), outcome(api.post('/sites/', {})), outcome(useAuthStore.getState().refreshSession())];
  await pass(500);
  expect(seen.map((s) => s.state)).toEqual(['answered', 'answered', 'answered']);
  expect(count('/auth/refresh')).toBe(1);
  expect(useAuthStore.getState().isAuthenticated).toBe(true);
});

it('is not signed out by the answer to a question from before a renewal that worked', async () => {
  meRefusedAfter = 10;
  const first = outcome(api.get('/devices/'));
  await pass(50); // refused, and the renewal is under way
  expect(count('/auth/refresh')).toBe(1);
  meRefusedAfter = 200; // the question of a poll, asked with the old cookies and answered after the renewal
  const poll = outcome(api.get('/alerts/'));
  await pass(1_000);
  expect([first.state, poll.state]).toEqual(['answered', 'answered']);
  expect(useAuthStore.getState().isAuthenticated).toBe(true);
  expect(count('/auth/refresh')).toBe(1);
});

it.each([['the question whose cookies these are', '/auth/me'], ['the renewal', '/auth/refresh']])('signs out within five seconds when %s gets no answer', async (_what, path) => {
  hangs = [path];
  const done = outcome(useAuthStore.getState().logout());
  await pass(4_900);
  expect(done.state).toBe('waiting');
  await pass(200);
  vi.useRealTimers();
  await vi.waitFor(() => expect(done.state).toBe('answered'));
  expect(useAuthStore.getState()).toMatchObject({ user: null, isAuthenticated: false, endedNotice: 'serverNotTold' });
  expect(document.cookie).not.toContain('freesdn_csrf=old');
  // The next person does not wait for what is still open of the one before.
  hangs = [];
  csrf('of-the-next'); access = true;
  useAuthStore.setState({ user: me, isAuthenticated: true });
  await expect(api.get('/devices/')).resolves.toMatchObject({ status: 200 });
});

it('a request that was open at the sign-out does not sign the person in again', async () => {
  hangs = ['/auth/logout', '/devices/'];
  let refuse = () => {};
  const inner = transport;
  api.defaults.adapter = async (config) => (config.url === '/devices/'
    ? new Promise<AxiosResponse>((_, reject) => { refuse = () => reject(new AxiosError('failed', 'ERR', config, undefined, { config, status: 401, statusText: '', headers: {}, data: { error: { code: 401, message: 'Token has expired' } } } as AxiosResponse)); })
    : inner(config));
  access = true;
  const poll = outcome(api.get('/devices/'));
  await pass(10);
  const done = outcome(useAuthStore.getState().logout());
  await pass(5_200);
  vi.useRealTimers();
  await vi.waitFor(() => expect(done.state).toBe('answered'));
  expect(useAuthStore.getState()).toMatchObject({ user: null, endedNotice: 'serverNotTold' });
  refuse();
  await vi.waitFor(() => expect(poll.state).toBe('refused'));
  // It brought new cookies, and the next one to load the page was signed in as the person who had left.
  expect(count('/auth/refresh')).toBe(0);
  expect(document.cookie).not.toMatch(/freesdn_csrf=[^;]/);
  expect(useAuthStore.getState().endedNotice).toBe('serverNotTold');
});

it('waits for the new cookies when another tab was faster, and sends the request again', async () => {
  refusal = USED;
  const seen = outcome(api.post('/sites/', {}));
  await pass(1500);
  expect(seen.state).toBe('waiting');
  otherTabRenewed();
  await pass(500);
  expect(seen.state).toBe('answered');
  expect(sent).toEqual(['old', 'of-the-other-tab']);
  expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true });
});

it('waits too when the first renewal is over and the server no longer knows that there was one', async () => {
  refusal = GONE;
  const seen = outcome(api.post('/sites/', {}));
  await pass(1000);
  expect(seen.state).toBe('waiting');
  otherTabRenewed();
  await pass(500);
  expect(seen.state).toBe('answered');
  expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: true });
});

it.each([[USED, 11_000], [GONE, 3_500]])('ends the session when no new cookies come: %s', async (message, ms) => {
  refusal = message;
  const seen = outcome(api.get('/devices/'));
  await pass(ms);
  expect(seen.state).toBe('refused');
  expect(useAuthStore.getState()).toMatchObject({ isAuthenticated: false, endedNotice: 'sessionEnded' });
});

it('ends the session at once when the server says no for another reason', async () => {
  refusal = 'Session has been revoked';
  const seen = outcome(api.get('/devices/'));
  await pass(200);
  expect(seen.state).toBe('refused');
  expect(useAuthStore.getState().isAuthenticated).toBe(false);
});
