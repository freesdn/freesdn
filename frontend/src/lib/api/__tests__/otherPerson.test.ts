// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * All tabs of a browser have the same cookies. Ann works in one tab; in another one she signs out and Ben signs in. The
 * first tab still shows Ann's page, and what it sent went out as Ben: her half-written form was saved in his name. The
 * real API client and account store run here; only the transport is replaced, by a server that goes by the cookies.
 */
import axios, { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { leavePage } from '@/lib/leavePage';
import { hasOtherPersonCome } from '@/lib/otherPerson';
import { queryClient } from '@/lib/queryClient';
import { hasUnsavedEdits, watchField } from '@/lib/unsavedEdits';
import { useAuthStore } from '@/stores/authStore';
import { makeUser } from '@/test-utils/factories';
import { api, watchOtherTabs } from '../client';

const ann = makeUser();
const ben = makeUser();
const TYPED = 'Rack 4, second shelf';

let turn = 0;
/** What the browser holds: a new `freesdn_csrf` with each sign-in and renewal. */
let holder: { id: string } | null;
/** The access cookie has run out; only a renewal helps. */
let expired: boolean;
let asked: { path: string; token?: string; as?: string }[];
let answersWho: number | 'none';
const cookie = () => /freesdn_csrf=([^;]*)/.exec(document.cookie)?.[1];
const signIn = (who: { id: string } | null) => {
  holder = who;
  document.cookie = who ? `freesdn_csrf=turn-${++turn}; path=/` : 'freesdn_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
};
/** What the other tab leaves behind for this one to notice. */
const otherTabWrites = () => window.dispatchEvent(new StorageEvent('storage', { key: 'auth-store' }));
const toFront = () => document.dispatchEvent(new Event('visibilitychange'));

const transport = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
  const path = (config.url ?? '').replace(/^.*\/api\/v1/, '');
  asked.push({ path, token: config.headers['X-CSRF-Token'] as string | undefined, as: holder?.id });
  const answer = (status: number, data: unknown) => {
    const response = { config, status, statusText: '', headers: {}, data } as AxiosResponse;
    if (status >= 400) throw new AxiosError('failed', 'ERR', config, undefined, response);
    return response;
  };
  if (path === '/auth/me' && answersWho !== 200) {
    if (answersWho === 'none') throw new AxiosError('Network Error', 'ERR_NETWORK', config);
    return answer(answersWho, {});
  }
  if (!holder) return answer(401, { detail: 'Not authenticated' });
  if (path === '/auth/refresh') { expired = false; signIn(holder); return answer(200, {}); }
  if (expired) return answer(401, { detail: 'Token has expired' });
  return answer(200, path === '/auth/me' ? holder : { items: [] });
};
const before = { api: api.defaults.adapter, axios: axios.defaults.adapter };
const reload = vi.spyOn(leavePage, 'reload').mockImplementation(() => {});
let field: HTMLTextAreaElement;
let stopWatching: () => void;
const paths = () => asked.map((a) => a.path);
/** Ann's page is gone, with a word and without her text, and nothing of it reached the server. */
const annsPageIsGone = () => {
  expect(reload).toHaveBeenCalledTimes(1);
  expect(hasOtherPersonCome()).toBe(true);
  expect(hasUnsavedEdits()).toBe(false);
  expect(JSON.stringify([{ ...localStorage }, { ...sessionStorage }])).not.toMatch(new RegExp(`${TYPED}|${ann.id}`));
  expect(paths().filter((path) => !path.startsWith('/auth/'))).toEqual([]);
};

beforeEach(async () => {
  api.defaults.adapter = transport; axios.defaults.adapter = transport;
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{}')));
  sessionStorage.clear(); reload.mockClear();
  asked = []; expired = false; answersWho = 200;
  signIn(ann);
  useAuthStore.setState({ user: ann, isAuthenticated: true, endedNotice: null, _isHydrated: true, _isAuthInitialized: true });
  stopWatching = watchOtherTabs();
  // Ann's page has read something and she has begun to type.
  await api.get('/devices/');
  document.body.innerHTML = '<form><textarea></textarea></form>';
  field = document.querySelector('textarea')!;
  watchField(field); field.value = TYPED;
  expect(hasUnsavedEdits()).toBe(true);
  asked = [];
});
afterEach(() => {
  stopWatching();
  api.defaults.adapter = before.api; axios.defaults.adapter = before.axios;
  signIn(null); document.body.innerHTML = ''; queryClient.clear(); vi.unstubAllGlobals();
});

it('sends neither a save nor a read of the page before in the new name', async () => {
  signIn(ben);
  const results = await Promise.allSettled([api.post('/sites/', { name: TYPED }), api.get('/devices/'), api.delete('/sites/1')]);
  expect(results.map((r) => r.status)).toEqual(['rejected', 'rejected', 'rejected']);
  expect(paths()).toEqual(['/auth/me']);
  annsPageIsGone();
  // The page is still there for a moment. It asks nothing more.
  await expect(api.put('/sites/1', {})).rejects.toBeTruthy();
  expect(paths()).toEqual(['/auth/me']);
  expect(reload).toHaveBeenCalledTimes(1);
});

it('does not send a save again after a renewal that brought the cookies of somebody else', async () => {
  // Ben signs in while the save is on its way with the old cookie, which has run out.
  expired = true;
  const { adapter } = api.defaults;
  api.defaults.adapter = async (config) => {
    api.defaults.adapter = adapter;
    asked.push({ path: String(config.url), as: ann.id });
    signIn(ben);
    throw new AxiosError('failed', 'ERR', config, undefined, { config, status: 401, statusText: '', headers: {}, data: {} });
  };
  await expect(api.post('/sites/', { name: TYPED })).rejects.toBeTruthy();
  expect(asked.filter((a) => a.path === '/sites/').map((a) => a.as)).toEqual([ann.id]);
  asked = asked.filter((a) => a.path !== '/sites/');
  annsPageIsGone();
});

it('sends a save with the cookie it asked about, so that the server refuses it when that changes on the way', async () => {
  signIn(ann);
  const checked = cookie();
  const read = vi.spyOn(document, 'cookie', 'get');
  // Read before the question, with it and after its answer; from then on another person is signed in.
  for (let i = 0; i < 3; i++) read.mockReturnValueOnce(`freesdn_csrf=${checked}`);
  read.mockReturnValue('freesdn_csrf=of-somebody-else');
  await api.post('/sites/', {});
  read.mockRestore();
  expect(asked[asked.length - 1]).toMatchObject({ path: '/sites/', token: checked });
});

it('goes on without a word when the same person has new cookies from another tab', async () => {
  signIn(ann);
  await api.post('/sites/', {});
  await api.get('/devices/');
  expect(paths()).toEqual(['/auth/me', '/sites/', '/devices/']);
  expect(asked[1].token).toBe(cookie());
  expect(reload).not.toHaveBeenCalled();
  expect(hasOtherPersonCome()).toBe(false);
});

it.each([['another tab says so, also while this one is in the background', otherTabWrites], ['it comes to the front', toFront]])('does not wait for a request: %s', async (_name, sign) => {
  signIn(ben);
  sign();
  await vi.waitFor(() => expect(reload).toHaveBeenCalled());
  annsPageIsGone();
});

it('shows the sign-in page as soon as another tab has signed out', async () => {
  signIn(null);
  otherTabWrites();
  await vi.waitFor(() => expect(useAuthStore.getState()).toMatchObject({ user: null, isAuthenticated: false, endedNotice: 'sessionEnded' }));
  expect(hasUnsavedEdits()).toBe(false);
  expect(asked).toEqual([]);
});

it('does nothing on a sign of life of another tab when nobody else has come', async () => {
  otherTabWrites(); toFront();
  await new Promise((resolve) => setTimeout(resolve, 20));
  expect(asked).toEqual([]);
  expect(hasUnsavedEdits()).toBe(true);
});

it('"Sign out" on the page before does not sign the new person out', async () => {
  signIn(ben);
  const bens = cookie();
  await useAuthStore.getState().logout();
  expect(cookie()).toBe(bens);
  annsPageIsGone();
});

it.each<[number | 'none']>([['none'], [503], [429]])('sends nothing and signs nobody out when the server does not say who it is (%s)', async (status) => {
  signIn(ann);
  answersWho = status;
  await expect(api.post('/sites/', { name: TYPED })).rejects.toBeTruthy();
  expect(paths()).toEqual(['/auth/me']);
  expect(hasUnsavedEdits()).toBe(true);
  expect(useAuthStore.getState().user).toBe(ann);
  expect(reload).not.toHaveBeenCalled();
  answersWho = 200;
  await api.post('/sites/', { name: TYPED });
  expect(paths()).toEqual(['/auth/me', '/auth/me', '/sites/']);
});

it('renews first when the access has run out, and then sends the request itself', async () => {
  signIn(ann); expired = true;
  // The answer to the request, not that to the question before it.
  expect((await api.get('/devices/')).data).toEqual({ items: [] });
  expect(paths()).toEqual(['/auth/me', '/auth/refresh', '/auth/me', '/devices/']);
});

it('never gives the answer about the account to a request that was held back', async () => {
  signIn(ann);
  const refusals = [401, 401];
  const { adapter } = axios.defaults;
  const refusesTwice = async (config: InternalAxiosRequestConfig) => {
    answersWho = config.url === '/auth/me' ? refusals.shift() ?? 200 : 200;
    return transport(config);
  };
  axios.defaults.adapter = refusesTwice; api.defaults.adapter = refusesTwice;
  await expect(api.get('/devices/')).rejects.toMatchObject({ response: { status: 401 } });
  expect(paths()).toEqual(['/auth/me', '/auth/refresh', '/auth/me']);
  expect(useAuthStore.getState().user).toBeNull();
  axios.defaults.adapter = adapter;
});
