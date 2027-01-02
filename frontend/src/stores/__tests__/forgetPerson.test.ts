// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What was read for one person is gone when the session ends, also when it expired. The list of sites stayed then: it
 * did not count as read for the first time, so the only site of the next person on this browser was not chosen.
 */
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import axios from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '@/lib/api/client';
import { queryClient } from '@/lib/queryClient';
import { useAuthStore } from '../authStore';
import { useSiteStore } from '../siteStore';

const before = { api: api.defaults.adapter, axios: axios.defaults.adapter };
const refuse = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
  throw new AxiosError('no', 'ERR', config, undefined, { config, status: 401, statusText: '', headers: {}, data: {} } as AxiosResponse);
};

beforeEach(() => {
  api.defaults.adapter = refuse;
  axios.defaults.adapter = refuse;
  document.cookie = 'freesdn_csrf=x; path=/';
  useAuthStore.setState({ isAuthenticated: true });
  useSiteStore.setState({ sites: [{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }], selectedSiteId: 'a' });
  queryClient.setQueryData(['devices'], ['of the person before']);
  sessionStorage.setItem('freesdn:search:entry1:Search devices:0', 'typed by the person before');
});
afterEach(() => {
  api.defaults.adapter = before.api;
  axios.defaults.adapter = before.axios;
  document.cookie = 'freesdn_csrf=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT';
  queryClient.clear();
  useSiteStore.setState({ sites: [], selectedSiteId: null });
});

it.each([
  ['expired', () => api.get('/devices/').catch(() => {})],
  ['was ended by signing out', () => useAuthStore.getState().logout()],
])('nothing of the person before is left after a session that %s', async (_how, end) => {
  await end();
  expect(useAuthStore.getState().isAuthenticated).toBe(false);
  expect(queryClient.getQueryData(['devices'])).toBeUndefined();
  expect(useSiteStore.getState().sites).toEqual([]);
  expect(JSON.stringify({ ...sessionStorage })).not.toContain('typed by');
  // The next person has one site.
  useSiteStore.getState().setSites([{ id: 'c', name: 'C' }]);
  expect(useSiteStore.getState().selectedSiteId).toBe('c');
});
