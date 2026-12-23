// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The real Axios client over canned answers, with a log of what was sent. Restores itself after each test. */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { act, cleanup, configure } from '@testing-library/react';
import { afterEach, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { useAuthStore, type User } from '@/stores/authStore';

export type Answer = unknown | ((config: InternalAxiosRequestConfig) => unknown);

/** An answer with a status other than 200. */
export class Status {
  constructor(public code: number, public data: unknown = { error: { code, message: `HTTP ${code}` } }) {}
}

export interface Sent { method: string; url: string; params: Record<string, unknown>; body: unknown }

const realAdapter = api.defaults.adapter;

// These render whole pages: the first one takes seconds on a busy machine.
configure({ asyncUtilTimeout: 5_000 });
vi.setConfig({ testTimeout: 20_000 });

export function stubApi(answers: Record<string, Answer>) {
  const sent: Sent[] = [];
  api.defaults.adapter = async (config) => {
    const method = (config.method ?? 'get').toUpperCase();
    const url = config.url ?? '';
    sent.push({ method, url, params: (config.params ?? {}) as Record<string, unknown>, body: typeof config.data === 'string' ? JSON.parse(config.data) : config.data });
    const entry = answers[`${method} ${url}`] ?? answers[url];
    const value = await (typeof entry === 'function' ? (entry as (c: InternalAxiosRequestConfig) => unknown)(config) : entry);
    const status = value instanceof Status ? value.code : 200;
    const response = { config, data: value instanceof Status ? value.data : (value ?? {}), status, statusText: String(status), headers: {} } as AxiosResponse;
    if (status >= 400) throw new AxiosError(`Request failed with status code ${status}`, 'ERR_BAD_RESPONSE', config, null, response);
    return response;
  };
  return { answers, sent, writes: () => sent.filter((s) => s.method !== 'GET') };
}

export function signIn(role = 'admin', permissions = ['*']) {
  useAuthStore.setState({
    user: { id: 'u', username: 'u', organization_id: 'o', role, is_org_admin: role === 'admin', is_active: true, permissions, roles: [role] } as unknown as User,
    isAuthenticated: true,
  });
}

/** Lets open promises and effects finish. */
export const settle = (ms = 0) => act(async () => { await new Promise((r) => setTimeout(r, ms)); });

afterEach(() => {
  cleanup();
  api.defaults.adapter = realAdapter;
});
