// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The network for a page test: the real page and the real Axios client, with only the answers controlled. A handler
 * returns the reply's body (or a promise of it, to stay loading), or throws `failWith(status, message)`; whatever it does not answer gets an empty list.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { AxiosError } from 'axios';
import { cleanup } from '@testing-library/react';
import { afterEach, beforeEach } from 'vitest';
import { api } from '@/lib/api/client';
import { useSiteStore } from '@/stores/siteStore';
import { useAuthStore, type User } from '@/stores/authStore';

export interface Sent {
  method: string;
  path: string;
  body: unknown;
}

class Refusal {
  constructor(readonly status: number, readonly message: string, readonly type?: string) {}
}

/** Throw this from a handler: the request fails with this status and the backend's error shape. */
export const failWith = (status: number, message: string, type?: string) => new Refusal(status, message, type);

export function fakeApi(handler: (request: Sent) => unknown): { sent: Sent[]; writes: () => Sent[] } {
  const sent: Sent[] = [];
  const oldAdapter = api.defaults.adapter;

  beforeEach(() => {
    sent.length = 0;
    useAuthStore.setState({
      user: { id: 'u1', username: 'u', email: 'u@example.invalid', organization_id: 'o1', role: 'admin', is_active: true, permissions: ['*'], roles: ['admin'] } as unknown as User,
      isAuthenticated: true,
    });
    useSiteStore.setState({ selectedSiteId: null });
    api.defaults.adapter = async (config: InternalAxiosRequestConfig): Promise<AxiosResponse> => {
      const request: Sent = {
        method: (config.method ?? 'get').toUpperCase(),
        path: String(config.url ?? '').replace(/\/$/, ''),
        body: typeof config.data === 'string' ? JSON.parse(config.data) : config.data,
      };
      sent.push(request);
      const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
      try {
        return reply(200, (await handler(request)) ?? { items: [], total: 0 });
      } catch (err) {
        if (!(err instanceof Refusal)) throw err;
        throw new AxiosError('fail', 'ERR_BAD_RESPONSE', config, null, reply(err.status, { error: { code: err.status, message: err.message, type: err.type } }));
      }
    };
  });

  afterEach(() => {
    cleanup();
    api.defaults.adapter = oldAdapter;
    useSiteStore.setState({ selectedSiteId: null });
  });

  return { sent, writes: () => sent.filter((r) => r.method !== 'GET') };
}
