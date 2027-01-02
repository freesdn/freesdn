// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A PTZ Stop is sent so that it arrives although the page is being closed. In a browser an ordinary request was dropped
 * there every time, and a camera without a time limit of its own turned to its end.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '../client';
import { camerasApi } from '../cameras';

const oldAdapter = api.defaults.adapter;
const configs: InternalAxiosRequestConfig[] = [];
const fetched: boolean[] = [];
const tokens: (string | null)[] = [];
api.interceptors.request.use((config) => { configs.push(config); return config; });

beforeEach(() => {
  configs.length = 0;
  fetched.length = 0;
  tokens.length = 0;
  vi.stubGlobal('fetch', vi.fn(async (request: Request, init?: RequestInit) => {
    fetched.push(Boolean(init?.keepalive ?? request.keepalive));
    tokens.push(new Headers(init?.headers ?? request.headers).get('X-CSRF-Token'));
    return new Response('{"success":true}', { status: 200, headers: { 'content-type': 'application/json' } });
  }));
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
  vi.unstubAllGlobals();
});

it('sends a Stop with keepalive', async () => {
  api.defaults.adapter = ['xhr', 'http', 'fetch'];
  await camerasApi.ptzControl('cam', 'stop', 50);
  expect(fetched).toEqual([true]);
  expect(configs[0].params).toEqual({ action: 'stop', speed: 50, preset: undefined });
});

it('sends the token the server asks of every change with it', async () => {
  // Without it the server refuses the Stop (403), and nobody is there to see that.
  document.cookie = 'freesdn_csrf=token-1';
  try {
    api.defaults.adapter = ['xhr', 'http', 'fetch'];
    await camerasApi.ptzControl('cam', 'stop', 50);
    expect(tokens).toEqual(['token-1']);
  } finally {
    document.cookie = 'freesdn_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT';
  }
});

it('leaves a move, and a page with an adapter of its own, as they are', async () => {
  const own = vi.fn(async (config: InternalAxiosRequestConfig) => ({ config, data: {}, status: 200, statusText: 'OK', headers: {} }));
  api.defaults.adapter = own;
  await camerasApi.ptzControl('cam', 'left', 50);
  await camerasApi.ptzControl('cam', 'stop', 50);
  expect(own).toHaveBeenCalledTimes(2);
  expect(configs.map((config) => config.fetchOptions)).toEqual([undefined, undefined]);
  expect(fetched).toEqual([]);
});

