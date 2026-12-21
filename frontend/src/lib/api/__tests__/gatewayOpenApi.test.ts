// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The Omada Open API site list takes the access token in the X-Omada-Access-Token header. The helper sent it as an
 * `access_token` query parameter, which the backend refuses (400) since the 2026-12-12 security review: access
 * logs keep the address.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { api } from '../client';
import { gatewayOpenApi } from '../gatewayOpenApi';

const oldAdapter = api.defaults.adapter;
let seen: InternalAxiosRequestConfig | null = null;

beforeEach(() => {
  seen = null;
  api.defaults.adapter = async (config) => {
    seen = config;
    return { config, data: { items: [] }, status: 200, statusText: '200', headers: {} } as AxiosResponse;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('sends the Omada token in its header, never in the address', async () => {
  await gatewayOpenApi.listSites('55555555-5555-4555-8555-555555555555', 'synthetic-omada-token', { page: 2 });
  expect(seen).not.toBeNull();
  const config = seen as unknown as InternalAxiosRequestConfig;
  expect(config.headers['X-Omada-Access-Token']).toBe('synthetic-omada-token');
  expect(config.params).toEqual({ page: 2 });
  expect(api.getUri(config)).not.toContain('synthetic-omada-token');
});
