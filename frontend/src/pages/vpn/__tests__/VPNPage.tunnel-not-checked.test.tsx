// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Since c16e0f0e4 a site-to-site tunnel says how its health is judged (`health_check`); "not_checked" is never
 * healthy and never failed, with why in `health_check_reason`. An active tunnel showed only "Active", which reads as
 * up. It now says its health is not checked and why; checked tunnels are unchanged.
 */
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const REASON = 'Not checked: neither gateway reports WireGuard handshakes and no health check address is set.';
const oldAdapter = api.defaults.adapter;
let reason: string | null = REASON;

beforeEach(() => {
  reason = REASON;
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    if (/\/vpn\/tunnels\/?$/.test(String(config.url)) && Array.isArray(res.data?.tunnels)) {
      res.data = {
        ...res.data,
        tunnels: res.data.tunnels.map((tu: Record<string, unknown>, i: number) =>
          i === 0 ? { ...tu, status: 'active', health_check: 'not_checked', health_check_reason: reason } : tu),
      };
    }
    return res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

const render = () => renderWithProviders(<VPNPage />, { initialPath: '/vpn/tunnels', routePath: '/vpn/:tab' });

it('says an active tunnel is not health-checked, and why', async () => {
  render();
  expect(await screen.findByText(REASON)).toBeInTheDocument();
});

it('says it in the page language even when the server sends its English reason (review 2026-12-19)', async () => {
  // The backend always sends a reason with not_checked, so the translated line never showed.
  render();
  expect(await screen.findByText(/Health not checked: FreeSDN cannot tell/)).toBeInTheDocument();
  expect(screen.getByText(REASON)).toBeInTheDocument();
});

it('says so without a reason too', async () => {
  reason = null;
  render();
  expect(await screen.findByText(/Health not checked/)).toBeInTheDocument();
});
