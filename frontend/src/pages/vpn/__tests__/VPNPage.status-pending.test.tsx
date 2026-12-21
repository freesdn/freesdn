// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Public CI flake on failed-reads.test.tsx (/vpn, run 50736001927): until the Tailscale and NetBird status reads
 * answered (first try or retries), the overview said "Offline" and "0 peers online", which the server never said.
 * While a status read has no answer the cards say "Checking…".
 */
import { afterEach, beforeEach, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import type { InternalAxiosRequestConfig } from 'axios';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { renderWithProviders } from '@/test-utils';
import VPNPage from '../VPNPage';

const oldAdapter = api.defaults.adapter;
beforeEach(() => {
  api.defaults.adapter = (config: InternalAxiosRequestConfig) => {
    if (/\/vpn\/(tailscale|netbird)\/status\/?$/.test(String(config.url))) return new Promise(() => undefined);
    return demoAxiosAdapter(config);
  };
});
afterEach(() => { api.defaults.adapter = oldAdapter; });

it('says Checking, not Offline, while the overlay status reads have no answer', async () => {
  renderWithProviders(<VPNPage />, { initialPath: '/vpn', routePath: '/vpn/*' });
  expect((await screen.findAllByText('Checking…')).length).toBeGreaterThanOrEqual(2);
  expect(screen.queryAllByText(/^Offline$/)).toHaveLength(0);
  expect(screen.queryAllByText(/^0 peers online$/)).toHaveLength(0);
});
