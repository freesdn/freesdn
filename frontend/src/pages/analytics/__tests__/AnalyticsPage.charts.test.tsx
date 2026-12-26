// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The traffic axis rounded its steps to whole units: 1.36, 2.73, 4.09 and 5.46 TB read "1, 3, 4, 5 TB". */
import { cloneElement, type ReactElement } from 'react';
import type { AxiosResponse, InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { enterpriseAnalytics } from '@/demo/fixtures';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { api } from '@/lib/api/client';
import { renderWithProviders } from '@/test-utils';
import AnalyticsPage from '../AnalyticsPage';

vi.mock('@/hooks/useWebSocket', () => ({ useWebSocket: () => ({}) }));
// Without a layout engine the chart has no size and draws nothing.
vi.mock('recharts', async (original) => ({
  ...(await original<typeof import('recharts')>()),
  ResponsiveContainer: ({ children }: { children: ReactElement<{ width: number; height: number }> }) =>
    cloneElement(children, { width: 600, height: 220 }),
}));

const oldAdapter = api.defaults.adapter;

beforeEach(() => {
  api.defaults.adapter = async (config: InternalAxiosRequestConfig) => {
    const res = (await demoAxiosAdapter(config)) as AxiosResponse;
    return String(config.url).includes('/dashboard/enterprise')
      ? { ...res, data: { ...enterpriseAnalytics, ports: { ...enterpriseAnalytics.ports, total_tx_bytes: 2e12, total_rx_bytes: 6e12 } } }
      : res;
  };
});

afterEach(() => {
  api.defaults.adapter = oldAdapter;
});

it('names the steps of the traffic axis as they are', async () => {
  renderWithProviders(<AnalyticsPage />, { initialPath: '/analytics/traffic', routePath: '/analytics/:tab' });
  const title = await screen.findByText('Traffic breakdown');
  const chart = title.closest('[data-slot="card"], .rounded-lg, .rounded-xl') as HTMLElement;
  // The axis goes to 6e12 bytes in even steps, 1.5e12 bytes (1.4 TB) each.
  expect((await within(chart).findAllByText(/ TB$/)).map((tick) => tick.textContent)).toEqual(['1.4 TB', '2.7 TB', '4.1 TB', '5.5 TB']);
}, 15_000);
