// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Error-state sweep of 2026-12-19 (every read failing, demo sweep hook): the traffic widget said "No traffic data
 * available" and the camera widget "No cameras configured" when their reads had failed. A failed read is not an
 * empty one; the empty texts stay for a server that answered with nothing.
 */
import { afterEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import DashboardPage from '@/pages/dashboard/DashboardPage';
import { renderWithProviders } from '@/test-utils';

const { state, answer } = vi.hoisted(() => {
  const state = { fail: true };
  return { state, answer: (data: unknown) => vi.fn(() => (state.fail ? Promise.reject(new Error('503')) : Promise.resolve({ data }))) };
});

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    analyticsApi: {
      getDashboardSummary: answer({}),
      getEnterpriseAnalytics: answer({}),
      getAlerts: answer({ items: [], total: 0 }),
    },
    systemApi: { getHealth: answer({ status: 'ok', checks: [] }), getInfo: answer({}) },
    camerasApi: { getAll: answer({ items: [] }) },
    enterpriseApi: { getOrgHealth: answer({}) },
    alertRulesApi: { listAlerts: answer({ alerts: [], total: 0 }) },
  };
});
vi.mock('@/lib/api/sites', () => ({ sitesApiV2: { getAll: vi.fn().mockResolvedValue({ data: { items: [] } }) } }));

afterEach(() => { state.fail = true; });

it('says the traffic and camera reads failed, not that there is nothing', async () => {
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Could not load traffic data.', undefined, { timeout: 5000 })).toBeInTheDocument();
  expect(await screen.findByText('Could not load the cameras.', undefined, { timeout: 5000 })).toBeInTheDocument();
  expect(screen.queryByText('No traffic data available')).toBeNull();
  expect(screen.queryByText('No cameras configured')).toBeNull();
});

it('keeps the empty texts when the server answered with nothing', async () => {
  state.fail = false;
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('No traffic data available', undefined, { timeout: 5000 })).toBeInTheDocument();
  expect(await screen.findByText('No cameras configured', undefined, { timeout: 5000 })).toBeInTheDocument();
});
