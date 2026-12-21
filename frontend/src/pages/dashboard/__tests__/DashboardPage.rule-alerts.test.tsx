// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * SORT E89 (lab, 2026-12-19): the Active alerts card said "All clear!" with 6 alert rules firing. It read only
 * GET /analytics/alerts (analytics alerts, empty on the lab); alert-rule alerts are a separate store
 * (GET /alert-rules/alerts). The card lists both, and says "All clear" only when both reads answered empty.
 */
import { afterEach, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import DashboardPage from '@/pages/dashboard/DashboardPage';
import { renderWithProviders } from '@/test-utils';

const { state, answer, rules } = vi.hoisted(() => {
  const state = { failRules: false, firing: true };
  const answer = (data: unknown) => vi.fn(() => Promise.resolve({ data }));
  const rules = vi.fn(() => state.failRules
    ? Promise.reject(new Error('503'))
    : Promise.resolve({ data: state.firing ? { total: 1, alerts: [{
      id: 'a-1', severity: 'warning', title: 'Device offline: lab-pfsense', message: 'Device lab-pfsense is offline.',
      fired_at: '2026-12-10T08:00:00Z', status: 'firing',
    }] } : { total: 0, alerts: [] } }));
  return { state, answer, rules };
});

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    analyticsApi: { getDashboardSummary: answer({}), getEnterpriseAnalytics: answer({}), getAlerts: answer([]) },
    systemApi: { getHealth: answer({ status: 'ok', checks: [] }), getInfo: answer({}) },
    camerasApi: { getAll: answer({ items: [] }) },
    enterpriseApi: { getOrgHealth: answer({}) },
    alertRulesApi: { listAlerts: rules },
  };
});
vi.mock('@/lib/api/sites', () => ({ sitesApiV2: { getAll: vi.fn().mockResolvedValue({ data: { items: [] } }) } }));

afterEach(() => { state.failRules = false; state.firing = true; });

it('lists a firing rule alert instead of saying all clear', async () => {
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Device offline: lab-pfsense')).toBeInTheDocument();
  expect(screen.queryByText('All clear!')).toBeNull();
  expect(rules).toHaveBeenCalledWith(expect.objectContaining({ status: 'firing' }));
});

it('does not say all clear when the rule alerts could not be read', async () => {
  state.failRules = true;
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('Alerts could not be read')).toBeInTheDocument();
  expect(screen.queryByText('All clear!')).toBeNull();
});

it('says all clear when both reads answer empty', async () => {
  state.firing = false;
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByText('All clear!')).toBeInTheDocument();
});
