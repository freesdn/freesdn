// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The dashboard's summary fails as a whole when one of its figures cannot be read (E1460); it read 0 before. The page
 * shows no figure then and offers to read again. A camera nobody has asked yet is not "Offline", and the alerts card
 * counts the alerts there are, not the ten it asked for.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import DashboardPage from '@/pages/dashboard/DashboardPage';
import { renderWithProviders } from '@/test-utils';

const { answer, summary, cameras, rules } = vi.hoisted(() => ({
  answer: (data: unknown) => vi.fn(() => Promise.resolve({ data })),
  summary: vi.fn(),
  cameras: vi.fn(),
  rules: vi.fn(),
}));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    analyticsApi: { getDashboardSummary: summary, getEnterpriseAnalytics: answer({ controllers: [{ id: 'x', name: 'x', status: 'connected' }] }), getAlerts: answer([]) },
    systemApi: { getHealth: answer({ status: 'ok', checks: [] }), getInfo: answer({}) },
    camerasApi: { getAll: cameras },
    enterpriseApi: { getOrgHealth: answer({}) },
    alertRulesApi: { listAlerts: rules },
    sitesApiV2: { ...actual.sitesApiV2, list: answer({ items: [], total: 0 }) },
  };
});

const FIGURES = {
  total_sites: 2, total_devices: 9, devices_online: 7, devices_offline: 1, devices_warning: 1,
  active_alerts: 0, critical_alerts: 0, recent_alerts: [], top_issues: [],
};
const refused = Object.assign(new Error('refused'), { isAxiosError: true, response: { status: 500, data: {} } });
const ruleAlert = (n: number) => ({
  id: `a-${n}`, severity: 'critical', title: `Alert ${n}`, message: 'm', fired_at: '2026-12-10T08:00:00Z', status: 'firing',
});

beforeEach(() => {
  vi.clearAllMocks();
  summary.mockResolvedValue({ data: FIGURES });
  cameras.mockResolvedValue({ data: { items: [] } });
  rules.mockResolvedValue({ data: { total: 0, alerts: [] } });
});

it('shows no figure when the summary was not read, and reads it again when asked', async () => {
  summary.mockRejectedValue(refused);
  const user = userEvent.setup();
  renderWithProviders(<DashboardPage />);
  const note = (await screen.findByText(/Some data failed to load/, undefined, { timeout: 5000 })).closest('[role="alert"]') as HTMLElement;
  expect(note).not.toBeNull();
  expect(screen.queryByText('0/0')).toBeNull();

  summary.mockResolvedValue({ data: FIGURES });
  await user.click(within(note).getByRole('button', { name: 'Retry' }));
  expect(await screen.findByText('7/9')).toBeInTheDocument();
  await waitFor(() => expect(screen.queryByText(/Some data failed to load/)).toBeNull());
});

it('does not call a camera offline that nobody has asked yet', async () => {
  cameras.mockResolvedValue({ data: { items: [{ id: 'c-1', name: 'Dock', status: 'unknown' }], total: 1 } });
  renderWithProviders(<DashboardPage />);
  const camera = (await screen.findAllByText('Dock'))[0].closest('[role="button"]') as HTMLElement;
  expect(camera).toHaveTextContent('Unknown');
  expect(camera).not.toHaveTextContent('Offline');
});

it('counts all alerts, not the ten that were asked for', async () => {
  summary.mockResolvedValue({ data: { ...FIGURES, active_alerts: 34, critical_alerts: 23 } });
  rules.mockResolvedValue({ data: { total: 34, alerts: Array.from({ length: 10 }, (_, n) => ruleAlert(n)) } });
  renderWithProviders(<DashboardPage />);
  expect(await screen.findByRole('button', { name: /View all 34 alerts/ })).toBeInTheDocument();
  expect(screen.getByText(/^23 critical/)).toBeInTheDocument();
});
