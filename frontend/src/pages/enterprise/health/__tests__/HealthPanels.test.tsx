// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the health panels show against what the API sends: one point a day over all sites, on the day it was
 * recorded, with a loading and a failed state; N/A where nothing is measured; component names in words; and
 * "Reconcile" covers the site in the header.
 */
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';

import HealthDashboardPage from '../HealthDashboardPage';
import { ActiveAlertsPanel, HealthTrendChart, SiteRankingTable, SLAComplianceCard, TopIssuesPanel, WANHealthPanel } from '../components';
import { alertRulesApi, devicesApi, enterpriseApi, slaApi } from '@/lib/api';
import { useSiteStore } from '@/stores/siteStore';
import { renderWithProviders } from '@/test-utils';

vi.mock('recharts', () => ({
  ResponsiveContainer: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  AreaChart: ({ data }: { data: unknown }) => <pre data-testid="chart">{JSON.stringify(data)}</pre>,
  Area: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null,
}));
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    enterpriseApi: {
      ...actual.enterpriseApi, getHealthHistory: vi.fn(), getTopIssues: vi.fn(), getWANHealth: vi.fn(), getOrgHealth: vi.fn(),
      getSiteRanking: vi.fn(),
      triggerReconcile: vi.fn(),
    },
    slaApi: { ...actual.slaApi, getSummary: vi.fn() },
    alertRulesApi: { ...actual.alertRulesApi, listAlerts: vi.fn() },
    devicesApi: { ...actual.devicesApi, getStats: vi.fn() },
  };
});

const snapshot = (snapshot_date: string, site_id: string, avg: number | null, healthy: number) => ({
  id: `${site_id}-${snapshot_date}`, snapshot_date, site_id, organization_id: 'org-1', avg_health_score: avg,
  device_count: healthy + 5, healthy_count: healthy, warning_count: 0, degraded_count: 0, critical_count: 0,
  created_at: `${snapshot_date}T23:55:00Z`,
});

beforeEach(() => {
  vi.clearAllMocks();
  useSiteStore.setState({ selectedSiteId: null });
});
afterEach(() => vi.unstubAllEnvs());

describe('HealthTrendChart', () => {
  const chart = async () => JSON.parse((await screen.findByTestId('chart')).textContent ?? '[]') as { time: string; score: number | null }[];

  it('draws one point a day, weighted by the measured devices of each site', async () => {
    vi.mocked(enterpriseApi.getHealthHistory).mockResolvedValue({
      data: [
        snapshot('2026-12-19', 's-1', 100, 3), snapshot('2026-12-19', 's-2', 40, 1), snapshot('2026-12-19', 's-3', null, 0),
        snapshot('2026-12-20', 's-1', 90, 3),
      ],
    } as never);
    renderWithProviders(<HealthTrendChart />);
    expect((await chart()).map((p) => p.score)).toEqual([85, 90]);
  });

  it('labels the day the snapshot was taken, west of UTC too', async () => {
    vi.stubEnv('TZ', 'America/Mexico_City');
    vi.mocked(enterpriseApi.getHealthHistory).mockResolvedValue({ data: [snapshot('2026-12-20', 's-1', 90, 3)] } as never);
    renderWithProviders(<HealthTrendChart />);
    expect((await chart())[0].time).toBe('Dec 20');
  });

  it('shows a failed read as a failure, not as "no data"', async () => {
    vi.mocked(enterpriseApi.getHealthHistory).mockRejectedValue(new Error('503'));
    renderWithProviders(<HealthTrendChart />);
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
  });

  it('does not say "no data" while it loads', () => {
    vi.mocked(enterpriseApi.getHealthHistory).mockReturnValue(new Promise(() => {}) as never);
    renderWithProviders(<HealthTrendChart />);
    expect(screen.queryByText('No trend data available')).not.toBeInTheDocument();
  });
});

describe('panels without a measurement', () => {
  it('shows N/A, not 0.0%, for active policies that were never evaluated', async () => {
    vi.mocked(slaApi.getSummary).mockResolvedValue({
      data: { active_policies: 2, active_breaches: 0, breaches_last_24h: 0, avg_compliance_percent: null, worst_policy: null },
    } as never);
    renderWithProviders(<SLAComplianceCard />);
    expect(await screen.findByText('N/A')).toBeInTheDocument();
    expect(screen.getByText('Not evaluated yet')).toBeInTheDocument();
    expect(screen.queryByText(/0\.0%/)).not.toBeInTheDocument();
  });

  it('says N/A for a WAN latency nothing measures', async () => {
    vi.mocked(enterpriseApi.getWANHealth).mockResolvedValue({
      data: [{ device_id: 'd-1', device_name: 'Edge', device_type: 'gateway', site_name: 'HQ', ip_address: null, health_score: 100, latency_score: null, reachability_score: 100 }],
    } as never);
    renderWithProviders(<WANHealthPanel />);
    await screen.findByText('Edge');
    expect(screen.getByText('N/A')).toBeInTheDocument();
  });

  it('names the worst component in words', async () => {
    vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({
      data: { issues: [{ device_id: 'd-1', device_name: 'Edge', device_type: 'gateway', site_name: 'HQ', site_id: 's-1', health_score: 40, health_status: 'critical', worst_component: 'drift', worst_component_score: 0 }] },
    } as never);
    renderWithProviders(<TopIssuesPanel />);
    expect(await screen.findByText('Config drift: 0')).toBeInTheDocument();
  });

  it('links an alert to its device instead of printing the device id', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({
      data: { alerts: [{ id: 'a-1', title: 'Switch offline', severity: 'critical', device_id: 'dev-uuid-1', fired_at: '2026-12-20T00:00:00Z' }], total: 1 },
    } as never);
    renderWithProviders(<ActiveAlertsPanel />);
    await screen.findByText('Switch offline');
    expect(screen.queryByText('dev-uuid-1')).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'View device' })).toHaveAttribute('href', '/devices/dev-uuid-1');
  });

  it('says which device an alert is about, and cuts neither line', async () => {
    vi.mocked(alertRulesApi.listAlerts).mockResolvedValue({
      data: { alerts: [{ id: 'a-1', title: '[CRITICAL] Device offline', message: 'sw-01: device.status is 0 (threshold: < 1)', severity: 'critical', device_id: 'dev-uuid-1', fired_at: '2026-12-20T00:00:00Z' }], total: 1 },
    } as never);
    renderWithProviders(<ActiveAlertsPanel />);
    expect(await screen.findByText('sw-01: device.status is 0 (threshold: < 1)')).not.toHaveClass('truncate');
    expect(screen.getByText('[CRITICAL] Device offline')).not.toHaveClass('truncate');
  });
});

describe('HealthDashboardPage reconcile', () => {
  it('covers the site in the header and says so', async () => {
    useSiteStore.setState({ selectedSiteId: 'site-1' });
    vi.mocked(enterpriseApi.getOrgHealth).mockResolvedValue({
      data: { organization_id: 'org-1', site_count: 1, device_count: 1, avg_health_score: 100, health_status: 'healthy', sites: [] },
    } as never);
    vi.mocked(enterpriseApi.triggerReconcile).mockResolvedValue({ data: { total: 1 } } as never);
    vi.mocked(devicesApi.getStats).mockResolvedValue({ data: { total_devices: 1 } } as never);
    vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({ data: { issues: [] } } as never);
    renderWithProviders(<HealthDashboardPage />, { initialPath: '/health/scores', routePath: '/health/:tab?' });
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Reconcile this site' }));
    await waitFor(() => expect(enterpriseApi.triggerReconcile).toHaveBeenCalledWith({ scope: 'site', scope_id: 'site-1' }));
  });
});

describe('SiteRankingTable', () => {
  const site = { site_id: 's-1', site_name: 'Main Site', avg_health_score: 98, uptime_percent: null, device_count: 4, trend: 'stable', trend_delta: 1.5 };

  it('shows a small change as it is, and no uptime column while the server measures none', async () => {
    vi.mocked(enterpriseApi.getSiteRanking).mockResolvedValue({ data: [site] } as never);
    renderWithProviders(<SiteRankingTable />);
    expect(await screen.findByText('+1.5')).toBeInTheDocument();
    expect(screen.queryByText('Uptime %')).not.toBeInTheDocument();
  });

  it('shows the uptime column when there is a value', async () => {
    vi.mocked(enterpriseApi.getSiteRanking).mockResolvedValue({ data: [{ ...site, uptime_percent: 99.9 }] } as never);
    renderWithProviders(<SiteRankingTable />);
    expect(await screen.findByText('Uptime %')).toBeInTheDocument();
    expect(screen.getByText(/99\.9/)).toBeInTheDocument();
  });
});

it('gives the whole name of a device in the top issues, which is cut on a phone', async () => {
  const name = 'Warehouse north aisle distribution switch 14';
  vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({
    data: { issues: [{ device_id: 'd-1', device_name: name, device_type: 'switch', site_name: 'HQ', site_id: 's-1', health_score: 40, health_status: 'critical', worst_component: 'drift', worst_component_score: 0 }] },
  } as never);
  renderWithProviders(<TopIssuesPanel />);
  expect(await screen.findByRole('link', { name })).toHaveAttribute('title', name);
});
