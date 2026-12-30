// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What the health panels say: a trend that went stale, devices without a site, the error score, and whole words. */
import type { ReactNode } from 'react';
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { I18nextProvider } from 'react-i18next';
import i18n from 'i18next';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import es from '../../../../../public/locales/es/enterprise.json';
import HealthDashboardPage from '../HealthDashboardPage';
import { HealthTrendChart, ModuleHealthGrid, SiteRankingTable, TopIssuesPanel, WANHealthPanel } from '../components';
import { devicesApi, enterpriseApi } from '@/lib/api';
import { makeTestQueryClient, renderWithProviders } from '@/test-utils';

vi.mock('recharts', () => ({
  ResponsiveContainer: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  AreaChart: () => <div data-testid="chart" />,
  Area: () => null, XAxis: () => null, YAxis: () => null, Tooltip: () => null, CartesianGrid: () => null,
}));
vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    enterpriseApi: {
      ...actual.enterpriseApi, getHealthHistory: vi.fn(), getTopIssues: vi.fn(), getWANHealth: vi.fn(), getOrgHealth: vi.fn(),
      getSiteRanking: vi.fn(), getModuleHealth: vi.fn(),
    },
    devicesApi: { ...actual.devicesApi, getStats: vi.fn() },
  };
});

const site = {
  site_id: null, site_name: 'Unassigned', device_count: 2, measured_device_count: 2, avg_health_score: 95, health_status: 'healthy',
  healthy: 2, warning: 0, degraded: 0, critical: 0, uptime_percent: null, trend: 'unknown', trend_delta: null,
};
const day = {
  id: 'd', snapshot_date: '2026-12-20', site_id: 's', organization_id: 'o', avg_health_score: 90, device_count: 1, healthy_count: 1,
  warning_count: 0, degraded_count: 0, critical_count: 0, created_at: '2026-12-20T23:55:00Z',
};

beforeEach(() => {
  if (!i18n.isInitialized) void i18n.init({ lng: 'en', resources: {}, interpolation: { escapeValue: false } });
  i18n.addResourceBundle('es', 'enterprise', es);
  vi.clearAllMocks();
  vi.mocked(enterpriseApi.getHealthHistory).mockResolvedValue({ data: [day] } as never);
  vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({ data: { issues: [], total: 0 } } as never);
  vi.mocked(enterpriseApi.getSiteRanking).mockResolvedValue({ data: [site] } as never);
  vi.mocked(enterpriseApi.getOrgHealth).mockResolvedValue({
    data: { avg_health_score: 95, health_status: 'healthy', device_count: 2, measured_device_count: 2, site_count: 1, sites: [site] },
  } as never);
  vi.mocked(devicesApi.getStats).mockResolvedValue({ data: { total_devices: 2 } } as never);
});
const inSpanish = (page: ReactNode) => <I18nextProvider i18n={i18n}>{page}</I18nextProvider>;
afterEach(async () => { await act(() => i18n.changeLanguage('en')); });

it('says that the trend on screen could not be read again', async () => {
  const queryClient = makeTestQueryClient();
  renderWithProviders(<HealthTrendChart />, { queryClient });
  await screen.findByTestId('chart');
  vi.mocked(enterpriseApi.getHealthHistory).mockRejectedValue(new Error('503'));
  await act(() => queryClient.invalidateQueries({ queryKey: ['health'] }));
  expect(await screen.findByRole('button', { name: /Try again|Retry/ })).toBeInTheDocument();
  expect(screen.getByTestId('chart')).toBeInTheDocument();
});

it('names the devices without a site in the language of the page', async () => {
  await act(() => i18n.changeLanguage('es'));
  const { unmount } = renderWithProviders(inSpanish(<SiteRankingTable />));
  expect(await screen.findByText('Sin sitio')).toBeInTheDocument();
  unmount();
  renderWithProviders(inSpanish(<HealthDashboardPage />), { initialPath: '/health' });
  expect(await screen.findByRole('heading', { name: 'Sin sitio' })).toBeInTheDocument();
  expect(screen.queryByText('Unassigned')).toBeNull();
});

it('names the error score, which the server calls error_rate, and a gateway without a site', async () => {
  await act(() => i18n.changeLanguage('es'));
  vi.mocked(enterpriseApi.getTopIssues).mockResolvedValue({
    data: { issues: [{ device_id: 'x', device_name: 'SW-1', site_name: null, health_score: 40, health_status: 'critical', worst_component: 'error_rate', worst_component_score: 10 }], total: 1 },
  } as never);
  vi.mocked(enterpriseApi.getWANHealth).mockResolvedValue({
    data: [{ device_id: 'g', device_name: 'GW-1', device_type: 'gateway', site_name: null, ip_address: '192.0.2.1', health_score: 100, latency_score: null, reachability_score: 100 }],
  } as never);
  renderWithProviders(inSpanish(<><TopIssuesPanel /><WANHealthPanel /></>));
  expect(await screen.findByText('Tasa de errores: 10')).toBeInTheDocument();
  expect(await screen.findByRole('cell', { name: 'Sin sitio' })).toBeInTheDocument();
});

it('counts the devices of a module in words', async () => {
  vi.mocked(enterpriseApi.getModuleHealth).mockResolvedValue({
    data: [{ module: 'network', device_count: 69, avg_health_score: 93, healthy: 64, warning: 0, degraded: 0, critical: 5 }],
  } as never);
  renderWithProviders(<ModuleHealthGrid />);
  // "64h 0w 0d 5c" read like hours, weeks and days.
  expect(await screen.findByText('64 healthy')).toBeInTheDocument();
  expect(screen.getByText('5 critical')).toBeInTheDocument();
});

it('reads the number of devices again with the rest on Refresh', async () => {
  renderWithProviders(<HealthDashboardPage />, { initialPath: '/health' });
  await screen.findByRole('heading', { name: 'Organization health' });
  await waitFor(() => expect(devicesApi.getStats).toHaveBeenCalledTimes(1));
  await userEvent.setup().click(screen.getByRole('button', { name: /Refresh/ }));
  await waitFor(() => expect(devicesApi.getStats).toHaveBeenCalledTimes(2));
});

it('keeps the trend when only the health of the organization could not be read, and hides it without any site', async () => {
  vi.mocked(enterpriseApi.getOrgHealth).mockRejectedValue(new Error('503'));
  const { unmount } = renderWithProviders(<HealthDashboardPage />, { initialPath: '/health' });
  expect(await screen.findByTestId('chart')).toBeInTheDocument();
  unmount();
  vi.mocked(enterpriseApi.getOrgHealth).mockResolvedValue({
    data: { avg_health_score: null, health_status: 'unknown', device_count: 0, measured_device_count: 0, site_count: 0, sites: [] },
  } as never);
  renderWithProviders(<HealthDashboardPage />, { initialPath: '/health' });
  await screen.findByText('Top issues');
  await waitFor(() => expect(screen.queryByTestId('chart')).toBeNull());
});
