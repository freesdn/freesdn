// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * After a failed read the comparison said "No sites in your organization. Create one" under its own error, an empty
 * table frame stood there while it loaded, and "Outliers worth a look" opened with nothing in it when all was well.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { analyticsApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import CrossSiteComparisonPage from '../CrossSiteComparisonPage';

afterEach(() => vi.restoreAllMocks());

it('says the read failed, and nothing about having no sites', async () => {
  vi.spyOn(analyticsApi, 'getSitesComparison').mockRejectedValue(new Error('503'));
  renderWithProviders(<CrossSiteComparisonPage />);
  expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
  expect(screen.queryByText(/No sites in your organization/)).not.toBeInTheDocument();
  expect(screen.queryByText('Per-site metrics')).not.toBeInTheDocument();
});

it('shows that it is loading instead of an empty table', async () => {
  vi.spyOn(analyticsApi, 'getSitesComparison').mockReturnValue(new Promise(() => {}) as never);
  const { container } = renderWithProviders(<CrossSiteComparisonPage />);
  expect(await screen.findByText('Cross-Site Comparison')).toBeInTheDocument();
  expect(screen.queryByText('Per-site metrics')).not.toBeInTheDocument();
  expect(container.querySelector('.animate-pulse')).not.toBeNull();
});

it('lists no outliers when every site is well', async () => {
  const res = await demoAxiosAdapter({ method: 'get', url: '/analytics/sites/comparison', headers: {} } as unknown as InternalAxiosRequestConfig);
  const well = {
    ...res.data,
    sites: (res.data as { sites: Record<string, object>[] }).sites.map((s) => ({
      ...s,
      devices: { ...s.devices, online_pct: 100 },
      alerts: { open: 0, critical_open: 0, last_24h: 0, last_7d: 0 },
      firmware: { tracked: 5, compliant: 5, compliance_pct: 100 },
    })),
  };
  vi.spyOn(analyticsApi, 'getSitesComparison').mockResolvedValue({ ...res, data: well } as never);
  renderWithProviders(<CrossSiteComparisonPage />);
  expect(await screen.findByText('HQ Campus')).toBeInTheDocument();
  expect(screen.queryByText('Outliers worth a look')).not.toBeInTheDocument();
});

/** The demo's reply with the first site's figures replaced. */
async function withFirstSite(change: { devices?: object; alerts?: object }) {
  const res = await demoAxiosAdapter({ method: 'get', url: '/analytics/sites/comparison', headers: {} } as unknown as InternalAxiosRequestConfig);
  const sites = (res.data as { sites: Record<string, object>[] }).sites.map((s, i) => ({
    ...s,
    devices: { ...s.devices, unknown: 0, ...(i === 0 ? change.devices : {}) },
    alerts: { open: 1, critical_open: 0, last_24h: 0, last_7d: 0, ...(i === 0 ? change.alerts : {}) },
  }));
  vi.spyOn(analyticsApi, 'getSitesComparison').mockResolvedValue({ ...res, data: { ...res.data, sites } } as never);
  renderWithProviders(<CrossSiteComparisonPage />);
  await screen.findByText('Per-site metrics');
}
const cell = (row: string, n = 0) => within(screen.getByText(row).closest('tr')!).getAllByRole('cell')[n];

it('names each row by its metric for a screen reader', async () => {
  await withFirstSite({});
  expect(screen.getByRole('rowheader', { name: 'Access points' })).toBeInTheDocument();
  expect(screen.getAllByRole('rowheader')).toHaveLength(12);
});

it('says that a refresh failed and from when the numbers are', async () => {
  await withFirstSite({});
  vi.mocked(analyticsApi.getSitesComparison).mockRejectedValue(new Error('503'));
  await userEvent.setup().click(screen.getByRole('button', { name: 'Refresh' }));
  expect(await screen.findByRole('alert')).toHaveTextContent('Could not refresh. This is what was read');
  expect(screen.getByText('Per-site metrics')).toBeInTheDocument();
});

it('counts devices of unknown state on their own, not as offline', async () => {
  await withFirstSite({ devices: { total: 10, online: 6, unknown: 3, online_pct: 85.7 } });
  expect(screen.getByText('6 online · 3 unknown')).toBeInTheDocument();
  expect(screen.getByText('(6 of 7 reachable)')).toBeInTheDocument();
  expect(screen.getByText('3 unknown')).toBeInTheDocument();
});

it('says why a site has no online share', async () => {
  await withFirstSite({ devices: { total: 2, online: 0, unknown: 2, online_pct: null } });
  expect(cell('Online %')).toHaveTextContent('-No device state is known');
});

it('says that a site has no devices', async () => {
  await withFirstSite({ devices: { total: 0, online: 0, unknown: 0, online_pct: null } });
  expect(cell('Online %')).toHaveTextContent('-No devices');
});

it('marks the site with the most open alerts', async () => {
  await withFirstSite({ alerts: { open: 9 } });
  expect(cell('Open').className).toContain('bg-destructive/5');
  expect(cell('Open', 1).className).not.toContain('bg-destructive/5');
});
