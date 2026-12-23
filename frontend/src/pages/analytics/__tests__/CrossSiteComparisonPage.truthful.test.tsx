// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * After a failed read the comparison said "No sites in your organization. Create one" under its own error, an empty
 * table frame stood there while it loaded, and "Outliers worth a look" opened with nothing in it when all was well.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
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
