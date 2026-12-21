// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A status badge is a tone's text on a /10 tint of that tone, which reads at 4.5:1 on the plain card. The outliers
 * card put it on a second tint (bg-warning/5), and the two together darkened the light theme's background to 4.39:1
 * for the red "most open alerts" count (measured contrast sweep, 2026-12-19). The card keeps its amber border and
 * icon but no tint, so no badge in it sits on another tint.
 */
import type { InternalAxiosRequestConfig } from 'axios';
import { screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { analyticsApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import CrossSiteComparisonPage from '../CrossSiteComparisonPage';

const TINT = /(?:^|\s)bg-(?:destructive|warning|success|info|primary|degraded)\/\d+(?:\s|$)/;

beforeEach(async () => {
  const res = await demoAxiosAdapter({ method: 'get', url: '/analytics/sites/comparison', headers: {} } as unknown as InternalAxiosRequestConfig);
  vi.spyOn(analyticsApi, 'getSitesComparison').mockResolvedValue(res as never);
});

it('shows the outliers badges on an untinted card', async () => {
  renderWithProviders(<CrossSiteComparisonPage />);
  const title = await screen.findByText('Outliers worth a look');
  const card = title.closest('div[class*="border-warning"]') as HTMLElement;
  expect(card).not.toBeNull();
  const badges = [...card.querySelectorAll('[class*="bg-"][class*="/10"]')];
  expect(badges.length).toBeGreaterThan(0);
  for (const badge of badges) {
    for (let a = badge.parentElement; a && a !== document.body; a = a.parentElement) {
      expect(a.className, 'a badge sits on a second tint').not.toMatch(TINT);
    }
  }
});
