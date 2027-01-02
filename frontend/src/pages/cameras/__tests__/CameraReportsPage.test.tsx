// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The page reads the newest 60 daily reports. With more of them it said nothing, and the oldest seemed the first. */
import { screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { cameraReportsApi } from '@/lib/api';
import { renderWithProviders } from '@/test-utils';
import CameraReportsPage from '../CameraReportsPage';

const reports = (n: number) => Array.from({ length: n }, (_, i) => ({
  id: `r-${i}`, period_start: '2026-12-29T00:00:00Z', period_end: '2026-12-30T00:00:00Z', generated_at: '2026-12-30T00:05:00Z',
  data: { uptime_pct: 99.5, online_cameras: 1200, total_cameras: 1250, total_events: 20000, total_snapshots: 3 },
}));
const answer = (shown: number, total: number) =>
  vi.spyOn(cameraReportsApi, 'list').mockResolvedValue({ data: { items: reports(shown), total } } as never);

beforeEach(() => vi.restoreAllMocks());

it('says that only the newest reports are shown when the server has more', async () => {
  answer(60, 1460);
  renderWithProviders(<CameraReportsPage />);
  expect(await screen.findByRole('note')).toHaveTextContent('Reports shown: the newest 60 of 1,460.');
});

it('says nothing when all of them are shown, and writes large counts with a thousands sign', async () => {
  answer(1, 1);
  renderWithProviders(<CameraReportsPage />);
  expect(await screen.findByText('20,000')).toBeInTheDocument();
  expect(screen.getByText('1,200/1,250')).toBeInTheDocument();
  expect(screen.queryByRole('note')).not.toBeInTheDocument();
});

it('says which 24 hours a report counts, not only the day they begin', async () => {
  // Made at 01:00 UTC for the 24 hours before: a reader in New York saw "Dec 28" for a report that ends on Dec 29.
  const tz = process.env.TZ;
  process.env.TZ = 'America/New_York';
  try {
    vi.spyOn(cameraReportsApi, 'list').mockResolvedValue({ data: { items: [{ ...reports(1)[0], period_start: '2026-12-29T01:00:00Z', period_end: '2026-12-30T01:00:00Z' }], total: 1 } } as never);
    renderWithProviders(<CameraReportsPage />);
    expect(await screen.findByText('Dec 28, 20:00 to Dec 29, 20:00')).toBeInTheDocument();
  } finally {
    if (tz === undefined) delete process.env.TZ; else process.env.TZ = tz;
  }
});
