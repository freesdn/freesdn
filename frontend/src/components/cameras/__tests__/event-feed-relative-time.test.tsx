// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera event feed and its toasts kept their own "5m ago" helper, which lib/relativeTime.ts replaced elsewhere:
 * an event from ten days back read "10d ago" where every other page shows the date. They now use the shared helper.
 */
import { screen } from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { beforeEach, expect, it, vi } from 'vitest';
import { formatDateTime } from '@/lib/formatLocale';
import { renderWithProviders } from '@/test-utils/render';
import { EventFeedPanel } from '../CameraEventAlerts';

const api = vi.hoisted(() => ({
  getEvents: vi.fn(),
  getUnacknowledgedCount: vi.fn(),
  acknowledgeEvent: vi.fn(),
  bulkAcknowledgeEvents: vi.fn(),
}));
vi.mock('@/lib/api', async (orig) => ({ ...(await orig<object>()), camerasApi: api }));

const tenDaysAgo = new Date(Date.now() - 10 * 86_400_000);

beforeEach(() => {
  api.getEvents.mockResolvedValue({
    data: {
      items: [{
        id: 'ev-1', camera_id: 'cam-1', event_type: 'motion', timestamp: tenDaysAgo.toISOString(),
        is_acknowledged: false, description: null,
      }],
      total: 1,
    },
  });
  api.getUnacknowledgedCount.mockResolvedValue({ data: { count: 1 } });
});

// The date alone gave every alarm of one day the same line.
it('shows date and time of day for an event older than a week', async () => {
  renderWithProviders(<EventFeedPanel cameraId="cam-1" />);
  expect(await screen.findByText(formatDateTime(tenDaysAgo))).toBeInTheDocument();
  expect(screen.queryByText('10d ago')).toBeNull();
});

it('keeps no relative-time helper of its own', () => {
  const src = readFileSync(join(__dirname, '..', 'CameraEventAlerts.tsx'), 'utf-8');
  expect(src).toContain("from '@/lib/relativeTime'");
  expect(src).not.toContain('CameraEventAlerts.time.');
});
