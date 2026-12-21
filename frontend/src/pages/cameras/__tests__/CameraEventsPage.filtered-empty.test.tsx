// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera events page opens on unreviewed events. With none left it says nothing matches and offers to clear the
 * filters. Until 2026-12-08 it said "No events" and that events appear as NVRs detect them, while reviewed events sat
 * one filter away.
 */
import { beforeEach, expect, it, vi } from 'vitest';
import { fireEvent, screen } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';
import CameraEventsPage from '../CameraEventsPage';
import { camerasApi } from '@/lib/api';

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    camerasApi: {
      getAll: vi.fn(() => Promise.resolve({ data: { items: [], total: 0 } })),
      getEvents: vi.fn(),
      getUnacknowledgedCount: vi.fn(() => Promise.resolve({ data: { count: 0 } })),
      acknowledgeEvent: vi.fn(),
      bulkAcknowledgeEvents: vi.fn(),
    },
  };
});

const REVIEWED = {
  id: 'e1', camera_id: 'cam-1', event_type: 'motion', description: 'Loading dock motion',
  timestamp: '2026-12-08T06:00:00Z', acknowledged: true,
};

beforeEach(() => {
  localStorage.clear();
  vi.mocked(camerasApi.getEvents).mockReset().mockImplementation(((params?: { acknowledged?: boolean }) =>
    Promise.resolve({ data: params?.acknowledged === false ? { items: [], total: 0 } : { items: [REVIEWED], total: 1 } })
  ) as never);
});

it('no unreviewed events says nothing matches, and clearing shows the reviewed ones', async () => {
  renderWithProviders(<CameraEventsPage />, { initialPath: '/cameras/events', routePath: '/cameras/events' });
  expect(await screen.findByText('No results found')).toBeInTheDocument();
  expect(screen.queryByText('No events')).not.toBeInTheDocument();
  // No search text: the button clears filters and says so.
  fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' }).pop()!);
  expect(await screen.findByText(/Loading dock motion/)).toBeInTheDocument();
});
