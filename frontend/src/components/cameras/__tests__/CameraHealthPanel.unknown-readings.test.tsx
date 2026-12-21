// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Gate 08 (SORT 152): a stored health snapshot's is_online is null when the recorder did not report the channel.
 * The 24-hour timeline keeps 15-minute slots; a later unknown reading in a slot replaced an earlier online one,
 * so the slot said "No data" though the camera was seen online in it.
 */
import { expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import CameraHealthPanel from '../CameraHealthPanel';
import { renderWithProviders } from '@/test-utils';

const { snap } = vi.hoisted(() => ({
  snap: (m: number, is_online: boolean | null) => ({
    camera_id: 'cam-1', is_online, bitrate_kbps: 2048, frame_rate: 25, codec: 'H.264',
    resolution_width: 1920, resolution_height: 1080, captured_at: new Date(Date.now() - m * 60_000).toISOString(),
  }),
}));

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return {
    ...actual,
    camerasApi: {
      ...actual.camerasApi,
      getHealth: vi.fn().mockResolvedValue({ data: snap(0, true) }),
      getHealthHistory: vi.fn().mockResolvedValue({
        data: { camera_id: 'cam-1', snapshots: [snap(300, null), snap(6, true), snap(5, null)] },
      }),
    },
  };
});

it('keeps a slot online when a later reading in it is unknown', async () => {
  renderWithProviders(<CameraHealthPanel cameraId="cam-1" />);
  const slots = await screen.findAllByTitle(/: (Online|Offline|No data)$/);
  expect(slots).toHaveLength(96);
  expect(slots.filter((s) => s.title.endsWith(': Online'))).toHaveLength(1);
  expect(slots.filter((s) => s.title.endsWith(': Offline'))).toHaveLength(0);
});
