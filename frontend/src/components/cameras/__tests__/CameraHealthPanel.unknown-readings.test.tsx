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
import { camerasApi } from '@/lib/api';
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

// Walk of 2026-12-29: next to the error of the failed read, the timeline card said that there is no data.
it('does not say "no status data" when the history could not be read', async () => {
  vi.mocked(camerasApi.getHealthHistory).mockRejectedValueOnce(new Error('503'));
  renderWithProviders(<CameraHealthPanel cameraId="cam-1" />);
  expect(await screen.findByRole('button', { name: /try again|retry/i })).toBeInTheDocument();
  expect(screen.queryByText('No status data available.')).not.toBeInTheDocument();
});

// Walk of 2026-12-29: a poll the recorder missed, and every check of a camera without a recorder, stores no bitrate.
// The chart drew these as 0 kbps.
const lines = (from: HTMLElement) => [...from.querySelectorAll('polyline')].map((line) => line.getAttribute('points')!.trim().split(' ').length);

it('leaves a gap in the bitrate chart where nothing was measured', async () => {
  const at = (m: number, bitrate_kbps: number | null) => ({ ...snap(m, bitrate_kbps == null ? null : true), bitrate_kbps });
  vi.mocked(camerasApi.getHealthHistory).mockResolvedValueOnce({
    data: { camera_id: 'cam-1', snapshots: [at(60, 2048), at(50, 2050), at(40, null), at(30, null), at(20, 2040), at(15, 2045), at(10, 2046)] },
  } as never);
  const { container } = renderWithProviders(<CameraHealthPanel cameraId="cam-1" />);
  await screen.findAllByTitle(/: Online$/);
  expect(lines(container)).toEqual([2, 3]);
});

it('draws no bitrate at all for a camera whose checks never measure one', async () => {
  vi.mocked(camerasApi.getHealthHistory).mockResolvedValueOnce({
    data: { camera_id: 'cam-1', snapshots: [30, 20, 10].map((m) => ({ ...snap(m, true), bitrate_kbps: null })) },
  } as never);
  const { container } = renderWithProviders(<CameraHealthPanel cameraId="cam-1" />);
  expect(await screen.findByText(/not enough data/i)).toBeInTheDocument();
  expect(lines(container)).toEqual([]);
});

it('keeps a slot online when a later reading in it is unknown', async () => {
  renderWithProviders(<CameraHealthPanel cameraId="cam-1" />);
  const slots = await screen.findAllByTitle(/: (Online|Offline|No data)$/);
  expect(slots).toHaveLength(96);
  expect(slots.filter((s) => s.title.endsWith(': Online'))).toHaveLength(1);
  expect(slots.filter((s) => s.title.endsWith(': Offline'))).toHaveLength(0);
});
