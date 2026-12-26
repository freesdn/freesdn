// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A multi-playback tile in frame mode says when the backend refused a recorded frame because the recorder's own
 * clock has not reached that time (409, with what the clock reads). As an <img src> the tile could not read the
 * status and showed "no recording". Other failures still read as unavailable; a 401 re-mints the token once.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
import { renderWithProviders } from '@/test-utils';

const timeline = vi.hoisted(() => ({ segments: [] as object[], loaded: false, supported: true }));
vi.mock('@/lib/recordingSegments', async () => {
  const actual = await vi.importActual<typeof import('@/lib/recordingSegments')>('@/lib/recordingSegments');
  return { ...actual, useCameraSegments: () => timeline };
});
vi.mock('@/components/cameras/RecordingTimeline', () => ({ RecordingTimeline: () => null }));
const token = vi.hoisted(() => vi.fn());
vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api');
  return { ...actual, camerasApi: { ...actual.camerasApi, getStreamToken: token } };
});

import { PlaybackCell } from '../MultiPlaybackPage';

const camera = { id: '12345678-1234-4123-8123-123456789abc', name: 'Loading dock', status: 'online' as const };
const cell = (status: 'online' | 'offline' = 'online') => (
  <PlaybackCell camera={{ ...camera, status }} playbackTime={new Date('2026-12-07T09:00:00Z')} mode="frames" playFromIso="2026-12-07T09:00:00Z"
    fellBack={false} isPlaying={false} onSeek={vi.fn()} onRemove={vi.fn()} onUnavailable={vi.fn()} />
);
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  Object.assign(timeline, { segments: [], loaded: false });
  token.mockReset().mockResolvedValue('tok-1');
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  URL.createObjectURL = vi.fn(() => 'blob:frame-1');
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => vi.unstubAllGlobals());

describe('recorded frame tile', () => {
  it("says the recorder's clock is behind, with the backend's reading", async () => {
    fetchMock.mockResolvedValue(json(409, { detail: 'The recorder clock reads 08:46:30 UTC.' }));
    renderWithProviders(cell());
    expect(await screen.findByText(/its own clock has not reached it/)).toBeInTheDocument();
    expect(screen.getByText(/The recorder clock reads 08:46:30 UTC\./)).toBeInTheDocument();
  });

  it('shows the fetched frame', async () => {
    fetchMock.mockResolvedValue(new Response(new Blob(['jpeg'], { type: 'image/jpeg' }), { status: 200 }));
    renderWithProviders(cell());
    expect(await screen.findByRole('img', { name: 'Loading dock' })).toHaveAttribute('src', 'blob:frame-1');
    expect(String(fetchMock.mock.calls[0][0])).toContain('/playback-frame?time=2026-12-07T09%3A00%3A00.000Z&token=tok-1');
  });

  it('re-mints the token once on a 401, and reads anything else as unavailable', async () => {
    token.mockResolvedValueOnce('tok-1').mockResolvedValueOnce('tok-2');
    fetchMock.mockResolvedValueOnce(json(401, { detail: 'expired' })).mockResolvedValueOnce(json(504, { detail: 'NVR timed out' }));
    renderWithProviders(cell());
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(String(fetchMock.mock.calls[1][0])).toContain('token=tok-2');
    expect(await screen.findByText('Replay unavailable')).toBeInTheDocument();
    expect(screen.queryByText(/NVR timed out/)).not.toBeInTheDocument();
  });

  it('plays what the recorder holds of a camera that is offline now', async () => {
    // Walk of 2026-12-26: the tile said "Camera offline" over a timeline full of recordings, just when they matter most.
    const at = Date.parse('2026-12-07T09:00:00Z');
    Object.assign(timeline, { loaded: true, segments: [{ startMs: at - 60_000, endMs: at + 60_000, type: 'continuous' }] });
    fetchMock.mockResolvedValue(new Response(new Blob(['jpeg'], { type: 'image/jpeg' }), { status: 200 }));
    renderWithProviders(cell('offline'));
    expect(await screen.findByRole('img', { name: 'Loading dock' })).toHaveAttribute('src', 'blob:frame-1');
    expect(screen.queryByText('Camera offline')).toBeNull();
    expect(screen.getByText('Offline')).toBeInTheDocument();
  });

  it('asks nothing of an offline camera whose recordings could not be read', async () => {
    renderWithProviders(cell('offline'));
    expect(await screen.findByText('Camera offline')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
