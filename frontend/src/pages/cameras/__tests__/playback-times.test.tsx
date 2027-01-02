// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Playback goes where it was sent, and says what it knows. The time range of
 * the multi-camera page changed nothing, a day picked in its calendar was
 * snapped to footage around the old position, the speed did nothing in Smooth,
 * a camera whose recordings cannot be searched read as one without recordings,
 * a running read as "No recordings", and the handle was a slider in name only.
 */
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders, turns } from '@/test-utils';
import { RecordingCalendar } from '@/components/cameras/RecordingCalendar';
import { RecordingTimeline } from '@/components/cameras/RecordingTimeline';
import MultiPlaybackPage from '../MultiPlaybackPage';
import NVRDetailPage from '../NVRDetailPage';
import { settle, signIn, Status, stubApi } from './camerasApiStub';

const players: { startTime: string; paused?: boolean; cameraId: string; onPlayheadTime?: (ms: number) => void }[] = [];
vi.mock('@/components/cameras/RecordedHlsPlayer', () => ({
  RecordedHlsPlayer: (props: (typeof players)[number]) => { players.push(props); return <div data-testid="player" />; },
}));

const HOUR = 3_600_000;
const T0 = new Date(2026, 9, 20, 10, 30, 0);
const footage = [{ start: new Date(T0.getTime() - HOUR).toISOString(), end: new Date(T0.getTime() + 60_000).toISOString(), type: 'continuous' }];
let stub: ReturnType<typeof stubApi>;
const asked = () => stub.sent.filter((s) => s.url.endsWith('/timeline')).map((s) => {
  const q = { ...s.params, ...Object.fromEntries(new URL(s.url, 'http://x').searchParams) } as Record<string, string>;
  const [a, b] = [q.start_time ?? q.start, q.end_time ?? q.end];
  return { hours: (Date.parse(b) - Date.parse(a)) / HOUR };
});

beforeEach(() => {
  players.length = 0;
  signIn();
  const list = { items: [{ id: 'cam-1', name: 'Gate', status: 'online', vendor: 'hikvision' }], total: 1 };
  stub = stubApi({ '/cameras/': list, '/cameras': list, '/cameras/cam-1/timeline': { segments: footage, supported: true } });
});

const multi = (extra = '') => renderWithProviders(<MultiPlaybackPage />, { initialPath: `/cameras/playback?cameras=cam-1&time=${T0.toISOString()}${extra}` });

async function choose(combobox: HTMLElement, option: string | RegExp) {
  await act(async () => { fireEvent.pointerDown(combobox, { button: 0, pointerType: 'mouse' }); fireEvent.click(combobox); });
  const item = await screen.findByRole('option', { name: option });
  await act(async () => { fireEvent.pointerUp(item, { button: 0, pointerType: 'mouse' }); fireEvent.click(item); });
}

describe('multi-camera playback', () => {
  // Walk of 2026-12-29: one failed refresh of the camera list replaced the picker and the running playback.
  it('keeps the playback on screen when a refresh of the camera list fails', async () => {
    const { queryClient } = multi();
    await screen.findByText('Gate', { selector: 'span.text-white' });
    stub.answers['/cameras/'] = stub.answers['/cameras'] = new Status(503);
    await act(async () => { await queryClient.refetchQueries({ queryKey: ['cameras', 'multi-playback'] }).catch(() => {}); });
    await waitFor(() => expect(queryClient.getQueryCache().findAll({ queryKey: ['cameras', 'multi-playback'] })[0].state.status).toBe('error'));
    expect(screen.getByText('Gate', { selector: 'span.text-white' })).toBeInTheDocument();
    expect(screen.queryByText('Failed to load cameras.')).not.toBeInTheDocument();
  });

  it('shows the chosen time range on the timelines', async () => {
    multi();
    await waitFor(() => expect(asked().length).toBeGreaterThan(0));
    await settle();
    expect(asked().some((r) => r.hours === 24)).toBe(false);
    await choose(screen.getByRole('combobox', { name: /time range/i }), '7 Days');
    await waitFor(() => expect(asked().some((r) => r.hours === 168)).toBe(true));
  });

  it('a day picked in the calendar is where playback goes', async () => {
    multi();
    await screen.findByText('Gate', { selector: 'span.text-white' });
    await turns();
    fireEvent.click(screen.getByRole('button', { name: /10\/20\/2026|Oct 20/ }));
    fireEvent.click(await screen.findByRole('button', { name: /^12\b/ }));
    await waitFor(() => expect(screen.getAllByText(/10\/12\/2026|Oct 12/).length).toBeGreaterThan(0));
    expect(screen.queryByText(/10\/20\/2026/)).toBeNull();
  });

  it('does not offer a speed in Smooth, and says why', async () => {
    multi('&mode=smooth');
    expect(await screen.findByRole('button', { name: 'Speed: 1x' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Frames' }));
    expect(screen.getByRole('button', { name: 'Speed: 1x' })).toBeEnabled();
  });

  it('a camera that cannot be searched is not one without recordings', async () => {
    stub.answers['/cameras/cam-1/timeline'] = { segments: [], supported: false };
    multi();
    expect(await screen.findByText('Recordings of this camera cannot be searched')).toBeInTheDocument();
    expect(screen.queryByText('No recording at this time')).toBeNull();
  });
});

describe('recording timeline', () => {
  it('says it is loading, not that there are no recordings', async () => {
    let answer: (v: unknown) => void = () => {};
    stub.answers['/cameras/cam-1/timeline'] = () => new Promise((r) => { answer = r; });
    renderWithProviders(<RecordingTimeline cameraId="cam-1" playbackTime={T0} />);
    expect(screen.getByText('Loading recordings…')).toBeInTheDocument();
    expect(screen.queryByText('No recordings in this time range')).toBeNull();
    await settle();
    await act(async () => answer({ segments: [], supported: true }));
    expect(await screen.findByText('No recordings in this time range')).toBeInTheDocument();
  });

  it('the handle moves with the keys and seeks once when the key is let go', () => {
    const onSeek = vi.fn();
    renderWithProviders(<RecordingTimeline cameraId="cam-1" playbackTime={T0} onSeek={onSeek} />);
    const handle = screen.getByRole('slider', { name: 'Playback position' });
    expect(Number(handle.getAttribute('aria-valuenow'))).toBe(T0.getTime());
    expect(Number(handle.getAttribute('aria-valuemin'))).toBe(T0.getTime() - 12 * HOUR);
    expect(Number(handle.getAttribute('aria-valuemax'))).toBe(T0.getTime() + 12 * HOUR);
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    fireEvent.keyDown(handle, { key: 'ArrowLeft' });
    expect(onSeek).not.toHaveBeenCalled();
    fireEvent.keyUp(handle, { key: 'ArrowLeft' });
    expect(onSeek).toHaveBeenCalledTimes(1);
    expect(onSeek.mock.calls[0][0].getTime()).toBeCloseTo(T0.getTime() - 12 * 60_000, -2);
  });
});

it('the calendar keeps the month you turned to while the recording plays on', async () => {
  const view = renderWithProviders(<RecordingCalendar cameraId="cam-1" value={T0} onPick={() => {}} />);
  fireEvent.click(screen.getByRole('button'));
  fireEvent.click(await screen.findByRole('button', { name: 'Previous month' }));
  expect(screen.getByText(/September/)).toBeInTheDocument();
  view.rerender(<RecordingCalendar cameraId="cam-1" value={new Date(T0.getTime() + 1000)} onPick={() => {}} />);
  await settle();
  expect(screen.getByText(/September/)).toBeInTheDocument();
});

describe('NVR playback', () => {
  const NVR = '3c4d5e6f-1111-4222-8333-444455556666';
  const last = () => players[players.length - 1];
  const show = async () => {
    stub.answers[`/cameras/nvrs/${NVR}`] = { id: NVR, name: 'Main NVR', status: 'online', vendor: 'hikvision', ip_address: '198.51.100.40', port: 80 };
    stub.answers[`/cameras/nvrs/${NVR}/channels`] = { items: [{ id: 'c1', name: 'Dock', channel_id: 1, status: 'online' }, { id: 'c2', name: 'Yard', channel_id: 2, status: 'online' }] };
    renderWithProviders(<NVRDetailPage />, { initialPath: `/cameras/nvrs/${NVR}/playback`, routePath: '/cameras/nvrs/:id/:tab' });
    await screen.findByTestId('player');
    fireEvent.click(screen.getByRole('button', { name: 'Play' }));
    await waitFor(() => expect(last().paused).toBe(false));
  };
  const playOn = async (ms: number) => { const from = Date.parse(last().startTime); await act(async () => last().onPlayheadTime?.(from + ms)); };

  it('another channel starts once and keeps playing from there', async () => {
    await show();
    await choose(screen.getByRole('combobox', { name: 'Select channel' }), /Yard/);
    await waitFor(() => expect(last().cameraId).toBe('c2'));
    const start = last().startTime;
    await playOn(1_000);
    await playOn(2_000);
    expect(last().startTime).toBe(start);
    expect(last().paused).toBe(false);
  });

  it('Close player stops it', async () => {
    await show();
    fireEvent.click(screen.getByRole('button', { name: /Advanced|search/i, expanded: false }));
    fireEvent.click(await screen.findByRole('button', { name: 'Close player' }));
    await waitFor(() => expect(last().paused).toBe(true));
    const start = last().startTime;
    await playOn(5_000);
    expect(last().startTime).toBe(start);
  });
});
