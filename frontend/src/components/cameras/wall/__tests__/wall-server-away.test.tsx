// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A wall stands open for weeks. When no new picture came, a tile kept the last one and said nothing, so an old picture
 * looked like the present one. And a live tile whose streams had given up stayed so after the server was back.
 */
import { act, render, renderHook, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { camerasApi } from '@/lib/api';
import { useServerReach } from '@/lib/serverReach';
import { useSnapshotEngine } from '../useSnapshotEngine';
import { WallCell, type WallCellProps } from '../WallCell';

vi.mock('../../MseLivePlayer', () => ({ MseLivePlayer: ({ onError }: { onError: () => void }) => <button onClick={onError}>true live video</button> }));

const props = {
  camera: { id: 'cam-1', name: 'Front door', status: 'online', vendor: 'hikvision', model: 'DS' }, snapshotSrc: '', snapshotLoading: false, snapshotError: false,
  index: 0, streamQuality: 'sub', streamMode: 'snapshot', showLabel: true, showStatus: true, compact: false, onFocus: () => {}, onRemove: () => {}, onOpenDetail: () => {},
} as unknown as WallCellProps;

beforeEach(() => { vi.useFakeTimers(); vi.setSystemTime(new Date(2026, 11, 31, 10, 45)); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it('a tile says from when its picture is once no newer one comes', () => {
  const at = Date.now();
  const { rerender } = render(<WallCell {...props} snapshotSrc="blob:a" snapshotAt={at} />);
  expect(screen.queryByText(/^Picture from/)).toBeNull();
  rerender(<WallCell {...props} snapshotSrc="blob:a" snapshotAt={at} snapshotOld />);
  expect(screen.getByText('Picture from 10:45 AM')).toBeInTheDocument();
});

it('the pictures are old from the first failed try until the next one that works, also while a try runs', async () => {
  let there = true;
  vi.spyOn(camerasApi, 'getSnapshotUrlAsync').mockResolvedValue('/snap?token=x');
  vi.stubGlobal('Image', class {
    onload?: () => void;
    onerror?: () => void;
    set src(value: string) { if (value) setTimeout(() => (there ? this.onload?.() : this.onerror?.()), 200); }
  });
  const ids = ['cam-1'];
  const { result } = renderHook(() => useSnapshotEngine(ids, 1));
  const pass = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
  await pass(500);
  expect(result.current.pictureAge('cam-1').old).toBe(false);
  const last = result.current.pictureAge('cam-1').at;
  there = false;
  await pass(20_000);
  const seen = new Set<string>();
  for (let n = 0; n < 200; n += 1) { await pass(100); seen.add(JSON.stringify(result.current.pictureAge('cam-1'))); }
  expect(seen.size).toBe(1);
  expect(result.current.pictureAge('cam-1').old).toBe(true);
  expect(result.current.pictureAge('cam-1').at).toBeGreaterThanOrEqual(last!);
  expect(result.current.getSnapshotSrc('cam-1')).toContain('/snap');
  there = true;
  await pass(20_000);
  expect(result.current.pictureAge('cam-1').old).toBe(false);
});

it('a live tile starts again when the server is back', () => {
  render(<WallCell {...props} streamMode="live" />);
  act(() => screen.getByRole('button', { name: 'true live video' }).click());
  expect(screen.queryByRole('button', { name: 'true live video' })).toBeNull();
  act(() => useServerReach.setState((s) => ({ returns: s.returns + 1 })));
  expect(screen.getByRole('button', { name: 'true live video' })).toBeInTheDocument();
});
