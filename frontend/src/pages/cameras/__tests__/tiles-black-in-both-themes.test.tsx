// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The tiles of the live wall and of the recorded playback are black in both themes, but their text and grey areas took
 * the colours of the light theme: "Reconnecting…" and the hours of the timeline had a contrast near 2:1, and the
 * sentence that says why a tile has no picture had 1.2:1. Every grey text on a black tile stands under "dark".
 */
import { screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { WallCell } from '@/components/cameras/wall/WallCell';
import type { WallCamera } from '@/components/cameras/wall/types';
import { renderWithProviders } from '@/test-utils';
import { PlaybackCell } from '../MultiPlaybackPage';
import { signIn, Status, stubApi } from './camerasApiStub';

const camera: WallCamera = { id: '12345678-1234-4123-8123-123456789abc', name: 'Loading dock', status: 'online' };
beforeEach(() => {
  signIn();
  stubApi({ [`/cameras/${camera.id}/timeline`]: { segments: [] }, [`/cameras/${camera.id}/snapshot`]: new Status(502) });
});

const greyOutsideDark = (tile: HTMLElement) => {
  const grey = [...tile.querySelectorAll('[class*="muted"]')];
  expect(grey.length).toBeGreaterThan(0);
  return grey.filter((el) => !el.closest('.dark.on-dark.text-foreground')).map((el) => el.getAttribute('class'));
};

it('live wall: a tile that shows a sentence instead of a picture', () => {
  const { container } = renderWithProviders(
    <WallCell camera={camera} snapshotSrc="" snapshotLoading={false} snapshotError={false} index={0} streamQuality="sub" streamMode="live"
      showLabel showStatus compact={false} withinLiveBudget={false} liveLimit={16} onFocus={vi.fn()} onRemove={vi.fn()} onOpenDetail={vi.fn()} />,
  );
  expect(greyOutsideDark(container)).toEqual([]);
});

it('recorded playback: a tile with its timeline', async () => {
  const { container } = renderWithProviders(
    <PlaybackCell camera={camera} playbackTime={new Date('2026-12-07T09:00:00Z')} mode="frames" playFromIso="2026-12-07T09:00:00Z"
      fellBack={false} isPlaying={false} onSeek={vi.fn()} onRemove={vi.fn()} onUnavailable={vi.fn()} />,
  );
  await screen.findByText('Loading dock');
  expect(greyOutsideDark(container)).toEqual([]);
});
