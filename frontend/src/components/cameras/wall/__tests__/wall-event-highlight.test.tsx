// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The red frame and the word of an event were kept by the number of the tile. When the cameras of the wall changed (a
 * tour turns the page, a camera takes another tile) the camera that came into the tile showed the event of the one
 * before, and it never went away: the timers that end it were cleared with the change.
 */
import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { signIn, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import { CameraWall } from '../CameraWall';
import type { WallCamera } from '../types';

const cameras: WallCamera[] = Array.from({ length: 21 }, (_, i) => ({
  id: `cam-${i + 1}`, name: `Camera ${String(i + 1).padStart(2, '0')}`, status: 'online', vendor: 'hikvision', model: 'DS-2CD',
}));
/** The names of the cameras whose tile shows an event. */
const marked = () => [...document.querySelectorAll<HTMLElement>('[data-tile]')]
  .filter((tile) => tile.matches('.ring-destructive') || tile.querySelector('.ring-destructive'))
  .map((tile) => /Camera \d\d/.exec(tile.textContent ?? '')?.[0]);
const event = (camera_id: string) =>
  act(() => { window.dispatchEvent(new CustomEvent('freesdn:camera-event', { detail: { camera_id, event_type: 'motion' } })); });

beforeEach(() => {
  signIn();
  stubApi({});
  vi.useFakeTimers({ shouldAdvanceTime: true });
});
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

async function swapThreeAndFive() {
  const user = userEvent.setup({ advanceTimers: (ms) => vi.advanceTimersByTime(ms) });
  screen.getByRole('button', { name: 'Actions for Camera 03, tile 3' }).focus();
  await user.keyboard('{Enter}');
  (await screen.findByRole('menuitem', { name: 'Choose another camera' })).focus();
  await user.keyboard('{ArrowRight}');
  (await screen.findByRole('menuitem', { name: /^Camera 05/ })).focus();
  await user.keyboard('{Enter}');
  await screen.findByRole('button', { name: 'Actions for Camera 05, tile 3' });
}

it('an event is shown on its camera, and ends by itself', async () => {
  renderWithProviders(<CameraWall cameras={cameras} onOpenLiveView={() => {}} />);
  event('cam-3');
  expect(marked()).toEqual(['Camera 03']);
  act(() => { vi.advanceTimersByTime(11_000); });
  await waitFor(() => expect(marked()).toEqual([]));
});

it('an event goes with its camera into another tile, and still ends', async () => {
  renderWithProviders(<CameraWall cameras={cameras} onOpenLiveView={() => {}} />);
  event('cam-3');
  await swapThreeAndFive();
  expect(marked()).toEqual(['Camera 03']);
  act(() => { vi.advanceTimersByTime(11_000); });
  await waitFor(() => expect(marked()).toEqual([]));
});
