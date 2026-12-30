// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A wall runs for days on a monitor. When one refresh of the camera list
 * failed, the wall was replaced by an error (and on the display wall covered by
 * one), and hand-placed tiles were gone when the next refresh worked.
 */
import type { ReactElement } from 'react';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import CameraDisplayWall from '../CameraDisplayWall';
import CameraWallPage from '../CameraWallPage';
import CameraWallPopout from '../CameraWallPopout';
import { Status, signIn, stubApi } from './camerasApiStub';

const cameras = [1, 2, 3].map((n) => ({ id: `cam-${n}`, name: `Camera 0${n}`, status: 'online' }));
const onWall = () => screen.queryAllByTitle(/^Camera \d\d$/).filter((el) => el.tagName === 'SPAN').map((el) => el.textContent);
let failing = false;

beforeEach(() => {
  failing = false;
  signIn();
  const list = () => (failing ? new Status(503) : { items: cameras, total: 3 });
  stubApi({ '/cameras/': list, '/cameras': list });
});

const walls: [string, ReactElement, string][] = [
  ['camera wall', <CameraWallPage key="w" />, '/cameras/wall'],
  ['pop-out', <CameraWallPopout key="p" />, '/cameras/wall/popout'],
  ['display wall', <CameraDisplayWall key="d" />, '/cameras/display?cameras=cam-1,cam-2,cam-3'],
];

describe.each(walls)('%s', (_name, page, path) => {
  it('keeps its tiles when a refresh fails', async () => {
    const { queryClient } = renderWithProviders(page, { initialPath: path });
    await waitFor(() => expect(onWall()).toEqual(['Camera 01', 'Camera 02', 'Camera 03']));
    fireEvent.click(screen.getByRole('button', { name: 'Remove Camera 01 from the wall' }));
    expect(onWall()).toEqual(['Camera 02', 'Camera 03']);
    failing = true;
    await act(async () => { await queryClient.refetchQueries().catch(() => {}); });
    await waitFor(() => expect(queryClient.getQueryCache().getAll()[0].state.status).toBe('error'));
    expect(onWall()).toEqual(['Camera 02', 'Camera 03']);
    expect(screen.queryByText(/failed to load/i)).toBeNull();
  });

  it('says so when the first read fails', async () => {
    failing = true;
    renderWithProviders(page, { initialPath: path });
    expect(await screen.findByText(/failed to load|could not/i)).toBeInTheDocument();
    // A list that was not read has no counts (walk of 2026-12-29: "0 cameras available", "0/0 online").
    expect(screen.queryByText(/0 cameras available|0\/0 online/)).toBeNull();
  });
});

it('Enlarge on the display wall opens the live view', async () => {
  renderWithProviders(<CameraDisplayWall />, { initialPath: '/cameras/display?cameras=cam-1,cam-2' });
  await waitFor(() => expect(onWall()).toHaveLength(2));
  fireEvent.click(screen.getByRole('button', { name: 'Enlarge Camera 02' }));
  expect((await screen.findByRole('dialog')).textContent).toContain('Camera 02');
});

it('the display wall takes the whole page fullscreen, so its menus are painted', async () => {
  const asked: Element[] = [];
  const own = Object.getOwnPropertyDescriptor(Element.prototype, 'requestFullscreen');
  Element.prototype.requestFullscreen = function request(this: Element) { asked.push(this); return Promise.resolve(); };
  try {
    renderWithProviders(<CameraDisplayWall />, { initialPath: '/cameras/display?cameras=cam-1' });
    await waitFor(() => expect(onWall()).toHaveLength(1));
    fireEvent.keyDown(window, { key: 'f' });
    expect(asked).toEqual([document.documentElement]);
  } finally {
    if (own) Object.defineProperty(Element.prototype, 'requestFullscreen', own);
    else delete (Element.prototype as Partial<Element>).requestFullscreen;
  }
});
