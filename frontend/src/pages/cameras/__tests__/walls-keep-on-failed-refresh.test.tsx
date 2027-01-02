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
let failing: false | number = false;

beforeEach(() => {
  failing = false;
  signIn();
  const list = () => (failing ? new Status(failing) : { items: cameras, total: 3 });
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
    failing = 503;
    await act(async () => { await queryClient.refetchQueries().catch(() => {}); });
    await waitFor(() => expect(queryClient.getQueryCache().getAll()[0].state.status).toBe('error'));
    expect(onWall()).toEqual(['Camera 02', 'Camera 03']);
    expect(screen.queryByText(/failed to load/i)).toBeNull();
  });

  // The list said "no access", and the last picture of every camera stayed on the monitor.
  it('shows no camera any more when the right to see them is taken away, and all again when it is given back', async () => {
    const { queryClient } = renderWithProviders(page, { initialPath: path });
    await waitFor(() => expect(onWall()).toHaveLength(3));
    failing = 403;
    await act(async () => { await queryClient.refetchQueries().catch(() => {}); });
    await waitFor(() => expect(onWall()).toEqual([]));
    expect(screen.getByText(/failed to load|could not/i)).toBeInTheDocument();
    // Nobody stands there to press anything: it goes on asking.
    const [query] = queryClient.getQueryCache().findAll({ queryKey: ['cameras'] });
    const { refetchInterval } = query.observers[0].options;
    expect(typeof refetchInterval === 'function' ? refetchInterval(query) : refetchInterval).toBe(30_000);
    failing = false;
    await act(async () => { await queryClient.refetchQueries(); });
    await waitFor(() => expect(onWall()).toHaveLength(3));
  });

  it('says so when the first read fails', async () => {
    failing = 503;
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

it('a key in a choice list of the display wall is no shortcut of the wall', async () => {
  renderWithProviders(<CameraDisplayWall />, { initialPath: `/cameras/display?layout=1x1&cameras=cam-1,cam-2,cam-3` });
  await waitFor(() => expect(onWall()).toEqual(['Camera 01']));
  fireEvent.keyDown(screen.getAllByRole('combobox')[0], { key: 'ArrowRight' });
  expect(onWall()).toEqual(['Camera 01']);
  fireEvent.keyDown(document.body, { key: 'ArrowRight' });
  await waitFor(() => expect(onWall()).toEqual(['Camera 02']));
});
