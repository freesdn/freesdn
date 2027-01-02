// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The camera wall without a mouse. A chosen camera got into a tile only by dragging it there, and the menu of a tile,
 * with the replay of the last minutes, opened only with the right mouse button.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { renderWithProviders, turns } from '@/test-utils';
import { signIn, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import { CameraWall } from '../CameraWall';
import type { WallCamera } from '../types';

const cameras: WallCamera[] = Array.from({ length: 21 }, (_, i) => ({
  id: `cam-${i + 1}`, name: `Camera ${String(i + 1).padStart(2, '0')}`, status: i === 20 ? 'offline' : 'online', vendor: 'hikvision', model: 'DS-2CD',
}));
const names = () => screen.queryAllByTitle(/^Camera \d\d$/).filter((el) => el.tagName === 'SPAN').map((el) => el.textContent);
const wall = (props: Partial<Parameters<typeof CameraWall>[0]> = {}) =>
  renderWithProviders(<CameraWall cameras={cameras} onOpenLiveView={() => {}} {...props} />);
const tileButton = (name: string, n: number) => screen.getByRole('button', { name: `Actions for ${name}, tile ${n}` });
/** Opens the menu of a tile with Enter and the list of cameras in it with the right arrow. */
async function openChoices(user: ReturnType<typeof userEvent.setup>, name: string, n: number) {
  tileButton(name, n).focus();
  await user.keyboard('{Enter}');
  (await screen.findByRole('menuitem', { name: 'Choose another camera' })).focus();
  await user.keyboard('{ArrowRight}');
  return screen.findByRole('menuitem', { name: /^Camera 05/ });
}

beforeEach(() => {
  signIn();
  stubApi({});
});
afterEach(() => vi.restoreAllMocks());

it('puts another camera into a tile with the keys, and the focus stays in that tile', async () => {
  const user = userEvent.setup();
  wall();
  await openChoices(user, 'Camera 03', 3);
  screen.getByRole('menuitem', { name: 'Camera 20' }).focus();
  await user.keyboard('{Enter}');
  await waitFor(() => expect(names()[2]).toBe('Camera 20'));
  expect(names()).toHaveLength(16);
  await waitFor(() => expect(document.activeElement).toBe(tileButton('Camera 20', 3)));
});

it('a camera that is on the wall is marked, and changes places', async () => {
  const user = userEvent.setup();
  wall();
  const five = await openChoices(user, 'Camera 03', 3);
  expect(five.textContent).toContain('on wall');
  expect(screen.queryByRole('menuitem', { name: /^Camera 03/ })).toBeNull();
  five.focus();
  await user.keyboard('{Enter}');
  await waitFor(() => expect([names()[2], names()[4]]).toEqual(['Camera 05', 'Camera 03']));
});

it('an emptied tile keeps the focus and takes a camera from its own button', async () => {
  const user = userEvent.setup();
  wall();
  tileButton('Camera 02', 2).focus();
  await user.keyboard('{Enter}');
  (await screen.findByRole('menuitem', { name: 'Remove from wall' })).focus();
  await user.keyboard('{Enter}');
  const empty = await screen.findByRole('button', { name: 'Choose a camera for tile 2' });
  await waitFor(() => expect(document.activeElement).toBe(empty));
  await user.keyboard('{Enter}');
  (await screen.findByRole('menuitem', { name: /^Camera 21/ })).focus();
  await user.keyboard('{Enter}');
  const offline = await screen.findByRole('button', { name: 'Actions for Camera 21, tile 2' });
  await waitFor(() => expect(document.activeElement).toBe(offline));
  // An offline camera has neither a live view nor a replay, but its page and its place on the wall
  await user.keyboard('{Enter}');
  const menu = await screen.findByRole('menu');
  expect(within(menu).getAllByRole('menuitem').map((el) => el.textContent?.trim())).toEqual(['Open detail page', 'Choose another camera', 'Remove from wall']);
});

it('the right mouse button opens the same menu, and Escape leaves it on the button of the tile', async () => {
  const user = userEvent.setup();
  wall();
  fireEvent.contextMenu(screen.getAllByTitle('Camera 04')[0]);
  expect(await screen.findByRole('menuitem', { name: 'Replay last 30 s' })).toBeInTheDocument();
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(tileButton('Camera 04', 4)));
});

/** Starts "Replay last 30 s" in a tile. The clip comes when `clip()` is called. */
async function replay(name: string) {
  let clip = () => {};
  const blob = new Blob(['clip'], { type: 'video/mp4' });
  stubApi({ [`/cameras/${cameras.find((c) => c.name === name)!.id}/recordings/export`]: () => new Promise((resolve) => { clip = () => resolve(blob); }) });
  URL.createObjectURL = vi.fn(() => 'blob:clip');
  URL.revokeObjectURL = vi.fn();
  fireEvent.contextMenu(screen.getAllByTitle(name)[0]);
  await userEvent.click(await screen.findByRole('menuitem', { name: 'Replay last 30 s' }));
  await screen.findByText('Replay');
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  return async () => { clip(); await turns(); };
}
const replayTile = () => screen.getByText('Replay').closest<HTMLElement>('[data-tile]')!;

it('the menu opens during a replay too, and not by itself once the replay is closed', async () => {
  const user = userEvent.setup();
  wall();
  const clip = await replay('Camera 04');
  await clip();
  await waitFor(() => expect(replayTile().querySelector('video')).toHaveAttribute('src', 'blob:clip'));
  // The keyboard has the same menu in the bar of the replay
  await waitFor(() => expect(document.activeElement).toBe(tileButton('Camera 04', 4)));
  fireEvent.contextMenu(replayTile().firstElementChild!);
  expect(await screen.findByRole('menuitem', { name: 'Replay last 5 min' })).toBeInTheDocument();
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  await user.click(within(replayTile()).getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(screen.queryByText('Replay')).toBeNull());
  await turns();
  expect(screen.queryByRole('menu')).toBeNull();
  expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:clip');
});

it('the arrows move in the recording of a replay, and do not turn the page of the wall', async () => {
  wall();
  await (await replay('Camera 04'))();
  const player = replayTile().querySelector('video')!;
  for (const key of ['ArrowRight', 'ArrowLeft']) expect(fireEvent.keyDown(player, { key })).toBe(true);
  expect(names()).toContain('Camera 01');
  expect(replayTile()).toBeInTheDocument();
  fireEvent.keyDown(document.body, { key: 'ArrowRight' });
  await waitFor(() => expect(names()).toEqual(['Camera 17', 'Camera 18', 'Camera 19', 'Camera 20']));
});

it('a recording goes with its camera: another one in the tile does not get it', async () => {
  const user = userEvent.setup();
  wall();
  const clip = await replay('Camera 04');
  await clip();
  await openChoices(user, 'Camera 04', 4);
  screen.getByRole('menuitem', { name: 'Camera 20' }).focus();
  await user.keyboard('{Enter}');
  expect(await screen.findByRole('button', { name: 'Actions for Camera 20, tile 4' })).toBeInTheDocument();
  expect(document.querySelector('video')).toBeNull();
  expect(screen.queryByText('Replay')).toBeNull();
  expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:clip');
});

it('a clip that comes after its replay was closed does not open it again', async () => {
  const user = userEvent.setup();
  wall();
  const clip = await replay('Camera 04');
  await user.click(within(replayTile()).getByRole('button', { name: 'Cancel' }));
  await clip();
  expect(screen.queryByText('Replay')).toBeNull();
  expect(URL.createObjectURL).not.toHaveBeenCalled();
});

it('a letter or an arrow in a menu is not a shortcut of the wall', async () => {
  const user = userEvent.setup();
  const full = vi.fn(() => Promise.resolve());
  document.documentElement.requestFullscreen = full;
  wall();
  await openChoices(user, 'Camera 03', 3);
  await user.keyboard('f');
  expect(full).not.toHaveBeenCalled();
  await user.keyboard('{Escape}');
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  fireEvent.keyDown(document.body, { key: 'f' });
  expect(full).toHaveBeenCalledTimes(1);
});
