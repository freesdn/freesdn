// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * What the wall does with its tiles. The wall opens filled with the online
 * cameras, page by page, and holds no list of its own until a tile is changed:
 * removing one tile then emptied the whole wall, the page buttons after "Fill"
 * counted pages that showed the same cameras, and "Enlarge" without a parent
 * enlarged nothing. In fullscreen the menus were painted behind the wall.
 */
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { signIn, stubApi } from '@/pages/cameras/__tests__/camerasApiStub';
import { CameraWall } from '../CameraWall';
import type { WallCamera } from '../types';

const cameras: WallCamera[] = Array.from({ length: 21 }, (_, i) => ({
  id: `cam-${i + 1}`, name: `Camera ${String(i + 1).padStart(2, '0')}`, status: 'online', vendor: 'hikvision', model: 'DS-2CD',
}));
const names = () => screen.queryAllByTitle(/^Camera \d\d$/).filter((el) => el.tagName === 'SPAN').map((el) => el.textContent);
const range = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => `Camera ${String(from + i).padStart(2, '0')}`);
const wall = (props: Partial<Parameters<typeof CameraWall>[0]> = {}) =>
  renderWithProviders(<CameraWall cameras={cameras} onOpenLiveView={() => {}} {...props} />);

beforeEach(() => {
  signIn();
  stubApi({});
});
afterEach(() => vi.restoreAllMocks());

describe('changing one tile of the auto-filled wall', () => {
  it('removes that tile and keeps the others', () => {
    const onIds = vi.fn();
    wall({ onCameraIdsChange: onIds });
    expect(names()).toEqual(range(1, 16));
    fireEvent.click(screen.getAllByRole('button', { name: /^Remove Camera \d\d from the wall$/ })[0]);
    expect(names()).toEqual(range(2, 16));
    expect(onIds).toHaveBeenLastCalledWith(range(2, 16).map((n) => `cam-${Number(n.slice(-2))}`));
  });

  it('on page 2 changes the tile of page 2', () => {
    wall();
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(names()).toEqual(range(17, 21));
    fireEvent.click(screen.getAllByRole('button', { name: /^Remove Camera \d\d from the wall$/ })[0]);
    expect(names()).toEqual(range(18, 21));
  });

  it('a dropped camera takes its tile, the rest stay', () => {
    wall();
    const tile = screen.getAllByTitle('Camera 03')[0].closest('[draggable="true"]')!;
    fireEvent.drop(tile, { dataTransfer: { getData: () => 'cam-20' } });
    expect(names()).toEqual([...range(1, 2), 'Camera 20', ...range(4, 16)]);
  });

  it('a camera already on the wall swaps places', () => {
    wall();
    const tile = screen.getAllByTitle('Camera 03')[0].closest('[draggable="true"]')!;
    fireEvent.drop(tile, { dataTransfer: { getData: () => 'cam-5' } });
    expect(names()).toEqual([...range(1, 2), 'Camera 05', 'Camera 04', 'Camera 03', ...range(6, 16)]);
  });
});

describe('pages', () => {
  it('counts the pages of the list that is shown: none after Fill, and a way back to all cameras', () => {
    wall();
    fireEvent.click(screen.getByRole('button', { name: 'Fill (16)' }));
    expect(names()).toEqual(range(1, 16));
    expect(screen.queryByRole('button', { name: 'Next page' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'All cameras' }));
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(names()).toEqual(range(17, 21));
  });

  it('Fill on page 2 keeps page 2 on the wall', () => {
    wall();
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    fireEvent.click(screen.getByRole('button', { name: 'Fill (16)' }));
    expect(names()).toEqual(range(17, 21));
  });

  it('a chosen list longer than the layout is paged', () => {
    wall({ initialLayout: '2x2', initialCameraIds: ['cam-1', 'cam-2', 'cam-3', 'cam-4', 'cam-9', 'cam-8'] });
    expect(names()).toEqual(range(1, 4));
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(names()).toEqual(['Camera 09', 'Camera 08']);
    fireEvent.click(screen.getAllByRole('button', { name: /^Remove Camera \d\d from the wall$/ })[0]);
    expect(names()).toEqual(['Camera 08']);
  });
});

it('tells the page which cameras are on the wall without making them a fixed list', async () => {
  const onShown = vi.fn();
  const onIds = vi.fn();
  wall({ onShownIdsChange: onShown, onCameraIdsChange: onIds });
  await waitFor(() => expect(onShown).toHaveBeenLastCalledWith(cameras.slice(0, 16).map((c) => c.id)));
  expect(onIds).not.toHaveBeenCalled();
});

it('Enlarge opens the live view when the page has no view of its own', async () => {
  wall({ onOpenLiveView: undefined });
  fireEvent.click(screen.getByRole('button', { name: 'Enlarge Camera 02' }));
  const dialog = await screen.findByRole('dialog');
  expect(within(dialog).getAllByText('Camera 02').length).toBeGreaterThan(0);
});

it('takes the whole page fullscreen, so menus, dialogs and messages stay visible', () => {
  const asked: Element[] = [];
  const own = Object.getOwnPropertyDescriptor(Element.prototype, 'requestFullscreen');
  Element.prototype.requestFullscreen = function request(this: Element) { asked.push(this); return Promise.resolve(); };
  try {
    wall();
    fireEvent.click(screen.getByRole('button', { name: 'Enter fullscreen' }));
    expect(asked).toEqual([document.documentElement]);
  } finally {
    if (own) Object.defineProperty(Element.prototype, 'requestFullscreen', own);
    else delete (Element.prototype as Partial<Element>).requestFullscreen;
  }
});

it('a tile past the live limit says so instead of loading for ever', () => {
  wall({ initialLayout: '5x5', initialStreamMode: 'live' });
  expect(screen.getAllByText('Live limit reached (16)')).toHaveLength(5);
});

it('in fullscreen the toolbar takes the dark colours: the wall is black in the light theme too', () => {
  // Walk of 2026-12-26: the light theme's near-black words and icons stood on black.
  wall();
  const fill = screen.getByRole('button', { name: 'Fill (16)' });
  expect(fill.closest('.dark')).toBeNull();
  Object.defineProperty(document, 'fullscreenElement', { configurable: true, value: document.documentElement });
  try {
    fireEvent(document, new Event('fullscreenchange'));
    expect(fill.closest('.dark')).toHaveClass('bg-black', 'text-foreground');
  } finally {
    delete (document as { fullscreenElement?: Element }).fullscreenElement;
  }
});
