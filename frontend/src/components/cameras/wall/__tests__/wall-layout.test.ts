// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The layout a camera wall starts with: sixteen tiles on a phone were too small to see. */
import { afterEach, expect, it, vi } from 'vitest';
import { putWallLayout, wallLayoutFrom, type WallLayout } from '../types';

const phone = (is: boolean) => vi.stubGlobal('matchMedia', () => ({ matches: is }));
afterEach(() => vi.unstubAllGlobals());

const put = (layout: WallLayout) => {
  const params = new URLSearchParams('layout=1x1&cameras=a');
  putWallLayout(params, layout);
  return params.toString();
};

it('starts with four tiles on a phone and sixteen elsewhere', () => {
  phone(true);
  expect(wallLayoutFrom(new URLSearchParams())).toBe('2x2');
  phone(false);
  expect(wallLayoutFrom(new URLSearchParams())).toBe('4x4');
});

it('takes the layout the address names, and only one that exists', () => {
  phone(true);
  expect(wallLayoutFrom(new URLSearchParams('layout=5x5'))).toBe('5x5');
  for (const none of ['9x9', 'toString', '']) expect(wallLayoutFrom(new URLSearchParams({ layout: none }))).toBe('2x2');
});

it('keeps a choice in the address, so that a phone shows 4x4 again when it was chosen', () => {
  phone(true);
  expect(put('4x4')).toBe('layout=4x4&cameras=a');
  expect(put('2x2')).toBe('layout=2x2&cameras=a');
  phone(false);
  expect(put('4x4')).toBe('cameras=a');
  expect(put('2x2')).toBe('layout=2x2&cameras=a');
});
