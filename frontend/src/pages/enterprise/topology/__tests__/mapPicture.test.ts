// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The picture of the map was one of the screen: a map fitted to the window had names too small to read. */
import type { Node } from '@xyflow/react';
import { toCanvas } from 'html-to-image';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { mapPicture } from '../mapPicture';

vi.mock('html-to-image', () => ({ toCanvas: vi.fn() }));

const node = (x: number, y: number) => ({ id: `${x}`, position: { x, y }, data: {}, measured: { width: 160, height: 80 } }) as Node;
const flow = document.createElement('div');
flow.innerHTML = '<div class="react-flow__viewport"></div><div data-map-legend></div>';
let size: number[];
const drawImage = vi.fn();

beforeEach(() => {
  vi.mocked(toCanvas).mockReset().mockImplementation(async (el, options) => ({ el, width: options?.width ?? 500, height: options?.height ?? 40 }) as never);
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({ fillRect: vi.fn(), drawImage } as never);
  vi.spyOn(HTMLCanvasElement.prototype, 'toBlob').mockImplementation(function (this: HTMLCanvasElement, done) { size = [this.width, this.height]; done(new Blob(['png'])); });
});
afterEach(() => vi.restoreAllMocks());

it('holds the whole map at the size it is drawn in, with the legend below', async () => {
  await mapPicture(flow, [node(-300, 100), node(2000, 700)], '#000');
  const [[map, options], [legend]] = vi.mocked(toCanvas).mock.calls;
  expect(map).toBe(flow.querySelector('.react-flow__viewport'));
  expect(options).toMatchObject({ width: 2460 + 96, height: 680 + 96, pixelRatio: 1, style: { transform: 'translate(348px, -52px) scale(1)' } });
  expect(legend).toBe(flow.querySelector('[data-map-legend]'));
  expect(size).toEqual([2556, 776 + 40 + 48]);
  expect(drawImage.mock.calls.map(([, x, y]) => [x, y])).toEqual([[0, 0], [48, 776]]);
});

it('a very wide map stays within what a browser can draw', async () => {
  await mapPicture(flow, [node(0, 0), node(40_000, 0)], '#000');
  expect(vi.mocked(toCanvas).mock.calls[0][1]!.width).toBeLessThanOrEqual(8000);
});

it('an empty picture is an error, not a file', async () => {
  vi.mocked(HTMLCanvasElement.prototype.toBlob).mockImplementation((done) => done(null));
  await expect(mapPicture(flow, [node(0, 0)], '#000')).rejects.toThrow();
});
