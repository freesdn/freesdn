// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The zones, lines and masks drawn over the camera picture (UI walk 2026-12-22). The API speaks 0-10000, the picture
 * was drawn 0-1000 wide: everything past the first tenth fell outside, so a privacy mask looked absent.
 * The motion grid: the camera sends each row of 22 cells left-aligned in 24 bits ("fffffc" is a full row), and 15 or
 * 18 rows. The overlay read the bits two cells to the right and always drew 18 rows, so an edit moved the area.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { api } from '@/lib/api/client';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { CameraCanvasOverlay, GridOverlay, LineOverlay, PolygonOverlay, RectangleOverlay } from '../CameraCanvasOverlay';
import { renderWithProviders } from '@/test-utils';
import DetectionConfigPanel from '../DetectionConfigPanel';

const oldAdapter = api.defaults.adapter;
beforeEach(() => { api.defaults.adapter = demoAxiosAdapter; });
afterEach(() => { api.defaults.adapter = oldAdapter; });

const viewBox = (root: ParentNode) =>
  (root.querySelector('svg[viewBox$="000"]')?.getAttribute('viewBox') ?? '').split(' ').map(Number);
const num = (el: Element | null | undefined, name: string) => Number(el?.getAttribute(name));

describe('the overlay uses the scale of the API', () => {
  it('a line, a zone and a mask in the middle of the picture are drawn in the middle', () => {
    const square = [{ x: 2500, y: 2500 }, { x: 7500, y: 2500 }, { x: 7500, y: 7500 }, { x: 2500, y: 7500 }];
    const { container } = render(
      <CameraCanvasOverlay cameraId="c1">
        <RectangleOverlay regions={[{ id: 1, enabled: true, coordinates: square }]} />
        <PolygonOverlay zones={[{ id: 1, enabled: true, coordinates: square }]} />
        <LineOverlay rules={[{ id: 1, enabled: true, sensitivity: 50, direction: 'both', coordinates: [square[0], square[2]] }]} />
      </CameraCanvasOverlay>,
    );
    const [, , width, height] = viewBox(container);
    const rect = container.querySelector('rect');
    expect(num(rect, 'x') / width).toBeCloseTo(0.25);
    expect((num(rect, 'x') + num(rect, 'width')) / width).toBeCloseTo(0.75);
    expect((num(rect, 'y') + num(rect, 'height')) / height).toBeCloseTo(0.75);
    for (const dot of container.querySelectorAll('circle')) {
      expect(num(dot, 'cx')).toBeLessThanOrEqual(width);
      expect(num(dot, 'cy')).toBeLessThanOrEqual(height);
    }
    // Lines, dots and names stay readable: a dot is about 1 % of the picture, a name 2 %.
    expect(num(container.querySelector('circle'), 'r') / width).toBeGreaterThan(0.005);
    for (const label of container.querySelectorAll('text')) expect(num(label, 'font-size') / height).toBeGreaterThan(0.015);
  });

  // Every camera recorded so far says "any" for both ways; the overlay knew only "both" and drew no arrow.
  it.each([['any', 2], ['both', 2], ['left-right', 0], ['A-B', 0]])('a line that watches "%s" has %i arrows', (direction, arrows) => {
    const { container } = render(
      <CameraCanvasOverlay cameraId="c1">
        <LineOverlay rules={[{ id: 1, enabled: true, sensitivity: 50, direction, coordinates: [{ x: 1000, y: 5000 }, { x: 9000, y: 5000 }] }]} />
      </CameraCanvasOverlay>,
    );
    expect(container.querySelectorAll('line[marker-end]')).toHaveLength(arrows);
  });

  it('the demo line and zone cross the picture', async () => {
    const user = userEvent.setup();
    const { container } = renderWithProviders(<DetectionConfigPanel cameraId="fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a" vendor="hikvision" />);
    await user.click(await screen.findByRole('tab', { name: /Line/ }));
    const line = await vi.waitFor(() => {
      const el = container.querySelector('svg line');
      if (!el) throw new Error('no line yet');
      return el;
    }, { timeout: 4000 });
    const [, , width] = viewBox(container);
    expect((num(line, 'x2') - num(line, 'x1')) / width).toBeGreaterThan(0.5);
    expect(num(line, 'x2')).toBeLessThanOrEqual(width);
  });
});

describe('the motion grid reads the rows as the camera sends them', () => {
  const grid = (gridMap: string, onChange = vi.fn()) => {
    const { container } = render(<svg><GridOverlay gridMap={gridMap} onChange={onChange} editable /></svg>);
    // The last rect only catches the mouse.
    const cells = [...container.querySelectorAll('rect')].slice(0, -1);
    return { cells, on: cells.filter((c) => c.getAttribute('fill') !== 'transparent').length, onChange };
  };

  it('a full 15-row grid is full, and one cell switched off changes only that cell', () => {
    const { cells, on, onChange } = grid('fffffc'.repeat(15));
    expect(cells).toHaveLength(22 * 15);
    expect(on).toBe(22 * 15);
    fireEvent.mouseDown(cells[21]);
    expect(onChange).toHaveBeenCalledWith('fffff8' + 'fffffc'.repeat(14));
  });

  it('the first cell is the first bit, and a camera with 18 rows gets 18 back', () => {
    const { cells, on, onChange } = grid('800000' + '000000'.repeat(17));
    expect(cells).toHaveLength(22 * 18);
    expect(on).toBe(1);
    expect(cells[0].getAttribute('fill')).not.toBe('transparent');
    fireEvent.mouseDown(cells[1]);
    expect(onChange).toHaveBeenCalledWith('c00000' + '000000'.repeat(17));
  });
});
