// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The areas and lines of a camera's detection: their points were set and moved with the mouse only. */
import { useState } from 'react';
import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { renderWithProviders } from '@/test-utils';
import { RegionEditor, type RegionPoint } from '../RegionEditor';

let now: RegionPoint[] = [];
function Held({ start, mode = 'polygon', max }: { start: RegionPoint[]; mode?: 'polygon' | 'line'; max?: number }) {
  const [points, setPoints] = useState(start);
  now = points;
  return <RegionEditor imageUrl="" mode={mode} points={points} onChange={setPoints} maxPoints={max} />;
}
const picture = () => screen.getByRole('application');
const point = (n: number, of: number) => screen.getByRole('slider', { name: `Point ${n} of ${of}` });
const square = [{ x: 1000, y: 1000 }, { x: 8000, y: 1000 }, { x: 8000, y: 8000 }];

it('draws an area with the keys alone', async () => {
  const user = userEvent.setup();
  renderWithProviders(<Held start={[]} />);
  await user.tab();
  expect(document.activeElement).toBe(picture());
  await user.keyboard('{ArrowLeft}{ArrowUp}{Enter}');
  await user.keyboard('{Shift>}{ArrowRight}{ArrowRight}{/Shift} ');
  await user.keyboard('{Shift>}{ArrowDown}{/Shift}{Enter}');
  expect(now).toEqual([{ x: 4900, y: 4900 }, { x: 6900, y: 4900 }, { x: 6900, y: 5900 }]);
  expect(screen.getByRole('status')).toHaveTextContent('Point 3 set: 69 % from the left, 59 % from the top');
  expect(picture()).toHaveAccessibleName('Camera picture, 3 of 12 points set');
  expect(document.activeElement).toBe(picture());
});

it('moves a point, not over the edge, and says where it is', async () => {
  const user = userEvent.setup();
  renderWithProviders(<Held start={square} />);
  await user.tab();
  await user.tab();
  expect(document.activeElement).toBe(point(1, 3));
  await user.keyboard('{ArrowRight}{Shift>}{ArrowUp}{ArrowUp}{/Shift}');
  expect(now).toEqual([{ x: 1100, y: 0 }, square[1], square[2]]);
  expect(point(1, 3)).toHaveAttribute('aria-valuetext', '11 % from the left, 0 % from the top');
});

it('Delete removes a point and the focus goes to the next one, after the last to the picture', async () => {
  const user = userEvent.setup();
  renderWithProviders(<Held start={square} />);
  point(2, 3).focus();
  await user.keyboard('{Delete}');
  expect(now).toEqual([square[0], square[2]]);
  expect(document.activeElement).toBe(point(2, 2));
  await user.keyboard('{Delete}');
  expect(now).toEqual([square[0]]);
  expect(document.activeElement).toBe(picture());
});

it('a line takes two points and no third, and a button that switches itself off gives the focus to the picture', async () => {
  const user = userEvent.setup();
  renderWithProviders(<Held start={square.slice(0, 2)} mode="line" />);
  await user.tab();
  await user.keyboard('{Enter}');
  expect(now).toHaveLength(2);
  expect(screen.getByRole('status')).toHaveTextContent('All 2 points are set');
  screen.getByRole('button', { name: 'Clear' }).focus();
  await user.keyboard('{Enter}');
  expect(now).toEqual([]);
  expect(document.activeElement).toBe(picture());
});
