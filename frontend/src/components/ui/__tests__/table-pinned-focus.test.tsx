// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keyboard walk of 2026-12-30: in a table wider than its box the last column is pinned, and the heading that had the
 * focus lay under it ("Fired" and "Last evaluated" of the alert rules, "CPU" of the devices). The browser counts 32
 * pixels as seen and does not scroll.
 */
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '../table';

vi.mock('@/hooks/useHorizontalOverflow', () => ({ useHorizontalOverflow: () => true }));

const place = (el: Element, left: number, right: number) => {
  el.getBoundingClientRect = () => ({ left, right, width: right - left, top: 0, bottom: 20, height: 20, x: left, y: 0, toJSON: () => ({}) });
};

function show(position: string) {
  const { container } = render(
    <Table>
      <TableHeader><TableRow>
        <TableHead><button type="button">Rule</button></TableHead>
        <TableHead><button type="button">Fired</button></TableHead>
        <TableHead style={{ position: position as 'sticky' }}><button type="button">Columns</button></TableHead>
      </TableRow></TableHeader>
      <TableBody><TableRow><TableCell>CPU high</TableCell><TableCell>3</TableCell><TableCell>Edit</TableCell></TableRow></TableBody>
    </Table>,
  );
  const button = (name: string) => screen.getByRole('button', { name });
  const box = container.querySelector('[data-x-overflow]') as HTMLElement;
  place(box, 0, 500);
  place(button('Rule'), 10, 60);
  place(button('Fired'), 350, 420);
  place(button('Columns').parentElement as Element, 400, 500);
  place(button('Columns'), 410, 490);
  return { box, button };
}

it('moves what the keyboard lands on clear of the pinned column', async () => {
  const { box } = show('sticky');
  await userEvent.tab();
  expect(box.scrollLeft).toBe(0);
  await userEvent.tab();
  expect(screen.getByRole('button', { name: 'Fired' })).toHaveFocus();
  expect(box.scrollLeft).toBe(28);
  // The pinned column's own button is always in view.
  await userEvent.tab();
  expect(box.scrollLeft).toBe(28);
});

it('moves nothing under a mouse press', async () => {
  const { box, button } = show('sticky');
  const fired = button('Fired');
  // jsdom calls every focus a visible one.
  Object.assign(fired, { matches: () => false });
  fireEvent.focusIn(fired);
  expect(box.scrollLeft).toBe(0);
});

it('leaves a table alone whose last column is not pinned', async () => {
  const { box } = show('static');
  await userEvent.tab();
  await userEvent.tab();
  expect(box.scrollLeft).toBe(0);
});
