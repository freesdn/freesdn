// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keyboard walk of 2026-12-30 over every page: a text that is a stop only because its note opens there, and a table row
 * that opens, had no name in the browser. A screen reader stopped there and said nothing.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it, vi } from 'vitest';
import { DataTable } from '../data-table';
import { Tooltip, TooltipContent, TooltipProvider, TooltipStop, TooltipTrigger } from '../tooltip';

const pages = (dir: string): string[] => readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
  if (e.isDirectory()) return e.name === '__tests__' ? [] : pages(join(dir, e.name));
  return /(?<!\.(test|stories))\.tsx$/.test(e.name) ? [join(dir, e.name)] : [];
});
const SRC = join(__dirname, '..', '..', '..');
const withNote = (stop?: boolean) => (
  <TooltipProvider delayDuration={0}>
    <Tooltip>
      <TooltipTrigger asChild><TooltipStop stop={stop} className="text-xs">2 hours ago</TooltipStop></TooltipTrigger>
      <TooltipContent>30 December 2026, 10:15</TooltipContent>
    </Tooltip>
  </TooltipProvider>
);

it('is named by what it says, and its note opens with the focus', async () => {
  render(withNote());
  await userEvent.tab();
  const stop = screen.getByRole('group', { name: '2 hours ago' });
  expect(stop).toHaveFocus();
  expect(stop).toHaveClass('text-xs');
  expect(await screen.findByRole('tooltip')).toHaveTextContent('30 December 2026');
});

it('is no stop without a note', async () => {
  render(withNote(false));
  await userEvent.tab();
  expect(document.body).toHaveFocus();
  expect(screen.queryByRole('group')).not.toBeInTheDocument();
});

it('no note hangs on a drawing alone, where only the mouse finds it', () => {
  const drawings = pages(SRC).filter((file) => /<TooltipTrigger asChild>\s*<[A-Z]\w+( className="[^"]*")? \/>/.test(readFileSync(file, 'utf8')));
  expect(drawings).toEqual([]);
});

it('no plain element takes the focus without a name', () => {
  const bare = pages(SRC).filter((file) => /<(span|div|p|Badge)\s(?![^>]*(aria-label|role)=)[^>]*tabIndex=(\{(?!-1)|"0)/.test(readFileSync(file, 'utf8')));
  expect(bare).toEqual([]);
});

it('a row that opens has a name: its label, or what it holds', () => {
  const rows = [{ id: 'one two', name: 'Lobby', floor: 'Ground' }];
  const columns = [{ id: 'name', accessorKey: 'name' as const, header: 'Name' }, { id: 'floor', accessorKey: 'floor' as const, header: 'Floor' }];
  const { rerender } = render(<DataTable data={rows} columns={columns} onRowClick={vi.fn()} />);
  expect(screen.getByRole('row', { name: 'Lobby Ground' })).toHaveAttribute('aria-labelledby');
  rerender(<DataTable data={rows} columns={columns} onRowClick={vi.fn()} getRowLabel={(row) => row.name} />);
  expect(screen.getByRole('row', { name: 'Lobby' })).toBeInTheDocument();
});
