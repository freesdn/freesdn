// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A periodic refetch threw a table back to page 1 (TanStack resets the page whenever the rows change), and Back or
 * reload lost the page and the sort. The page now moves only when what is listed changes, and sort and page are
 * remembered for the history entry.
 */
import { describe, expect, it } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { DataTable, type DataTableColumn } from '../data-table';

interface Item {
  id: string;
  name: string;
}
const rows = (n: number, tag = ''): Item[] =>
  Array.from({ length: n }, (_, i) => ({ id: `i${i}`, name: `Item ${String(i).padStart(2, '0')}${tag}` }));
const columns: DataTableColumn<Item>[] = [{ id: 'name', header: 'Name', accessorKey: 'name' }];
const table = (data: Item[]) => (
  <DataTable data={data} columns={columns} getRowId={(r) => r.id} searchable={false} defaultPageSize={10} />
);
const pageText = () => screen.getByText(/Page \d+ of \d+/).textContent;

describe('DataTable page and sort', () => {
  it('stays on its page when a refetch brings the same rows back', () => {
    const { rerender } = render(table(rows(25)));
    fireEvent.click(screen.getByRole('button', { name: /next/i }));
    expect(pageText()).toContain('Page 2 of 3');
    rerender(table(rows(25, ' ')));
    expect(pageText()).toContain('Page 2 of 3');
  });

  it('goes back to page 1 when sorting changes', () => {
    render(table(rows(25)));
    fireEvent.click(screen.getByRole('button', { name: /next/i }));
    fireEvent.click(screen.getByRole('button', { name: /Name/ }));
    expect(pageText()).toContain('Page 1 of 3');
  });

  it('comes back on the same page and sort after the page is left and opened again', () => {
    const first = render(table(rows(25)));
    fireEvent.click(screen.getByRole('button', { name: /Name/ }));
    fireEvent.click(screen.getByRole('button', { name: /next/i }));
    const sortBefore = screen.getByRole('columnheader', { name: /Name/ }).getAttribute('aria-sort');
    first.unmount();

    render(table(rows(25)));
    expect(pageText()).toContain('Page 2 of 3');
    expect(screen.getByRole('columnheader', { name: /Name/ }).getAttribute('aria-sort')).toBe(sortBefore);
  });
});
