// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A row with no value in the sorted column (a camera with no address yet, a guest with no CPU reading, a disk with no
 * temperature) belongs after the rows that have one, whichever way the column sorts: the rows with values are what a
 * sort is for. Text and numbers both.
 */
import { fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { DataTable } from '../data-table';
import { compareCells } from '@/lib/compareCells';

type Row = { id: string; name: string; ip: string | null; cpu: number | null };

const rows: Row[] = [
  { id: '1', name: 'alpha', ip: '10.0.0.2', cpu: 20 },
  { id: '2', name: 'bravo', ip: null, cpu: null },
  { id: '3', name: 'charlie', ip: '10.0.0.1', cpu: 5 },
  { id: '4', name: 'delta', ip: '', cpu: 50 },
];

function names() {
  const body = screen.getAllByRole('rowgroup')[1];
  return within(body).getAllByRole('row').map((r) => within(r).getAllByRole('cell')[0].textContent);
}

function show() {
  render(
    <MemoryRouter>
      <DataTable
        data={rows}
        columns={[
          { id: 'name', header: 'Name', accessorKey: 'name' },
          { id: 'ip', header: 'Address', accessorKey: 'ip' },
          { id: 'cpu', header: 'CPU', accessorKey: 'cpu' },
        ]}
      />
    </MemoryRouter>,
  );
}

describe('natural order of values', () => {
  it('numbers by value, text with its numbers read as numbers', () => {
    const asc = (xs: unknown[]) => [...xs].sort((a, b) => compareCells(a, b, false));
    expect(asc(['cam-10', 'cam-9', 'Cam-1'])).toEqual(['Cam-1', 'cam-9', 'cam-10']);
    expect(asc(['10.0.0.10', '10.0.0.9', '10.0.0.100'])).toEqual(['10.0.0.9', '10.0.0.10', '10.0.0.100']);
    expect(asc([10, 9, 100])).toEqual([9, 10, 100]);
    expect(asc([null, 3, '', 1])).toEqual([1, 3, null, '']);
  });
});

describe('empty values sort last', () => {
  it('text, both directions', () => {
    show();
    const header = screen.getByRole('button', { name: /Address/ });
    fireEvent.click(header);
    expect(names().slice(0, 2)).toEqual(['charlie', 'alpha']);
    expect(names().slice(2).sort()).toEqual(['bravo', 'delta']);
    fireEvent.click(header);
    expect(names().slice(0, 2)).toEqual(['alpha', 'charlie']);
    expect(names().slice(2).sort()).toEqual(['bravo', 'delta']);
  });

  it('numbers, both directions', () => {
    show();
    const header = screen.getByRole('button', { name: /CPU/ });
    fireEvent.click(header);
    expect(names()).toEqual(['charlie', 'alpha', 'delta', 'bravo']);
    fireEvent.click(header);
    expect(names()).toEqual(['delta', 'alpha', 'charlie', 'bravo']);
  });
});
