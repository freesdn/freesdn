// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Pages pass a new `columns` array on every render. DataTable wrapped each column's cell in a new function each
 * time, which React took for a new component type, so every periodic refetch rebuilt every cell: an open row menu
 * closed, keyboard focus in a row fell to the page (880 cell rebuilds in 20 s on /firewall/rules). Cells now stay
 * mounted and update in place, and show the latest definition.
 */
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import { DataTable, type DataTableColumn } from '../data-table';

interface Rule {
  id: string;
  name: string;
  hits: number;
}

const columnsFor = (suffix: string): DataTableColumn<Rule>[] => [
  { id: 'name', header: 'Rule', accessorKey: 'name' },
  { id: 'hits', header: `Hits${suffix}`, cell: (r) => <button type="button">{`${r.hits} hits${suffix}`}</button> },
];

describe('DataTable keeps its cells mounted', () => {
  it('reuses the cell elements when a page re-renders with new columns and data', () => {
    const rows = [{ id: 'r1', name: 'Allow DNS', hits: 4 }];
    const { rerender } = render(
      <DataTable data={rows} columns={columnsFor('')} getRowId={(r) => r.id} getRowLabel={(r) => r.name} selectable searchable={false} />,
    );
    const button = screen.getByRole('button', { name: '4 hits' });
    const checkbox = screen.getByRole('checkbox', { name: /Allow DNS/ });
    button.focus();

    // A refetch: same row, new objects, new column array, new label function.
    rerender(
      <DataTable data={[{ id: 'r1', name: 'Allow DNS', hits: 5 }]} columns={columnsFor('!')} getRowId={(r) => r.id} getRowLabel={(r) => r.name} selectable searchable={false} />,
    );
    const updated = screen.getByRole('button', { name: '5 hits!' });
    expect(updated).toBe(button);
    expect(document.activeElement).toBe(button);
    expect(screen.getByRole('checkbox', { name: /Allow DNS/ })).toBe(checkbox);
    expect(screen.getByText('Hits!')).toBeTruthy();
  });

  it('keeps columns without an id apart', () => {
    const cols = [
      { header: 'On', accessorKey: 'on', cell: (r: { on: string; url: string }) => <span>{r.on === '1' ? 'Yes' : 'No'}</span> },
      { header: 'URL', accessorKey: 'url', cell: (r: { on: string; url: string }) => <span>{r.url}</span> },
      { header: 'Note', accessorKey: 'note' },
    ] as DataTableColumn<{ on: string; url: string }>[];
    render(<DataTable data={[{ on: '1', url: 'https://lists.example/ads' }]} columns={cols} searchable={false} />);
    expect(screen.getByText('Yes')).toBeTruthy();
    expect(screen.getByText('https://lists.example/ads')).toBeTruthy();
    expect(screen.getByText('URL')).toBeTruthy();
  });
});
