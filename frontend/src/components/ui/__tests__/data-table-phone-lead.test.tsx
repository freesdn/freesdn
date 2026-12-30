// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, render, screen, within } from '@testing-library/react';
import { DataTable, type DataTableColumn } from '../data-table';

/**
 * The alert list on a phone showed severity and source and no title: the columns in front filled the screen. A column
 * with `phoneLead` stands in front there, and only there.
 */
interface Row { id: string; severity: string; source: string; title: string }
const rows: Row[] = [{ id: '1', severity: 'High', source: 'Rule', title: 'Uplink down' }];
const columns: DataTableColumn<Row>[] = [
  { id: 'severity', header: 'Severity', accessorKey: 'severity', phoneLead: true, cell: (r) => r.severity },
  { id: 'source', header: 'Source', accessorKey: 'source', cell: (r) => r.source },
  { id: 'title', header: 'Title', accessorKey: 'title', phoneLead: true, cell: (r) => r.title },
];

function stubWidth(phone: boolean) {
  const listeners = new Set<() => void>();
  const state = { phone };
  vi.spyOn(window, 'matchMedia').mockImplementation((media: string) => ({
    get matches() { return media.includes('max-width') && state.phone; },
    media,
    onchange: null,
    addListener: () => {},
    removeListener: () => {},
    addEventListener: (_: string, fn: () => void) => { listeners.add(fn); },
    removeEventListener: (_: string, fn: () => void) => { listeners.delete(fn); },
    dispatchEvent: () => false,
  }) as unknown as MediaQueryList);
  return (next: boolean) => act(() => { state.phone = next; listeners.forEach((fn) => fn()); });
}
const headers = () => screen.getAllByRole('columnheader').map((h) => h.textContent?.trim());
const cells = () => within(screen.getAllByRole('row')[1]!).getAllByRole('cell').map((c) => c.textContent);

afterEach(() => vi.restoreAllMocks());

describe('columns that lead on a phone', () => {
  it('stand in front on a phone, header and cells alike', () => {
    stubWidth(true);
    render(<DataTable columns={columns} data={rows} searchable={false} />);
    expect(headers()).toEqual(['Severity', 'Title', 'Source']);
    expect(cells()).toEqual(['High', 'Uplink down', 'Rule']);
  });

  it('keep their place on a wider screen', () => {
    stubWidth(false);
    render(<DataTable columns={columns} data={rows} searchable={false} />);
    expect(headers()).toEqual(['Severity', 'Source', 'Title']);
  });

  it('move when the phone is turned', () => {
    const turn = stubWidth(true);
    render(<DataTable columns={columns} data={rows} searchable={false} />);
    turn(false);
    expect(headers()).toEqual(['Severity', 'Source', 'Title']);
    expect(cells()).toEqual(['High', 'Rule', 'Uplink down']);
  });
});
