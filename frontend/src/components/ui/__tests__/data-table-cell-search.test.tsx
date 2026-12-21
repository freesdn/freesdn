// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A table built only from `cell` renderers (no accessorKey) used to give the search box nothing to match, so
 * typing filtered nothing. A cell-only column whose id names a string or number field is now searched by it.
 */
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DataTable, type DataTableColumn } from '../data-table';

interface Rule {
  id: string;
  name: string;
  port: number;
  meta: { owner: string };
}

const rows: Rule[] = [
  { id: '1', name: 'Corporate to Internet', port: 443, meta: { owner: 'ops' } },
  { id: '2', name: 'Guest isolation', port: 53, meta: { owner: 'ops' } },
];

const columns: DataTableColumn<Rule>[] = [
  { id: 'name', header: 'Name', cell: (r) => <strong>{r.name}</strong> },
  { id: 'port', header: 'Port', cell: (r) => <span>{r.port}</span> },
  { id: 'meta', header: 'Owner', cell: (r) => <span>{r.meta.owner}</span> },
  { id: 'actions', header: '', cell: () => <button type="button">Edit</button> },
];

describe('DataTable search over cell-only columns', () => {
  it('filters by the field the column id names', async () => {
    render(<DataTable data={rows} columns={columns} searchable getRowId={(r) => r.id} />);
    await userEvent.type(screen.getByRole('textbox'), 'guest');
    expect(screen.queryByText('Corporate to Internet')).toBeNull();
    expect(screen.getByText('Guest isolation')).toBeInTheDocument();
  });

  it('matches number fields and shows the no-match state', async () => {
    render(<DataTable data={rows} columns={columns} searchable getRowId={(r) => r.id} />);
    const box = screen.getByRole('textbox');
    await userEvent.type(box, '443');
    expect(screen.getByText('Corporate to Internet')).toBeInTheDocument();
    expect(screen.queryByText('Guest isolation')).toBeNull();
    await userEvent.clear(box);
    await userEvent.type(box, 'qqzz');
    expect(screen.queryByText('Corporate to Internet')).toBeNull();
    expect(screen.queryByText('Guest isolation')).toBeNull();
  });
});
