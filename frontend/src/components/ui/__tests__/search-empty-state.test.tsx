// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A search that matches nothing must not show the first-use empty state ("No X available. Items will appear here
 * once added."), which reads as if there were no data at all.
 */
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DataTable, type DataTableColumn } from '../data-table';
import { SearchEmptyState } from '../empty-state';

interface Row {
  id: string;
  name: string;
}
const columns: DataTableColumn<Row>[] = [{ id: 'name', header: 'Name', accessorKey: 'name' }];

describe('no-match empty states', () => {
  it('DataTable names the page search when the page filtered the rows away', () => {
    render(
      <DataTable
        data={[]}
        columns={columns}
        searchable={false}
        searchQuery="core"
        itemName="sites"
        emptyState={<p>Add your first site</p>}
      />,
    );
    expect(screen.queryByText('Add your first site')).toBeNull();
    expect(screen.getByText('No sites match "core". Try adjusting your search.')).toBeInTheDocument();
  });

  it('DataTable keeps the first-use state when there is no search', () => {
    render(
      <DataTable data={[]} columns={columns} searchable={false} searchQuery="  " emptyState={<p>Add your first site</p>} />,
    );
    expect(screen.getByText('Add your first site')).toBeInTheDocument();
  });

  it('SearchEmptyState quotes the search and clears it', async () => {
    const onClear = vi.fn();
    render(<SearchEmptyState query=" lobby " onClear={onClear} />);
    expect(screen.getByText('No matches')).toBeInTheDocument();
    expect(screen.getByText('Nothing matches "lobby". Try another search.')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Clear search' }));
    expect(onClear).toHaveBeenCalledOnce();
  });
});
