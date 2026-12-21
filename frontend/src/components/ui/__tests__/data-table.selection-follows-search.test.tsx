// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Bulk actions (delete, reboot, voicemail on or off) act on the rows the table reports as selected. Until 2026-12-08
 * the table reported them only when the selection changed: select two rows, search so one is left, and the page
 * still held both, so a bulk action also took the row the search hid. The report now follows the shown selection.
 */
import { expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DataTable } from '@/components/ui/data-table';

const rows = [
  { id: '1', name: 'Front desk' },
  { id: '2', name: 'Lobby' },
];

it('reports only the selected rows the search leaves showing, and all of them again when it is cleared', async () => {
  const user = userEvent.setup();
  const onSelectionChange = vi.fn();
  render(
    <DataTable
      data={rows}
      columns={[{ id: 'name', header: 'Name', accessorFn: (r: (typeof rows)[number]) => r.name }]}
      searchable
      searchPlaceholder="Search"
      selectable
      onSelectionChange={onSelectionChange}
    />,
  );
  const [selectAll] = screen.getAllByRole('checkbox');
  await user.click(selectAll);
  expect(onSelectionChange.mock.lastCall?.[0].map((r: { id: string }) => r.id)).toEqual(['1', '2']);

  await user.type(screen.getByPlaceholderText('Search'), 'Front');
  expect(await screen.findByText('Front desk')).toBeInTheDocument();
  expect(screen.queryByText('Lobby')).toBeNull();
  expect(onSelectionChange.mock.lastCall?.[0].map((r: { id: string }) => r.id)).toEqual(['1']);

  await user.clear(screen.getByPlaceholderText('Search'));
  expect(await screen.findByText('Lobby')).toBeInTheDocument();
  expect(onSelectionChange.mock.lastCall?.[0].map((r: { id: string }) => r.id)).toEqual(['1', '2']);
});
