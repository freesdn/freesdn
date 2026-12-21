// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A MAC is stored as its vendor writes it ("00:0b:82:1a:2b:3c", "00-0B-82-...", "000b.821a.2b3c"). Until 2026-12-08
 * a list search compared characters, so "000B82" or "00-0b-82" found nothing on a phone stored with colons. The
 * shared table search and the phone, NVR and discovery searches match a MAC across separators now.
 */
import { expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DataTable } from '@/components/ui/data-table';
import { textMatches } from '../search';

it('matches a MAC typed with other separators, or none', () => {
  for (const q of ['00:0b:82', '00-0B-82', '000b82', '000b.821a', '00 0b 82 1a', '1a2b3c', '1A:2B:3C']) {
    expect(textMatches('00:0b:82:1a:2b:3c', q), q).toBe(true);
  }
  expect(textMatches('000b.821a.2b3c', '00:0b:82:1a')).toBe(true);
  expect(textMatches('00:0b:82:1a:2b:3c', '00:0c')).toBe(false);
  // Not a MAC-shaped query: plain text rules apply.
  expect(textMatches('10.0.0.5', '10.0.0')).toBe(true);
  // Only a MAC value is compared without separators.
  expect(textMatches('10.10.0.1', '1010')).toBe(false);
  expect(textMatches('2026-12-08', '1208')).toBe(false);
  expect(textMatches('desk-phone', 'phone')).toBe(true);
  expect(textMatches(null, 'x')).toBe(false);
  expect(textMatches(null, '  ')).toBe(true);
});

it('a table search finds a row by its MAC written without separators', async () => {
  const user = userEvent.setup();
  const rows = [
    { id: '1', name: 'Front desk', mac: '00:0b:82:1a:2b:3c' },
    { id: '2', name: 'Lobby', mac: '02:00:00:aa:bb:cc' },
  ];
  render(
    <DataTable
      data={rows}
      columns={[
        { id: 'name', header: 'Name', accessorFn: (r: (typeof rows)[number]) => r.name },
        { id: 'mac', header: 'MAC', accessorFn: (r: (typeof rows)[number]) => r.mac },
      ]}
      searchable
      searchPlaceholder="Search"
    />,
  );
  await user.type(screen.getByPlaceholderText('Search'), '000B821A');
  expect(await screen.findByText('Front desk')).toBeInTheDocument();
  expect(screen.queryByText('Lobby')).toBeNull();
});
