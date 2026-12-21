// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * An address or a name copied from somewhere else often carries a space at either end. Until 2026-12-08 the shared
 * table and ten list searches on the priority pages (calls, extensions, PBXs, phones, voicemail, cameras, NVRs,
 * the wall sidebar, playback, NVR channels) searched for the space too and matched nothing.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DataTable, type DataTableColumn } from '../data-table';

type Phone = { id: string; name: string; ip: string };
const phones: Phone[] = [
  { id: 'a', name: 'Reception', ip: '192.0.2.10' },
  { id: 'b', name: 'Lab desk', ip: '192.0.2.11' },
];
const columns: DataTableColumn<Phone>[] = [
  { id: 'name', header: 'Name', accessorKey: 'name' },
  { id: 'ip', header: 'Address', accessorKey: 'ip' },
];
const names = () => screen.getAllByRole('row').slice(1).map((row) => row.querySelector('td')?.textContent);

it('a pasted search with spaces around it still finds the row', async () => {
  const user = userEvent.setup();
  render(<DataTable data={phones} columns={columns} />);
  await user.type(screen.getByPlaceholderText('Search…'), ' 192.0.2.11 ');
  await waitFor(() => expect(names()).toEqual(['Lab desk']));
  // The input keeps what was typed.
  expect(screen.getByPlaceholderText('Search…')).toHaveValue(' 192.0.2.11 ');
});

it('no priority page searches for the spaces around a query', () => {
  const root = join(__dirname, '..', '..', '..');
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name !== '__tests__' && name !== 'demo') walk(p);
      } else if (name.endsWith('.tsx') || name.endsWith('.ts')) {
        for (const line of readFileSync(p, 'utf8').split('\n')) {
          if (/\b\w*(search|query)\w*\.toLowerCase\(\)/i.test(line) || /\.includes\(\w*(search|query)\w*\)/i.test(line)) {
            hits.push(`${p.slice(root.length)}: ${line.trim()}`);
          }
        }
      }
    }
  };
  for (const dir of ['pages/firewall', 'pages/voip', 'pages/cameras', 'pages/storage', 'pages/hypervisor', 'components/cameras', 'components/gateways']) {
    walk(join(root, dir));
  }
  expect(hits).toEqual([]);
});
