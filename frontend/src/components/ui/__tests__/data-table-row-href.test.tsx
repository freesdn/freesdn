// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A row that opens a page is not a link, so Ctrl/Cmd-click and a middle click opened the page in place (losing the
 * filtered list) or did nothing. With `rowHref` they open it in a new tab, as a link would; a plain click still
 * opens it here.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import { DataTable, type DataTableColumn } from '../data-table';

interface Site {
  id: string;
  name: string;
}

const columns: DataTableColumn<Site>[] = [{ id: 'name', header: 'Site', accessorKey: 'name' }];

function setup() {
  const opened = vi.fn();
  render(
    <DataTable
      data={[{ id: 's-1', name: 'HQ Campus' }]}
      columns={columns}
      getRowId={(r) => r.id}
      searchable={false}
      onRowClick={(r) => opened(r.id)}
      rowHref={(r) => `/sites/${r.id}`}
    />,
  );
  const open = vi.fn();
  vi.stubGlobal('open', open);
  return { opened, open, cell: screen.getByText('HQ Campus') };
}

afterEach(() => vi.unstubAllGlobals());

describe('DataTable rowHref', () => {
  it('opens here on a plain click', () => {
    const { opened, open, cell } = setup();
    fireEvent.click(cell);
    expect(opened).toHaveBeenCalledWith('s-1');
    expect(open).not.toHaveBeenCalled();
  });

  it('opens a new tab on Ctrl/Cmd-click and on a middle click', () => {
    const { opened, open, cell } = setup();
    fireEvent.click(cell, { ctrlKey: true });
    fireEvent.click(cell, { metaKey: true });
    fireEvent(cell, new MouseEvent('auxclick', { bubbles: true, cancelable: true, button: 1 }));
    expect(open).toHaveBeenCalledTimes(3);
    expect(open).toHaveBeenCalledWith('/sites/s-1', '_blank', 'noopener');
    expect(opened).not.toHaveBeenCalled();
  });
});

describe('rows that navigate say where to', () => {
  const PAGES = join(__dirname, '..', '..', '..', 'pages');
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = join(dir, e.name);
      if (e.isDirectory()) return e.name === '__tests__' ? [] : files(p);
      return p.endsWith('.tsx') ? [p] : [];
    });

  it('every DataTable whose row click navigates also passes rowHref', () => {
    const offenders = files(PAGES).flatMap((p) => {
      const src = readFileSync(p, 'utf8');
      const rel = relative(PAGES, p).replace(/\\/g, '/');
      // A row click that calls navigate(...) inline, or a handler named in the file that does.
      return [...src.matchAll(/onRowClick=\{([^}]*navigate\([^)]*\)[^}]*|handleRowClick)\}/g)]
        .filter((m) => !src.slice(m.index, m.index + 400).includes('rowHref='))
        .map(() => rel);
    });
    expect(offenders).toEqual([]);
  });
});
