// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** Switches and access points stopped at 200 rows, VLANs, WiFi, phones and devices at 500, with nothing said. */
import { describe, expect, it, vi } from 'vitest';
import { readAllPages, wholeList } from '../readAllPages';

const rows = Array.from({ length: 7 }, (_, i) => ({ id: `r${i}` }));
const slice = (offset: number, size: number) => rows.slice(offset, offset + size);

describe('readAllPages', () => {
  it('reads on until the total is reached', async () => {
    const read = vi.fn(async (page: number) => ({ data: { items: slice((page - 1) * 3, 3), total: 7 } }));
    expect(await readAllPages(3, read)).toEqual(rows);
    expect(read).toHaveBeenCalledTimes(3);
  });

  it('asks once when everything fits on one page', async () => {
    const read = vi.fn(async () => ({ data: { items: rows, total: 7 } }));
    expect(await readAllPages(7, read)).toHaveLength(7);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('reads a plain list, which says no total, until a page is not full', async () => {
    const read = vi.fn(async (page: number) => ({ data: slice((page - 1) * 3, 3) }));
    expect(await readAllPages(3, read)).toEqual(rows);
    expect(read).toHaveBeenCalledTimes(3);
  });

  it('stops when a server gives the same page again', async () => {
    const read = vi.fn(async () => ({ data: slice(0, 3) }));
    expect(await readAllPages(3, read)).toHaveLength(3);
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('gives a page the shape of one reply, with the number of rows as total', async () => {
    const read = vi.fn(async (offset: number, _page: number) => ({ data: { items: slice(offset, 3), total: 7 } }));
    expect((await wholeList(3, read)).data).toEqual({ items: rows, total: 7 });
    expect(read.mock.calls).toEqual([[0, 1], [3, 2], [6, 3]]);
  });
});
