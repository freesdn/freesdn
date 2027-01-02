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

  describe('while a sync moves rows to the top', () => {
    const list = (count: number) => Array.from({ length: count }, (_, i) => ({ id: `r${i}` }));
    /** 10 pages of 10. After the reads named here the last rows of the list come to its top. */
    const moving = (moves: Record<number, number>, always = 0) => {
      let all = list(100), reads = 0;
      return { read: async (offset: number) => {
        const items = all.slice(offset, offset + 10);
        reads++;
        const n = moves[reads] ?? always;
        if (n) all = [...all.slice(-n), ...all.slice(0, -n)];
        return { data: { items, total: 100 } };
      }, reads: () => reads };
    };

    it('a whole page of them does not end the list', async () => {
      const server = moving({ 1: 10 });
      const { items, total } = (await wholeList(10, server.read)).data;
      expect([new Set(items.map((r) => r.id)).size, total]).toEqual([100, 100]);
      expect(server.reads()).toBeLessThanOrEqual(12);
    });

    it('a few of them are not missing', async () => {
      const { items, total } = (await wholeList(10, moving({ 4: 3, 7: 2 }).read)).data;
      expect([items.length, total]).toEqual([100, 100]);
    });

    it('does not count a row that was deleted for the one that moved behind the reader', async () => {
      let all = list(100), reads = 0;
      const read = async (offset: number) => {
        const data = { items: all.slice(offset, offset + 10), total: all.length };
        // The first row goes after it was read: r10 takes the last place of the first page.
        if (++reads === 1) all = all.slice(1);
        return { data };
      };
      const { items, total } = (await wholeList(10, read)).data;
      expect(items.map((r) => r.id)).toEqual(all.map((r) => r.id));
      expect(total).toBe(99);
      expect(reads).toBeLessThanOrEqual(13);
    });

    it('says that it is not whole when rows are deleted all the time', async () => {
      let all = list(100), reads = 0;
      const { items, total } = (await wholeList(10, async (offset: number) => {
        const answer = { data: { items: all.slice(offset, offset + 10), total: all.length } };
        reads++;
        all = all.slice(1);
        return answer;
      })).data;
      expect(total).toBeGreaterThan(items.length);
      expect(reads).toBeLessThan(40);
    });

    it('keeps the total of the server when it never gets them all, so that a file says it is cut', async () => {
      const { items, total } = (await wholeList(10, async (offset: number) => ({ data: { items: list(90).slice(offset, offset + 10), total: 100 } }))).data;
      expect([items.length, total]).toEqual([90, 100]);
    });

    it('ends with a server that gives the same page for every number', async () => {
      const read = vi.fn(async () => ({ data: { items: list(10), total: 5_000 } }));
      const { items, total } = (await wholeList(10, read)).data;
      expect([items.length, total]).toEqual([10, 5_000]);
      expect(read.mock.calls.length).toBeLessThan(10);
    });
  });

  it('reads 10,000 rows, and of more it keeps the total the server gave', async () => {
    const server = (total: number) => async (offset: number) => ({
      data: { items: Array.from({ length: Math.min(100, total - offset) }, (_, i) => ({ id: `r${offset + i}` })), total },
    });
    const all = (await wholeList(100, server(10_000))).data;
    expect([all.items.length, all.total]).toEqual([10_000, 10_000]);
    const cut = (await wholeList(100, server(10_001))).data;
    expect([cut.items.length, cut.total]).toEqual([10_000, 10_001]);
  });
});
