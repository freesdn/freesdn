// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** A guard against a reply that never ends. The smallest pages are of 100 rows: 10,000 still fit. */
const MAX_PAGES = 100;

/** Every row of a paged list, page by page: a picker that stops at the first page hides the rest. */
export async function readAllPages<T extends { id: string }>(
  size: number,
  read: (page: number) => Promise<{ data: T[] | { items?: T[] | null; total?: number | null } | null }>,
): Promise<T[]> {
  return (await readPages(size, read)).items;
}

/**
 * A list sorted by "last seen" moves while it is read: a sync puts rows from further down on top, behind the reader. A
 * page then brings rows it has already, and the moved ones are missing at the end: the next round finds them on top.
 */
const ROUNDS = 3;

async function readPages<T extends { id: string }>(
  size: number,
  read: (page: number) => Promise<{ data: T[] | { items?: T[] | null; total?: number | null } | null }>,
): Promise<{ items: T[]; total: number }> {
  const byId = new Map<string, T>();
  let total = Infinity;
  let most = 0;
  for (let round = 1; round <= ROUNDS; round++) {
    const had = byId.size;
    let nothingNew = 0;
    let shrank = false;
    for (let page = 1; page <= MAX_PAGES; page++) {
      const { data } = await read(page);
      const items = (Array.isArray(data) ? data : data?.items) ?? [];
      // A plain list says no total: only a page that is not full is the last one.
      total = Array.isArray(data) ? Infinity : (data?.total ?? 0);
      shrank = total < most;
      if (shrank) break;
      if (total !== Infinity) most = total;
      const before = byId.size;
      for (const row of items) byId.set(row.id, row);
      if (items.length < size || page * size >= total || byId.size >= total) break;
      // Twice in a row is a server that gives the same page for every number.
      if (byId.size > before) nothingNew = 0;
      else if (total === Infinity || ++nothingNew === 2) break;
    }
    // Rows were deleted, and nothing says which. One that was read already counted for a row that moved up behind the
    // reader: the number was right, and a row was missing. So it starts again, and at last says that it is not whole.
    if (shrank) {
      if (round === ROUNDS) return { items: [...byId.values()], total: most };
      byId.clear();
      most = 0;
      continue;
    }
    // Complete, no total to compare with, more than it reads, or a round that found nothing.
    if (total === Infinity || byId.size >= total || total > size * MAX_PAGES || byId.size === had) break;
  }
  return { items: [...byId.values()], total: total === Infinity ? byId.size : Math.max(total, byId.size) };
}

/** The same, in the shape of one reply, for a page that reads `data.items` and `data.total`. Fewer rows than there are: the total says so. */
export async function wholeList<T extends { id: string }>(
  size: number,
  read: (offset: number, page: number) => Promise<{ data: T[] | { items?: T[] | null; total?: number | null } | null }>,
): Promise<{ data: { items: T[]; total: number } }> {
  return { data: await readPages<T>(size, (page) => read((page - 1) * size, page)) };
}
