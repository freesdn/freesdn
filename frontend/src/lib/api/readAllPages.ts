// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/** A guard against a reply that never ends. */
const MAX_PAGES = 50;

/** Every row of a paged list, page by page: a picker that stops at the first page hides the rest. */
export async function readAllPages<T extends { id: string }>(
  size: number,
  read: (page: number) => Promise<{ data: T[] | { items?: T[] | null; total?: number | null } | null }>,
): Promise<T[]> {
  const byId = new Map<string, T>();
  for (let page = 1; page <= MAX_PAGES; page++) {
    const { data } = await read(page);
    const items = (Array.isArray(data) ? data : data?.items) ?? [];
    // A plain list says no total: only a page that is not full is the last one.
    const total = Array.isArray(data) ? Infinity : (data?.total ?? 0);
    const before = byId.size;
    for (const row of items) byId.set(row.id, row);
    if (items.length < size || page * size >= total || byId.size === before) break;
  }
  return [...byId.values()];
}

/** The same, in the shape of one reply, for a page that reads `data.items` and `data.total`. */
export async function wholeList<T extends { id: string }>(
  size: number,
  read: (offset: number, page: number) => Promise<{ data: T[] | { items?: T[] | null; total?: number | null } | null }>,
): Promise<{ data: { items: T[]; total: number } }> {
  const items = await readAllPages<T>(size, (page) => read((page - 1) * size, page));
  return { data: { items, total: items.length } };
}
