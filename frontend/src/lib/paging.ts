// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keeping a page in range. A list that deletes, acknowledges or filters away the last rows of its last page, or a
 * page remembered from an earlier visit, would otherwise sit on an empty page past the end ("No cameras" while the
 * earlier pages still hold some). These give the page the list should step back to.
 */

type QueryKey = readonly unknown[];

/**
 * `placeholderData` for a list that the server answers page by page: the page before stays until the next one is there.
 * Without it the list was empty meanwhile: "Next" was switched off or taken away with the keyboard focus on it, and
 * the focus went to "Previous" (E1834). Only when nothing but the page changed: after another site, filter or search
 * the old rows would be wrong ones.
 *
 * `page` says where the page stands in the key: its place, or the name of its field.
 */
export function keepWhilePaging(key: QueryKey, page: number | string) {
  const rest = (k: QueryKey) =>
    JSON.stringify(k.map((part, i) => (i === page ? null : part)), (name, value: unknown) => (name === page ? null : value));
  return <T>(previous: T | undefined, query?: { queryKey: QueryKey }): T | undefined =>
    query && rest(query.queryKey) === rest(key) ? previous : undefined;
}

/** Rows of the page before, while the next one loads (with `aria-busy`). */
export const WAITING_ROWS = 'opacity-60 transition-opacity';

/** The page index (0-based) within `pageCount` pages; the first page when there are none. */
export function clampPage(page: number, pageCount: number): number {
  return Math.max(0, Math.min(page, pageCount - 1));
}

/** The offset of the last page that still has rows, when `offset` is past `total`; otherwise `offset`. */
export function clampOffset(offset: number, limit: number, total: number): number {
  if (total <= 0 || limit <= 0) return 0;
  if (offset < total) return offset;
  return Math.floor((total - 1) / limit) * limit;
}
