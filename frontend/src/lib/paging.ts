// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Keeping a page in range. A list that deletes, acknowledges or filters away the last rows of its last page, or a
 * page remembered from an earlier visit, would otherwise sit on an empty page past the end ("No cameras" while the
 * earlier pages still hold some). These give the page the list should step back to.
 */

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
