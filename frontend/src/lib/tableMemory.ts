// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A table's sort and page, remembered for its place in the browser history.
 *
 * Open a row from page 3 of a list sorted by name and press Back (or reload): the list came back on page 1 in its
 * default order. Kept like the search text (see hooks/useRememberedSearch): per history entry, so Back, Forward and
 * reload return to it and a new visit starts fresh. A table is told apart from others on the page by its columns.
 */
import type { SortingState } from '@tanstack/react-table';
import { PREFIX, entryKey, read, write } from '@/hooks/useRememberedSearch';

export interface TableMemory {
  sorting: SortingState;
  pageIndex: number;
  pageSize: number;
}

export function tableMemoryKey(columnKeys: string[]): string {
  return `${PREFIX}${entryKey()}:table:${columnKeys.join(',')}`;
}

export function readTableMemory(key: string): Partial<TableMemory> | null {
  const raw = read(key);
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as Partial<TableMemory>;
    return {
      sorting: Array.isArray(v.sorting)
        ? v.sorting.filter((s) => s && typeof s.id === 'string' && typeof s.desc === 'boolean')
        : undefined,
      pageIndex: Number.isInteger(v.pageIndex) && (v.pageIndex as number) >= 0 ? v.pageIndex : undefined,
      pageSize: Number.isInteger(v.pageSize) && (v.pageSize as number) > 0 ? v.pageSize : undefined,
    };
  } catch {
    return null;
  }
}

/** Keeps the state, or forgets it when it is the table's default (first page, default size, no sort). */
export function writeTableMemory(key: string, state: TableMemory, defaultPageSize: number): void {
  const isDefault = state.sorting.length === 0 && state.pageIndex === 0 && state.pageSize === defaultPageSize;
  write(key, isDefault ? '' : JSON.stringify(state));
}
