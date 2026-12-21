// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * How the shared table sorts a column. TanStack's automatic sort put an empty value (null, undefined, blank text)
 * first going up, ahead of every row that had one: sorting cameras by address showed the ones with no address yet
 * first, guests by CPU the ones with no reading. Empty values now go last in both directions, and the rest compare
 * as numbers, dates, or text read naturally ("cam-9" before "cam-10", "10.0.0.9" before "10.0.0.10").
 */

import { formatLocale } from './formatLocale';

// One collator per app language, made when first needed: text sorts in the reader's language.
const collators = new Map<string, Intl.Collator>();
function collator(): Intl.Collator {
  const locale = formatLocale();
  let c = collators.get(locale);
  if (!c) {
    c = new Intl.Collator(locale, { numeric: true, sensitivity: 'base' });
    collators.set(locale, c);
  }
  return c;
}

/** No value to sort by: null, undefined, NaN, or text that is only spaces. */
export function isEmptyCell(value: unknown): boolean {
  if (value === null || value === undefined) return true;
  if (typeof value === 'number') return Number.isNaN(value);
  if (typeof value === 'string') return value.trim() === '';
  return false;
}

/** Compare two values that are not empty: numbers and dates by value, the rest as natural text. */
export function compareValues(a: unknown, b: unknown): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  if (a instanceof Date && b instanceof Date) return a.getTime() - b.getTime();
  if (typeof a === 'boolean' && typeof b === 'boolean') return Number(a) - Number(b);
  return collator().compare(String(a), String(b));
}

/**
 * The comparison for one sort direction. TanStack flips the result for a descending sort, so an empty value is
 * reported as "less" there, which the flip turns into "after".
 */
export function compareCells(a: unknown, b: unknown, desc: boolean): number {
  const aEmpty = isEmptyCell(a);
  const bEmpty = isEmptyCell(b);
  if (aEmpty && bEmpty) return 0;
  if (aEmpty || bEmpty) {
    const last = aEmpty ? 1 : -1;
    return desc ? -last : last;
  }
  return compareValues(a, b);
}
