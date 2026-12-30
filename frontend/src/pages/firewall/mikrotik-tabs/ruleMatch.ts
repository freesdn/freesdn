// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * RouterOS row keys that say nothing about what a rule matches or does: its id, counters and state flags. `invalid` is
 * not one of them: RouterOS does not use such a rule (its interface is gone, say), so a true one is shown.
 */
const NOT_SHOWN = new Set([
  'chain', 'action', 'comment', 'disabled', 'dynamic', 'bytes', 'packets', 'creation-time',
]);

/**
 * Every setting of a rule that has no column, as RouterOS names it: "connection-state=invalid, in-interface-list=WAN".
 * Anything not known to be a counter or a flag is shown, so a condition this page has never heard of is not hidden.
 */
export function otherSettings(row: Record<string, unknown>, columns: readonly string[]): string {
  return Object.entries(row)
    .filter(([key, value]) =>
      !/^[._]/.test(key) && !NOT_SHOWN.has(key) && !columns.includes(key) &&
      value !== null && value !== undefined && value !== '' && value !== false && value !== 'false' && value !== 'no' &&
      typeof value !== 'object')
    .map(([key, value]) => `${key}=${String(value)}`)
    .join(', ');
}
