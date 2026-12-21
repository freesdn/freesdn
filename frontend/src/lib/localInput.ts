// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * An instant as the value of an `<input type="datetime-local">`, which holds the reader's local wall clock
 * ("2026-12-08T09:30"). `toISOString().slice(0, 16)` gives the UTC clock instead, so a field filled that way shows a
 * time off by the reader's offset, and reading it back with `new Date(value)` moves the instant by that offset.
 * An empty or unparseable value gives ''.
 */
export function toLocalInput(value: number | string | Date | null | undefined): string {
  if (value == null || value === '') return '';
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Today's date (or the given instant's) on the reader's calendar, "2026-12-08", for a file name or a date field. */
export function localDate(value: number | Date = Date.now()): string {
  return toLocalInput(value).slice(0, 10);
}
