// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN

/**
 * An instant as the value of an `<input type="datetime-local">`, which holds the reader's local wall clock
 * ("2026-12-08T09:30"). `toISOString().slice(0, 16)` gives the UTC clock instead, so a field filled that way shows a
 * time off by the reader's offset, and reading it back with `new Date(value)` moves the instant by that offset.
 * An empty or unparseable value gives ''.
 */
export function toLocalInput(value: number | string | Date | null | undefined, seconds = false): string {
  if (value == null || value === '') return '';
  const d = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(d.getTime())) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}${seconds ? `:${pad(d.getSeconds())}` : ''}`;
}

/**
 * What the clock change does to a time in a field: "twice" when that hour comes twice (the clocks go back), with the
 * first instant and how much later the second one is; "never" when it is left out (the clocks go forward).
 */
export function clockChangeAt(text: string): { kind: 'twice'; first: number; later: number } | { kind: 'never' } | null {
  const first = text ? new Date(text).getTime() : NaN;
  if (!Number.isFinite(first)) return null;
  // The browser drops ":00" from a time without seconds.
  const same = (ms: number) => toLocalInput(ms, true).slice(0, text.length) === text;
  if (!same(first)) return { kind: 'never' };
  const later = (new Date(first + 3 * 3_600_000).getTimezoneOffset() - new Date(first).getTimezoneOffset()) * 60_000;
  return later > 0 && same(first + later) ? { kind: 'twice', first, later } : null;
}

/** Whether the local clock shows this instant's time twice: in the night the clocks go back. */
export function comesTwice(ms: number): boolean {
  const offset = (at: number) => new Date(at).getTimezoneOffset() * 60_000;
  const [before, now, after] = [offset(ms - 3 * 3_600_000), offset(ms), offset(ms + 3 * 3_600_000)];
  return (after > now && offset(ms + after - now) === after) || (now > before && offset(ms - (now - before)) === before);
}

/** Today's date (or the given instant's) on the reader's calendar, "2026-12-08", for a file name or a date field. */
export function localDate(value: number | Date = Date.now()): string {
  return toLocalInput(value).slice(0, 10);
}
