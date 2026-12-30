// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { formatDateTime, formatLocale } from '@/lib/formatLocale';

/**
 * A device time as the reader's local date and time when it names its zone ("Z" or an offset), as OPNsense's log
 * and MikroTik's session times do; otherwise as given. A time with no zone ("2026-12-07 00:08:40", "Dec  6 22:19:30")
 * is the device's own clock, which the browser cannot place, so it is not converted.
 */
export function zonedTime(value: unknown): string {
  if (typeof value !== 'string') return '';
  const zoned = /(Z|[+-]\d\d:?\d\d)$/.test(value.trim());
  const ms = zoned ? Date.parse(value) : NaN;
  return Number.isFinite(ms) ? formatDateTime(new Date(ms)) : value;
}

/**
 * A device's own clock as its face reads, with its offset: "Dec 8, 2026, 9:30:00 AM (UTC+08:00)". Beside the time zone
 * the device is set to, the reader's local time looked like a clock that is hours wrong. Anything else as given.
 */
export function ownClock(value: unknown): string {
  if (typeof value !== 'string') return '';
  const [, face, offset] = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)$/.exec(value.trim()) ?? [];
  const ms = face ? Date.parse(`${face.replace(' ', 'T')}Z`) : NaN;
  if (!Number.isFinite(ms)) return value;
  const read = new Intl.DateTimeFormat(formatLocale(), { dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC' }).format(ms);
  return `${read} (UTC${offset === 'Z' ? '' : offset})`;
}

/** An ISO time string that names its zone, the only kind `zonedTime` converts. */
export const isZonedIso = (value: unknown): value is string =>
  typeof value === 'string' && /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d\d:?\d\d)$/.test(value.trim());

/**
 * A lease or session end as the device sends it: a zoned ISO time (OPNsense's normalized lease `ends`) or epoch
 * seconds (Kea's `expire`), shown as the reader's date and time; anything else as given, `-` for nothing.
 */
export function deviceTime(value: unknown): string {
  if (value == null || value === '' || value === 0) return '-';
  if (typeof value === 'number' || (typeof value === 'string' && /^\d{9,11}$/.test(value.trim()))) {
    const seconds = Number(value);
    return seconds >= 1e9 ? formatDateTime(new Date(seconds * 1000)) : String(value);
  }
  return zonedTime(value) || '-';
}

/**
 * The same lease or session end as a number to order by (epoch milliseconds), or undefined when there is none. A
 * column showing `deviceTime` sorts by this: its text is the reader's date format, and "Feb 1, 2027" sorts
 * before "Mar 1, 2026".
 */
export function deviceTimeOrder(value: unknown): number | undefined {
  if (value == null || value === '' || value === 0) return undefined;
  if (typeof value === 'number' || (typeof value === 'string' && /^\d{9,11}$/.test(value.trim()))) {
    const seconds = Number(value);
    return seconds >= 1e9 ? seconds * 1000 : undefined;
  }
  if (typeof value !== 'string') return undefined;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : undefined;
}
