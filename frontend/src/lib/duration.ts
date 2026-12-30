// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Durations in the reader's language. Pages wrote unit letters by hand ("3d 2h", "120ms", "4.5s"), which stayed
 * English in Spanish and Chinese. These use Intl's narrow units: English output is unchanged ("3d 2h", "5m",
 * "120ms"), Spanish reads "5min" and "4,5s", Chinese "3天 2小时".
 */
import { formatLocale } from '@/lib/formatLocale';

export type DurationUnit = 'year' | 'month' | 'day' | 'hour' | 'minute' | 'second' | 'millisecond';

/**
 * One value with its unit; fractionDigits works like toFixed (Math.round when 0). Months take the short form
 * ("3 mths"): the narrow English month is "3m", which reads as minutes. Milliseconds too: "12 ms", as devices send it.
 */
export function formatUnit(value: number, unit: DurationUnit, fractionDigits = 0, lng?: string): string {
  return new Intl.NumberFormat(formatLocale(lng), {
    style: 'unit',
    unit,
    unitDisplay: unit === 'month' || unit === 'millisecond' ? 'short' : 'narrow',
    minimumFractionDigits: fractionDigits,
    maximumFractionDigits: fractionDigits,
  }).format(value);
}

const SPAN_UNITS: Array<[Exclude<DurationUnit, 'year' | 'month' | 'millisecond'>, number]> = [
  ['day', 86_400],
  ['hour', 3_600],
  ['minute', 60],
  ['second', 1],
];

/**
 * Whole seconds as up to `parts` adjacent units, starting at the largest non-zero one and stopping at `smallest`:
 * 266 400 s with the defaults is "3d 2h", 7 500 s is "2h 5m", 300 s is "5m"; with smallest 'second', 245 s is
 * "4m 5s". Zero reads as zero of the smallest unit.
 */
export function formatSpan(
  seconds: number,
  { parts = 2, smallest = 'minute', lng }: { parts?: number; smallest?: 'minute' | 'second'; lng?: string } = {},
): string {
  const units = SPAN_UNITS.slice(0, SPAN_UNITS.findIndex(([u]) => u === smallest) + 1);
  let rest = Math.max(0, Math.floor(seconds));
  const values = units.map(([, size]) => {
    const v = Math.floor(rest / size);
    rest -= v * size;
    return v;
  });
  const first = values.findIndex((v) => v > 0);
  const start = first === -1 ? units.length - 1 : first;
  return units
    .slice(start, start + parts)
    .map(([unit], i) => formatUnit(values[start + i], unit, 0, lng))
    .join(' ');
}

const DEVICE_SPAN =
  /^(?:(\d+) ?w(?:eeks?)?)? ?(?:(\d+) ?d(?:ays?)?)? ?(?:(\d+):(\d+)(?::(\d+))?|(?:(\d+) ?h(?:ours?)?)? ?(?:(\d+) ?m(?:inutes?)?)? ?(?:(\d+) ?s(?:econds?)?)?)$/i;

/**
 * A running time as a device sends it, in the reader's units. Each firewall has a text of its own: OPNsense
 * "41 days, 03:12:09", pfSense "46 Days 11 Hours 02 Minutes 07 Seconds", RouterOS "9w2d05:14:22" or "5m12s"; a number
 * is seconds. Any other text is shown as it came, and nothing is "-".
 */
export function formatDeviceSpan(value: unknown, smallest: 'minute' | 'second' = 'minute'): string {
  if (typeof value === 'number' && Number.isFinite(value)) return formatSpan(value, { smallest });
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) return '-';
  const found = text.length <= 64 ? DEVICE_SPAN.exec(text.replace(/[\s,]+/g, ' ')) : null;
  if (!found) return text;
  const [w, d, clockH, clockM, clockS, h, m, s] = found.slice(1).map((v) => Number(v ?? 0));
  return formatSpan(w * 604_800 + d * 86_400 + (clockH + h) * 3_600 + (clockM + m) * 60 + clockS + s, { smallest });
}

/**
 * A call or recording length as a clock: "0:42", "4:05", and from an hour on "1:15:03". The hand-made "m:ss" on the
 * active calls and voicemail lists read an hour and a quarter as "75:03". A length the PBX did not report is "-", not
 * "0:00".
 */
export function formatClock(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return '-';
  const total = Math.floor(seconds);
  const h = Math.floor(total / 3_600);
  const m = Math.floor((total % 3_600) / 60);
  const s = String(total % 60).padStart(2, '0');
  return h > 0 ? `${h}:${String(m).padStart(2, '0')}:${s}` : `${m}:${s}`;
}

/**
 * How long something took, from milliseconds: below a second in ms ("640ms"), below a minute in seconds with one
 * decimal ("8.4s"), then minutes and seconds ("2m 5s"). A sync or job run written as "8,402ms" made the reader do
 * the division.
 */
export function formatElapsedMs(ms: number, lng?: string): string {
  const value = Math.max(0, ms);
  if (value < 1_000) return formatUnit(value, 'millisecond', 0, lng);
  if (value < 60_000) return formatUnit(value / 1_000, 'second', value < 10_000 ? 1 : 0, lng);
  return formatSpan(value / 1_000, { smallest: 'second', lng });
}
