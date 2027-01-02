// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The locale numbers and dates are written in. `toLocaleString()` with no argument used the browser's language, so
 * a Spanish page wrote "6,091" and US dates on an English browser while its translated counts said "42.637". This
 * follows the app's language and keeps the browser's own regional variant of that language: an English page on an
 * en-GB browser still writes 05/12/2026, a Spanish page on an en-US browser writes "6091" and "5/12/2026".
 */
import i18next from 'i18next';
import { comesTwice } from './localInput';

const APP_LANGUAGES = ['en', 'es', 'zh'] as const;

function baseOf(tag: string | undefined | null): string {
  const base = (tag ?? '').toLowerCase().split(/[-_]/)[0];
  return (APP_LANGUAGES as readonly string[]).includes(base) ? base : 'en';
}

export function formatLocale(lng?: string): string {
  const base = baseOf(lng ?? i18next.resolvedLanguage ?? i18next.language);
  const browser = typeof navigator === 'undefined' ? [] : (navigator.languages ?? [navigator.language]);
  for (const tag of browser) {
    // The raw language, not baseOf: a French browser must not count as English.
    if (tag && tag.toLowerCase().split(/[-_]/)[0] === base) {
      try {
        return Intl.getCanonicalLocales(tag)[0] ?? base;
      } catch {
        /* a malformed browser tag: fall through to the bare language */
      }
    }
  }
  return base;
}

/**
 * Date presets written in the app's language (see formatLocale). date-fns `format(d, 'PPpp')` and friends always
 * printed English month names, so a Spanish or Chinese page read "Dec 5, 2026, 10:45:34 AM".
 */
const DATE_PRESETS = {
  /** "Dec 5, 2026, 10:45:34 AM" (was date-fns PPpp) */
  dateTime: { dateStyle: 'medium', timeStyle: 'medium' },
  /** "Dec 5, 2026, 10:45 AM" (was MMM d, yyyy HH:mm) */
  dateTimeShort: { dateStyle: 'medium', timeStyle: 'short' },
  /** "Dec 5, 2026" (was MMM d, yyyy) */
  date: { dateStyle: 'medium' },
  /** "Dec 5" (labels under the bars of a day chart) */
  dayMonth: { month: 'short', day: 'numeric' },
  /** "December 2026" (was MMMM yyyy) */
  monthYear: { month: 'long', year: 'numeric' },
  /** "Dec 5, 10:45" (was MMM d, HH:mm) */
  dayTime: { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' },
  /** "10:45:34 AM" (clocks, playheads, events of the day) */
  time: { timeStyle: 'medium' },
  /** "10:45 AM" (chart axes) */
  timeShort: { timeStyle: 'short' },
  /** "Dec 05, 10:45:34" (was MMM dd HH:mm:ss, log lines) */
  logStamp: { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' },
} satisfies Record<string, Intl.DateTimeFormatOptions>;

export type DatePreset = keyof typeof DATE_PRESETS;

/**
 * `lng` overrides the app language (as in formatLocale). A missing or unparsable timestamp gives "-" (Intl throws
 * on an invalid date, and `toLocaleString()` printed "Invalid Date"). In the night the clocks go back, an hour comes
 * twice: its times carry the name of the zone, "1:30 AM EDT" and "1:30 AM EST".
 */
export function formatDateTime(value: Date | number, preset: DatePreset = 'dateTime', lng?: string): string {
  const time = value instanceof Date ? value.getTime() : value;
  if (!Number.isFinite(time)) return '-';
  const locale = formatLocale(lng);
  const style: Intl.DateTimeFormatOptions = DATE_PRESETS[preset];
  const text = new Intl.DateTimeFormat(locale, style).format(value);
  if (!(style.timeStyle || style.hour) || !comesTwice(time)) return text;
  const zone = new Intl.DateTimeFormat(locale, { hour: 'numeric', timeZoneName: 'short' }).formatToParts(value).find((part) => part.type === 'timeZoneName');
  return zone ? `${text} ${zone.value}` : text;
}

/** A count as the app's language writes it: 20,000. Counts in cards do it themselves; one put into a text does not. */
export const formatCount = (count: number, lng?: string): string => count.toLocaleString(formatLocale(lng));
