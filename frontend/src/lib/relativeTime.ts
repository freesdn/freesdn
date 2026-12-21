// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "5m ago" in the reader's language. Six helpers built it in English (`${mins}m ago`, 'Just now', 'Never') and twelve
 * date-fns `formatDistanceToNow` calls had no locale, so Spanish and Chinese pages read "about 2 hours ago".
 * Intl.RelativeTimeFormat writes the phrase and its plural in the app language ("hace 5 min", "5分钟前"); `narrow` is
 * the compact "5m ago" these pages used, `long` the "5 minutes ago" date-fns wrote. Past a week it is a date.
 */
import i18next from 'i18next';
import { formatLocale } from './formatLocale';

export type RelativeTimeStyle = 'narrow' | 'long';

const MINUTE = 60;
const HOUR = 3600;
const DAY = 86400;
const WEEK = 7 * DAY;

/** The phrase, or null for a missing or unparseable time (each caller says "-", "Never" or "Unknown" its own way). */
export function relativeTime(
  value: string | number | Date | null | undefined,
  { style = 'narrow', now = Date.now(), lng }: { style?: RelativeTimeStyle; now?: number; lng?: string } = {},
): string | null {
  if (value === null || value === undefined || value === '') return null;
  const date = value instanceof Date ? value : new Date(value);
  const ms = date.getTime();
  if (!Number.isFinite(ms)) return null;
  const seconds = Math.floor((now - ms) / 1000);
  // A time slightly ahead of this clock (skew) is "just now", as before.
  if (seconds < MINUTE) return i18next.t('common:RelativeTime.justNow', { lng });
  const locale = formatLocale(lng);
  if (seconds >= WEEK) return date.toLocaleDateString(locale);
  const rtf = new Intl.RelativeTimeFormat(locale, { style, numeric: 'auto' });
  if (seconds < HOUR) return rtf.format(-Math.floor(seconds / MINUTE), 'minute');
  if (seconds < DAY) return rtf.format(-Math.floor(seconds / HOUR), 'hour');
  return rtf.format(-Math.floor(seconds / DAY), 'day');
}

/** "Never" when there is no time, "Unknown" when it cannot be read. */
export function relativeTimeOrNever(value: string | null | undefined, style?: RelativeTimeStyle): string {
  if (!value) return i18next.t('common:RelativeTime.never');
  return relativeTime(value, { style }) ?? i18next.t('common:RelativeTime.unknown');
}
