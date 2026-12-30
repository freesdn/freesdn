// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * "5m ago" in the reader's language. Six helpers built it in English (`${mins}m ago`, 'Just now', 'Never') and twelve
 * date-fns `formatDistanceToNow` calls had no locale, so Spanish and Chinese pages read "about 2 hours ago".
 * Intl.RelativeTimeFormat writes the phrase and its plural in the app language ("hace 5 min", "5分钟前"); `narrow` is
 * the compact "5m ago" these pages used, `long` the "5 minutes ago" date-fns wrote. Past a week it is a date, with the
 * time of day where `timeOfDay` asks for it: forty motion alarms of one day all read "12/21/2026".
 */
import i18next from 'i18next';
import { formatDateTime, formatLocale } from './formatLocale';

export type RelativeTimeStyle = 'narrow' | 'long';

const MINUTE = 60;
const HOUR = 3600;
const DAY = 86400;
const WEEK = 7 * DAY;

/** The phrase, or null for a missing or unparseable time (each caller says "-", "Never" or "Unknown" its own way). */
export function relativeTime(
  value: string | number | Date | null | undefined,
  { style = 'narrow', now = Date.now(), lng, timeOfDay = false }: { style?: RelativeTimeStyle; now?: number; lng?: string; timeOfDay?: boolean } = {},
): string | null {
  if (value === null || value === undefined || value === '') return null;
  const date = value instanceof Date ? value : new Date(value);
  const ms = date.getTime();
  if (!Number.isFinite(ms)) return null;
  const seconds = Math.floor((now - ms) / 1000);
  // A time slightly ahead of this clock (skew) is "just now", as before.
  if (seconds < MINUTE) return i18next.t('common:RelativeTime.justNow', { lng });
  const locale = formatLocale(lng);
  if (seconds >= WEEK) return timeOfDay ? formatDateTime(date, 'dateTime', lng) : date.toLocaleDateString(locale);
  const rtf = new Intl.RelativeTimeFormat(locale, { style, numeric: 'auto' });
  if (seconds < HOUR) return rtf.format(-Math.floor(seconds / MINUTE), 'minute');
  if (seconds < DAY) return rtf.format(-Math.floor(seconds / HOUR), 'hour');
  return rtf.format(-Math.floor(seconds / DAY), 'day');
}

/**
 * An age in seconds as a phrase, to the second below a minute ("12 seconds ago", "8 hours ago"): the hypervisor page
 * wrote every age in seconds and read "30,483 seconds ago" for a cluster that was off since the morning.
 */
export function relativeAge(seconds: number, lng?: string): string {
  const age = Math.max(0, Math.floor(seconds));
  if (age < MINUTE) return new Intl.RelativeTimeFormat(formatLocale(lng), { style: 'long', numeric: 'always' }).format(-age, 'second');
  const now = Date.now();
  return relativeTime(now - age * 1000, { style: 'long', now, lng })!;
}

/** "Never" when there is no time, "Unknown" when it cannot be read. */
export function relativeTimeOrNever(value: string | null | undefined, style?: RelativeTimeStyle): string {
  if (!value) return i18next.t('common:RelativeTime.never');
  return relativeTime(value, { style }) ?? i18next.t('common:RelativeTime.unknown');
}
