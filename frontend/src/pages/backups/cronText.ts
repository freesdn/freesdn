// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
type TFn = (key: string, options?: Record<string, unknown>) => string;

const DAYS = ['sunday', 'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday'];

/** One whole number in range, or null. */
function whole(text: string, min: number, max: number): number | null {
  if (!/^\d{1,2}$/.test(text)) return null;
  const n = Number(text);
  return n >= min && n <= max ? n : null;
}

/** "1-5" or "1,3" as weekday numbers (0 and 7 are both Sunday), or null. */
function weekdays(field: string): number[] | null {
  const days = new Set<number>();
  for (const part of field.split(',')) {
    const [from, to = from, ...rest] = part.split('-');
    const first = whole(from, 0, 7);
    const last = whole(to, 0, 7);
    if (first === null || last === null || last < first || rest.length > 0) return null;
    for (let day = first; day <= last; day += 1) days.add(day % 7);
  }
  return [...days].sort((a, b) => a - b);
}

/**
 * A cron expression in words. Only the shapes that fit one plain sentence are spelled out; anything else reads
 * "Custom times", because a sentence that drops a field tells the operator a wrong time.
 */
export function cronText(t: TFn, expression: string | null | undefined): string {
  const parts = (expression ?? '').trim().split(/\s+/);
  if (parts.length !== 5) return t('BackupsPage.cron.invalid');
  const [minuteField, hourField, dayOfMonth, month, dayOfWeek] = parts;
  const custom = t('BackupsPage.cron.custom');
  const minute = whole(minuteField, 0, 59);
  if (minute === null || month !== '*') return custom;
  const everyDay = dayOfMonth === '*' && dayOfWeek === '*';

  if (everyDay && hourField === '*') {
    return minute === 0 ? t('BackupsPage.cron.everyHour') : t('BackupsPage.cron.everyHourAt', { minute });
  }
  const step = /^\*\/(\d{1,2})$/.exec(hourField);
  if (everyDay && step && minute === 0) {
    const n = Number(step[1]);
    // "*/5" starts again at midnight, so only a divisor of 24 really is "every n hours".
    return n > 0 && 24 % n === 0 ? t('BackupsPage.cron.everyNHours', { count: n, n }) : custom;
  }
  const hour = whole(hourField, 0, 23);
  if (hour === null) return custom;
  const time = `${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}`;
  if (everyDay) return t('BackupsPage.cron.dailyAt', { time });
  if (dayOfMonth === '*') {
    const days = weekdays(dayOfWeek);
    return days
      ? t('BackupsPage.cron.daysAt', { days: days.map((d) => t(`BackupsPage.cron.days.${DAYS[d]}`)).join(', '), time })
      : custom;
  }
  const day = whole(dayOfMonth, 1, 31);
  return day !== null && dayOfWeek === '*' ? t('BackupsPage.cron.monthDayAt', { day, time }) : custom;
}
