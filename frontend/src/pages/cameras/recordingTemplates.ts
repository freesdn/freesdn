// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** What a saved recording template sends to a camera, and the same in words. */
import type { TFunction } from 'i18next';
import { recordingKind } from '@/components/cameras/recordingTypeColours';
import { formatLocale } from '@/lib/formatLocale';

// A saved template's `schedule` is a free-form JSON dict. The setRecordingSchedule
// endpoint expects { enabled, days: [{ id (1=Mon…7=Sun), action_type, time_blocks:
// [{ begin_time, end_time, record_type }] }] }. Normalize the known template shapes
// (FE-created {type, days:[weekday names], start, end}; documented
// [{day, blocks:[{start,end,type}]}]) into that request body.

const WEEKDAY_TO_ID: Record<string, number> = {
  mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6, sun: 7,
  monday: 1, tuesday: 2, wednesday: 3, thursday: 4, friday: 5, saturday: 6, sunday: 7,
};

export function templateToRecordingSchedule(schedule: Record<string, unknown> | undefined | null) {
  const s = (schedule ?? {}) as Record<string, unknown>;

  const mkBlock = (start: unknown, end: unknown, type: unknown) => ({
    begin_time: typeof start === 'string' && start ? start : '00:00',
    end_time: typeof end === 'string' && end ? end : '23:59',
    record_type: typeof type === 'string' && type ? type : 'continuous',
  });

  // Shape A: explicit per-day array, either [{day,blocks}] or {days:[{day,blocks}]}
  const dayArray = Array.isArray(s.days)
    ? (s.days as unknown[])
    : Array.isArray((s as { schedule?: unknown }).schedule)
      ? ((s as { schedule: unknown[] }).schedule)
      : null;

  const isStructuredDays =
    dayArray != null &&
    dayArray.length > 0 &&
    typeof dayArray[0] === 'object' &&
    dayArray[0] !== null;

  if (isStructuredDays) {
    const days = (dayArray as Record<string, unknown>[]).map((d) => {
      // `id` is the API's own day, 1=Mon to 7=Sun, and is sent as it is; `day` counts from 0=Mon (the model's note).
      // Until 2026-12-22 both were moved on by one, so Saturday's times went to Sunday.
      const rawId = d.id ?? d.day;
      const id = typeof rawId === 'string' ? WEEKDAY_TO_ID[rawId.toLowerCase()] ?? 0
        : typeof d.id === 'number' ? d.id
          : typeof d.day === 'number' ? d.day + 1 : 0;
      const rawBlocks = Array.isArray(d.time_blocks)
        ? (d.time_blocks as Record<string, unknown>[])
        : Array.isArray(d.blocks)
          ? (d.blocks as Record<string, unknown>[])
          : [];
      const time_blocks = rawBlocks.length
        ? rawBlocks.map((b) => mkBlock(b.begin_time ?? b.start, b.end_time ?? b.end, b.record_type ?? b.type))
        : [mkBlock('00:00', '23:59', 'continuous')];
      return { id, action_type: typeof d.action_type === 'string' ? d.action_type : 'record', time_blocks };
    });
    return { enabled: true, days };
  }

  // Shape B: FE-created {type, days:[weekday names], start, end}
  const weekdayNames = Array.isArray(s.days) ? (s.days as unknown[]) : ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];
  const block = mkBlock(s.start, s.end, s.type);
  const days = weekdayNames
    .map((w) => (typeof w === 'string' ? WEEKDAY_TO_ID[w.toLowerCase()] : typeof w === 'number' ? w : 0))
    .filter((id): id is number => typeof id === 'number' && id >= 1 && id <= 7)
    .map((id) => ({ id, action_type: 'record', time_blocks: [block] }));

  return { enabled: true, days: days.length ? days : [{ id: 1, action_type: 'record', time_blocks: [block] }] };
}

/** The schedule every new template gets: there is no way to choose another one here yet. */
export const NEW_TEMPLATE_SCHEDULE = { type: 'continuous', days: ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'], start: '00:00', end: '23:59' };

/** True when a template leaves some days alone: those keep the schedule the recorder has for them. */
export function leavesDaysAlone(schedule: Record<string, unknown> | undefined | null): boolean {
  return new Set(templateToRecordingSchedule(schedule).days.map((d) => d.id)).size < 7;
}

/**
 * "Records on motion, Monday to Friday, 07:00 to 19:00", from the schedule that would be sent and not from the
 * template's name. Days with other times or another kind of recording get a part of their own.
 */
export function describeSchedule(t: TFunction, schedule: Record<string, unknown> | undefined | null): string {
  const parts = new Map<string, { type: string; hours: string; days: number[] }>();
  for (const day of templateToRecordingSchedule(schedule).days) {
    for (const type of new Set(day.time_blocks.map((b) => b.record_type))) {
      const blocks = day.time_blocks.filter((b) => b.record_type === type);
      const hours = blocks.some((b) => b.begin_time.startsWith('00:00') && /^(23:59|24:00)/.test(b.end_time))
        ? t('cameras:CamerasPage.templates.says.allDay')
        : blocks.map((b) => t('cameras:CamerasPage.templates.says.hours', { from: b.begin_time, to: b.end_time })).join(', ');
      const key = `${type}|${hours}`;
      const part = parts.get(key) ?? { type, hours, days: [] };
      part.days.push(day.id);
      parts.set(key, part);
    }
  }
  return [...parts.values()].map(({ type, hours, days }) => t('cameras:CamerasPage.templates.says.line', {
    what: whatIsRecorded(t, type), days: dayWords(t, days), hours,
  })).join('; ');
}

function whatIsRecorded(t: TFunction, type: string): string {
  if (type === 'none') return t('cameras:CamerasPage.templates.says.none');
  const kind = recordingKind(type);
  return kind ? t(`cameras:CamerasPage.templates.says.${kind}`) : t('cameras:CamerasPage.templates.says.other', { type });
}

function dayWords(t: TFunction, ids: number[]): string {
  const days = [...new Set(ids)].sort((x, y) => x - y);
  if (days.length === 7) return t('cameras:CamerasPage.templates.says.everyDay');
  if (days.join() === '1,2,3,4,5') return t('cameras:CamerasPage.templates.says.weekdays');
  const short = new Intl.DateTimeFormat(formatLocale(), { weekday: 'short' });
  // 1 January 2024 was a Monday, and day 1 is Monday.
  return days.map((id) => short.format(new Date(2024, 0, id))).join(', ');
}
