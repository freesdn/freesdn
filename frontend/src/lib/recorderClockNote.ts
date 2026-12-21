// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The recorder clock correction the backend applies to recorded windows (owner decision 2026-12-07: windows move by
 * the recorder's measured clock error, never silently). Recorded playback and the timeline carry `recorder_clock`
 * (RecorderClockInfo), a legal hold the details (RecorderClockDetails). The backend's own `note` is English, so the
 * page builds its sentence from the numbers. Strings live in common:RecorderClock.
 */
import type { components } from './api/generated/openapi';
import { formatDateTime } from './formatLocale';

export type RecorderClockInfo = components['schemas']['RecorderClockInfo'];
export type RecorderClockDetails = components['schemas']['RecorderClockDetails'];

type Translate = (key: string, options?: Record<string, unknown>) => string;

function amount(seconds: number, t: Translate): string {
  const abs = Math.round(Math.abs(seconds));
  const m = Math.floor(abs / 60);
  const s = abs % 60;
  if (m === 0) return t('common:RecorderClock.seconds', { s });
  return s === 0 ? t('common:RecorderClock.minutes', { m }) : t('common:RecorderClock.minutesSeconds', { m, s });
}

function measured(at: string | null | undefined, t: Translate): string {
  if (!at) return '';
  const when = new Date(at);
  return Number.isNaN(when.getTime()) ? '' : ` ${t('common:RecorderClock.measured', { when: formatDateTime(when) })}`;
}

/**
 * One sentence for recorded playback and the timeline: the correction when the window was moved, "not measured" when
 * the recorder's clock could not be read, and nothing when it was read and is in step.
 */
export function recorderClockNote(info: Partial<RecorderClockInfo> | null | undefined, t: Translate): string | null {
  if (!info) return null;
  const shift = typeof info.shift_s === 'number' ? info.shift_s : 0;
  if (shift !== 0) {
    const sign = typeof info.offset_s === 'number' && info.offset_s !== 0 ? info.offset_s : shift;
    const key = sign < 0 ? 'common:RecorderClock.behind' : 'common:RecorderClock.ahead';
    return t(key, { amount: amount(shift, t) }) + measured(info.measured_at, t);
  }
  if (info.offset_s === null || info.offset_s === undefined) return t('common:RecorderClock.notMeasured');
  return null;
}

/** A legal hold's recorder-clock window ("start/end", UTC) when it differs from the requested one; else null. */
export function recorderClockWindow(details: Partial<RecorderClockDetails> | null | undefined, t: Translate): string | null {
  if (!details || !details.recorder_clock_shift_s || !details.recorder_clock_window) return null;
  const [start, end] = details.recorder_clock_window.split('/').map((v) => new Date(v));
  if (!start || !end || Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return null;
  return t('common:RecorderClock.holdWindow', {
    window: `${formatDateTime(start)} → ${formatDateTime(end, 'time')}`,
    amount: amount(details.recorder_clock_shift_s, t),
  });
}
