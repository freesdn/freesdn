// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * The recorder clock correction is said on recorded playback, the timeline and a legal hold, never silent: the
 * backend moves a window by the recorder's measured clock error (04b6adfc3).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { recorderClockNote, recorderClockWindow } from '../recorderClockNote';

const en = JSON.parse(readFileSync(join(__dirname, '..', '..', '..', 'public', 'locales', 'en', 'common.json'), 'utf8'))
  .RecorderClock as Record<string, string>;
const t = (key: string, options?: Record<string, unknown>) =>
  (en[key.replace('common:RecorderClock.', '')] ?? key).replace(/\{\{(\w+)\}\}/g, (_, name) => String(options?.[name]));

describe('recorder clock note', () => {
  it('says how far the window moved and when the clock was measured', () => {
    const note = recorderClockNote({ offset_s: -810, shift_s: -810, measured_at: '2026-12-07T09:00:00Z', note: '' }, t);
    expect(note).toMatch(/^The recorder's clock is 13 min 30 s behind FreeSDN's; playback allows for it/);
    expect(note).toMatch(/Measured .+\.$/);
    expect(recorderClockNote({ offset_s: 45, shift_s: 45, note: '' }, t)).toMatch(/45 s ahead of FreeSDN's/);
    expect(recorderClockNote({ offset_s: -120, shift_s: -120, measured_at: null, note: '' }, t)).not.toMatch(/Measured/);
  });

  it('says when the clock was not measured, and nothing when it is in step', () => {
    expect(recorderClockNote({ offset_s: null, shift_s: 0, note: '' }, t)).toMatch(/has not been measured/);
    expect(recorderClockNote({ offset_s: 2, shift_s: 0, note: '' }, t)).toBeNull();
    expect(recorderClockNote(null, t)).toBeNull();
  });

  it("gives a hold's window on the recorder's clock only when it moved", () => {
    const details = {
      requested_window: '2026-12-07T08:00:00Z/2026-12-07T08:10:00Z',
      recorder_clock_window: '2026-12-07T07:46:30Z/2026-12-07T07:56:30Z',
      recorder_clock_offset_s: -810, recorder_clock_shift_s: -810, recorder_clock_note: '',
    };
    expect(recorderClockWindow(details, t)).toMatch(/^On the recorder's clock: .+ → .+ \(moved 13 min 30 s\)$/);
    expect(recorderClockWindow({ ...details, recorder_clock_shift_s: 0 }, t)).toBeNull();
    expect(recorderClockWindow({ ...details, recorder_clock_window: 'garbled' }, t)).toBeNull();
    expect(recorderClockWindow(null, t)).toBeNull();
  });
});
