// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A kind of recording has one colour, from the theme, on the timeline and on both schedule panels. Until 2026-12-08
 * the schedule panels painted motion amber and the timeline painted it blue (blue was continuous on the panels), and
 * a type nobody knew was painted as continuous.
 */
import { describe, expect, it } from 'vitest';
import { RECORDING_KIND_STYLE, UNKNOWN_RECORDING_STYLE, recordingKind, recordingKindStyle } from '../recordingTypeColours';
import timeline from '../RecordingTimeline.tsx?raw';
import schedule from '../RecordingSchedulePanel.tsx?raw';
import holiday from '../HolidaySchedulePanel.tsx?raw';

describe('recording kind colours', () => {
  it('maps our names and the NVR codes to one kind each', () => {
    expect(recordingKind('CMR')).toBe('continuous');
    expect(recordingKind('timing')).toBe('continuous');
    expect(recordingKind('VMD')).toBe('motion');
    expect(recordingKind('event')).toBe('alarm');
    expect(recordingKind('manual')).toBe('manual');
    expect(recordingKindStyle('VMD')).toBe(RECORDING_KIND_STYLE.motion);
  });

  it('keeps a type it does not know, or none, neutral instead of calling it continuous', () => {
    expect(recordingKindStyle('lineCrossing')).toBe(UNKNOWN_RECORDING_STYLE);
    expect(recordingKindStyle(undefined)).toBe(UNKNOWN_RECORDING_STYLE);
  });

  it('gives each kind its own theme colour', () => {
    const bars = Object.values(RECORDING_KIND_STYLE).map((s) => s.bar);
    expect(new Set(bars).size).toBe(bars.length);
    for (const s of [...Object.values(RECORDING_KIND_STYLE), UNKNOWN_RECORDING_STYLE]) {
      for (const cls of [s.bar, s.border, s.swatch]) expect(cls).toMatch(/^(bg|border)-(chart-\d|muted-foreground)(\/\d+)?$/);
    }
  });

  it('the timeline and both schedule panels use it, with no raw palette colour', () => {
    for (const src of [timeline, schedule, holiday]) {
      expect(src).toMatch(/from ['"]\.\/recordingTypeColours['"]/);
      expect(src).not.toMatch(/\b(?:bg|border|text)-(?:red|amber|blue|emerald|purple|green)-\d{2,3}\b/);
    }
  });
});
