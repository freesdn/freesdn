// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { formatClock, formatElapsedMs, formatSpan, formatUnit } from '../duration';

describe('duration formatting', () => {
  it('keeps the English output the pages wrote by hand', () => {
    expect(formatSpan(3 * 86_400 + 2 * 3_600 + 300)).toBe('3d 2h');
    expect(formatSpan(3 * 86_400 + 2 * 3_600 + 300, { parts: 3 })).toBe('3d 2h 5m');
    expect(formatSpan(2 * 3_600 + 300)).toBe('2h 5m');
    expect(formatSpan(300)).toBe('5m');
    expect(formatSpan(20)).toBe('0m');
    expect(formatSpan(245, { smallest: 'second' })).toBe('4m 5s');
    expect(formatSpan(3_725, { parts: 3, smallest: 'second' })).toBe('1h 2m 5s');
    expect(formatSpan(0, { smallest: 'second' })).toBe('0s');
    expect(formatUnit(120, 'millisecond')).toBe('120ms');
    expect(formatUnit(4.25, 'second', 1)).toBe('4.3s');
    expect(formatUnit(1.5, 'year', 1)).toBe('1.5y');
    expect(formatUnit(3, 'month')).toBe('3 mths');
  });

  it('uses the reader language for the units', () => {
    expect(formatSpan(3 * 86_400 + 2 * 3_600, { lng: 'zh' })).toBe('3天 2小时');
    expect(formatSpan(300, { lng: 'es' })).toBe('5min');
    expect(formatUnit(4.5, 'second', 1, 'es')).toBe('4,5s');
  });
});

describe('formatElapsedMs', () => {
  it('picks the unit a reader expects', () => {
    expect(formatElapsedMs(640, 'en')).toBe('640ms');
    expect(formatElapsedMs(8_402, 'en')).toBe('8.4s');
    expect(formatElapsedMs(42_300, 'en')).toBe('42s');
    expect(formatElapsedMs(125_000, 'en')).toBe('2m 5s');
    expect(formatElapsedMs(8_402, 'es')).toBe('8,4s');
  });
});

describe('formatClock', () => {
  it('writes a call or recording length as a clock, with hours past the hour', () => {
    expect(formatClock(42)).toBe('0:42');
    expect(formatClock(245)).toBe('4:05');
    expect(formatClock(4_503)).toBe('1:15:03');
    expect(formatClock(36_000)).toBe('10:00:00');
  });

  it('says "-" for a length the PBX did not report', () => {
    expect(formatClock(undefined)).toBe('-');
    expect(formatClock(null)).toBe('-');
    expect(formatClock(Number.NaN)).toBe('-');
    expect(formatClock(0)).toBe('0:00');
  });

  it('is what the VoIP pages use, not a hand-made m:ss', async () => {
    const [pbx, shared, voicemail] = [
      (await import('@/pages/voip/PBXDetailPage.tsx?raw')).default,
      (await import('@/pages/voip/components.tsx?raw')).default,
      (await import('@/pages/voip/VoicemailPage.tsx?raw')).default,
    ];
    expect(pbx).toContain('formatClock(');
    expect(shared).toContain('formatSpan(');
    for (const src of [pbx, shared, voicemail]) expect(src).not.toMatch(/% 60\)?\.toString\(\)\.padStart\(2, '0'\)/);
  });
});
