// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { formatDateTime } from '@/lib/formatLocale';
import { deviceTime, isZonedIso, ownClock, zonedTime } from '../zonedTime';

describe('zonedTime', () => {
  it('shows a time that names its zone in the reader\'s time', () => {
    expect(zonedTime('2026-12-06T15:02:11-08:00')).toBe(formatDateTime(new Date('2026-12-06T23:02:11Z')));
    expect(zonedTime('2026-12-06T23:02:11Z')).toBe(formatDateTime(new Date('2026-12-06T23:02:11Z')));
  });

  it('keeps a time with no zone as the device gave it', () => {
    expect(zonedTime('2026-12-07 00:08:40')).toBe('2026-12-07 00:08:40');
    expect(zonedTime('Dec 6 22:19:30')).toBe('Dec 6 22:19:30');
    expect(zonedTime(null)).toBe('');
  });
});

describe('ownClock', () => {
  it('reads as the face of the device, whatever the zone of the reader', () => {
    expect(ownClock('2026-12-08T09:30:00+08:00')).toBe('Dec 8, 2026, 9:30:00 AM (UTC+08:00)');
    expect(ownClock('2026-12-08T23:30:05.123-05:00')).toBe('Dec 8, 2026, 11:30:05 PM (UTC-05:00)');
    expect(ownClock('2026-12-08T09:30Z')).toBe('Dec 8, 2026, 9:30:00 AM (UTC)');
  });

  it('keeps a time with no zone as the device gave it', () => {
    expect(ownClock('2026-12-08 09:30:00')).toBe('2026-12-08 09:30:00');
    expect(ownClock(undefined)).toBe('');
  });
});

describe('deviceTime', () => {
  it('shows a zoned ISO lease end and Kea epoch seconds as dates', () => {
    const at = new Date('2026-12-07T03:59:12Z');
    expect(deviceTime('2026-12-07T03:59:12+00:00')).toBe(formatDateTime(at));
    expect(deviceTime(at.getTime() / 1000)).toBe(formatDateTime(at));
    expect(deviceTime(String(at.getTime() / 1000))).toBe(formatDateTime(at));
  });

  it('keeps other values and says "-" for none', () => {
    expect(deviceTime('2026/12/06 16:00:01')).toBe('2026/12/06 16:00:01');
    expect(deviceTime(4000)).toBe('4000');
    expect(deviceTime(null)).toBe('-');
    expect(deviceTime(0)).toBe('-');
    expect(isZonedIso('2026-12-07T03:59:12+00:00')).toBe(true);
    expect(isZonedIso('released 2026-12-07T03:59:12Z')).toBe(false);
  });
});
