// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Dates with month names follow the app's language. date-fns `format(d, 'PPpp')` always wrote English months.
 */
import { describe, expect, it } from 'vitest';
import { formatDateTime } from '../formatLocale';

const when = new Date(2026, 11, 5, 18, 36, 28);

describe('formatDateTime', () => {
  it('writes English month names on an English page', () => {
    expect(formatDateTime(when, 'date')).toMatch(/Dec/);
    expect(formatDateTime(when, 'monthYear')).toMatch(/December 2026/);
  });

  it('writes Spanish and Chinese month names for those languages', () => {
    expect(formatDateTime(when, 'monthYear', 'es')).toMatch(/diciembre/);
    expect(formatDateTime(when, 'monthYear', 'zh')).toMatch(/12月/);
  });

  it('keeps log and chart stamps on a 24-hour clock', () => {
    expect(formatDateTime(when, 'logStamp')).toMatch(/18:36:28/);
    expect(formatDateTime(when, 'dayTime')).toMatch(/18:36/);
  });
});
