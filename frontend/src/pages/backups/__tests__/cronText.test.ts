// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/** The words beside a cron expression: right, or "custom", never a guess (they said "Daily at *:00" and "21th"). */
import { describe, expect, it } from 'vitest';
import i18n from 'i18next';
import { cronText } from '../cronText';

const t = i18n.getFixedT('en', 'backup');
describe('cronText', () => {
  it.each([
    ['0 * * * *', 'Every hour'],
    ['30 * * * *', 'Every hour, at minute 30'],
    ['0 */6 * * *', 'Every 6 hours'],
    ['0 2 * * *', 'Daily at 02:00'],
    ['5 14 * * *', 'Daily at 14:05'],
    ['0 2 * * 1-5', 'Monday, Tuesday, Wednesday, Thursday, Friday at 02:00'],
    ['0 2 * * 0,7', 'Sunday at 02:00'],
    ['0 2 21 * *', 'Day 21 of each month at 02:00'],
    // Not one plain sentence: say that it is custom instead of dropping a field.
    ['0 2 1 6 *', 'Custom times'],
    ['*/15 * * * *', 'Custom times'],
    ['0 9-17 * * *', 'Custom times'],
    ['0 */5 * * *', 'Custom times'],
    ['0 2 1 * 1', 'Custom times'],
    ['0 2 * *', 'Invalid cron'],
    ['', 'Invalid cron'],
  ])('%s reads "%s"', (expression, text) => expect(cronText(t, expression)).toBe(text));
});
