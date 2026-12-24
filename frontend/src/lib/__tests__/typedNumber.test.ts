// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/// <reference types="vite/client" />
import { describe, expect, it } from 'vitest';
import { typedNumber, typedNumberOrNone } from '../typedNumber';

const files = import.meta.glob('/src/**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

describe('a number typed into a form', () => {
  const rule = typedNumber((n) => n.int().min(0).max(100));

  it('takes what was typed, 0 too', () => {
    expect(rule.parse('0')).toBe(0);
    expect(rule.parse('42')).toBe(42);
    expect(rule.parse(7)).toBe(7);
  });

  it('refuses an emptied field, which z.coerce.number() reads as 0', () => {
    expect(rule.safeParse('').success).toBe(false);
    expect(rule.safeParse('  ').success).toBe(false);
    expect(rule.safeParse('101').success).toBe(false);
  });

  it('is null when the value may be not set', () => {
    const orNone = typedNumberOrNone((n) => n.int().min(1));
    expect(orNone.parse('')).toBeNull();
    expect(orNone.parse(null)).toBeNull();
    expect(orNone.parse('3')).toBe(3);
    expect(orNone.safeParse('0').success).toBe(false);
  });

  // The two limits of a notification provider use IntegerInput, which never gives the form an empty text.
  it('is used by every form whose number may be 0', () => {
    const found = Object.entries(files)
      .filter(([path]) => !/__tests__|\.stories\.|NotificationProvidersPage/.test(path))
      .filter(([, text]) => /coerce\.number\(\)[^,\n]*\.min\(0\b/.test(text))
      .map(([path]) => path);
    expect(Object.keys(files).length).toBeGreaterThan(500);
    expect(found).toEqual([]);
  });
});
