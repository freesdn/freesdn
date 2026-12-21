// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { formatDecimal } from '../number';

const sources = import.meta.glob(['/src/**/*.{ts,tsx}', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('formatDecimal', () => {
  it('matches toFixed in English', () => {
    expect(formatDecimal(45.24, 1)).toBe('45.2');
    expect(formatDecimal(3, 2)).toBe('3.00');
  });

  it('writes the reader decimal separator', () => {
    expect(formatDecimal(45.24, 1, 'es')).toBe('45,2');
    expect(formatDecimal(45.24, 1, 'zh')).toBe('45.2');
  });

  it('display code writes decimals through formatDecimal, not toFixed', () => {
    // toFixed always writes a dot: a Spanish page read "12.5W" and "0.25" packet loss beside "45,2" counts.
    // useI18n rounds with toFixed before formatting, which is fine.
    const allowed = ['/src/hooks/useI18n.ts'];
    const offenders = Object.entries(sources)
      .filter(([file]) => !file.includes('/demo/') && !allowed.includes(file))
      .flatMap(([file, text]) =>
        text
          .split('\n')
          .flatMap((line, i) => (/\.toFixed\((?:[1-9]|[a-z])/.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])),
      );
    expect(offenders).toEqual([]);
  });
});
