// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

/**
 * An empty value is written "-" (as formatDateTime and 780 table cells do). The Proxmox tabs, VoIP discovery and
 * the VPN widget wrote "--", so one page showed both side by side.
 */
const sources = import.meta.glob(['/src/**/*.tsx', '!/src/**/__tests__/**', '!/src/**/*.test.*', '!/src/**/*.stories.*'], {
  query: '?raw',
  import: 'default',
  eager: true,
}) as Record<string, string>;

describe('empty values', () => {
  it('are a single dash, not "--"', () => {
    const offenders = Object.entries(sources).flatMap(([file, text]) =>
      text
        .split('\n')
        .flatMap((line, i) => (/'--'|>--</.test(line) ? [`${file}:${i + 1}: ${line.trim()}`] : [])),
    );
    expect(offenders).toEqual([]);
  });
});
