// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';
import { formatBytes } from '../bytes';

describe('formatBytes', () => {
  it('keeps the English output of the page copies it replaced', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(2 * 1024 ** 3)).toBe('2 GB');
    expect(formatBytes(2 * 1024 ** 3, { fixed: true })).toBe('2.0 GB');
    expect(formatBytes(1_288_490_189, { decimals: 2 })).toBe('1.2 GB');
    expect(formatBytes(1536, { iec: true, fixed: true })).toBe('1.5 KiB');
    expect(formatBytes(1_500_000, { base: 1000 })).toBe('1.5 MB');
    expect(formatBytes(-1536)).toBe('-1.5 KB');
    expect(formatBytes(Number.NaN)).toBe('-');
  });

  it('writes decimals the reader way', () => {
    expect(formatBytes(1536, { lng: 'es' })).toBe('1,5 KB');
    expect(formatBytes(1536, { lng: 'zh' })).toBe('1.5 KB');
  });
});
