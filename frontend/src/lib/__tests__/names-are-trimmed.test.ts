// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob(['../../{pages,components}/**/*.tsx', '!**/*.stories.tsx', '!**/*.test.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>;

/** The server refuses a name made of spaces only. The form says it at the field, before anything is sent. */
describe('required names', () => {
  it('are trimmed before they are checked', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(300);
    const untrimmed = /\bname: z\.string\(\)\.min\(1, /;
    expect(Object.keys(sources).filter((file) => !file.includes('/ui/') && untrimmed.test(sources[file]))).toEqual([]);
  });
});
