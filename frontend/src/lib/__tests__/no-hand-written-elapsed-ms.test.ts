// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * How long a run, sync, job or request took was written by hand as "<n>ms" ("8,402ms", "125000ms"). It goes through
 * formatElapsedMs (lib/duration), which reads "8.4s" and "2m 5s". Latencies stay in ms and are not matched here.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const SRC = join(__dirname, '..', '..');

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return name === '__tests__' ? [] : files(path);
    return path.endsWith('.tsx') ? [path] : [];
  });
}

describe('elapsed times', () => {
  it('are not written as a hand-made "<n>ms"', () => {
    const hits: string[] = [];
    for (const file of files(SRC)) {
      const rel = relative(SRC, file).replace(/\\/g, '/');
      readFileSync(file, 'utf8').split('\n').forEach((line, i) => {
        if (/(?:duration|response|elapsed|p95)[\w.]*[^\n]*(?:\}ms\b|\+ *'ms'|\)ms<)/i.test(line)) hits.push(`${rel}:${i + 1}`);
      });
    }
    expect(hits).toEqual([]);
  });
});
